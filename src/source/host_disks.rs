use crate::apple_media::registry_id;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::CString,
    io,
    path::{Path, PathBuf},
    process::Command,
};

/// A macOS disk or partition whose IOMedia identity was checked.
#[derive(Debug)]
pub struct HostDisk {
    pub path: PathBuf,
    pub registry_id: u64,
    /// None for a leaf. A partitioned disk may have no surviving partitions.
    pub partitions: Option<Vec<HostDisk>>,
}

struct Inventory {
    disks: Vec<Entry>,
}

struct Entry {
    name: String,
    partitions: Vec<Entry>,
}

fn disk_numbers(name: &str) -> Option<Vec<u32>> {
    name.strip_prefix("disk")?
        .split('s')
        .map(|s| {
            let n = s.parse::<u32>().ok()?;
            (n.to_string() == s).then_some(n)
        })
        .collect()
}

fn list(reference_scan: bool) -> io::Result<Inventory> {
    #[derive(Deserialize)]
    struct Names {
        #[serde(rename = "AllDisks")]
        names: Vec<String>,
    }
    let output = Command::new("/usr/sbin/diskutil")
        .args(["list", "-plist"])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "Could not list disks: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let list: Names = plist::from_bytes(&output.stdout).map_err(io::Error::other)?;
    Ok(host_inventory(list.names, reference_scan))
}

fn host_inventory(names: Vec<String>, reference_scan: bool) -> Inventory {
    let mut nodes = BTreeMap::new();
    for name in names {
        if let Some(numbers) = disk_numbers(&name) {
            // VeraCrypt's Darwin scanner checks rdisk0..63 and direct slices s1..31.
            if reference_scan
                && !(numbers[0] < 64
                    && (numbers.len() == 1
                        || (numbers.len() == 2 && (1..32).contains(&numbers[1]))))
            {
                continue;
            }
            nodes.insert(numbers, name);
        }
    }
    let mut disks: BTreeMap<u32, Entry> = BTreeMap::new();
    for (numbers, name) in nodes {
        let entry = Entry {
            name,
            partitions: Vec::new(),
        };
        if numbers.len() == 1 {
            disks.insert(numbers[0], entry);
        } else if let Some(whole) = disks.get_mut(&numbers[0]) {
            whole.partitions.push(entry);
        }
    }
    Inventory {
        disks: disks.into_values().collect(),
    }
}

/// Resolve saved disk identities across all connected macOS media.
pub fn host_disks() -> io::Result<Vec<HostDisk>> {
    inventory(|| list(false), media_id)
}

/// Resolves an explicit macOS disk path and pins its current IOMedia attachment.
pub fn disk_attachment(path: &Path) -> Option<(PathBuf, u64)> {
    let path = path.canonicalize().ok()?;
    let name = crate::source::bsd_disk_name(&path)?;
    let id = media_id(name);
    (id != 0).then(|| (Path::new("/dev").join(name), id))
}

/// Select raw disks or partitions in VeraCrypt's Darwin auto-mount order.
pub fn host_device_candidates() -> io::Result<Vec<(PathBuf, u64)>> {
    let mut candidates = Vec::new();
    for disk in inventory(|| list(true), media_id)? {
        let entries = match disk.partitions {
            Some(partitions) => partitions,
            None => vec![disk],
        };
        for entry in entries {
            let name = entry.path.file_name().unwrap().to_str().unwrap();
            candidates.push((PathBuf::from(format!("/dev/r{name}")), entry.registry_id));
        }
    }
    Ok(candidates)
}

fn media_id(name: &str) -> u64 {
    CString::new(name).ok().map_or(0, |name| registry_id(&name))
}

fn inventory(
    mut list: impl FnMut() -> io::Result<Inventory>,
    mut id: impl FnMut(&str) -> u64,
) -> io::Result<Vec<HostDisk>> {
    // A BSD name may be recycled between diskutil and IOKit calls. Bracket the
    // second filtered inventory with identity checks before handing it to a worker.
    let mut snapshot = HashMap::new();
    let mut partitioned = HashSet::new();
    for disk in list()?.disks {
        if !disk.partitions.is_empty() {
            partitioned.insert(disk.name.clone());
        }
        for entry in std::iter::once(&disk).chain(&disk.partitions) {
            let value = id(&entry.name);
            if value != 0 {
                snapshot.insert(entry.name.clone(), value);
            }
        }
    }
    let mut verified = |name: &str| {
        let &expected = snapshot.get(name)?;
        (id(name) == expected).then(|| HostDisk {
            path: PathBuf::from("/dev").join(name),
            registry_id: expected,
            partitions: None,
        })
    };
    let mut result = Vec::new();
    for disk in list()?.disks {
        let Some(mut whole) = verified(&disk.name) else {
            continue;
        };
        if !disk.partitions.is_empty() || partitioned.contains(&disk.name) {
            whole.partitions = Some(
                disk.partitions
                    .iter()
                    .filter_map(|p| verified(&p.name))
                    .collect(),
            );
        }
        result.push(whole);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(name: &str, partitions: Vec<Entry>) -> Entry {
        Entry {
            name: name.into(),
            partitions,
        }
    }

    #[test]
    fn partial_inventory_changes_never_turn_a_partitioned_disk_into_a_leaf() {
        let list = || {
            Ok(Inventory {
                disks: vec![
                    disk("disk42", vec![disk("disk42s1", vec![])]),
                    disk("disk43", vec![]),
                    disk(
                        "disk44",
                        vec![disk("disk44s1", vec![]), disk("disk44s2", vec![])],
                    ),
                ],
            })
        };
        let mut ids = [1, 2, 3, 4, 5, 6, 1, 22, 3, 4, 0, 6].into_iter();
        let disks = inventory(list, |_| ids.next().unwrap()).unwrap();
        assert!(ids.next().is_none());
        assert!(disks[0].partitions.as_ref().unwrap().is_empty());
        assert!(disks[1].partitions.is_none());
        let surviving = disks[2].partitions.as_ref().unwrap();
        assert_eq!(surviving.len(), 1);
        assert_eq!(surviving[0].path, PathBuf::from("/dev/disk44s2"));
        assert_eq!(surviving[0].registry_id, 6);
    }

    #[test]
    fn disappearing_last_partition_keeps_its_parent_out_of_the_scan() {
        let mut lists = [
            Inventory {
                disks: vec![disk("disk7", vec![disk("disk7s1", vec![])])],
            },
            Inventory {
                disks: vec![disk("disk7", vec![])],
            },
        ]
        .into_iter();
        let result = inventory(|| Ok(lists.next().unwrap()), |_| 31).unwrap();
        assert!(result[0].partitions.as_ref().unwrap().is_empty());
    }

    #[test]
    fn saved_devices_use_all_media_while_scan_uses_reference_darwin_names() {
        let names = [
            "disk99s3s2",
            "disk4s32",
            "disk4s2",
            "disk99",
            "disk4",
            "disk4s1",
            "disk4s1s2",
            "disk03",
        ];
        let list = |bounded| host_inventory(names.iter().map(|s| s.to_string()).collect(), bounded);
        let all = list(false).disks;
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].partitions[0].name, "disk99s3s2");
        let scan = list(true).disks;
        assert_eq!(scan.len(), 1);
        assert_eq!(
            scan[0]
                .partitions
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["disk4s1", "disk4s2"]
        );
    }
}
