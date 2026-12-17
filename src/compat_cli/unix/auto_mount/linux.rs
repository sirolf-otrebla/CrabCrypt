use super::MountTarget;
use std::{fs, io, path::Path};

struct Entry<'a> {
    name: &'a str,
    major: u32,
    minor: u32,
}

impl<'a> Entry<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let major = fields.next()?.parse().ok()?;
        let minor = fields.next()?.parse().ok()?;
        let blocks = fields.next()?.parse::<u64>().ok()?;
        let name = fields.next()?.trim_start_matches("/dev/");
        if fields.next().is_some()
            || blocks == 1
            || ["loop", "cloop", "ram", "dm-"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
        {
            return None;
        }
        Some(Self { name, major, minor })
    }
}

pub(super) fn devices() -> io::Result<Vec<MountTarget>> {
    discover(
        &fs::read_to_string("/proc/partitions")?,
        Path::new("/sys/dev/block"),
    )
}

fn discover(table: &str, sysfs: &Path) -> io::Result<Vec<MountTarget>> {
    let mut disks: Vec<(Entry<'_>, Vec<Entry<'_>>)> = Vec::new();
    for entry in table.lines().filter_map(Entry::parse) {
        // /proc/partitions puts a disk immediately before its numbered partitions.
        if let Some((whole, parts)) = disks.last_mut()
            && let Some(suffix) = entry.name.strip_prefix(whole.name)
            && let Some(number) = suffix.strip_prefix('p').or(Some(suffix))
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
        {
            parts.push(entry);
        } else {
            disks.push((entry, Vec::new()));
        }
    }
    let mut result = Vec::new();
    for (whole, parts) in disks {
        let whole_dev = format!("{}:{}", whole.major, whole.minor);
        let Ok(parent) = sysfs.join(&whole_dev).canonicalize() else {
            continue;
        };
        let Ok(sequence) = fs::read_to_string(parent.join("diskseq")) else {
            continue;
        };
        let Ok(sequence) = sequence.trim().parse::<u64>() else {
            continue;
        };
        let leaf_only = parts.is_empty();
        for entry in if leaf_only { vec![whole] } else { parts } {
            let dev = format!("{}:{}", entry.major, entry.minor);
            let Ok(node) = sysfs.join(&dev).canonicalize() else {
                continue;
            };
            let expected = if leaf_only {
                node == parent
            } else {
                node.parent() == Some(&parent)
            };
            if !expected || !fs::read_to_string(node.join("dev")).is_ok_and(|v| v.trim() == dev) {
                continue;
            }
            result.push(MountTarget {
                path: Path::new("/dev").join(entry.name),
                linux_device_id: Some(format!("{dev}:{sequence}")),
                ..Default::default()
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn uses_parent_sequence_and_skips_virtual_extended_and_disappeared_entries() {
        let temp = tempfile::tempdir().unwrap();
        let sys = temp.path().join("dev/block");
        fs::create_dir_all(&sys).unwrap();
        for (name, dev, seq) in [
            ("sda", "8:0", Some(91)),
            ("sda/sda1", "8:1", None),
            ("sda/sda2", "8:2", None),
            ("sdb", "8:16", Some(93)),
            ("loop0", "7:0", Some(11)),
        ] {
            let dir = temp.path().join("block").join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("dev"), dev).unwrap();
            if let Some(seq) = seq {
                fs::write(dir.join("diskseq"), seq.to_string()).unwrap();
            }
            symlink(dir, sys.join(dev)).unwrap();
        }
        let table = "major minor #blocks name\n8 0 8000 sda\n8 1 5000 sda1\n8 2 1 sda2\n8 3 2000 sda3\n8 16 4500 sdb\n7 0 128 loop0\n";
        let targets = discover(table, &sys).unwrap();
        assert_eq!(
            targets
                .iter()
                .map(|t| (t.path.as_path(), t.linux_device_id.as_deref().unwrap()))
                .collect::<Vec<_>>(),
            [
                (Path::new("/dev/sda1"), "8:1:91"),
                (Path::new("/dev/sdb"), "8:16:93")
            ]
        );
    }
}
