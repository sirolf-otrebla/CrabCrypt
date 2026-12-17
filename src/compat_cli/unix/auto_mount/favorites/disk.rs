use crabcrypt::{HostDisk, media_uuid};
use serde::Deserialize;
use std::{
    ffi::CStr,
    io,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Identity {
    Media {
        #[serde(rename = "_0")]
        uuid: String,
        partition: bool,
    },
    Connection {
        #[serde(rename = "bootSession")]
        boot_session: String,
        #[serde(rename = "registryID")]
        registry_id: u64,
    },
}

fn boot_session() -> io::Result<String> {
    let mut uuid = [0u8; 37];
    let mut size = uuid.len();
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            uuid.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    CStr::from_bytes_until_nul(&uuid)
        .ok()
        .and_then(|s| s.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid macOS boot session UUID.",
            )
        })
}

pub(super) fn resolve(identity: &Identity) -> io::Result<(PathBuf, u64)> {
    let boot = if matches!(identity, Identity::Connection { .. }) {
        Some(boot_session()?)
    } else {
        None
    };
    let disks = crabcrypt::host_disks()?;
    select(identity, boot.as_deref(), &disks, media_uuid)
}

fn select(
    identity: &Identity,
    boot: Option<&str>,
    disks: &[HostDisk],
    mut uuid_for: impl FnMut(&Path, u64) -> Option<String>,
) -> io::Result<(PathBuf, u64)> {
    let mut matches = disks
        .iter()
        .flat_map(|whole| {
            std::iter::once((whole, false))
                .chain(whole.partitions.iter().flatten().map(|p| (p, true)))
        })
        .filter(|(disk, partition)| match identity {
            Identity::Media {
                uuid,
                partition: saved,
            } => {
                saved == partition
                    && uuid_for(&disk.path, disk.registry_id)
                        .is_some_and(|actual| actual.eq_ignore_ascii_case(uuid))
            }
            Identity::Connection {
                boot_session,
                registry_id,
            } => Some(boot_session.as_str()) == boot && disk.registry_id == *registry_id,
        });
    if let (Some((disk, _)), None) = (matches.next(), matches.next()) {
        Ok((disk.path.clone(), disk.registry_id))
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Cannot uniquely identify the saved disk. Reconnect it or select it again in Manage Favorites.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_saved_uuid_and_partition_kind_and_rejects_clones() {
        let mut disks = vec![HostDisk {
            path: "/dev/disk294".into(),
            registry_id: 115,
            partitions: Some(vec![HostDisk {
                path: "/dev/disk294s81s4".into(),
                registry_id: 116,
                partitions: None,
            }]),
        }];
        let id: Identity =
            serde_json::from_str(r#"{"media":{"_0":"123ABC","partition":true}}"#).unwrap();
        let lookup = |_: &Path, _: u64| Some("123abc".into());
        assert_eq!(
            select(&id, None, &disks, lookup).unwrap(),
            ("/dev/disk294s81s4".into(), 116)
        );
        disks.push(HostDisk {
            path: "/dev/disk11".into(),
            registry_id: 117,
            partitions: Some(vec![HostDisk {
                path: "/dev/disk11s1".into(),
                registry_id: 118,
                partitions: None,
            }]),
        });
        assert!(select(&id, None, &disks, lookup).is_err());
    }

    #[test]
    fn attachment_identity_must_match_both_boot_and_registry() {
        let id: Identity =
            serde_json::from_str(r#"{"connection":{"bootSession":"A","registryID":32}}"#).unwrap();
        let mut disks = [HostDisk {
            path: "/dev/disk11".into(),
            registry_id: 32,
            partitions: None,
        }];
        let lookup = |_: &Path, _: u64| unreachable!();
        assert_eq!(select(&id, Some("A"), &disks, lookup).unwrap().1, 32);
        assert!(select(&id, Some("B"), &disks, lookup).is_err());
        disks[0].registry_id = 33;
        assert!(select(&id, Some("A"), &disks, lookup).is_err());
    }
}
