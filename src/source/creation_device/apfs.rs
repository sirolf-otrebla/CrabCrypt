use super::{changed, disk_info, diskutil_plist};
use crate::apple_media::apfs_container_for_store;
use plist::Value;
use std::io;

pub(super) fn check_child_stores(whole: &str) -> io::Result<()> {
    let tree = diskutil_plist(&["list", "-plist", whole])?;
    let disk = tree
        .get("AllDisksAndPartitions")
        .and_then(Value::as_array)
        .ok_or_else(changed)?
        .iter()
        .filter_map(Value::as_dictionary)
        .find(|d| d.get("DeviceIdentifier").and_then(Value::as_string) == Some(whole))
        .ok_or_else(changed)?;
    if let Some(partitions) = disk.get("Partitions") {
        for partition in partitions.as_array().ok_or_else(changed)? {
            let info = partition.as_dictionary().ok_or_else(changed)?;
            if info
                .get("Content")
                .and_then(Value::as_string)
                .is_some_and(|s| s.starts_with("Apple_APFS"))
            {
                let name = info
                    .get("DeviceIdentifier")
                    .and_then(Value::as_string)
                    .ok_or_else(changed)?;
                apfs_container_for_store(&disk_info(name)?, name)?;
            }
        }
    }
    Ok(())
}
