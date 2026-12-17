use super::{
    changed, disk_info, diskutil_plist, inspect_device, open_verified_device, registry_id,
    verify_identity,
};
use crate::apple_media::apfs_container_for_store;
use crate::keyfiles::{Container, DiskImageBacking};
use crate::source::{Access, Source, bsd_disk_name};
use plist::{Dictionary, Value};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A disk explicitly selected by BSD device path in the macOS text interface.
#[derive(Debug)]
pub struct TextCreationDevice {
    path: PathBuf,
    registry_id: u64,
    size: u64,
    sector_size: u32,
    backing: Option<DiskImageBacking>,
}

impl TextCreationDevice {
    /// Probe without opening or unmounting the device. File destinations return `None`.
    pub fn select(path: &Path) -> io::Result<Option<Self>> {
        let Some(name) = bsd_disk_name(path) else {
            if path.starts_with("/dev")
                || fs::metadata(path).is_ok_and(|m| {
                    m.file_type().is_block_device() || m.file_type().is_char_device()
                })
            {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "Select a disk by its /dev/disk or /dev/rdisk device path.",
                ));
            }
            return Ok(None);
        };
        let bsd = CString::new(name).unwrap();
        let id = registry_id(&bsd);
        if id == 0 {
            return Err(changed());
        }
        let device = inspect_device(name, true)?;
        let (size, sector_size) = geometry(&device.description)?;
        verify_identity(&bsd, id)?;
        Ok(Some(Self {
            path: Path::new("/dev").join(name),
            registry_id: id,
            size,
            sector_size,
            backing: device.backing,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn registry_id(&self) -> u64 {
        self.registry_id
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    pub(crate) fn check_identity(&self) -> io::Result<()> {
        let name = CString::new(bsd_disk_name(&self.path).unwrap()).unwrap();
        verify_identity(&name, self.registry_id)
    }

    pub(crate) fn keyfile_target(&self) -> io::Result<Container> {
        Container::disk_with_backing(&self.path, self.backing.clone())
    }

    fn recheck_selection(&self) -> io::Result<super::DeviceInfo> {
        let name = bsd_disk_name(&self.path).unwrap();
        self.check_identity()?;
        let device = inspect_device(name, true)?;
        if device.backing != self.backing
            || geometry(&device.description)? != (self.size, self.sector_size)
        {
            return Err(changed());
        }
        self.check_identity()?;
        Ok(device)
    }

    pub(crate) fn open(&self) -> io::Result<(File, u64, u32)> {
        let device = self.recheck_selection()?;
        let bsd = CString::new(bsd_disk_name(&self.path).unwrap()).unwrap();
        let opened = open_verified_device(&self.path, &bsd, self.registry_id, device)?;
        if (opened.1, opened.2) != (self.size, self.sector_size) {
            return Err(changed());
        }
        Ok(opened)
    }

    pub(crate) fn open_hidden_source(&self) -> io::Result<Source> {
        let selected = self.recheck_selection()?;
        let name = bsd_disk_name(&self.path).unwrap();
        apfs_container_for_store(&selected.description, name)?;
        let raw = self.path.with_file_name(format!("r{name}"));
        let source = Source::open_selected_device(&raw, Access::ReadWrite, self.registry_id)?;
        if source.len() != self.size || source.alignment != self.sector_size as usize {
            return Err(changed());
        }
        Ok(source)
    }
}

fn geometry(disk: &Dictionary) -> io::Result<(u64, u32)> {
    let size = disk
        .get("IOKitSize")
        .and_then(Value::as_unsigned_integer)
        .filter(|size| *size > 0)
        .ok_or_else(changed)?;
    let sector_size = disk
        .get("DeviceBlockSize")
        .and_then(Value::as_unsigned_integer)
        .and_then(|size| u32::try_from(size).ok())
        .filter(|size| *size > 0)
        .ok_or_else(changed)?;
    Ok((size, sector_size))
}

pub(super) fn check_host(
    info: &Dictionary,
    whole: &Dictionary,
    name: &str,
    whole_name: &str,
) -> io::Result<Option<DiskImageBacking>> {
    if [info, whole].iter().any(|disk| {
        disk.get("SystemImage").and_then(Value::as_boolean) == Some(true)
            || disk.get("OSInternalMedia").and_then(Value::as_boolean) == Some(true)
            || disk.get("MountPoint").and_then(Value::as_string) == Some("/")
    }) {
        return Err(system_disk());
    }
    if whole.get("Internal").and_then(Value::as_boolean) != Some(false) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Select a writable external disk or partition.",
        ));
    }
    if let Some(container) = info
        .get("APFSContainerReference")
        .and_then(Value::as_string)
        && disk_info("/")?
            .get("APFSContainerReference")
            .and_then(Value::as_string)
            == Some(container)
    {
        return Err(system_disk());
    }
    if name == whole_name {
        check_unpartitioned(&diskutil_plist(&["list", "-plist", name])?, name)?;
    }
    if whole.get("VirtualOrPhysical").and_then(Value::as_string) == Some("Virtual") {
        if whole.get("BusProtocol").and_then(Value::as_string) != Some("Disk Image") {
            return Err(unowned_image());
        }
        return backing_file(whole_name, Some(unsafe { libc::getuid() }));
    }
    Ok(None)
}

fn system_disk() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        "The running system disk cannot be used to create a VeraCrypt volume.",
    )
}

fn check_unpartitioned(list: &Dictionary, name: &str) -> io::Result<()> {
    let whole =
        list.get("AllDisksAndPartitions")
            .and_then(Value::as_array)
            .and_then(|disks| {
                disks.iter().filter_map(Value::as_dictionary).find(|disk| {
                    disk.get("DeviceIdentifier").and_then(Value::as_string) == Some(name)
                })
            })
            .ok_or_else(changed)?;
    if let Some(partitions) = whole.get("Partitions")
        && !partitions.as_array().ok_or_else(changed)?.is_empty()
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "The selected disk contains partitions. Select a partition or an unpartitioned disk.",
        ));
    }
    Ok(())
}

fn unowned_image() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        "Select a writable external disk or a disk image attached from a file or sparsebundle you own.",
    )
}

pub(super) fn backing_file(
    whole_name: &str,
    owner: Option<u32>,
) -> io::Result<Option<DiskImageBacking>> {
    let output = Command::new("/usr/bin/hdiutil")
        .args(["info", "-plist"])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    let list = Value::from_reader_xml(output.stdout.as_slice()).map_err(io::Error::other)?;
    image_backing(&list, whole_name, owner)
}

fn image_backing(
    list: &Value,
    whole_name: &str,
    owner: Option<u32>,
) -> io::Result<Option<DiskImageBacking>> {
    let images = list
        .as_dictionary()
        .and_then(|l| l.get("images"))
        .and_then(Value::as_array)
        .ok_or_else(unowned_image)?;
    let whole = format!("/dev/{whole_name}");
    let mut attachments = images
        .iter()
        .filter_map(Value::as_dictionary)
        .filter(|image| {
            image
                .get("system-entities")
                .and_then(Value::as_array)
                .is_some_and(|nodes| {
                    nodes
                        .iter()
                        .filter_map(Value::as_dictionary)
                        .any(|n| n.get("dev-entry").and_then(Value::as_string) == Some(&whole))
                })
        });
    let Some(image) = attachments.next() else {
        return if owner.is_some() {
            Err(unowned_image())
        } else {
            Ok(None)
        };
    };
    if attachments.next().is_some()
        || owner.is_some_and(|uid| {
            image.get("owner-uid").and_then(Value::as_unsigned_integer) != Some(u64::from(uid))
                || image.get("writeable").and_then(Value::as_boolean) != Some(true)
        })
    {
        return Err(unowned_image());
    }
    let path = image
        .get("image-path")
        .and_then(Value::as_string)
        .map(Path::new)
        .filter(|path| path.is_absolute());
    let backing = if let Some(path) = path {
        let metadata = fs::symlink_metadata(path)?;
        let is_sparsebundle =
            image.get("image-type").and_then(Value::as_string) == Some("sparse bundle disk image");
        if owner.is_some_and(|uid| metadata.uid() != uid) {
            return Err(unowned_image());
        }
        DiskImageBacking::from_backing_path(path, &metadata, is_sparsebundle)
    } else {
        None
    };
    if owner.is_some() && backing.is_none() {
        return Err(unowned_image());
    }
    Ok(backing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_and_internal_devices_are_rejected_during_selection() {
        let mut whole = Dictionary::new();
        whole.insert("Internal".into(), false.into());
        for (key, value) in [
            ("MountPoint", Value::String("/".into())),
            ("OSInternalMedia", true.into()),
            ("SystemImage", true.into()),
        ] {
            let mut target = Dictionary::new();
            target.insert(key.into(), value);
            assert!(
                check_host(&target, &whole, "disk31s1", "disk31")
                    .unwrap_err()
                    .to_string()
                    .contains("system disk")
            );
        }
        whole.insert("Internal".into(), true.into());
        assert!(check_host(&Dictionary::new(), &whole, "disk31s1", "disk31").is_err());
    }

    #[test]
    fn disk_images_must_be_writable_attachments_owned_by_the_file_owner() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let meta = file.as_file().metadata().unwrap();
        let uid = meta.uid();
        let attachment = |owner, device: &str, writable, path: &Path, image_type: &str| {
            let mut node = Dictionary::new();
            node.insert("dev-entry".into(), device.into());
            let mut image = Dictionary::new();
            image.insert(
                "system-entities".into(),
                Value::Array(vec![Value::Dictionary(node)]),
            );
            image.insert("owner-uid".into(), Value::Integer(u64::from(owner).into()));
            image.insert("image-path".into(), path.to_str().unwrap().into());
            image.insert("image-type".into(), image_type.into());
            image.insert("writeable".into(), Value::Boolean(writable));
            let mut list = Dictionary::new();
            list.insert(
                "images".into(),
                Value::Array(vec![Value::Dictionary(image)]),
            );
            Value::Dictionary(list)
        };
        let disk = "/dev/disk31";
        let other = uid.wrapping_add(1);
        assert_eq!(
            image_backing(
                &attachment(uid, disk, true, file.path(), "raw disk image"),
                "disk31",
                Some(uid)
            )
            .unwrap(),
            DiskImageBacking::from_backing_path(file.path(), &meta, false)
        );
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(
            image_backing(
                &attachment(uid, disk, true, directory.path(), "unknown directory"),
                "disk31",
                None
            )
            .unwrap(),
            None
        );
        assert_eq!(
            image_backing(
                &attachment(
                    uid,
                    disk,
                    true,
                    directory.path(),
                    "sparse bundle disk image"
                ),
                "disk31",
                Some(uid)
            )
            .unwrap(),
            DiskImageBacking::from_backing_path(
                directory.path(),
                &directory.path().metadata().unwrap(),
                true
            )
        );
        for (owner, node, writable, caller) in [
            (other, disk, true, uid),
            (other, disk, true, other),
            (uid, "/dev/disk32", true, uid),
            (uid, disk, false, uid),
        ] {
            assert!(
                image_backing(
                    &attachment(owner, node, writable, file.path(), "raw disk image"),
                    "disk31",
                    Some(caller)
                )
                .is_err()
            );
        }
    }
}
