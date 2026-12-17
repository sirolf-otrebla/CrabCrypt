use super::authorization::{is_disk_path, open_with_authorization, request_creation_access};
use super::disk_geometry;
use crate::apple_media::{
    apfs_container_for_store, disk_changed as changed, diskutil_plist, registry_id,
};
use crate::keyfiles::{Container, DiskImageBacking};
use plist::{Dictionary, Value};
use security_framework::authorization::Authorization;
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

mod apfs;
mod text;
pub use text::TextCreationDevice;

struct DeviceInfo {
    description: Dictionary,
    whole: bool,
    backing: Option<DiskImageBacking>,
}

pub(crate) struct NativeCreationDevice<'a> {
    path: &'a Path,
    name: CString,
    registry_id: u64,
    info: DeviceInfo,
}

impl<'a> NativeCreationDevice<'a> {
    pub(crate) fn select_device(path: &'a Path, registry_id: u64) -> io::Result<Self> {
        let name = path
            .to_str()
            .and_then(|s| s.strip_prefix("/dev/"))
            .filter(|s| s.starts_with("disk") && is_disk_path(path))
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "Choose an external disk or partition in CrabCrypt.",
                )
            })?;
        let bsd_name = CString::new(name).unwrap();
        verify_identity(&bsd_name, registry_id)?;
        let info = inspect_device(name, false)?;
        verify_identity(&bsd_name, registry_id)?;
        Ok(Self {
            path,
            name: bsd_name,
            registry_id,
            info,
        })
    }

    pub(crate) fn keyfile_target(&self) -> io::Result<Container> {
        Container::disk_with_backing(self.path, self.info.backing.clone())
    }

    pub(crate) fn keyfile_target_for_device(path: &Path) -> io::Result<Container> {
        let name = crate::source::bsd_disk_name(path).ok_or_else(changed)?;
        let whole_name = name[4..].find('s').map_or(name, |index| &name[..4 + index]);
        let whole = disk_info(whole_name)?;
        let backing = if whole.get("BusProtocol").and_then(Value::as_string) == Some("Disk Image") {
            text::backing_file(whole_name, None)?
        } else {
            None
        };
        Container::disk_with_backing(path, backing)
    }

    pub(crate) fn open_device(self) -> io::Result<(File, u64, u32)> {
        let info = if let Some(backing) = &self.info.backing {
            verify_identity(&self.name, self.registry_id)?;
            let current = inspect_device(self.name.to_str().unwrap(), false)?;
            if current.backing.as_ref() != Some(backing) {
                return Err(changed());
            }
            current
        } else {
            self.info
        };
        open_verified_device(self.path, &self.name, self.registry_id, info)
    }
}

fn inspect_device(name: &str, text_selection: bool) -> io::Result<DeviceInfo> {
    let info = disk_info(name)?;
    let whole_name = format!("disk{}", name["disk".len()..].split('s').next().unwrap());
    let is_whole = name == whole_name;
    let parent_info = if is_whole {
        None
    } else {
        Some(disk_info(&whole_name)?)
    };
    let whole = parent_info.as_ref().unwrap_or(&info);
    let is_virtual = whole.get("VirtualOrPhysical").and_then(Value::as_string) == Some("Virtual");
    let backing = if text_selection || is_virtual {
        text::check_host(&info, whole, name, &whole_name)?
    } else {
        None
    };
    check_target(&info, whole, name, &whole_name, backing.is_some())?;
    Ok(DeviceInfo {
        description: info,
        whole: is_whole,
        backing,
    })
}

fn open_verified_device(
    path: &Path,
    bsd_name: &CStr,
    expected_registry_id: u64,
    device: DeviceInfo,
) -> io::Result<(File, u64, u32)> {
    verify_identity(bsd_name, expected_registry_id)?;
    let name = bsd_name.to_str().unwrap();
    let DeviceInfo {
        description: info,
        whole: is_whole,
        ..
    } = device;

    let raw = Path::new("/dev").join(format!("r{name}"));
    let selected = fs::symlink_metadata(&raw)?;
    if !selected.file_type().is_char_device() {
        return Err(changed());
    }
    let mut grant = None;
    if is_whole
        || info.contains_key("APFSContainerReference")
        || info
            .get("MountPoint")
            .and_then(Value::as_string)
            .is_some_and(|s| !s.is_empty())
    {
        let pin = open_device(&raw, false, &mut grant)?;
        verify_node(&selected, &pin)?;
        verify_identity(bsd_name, expected_registry_id)?;
        if is_whole {
            apfs::check_child_stores(name)?;
        }
        let container = apfs_container_for_store(&info, name)?;
        verify_identity(bsd_name, expected_registry_id)?;
        // Keep the target pinned until diskutil finishes resolving and unmounting this BSD name.
        if let Some(container) = container {
            unmount(Path::new(container), true)?;
        } else {
            unmount(path, is_whole)?;
        }
        drop(pin);
    }
    verify_identity(bsd_name, expected_registry_id)?;
    let file = open_device(&raw, true, &mut grant)?;
    verify_node(&selected, &file)?;
    verify_identity(bsd_name, expected_registry_id)?;
    let (len, sector_size) = disk_geometry(&file)?;
    Ok((file, len, sector_size as u32))
}

fn unmount(path: &Path, whole: bool) -> io::Result<()> {
    let operation = if whole { "unmountDisk" } else { "unmount" };
    let output = Command::new("/usr/sbin/diskutil")
        .arg(operation)
        .arg(path)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let message = if output.stderr.is_empty() {
        &output.stdout
    } else {
        &output.stderr
    };
    Err(io::Error::other(format!(
        "Could not unmount {}. Close files on this disk and try again. {}",
        path.display(),
        String::from_utf8_lossy(message).trim()
    )))
}

pub(super) fn verify_node(selected: &fs::Metadata, file: &File) -> io::Result<()> {
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino(), opened.rdev())
        == (selected.dev(), selected.ino(), selected.rdev())
    {
        Ok(())
    } else {
        Err(changed())
    }
}

fn disk_info(name: &str) -> io::Result<Dictionary> {
    diskutil_plist(&["info", "-plist", name])
}

fn check_target(
    info: &Dictionary,
    whole: &Dictionary,
    name: &str,
    whole_name: &str,
    owned_image: bool,
) -> io::Result<()> {
    if info.get("DeviceIdentifier").and_then(Value::as_string) != Some(name)
        || whole.get("DeviceIdentifier").and_then(Value::as_string) != Some(whole_name)
        || whole.get("WholeDisk").and_then(Value::as_boolean) != Some(true)
        || (name != whole_name
            && info.get("ParentWholeDisk").and_then(Value::as_string) != Some(whole_name))
    {
        return Err(changed());
    }
    if whole.get("Internal").and_then(Value::as_boolean) != Some(false)
        || (!owned_image
            && whole.get("VirtualOrPhysical").and_then(Value::as_string) != Some("Physical"))
        || info.get("WritableMedia").and_then(Value::as_boolean) != Some(true)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Creation requires a writable external disk, partition, or owned disk image.",
        ));
    }
    Ok(())
}

pub(super) fn verify_identity(bsd_name: &CStr, expected: u64) -> io::Result<()> {
    let actual = registry_id(bsd_name);
    if actual == 0 || actual != expected {
        Err(changed())
    } else {
        Ok(())
    }
}

fn open_device(
    path: &Path,
    exclusive_writer: bool,
    grant: &mut Option<Authorization>,
) -> io::Result<File> {
    // IOMediaBSDClient maps O_EXLOCK at open time to an exclusive lock on the underlying media.
    let flags = libc::O_NONBLOCK | if exclusive_writer { libc::O_EXLOCK } else { 0 };
    let result = match File::options()
        .read(true)
        .write(exclusive_writer)
        .custom_flags(flags | libc::O_NOFOLLOW)
        .open(path)
    {
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            if grant.is_none() {
                *grant = Some(request_creation_access(path, !exclusive_writer)?);
            }
            let mode = if exclusive_writer {
                libc::O_RDWR
            } else {
                libc::O_RDONLY
            };
            open_with_authorization(path, grant.as_ref().unwrap(), mode | flags)
        }
        result => result,
    };
    result.map_err(|error| creation_open_error(path, error))
}

fn creation_open_error(path: &Path, error: io::Error) -> io::Error {
    let help = match error.raw_os_error() {
        Some(libc::EBUSY) | Some(libc::EWOULDBLOCK) => {
            "Close files and unmount any volumes using the selected device, then try again."
        }
        Some(libc::EPERM) => "Check CrabCrypt’s removable storage access in macOS System Settings.",
        _ => return error,
    };
    io::Error::new(
        error.kind(),
        format!("Could not open {}: {error}. {help}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    #[test]
    fn creation_rejects_ineligible_volumes_before_unmounting() {
        let mut whole = Dictionary::new();
        whole.insert("DeviceIdentifier".into(), "disk123".into());
        whole.insert("WholeDisk".into(), true.into());
        whole.insert("Internal".into(), false.into());
        whole.insert("VirtualOrPhysical".into(), "Physical".into());
        whole.insert("WritableMedia".into(), true.into());
        let mut slice = Dictionary::new();
        slice.insert("DeviceIdentifier".into(), "disk123s1".into());
        slice.insert("ParentWholeDisk".into(), "disk123".into());
        slice.insert("WritableMedia".into(), true.into());
        check_target(&whole, &whole, "disk123", "disk123", false).unwrap();
        check_target(&slice, &whole, "disk123s1", "disk123", false).unwrap();
        for (key, value) in [
            ("Internal", true.into()),
            ("VirtualOrPhysical", "Virtual".into()),
            ("WholeDisk", false.into()),
        ] {
            let mut ineligible = whole.clone();
            ineligible.insert(key.into(), value);
            assert!(check_target(&slice, &ineligible, "disk123s1", "disk123", false).is_err());
        }
        slice.remove("ParentWholeDisk");
        assert!(check_target(&slice, &whole, "disk123s1", "disk123", false).is_err());
        whole.insert("WritableMedia".into(), false.into());
        assert!(check_target(&whole, &whole, "disk123", "disk123", false).is_err());
    }

    #[test]
    fn exclusive_open_never_truncates_existing_data() {
        let fixture = tempfile::NamedTempFile::new().unwrap();
        fixture.as_file().write_all_at(b"keep", 0).unwrap();
        let file = open_device(fixture.path(), true, &mut None).unwrap();
        let mut bytes = [0; 4];
        file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes, b"keep");
        assert!(open_device(fixture.path(), true, &mut None).is_err());
    }

    #[test]
    fn disk_busy_and_privacy_errors_preserve_the_system_error() {
        let path = Path::new("/dev/rdisk42s1");
        for (errno, guidance) in [(libc::EBUSY, "unmount"), (libc::EPERM, "removable storage")] {
            let original = io::Error::from_raw_os_error(errno);
            let diagnostic = original.to_string();
            let error = creation_open_error(path, original);
            assert!(error.to_string().contains(&diagnostic));
            assert!(error.to_string().contains(guidance));
        }
    }
}
