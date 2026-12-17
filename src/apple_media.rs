use objc2_core_foundation::{CFRetained, CFString, CFType, CFUUID};
use objc2_disk_arbitration::{DADisk, DASession, kDADiskDescriptionMediaUUIDKey};
use objc2_io_kit::{
    IOBSDNameMatching, IOObjectRelease, IORegistryEntryGetRegistryEntryID,
    IOServiceGetMatchingService, io_service_t, kIOMainPortDefault,
};
use plist::{Dictionary, Value};
use std::ffi::{CStr, CString};
use std::io::{self, ErrorKind};
use std::path::Path;
use std::process::Command;
use std::ptr::NonNull;

mod apfs;
pub(crate) use apfs::container_for_store as apfs_container_for_store;

#[link(name = "DiskArbitration", kind = "framework")]
unsafe extern "C-unwind" {
    // Disk Arbitration returns an owned IOKit service port, not a Core Foundation object.
    fn DADiskCopyIOMedia(disk: &DADisk) -> io_service_t;
}

fn registry_id_of_owned_service(service: io_service_t) -> Option<u64> {
    if service == 0 {
        return None;
    }
    let mut id = 0;
    let status = unsafe { IORegistryEntryGetRegistryEntryID(service, &mut id) };
    IOObjectRelease(service);
    (status == libc::KERN_SUCCESS && id != 0).then_some(id)
}

pub(crate) fn registry_id(bsd_name: &CStr) -> u64 {
    let port = unsafe { kIOMainPortDefault };
    let Some(matching) = (unsafe { IOBSDNameMatching(port, 0, bsd_name.as_ptr()) }) else {
        return 0;
    };
    // CFMutableDictionary is a CFDictionary. IOKit consumes this retained reference.
    let matching = unsafe { CFRetained::cast_unchecked(matching) };
    let service = unsafe { IOServiceGetMatchingService(port, Some(matching)) };
    registry_id_of_owned_service(service).unwrap_or(0)
}

pub(crate) fn disk_from_bsd_name(session: &DASession, name: &CStr) -> Option<CFRetained<DADisk>> {
    unsafe { DADisk::from_bsd_name(None, session, NonNull::from(name).cast()) }
}

pub(crate) fn disk_registry_id(disk: &DADisk) -> Option<u64> {
    registry_id_of_owned_service(unsafe { DADiskCopyIOMedia(disk) })
}

/// Returns the Disk Arbitration media UUID for the selected IOMedia attachment.
pub fn media_uuid(path: &Path, expected_registry_id: u64) -> Option<String> {
    let name = CString::new(crate::source::bsd_disk_name(path)?).ok()?;
    let session = unsafe { DASession::new(None) }?;
    let disk = disk_from_bsd_name(&session, &name)?;
    if disk_registry_id(&disk)? != expected_registry_id {
        return None;
    }
    let description = unsafe { disk.description() }?;
    // Disk Arbitration fetches the description by BSD name, which can be reused after eject.
    if disk_registry_id(&disk)? != expected_registry_id {
        return None;
    }
    // DADiskCopyDescription uses CFString keys and CFType values. This key is optional.
    let fields = unsafe { description.cast_unchecked::<CFString, CFType>() };
    let uuid = fields
        .get(unsafe { kDADiskDescriptionMediaUUIDKey })?
        .downcast::<CFUUID>()
        .ok()?;
    Some(CFUUID::new_string(None, Some(&uuid))?.to_string())
}

pub(crate) fn diskutil_plist(args: &[&str]) -> io::Result<Dictionary> {
    let output = Command::new("/usr/sbin/diskutil").args(args).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "macOS could not inspect the selected disk: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Value::from_reader_xml(output.stdout.as_slice())
        .map_err(io::Error::other)?
        .into_dictionary()
        .ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidData,
                "Invalid disk information from macOS",
            )
        })
}

pub(crate) fn disk_changed() -> io::Error {
    io::Error::new(
        ErrorKind::NotFound,
        "The selected disk disconnected or changed. Choose it again.",
    )
}
