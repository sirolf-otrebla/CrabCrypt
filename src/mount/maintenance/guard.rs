use crate::apple_media::{disk_from_bsd_name, disk_registry_id};
use dispatch2::{DispatchQoS, DispatchQueue, GlobalQueueIdentifier};
use objc2_core_foundation::{CFDictionary, CFRetained, CFString, CFStringBuiltInEncodings};
use objc2_disk_arbitration::{
    DADisk, DADiskEjectApprovalCallback, DADissenter, DASession, kDADiskDescriptionMediaBSDNameKey,
    kDAReturnBusy,
};
use std::ffi::{CStr, c_void};
use std::ptr::{self, NonNull};

pub(super) struct EjectGuard(CFRetained<DASession>);

// Disk Arbitration passes the opaque context unchanged. The generated binding
// requires an addressable context even for callbacks that use it only as an ID.
unsafe extern "C-unwind" {
    fn DARegisterDiskEjectApprovalCallback(
        session: &DASession,
        matches: Option<&CFDictionary>,
        callback: DADiskEjectApprovalCallback,
        context: *mut c_void,
    );
}

impl EjectGuard {
    pub(super) fn hold(image: &CStr, filesystem: &CStr) -> Option<Self> {
        let guard = Self(unsafe { DASession::new(None) }?);
        let queue = DispatchQueue::global_queue(GlobalQueueIdentifier::QualityOfService(
            DispatchQoS::UserInitiated,
        ));
        unsafe { guard.0.set_dispatch_queue(Some(&queue)) };
        guard.protect_whole_disk(image)?;
        if filesystem != image {
            guard.protect_whole_disk(filesystem)?;
        }
        Some(guard)
    }

    fn protect_whole_disk(&self, name: &CStr) -> Option<()> {
        let disk = disk_from_bsd_name(&self.0, name)?;
        let whole = unsafe { disk.whole_disk() }?;
        let registry_id = disk_registry_id(&whole)?;
        let bsd_name = NonNull::new(unsafe { whole.bsd_name() }.cast_mut())?;
        // Disk Arbitration owns the BSD name while the whole disk is retained.
        let name = unsafe {
            CFString::with_c_string(
                None,
                bsd_name.as_ptr(),
                CFStringBuiltInEncodings::EncodingUTF8.0,
            )
        }?;
        let matches =
            CFDictionary::from_slices(&[unsafe { kDADiskDescriptionMediaBSDNameKey }], &[&*name]);
        // The callback carries the ID by value so an in-flight eject never borrows the guard.
        unsafe {
            DARegisterDiskEjectApprovalCallback(
                &self.0,
                Some(matches.as_opaque()),
                Some(deny_eject),
                ptr::without_provenance_mut(registry_id as usize),
            );
        }
        Some(())
    }
}

impl Drop for EjectGuard {
    fn drop(&mut self) {
        unsafe { self.0.set_dispatch_queue(None) };
    }
}

unsafe extern "C-unwind" fn deny_eject(
    disk: NonNull<DADisk>,
    context: *mut c_void,
) -> *const DADissenter {
    if disk_registry_id(unsafe { disk.as_ref() }) != Some(context.addr() as u64) {
        return ptr::null();
    }
    let reason = CFString::from_static_str("CrabCrypt is checking or repairing the filesystem.");
    let dissenter = unsafe { DADissenter::new(None, kDAReturnBusy, Some(&reason)) };
    // Disk Arbitration releases the returned dissenter after delivering its result.
    CFRetained::into_raw(dissenter).as_ptr()
}
