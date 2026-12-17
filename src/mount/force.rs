use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

unsafe extern "C" {
    pub(super) fn funmount(fd: libc::c_int, flags: libc::c_int) -> libc::c_int;
    fn fsync_volume_np(fd: libc::c_int, flags: libc::c_int) -> libc::c_int;
}

fn path(chars: &[libc::c_char]) -> &Path {
    // statfs returns NUL-terminated mount and device names.
    Path::new(OsStr::from_bytes(
        unsafe { CStr::from_ptr(chars.as_ptr()) }.to_bytes(),
    ))
}

fn has_nested_mount(parent: &Path) -> io::Result<bool> {
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut mounts = Vec::<libc::statfs>::with_capacity(count as usize + 1);
    let bytes = (mounts.capacity() * size_of::<libc::statfs>())
        .try_into()
        .map_err(io::Error::other)?;
    let read = unsafe { libc::getfsstat(mounts.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    if read < 0 {
        return Err(io::Error::last_os_error());
    }
    if read as usize >= mounts.capacity() {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "The mount table changed during force eject.",
        ));
    }
    // getfsstat initialized exactly this many complete records.
    unsafe { mounts.set_len(read as usize) };
    Ok(mounts.iter().any(|entry| {
        let child = path(&entry.f_mntonname);
        child != parent && child.starts_with(parent)
    }))
}

pub(super) fn sync(directory: &File) -> io::Result<()> {
    const SYNC_VOLUME_WAIT: libc::c_int = 2;
    // Darwin returns the sync error number directly.
    match unsafe { fsync_volume_np(directory.as_raw_fd(), SYNC_VOLUME_WAIT) } {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

pub(super) fn unmount(
    directory: File,
    expected_device: Option<&Path>,
    flush: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let fd = directory.as_raw_fd();
    let mut stat = MaybeUninit::uninit();
    if unsafe { libc::fstatfs(fd, stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    if expected_device.is_some_and(|device| device != path(&stat.f_mntfromname)) {
        return Err(io::Error::other(
            "The filesystem device changed before force eject.",
        ));
    }
    if has_nested_mount(path(&stat.f_mntonname))? {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "Unmount the filesystem inside this volume before force eject.",
        ));
    }
    flush(&directory)?;
    // XNU mount_internal.h: MNT_LNOSUB prevents recursively forcing unrelated mounts.
    const MNT_LNOSUB: libc::c_int = 0x200;
    if unsafe { funmount(fd, libc::MNT_FORCE | MNT_LNOSUB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
