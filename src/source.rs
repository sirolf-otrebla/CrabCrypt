use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, OpenOptionsExt};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::{
    ffi::{CStr, CString},
    path::PathBuf,
    sync::OnceLock,
    sync::atomic::{AtomicBool, Ordering},
};

mod resize;
mod timestamps;

#[cfg(target_os = "macos")]
mod authorization;
#[cfg(target_os = "macos")]
mod creation_device;
#[cfg(target_os = "macos")]
mod host_disks;
#[cfg(target_os = "macos")]
pub use host_disks::{HostDisk, disk_attachment, host_device_candidates, host_disks};
#[cfg(target_os = "macos")]
pub(crate) mod file_use;
#[cfg(target_os = "linux")]
mod linux_identity;
#[cfg(target_os = "linux")]
mod linux_partition;
#[cfg(target_os = "linux")]
pub use linux_identity::LinuxDeviceId;
#[cfg(target_os = "macos")]
mod system;
#[cfg(target_os = "macos")]
mod unmount_watch;
#[cfg(target_os = "macos")]
pub use authorization::DiskAccessError;
#[cfg(target_os = "macos")]
pub(crate) use authorization::bsd_disk_name;
#[cfg(target_os = "macos")]
pub(crate) use creation_device::NativeCreationDevice;
#[cfg(target_os = "macos")]
pub use creation_device::TextCreationDevice;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    ReadOnly,
    ReadWrite,
}

impl Access {
    fn flags(self) -> i32 {
        #[cfg(target_os = "macos")]
        let lock = match self {
            Self::ReadOnly => libc::O_SHLOCK,
            Self::ReadWrite => libc::O_EXLOCK,
        };
        #[cfg(target_os = "linux")]
        let lock = if self == Self::ReadWrite {
            libc::O_EXCL
        } else {
            0
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let lock = 0;
        libc::O_NONBLOCK | lock
    }
}

pub(crate) struct Source {
    file: File,
    len: u64,
    alignment: usize,
    saved_times: Option<std::fs::FileTimes>,
    pub(crate) read_only_fallback: bool,
    #[cfg(target_os = "macos")]
    device: Option<PinnedDevice>,
    #[cfg(target_os = "macos")]
    unmount_watch: OnceLock<unmount_watch::UnmountWatch>,
    #[cfg(target_os = "macos")]
    removed: AtomicBool,
    #[cfg(target_os = "macos")]
    _mount_claim: Option<File>,
}

#[cfg(target_os = "macos")]
struct PinnedDevice {
    path: PathBuf,
    name: CString,
    id: u64,
}

#[cfg(target_os = "macos")]
impl PinnedDevice {
    fn was_removed(&self) -> bool {
        let current = crate::apple_media::registry_id(&self.name);
        if current == 0 {
            std::fs::symlink_metadata(&self.path)
                .is_err_and(|error| error.kind() == ErrorKind::NotFound)
        } else {
            current != self.id
        }
    }
}

impl Source {
    #[cfg(target_os = "macos")]
    pub(crate) fn open_selected_device(
        path: &Path,
        access: Access,
        expected_registry_id: u64,
    ) -> io::Result<Self> {
        Self::open_selected_mount_device(path, access, expected_registry_id, false)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn open_selected_mount_device(
        path: &Path,
        access: Access,
        expected_registry_id: u64,
        allow_fallback: bool,
    ) -> io::Result<Self> {
        let name = authorization::bsd_disk_name(path).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidInput, "expected a selected disk device")
        })?;
        let name = CString::new(name).unwrap();
        creation_device::verify_identity(&name, expected_registry_id)?;
        Self::open_pinned(path, access, &name, expected_registry_id, allow_fallback)
    }

    #[cfg(target_os = "macos")]
    fn open_pinned(
        path: &Path,
        access: Access,
        name: &CStr,
        id: u64,
        allow_fallback: bool,
    ) -> io::Result<Self> {
        let selected = std::fs::symlink_metadata(path)?;
        if !selected.file_type().is_block_device() && !selected.file_type().is_char_device() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "expected a selected disk device",
            ));
        }
        let mut source = Self::open_file(path, access, allow_fallback, false)?;
        creation_device::verify_node(&selected, &source.file)?;
        creation_device::verify_identity(name, id)?;
        source.device = Some(PinnedDevice {
            path: path.to_owned(),
            name: name.to_owned(),
            id,
        });
        Ok(source)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn device_id(&self) -> Option<u64> {
        self.device.as_ref().map(|device| device.id)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn watch_host_unmount(&self) -> io::Result<()> {
        if self.alignment == 1 && self.unmount_watch.get().is_none() {
            let watch = unmount_watch::UnmountWatch::watch_file(&self.file)?;
            let _ = self.unmount_watch.set(watch);
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn observe_host_removal(&self) -> bool {
        if self.removed.load(Ordering::Acquire) {
            return true;
        }
        let removed = if let Some(device) = &self.device {
            device.was_removed()
        } else {
            self.unmount_watch
                .get()
                .is_some_and(unmount_watch::UnmountWatch::file_was_revoked)
        };
        if removed {
            self.removed.store(true, Ordering::Release);
        }
        removed
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn check_host_connection(&self) -> io::Result<()> {
        if self.removed.load(Ordering::Acquire) {
            let detail = if self.device.is_some() {
                "The encrypted source disk was disconnected."
            } else {
                "The encrypted container is no longer accessible from its host filesystem."
            };
            return Err(io::Error::new(ErrorKind::NotConnected, detail));
        }
        Ok(())
    }

    pub(crate) fn open(path: &Path, access: Access) -> io::Result<Self> {
        Self::open_mount_host(
            path,
            access,
            false,
            #[cfg(target_os = "macos")]
            false,
        )
    }

    pub(crate) fn open_mount_host(
        path: &Path,
        access: Access,
        allow_fallback: bool,
        #[cfg(target_os = "macos")] allow_shared_container: bool,
    ) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        let path = &path.canonicalize()?;
        #[cfg(target_os = "macos")]
        if let Some(name) = authorization::bsd_disk_name(path) {
            let name = CString::new(name).unwrap();
            let id = crate::apple_media::registry_id(&name);
            if id != 0 {
                return Self::open_pinned(path, access, &name, id, allow_fallback);
            }
        }
        Self::open_file(
            path,
            access,
            allow_fallback,
            #[cfg(target_os = "macos")]
            allow_shared_container,
        )
    }

    fn open_file(
        path: &Path,
        requested: Access,
        allow_fallback: bool,
        #[cfg(target_os = "macos")] allow_shared_container: bool,
    ) -> io::Result<Self> {
        let open = |access: Access| {
            let mut options = File::options();
            options
                .read(true)
                .write(access == Access::ReadWrite)
                .custom_flags(access.flags());
            let file = options.open(path);
            #[cfg(target_os = "macos")]
            let file = file
                .or_else(|error| {
                    if allow_shared_container
                        && error.raw_os_error() == Some(libc::EWOULDBLOCK)
                        && path.metadata()?.is_file()
                    {
                        let file = options.custom_flags(libc::O_NONBLOCK).open(path)?;
                        if file.metadata()?.is_file() {
                            return Ok(file);
                        }
                    }
                    Err(error)
                })
                .or_else(|error| authorization::open_if_denied(path, access, error))
                .and_then(|file| {
                    if access == Access::ReadWrite
                        && authorization::is_disk_path(path)
                        && authorization::is_read_only_media(&file)
                    {
                        Err(io::Error::from_raw_os_error(libc::EROFS))
                    } else {
                        Ok(file)
                    }
                });
            file
        };
        let (file, read_only_fallback) = match open(requested) {
            Err(error)
                if requested == Access::ReadWrite
                    && allow_fallback
                    && write_access_denied(&error) =>
            {
                (open(Access::ReadOnly), true)
            }
            result => (result, false),
        };
        #[cfg(not(target_os = "macos"))]
        let access = if read_only_fallback {
            Access::ReadOnly
        } else {
            requested
        };
        let file = file.map_err(|error| match error.raw_os_error() {
            Some(libc::EWOULDBLOCK) | Some(libc::EBUSY) => io::Error::new(
                ErrorKind::ResourceBusy,
                "the volume is in use; eject its other mount and try again",
            ),
            _ => error,
        })?;
        #[cfg(not(target_os = "macos"))]
        match access {
            Access::ReadOnly => file.try_lock_shared(),
            Access::ReadWrite => file.try_lock(),
        }
        .map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => io::Error::new(
                ErrorKind::ResourceBusy,
                "the volume is in use; eject its other mount and try again",
            ),
            std::fs::TryLockError::Error(error) => error,
        })?;
        let metadata = file.metadata()?;
        let kind = metadata.file_type();
        #[cfg(target_os = "linux")]
        if kind.is_block_device() && access == Access::ReadWrite {
            let mut read_only: libc::c_int = 0;
            if unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    linux_raw_sys::ioctl::BLKROGET.into(),
                    &mut read_only,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            if read_only != 0 {
                if allow_fallback {
                    drop(file);
                    let mut source = Self::open_file(path, Access::ReadOnly, false)?;
                    source.read_only_fallback = true;
                    return Ok(source);
                }
                return Err(io::Error::from_raw_os_error(libc::EROFS));
            }
        }
        let (len, alignment) = if kind.is_file() {
            (metadata.len(), 1)
        } else if kind.is_block_device() || kind.is_char_device() {
            disk_geometry(&file)?
        } else {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "expected a volume file or disk device",
            ));
        };
        Ok(Self {
            file,
            len,
            alignment,
            read_only_fallback,
            saved_times: None,
            #[cfg(target_os = "macos")]
            device: None,
            #[cfg(target_os = "macos")]
            unmount_watch: OnceLock::new(),
            #[cfg(target_os = "macos")]
            removed: AtomicBool::new(false),
            #[cfg(target_os = "macos")]
            _mount_claim: None,
        })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn check_mount_sector_size(&self, sector_size: u32) -> io::Result<()> {
        if self.alignment != 1 && self.alignment != sector_size as usize {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "The device uses {}-byte sectors and the VeraCrypt header declares {}-byte sectors.",
                    self.alignment, sector_size
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn file_identity(&self) -> io::Result<(u64, u64)> {
        self.container_identity()?.ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidInput, "expected a regular container file")
        })
    }

    pub(crate) fn container_identity(&self) -> io::Result<Option<(u64, u64)>> {
        use std::os::unix::fs::MetadataExt;
        Ok(self
            .container_metadata()?
            .map(|metadata| (metadata.dev(), metadata.ino())))
    }

    pub(crate) fn container_metadata(&self) -> io::Result<Option<std::fs::Metadata>> {
        let metadata = self.file.metadata()?;
        Ok(metadata.is_file().then_some(metadata))
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn keyfile_target(
        &self,
        uses_keyfiles: bool,
    ) -> io::Result<crate::keyfiles::Container> {
        if uses_keyfiles {
            crate::keyfiles::Container::descriptor(&self.file)
        } else {
            Ok(crate::keyfiles::Container::None)
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn keep_mount_claim(&mut self, claim: File) {
        self._mount_claim = Some(claim);
    }

    pub(crate) fn read_exact_at(&self, out: &mut [u8], offset: u64) -> io::Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        self.check_host_connection()?;
        if out.len() as u64 > self.len.saturating_sub(offset) {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "read crosses end of volume source",
            ));
        }

        let prefix = (offset % self.alignment as u64) as usize;
        if prefix == 0 && out.len().is_multiple_of(self.alignment) {
            return self.file.read_exact_at(out, offset);
        }

        // Raw disk nodes require whole logical blocks, including for a 512-byte header.
        let end = prefix + out.len();
        let mut blocks = vec![0; end.next_multiple_of(self.alignment)];
        self.file
            .read_exact_at(&mut blocks, offset - prefix as u64)?;
        out.copy_from_slice(&blocks[prefix..end]);
        Ok(())
    }

    pub(crate) fn write_all_at(&self, data: &[u8], offset: u64) -> io::Result<()> {
        if offset > self.len || data.len() as u64 > self.len - offset {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "write crosses end of volume source",
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        self.check_host_connection()?;
        let prefix = (offset % self.alignment as u64) as usize;
        if prefix == 0 && data.len().is_multiple_of(self.alignment) {
            return self.file.write_all_at(data, offset);
        }

        let end = prefix + data.len();
        let mut blocks = vec![0; end.next_multiple_of(self.alignment)];
        let start = offset - prefix as u64;
        self.file.read_exact_at(&mut blocks, start)?;
        blocks[prefix..end].copy_from_slice(data);
        self.file.write_all_at(&blocks, start)
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            self.check_host_connection()?;
            sync_target(&self.file, self.alignment == 1)
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.file.sync_all()
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn sync_target(file: &File, regular_file: bool) -> io::Result<()> {
    if regular_file {
        return file.sync_all();
    }
    // Raw devices use DKIOCSYNCHRONIZECACHE after fsync; F_FULLFSYNC applies to filesystems.
    const DKIOCSYNCHRONIZECACHE: libc::c_ulong = 0x2000_6416;
    let fd = file.as_raw_fd();
    if unsafe { libc::fsync(fd) } < 0 || unsafe { libc::ioctl(fd, DKIOCSYNCHRONIZECACHE) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn disk_geometry(file: &File) -> io::Result<(u64, usize)> {
    // Darwin <sys/disk.h>: _IOR('d', 24, uint32_t), _IOR('d', 25, uint64_t).
    const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
    const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;
    let mut block_size: u32 = 0;
    let mut block_count: u64 = 0;
    // Both requests only write their indicated integer type through a live pointer.
    unsafe {
        if libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKSIZE, &mut block_size) == -1
            || libc::ioctl(file.as_raw_fd(), DKIOCGETBLOCKCOUNT, &mut block_count) == -1
        {
            return Err(io::Error::last_os_error());
        }
    }
    if block_size == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "disk reports zero block size",
        ));
    }
    let len = block_count
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "disk size exceeds u64"))?;
    Ok((len, block_size as usize))
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
pub(crate) fn disk_geometry(file: &File) -> io::Result<(u64, usize)> {
    unsafe extern "C" {
        fn crabcrypt_bsd_disk_geometry(
            fd: libc::c_int,
            bytes: *mut u64,
            sector: *mut u32,
        ) -> libc::c_int;
    }
    let (mut bytes, mut sector) = (0, 0);
    if unsafe { crabcrypt_bsd_disk_geometry(file.as_raw_fd(), &mut bytes, &mut sector) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if sector == 0 || bytes == 0 || !bytes.is_multiple_of(u64::from(sector)) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "disk reports invalid geometry",
        ));
    }
    Ok((bytes, sector as usize))
}

#[cfg(target_os = "linux")]
pub(crate) fn disk_geometry(file: &File) -> io::Result<(u64, usize)> {
    let mut sector: libc::c_int = 0;
    let mut bytes: u64 = 0;
    let fd = file.as_raw_fd();
    if unsafe { libc::ioctl(fd, linux_raw_sys::ioctl::BLKSSZGET.into(), &mut sector) } == -1
        || unsafe { libc::ioctl(fd, linux_raw_sys::ioctl::BLKGETSIZE64.into(), &mut bytes) } == -1
    {
        return Err(io::Error::last_os_error());
    }
    if sector <= 0 || !bytes.is_multiple_of(sector as u64) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "disk reports invalid geometry",
        ));
    }
    Ok((bytes, sector as usize))
}

fn write_access_denied(error: &io::Error) -> bool {
    #[cfg(target_os = "macos")]
    if matches!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<DiskAccessError>()),
        Some(DiskAccessError::Restricted(_))
    ) {
        return true;
    }
    matches!(
        error.raw_os_error(),
        Some(libc::EROFS | libc::EACCES | libc::EPERM)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "writes only to a private 4 KiB-sector disk image attached with DiskImages"]
    fn registry_pinned_4k_disk_writes_preserve_other_sectors_and_headers() {
        use crate::{OpenOptions, Prf, Volume, mount};
        use std::ffi::CString;
        use std::sync::Barrier;

        struct Attachment(String);
        impl Drop for Attachment {
            fn drop(&mut self) {
                if let Err(error) = mount::detach_owned(&self.0) {
                    eprintln!("Could not eject disposable image {}: {error}", self.0);
                    assert!(std::thread::panicking(), "test image remained attached");
                }
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let image = directory.path().canonicalize().unwrap().join("copy.hc");
        let pristine = std::fs::read("tests/fixtures/test.sha512.hc").unwrap();
        std::fs::write(&image, &pristine).unwrap();
        mount::hdiutil([
            "attach",
            "-nomount",
            "-readwrite",
            "-nobrowse",
            "-blocksize",
            "4096",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            image.to_str().unwrap(),
        ])
        .unwrap();
        let attachment = Attachment(image.to_str().unwrap().to_owned());
        let owned = || mount::find_image(&attachment.0).unwrap().unwrap().device;
        let node = owned();
        let name = node.file_name().unwrap().to_str().unwrap();
        let id = crate::apple_media::registry_id(&CString::new(name).unwrap());
        assert_ne!(id, 0);
        assert_eq!(owned(), node);
        let raw = node.with_file_name(format!("r{name}"));
        // Exercise only the caller-owned disk, without requesting administrator credentials.
        drop(
            File::options()
                .read(true)
                .write(true)
                .custom_flags(Access::ReadWrite.flags())
                .open(&raw)
                .unwrap(),
        );
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let open = |id| Volume::open_writable_device(&raw, b"test", &options, id);
        assert_eq!(open(0).err().unwrap().kind(), ErrorKind::NotFound);
        let volume = open(id).unwrap();
        let mut original = vec![0; volume.len() as usize];
        volume.read_at(0, &mut original).unwrap();
        let barrier = Barrier::new(8);
        std::thread::scope(|scope| {
            for unit in 0..8 {
                let (volume, barrier) = (&volume, &barrier);
                scope.spawn(move || {
                    for round in 1..=10 {
                        barrier.wait();
                        volume
                            .write_at(8193 + unit * 512, &[round + unit as u8])
                            .unwrap();
                    }
                });
            }
        });
        volume.sync().unwrap();
        drop(volume);
        drop(attachment);
        for unit in 0..8 {
            original[8193 + unit * 512] = 10 + unit as u8;
        }
        let reopened = Volume::open(&image, b"test", &options).unwrap();
        let mut bytes = vec![0; original.len()];
        reopened.read_at(0, &mut bytes).unwrap();
        assert!(bytes == original);
        let encrypted = std::fs::read(image).unwrap();
        let block = 128 * 1024 + 8192;
        assert!(encrypted[..block] == pristine[..block]);
        assert!(encrypted[block + 4096..] == pristine[block + 4096..]);
    }

    #[test]
    fn four_k_blocks_serve_headers_and_crossing_reads() {
        let bytes: Vec<u8> = (0..3 * 4096).map(|i| (i % 251) as u8).collect();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&bytes).unwrap();
        let source = Source {
            file,
            len: bytes.len() as u64,
            alignment: 4096,
            saved_times: None,
            read_only_fallback: false,
            #[cfg(target_os = "macos")]
            device: None,
            #[cfg(target_os = "macos")]
            unmount_watch: OnceLock::new(),
            #[cfg(target_os = "macos")]
            removed: AtomicBool::new(false),
            #[cfg(target_os = "macos")]
            _mount_claim: None,
        };
        for (offset, len) in [(0, 512), (4090, 16), (4096, 4096), (8190, 4098), (12287, 1)] {
            let mut out = vec![0; len];
            source.read_exact_at(&mut out, offset as u64).unwrap();
            assert_eq!(out, bytes[offset..offset + len]);
        }

        let mut expected = bytes;
        for (offset, len) in [(512, 512), (3584, 1024), (4096, 4096), (11776, 512)] {
            let ciphertext = vec![0x59; len];
            source.write_all_at(&ciphertext, offset as u64).unwrap();
            expected[offset..offset + len].copy_from_slice(&ciphertext);
        }
        let mut actual = vec![0; expected.len()];
        source.read_exact_at(&mut actual, 0).unwrap();
        assert!(actual == expected);

        #[cfg(target_os = "macos")]
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("test-disk");
            std::fs::File::create(&path).unwrap();
            let mut source = source;
            source.device = Some(PinnedDevice {
                path: path.clone(),
                name: CString::new("test-no-matching-disk").unwrap(),
                id: 1,
            });
            assert!(!source.observe_host_removal());
            std::fs::remove_file(&path).unwrap();
            assert!(source.observe_host_removal());
            std::fs::File::create(path).unwrap();
            assert!(source.observe_host_removal());
            assert_eq!(
                source.read_exact_at(&mut actual, 0).unwrap_err().kind(),
                ErrorKind::NotConnected
            );
            assert_eq!(
                source.write_all_at(&expected, 0).unwrap_err().kind(),
                ErrorKind::NotConnected
            );
            assert_eq!(source.sync().unwrap_err().kind(), ErrorKind::NotConnected);
        }
    }

    #[test]
    fn regular_file_preserves_byte_length_and_eof() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"container").unwrap();
        let source = Source::open(file.path(), Access::ReadOnly).unwrap();
        assert_eq!(source.len(), 9);
        let mut out = [0; 3];
        source.read_exact_at(&mut out, 6).unwrap();
        assert_eq!(&out, b"ner");
        assert_eq!(
            source.read_exact_at(&mut out, 7).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        source.read_exact_at(&mut [], 9).unwrap();
    }
}
