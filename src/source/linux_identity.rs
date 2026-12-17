use super::{Access, Source};
use std::fs::Metadata;
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxDeviceId {
    pub major: u32,
    pub minor: u32,
    pub diskseq: u64,
}

impl FromStr for LinuxDeviceId {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        let invalid = || io::Error::new(ErrorKind::InvalidInput, "Expected major:minor:diskseq.");
        let mut fields = value.split(':');
        let mut next = || fields.next().ok_or_else(invalid);
        let major = next()?.parse().map_err(|_| invalid())?;
        let minor = next()?.parse().map_err(|_| invalid())?;
        let diskseq = next()?.parse().map_err(|_| invalid())?;
        if fields.next().is_some() {
            return Err(invalid());
        }
        Ok(Self {
            major,
            minor,
            diskseq,
        })
    }
}

impl LinuxDeviceId {
    fn verify_node(self, metadata: &Metadata) -> io::Result<()> {
        let dev = metadata.rdev();
        if metadata.file_type().is_block_device()
            && libc::major(dev) == self.major
            && libc::minor(dev) == self.minor
        {
            Ok(())
        } else {
            Err(changed())
        }
    }
}

fn changed() -> io::Error {
    io::Error::new(ErrorKind::NotFound, "The selected disk device changed.")
}

impl Source {
    pub(crate) fn open_linux_device(
        path: &Path,
        access: Access,
        id: LinuxDeviceId,
    ) -> io::Result<Self> {
        Self::open_linux_mount_device(path, access, id, false)
    }

    pub(crate) fn open_linux_mount_device(
        path: &Path,
        access: Access,
        id: LinuxDeviceId,
        allow_fallback: bool,
    ) -> io::Result<Self> {
        id.verify_node(&path.metadata()?)?;
        let source = Self::open_mount_host(path, access, allow_fallback)?;
        if source.linux_device_id()? != id {
            return Err(changed());
        }
        Ok(source)
    }

    pub(crate) fn linux_device_id(&self) -> io::Result<LinuxDeviceId> {
        let meta = self.file.metadata()?;
        if !meta.file_type().is_block_device() {
            return Err(changed());
        }
        let mut seq = 0u64;
        if unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                linux_raw_sys::ioctl::BLKGETDISKSEQ.into(),
                &mut seq,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(LinuxDeviceId {
            major: libc::major(meta.rdev()),
            minor: libc::minor(meta.rdev()),
            diskseq: seq,
        })
    }
}
