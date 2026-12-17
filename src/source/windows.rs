//! Regular file containers on Windows.
#[path = "resize.rs"]
mod resize;
#[path = "timestamps.rs"]
mod timestamps;

use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, Prefix};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, GENERIC_READ};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_SHARE_READ, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES,
    GetFileInformationByHandle, GetFileType,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    ReadOnly,
    ReadWrite,
}

pub(crate) struct Source {
    file: File,
    len: u64,
    saved_times: Option<std::fs::FileTimes>,
}

pub(crate) fn file_identity(file: &File) -> io::Result<(u64, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((u64::from(info.dwVolumeSerialNumber), index))
}

fn check_container_path(path: &Path) -> io::Result<()> {
    if let Some(Component::Prefix(prefix)) = path.components().next()
        && matches!(prefix.kind(), Prefix::DeviceNS(_) | Prefix::Verbatim(_))
    {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "Windows disk devices are not supported; choose a container file",
        ));
    }
    Ok(())
}

fn metadata_handle(path: &Path) -> io::Result<File> {
    check_container_path(path)?;
    // Metadata-only access can coexist with the exclusive data writer.
    File::options().access_mode(0).open(path)
}

pub(crate) fn path_identity(path: &Path) -> io::Result<(u64, u64)> {
    file_identity(&metadata_handle(path)?)
}

impl Source {
    pub(crate) fn open(path: &Path, access: Access) -> io::Result<Self> {
        check_container_path(path)?;
        let writable = access == Access::ReadWrite;
        let mut options = File::options();
        let file = if writable {
            options.read(true).write(true).share_mode(0).open(path)
        } else {
            options.share_mode(FILE_SHARE_READ);
            // Request timestamp restoration rights when the container ACL permits them.
            match options
                .access_mode(GENERIC_READ | FILE_WRITE_ATTRIBUTES)
                .open(path)
            {
                Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                    options.access_mode(GENERIC_READ).open(path)
                }
                result => result,
            }
        }
        .map_err(|error| {
            if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) {
                io::Error::new(
                    ErrorKind::ResourceBusy,
                    "the volume is in use; eject its other mount and try again",
                )
            } else {
                error
            }
        })?;
        let metadata = file.metadata()?;
        if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK || !metadata.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "expected a regular container file",
            ));
        }
        Ok(Self {
            file,
            len: metadata.len(),
            saved_times: None,
        })
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn file_identity(&self) -> io::Result<(u64, u64)> {
        file_identity(&self.file)
    }

    pub(crate) fn container_identity(&self) -> io::Result<Option<(u64, u64)>> {
        self.file_identity().map(Some)
    }

    pub(crate) fn read_exact_at(&self, mut out: &mut [u8], mut offset: u64) -> io::Result<()> {
        if out.len() as u64 > self.len.saturating_sub(offset) {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        while !out.is_empty() {
            let n = self.file.seek_read(out, offset)?;
            if n == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            offset += n as u64;
            out = &mut out[n..];
        }
        Ok(())
    }

    pub(crate) fn write_all_at(&self, mut data: &[u8], mut offset: u64) -> io::Result<()> {
        if offset > self.len || data.len() as u64 > self.len - offset {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "write crosses end of volume source",
            ));
        }
        while !data.is_empty() {
            let n = self.file.seek_write(data, offset)?;
            if n == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            data = &data[n..];
            offset += n as u64;
        }
        Ok(())
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_device_paths_are_rejected_before_open() {
        for path in [
            r"\\.\PhysicalDrive12345",
            r"\\?\GLOBALROOT\Device\Harddisk12345\Partition1",
        ] {
            let error = Source::open(Path::new(path), Access::ReadWrite)
                .err()
                .unwrap();
            assert_eq!(error.kind(), ErrorKind::Unsupported);
        }
    }
}
