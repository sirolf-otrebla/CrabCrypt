use super::{Access, Source, authorization::bsd_disk_name, creation_device};
use std::ffi::CString;
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::path::Path;

impl Source {
    pub(crate) fn system_partition(
        path: &Path,
        host: &crate::HostOptions,
        access: Access,
    ) -> io::Result<(Self, u64, [u8; 512])> {
        let require_partition = || {
            io::Error::new(
                ErrorKind::InvalidInput,
                "Select a partition on the inactive system-encrypted disk.",
            )
        };
        let name = bsd_disk_name(path).ok_or_else(require_partition)?;
        let (parent, _) = name["disk".len()..]
            .rsplit_once('s')
            .ok_or_else(require_partition)?;
        let partition_name = CString::new(name).unwrap();
        let id = host
            .device_id
            .unwrap_or_else(|| crate::apple_media::registry_id(&partition_name));
        let partition = Self::open_selected_device(path, access, id)?;
        let mut start = 0u64;
        // DKIOCGETBASE returns this open partition's byte offset in its whole disk.
        if unsafe { libc::ioctl(partition.file.as_raw_fd(), 0x4008_6449, &mut start) } == -1 {
            return Err(io::Error::last_os_error());
        }
        let whole_path = Path::new("/dev").join(format!("rdisk{parent}"));
        let drive = Self::open(&whole_path, Access::ReadOnly)?;
        let mut header = [0; 512];
        drive.read_exact_at(&mut header, crate::system_partition::BOOT_HEADER_OFFSET)?;
        creation_device::verify_identity(&partition_name, id)?;
        Ok((partition, start, header))
    }
}
