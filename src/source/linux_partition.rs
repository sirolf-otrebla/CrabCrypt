use super::{Access, Source};
use crate::system_partition::BOOT_HEADER_OFFSET;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

impl Source {
    pub(crate) fn system_partition(
        path: &Path,
        host: &crate::HostOptions,
        access: Access,
    ) -> io::Result<(Self, u64, [u8; 512])> {
        let partition = host.open_source(path, access)?;
        let metadata = partition.file.metadata()?;
        let require_partition = || {
            io::Error::new(
                ErrorKind::InvalidInput,
                "Select a partition on the inactive system-encrypted disk.",
            )
        };
        if !metadata.file_type().is_block_device() {
            return Err(require_partition());
        }
        let dev = metadata.rdev();
        let node = Path::new("/sys/dev/block")
            .join(format!("{}:{}", libc::major(dev), libc::minor(dev)))
            .canonicalize()?;
        if !node.join("partition").is_file() {
            return Err(require_partition());
        }
        // Linux exports partition starts in 512-byte sectors, including on 4Kn media.
        let start = fs::read_to_string(node.join("start"))?
            .trim()
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(512))
            .ok_or_else(require_partition)?;
        let whole = node.parent().ok_or_else(require_partition)?;
        let uevent = fs::read_to_string(whole.join("uevent"))?;
        let whole_name = uevent
            .lines()
            .find_map(|line| line.strip_prefix("DEVNAME="))
            .ok_or_else(require_partition)?;
        let drive = Self::open(&Path::new("/dev").join(whole_name), Access::ReadOnly)?;
        let dev = drive.file.metadata()?.rdev();
        if fs::read_to_string(whole.join("dev"))?.trim()
            != format!("{}:{}", libc::major(dev), libc::minor(dev))
        {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                "The parent disk changed.",
            ));
        }
        let mut header = [0; 512];
        drive.read_exact_at(&mut header, BOOT_HEADER_OFFSET)?;
        Ok((partition, start, header))
    }
}
