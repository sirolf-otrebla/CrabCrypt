use super::{PreparedFilesystem, Storage};
use crate::mount::hdiutil;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::ops::Range;
use std::os::unix::fs::FileExt;

/// newfs_hfs resolves its argument to a /dev/rdisk name; DiskImages owns that operation.
pub(super) struct HfsImage {
    directory: tempfile::TempDir,
    band_size: u64,
}

impl HfsImage {
    pub(super) fn format(len: u64, volume_name: &str) -> io::Result<PreparedFilesystem> {
        let directory = tempfile::tempdir()?;
        let bundle = directory.path().join("format.sparsebundle");
        let name = if len + 2 * super::super::GROUP_BYTES >= 10 << 20 {
            "Journaled HFS+"
        } else {
            "HFS+"
        };
        hdiutil([
            "create",
            "-sectors",
            &(len / 512).to_string(),
            "-layout",
            "NONE",
            "-type",
            "SPARSEBUNDLE",
            "-nospotlight",
            "-fs",
            name,
            "-volname",
            volume_name,
            bundle
                .to_str()
                .ok_or_else(|| io::Error::other("non-UTF-8 temporary image path"))?,
        ])?;
        let info = plist::Value::from_file(bundle.join("Info.plist")).map_err(io::Error::other)?;
        let integer = |name| info.as_dictionary()?.get(name)?.as_unsigned_integer();
        let band_size = integer("band-size")
            .filter(|size| *size != 0)
            .ok_or_else(|| io::Error::other("missing sparse disk-image band size"))?;
        if integer("size") != Some(len) {
            return Err(io::Error::other(
                "formatted disk image size differs from the encrypted volume",
            ));
        }
        let image = Self {
            directory,
            band_size,
        };
        let regions = image.allocated_regions(len)?;
        Ok(PreparedFilesystem {
            storage: Storage::Hfs(image),
            regions,
        })
    }

    pub(super) fn read_exact_at(&self, mut bytes: &mut [u8], mut offset: u64) -> io::Result<()> {
        while !bytes.is_empty() {
            let position = offset % self.band_size;
            let count = bytes.len().min((self.band_size - position) as usize);
            let (chunk, next) = bytes.split_at_mut(count);
            let path = self
                .directory
                .path()
                .join("format.sparsebundle/bands")
                .join(format!("{:x}", offset / self.band_size));
            chunk.fill(0);
            match File::open(path) {
                Ok(band) => {
                    let available = band
                        .metadata()?
                        .len()
                        .saturating_sub(position)
                        .min(count as u64) as usize;
                    if available > 0 {
                        band.read_exact_at(&mut chunk[..available], position)?;
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            bytes = next;
            offset += count as u64;
        }
        Ok(())
    }

    fn allocated_regions(&self, len: u64) -> io::Result<Vec<Range<u64>>> {
        // HFS+ allocation-file extents and bitmap bits are in big-endian order.
        let mut header = [0; 512];
        self.read_exact_at(&mut header, 1024)?;
        let be32 = |at| u64::from(u32::from_be_bytes(header[at..][..4].try_into().unwrap()));
        let block_size = be32(40);
        let blocks = be32(44);
        if &header[..2] != b"H+"
            || !block_size.is_power_of_two()
            || block_size < 512
            || blocks * block_size > len
        {
            return Err(io::Error::other("invalid HFS+ allocation geometry"));
        }
        let mut ranges: Vec<Range<u64>> = Vec::new();
        let mut index = 0;
        let mut buffer = [0; 8192];
        for at in (128..192).step_by(8) {
            let mut offset = be32(at) * block_size;
            let end = offset + be32(at + 4) * block_size;
            while offset < end && index < blocks {
                let count = (end - offset)
                    .min((blocks - index).div_ceil(8))
                    .min(buffer.len() as u64) as usize;
                self.read_exact_at(&mut buffer[..count], offset)?;
                for &byte in &buffer[..count] {
                    let mut used = byte;
                    while used != 0 {
                        let bit = u64::from(used.leading_zeros());
                        if index + bit < blocks {
                            let start = (index + bit) * block_size;
                            if let Some(last) = ranges.last_mut().filter(|r| r.end == start) {
                                last.end += block_size;
                            } else {
                                ranges.push(start..start + block_size);
                            }
                        }
                        used &= !(0x80 >> bit);
                    }
                    index += 8;
                }
                offset += count as u64;
            }
        }
        if index < blocks {
            return Err(io::Error::other(
                "incomplete allocation bitmap in empty HFS+ format image",
            ));
        }
        // The alternate volume header may sit past the last whole allocation block.
        let trailing = len - 1024;
        if let Some(last) = ranges.last_mut().filter(|r| r.end >= trailing) {
            last.end = len;
        } else {
            ranges.push(trailing..len);
        }
        Ok(ranges)
    }
}
