mod fat;
mod hfs;
use super::{CreationOptions, IMAGE_SECTOR_SIZE};
use crate::mount::{detach_owned, find_image, hdiutil};
use crate::source::sync_target;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::process::Command;
use std::{fmt, str::FromStr};

const DEFAULT_VOLUME_NAME: &str = "CrabCrypt";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeFilesystem {
    Automatic,
    Fat,
    Exfat,
    HfsPlus,
    Apfs,
    None,
}

impl FromStr for VolumeFilesystem {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Automatic),
            "fat" => Ok(Self::Fat),
            "exfat" => Ok(Self::Exfat),
            "hfs+" | "hfs" | "mac os extended" => Ok(Self::HfsPlus),
            "apfs" => Ok(Self::Apfs),
            "none" => Ok(Self::None),
            _ => Err("choose auto, fat, exfat, hfs+, apfs or none".into()),
        }
    }
}

impl fmt::Display for VolumeFilesystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Automatic => "automatic",
            Self::Fat => "FAT",
            Self::Exfat => "exFAT",
            Self::HfsPlus => "HFS+",
            Self::Apfs => "APFS",
            Self::None => "unformatted",
        })
    }
}

enum Storage {
    Raw(File),
    Hfs(hfs::HfsImage),
    Empty,
}

pub(crate) struct PreparedFilesystem {
    storage: Storage,
    regions: Vec<Range<u64>>,
}

impl PreparedFilesystem {
    pub(crate) fn regions(&self) -> &[Range<u64>] {
        &self.regions
    }

    pub(crate) fn read_exact_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<()> {
        match &self.storage {
            Storage::Raw(file) => file.read_exact_at(bytes, offset),
            Storage::Hfs(image) => image.read_exact_at(bytes, offset),
            Storage::Empty => Err(io::Error::new(ErrorKind::UnexpectedEof, "no filesystem")),
        }
    }
}

pub(crate) fn prepare_filesystem(
    len: u64,
    options: &CreationOptions,
) -> io::Result<PreparedFilesystem> {
    use VolumeFilesystem::*;
    let fs = match options.filesystem {
        Automatic if len <= u64::from(u32::MAX) * u64::from(IMAGE_SECTOR_SIZE) => Fat,
        Automatic => HfsPlus,
        fs => fs,
    };
    let volume_name = options
        .volume_name
        .as_deref()
        .unwrap_or(DEFAULT_VOLUME_NAME);
    let sector = IMAGE_SECTOR_SIZE;
    if let Some(bytes) = options.cluster_size {
        let max = match fs {
            Fat => 128 * sector,
            Exfat => 32 * 1024 * 1024,
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "Choose a cluster size only for FAT or exFAT.",
                ));
            }
        };
        if !(sector..=max).contains(&bytes) || !bytes.is_power_of_two() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "{fs} cluster size must be a power of two between {sector} and {max} bytes."
                ),
            ));
        }
    }
    match fs {
        Automatic => unreachable!(),
        Fat => {
            if !(9 * 4096..=(u32::MAX as u64) * u64::from(sector)).contains(&len) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "Volume size is outside the FAT sector range.",
                ));
            }
            let file = tempfile::tempfile()?;
            file.set_len(len)?;
            // VeraCrypt uses single-sector clusters for payloads up to and including 1 MiB.
            let cluster = if len <= 1 << 20 {
                sector
            } else {
                options
                    .cluster_size
                    .unwrap_or_else(|| default_fat_cluster_size(len))
            };
            fat::Geometry::format_filesystem(&file, len, cluster, volume_name)?;
            let regions = fat_regions(&file, len)?;
            Ok(PreparedFilesystem {
                storage: Storage::Raw(file),
                regions,
            })
        }
        Exfat => {
            let file = native_template(len, fs, options.cluster_size, volume_name)?;
            let regions = allocated_regions(&file, len)?;
            Ok(PreparedFilesystem {
                storage: Storage::Raw(file),
                regions,
            })
        }
        HfsPlus => hfs::HfsImage::format(len, volume_name),
        Apfs => {
            let file = native_template(len, fs, Option::None, volume_name)?;
            let regions = sparse_extents(&file, len)?;
            Ok(PreparedFilesystem {
                storage: Storage::Raw(file),
                regions,
            })
        }
        VolumeFilesystem::None => Ok(PreparedFilesystem {
            storage: Storage::Empty,
            regions: Vec::new(),
        }),
    }
}

fn default_fat_cluster_size(len: u64) -> u32 {
    // VeraCrypt selects the allocation unit from volume size and caps it at 128 sectors.
    match len {
        n if n < 256 << 20 => 1024,
        n if n < 512 << 20 => 2048,
        n if n < 16 << 30 => 4096,
        n if n < 32 << 30 => 8192,
        n if n < 64 << 30 => 16_384,
        n if n < 128 << 30 => 32_768,
        _ => 65_536,
    }
}

fn fat_regions(file: &File, len: u64) -> io::Result<Vec<Range<u64>>> {
    let mut boot = [0; 512];
    file.read_exact_at(&mut boot, 0)?;
    let word = |offset| u16::from_le_bytes([boot[offset], boot[offset + 1]]) as u64;
    let sector = word(11);
    let reserved = word(14);
    let root_entries = word(17);
    let tables = u64::from(boot[16]);
    let fat32 = word(22) == 0;
    let table_sectors = if fat32 {
        u64::from(le32(&boot, 36))
    } else {
        word(22)
    };
    if sector != u64::from(IMAGE_SECTOR_SIZE)
        || boot[510..] != [0x55, 0xaa]
        || tables == 0
        || !boot[13].is_power_of_two()
    {
        return Err(io::Error::other(
            "invalid FAT boot sector in the empty format image",
        ));
    }
    let total_sectors = if word(19) != 0 {
        word(19)
    } else {
        u64::from(le32(&boot, 32))
    };
    if total_sectors * sector != len {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "The chosen FAT cluster size cannot address this entire volume. Select a larger cluster size or another filesystem.",
        ));
    }
    let heap = sector * (reserved + tables * table_sectors + (root_entries * 32).div_ceil(sector));
    let mut regions: Vec<_> = std::iter::once(0..heap).collect();
    if fat32 {
        let cluster_size = sector * u64::from(boot[13]);
        let index = le32(&boot, 44)
            .checked_sub(2)
            .ok_or_else(|| io::Error::other("invalid FAT root cluster"))?;
        let root = heap + u64::from(index) * cluster_size;
        regions.push(root..root + cluster_size);
    }
    if regions.last().unwrap().end > len {
        return Err(io::Error::other(
            "FAT allocation table extends past the format image",
        ));
    }
    Ok(regions)
}

fn sparse_extents(file: &File, len: u64) -> io::Result<Vec<Range<u64>>> {
    let mut regions = Vec::new();
    let mut offset = 0;
    while offset < len {
        let data = unsafe { libc::lseek(file.as_raw_fd(), offset as libc::off_t, libc::SEEK_DATA) };
        if data == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return Err(error);
        }
        let hole = unsafe { libc::lseek(file.as_raw_fd(), data, libc::SEEK_HOLE) };
        if hole == -1 {
            return Err(io::Error::last_os_error());
        }
        offset = (hole as u64).min(len);
        regions.push(data as u64..offset);
    }
    Ok(regions)
}

fn native_template(
    len: u64,
    filesystem: VolumeFilesystem,
    cluster_size: Option<u32>,
    volume_name: &str,
) -> io::Result<File> {
    let image = tempfile::NamedTempFile::new()?;
    image.as_file().set_len(len)?;
    let path = image.path().canonicalize()?;
    let path = path
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF-8 temporary image path"))?;
    let result = hdiutil([
        "attach",
        "-nomount",
        "-nobrowse",
        "-imagekey",
        "diskimage-class=CRawDiskImage",
        "-blocksize",
        &IMAGE_SECTOR_SIZE.to_string(),
        path,
    ])
    .and_then(|_| format_image(path, filesystem, cluster_size, volume_name));
    let detach = detach_owned(path);
    result?;
    detach?;
    Ok(image.into_file())
}

fn format_image(
    path: &str,
    filesystem: VolumeFilesystem,
    cluster_size: Option<u32>,
    volume_name: &str,
) -> io::Result<()> {
    let device = || {
        find_image(path)?
            .filter(|image| image.mountpoint.is_none())
            .map(|image| image.device)
            .ok_or_else(|| io::Error::other("temporary format image is no longer attached"))
    };
    let node = device()?;
    let file = File::options().read(true).write(true).open(&node)?;
    if device()? != node {
        return Err(io::Error::other("temporary format image changed"));
    }
    // Pass the pinned disk-image descriptor. The formatter never receives a reusable disk name.
    let mut command = if filesystem == VolumeFilesystem::Apfs {
        let mut command = Command::new("/sbin/newfs_apfs");
        command.args([
            "-U",
            &unsafe { libc::getuid() }.to_string(),
            "-G",
            &unsafe { libc::getgid() }.to_string(),
        ]);
        command
    } else {
        let mut command = Command::new("/sbin/newfs_exfat");
        command.arg("-R");
        command
    };
    if let Some(bytes) = cluster_size {
        command.args(["-b", &bytes.to_string()]);
    }
    let output = command
        .args(["-v", volume_name, "/dev/fd/0"])
        .stdin(file.try_clone()?)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "could not format the empty {filesystem} filesystem: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    sync_target(&file, false)
}

fn le32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..][..4].try_into().unwrap())
}

// The exFAT allocation bitmap identifies which clusters the empty filesystem owns.
// All other clusters are initialized with random ciphertext as in VeraCrypt's full format.
fn allocated_regions(file: &File, len: u64) -> io::Result<Vec<Range<u64>>> {
    let sector = u64::from(IMAGE_SECTOR_SIZE);
    let mut boot = [0; 512];
    file.read_exact_at(&mut boot, 0)?;
    let invalid = || {
        io::Error::new(
            ErrorKind::InvalidData,
            "unexpected geometry in the empty exFAT filesystem",
        )
    };
    if &boot[3..11] != b"EXFAT   "
        || boot[108] != sector.trailing_zeros() as u8
        || u64::from_le_bytes(boot[72..80].try_into().unwrap()) != len / sector
        || u32::from(boot[109]) > 25 - sector.trailing_zeros()
    {
        return Err(invalid());
    }
    let fat = u64::from(le32(&boot, 80)) * sector;
    let heap = u64::from(le32(&boot, 88)) * sector;
    let clusters = u64::from(le32(&boot, 92));
    let cluster_size = sector << boot[109];
    if heap + clusters * cluster_size > len {
        return Err(invalid());
    }
    let cluster_offset = |cluster: u32| {
        let index = u64::from(cluster)
            .checked_sub(2)
            .filter(|i| *i < clusters)
            .ok_or_else(invalid)?;
        Ok::<_, io::Error>(heap + index * cluster_size)
    };

    let mut root = [0; 512];
    file.read_exact_at(&mut root, cluster_offset(le32(&boot, 96))?)?;
    let bitmap = root
        .chunks_exact(32)
        .take_while(|entry| entry[0] != 0)
        .find(|entry| entry[0] == 0x81)
        .ok_or_else(invalid)?;
    let mut bitmap_cluster = le32(bitmap, 20);
    let mut regions = vec![0..heap];
    let mut index = 0_u64;
    let mut bytes = [0; 8192];
    while index < clusters {
        let start = cluster_offset(bitmap_cluster)?;
        let mut consumed = 0;
        while consumed < cluster_size && index < clusters {
            let count = (cluster_size - consumed)
                .min((clusters - index).div_ceil(8))
                .min(bytes.len() as u64) as usize;
            file.read_exact_at(&mut bytes[..count], start + consumed)?;
            for &byte in &bytes[..count] {
                let mut used = byte;
                while used != 0 {
                    let bit = u64::from(used.trailing_zeros());
                    if index + bit < clusters {
                        let cluster = heap + (index + bit) * cluster_size;
                        if regions.last().unwrap().end == cluster {
                            regions.last_mut().unwrap().end += cluster_size;
                        } else {
                            regions.push(cluster..cluster + cluster_size);
                        }
                    }
                    used &= used - 1;
                }
                index += 8;
            }
            consumed += count as u64;
        }
        if index < clusters {
            let mut next = [0; 4];
            file.read_exact_at(&mut next, fat + u64::from(bitmap_cluster) * 4)?;
            bitmap_cluster = u32::from_le_bytes(next);
        }
    }
    Ok(regions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn automatic_fat_formats_all_three_variants_in_an_ordinary_file() {
        fat::FatLabel::verify_localized_labels();
        for (len, kind, cluster) in [
            (36 << 10, b"FAT12   ", 512),
            ((32 << 20) - (256 << 10), b"FAT16   ", 1024),
            ((128 << 20) - (256 << 10), b"FAT32   ", 1024),
        ] {
            let options = CreationOptions {
                filesystem: VolumeFilesystem::Automatic,
                volume_name: Some("Work Notes".into()),
                ..Default::default()
            };
            let template = prepare_filesystem(len, &options).unwrap();
            let mut boot = [0; 512];
            template.read_exact_at(&mut boot, 0).unwrap();
            let field = if kind == b"FAT32   " { 82 } else { 54 };
            assert_eq!(&boot[field..field + 8], kind);
            let label = b"WORK NOTES ";
            assert_eq!(&boot[field - label.len()..field], label);
            if kind == b"FAT32   " {
                let mut backup = [0; 512];
                template.read_exact_at(&mut backup, 6 * 512).unwrap();
                assert_eq!(&backup[field - label.len()..field], label);
            }
            let root = u64::from(u16::from_le_bytes([boot[14], boot[15]]))
                + u64::from(boot[16])
                    * if kind == b"FAT32   " {
                        u64::from(le32(&boot, 36))
                    } else {
                        u64::from(u16::from_le_bytes([boot[22], boot[23]]))
                    };
            let mut entry = [0; 32];
            template.read_exact_at(&mut entry, root * 512).unwrap();
            assert_eq!(&entry[..label.len()], label);
            assert_eq!(entry[label.len()], 0x08);
            assert_eq!(u16::from_le_bytes([boot[11], boot[12]]), 512);
            assert_eq!(512 * u32::from(boot[13]), cluster);
            assert_eq!(boot[510..], [0x55, 0xaa]);
        }
    }

    #[test]
    fn fat_transition_sizes_keep_the_full_volume_and_selected_cluster() {
        use std::io::{Read, Write};

        for (sectors, selected, expected_cluster, expected_kind) in [
            (72, Some(65_536), 512, fatfs::FatType::Fat12),
            (8_230, None, 1024, fatfs::FatType::Fat12),
            (131_840, None, 1024, fatfs::FatType::Fat16),
            (131_840, Some(1024), 1024, fatfs::FatType::Fat16),
            (132_200, Some(1024), 1024, fatfs::FatType::Fat32),
        ] {
            let len = sectors * u64::from(IMAGE_SECTOR_SIZE);
            let template = prepare_filesystem(
                len,
                &CreationOptions {
                    filesystem: VolumeFilesystem::Fat,
                    cluster_size: selected,
                    ..Default::default()
                },
            )
            .unwrap();
            let Storage::Raw(file) = template.storage else {
                unreachable!()
            };
            let fs = fatfs::FileSystem::new(file, fatfs::FsOptions::new()).unwrap();
            assert_eq!(fs.fat_type(), expected_kind);
            assert_eq!(fs.cluster_size(), expected_cluster);
            assert!(fs.stats().unwrap().free_clusters() > 0);
            let root = fs.root_dir();
            root.create_file("test.txt")
                .unwrap()
                .write_all(b"fat")
                .unwrap();
            let mut contents = String::new();
            root.open_file("test.txt")
                .unwrap()
                .read_to_string(&mut contents)
                .unwrap();
            assert_eq!(contents, "fat");
        }
    }

    #[test]
    fn large_fat32_tables_fit_the_requested_volume_and_remain_sparse() {
        let len = 100 << 30;
        let options = CreationOptions {
            filesystem: VolumeFilesystem::Fat,
            cluster_size: Some(512),
            ..Default::default()
        };
        let template = prepare_filesystem(len, &options).unwrap();
        let Storage::Raw(file) = template.storage else {
            unreachable!()
        };
        assert!(file.metadata().unwrap().blocks() * 512 < 1 << 20);
        let mut boot = [0; 512];
        file.read_exact_at(&mut boot, 0).unwrap();
        assert_eq!(&boot[82..90], b"FAT32   ");
        assert_eq!(boot[13], 1);
        assert_eq!(u64::from(le32(&boot, 32)) * 512, len);
        let fat_len = u64::from(le32(&boot, 36)) * 512;
        let fat_start = u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
        let data_clusters = (len - fat_start - 2 * fat_len) / 512;
        assert!(fat_len / 4 >= data_clusters + 2);
        let mut info = [0; 512];
        file.read_exact_at(&mut info, 512).unwrap();
        assert_eq!(u64::from(le32(&info, 488)), data_clusters - 1);
        file.read_exact_at(&mut info, fat_start + fat_len).unwrap();
        assert_eq!(le32(&info, 8), 0x0fff_ffff);
        file.read_exact_at(&mut info, fat_start + 2 * fat_len)
            .unwrap();
        assert_eq!(&info[..11], b"CRABCRYPT  ");
    }

    #[test]
    fn rejects_a_truncated_native_fat_layout() {
        let template = tempfile::tempfile().unwrap();
        let mut boot = [0_u8; 512];
        boot[11..13].copy_from_slice(&512_u16.to_le_bytes());
        boot[13] = 8;
        boot[16] = 2;
        boot[22..24].copy_from_slice(&10_u16.to_le_bytes());
        boot[19..21].copy_from_slice(&4096_u16.to_le_bytes());
        boot[510..].copy_from_slice(&[0x55, 0xaa]);
        template.write_all_at(&boot, 0).unwrap();
        assert_eq!(
            fat_regions(&template, 8192 * 512).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    #[ignore = "formats a 1 TiB logical sparse image without initializing its payload"]
    fn large_exfat_bitmap_follows_its_fat_chain() {
        let len = 1 << 40;
        let template =
            native_template(len, VolumeFilesystem::Exfat, None, DEFAULT_VOLUME_NAME).unwrap();
        assert!(template.metadata().unwrap().blocks() * 512 < len / 100);
        let regions = allocated_regions(&template, len).unwrap();
        let mut boot = [0; 512];
        template.read_exact_at(&mut boot, 0).unwrap();
        let sector = u64::from(IMAGE_SECTOR_SIZE);
        let cluster_size = sector << boot[109];
        let bitmap_bytes = u64::from(le32(&boot, 92)).div_ceil(8);
        assert!(bitmap_bytes > cluster_size);
        let heap = u64::from(le32(&boot, 88)) * sector;
        let root_cluster = u64::from(le32(&boot, 96));
        assert_eq!(regions, [0..heap + (root_cluster - 1) * cluster_size]);
    }
}
