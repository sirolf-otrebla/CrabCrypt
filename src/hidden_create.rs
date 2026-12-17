//! VeraCrypt hidden v2 creation for the native wizard and the explicit Unix text workflow.

mod apfs;
mod hfs;
mod text_host;
pub use text_host::TextHost;

use crate::create::{
    CreationControl, CreationOptions, CreationStage, PreparedFilesystem, prepare_filesystem,
};
use crate::crypto::{NewVolumeKeys, VolumeLayout};
use crate::entropy::Entropy;
use crate::headers::{Credentials, Target, open_host};
use crate::{Access, HEADER_SLOT, OpenOptions, Source, UNIT_SIZE, Volume, keyfiles};
use std::collections::HashSet;
use std::io::{self, ErrorKind};
use std::sync::{Arc, atomic::AtomicBool};
use zeroize::Zeroizing;

const GROUP: u64 = 2 * HEADER_SLOT;
const LARGE_EXTENT: u64 = 2 * 1024 * 1024;
const MIN_EXTENT: u64 = 10 * 4096; // TC_MIN_FAT_FS_SIZE plus the small volume end reserve.
const MIN_HOST: u64 = crate::MIN_NORMAL_CONTAINER_BYTES + MIN_EXTENT + 2 * 4096;

/// Usable hidden data after the v2 filesystem end reserve.
pub fn hidden_data_size(extent: u64) -> u64 {
    extent.saturating_sub(if extent < LARGE_EXTENT { 4096 } else { GROUP })
}

pub struct Capacity {
    pub min_size: u64,
    /// Maximum requested size, including VeraCrypt's filesystem end reserve.
    pub max_size: u64,
    pub sector_size: u32,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

fn outer_volume(
    target: Target<'_>,
    access: Access,
    current: &Credentials<'_>,
) -> io::Result<(Volume, Zeroizing<Vec<u8>>)> {
    if let Target::Path(path) = target
        && !path.metadata()?.is_file()
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "a disk or partition requires its selected device ID",
        ));
    }
    let source = open_host(target, access, false)?;
    if matches!(target, Target::Path(_)) {
        source.file_identity()?;
    }
    source.check_file_holders()?;
    let secret = keyfiles::mix_keyfiles(
        current.password,
        current.keyfiles,
        source.keyfile_target(!current.keyfiles.is_empty())?,
    )?;
    let outer = Volume::unlock(
        source,
        &secret,
        &OpenOptions {
            pim: current.pim,
            prf: current.prf,
            ..Default::default()
        },
        access,
    )?;
    if outer.source.len() < MIN_HOST
        || outer.is_hidden()
        || outer.key.data_offset != GROUP
        || outer.len() != outer.source.len() - 2 * GROUP
    {
        return Err(invalid(
            "choose a standard, fully encrypted VeraCrypt outer volume and unlock it with its outer credentials",
        ));
    }
    Ok((outer, secret))
}

pub fn capacity(target: Target<'_>, current: &Credentials<'_>) -> io::Result<Capacity> {
    let (outer, _) = outer_volume(target, Access::ReadOnly, current)?;
    eligible(&Arc::new(outer), true)
}

pub fn create(
    target: Target<'_>,
    current: &Credentials<'_>,
    size: u64,
    hidden_password: &[u8],
    options: &CreationOptions,
) -> io::Result<()> {
    create_with_entropy(
        target,
        current,
        size,
        hidden_password,
        options,
        Entropy::default(),
    )
}

pub fn create_with_entropy(
    target: Target<'_>,
    current: &Credentials<'_>,
    size: u64,
    hidden_password: &[u8],
    options: &CreationOptions,
    entropy: Entropy,
) -> io::Result<()> {
    let cancelled = AtomicBool::new(false);
    HiddenHost::new(target, current).create_hidden_volume(
        size,
        hidden_password,
        options,
        entropy,
        &mut CreationControl::new(&cancelled, |_| {}),
    )
}

pub struct HiddenHost<'a> {
    target: Target<'a>,
    current: &'a Credentials<'a>,
}

impl<'a> HiddenHost<'a> {
    pub fn new(target: Target<'a>, current: &'a Credentials<'a>) -> Self {
        Self { target, current }
    }

    pub fn create_hidden_volume(
        &self,
        size: u64,
        hidden_password: &[u8],
        options: &CreationOptions,
        mut entropy: Entropy,
        control: &mut CreationControl<'_>,
    ) -> io::Result<()> {
        control.report(CreationStage::Preparing, 0, 0);
        control.check(false)?;
        let (outer, outer_secret) = outer_volume(self.target, Access::ReadWrite, self.current)?;
        let hidden_secret = options.password_for_target(
            hidden_password,
            outer.source.keyfile_target(!options.keyfiles.is_empty())?,
        )?;
        if outer_secret == hidden_secret
            && [outer.prf(), options.prf]
                .into_iter()
                .any(|prf| prf.effective_pim(self.current.pim) == prf.effective_pim(options.pim))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "choose different credentials for the hidden and outer volumes",
            ));
        }
        let outer = Arc::new(outer);
        let capacity = eligible(&outer, false)?;
        if capacity.max_size < capacity.min_size {
            return Err(io::Error::new(
                ErrorKind::StorageFull,
                format!(
                    "the outer filesystem needs at least {} contiguous free bytes at its end for a hidden volume",
                    capacity.min_size
                ),
            ));
        }
        if size < capacity.min_size
            || size > capacity.max_size
            || !size.is_multiple_of(u64::from(capacity.sector_size))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "hidden size must be aligned to {} bytes and between {} and {} bytes of contiguous free space",
                    capacity.sector_size, capacity.min_size, capacity.max_size
                ),
            ));
        }
        control.check(false)?;
        let prepared = PreparedHidden::new(
            outer.source.len(),
            size,
            outer.sector_size(),
            &hidden_secret,
            options,
            &mut entropy,
        )?;
        // Another product can ignore the file lock, change allocations and close
        // during key derivation or formatting. Recheck the extent before committing.
        control.check(false)?;
        let checked = eligible(&outer, true)?;
        if !(checked.min_size..=checked.max_size).contains(&size) {
            return Err(io::Error::new(
                ErrorKind::ResourceBusy,
                "the free space at the end of the outer volume changed; unmount it and check capacity again",
            ));
        }
        prepared.write(&outer.source, &mut entropy, control, || Ok(()))
    }
}

struct PreparedHidden {
    start: u64,
    keys: NewVolumeKeys,
    filesystem: PreparedFilesystem,
}

impl PreparedHidden {
    fn new(
        host_len: u64,
        size: u64,
        sector_size: u32,
        secret: &[u8],
        options: &CreationOptions,
        entropy: &mut Entropy,
    ) -> io::Result<Self> {
        let start = host_len - GROUP - size;
        let data_len = hidden_data_size(size);
        let keys = NewVolumeKeys::generate(
            secret,
            VolumeLayout {
                data_len,
                hidden_offset: Some(start),
                sector_size,
            },
            options.cipher,
            options.prf,
            options.pim,
            entropy,
        )?;
        let filesystem = prepare_filesystem(data_len, options)?;
        Ok(Self {
            start,
            keys,
            filesystem,
        })
    }

    fn write(
        &self,
        source: &Source,
        entropy: &mut Entropy,
        control: &mut CreationControl<'_>,
        check_selected: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        let backup = source.len() - HEADER_SLOT;
        let payload: u64 = self
            .filesystem
            .regions()
            .iter()
            .map(|range| range.end - range.start)
            .sum();
        let total = 2 * (UNIT_SIZE as u64 + HEADER_SLOT) + payload;
        let mut written = 0;
        control.report(CreationStage::WritingData, 0, total);
        control.check(false)?;
        source.check_file_holders()?;
        check_selected()?;
        // Invalidate both old hidden headers before replacing any part of their filesystem.
        let mut invalidated = [0; 2 * UNIT_SIZE];
        entropy.fill(&mut invalidated)?;
        control.check(false)?;
        for (header, slot) in invalidated
            .chunks_exact(UNIT_SIZE)
            .zip([HEADER_SLOT, backup])
        {
            source.write_all_at(header, slot)?;
            written += UNIT_SIZE as u64;
        }
        control.check_flush(true, source.sync())?;
        // VeraCrypt quick-formats hidden filesystems; only the filesystem's live regions are written.
        let mut scratch = vec![0; 1024 * 1024];
        for region in self.filesystem.regions() {
            let mut offset = region.start;
            while offset < region.end {
                if let Err(cancelled) = control.check(true) {
                    return Err(cancelled.after_flush(source.sync()));
                }
                let count = (region.end - offset).min(scratch.len() as u64) as usize;
                let buf = &mut scratch[..count];
                self.filesystem.read_exact_at(buf, offset)?;
                self.keys
                    .encrypt_units((self.start + offset) / UNIT_SIZE as u64, buf)?;
                source.write_all_at(buf, self.start + offset)?;
                written += count as u64;
                offset += count as u64;
                control.report(CreationStage::WritingData, written, total);
                check_selected()?;
            }
        }
        control.report(CreationStage::FlushingData, written, total);
        control.check_flush(true, source.sync())?;
        control.check(true)?;
        control.report(CreationStage::WritingHeaders, written, total);
        check_selected()?;
        source.write_all_at(
            &self.keys.backup_header_group()[..HEADER_SLOT as usize],
            backup,
        )?;
        source.write_all_at(
            &self.keys.primary_header_group()[..HEADER_SLOT as usize],
            HEADER_SLOT,
        )?;
        source.sync()?;
        control.report(CreationStage::Finished, total, total);
        Ok(())
    }
}

fn le16(bytes: &[u8], pos: usize) -> u16 {
    u16::from_le_bytes(bytes[pos..pos + 2].try_into().unwrap())
}
fn le32(bytes: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap())
}
fn le64(bytes: &[u8], pos: usize) -> u64 {
    u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap())
}

fn eligible(outer: &Arc<Volume>, verify: bool) -> io::Result<Capacity> {
    let read = |offset, bytes: &mut [u8]| {
        if outer.read_at(offset, bytes)? != bytes.len() {
            return Err(invalid(
                "the outer filesystem extends beyond its encrypted data",
            ));
        }
        Ok(())
    };
    let mut boot = [0; 512];
    read(0, &mut boot)?;
    let (available, footer) = if &boot[3..11] == b"EXFAT   " {
        (exfat_free_tail(&boot, outer.len(), read)?, 0)
    } else if &boot[54..59] == b"FAT12" || &boot[54..59] == b"FAT16" || &boot[82..87] == b"FAT32" {
        (fat_free_tail(&boot, outer.len(), read)?, 0)
    } else if &boot[32..36] == b"NXSB" {
        let (available, checkpoint) = apfs::free_tail(&boot, outer.len(), read)?;
        if verify {
            crate::mount::verify_apfs(Arc::clone(outer), checkpoint)?;
        }
        (available, 0)
    } else if let Some(space) = hfs::free_tail(outer.len(), &read)? {
        if verify && space.overflow {
            crate::mount::verify_hfs(Arc::clone(outer))?;
            if hfs::free_tail(outer.len(), read)? != Some(space) {
                return Err(io::Error::new(
                    ErrorKind::ResourceBusy,
                    "the HFS+ allocation bitmap changed during verification",
                ));
            }
        }
        (space.available, space.footer)
    } else {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "hidden creation requires an outer FAT, exFAT, HFS+ or APFS filesystem with a verifiable free tail",
        ));
    };
    // The Unix wizard leaves another 0.5% of the outer volume, up to 10 MiB.
    let reserve = (outer.len() / 200).min(10 * 1024 * 1024);
    let max_size = available.saturating_sub(reserve);
    Ok(Capacity {
        min_size: if footer > 4096 {
            LARGE_EXTENT
        } else {
            MIN_EXTENT
        },
        max_size: if footer > GROUP {
            0
        } else {
            max_size - max_size % u64::from(outer.sector_size())
        },
        sector_size: outer.sector_size(),
    })
}

fn fat_free_tail(
    boot: &[u8; 512],
    len: u64,
    read: impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<u64> {
    let bad = || invalid("the outer FAT geometry or allocation table is inconsistent");
    let bits = if &boot[54..59] == b"FAT12" {
        12
    } else if &boot[54..59] == b"FAT16" {
        16
    } else {
        32
    };
    let sector = u64::from(le16(boot, 11));
    let sectors_per_cluster = u64::from(boot[13]);
    let cluster = sector * sectors_per_cluster;
    let copies = u64::from(boot[16]);
    let reserved = u64::from(le16(boot, 14));
    let small_total = le16(boot, 19);
    let sectors = if small_total != 0 {
        u64::from(small_total)
    } else {
        u64::from(le32(boot, 32))
    };
    let fat_size = sector
        * if bits == 32 {
            u64::from(le32(boot, 36))
        } else {
            u64::from(le16(boot, 22))
        };
    if sectors * sector < len {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "the FAT filesystem does not cover the outer volume; its trailing space cannot be verified",
        ));
    }
    if !(512..=4096).contains(&sector)
        || !sector.is_power_of_two()
        || !sectors_per_cluster.is_power_of_two()
        || !matches!(copies, 1 | 2)
        || reserved == 0
        || fat_size == 0
        || sectors * sector > len
        || boot[510..512] != [0x55, 0xaa]
    {
        return Err(bad());
    }
    let root_bytes = (u64::from(le16(boot, 17)) * 32).next_multiple_of(sector);
    let data = reserved * sector + copies * fat_size + root_bytes;
    let clusters = (sectors * sector).checked_sub(data).ok_or_else(bad)? / cluster;
    if clusters == 0 || (clusters + 2) * bits > fat_size * 8 {
        return Err(bad());
    }
    let expected_bits = if clusters < 4085 {
        12
    } else if clusters < 65525 {
        16
    } else {
        32
    };
    if expected_bits != bits || (bits == 32 && root_bytes != 0) {
        return Err(bad());
    }
    // Like CoreBase::GetMaxHiddenVolumeSize, find the last nonzero 4-byte group
    // and reserve one extra cluster. Check each FAT so a stale copy cannot increase the limit.
    let mut occupied_clusters = None;
    let mut buffer = vec![0; 64 * 1024];
    for copy in 0..copies {
        let base = reserved * sector + copy * fat_size;
        let mut end = fat_size;
        while end > 0 {
            let start = end.saturating_sub(buffer.len() as u64);
            let bytes = &mut buffer[..(end - start) as usize];
            read(base + start, bytes)?;
            if let Some(group) = bytes.chunks_exact(4).rposition(|word| word != [0; 4]) {
                let first_bit = (start + 4 * group as u64) * 8;
                let reference_bound = first_bit / bits + 1;
                // FAT12 can pack the beginning of a fourth entry into this word.
                // Cluster 2 is the first data cluster, so entry N ends after N-1 clusters.
                let highest_bit =
                    first_bit + u64::from(31 - le32(bytes, 4 * group).leading_zeros());
                let allocated_bound = (highest_bit / bits).saturating_sub(1);
                let count = reference_bound.max(allocated_bound);
                occupied_clusters = Some(occupied_clusters.unwrap_or(0).max(count));
                break;
            }
            end = start;
        }
    }
    Ok(len.saturating_sub(data + occupied_clusters.ok_or_else(bad)? * cluster))
}

fn exfat_free_tail(
    boot: &[u8; 512],
    len: u64,
    read: impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<u64> {
    let bad = || invalid("the outer exFAT allocation bitmap or geometry is inconsistent");
    if !(9..=12).contains(&boot[108])
        || boot[109] > 25 - boot[108]
        || !matches!(boot[110], 1 | 2)
        || le16(boot, 104) != 0x100
        || boot[510..512] != [0x55, 0xaa]
    {
        return Err(bad());
    }
    let flags = le16(boot, 106);
    if flags & 6 != 0 {
        return Err(invalid(
            "the outer exFAT filesystem is dirty or reports a media error; check it before creating a hidden volume",
        ));
    }
    let sector = 1u64 << boot[108];
    let cluster = sector << boot[109];
    let fs_len = le64(boot, 72).checked_mul(sector).ok_or_else(bad)?;
    if fs_len < len {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "the exFAT filesystem does not cover the outer volume; its trailing space cannot be verified",
        ));
    }
    let first_fat = u64::from(le32(boot, 80)) * sector;
    let fat_len = u64::from(le32(boot, 84)) * sector;
    let active = flags & 1;
    let fat = first_fat + u64::from(active) * fat_len;
    let heap = u64::from(le32(boot, 88)) * sector;
    let clusters = u64::from(le32(boot, 92));
    if fs_len > len
        || first_fat < 24 * sector
        || u64::from(active) >= u64::from(boot[110])
        || heap < first_fat + fat_len * u64::from(boot[110])
        || fat_len / 4 < clusters + 2
        || clusters == 0
        || heap + clusters * cluster > fs_len
    {
        return Err(bad());
    }
    let mut boot_region = vec![0; 12 * sector as usize];
    read(0, &mut boot_region)?;
    let (checked, signatures) = boot_region.split_at(11 * sector as usize);
    let checksum = checked
        .iter()
        .enumerate()
        .filter(|(i, _)| !matches!(i, 106 | 107 | 112))
        .fold(0u32, |sum, (_, byte)| {
            sum.rotate_right(1).wrapping_add(u32::from(*byte))
        });
    if signatures
        .chunks_exact(4)
        .any(|word| word != checksum.to_le_bytes())
    {
        return Err(bad());
    }
    let addr = |n: u32| -> io::Result<u64> {
        let index = u64::from(n)
            .checked_sub(2)
            .filter(|i| *i < clusters)
            .ok_or_else(bad)?;
        Ok(heap + index * cluster)
    };
    let next = |n: u32| -> io::Result<u32> {
        let mut bytes = [0; 4];
        read(fat + u64::from(n) * 4, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    };
    let mut root = le32(boot, 96);
    let mut visited = HashSet::new();
    let mut block = vec![0; (64 * 1024).min(cluster as usize)];
    let bitmap_len = clusters.div_ceil(8);
    let mut bitmap = 'find: loop {
        let start = addr(root)?;
        if !visited.insert(root) {
            return Err(bad());
        }
        for offset in (0..cluster).step_by(block.len()) {
            read(start + offset, &mut block)?;
            for entry in block.chunks_exact(32) {
                match entry[0] {
                    0 => return Err(bad()),
                    0x81 if u16::from(entry[1] & 1) == active => {
                        if le64(entry, 24) < bitmap_len {
                            return Err(bad());
                        }
                        break 'find le32(entry, 20);
                    }
                    _ => {}
                }
            }
        }
        root = next(root)?;
    };
    let mut consumed = 0;
    let mut allocated = 0u64;
    let mut last_end = heap;
    while consumed < bitmap_len {
        let start = addr(bitmap)?;
        if !visited.insert(bitmap) {
            return Err(bad());
        }
        let count = cluster.min(bitmap_len - consumed);
        let mut offset = 0;
        while offset < count {
            let bytes = (count - offset).min(block.len() as u64) as usize;
            read(start + offset, &mut block[..bytes])?;
            for (pos, &byte) in block[..bytes].iter().enumerate() {
                let index = (consumed + offset + pos as u64) * 8;
                let bits = (clusters - index).min(8) as u32;
                let used = byte & (u8::MAX >> (8 - bits));
                if used != 0 {
                    allocated += u64::from(used.count_ones());
                    last_end = heap + (index + u64::from(8 - used.leading_zeros())) * cluster;
                }
            }
            offset += bytes as u64;
        }
        consumed += count;
        if consumed < bitmap_len {
            bitmap = next(bitmap)?;
        }
    }
    // Unix VeraCrypt caps non-FAT hosts at 80% of free space. A fragmented
    // exFAT host can have much less contiguous space after its last allocated cluster.
    let free_bytes = (clusters - allocated) * cluster;
    Ok((len - last_end).min(free_bytes / 5 * 4 + (free_bytes % 5) * 4 / 5))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fat_takes_the_last_allocated_group_from_both_tables() {
        let mut disk = vec![0; 128 * 512];
        let boot = &mut disk[..512];
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 1;
        boot[14..16].copy_from_slice(&1u16.to_le_bytes());
        boot[16] = 2;
        boot[17..19].copy_from_slice(&16u16.to_le_bytes());
        boot[19..21].copy_from_slice(&128u16.to_le_bytes());
        boot[22..24].copy_from_slice(&1u16.to_le_bytes());
        boot[54..59].copy_from_slice(b"FAT12");
        boot[510..512].copy_from_slice(&[0x55, 0xaa]);
        disk[512..515].copy_from_slice(&[0xf8, 0xff, 0xff]);
        disk[1024..1027].copy_from_slice(&[0xf8, 0xff, 0xff]);
        disk[1024 + 164] = 0xff;
        let available = fat_free_tail(
            disk[..512].try_into().unwrap(),
            disk.len() as u64,
            |p, b| {
                b.copy_from_slice(&disk[p as usize..][..b.len()]);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(available, (128 - 4 - (164 * 8 / 12 + 1)) * 512);
        disk[1024 + 164] = 0;
        // File chain 69 -> 2 -> EOC. Only the high nibble of byte 103 is set for cluster 69.
        for base in [512, 1024] {
            disk[base + 3] = 0xff;
            disk[base + 4] = 0x0f;
            disk[base + 103] = 0x20;
        }
        let available = fat_free_tail(
            disk[..512].try_into().unwrap(),
            disk.len() as u64,
            |p, b| {
                b.copy_from_slice(&disk[p as usize..][..b.len()]);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(available, (128 - 4 - 68) * 512);
        let short_fs = fat_free_tail(
            disk[..512].try_into().unwrap(),
            disk.len() as u64 + 512,
            |_, _| panic!("a shortened filesystem cannot establish the outer tail's allocation"),
        );
        assert_eq!(short_fs.unwrap_err().kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn exfat_capacity_uses_the_free_suffix_even_when_most_clusters_are_empty() {
        let mut disk = vec![0; 41 * 512];
        let boot = &mut disk[..512];
        boot[3..11].copy_from_slice(b"EXFAT   ");
        boot[72..80].copy_from_slice(&41u64.to_le_bytes());
        boot[80..84].copy_from_slice(&24u32.to_le_bytes());
        boot[84..88].copy_from_slice(&1u32.to_le_bytes());
        boot[88..92].copy_from_slice(&25u32.to_le_bytes());
        boot[92..96].copy_from_slice(&16u32.to_le_bytes());
        boot[96..100].copy_from_slice(&2u32.to_le_bytes());
        boot[104..106].copy_from_slice(&0x100u16.to_le_bytes());
        boot[108] = 9;
        boot[110] = 1;
        boot[510..512].copy_from_slice(&[0x55, 0xaa]);
        let sum = disk[..11 * 512]
            .iter()
            .enumerate()
            .filter(|(i, _)| !matches!(i, 106 | 107 | 112))
            .fold(0u32, |sum, (_, b)| {
                sum.rotate_right(1).wrapping_add(u32::from(*b))
            });
        for word in disk[11 * 512..12 * 512].chunks_exact_mut(4) {
            word.copy_from_slice(&sum.to_le_bytes());
        }
        let entry = &mut disk[25 * 512..][..32];
        entry[0] = 0x81;
        entry[20..24].copy_from_slice(&3u32.to_le_bytes());
        // exFAT permits reserved bitmap bits beyond the final cluster.
        entry[24..32].copy_from_slice(&512u64.to_le_bytes());
        disk[26 * 512] = 3;
        let capacity = |bytes: &[u8]| {
            exfat_free_tail(
                bytes[..512].try_into().unwrap(),
                bytes.len() as u64,
                |p, b| {
                    b.copy_from_slice(&bytes[p as usize..][..b.len()]);
                    Ok(())
                },
            )
        };
        assert_eq!(capacity(&disk).unwrap(), 14 * 512 * 4 / 5);
        let short_fs = exfat_free_tail(
            disk[..512].try_into().unwrap(),
            disk.len() as u64 + 512,
            |_, _| panic!("a shortened filesystem cannot establish the outer tail's allocation"),
        );
        assert_eq!(short_fs.unwrap_err().kind(), ErrorKind::Unsupported);
        disk[26 * 512 + 1] = 0b0100_0000;
        assert_eq!(capacity(&disk).unwrap(), 512);
        disk[26 * 512 + 1] = 0b1000_0000;
        assert_eq!(capacity(&disk).unwrap(), 0);
        disk[106] = 2;
        assert!(capacity(&disk).unwrap_err().to_string().contains("dirty"));
    }
}
