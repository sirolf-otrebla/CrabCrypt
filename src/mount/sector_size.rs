use crate::Volume;
use std::io;

pub(super) fn filesystem_sector_size(volume: &Volume) -> io::Result<u32> {
    let mut boot = [0; 512];
    volume.read_at(0, &mut boot)?;
    Ok(fat_sector_size(&boot).unwrap_or_else(|| volume.sector_size()))
}

// FAT and exFAT record their virtual sector size independently of the encrypted device.
fn fat_sector_size(boot: &[u8; 512]) -> Option<u32> {
    if boot[510..] != [0x55, 0xaa] {
        return None;
    }
    if &boot[3..11] == b"EXFAT   " && (9..=12).contains(&boot[108]) {
        return Some(1 << boot[108]);
    }
    if matches!(&boot[54..62], b"FAT12   " | b"FAT16   ") || &boot[82..90] == b"FAT32   " {
        let sector = u32::from(u16::from_le_bytes([boot[11], boot[12]]));
        if sector.is_power_of_two() && (512..=4096).contains(&sector) {
            return Some(sector);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_fat_geometry_independently_of_host() {
        let mut boot = [0; 512];
        boot[510..].copy_from_slice(&[0x55, 0xaa]);
        boot[82..90].copy_from_slice(b"FAT32   ");
        for sector in [512u16, 1024, 2048, 4096] {
            boot[11..13].copy_from_slice(&sector.to_le_bytes());
            assert_eq!(fat_sector_size(&boot), Some(u32::from(sector)));
        }
    }
}
