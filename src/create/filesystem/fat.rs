use super::IMAGE_SECTOR_SIZE;
use objc2_core_foundation::{CFRange, CFString, CFStringEncoding, CFStringEncodings};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use unicode_normalization::UnicodeNormalization;

const SECTOR: u64 = IMAGE_SECTOR_SIZE as u64;
const TABLES: u64 = 2;
const ROOT_ENTRIES: u16 = 512;

pub(super) struct FatLabel([u8; 11]);

impl FatLabel {
    fn new(name: &str, mac_encoding: CFStringEncoding) -> io::Result<Self> {
        let uppercased = name.to_uppercase();
        let name = CFString::from_str(&uppercased);
        let encoding = Self::dos_encoding(mac_encoding);
        let mut bytes = [0; 11];
        let mut written = 0;
        let converted = unsafe {
            name.bytes(
                CFRange {
                    location: 0,
                    length: name.length(),
                },
                encoding,
                0,
                false,
                bytes.as_mut_ptr(),
                bytes.len() as isize,
                &mut written,
            )
        };
        // The macOS FAT reader checks the encoded bytes before decoding the label.
        if converted != name.length()
            || written == 0
            || bytes[0] == b' '
            || bytes[..written as usize]
                .iter()
                .any(|byte| *byte < b' ' || b"\"*+,./:;<=>?[\\]|".contains(byte))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Choose a FAT volume name that fits in 11 bytes in this Mac’s FAT encoding, without a leading space or FAT-reserved characters.",
            ));
        }
        // Some Core Foundation converters report success for characters that decode differently.
        let decoded =
            unsafe { CFString::with_bytes(None, bytes.as_ptr(), written, encoding, false) };
        if !decoded.is_some_and(|text| text.to_string().nfc().eq(uppercased.nfc())) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "This Mac’s FAT encoding can’t preserve the volume name. Choose a different name or filesystem.",
            ));
        }
        bytes[written as usize..].fill(b' ');
        if bytes[0] == 0xe5 {
            bytes[0] = 0x05;
        }
        Ok(Self(bytes))
    }

    fn dos_encoding(mac_encoding: CFStringEncoding) -> CFStringEncoding {
        use CFStringEncodings as E;
        // Match the script-to-code-page choices of the macOS FAT reader.
        let encoding = match E(mac_encoding as isize) {
            E::MacArabic | E::MacFarsi => E::DOSArabic,
            E::MacCentralEurRoman | E::MacCroatian | E::MacRomanian => E::DOSLatin2,
            E::MacChineseSimp => E::DOSChineseSimplif,
            E::MacChineseTrad => E::DOSChineseTrad,
            E::MacCyrillic | E::MacUkrainian => E::DOSCyrillic,
            E::MacGreek => E::DOSGreek,
            E::MacHebrew => E::DOSHebrew,
            E::MacIcelandic => E::DOSIcelandic,
            E::MacJapanese => E::DOSJapanese,
            E::MacKorean => E::DOSKorean,
            E::MacThai => E::DOSThai,
            E::MacTurkish => E::DOSTurkish,
            _ => E::DOSLatin1,
        };
        encoding.0 as CFStringEncoding
    }

    fn write_label(&self, destination: &mut [u8]) {
        destination.copy_from_slice(&self.0);
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Fat {
    Fat12 = 12,
    Fat16 = 16,
    Fat32 = 32,
}

pub(super) struct Geometry {
    kind: Fat,
    sectors: u32,
    sectors_per_cluster: u8,
    reserved: u16,
    table_sectors: u32,
    clusters: u32,
}

impl Geometry {
    fn new(sectors: u32, sectors_per_cluster: u8) -> io::Result<Self> {
        let unit = u64::from(sectors_per_cluster);
        for kind in [Fat::Fat32, Fat::Fat16, Fat::Fat12] {
            let (mut reserved, root_sectors, minimum, last_data_cluster) = match kind {
                Fat::Fat32 => (32, 0, 65_525, 0x0fff_ffef),
                Fat::Fat16 => (1, u64::from(ROOT_ENTRIES) * 32 / SECTOR, 4_085, 0xffef),
                Fat::Fat12 => (1, u64::from(ROOT_ENTRIES) * 32 / SECTOR, 1, 0xfef),
            };
            let available = u64::from(sectors) - reserved - root_sectors;
            // Two reserved FAT entries plus one per data cluster must fit in each table.
            let bits = kind as u64;
            let table_sectors =
                ((available + 2 * unit) * bits).div_ceil(SECTOR * 8 * unit + TABLES * bits);
            // VeraCrypt aligns the FAT32 cluster heap to its largest encryption sector.
            let alignment = if kind == Fat::Fat32 { 4096 / SECTOR } else { 1 };
            let heap = reserved + TABLES * table_sectors + root_sectors;
            let aligned_heap = heap.next_multiple_of(alignment);
            reserved += aligned_heap - heap;
            let data_sectors = u64::from(sectors) - aligned_heap;
            let clusters = data_sectors / unit;
            if clusters < minimum {
                continue;
            }
            // At type boundaries, absorb the extra sectors before the tables. This keeps
            // the full volume addressable without allocating reserved cluster numbers.
            let max_clusters = last_data_cluster - 1;
            let padding =
                (clusters.saturating_sub(max_clusters) * unit).next_multiple_of(alignment);
            reserved += padding;
            let reserved = u16::try_from(reserved).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "The selected FAT cluster size is too small for this volume.",
                )
            })?;
            return Ok(Self {
                kind,
                sectors,
                sectors_per_cluster,
                reserved,
                table_sectors: table_sectors as u32,
                clusters: ((data_sectors - padding) / unit) as u32,
            });
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The selected FAT cluster size leaves no data clusters.",
        ))
    }

    fn boot_sector(&self, serial: u32, label: &FatLabel) -> [u8; 512] {
        let mut boot = [0; 512];
        let extended = if self.kind == Fat::Fat32 { 64 } else { 36 };
        boot[..3].copy_from_slice(&[0xeb, (extended + 24) as u8, 0x90]);
        boot[3..11].copy_from_slice(b"MSWIN4.1");
        boot[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
        boot[13] = self.sectors_per_cluster;
        boot[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        boot[16] = TABLES as u8;
        boot[21] = 0xf8;
        boot[24..26].copy_from_slice(&1_u16.to_le_bytes());
        boot[26..28].copy_from_slice(&1_u16.to_le_bytes());
        if self.kind != Fat::Fat32 && self.sectors <= u32::from(u16::MAX) {
            boot[19..21].copy_from_slice(&(self.sectors as u16).to_le_bytes());
        } else {
            boot[32..36].copy_from_slice(&self.sectors.to_le_bytes());
        }
        if self.kind == Fat::Fat32 {
            boot[36..40].copy_from_slice(&self.table_sectors.to_le_bytes());
            boot[44..48].copy_from_slice(&2_u32.to_le_bytes()); // Root directory cluster.
            boot[48..50].copy_from_slice(&1_u16.to_le_bytes()); // FSInfo sector.
            boot[50..52].copy_from_slice(&6_u16.to_le_bytes()); // Backup boot sector.
        } else {
            boot[17..19].copy_from_slice(&ROOT_ENTRIES.to_le_bytes());
            boot[22..24].copy_from_slice(&(self.table_sectors as u16).to_le_bytes());
        }
        boot[extended] = 0x80;
        boot[extended + 2] = 0x29;
        boot[extended + 3..extended + 7].copy_from_slice(&serial.to_le_bytes());
        label.write_label(&mut boot[extended + 7..extended + 18]);
        boot[extended + 18..extended + 26].copy_from_slice(match self.kind {
            Fat::Fat12 => b"FAT12   ",
            Fat::Fat16 => b"FAT16   ",
            Fat::Fat32 => b"FAT32   ",
        });
        boot[510..].copy_from_slice(&[0x55, 0xaa]);
        boot
    }

    pub(super) fn format_filesystem(
        file: &File,
        len: u64,
        cluster_size: u32,
        name: &str,
    ) -> io::Result<()> {
        let volume_label = FatLabel::new(name, CFString::system_encoding())?;
        let geometry = Self::new(
            (len / SECTOR) as u32,
            (cluster_size / IMAGE_SECTOR_SIZE) as u8,
        )?;
        let serial = getrandom::u32().map_err(|error| io::Error::other(error.to_string()))?;
        let boot = geometry.boot_sector(serial, &volume_label);
        file.write_all_at(&boot, 0)?;

        let entries: &[u8] = match geometry.kind {
            Fat::Fat12 => &[0xf8, 0xff, 0xff],
            Fat::Fat16 => &[0xf8, 0xff, 0xff, 0xff],
            Fat::Fat32 => {
                let mut info = [0; 512];
                info[..4].copy_from_slice(&0x4161_5252_u32.to_le_bytes());
                info[484..488].copy_from_slice(&0x6141_7272_u32.to_le_bytes());
                info[488..492].copy_from_slice(&(geometry.clusters - 1).to_le_bytes());
                info[492..496].copy_from_slice(&3_u32.to_le_bytes());
                info[510..].copy_from_slice(&[0x55, 0xaa]);
                file.write_all_at(&info, SECTOR)?;
                file.write_all_at(&boot, 6 * SECTOR)?;
                file.write_all_at(&info, 7 * SECTOR)?;
                // FAT32 cluster 2 contains the root directory.
                &[
                    0xf8, 0xff, 0xff, 0x0f, 0xff, 0xff, 0xff, 0x0f, 0xff, 0xff, 0xff, 0x0f,
                ]
            }
        };
        let mut offset = u64::from(geometry.reserved) * SECTOR;
        for _ in 0..TABLES {
            file.write_all_at(entries, offset)?;
            offset += u64::from(geometry.table_sectors) * SECTOR;
        }
        let mut label = [0; 32];
        volume_label.write_label(&mut label[..11]);
        label[11] = 0x08; // Volume label directory entry.
        file.write_all_at(&label, offset)
    }
}

#[cfg(test)]
impl FatLabel {
    pub(super) fn verify_localized_labels() {
        use CFStringEncodings as E;
        for (mac_encoding, name, expected) in [
            (0, "Ø Café", b"\x9d CAF\x90     "),
            (0, "Cafe\u{301}", b"CAF\x90       "),
            (E::MacCentralEurRoman.0, "Łódź", b"\x9d\xe0D\x8d       "),
            (E::MacCyrillic.0, "Работа", b"\xe2\xa1\xa3\xd7\xe6\xa1     "),
            (E::MacJapanese.0, "乕東京", b"\x05\x68\x93\x8c\x8b\x9e     "),
        ] {
            let label = Self::new(name, mac_encoding as CFStringEncoding).unwrap();
            assert_eq!(&label.0, expected);
        }
        for (mac_encoding, name) in [
            (E::MacJapanese.0, "ソ"),
            (E::MacJapanese.0, " 東京"),
            (E::MacJapanese.0, "東京東京東京"),
            (0, ""),
        ] {
            assert_eq!(
                Self::new(name, mac_encoding as CFStringEncoding)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for (mac_encoding, name) in [(E::MacJapanese.0, "〜"), (E::MacIcelandic.0, "Ísland")] {
            let mac_encoding = mac_encoding as CFStringEncoding;
            if let Ok(label) = Self::new(name, mac_encoding) {
                let bytes = label.0.trim_ascii_end();
                let decoded = unsafe {
                    CFString::with_bytes(
                        None,
                        bytes.as_ptr(),
                        bytes.len() as isize,
                        Self::dos_encoding(mac_encoding),
                        false,
                    )
                }
                .unwrap();
                assert!(decoded.to_string().nfc().eq(name.to_uppercase().nfc()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fat32_cluster_heap_is_aligned_at_type_and_size_limits() {
        for (sectors, unit) in [(132_200, 2), (u32::MAX, 128)] {
            let geometry = Geometry::new(sectors, unit).unwrap();
            assert!(geometry.kind == Fat::Fat32);
            let heap = u64::from(geometry.reserved) + TABLES * u64::from(geometry.table_sectors);
            assert_eq!(heap * SECTOR % 4096, 0);
            assert_eq!(
                u64::from(geometry.clusters),
                (u64::from(sectors) - heap) / u64::from(unit)
            );
        }
        assert_eq!(
            Geometry::new(u32::MAX, 1).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
