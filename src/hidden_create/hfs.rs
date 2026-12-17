mod overflow;

use super::invalid;
use overflow::OverflowTree;
use std::io;
use std::ops::Range;

const HEADER_OFFSET: u64 = 1024;
const MIN_BLOCK: u64 = 512;
const UNMOUNTED: u64 = 1 << 8;
const BOOT_INCONSISTENT: u64 = 1 << 11;
const VOLUME_INCONSISTENT: u64 = 1 << 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FreeTail {
    pub(super) available: u64,
    pub(super) footer: u64,
    pub(super) overflow: bool,
}

pub(super) fn free_tail(
    len: u64,
    read: impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<Option<FreeTail>> {
    let mut primary = [0; 512];
    read(HEADER_OFFSET, &mut primary)?;
    if !matches!(&primary[..4], b"H+\0\x04" | b"HX\0\x05") {
        return Ok(None);
    }
    let bad = || invalid("the HFS+ headers or allocation bitmap are inconsistent");
    let attributes = be32(&primary, 4);
    if attributes & UNMOUNTED == 0 || attributes & (BOOT_INCONSISTENT | VOLUME_INCONSISTENT) != 0 {
        return Err(invalid(
            "eject the HFS+ outer volume cleanly before checking its space",
        ));
    }

    let block_size = be32(&primary, 40);
    let blocks = be32(&primary, 44);
    if block_size < MIN_BLOCK || !block_size.is_power_of_two() || blocks != len / block_size {
        return Err(bad());
    }

    let mut alternate = [0; 512];
    read(len - HEADER_OFFSET, &mut alternate)?;
    if alternate[..4] != primary[..4] || alternate[40..48] != primary[40..48] {
        return Err(bad());
    }

    // HFS+ reserves the last block (two with 512-byte blocks), even when
    // the alternate header lies beyond the last whole allocation block.
    let footer_blocks = HEADER_OFFSET.div_ceil(block_size);
    let first_footer = blocks.checked_sub(footer_blocks).ok_or_else(bad)?;
    let reserved = len - first_footer * block_size;
    let bitmap_bytes = blocks.div_ceil(8);
    let bitmap = &primary[112..192];
    let logical_len = be64(bitmap, 0);
    let allocated = be32(bitmap, 12);
    if logical_len < bitmap_bytes || logical_len > allocated * block_size {
        return Err(bad());
    }

    let usable = 1536_u64.div_ceil(block_size)..first_footer;
    let mut extents = Vec::new();
    let mut extent_blocks = append_extents(&mut extents, &bitmap[16..], &usable)?;
    let mut tree_extents = Vec::new();
    if extent_blocks < allocated {
        if extents.len() != 8 {
            return Err(bad());
        }
        let mut tree = OverflowTree::open(&primary[192..272], &usable, block_size, &read)?;
        while extent_blocks < allocated {
            let record = tree.allocation_record(extent_blocks)?;
            let previous = extents.len();
            let added = append_extents(&mut extents, &record, &usable)?;
            extent_blocks += added;
            if added == 0 || (extent_blocks < allocated && extents.len() - previous != 8) {
                return Err(bad());
            }
        }
        tree_extents = tree.extents;
    }
    if extent_blocks != allocated {
        return Err(bad());
    }

    let mut last_used = 0;
    let mut offset = 0;
    let mut buffer = [0; 8192];
    let mut footer_bits = 0;
    let mut used_blocks = 0;

    for extent in &extents {
        let mut physical = extent.start * block_size;
        let mut remaining = (extent.end - extent.start) * block_size;
        while remaining != 0 && offset < bitmap_bytes {
            let count = remaining
                .min(bitmap_bytes - offset)
                .min(buffer.len() as u64) as usize;
            read(physical, &mut buffer[..count])?;
            for &byte in &buffer[..count] {
                let first = offset * 8;
                if first + 8 <= first_footer {
                    used_blocks += u64::from(byte.count_ones());
                    if byte != 0 {
                        last_used = last_used.max(first + 8 - u64::from(byte.trailing_zeros()));
                    }
                } else {
                    for index in 0..8 {
                        let block = first + index;
                        if byte & (0x80 >> index) == 0 || block >= blocks {
                            continue;
                        }
                        used_blocks += 1;
                        if block >= first_footer {
                            footer_bits += 1;
                        } else {
                            last_used = last_used.max(block + 1);
                        }
                    }
                }
                offset += 1;
            }
            physical += count as u64;
            remaining -= count as u64;
        }
    }
    if offset != bitmap_bytes
        || footer_bits != footer_blocks
        || blocks - used_blocks != be32(&primary, 48)
    {
        return Err(bad());
    }

    let overflow = !tree_extents.is_empty();
    extents.extend(tree_extents);
    extents.sort_unstable_by_key(|extent| extent.start);
    if extents.windows(2).any(|pair| pair[0].end > pair[1].start) {
        return Err(bad());
    }
    last_used = last_used.max(extents.last().ok_or_else(bad)?.end);
    Ok(Some(FreeTail {
        available: len - last_used * block_size,
        footer: reserved,
        overflow,
    }))
}

fn append_extents(
    extents: &mut Vec<Range<u64>>,
    descriptors: &[u8],
    usable: &Range<u64>,
) -> io::Result<u64> {
    let mut blocks = 0;
    let mut ended = false;
    for extent in descriptors.chunks_exact(8) {
        let start = be32(extent, 0);
        let count = be32(extent, 4);
        let end = start + count;
        if count == 0 && start == 0 {
            ended = true;
        } else if ended || count == 0 || start < usable.start || end > usable.end {
            return Err(invalid("an HFS+ metadata extent is out of bounds"));
        } else {
            blocks += count;
            extents.push(start..end);
        }
    }
    Ok(blocks)
}

fn be16(bytes: &[u8], offset: usize) -> usize {
    usize::from(u16::from_be_bytes(
        bytes[offset..offset + 2].try_into().unwrap(),
    ))
}

fn be32(bytes: &[u8], offset: usize) -> u64 {
    u64::from(u32::from_be_bytes(
        bytes[offset..offset + 4].try_into().unwrap(),
    ))
}

fn be64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn u16_at(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    }

    fn u32_at(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn extent_node(kind: u8, height: u8, key_offset: u32, length: u16) -> [u8; 512] {
        let mut node = [0; 512];
        node[8] = kind;
        node[9] = height;
        u16_at(&mut node, 10, 1);
        u16_at(&mut node, 14, 10);
        u32_at(&mut node, 18, 6);
        u32_at(&mut node, 22, key_offset);
        u16_at(&mut node, 510, 14);
        u16_at(&mut node, 508, 14 + length);
        node
    }

    #[test]
    fn validates_bitmap_and_reserves_alternate_header_blocks() {
        let block_size = 512_u32;
        let blocks = 20_u32;
        let len = u64::from(blocks * block_size);
        let mut header = [0; 512];
        header[..4].copy_from_slice(b"H+\0\x04");
        header[4..8].copy_from_slice(&(1_u32 << 8).to_be_bytes());
        header[40..44].copy_from_slice(&block_size.to_be_bytes());
        header[44..48].copy_from_slice(&blocks.to_be_bytes());
        header[48..52].copy_from_slice(&13_u32.to_be_bytes());
        header[112..120].copy_from_slice(&3_u64.to_be_bytes());
        header[124..128].copy_from_slice(&1_u32.to_be_bytes());
        header[128..132].copy_from_slice(&3_u32.to_be_bytes());
        header[132..136].copy_from_slice(&1_u32.to_be_bytes());
        let check = |primary: &[u8; 512], alternate: &[u8; 512], bits: [u8; 3]| {
            free_tail(len, |offset, bytes| {
                match offset {
                    1024 => bytes.copy_from_slice(primary),
                    1536 => bytes.copy_from_slice(&bits),
                    offset if offset == len - 1024 => bytes.copy_from_slice(alternate),
                    offset => panic!("read at unexpected offset {offset}"),
                }
                Ok(())
            })
        };

        // Blocks 0–3 include the primary header and bitmap. Block 14 is
        // allocated, leaving 15–17 free before alternate header blocks 18–19.
        let bits = [0xf0, 0x02, 0x30];
        assert_eq!(
            check(&header, &header, bits).unwrap(),
            Some(FreeTail {
                available: 5 * 512,
                footer: 1024,
                overflow: false,
            })
        );
        assert!(check(&header, &header, [0xf0, 0x02, 0x20]).is_err());
        let mut inconsistent = header;
        inconsistent[6] |= 0x08;
        assert!(check(&inconsistent, &header, bits).is_err());
        inconsistent = header;
        inconsistent[6] |= 0x40;
        assert!(check(&inconsistent, &header, bits).is_err());
        inconsistent = header;
        inconsistent[47] -= 1;
        assert!(check(&header, &inconsistent, bits).is_err());
    }

    #[test]
    fn finds_allocated_tail_bits_in_an_overflow_extent() {
        let blocks = 32_788_u32;
        let len = u64::from(blocks) * 512;
        let mut header = [0; 512];
        header[..4].copy_from_slice(b"H+\0\x04");
        u32_at(&mut header, 4, UNMOUNTED as u32);
        u32_at(&mut header, 40, 512);
        u32_at(&mut header, 44, blocks);

        let bitmap_extents = [3_u32, 5, 7, 9, 11, 13, 15, 17, 33];
        header[112..120].copy_from_slice(&u64::from(blocks.div_ceil(8)).to_be_bytes());
        u32_at(&mut header, 124, bitmap_extents.len() as u32);
        for (index, &block) in bitmap_extents[..8].iter().enumerate() {
            u32_at(&mut header, 128 + index * 8, block);
            u32_at(&mut header, 132 + index * 8, 1);
        }
        header[192..200].copy_from_slice(&(4_u64 * 512).to_be_bytes());
        for (offset, value) in [(204, 4), (208, 20), (212, 1), (216, 30), (220, 3)] {
            u32_at(&mut header, offset, value);
        }

        let mut tree_header = [0; 512];
        tree_header[8] = 1;
        u16_at(&mut tree_header, 10, 3);
        u16_at(&mut tree_header, 14, 2);
        u32_at(&mut tree_header, 16, 1);
        u16_at(&mut tree_header, 32, 512);
        u16_at(&mut tree_header, 34, 10);
        u32_at(&mut tree_header, 36, 4);
        let mut root = extent_node(0, 2, 4, 16);
        u16_at(&mut root, 10, 2);
        u32_at(&mut root, 18, 4);
        u32_at(&mut root, 26, 2);
        u16_at(&mut root, 30, 10);
        u32_at(&mut root, 34, 6);
        u32_at(&mut root, 38, 8);
        u32_at(&mut root, 42, 3);
        u16_at(&mut root, 506, 46);
        let mut leaf = extent_node(0xff, 1, 8, 76);
        u32_at(&mut leaf, 26, bitmap_extents[8]);
        u32_at(&mut leaf, 30, 1);

        let mut bitmap = [0; 9 * 512];
        let highest_used = 32_770;
        let used = (0..3).chain(bitmap_extents).chain([
            20,
            30,
            31,
            32,
            highest_used,
            blocks - 2,
            blocks - 1,
        ]);
        u32_at(&mut header, 48, blocks - used.clone().count() as u32);
        for block in used {
            bitmap[block as usize / 8] |= 0x80 >> (block % 8);
        }
        let mut image = BTreeMap::from([
            (2, &header[..]),
            (blocks - 2, &header),
            (20, &tree_header),
            (30, &root),
            (32, &leaf),
        ]);
        image.extend(bitmap_extents.into_iter().zip(bitmap.chunks_exact(512)));
        let probe = |sectors: &BTreeMap<u32, &[u8]>| {
            free_tail(len, |offset, out| {
                let sector = u32::try_from(offset / 512).unwrap();
                let start = (offset % 512) as usize;
                out.copy_from_slice(&sectors[&sector][start..start + out.len()]);
                Ok(())
            })
        };
        assert_eq!(
            probe(&image).unwrap(),
            Some(FreeTail {
                available: u64::from(blocks - highest_used - 1) * 512,
                footer: 1024,
                overflow: true,
            })
        );

        let mut wrong_leaf = leaf;
        u32_at(&mut wrong_leaf, 22, 9);
        image.insert(32, &wrong_leaf);
        assert!(probe(&image).is_err());
        let mut wrong_offset = leaf;
        u16_at(&mut wrong_offset, 508, 512);
        image.insert(32, &wrong_offset);
        assert!(probe(&image).is_err());
    }
}
