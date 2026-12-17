mod spaceman;

use super::{invalid, le32, le64};
use std::io;
use std::ops::Range;

// Apple File System Reference: container superblock and checkpoint-mapping objects.
const NX_MAGIC: &[u8; 4] = b"NXSB";
const NX_SUPERBLOCK: u32 = 0x8000_0001;
const CHECKPOINT_MAP: u32 = 0x4000_000c;
const SPACEMAN: u32 = 0x8000_0005;
const EFI_JUMPSTART: u32 = 0x4000_0014;
const NX_VERSION_2: u64 = 2;
const DESCRIPTOR_TREE: u32 = 1 << 31;

pub(super) fn free_tail(
    boot: &[u8; 512],
    len: u64,
    read: impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<(u64, u64)> {
    let bad = || invalid("the APFS checkpoint or container geometry is inconsistent");
    let block_size = u64::from(le32(boot, 36));
    if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(bad());
    }
    let blocks = le64(boot, 40);
    if blocks != len / block_size {
        return Err(bad());
    }
    let mut block = vec![0; block_size as usize];
    read(0, &mut block)?;
    if le32(&block, 24) != NX_SUPERBLOCK || le64(&block, 8) != 1 || !checksum_valid(&block) {
        return Err(bad());
    }
    let descriptors = descriptor_range(&block, blocks)?;
    let (checkpoint, index) = latest_checkpoint(&block, &descriptors, &read)?;
    let data = ring_range(&checkpoint, 108, 120, blocks)?;
    if descriptors.start < data.end && data.start < descriptors.end {
        return Err(bad());
    }

    let (spaceman, addresses) =
        checkpoint_spaceman(&checkpoint, index, &descriptors, &data, &read)?;
    let allocated = spaceman.last_allocated_end(&addresses, &read)?;
    let metadata = last_metadata_block(&checkpoint, blocks, &read)?;
    let used_end = allocated.max(metadata).max(descriptors.end).max(data.end);
    if used_end > blocks {
        return Err(bad());
    }
    Ok((len - used_end * block_size, le64(&checkpoint, 16)))
}

fn descriptor_range(nx: &[u8], blocks: u64) -> io::Result<Range<u64>> {
    ring_range(nx, 104, 112, blocks)
}

fn ring_range(nx: &[u8], count_at: usize, base_at: usize, blocks: u64) -> io::Result<Range<u64>> {
    let count = le32(nx, count_at);
    if count & DESCRIPTOR_TREE != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the APFS checkpoint uses a tree for its storage",
        ));
    }
    block_range(le64(nx, base_at), u64::from(count), blocks)
}

fn block_range(start: u64, count: u64, blocks: u64) -> io::Result<Range<u64>> {
    let end = start.checked_add(count);
    match end {
        Some(end) if start != 0 && count != 0 && end <= blocks => Ok(start..end),
        _ => Err(invalid("an APFS metadata range lies outside the container")),
    }
}

fn latest_checkpoint(
    anchor: &[u8],
    descriptors: &Range<u64>,
    read: &impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<(Vec<u8>, u64)> {
    let block_size = anchor.len() as u64;
    let mut candidate = vec![0; anchor.len()];
    let mut latest = None;
    let mut xid = le64(anchor, 16);
    let mut invalid_xid = 0;
    let mut mapped_xid = 0;
    for block in descriptors.clone() {
        read(block * block_size, &mut candidate)?;
        let current = le64(&candidate, 16);
        let kind = le32(&candidate, 24);
        if kind == CHECKPOINT_MAP && le64(&candidate, 8) == block && checksum_valid(&candidate) {
            mapped_xid = mapped_xid.max(current);
        }
        let matches_identity =
            candidate[32..36] == *NX_MAGIC && candidate[72..88] == anchor[72..88];
        if !matches_identity && (kind != NX_SUPERBLOCK || le64(&candidate, 8) != 1) {
            continue;
        }
        if current < xid {
            continue;
        }
        if !matches_identity || !checksum_valid(&candidate) {
            invalid_xid = invalid_xid.max(current);
            continue;
        }
        if current == xid && latest.is_some() {
            return Err(invalid(
                "multiple APFS checkpoints have the same transaction ID",
            ));
        }
        xid = current;
        latest = Some((candidate.clone(), block - descriptors.start));
    }
    let (nx, index) = latest.ok_or_else(|| invalid("no current APFS checkpoint was found"))?;
    if invalid_xid >= xid
        || mapped_xid > xid
        || nx[36..48] != anchor[36..48]
        || le32(&nx, 24) != NX_SUPERBLOCK
        || le64(&nx, 8) != 1
        || le32(&nx, 28) != 0
        || descriptor_range(&nx, le64(anchor, 40))? != *descriptors
    {
        return Err(invalid("the latest APFS checkpoint is inconsistent"));
    }
    if le64(&nx, 56) != 0 || le64(&nx, 64) != NX_VERSION_2 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this APFS container uses unsupported storage features",
        ));
    }
    Ok((nx, index))
}

fn checkpoint_spaceman(
    nx: &[u8],
    superblock_index: u64,
    descriptors: &Range<u64>,
    data: &Range<u64>,
    read: &impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<(spaceman::Geometry, Vec<u8>)> {
    let bad = || invalid("the latest APFS checkpoint mapping is inconsistent");
    let descriptor_count = descriptors.end - descriptors.start;
    let data_count = data.end - data.start;
    let first = u64::from(le32(nx, 136));
    let count = u64::from(le32(nx, 140));
    let data_first = u64::from(le32(nx, 144));
    let active_data = u64::from(le32(nx, 148));
    if first >= descriptor_count
        || !(2..=descriptor_count).contains(&count)
        || data_first >= data_count
        || !(1..=data_count).contains(&active_data)
        || (first + count - 1) % descriptor_count != superblock_index
    {
        return Err(bad());
    }
    let block_size = nx.len() as u64;
    let xid = le64(nx, 16);
    let spaceman_oid = le64(nx, 152);
    let mut spaceman = None;
    let mut map = vec![0; nx.len()];
    let mut block = vec![0; nx.len()];
    let mut mapped: Vec<Range<u64>> = Vec::new();
    for i in 0..count - 1 {
        let address = descriptors.start + (first + i) % descriptor_count;
        read(address * block_size, &mut map)?;
        let entries = le32(&map, 36) as usize;
        if le32(&map, 24) != CHECKPOINT_MAP
            || le64(&map, 8) != address
            || le64(&map, 16) != xid
            || !checksum_valid(&map)
            || le32(&map, 32) != u32::from(i + 2 == count)
            || entries > (map.len() - 40) / 40
        {
            return Err(bad());
        }

        for entry in map[40..][..entries * 40].chunks_exact(40) {
            let object_type = le32(entry, 0);
            let object_id = le64(entry, 24);
            let size = u64::from(le32(entry, 8));
            let addr = le64(entry, 32);
            if !data.contains(&addr) || size == 0 || !size.is_multiple_of(block_size) {
                return Err(bad());
            }
            let relative = addr - data.start;
            let position = (relative + data_count - data_first) % data_count;
            let end = position + size / block_size;
            if end > active_data
                || mapped
                    .iter()
                    .any(|range| position < range.end && range.start < end)
            {
                return Err(bad());
            }
            mapped.push(position..end);
            read(addr * block_size, &mut block)?;
            let object_xid = le64(&block, 16);
            if le64(&block, 8) != object_id
                || object_xid > xid
                || le32(&block, 24) != object_type
                || le32(&block, 28) != le32(entry, 4)
            {
                return Err(bad());
            }
            if object_id == spaceman_oid {
                if le64(entry, 16) != 0 || object_type != SPACEMAN || spaceman.is_some() {
                    return Err(bad());
                }
                let geometry = spaceman::Geometry::read(block_size, le64(nx, 40), xid, &block)?;
                let addresses = verify_mapped_object(
                    data,
                    relative,
                    size as usize,
                    &mut block,
                    geometry.addresses.clone(),
                    read,
                )?;
                spaceman = Some((geometry, addresses));
            } else {
                verify_mapped_object(data, relative, size as usize, &mut block, 0..0, read)?;
            }
        }
    }
    spaceman.ok_or_else(bad)
}

fn verify_mapped_object(
    data: &Range<u64>,
    start: u64,
    size: usize,
    block: &mut [u8],
    retain: Range<usize>,
    read: &impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let bad = || invalid("the latest APFS checkpoint mapping is inconsistent");
    if retain.end > size {
        return Err(bad());
    }
    let count = data.end - data.start;
    let block_size = block.len();
    let expected = le64(block, 0);
    let mut checksum = Fletcher64::default();
    let mut preserved = Vec::new();
    // Validate the entire object and keep only the bytes the allocation scan needs.
    preserved
        .try_reserve_exact(retain.len())
        .map_err(io::Error::other)?;
    for offset in (0..size).step_by(block_size) {
        if offset != 0 {
            let address = data.start + (start + (offset / block_size) as u64) % count;
            read(address * block_size as u64, block)?;
        }
        checksum.update(if offset == 0 { &block[8..] } else { block });
        let first = retain.start.max(offset);
        let end = retain.end.min(offset + block_size);
        if first < end {
            preserved.extend_from_slice(&block[first - offset..end - offset]);
        }
    }
    if checksum.finish() != expected {
        return Err(bad());
    }
    Ok(preserved)
}

fn last_metadata_block(
    nx: &[u8],
    blocks: u64,
    read: &impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<u64> {
    let mut end = 1;
    // Blocked-out region, keybag, and media-keybag locker in nx_superblock_t.
    for offset in [1240, 1296, 1392] {
        let count = le64(nx, offset + 8);
        if count != 0 {
            end = end.max(block_range(le64(nx, offset), count, blocks)?.end);
        }
    }
    let jumpstart = le64(nx, 1272);
    if jumpstart != 0 {
        end = end.max(block_range(jumpstart, 1, blocks)?.end);
        let mut object = vec![0; nx.len()];
        read(jumpstart * nx.len() as u64, &mut object)?;
        let count = le32(&object, 44) as usize;
        if le32(&object, 24) != EFI_JUMPSTART
            || le64(&object, 8) != jumpstart
            || &object[32..36] != b"JSDR"
            || le32(&object, 36) != 1
            || count > (nx.len() - 176) / 16
            || !checksum_valid(&object)
        {
            return Err(invalid("the APFS EFI jumpstart object is inconsistent"));
        }
        for extent in object[176..][..count * 16].chunks_exact(16) {
            end = end.max(block_range(le64(extent, 0), le64(extent, 8), blocks)?.end);
        }
    }
    Ok(end)
}

pub(super) fn checksum_valid(bytes: &[u8]) -> bool {
    if bytes.len() < 8 || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let mut checksum = Fletcher64::default();
    checksum.update(&bytes[8..]);
    le64(bytes, 0) == checksum.finish()
}

#[derive(Default)]
struct Fletcher64 {
    low: u64,
    high: u64,
}

impl Fletcher64 {
    const MOD: u64 = u32::MAX as u64;

    fn update(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks_exact(4) {
            self.low = (self.low + u64::from(le32(chunk, 0))) % Self::MOD;
            self.high = (self.high + self.low) % Self::MOD;
        }
    }

    fn finish(self) -> u64 {
        let first = Self::MOD - (self.low + self.high) % Self::MOD;
        let second = Self::MOD - (self.low + first) % Self::MOD;
        first | (second << 32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_wrapped_checkpoint_object_and_retains_only_the_requested_bytes() {
        const BLOCK: usize = 4096;
        const ADDRESS_TABLE: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut head = [0; BLOCK];
        let mut next = [0; BLOCK];
        let mut tail = [0; BLOCK];
        head[..8].copy_from_slice(&0xf175_cbcc_ed23_6787_u64.to_le_bytes());
        head[BLOCK - 2..].copy_from_slice(&ADDRESS_TABLE[..2]);
        next[..6].copy_from_slice(&ADDRESS_TABLE[2..]);
        tail[BLOCK - 1] = 0x99;
        let verify = |tail: &[u8; BLOCK], retain: Range<usize>| {
            let mut block = head;
            verify_mapped_object(
                &(10..15),
                4,
                3 * BLOCK,
                &mut block,
                retain,
                &|offset, out| {
                    match offset / BLOCK as u64 {
                        10 => out.copy_from_slice(&next),
                        11 => out.copy_from_slice(tail),
                        _ => panic!("read outside the wrapped object: {offset}"),
                    }
                    Ok(())
                },
            )
        };
        assert_eq!(verify(&tail, BLOCK - 2..BLOCK + 6).unwrap(), ADDRESS_TABLE);
        assert!(verify(&tail, 0..0).unwrap().is_empty());
        tail[BLOCK - 1] ^= 1;
        assert_eq!(
            verify(&tail, BLOCK - 2..BLOCK + 6).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
