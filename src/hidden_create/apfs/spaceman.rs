use super::{checksum_valid, invalid, le32, le64};
use std::collections::HashSet;
use std::io;
use std::ops::Range;

// Apple File System Reference: spaceman_phys_t and its chunk table objects.
const MAIN_DEVICE: usize = 48;
const SECOND_DEVICE: usize = 96;
const SPACE_MANAGER_FLAGS: usize = 144;
const LEGACY_STRUCT_SIZE: usize = 336;
const STRUCT_SIZE_OFFSET: usize = 340;
const VERSION_1_STRUCT_SIZE: usize = 2520;
const VERSIONED: u32 = 1;
const CAB_TYPE: u32 = 0x4000_0006;
const CIB_TYPE: u32 = 0x4000_0007;
const TABLE_HEADER_SIZE: usize = 40;
const CHUNK_INFO_SIZE: usize = 32;
const ADDRESS_SIZE: usize = 8;

fn bad() -> io::Error {
    invalid("the APFS space manager or allocation bitmap is inconsistent")
}

#[cfg(test)]
fn last_allocated_end(
    block_size: u64,
    blocks: u64,
    xid: u64,
    spaceman: &[u8],
    read: &impl Fn(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<u64> {
    let geometry = Geometry::read(block_size, blocks, xid, spaceman)?;
    let addresses = spaceman.get(geometry.addresses.clone()).ok_or_else(bad)?;
    geometry.last_allocated_end(addresses, read)
}

pub(super) struct Geometry {
    block_size: u64,
    blocks: u64,
    transaction: u64,
    blocks_per_chunk: u64,
    chunks_per_cib: u64,
    cibs_per_cab: u64,
    cibs: u64,
    has_cabs: bool,
    free: u64,
    pub(super) addresses: Range<usize>,
    pool: Range<u64>,
    pool_bitmaps: Range<u64>,
}

impl Geometry {
    pub(super) fn read(
        block_size: u64,
        blocks: u64,
        checkpoint: u64,
        sm: &[u8],
    ) -> io::Result<Self> {
        if sm.len() < STRUCT_SIZE_OFFSET + 4
            || blocks == 0
            || blocks.checked_mul(block_size).is_none()
            || u64::from(le32(sm, 32)) != block_size
            || le64(sm, MAIN_DEVICE) != blocks
        {
            return Err(bad());
        }
        let transaction = le64(sm, 16);
        if !(1..=checkpoint).contains(&transaction) {
            return Err(bad());
        }
        let block_bytes = usize::try_from(block_size).map_err(|_| bad())?;
        let table_bytes = block_bytes.checked_sub(TABLE_HEADER_SIZE).ok_or_else(bad)?;
        let blocks_per_chunk = u64::from(le32(sm, 36));
        let chunks_per_cib = u64::from(le32(sm, 40));
        let cibs_per_cab = u64::from(le32(sm, 44));
        if blocks_per_chunk != block_size * 8
            || chunks_per_cib != (table_bytes / CHUNK_INFO_SIZE) as u64
            || cibs_per_cab != (table_bytes / ADDRESS_SIZE) as u64
            || chunks_per_cib == 0
        {
            return Err(bad());
        }
        let chunks = blocks.div_ceil(blocks_per_chunk);
        let cibs = chunks.div_ceil(chunks_per_cib);
        let has_cabs = cibs > cibs_per_cab;
        let cabs = if has_cabs {
            cibs.div_ceil(cibs_per_cab)
        } else {
            0
        };
        let free = le64(sm, MAIN_DEVICE + 24);
        if le64(sm, MAIN_DEVICE + 8) != chunks
            || u64::from(le32(sm, MAIN_DEVICE + 16)) != cibs
            || u64::from(le32(sm, MAIN_DEVICE + 20)) != cabs
            || free > blocks
        {
            return Err(bad());
        }
        // A non-Fusion container can still give the empty second device an address-table offset.
        if sm[SECOND_DEVICE..SECOND_DEVICE + 32]
            .iter()
            .any(|&v| v != 0)
        {
            return Err(bad());
        }
        let fixed_size = match le32(sm, SPACE_MANAGER_FLAGS) {
            0 => LEGACY_STRUCT_SIZE,
            VERSIONED
                if le32(sm, STRUCT_SIZE_OFFSET - 4) == 1
                    && le32(sm, STRUCT_SIZE_OFFSET) as usize == VERSION_1_STRUCT_SIZE =>
            {
                VERSION_1_STRUCT_SIZE
            }
            _ => return Err(invalid("the APFS space manager version is unsupported")),
        };
        let address_offset = le32(sm, MAIN_DEVICE + 32) as usize;
        let address_count =
            usize::try_from(if has_cabs { cabs } else { cibs }).map_err(|_| bad())?;
        let address_bytes = address_count.checked_mul(ADDRESS_SIZE).ok_or_else(bad)?;
        let address_end = address_offset.checked_add(address_bytes).ok_or_else(bad)?;
        if address_offset < fixed_size || !address_offset.is_multiple_of(ADDRESS_SIZE) {
            return Err(bad());
        }
        let pool = checked_range(le64(sm, 176), le64(sm, 152), blocks)?;
        let pool_bitmaps = checked_range(le64(sm, 168), u64::from(le32(sm, 164)), blocks)?;
        let bitmap_blocks = u64::from(le32(sm, 160));
        if pool.start < pool_bitmaps.end && pool_bitmaps.start < pool.end
            || bitmap_blocks != (pool.end - pool.start).div_ceil(blocks_per_chunk)
            || bitmap_blocks > pool_bitmaps.end - pool_bitmaps.start
        {
            return Err(bad());
        }
        Ok(Self {
            block_size,
            blocks,
            transaction,
            blocks_per_chunk,
            chunks_per_cib,
            cibs_per_cab,
            cibs,
            has_cabs,
            free,
            addresses: address_offset..address_end,
            pool,
            pool_bitmaps,
        })
    }

    pub(super) fn last_allocated_end(
        &self,
        addresses: &[u8],
        read: &impl Fn(u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<u64> {
        let mut scan = Scan {
            geometry: self,
            read,
            metadata: HashSet::new(),
            bitmap: vec![0; self.block_size as usize],
            block: 0,
            free: 0,
            next_cib: 0,
            last_used_end: self.pool.end.max(self.pool_bitmaps.end),
        };
        for (index, address) in addresses.chunks_exact(ADDRESS_SIZE).enumerate() {
            let address = le64(address, 0);
            if self.has_cabs {
                scan.read_cab(address, self.transaction, index as u64)?;
            } else {
                scan.read_cib(address, self.transaction)?;
            }
        }
        if scan.block != self.blocks || scan.free != self.free || scan.next_cib != self.cibs {
            return Err(bad());
        }
        Ok(scan.last_used_end)
    }
}

fn checked_range(start: u64, count: u64, blocks: u64) -> io::Result<Range<u64>> {
    let end = start.checked_add(count).ok_or_else(bad)?;
    if start == 0 || count == 0 || end > blocks {
        return Err(bad());
    }
    Ok(start..end)
}

struct Scan<'a, R> {
    geometry: &'a Geometry,
    read: &'a R,
    metadata: HashSet<u64>,
    bitmap: Vec<u8>,
    block: u64,
    free: u64,
    next_cib: u64,
    last_used_end: u64,
}

impl<R: Fn(u64, &mut [u8]) -> io::Result<()>> Scan<'_, R> {
    fn metadata_offset(&mut self, address: u64) -> io::Result<u64> {
        if !self.geometry.pool.contains(&address) || !self.metadata.insert(address) {
            return Err(bad());
        }
        Ok(address * self.geometry.block_size)
    }

    fn table(
        &mut self,
        address: u64,
        kind: u32,
        checkpoint: u64,
        index: u64,
        count: u64,
    ) -> io::Result<Vec<u8>> {
        let mut table = vec![0; self.bitmap.len()];
        let offset = self.metadata_offset(address)?;
        (self.read)(offset, &mut table)?;
        if !checksum_valid(&table)
            || le64(&table, 8) != address
            || !(1..=checkpoint).contains(&le64(&table, 16))
            || le32(&table, 24) != kind
            || le32(&table, 28) != 0
            || u64::from(le32(&table, 32)) != index
            || u64::from(le32(&table, 36)) != count
        {
            return Err(bad());
        }
        Ok(table)
    }

    fn read_cab(&mut self, address: u64, xid: u64, index: u64) -> io::Result<()> {
        let count = (self.geometry.cibs - self.next_cib).min(self.geometry.cibs_per_cab);
        let table = self.table(address, CAB_TYPE, xid, index, count)?;
        let xid = le64(&table, 16);
        let entries = count as usize * ADDRESS_SIZE;
        for entry in table[TABLE_HEADER_SIZE..][..entries].chunks_exact(ADDRESS_SIZE) {
            self.read_cib(le64(entry, 0), xid)?;
        }
        Ok(())
    }

    fn read_cib(&mut self, address: u64, xid: u64) -> io::Result<()> {
        let remaining_chunks =
            (self.geometry.blocks - self.block).div_ceil(self.geometry.blocks_per_chunk);
        let count = remaining_chunks.min(self.geometry.chunks_per_cib);
        let table = self.table(address, CIB_TYPE, xid, self.next_cib, count)?;
        let xid = le64(&table, 16);
        let entries = count as usize * CHUNK_INFO_SIZE;
        for chunk in table[TABLE_HEADER_SIZE..][..entries].chunks_exact(CHUNK_INFO_SIZE) {
            self.read_chunk(chunk, xid)?;
        }
        self.next_cib += 1;
        Ok(())
    }

    fn read_chunk(&mut self, chunk: &[u8], xid: u64) -> io::Result<()> {
        let blocks = (self.geometry.blocks - self.block).min(self.geometry.blocks_per_chunk);
        let free = u64::from(le32(chunk, 20));
        if le64(chunk, 8) != self.block
            || !(1..=xid).contains(&le64(chunk, 0))
            || u64::from(le32(chunk, 16)) != blocks
            || free > blocks
        {
            return Err(bad());
        }
        let reserved = [&self.geometry.pool, &self.geometry.pool_bitmaps].map(|range| {
            let start = range.start.max(self.block);
            let end = range.end.min(self.block + blocks);
            start..end
        });
        let address = le64(chunk, 24);
        if address == 0 {
            if free != blocks || reserved.iter().any(|range| !range.is_empty()) {
                return Err(bad());
            }
        } else {
            let offset = self.metadata_offset(address)?;
            (self.read)(offset, &mut self.bitmap)?;
            let (occupied, end) = allocation(&self.bitmap, blocks)?;
            if occupied != blocks - free
                || reserved.into_iter().flatten().any(|block| {
                    let bit = (block - self.block) as usize;
                    self.bitmap[bit / 8] & (1 << (bit % 8)) == 0
                })
            {
                return Err(bad());
            }
            // Blocks pending release remain set in this bitmap until the
            // free queue is drained. Both the queue's metadata and internal
            // pool blocks are reserved separately from this high-water mark.
            self.last_used_end = self.last_used_end.max(self.block + end);
        }
        self.block += blocks;
        self.free += free;
        Ok(())
    }
}

fn allocation(bitmap: &[u8], blocks: u64) -> io::Result<(u64, u64)> {
    let count: u64 = bitmap.iter().map(|byte| u64::from(byte.count_ones())).sum();
    let end = bitmap.iter().rposition(|&b| b != 0).map_or(0, |index| {
        index as u64 * 8 + u64::from(8 - bitmap[index].leading_zeros())
    });
    if end > blocks {
        return Err(bad());
    }
    Ok((count, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK_BYTES: usize = 4096;
    const BLOCK_SIZE: u64 = BLOCK_BYTES as u64;
    const BLOCKS: u64 = 100;
    const XID: u64 = 5;
    const CIB: u64 = 21;
    const BITMAP: u64 = 22;
    const FREE: u32 = 87;
    const CAB: u64 = 23;

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn seal(bytes: &mut [u8]) {
        let modulo = u32::MAX as u64;
        let words = bytes[8..].chunks_exact(4).enumerate();
        let (low, high) = words.fold((0, 0), |(low, high), (index, word)| {
            let value = u64::from(le32(word, 0));
            let weight = ((BLOCK_BYTES - 8) / 4 - index) as u64;
            ((low + value) % modulo, (high + weight * value) % modulo)
        });
        let first = modulo - (low + high) % modulo;
        let second = modulo - (low + first) % modulo;
        put64(bytes, 0, first | second << 32);
    }

    fn small_spaceman() -> [u8; BLOCK_BYTES] {
        let mut sm = [0; BLOCK_BYTES];
        put64(&mut sm, 16, XID);
        put32(&mut sm, 32, BLOCK_BYTES as u32);
        put32(&mut sm, 36, BLOCK_BYTES as u32 * 8);
        put32(
            &mut sm,
            40,
            ((BLOCK_BYTES - TABLE_HEADER_SIZE) / CHUNK_INFO_SIZE) as u32,
        );
        put32(
            &mut sm,
            44,
            ((BLOCK_BYTES - TABLE_HEADER_SIZE) / ADDRESS_SIZE) as u32,
        );
        put64(&mut sm, MAIN_DEVICE, BLOCKS);
        put64(&mut sm, MAIN_DEVICE + 8, 1);
        put32(&mut sm, MAIN_DEVICE + 16, 1);
        put64(&mut sm, MAIN_DEVICE + 24, u64::from(FREE));
        put32(&mut sm, MAIN_DEVICE + 32, LEGACY_STRUCT_SIZE as u32);
        put64(&mut sm, LEGACY_STRUCT_SIZE, CIB);
        put64(&mut sm, 152, 10);
        put32(&mut sm, 160, 1);
        put32(&mut sm, 164, 1);
        put64(&mut sm, 168, 15);
        put64(&mut sm, 176, 20);
        sm
    }

    fn fixture() -> ([u8; BLOCK_BYTES], [u8; BLOCK_BYTES]) {
        let mut cib = [0; BLOCK_BYTES];
        put64(&mut cib, 8, CIB);
        put64(&mut cib, 16, XID);
        put32(&mut cib, 24, CIB_TYPE);
        put32(&mut cib, 36, 1);
        put64(&mut cib, TABLE_HEADER_SIZE, XID);
        put32(&mut cib, TABLE_HEADER_SIZE + 16, BLOCKS as u32);
        put32(&mut cib, TABLE_HEADER_SIZE + 20, FREE);
        put64(&mut cib, TABLE_HEADER_SIZE + 24, BITMAP);
        seal(&mut cib);

        let mut bitmap = [0; BLOCK_BYTES];
        bitmap[0] = 1;
        bitmap[10] = 2;
        for block in (20..30).chain([15]) {
            bitmap[block / 8] |= 1 << (block % 8);
        }

        (cib, bitmap)
    }

    fn read_fixture<'a>(
        cib: &'a [u8; BLOCK_BYTES],
        bitmap: &'a [u8; BLOCK_BYTES],
    ) -> impl Fn(u64, &mut [u8]) -> io::Result<()> + 'a {
        move |offset, bytes| {
            assert!(offset.is_multiple_of(BLOCK_SIZE));
            let block = match offset / BLOCK_SIZE {
                CIB => cib,
                BITMAP => bitmap,
                _ => panic!("read at unexpected offset {offset}"),
            };
            bytes.copy_from_slice(block);
            Ok(())
        }
    }

    #[test]
    fn inline_cib_reports_bitmap_and_pool_high_water_marks() {
        let sm = small_spaceman();
        let (cib, mut bitmap) = fixture();
        {
            let read = read_fixture(&cib, &bitmap);
            assert_eq!(
                last_allocated_end(BLOCK_SIZE, BLOCKS, XID, &sm, &read).unwrap(),
                82
            );
            assert!(last_allocated_end(BLOCK_SIZE, BLOCKS, XID - 1, &sm, &read).is_err());
        }
        bitmap[10] = 0;
        bitmap[0] = 3;
        let read = read_fixture(&cib, &bitmap);
        assert_eq!(
            last_allocated_end(BLOCK_SIZE, BLOCKS, XID, &sm, &read).unwrap(),
            30
        );
    }

    #[test]
    fn refuses_bad_bitmap_counts_padding_and_duplicate_metadata_addresses() {
        let sm = small_spaceman();
        let (mut cib, mut bitmap) = fixture();
        let rejects = |cib: &[u8; BLOCK_BYTES], bitmap: &[u8; BLOCK_BYTES]| {
            let read = read_fixture(cib, bitmap);
            last_allocated_end(BLOCK_SIZE, BLOCKS, XID, &sm, &read).is_err()
        };
        bitmap[13] = 1;
        assert!(rejects(&cib, &bitmap));
        bitmap[13] = 0;
        bitmap[0] = 0;
        assert!(rejects(&cib, &bitmap));
        bitmap[0] = 1;
        put64(&mut cib, TABLE_HEADER_SIZE + 24, CIB);
        seal(&mut cib);
        assert!(rejects(&cib, &bitmap));
    }

    #[test]
    fn streams_two_cabs_and_an_empty_chunk_without_a_bitmap() {
        let chunks_per_cib = ((BLOCK_BYTES - TABLE_HEADER_SIZE) / CHUNK_INFO_SIZE) as u64;
        let cibs_per_cab = ((BLOCK_BYTES - TABLE_HEADER_SIZE) / ADDRESS_SIZE) as u64;
        let cibs = cibs_per_cab + 1;
        let chunks = cibs_per_cab * chunks_per_cib + 1;
        let chunk_blocks = BLOCK_SIZE * 8;
        let blocks = (chunks - 1) * chunk_blocks + 2;
        const CIB_BASE: u64 = 100;
        let mut sm = small_spaceman();
        put64(&mut sm, MAIN_DEVICE, blocks);
        put64(&mut sm, MAIN_DEVICE + 8, chunks);
        put32(&mut sm, MAIN_DEVICE + 16, cibs as u32);
        put32(&mut sm, MAIN_DEVICE + 20, 2);
        // Keep the entire metadata pool and its bitmap in the first chunk.
        let pool_end = CIB_BASE + cibs;
        put64(&mut sm, 152, pool_end - 20);
        put64(&mut sm, MAIN_DEVICE + 24, blocks - (pool_end - 20) - 1);
        put64(&mut sm, LEGACY_STRUCT_SIZE, CAB);
        put64(&mut sm, LEGACY_STRUCT_SIZE + ADDRESS_SIZE, CAB + 1);
        let read = |offset, bytes: &mut [u8]| {
            let address = offset / BLOCK_SIZE;
            assert_eq!(offset % BLOCK_SIZE, 0);
            bytes.fill(0);
            if address == BITMAP {
                for block in (20..pool_end).chain([15]) {
                    bytes[block as usize / 8] |= 1 << (block % 8);
                }
                return Ok(());
            }
            put64(bytes, 8, address);
            if [CAB, CAB + 1].contains(&address) {
                let index = address - CAB;
                let start = index * cibs_per_cab;
                let entries = (cibs - start).min(cibs_per_cab);
                put64(bytes, 16, XID);
                put32(bytes, 24, CAB_TYPE);
                put32(bytes, 32, index as u32);
                put32(bytes, 36, entries as u32);
                for i in 0..entries {
                    put64(
                        bytes,
                        TABLE_HEADER_SIZE + i as usize * ADDRESS_SIZE,
                        CIB_BASE + start + i,
                    );
                }
            } else {
                let index = address - CIB_BASE;
                assert!(index < cibs);
                let start = index * chunks_per_cib;
                let entries = (chunks - start).min(chunks_per_cib);
                put64(bytes, 16, XID - 1);
                put32(bytes, 24, CIB_TYPE);
                put32(bytes, 32, index as u32);
                put32(bytes, 36, entries as u32);
                for i in 0..entries {
                    let at = TABLE_HEADER_SIZE + i as usize * CHUNK_INFO_SIZE;
                    let first = (start + i) * chunk_blocks;
                    let count = (blocks - first).min(chunk_blocks);
                    let allocated = if first == 0 { pool_end - 20 + 1 } else { 0 };
                    put64(bytes, at, XID - 1);
                    put64(bytes, at + 8, first);
                    put32(bytes, at + 16, count as u32);
                    put32(bytes, at + 20, (count - allocated) as u32);
                    put64(bytes, at + 24, if first == 0 { BITMAP } else { 0 });
                }
            }
            seal(bytes);
            Ok(())
        };
        assert_eq!(
            last_allocated_end(BLOCK_SIZE, blocks, XID, &sm, &read).unwrap(),
            pool_end
        );
        assert!(last_allocated_end(BLOCK_SIZE, blocks, XID - 1, &sm, &read).is_err());
    }
}
