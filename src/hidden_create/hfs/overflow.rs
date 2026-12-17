use super::{MIN_BLOCK, append_extents, be16, be32, be64, invalid};
use std::io;
use std::ops::Range;

const ALLOCATION_FILE_ID: u64 = 6;
const NODE_DESCRIPTOR: usize = 14;
const KEY_LENGTH: usize = 10;

pub(super) struct OverflowTree<'a, R> {
    pub(super) extents: Vec<Range<u64>>,
    read: &'a R,
    block_size: u64,
    root: u64,
    depth: usize,
    nodes: u64,
    node: Vec<u8>,
}

impl<'a, R: Fn(u64, &mut [u8]) -> io::Result<()>> OverflowTree<'a, R> {
    pub(super) fn open(
        fork: &[u8],
        usable: &Range<u64>,
        block_size: u64,
        read: &'a R,
    ) -> io::Result<Self> {
        let len = be64(fork, 0);
        let allocated = be32(fork, 12);
        let mut extents = Vec::new();
        if append_extents(&mut extents, &fork[16..], usable)? != allocated
            || len < MIN_BLOCK
            || len > allocated * block_size
        {
            return Err(bad_tree());
        }
        let mut header = [0; MIN_BLOCK as usize];
        read_fork(&extents, block_size, read, 0, &mut header)?;
        let depth = be16(&header, 14);
        let root = be32(&header, 16);
        let size = be16(&header, 32);
        let nodes = be32(&header, 36);
        if header[8..10] != [1, 0]
            || be16(&header, 10) != 3
            || depth == 0
            || root == 0
            || root >= nodes
            || size < MIN_BLOCK as usize
            || !size.is_power_of_two()
            || be16(&header, 34) != KEY_LENGTH
            || nodes * size as u64 != len
        {
            return Err(bad_tree());
        }
        Ok(Self {
            extents,
            read,
            block_size,
            root,
            depth,
            nodes,
            node: vec![0; size],
        })
    }

    pub(super) fn allocation_record(&mut self, start_block: u64) -> io::Result<[u8; 64]> {
        let key = (ALLOCATION_FILE_ID, 0, start_block);
        let mut index = self.root;
        for height in (1..=self.depth).rev() {
            if index == 0 || index >= self.nodes {
                return Err(bad_tree());
            }
            let offset = index * self.node.len() as u64;
            read_fork(
                &self.extents,
                self.block_size,
                self.read,
                offset,
                &mut self.node,
            )?;
            let leaf = height == 1;
            let value = find_record(&self.node, height, leaf, key)?;
            if leaf {
                return value.try_into().map_err(|_| bad_tree());
            }
            index = be32(value, 0);
        }
        Err(bad_tree())
    }
}

fn find_record(node: &[u8], height: usize, leaf: bool, key: (u64, u8, u64)) -> io::Result<&[u8]> {
    if usize::from(node[9]) != height || node[8] != if leaf { 0xff } else { 0 } {
        return Err(bad_tree());
    }
    let count = be16(node, 10);
    let table = node
        .len()
        .checked_sub(2 * (count + 1))
        .ok_or_else(bad_tree)?;
    let mut previous_key = None;
    let mut offset = be16(node, node.len() - 2);
    if offset != NODE_DESCRIPTOR || (!leaf && count < 2) {
        return Err(bad_tree());
    }
    let mut found = None;
    let record_len = 2 + KEY_LENGTH + if leaf { 64 } else { 4 };
    for index in 1..=count {
        let next = be16(node, node.len() - 2 * (index + 1));
        if next > table || next.checked_sub(offset) != Some(record_len) {
            return Err(bad_tree());
        }
        let record = &node[offset..next];
        if be16(record, 0) != KEY_LENGTH || !matches!(record[2], 0 | 0xff) {
            return Err(bad_tree());
        }
        let current = (be32(record, 4), record[2], be32(record, 8));
        if previous_key.is_some_and(|previous| previous >= current) {
            return Err(bad_tree());
        }
        if current == key || (!leaf && current < key) {
            found = Some(&record[2 + KEY_LENGTH..]);
        }
        previous_key = Some(current);
        offset = next;
    }
    found.ok_or_else(bad_tree)
}

fn read_fork(
    extents: &[Range<u64>],
    block_size: u64,
    read: &impl Fn(u64, &mut [u8]) -> io::Result<()>,
    mut offset: u64,
    mut out: &mut [u8],
) -> io::Result<()> {
    for extent in extents {
        let size = (extent.end - extent.start) * block_size;
        if offset >= size {
            offset -= size;
            continue;
        }
        let length = (size - offset).min(out.len() as u64) as usize;
        let (part, remaining) = out.split_at_mut(length);
        read(extent.start * block_size + offset, part)?;
        out = remaining;
        if out.is_empty() {
            return Ok(());
        }
        offset = 0;
    }
    Err(bad_tree())
}

fn bad_tree() -> io::Error {
    invalid("the HFS+ extents overflow B-tree is inconsistent")
}
