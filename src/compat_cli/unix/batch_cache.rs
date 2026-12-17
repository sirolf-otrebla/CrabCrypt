use crate::password_cache::{CAPACITY, LockedSlots, MAXIMUM_PASSWORD_BYTES};
use std::io::{self, Read, Write};
use zeroize::Zeroize;

/// The final slot receives a candidate for insertion without allocating a pageable copy.
pub(super) struct BatchCache {
    slots: LockedSlots,
    order: Vec<(usize, usize)>,
}

impl BatchCache {
    pub(super) fn for_mount(
        cache: &mut Option<Self>,
        enabled: bool,
    ) -> io::Result<Option<&mut Self>> {
        if enabled && cache.is_none() {
            *cache = Some(Self::new()?);
        }
        Ok(cache.as_mut())
    }

    fn new() -> io::Result<Self> {
        Ok(Self {
            slots: LockedSlots::new()?,
            order: Vec::with_capacity(CAPACITY),
        })
    }

    pub(super) fn send(&self, output: &mut impl Write, reuse: bool) -> io::Result<()> {
        let entries = if reuse { self.order.as_slice() } else { &[] };
        output.write_all(&[entries.len() as u8])?;
        for &(slot, len) in entries {
            output.write_all(&[len as u8])?;
            output.write_all(&self.slots[slot][..len])?;
        }
        Ok(())
    }

    pub(super) fn accept(&mut self, input: &mut impl Read) -> io::Result<()> {
        let mut header = [0];
        input.read_exact(&mut header)?;
        let len = usize::from(header[0]);
        if len == 0 {
            return Ok(());
        }
        if len > MAXIMUM_PASSWORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid password cache response from the mount worker.",
            ));
        }
        let (entries, scratch) = self.slots.split_at_mut(CAPACITY);
        let incoming = &mut scratch[0][..len];
        let result = input.read_exact(incoming);
        if result.is_ok() {
            let pos = self
                .order
                .iter()
                .position(|&(slot, n)| n == len && entries[slot][..n] == *incoming);
            let slot = if let Some(pos) = pos {
                self.order.remove(pos).0
            } else if self.order.len() == CAPACITY {
                self.order.pop().unwrap().0
            } else {
                self.order.len()
            };
            entries[slot].zeroize();
            entries[slot][..len].copy_from_slice(incoming);
            self.order.insert(0, (slot, len));
        }
        incoming.zeroize();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_mounts_deduplicate_and_evict_in_reference_order() {
        let mut cache = BatchCache::new().unwrap();
        for input in [1, 2, 3, 4, 1, 5] {
            cache.accept(&mut &[2, 0, input][..]).unwrap();
        }
        cache.accept(&mut &[0][..]).unwrap();
        let mut frame = Vec::new();
        cache.send(&mut frame, true).unwrap();
        assert_eq!(frame, [4, 2, 0, 5, 2, 0, 1, 2, 0, 4, 2, 0, 3]);
        frame.clear();
        cache.send(&mut frame, false).unwrap();
        assert_eq!(frame, [0]);
    }
}
