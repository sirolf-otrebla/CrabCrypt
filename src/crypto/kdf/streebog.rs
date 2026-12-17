use hmac::digest::{
    HashMarker, Output,
    block_buffer::Eager,
    consts::U64,
    core_api::{
        Block, BlockSizeUser, Buffer, BufferKindUser, CoreWrapper, FixedOutputCore, OutputSizeUser,
        UpdateCore,
    },
};
use streebog::{
    block_api::StreebogVarCore,
    digest::{
        block_api::{Buffer as GostBuffer, UpdateCore as GostUpdate, VariableOutputCore},
        common::hazmat::SerializableState,
    },
};
use zeroize::Zeroize;

pub(super) type Streebog512 = CoreWrapper<VeraCryptCore>;

#[derive(Clone)]
pub(super) struct VeraCryptCore {
    inner: StreebogVarCore,
    checksum: [u64; 8],
}

impl Default for VeraCryptCore {
    fn default() -> Self {
        Self {
            inner: StreebogVarCore::new(64).unwrap(),
            checksum: [0; 8],
        }
    }
}

impl Drop for VeraCryptCore {
    fn drop(&mut self) {
        self.checksum.zeroize();
    }
}

impl VeraCryptCore {
    fn add_to_checksum(&mut self, block: &[u8; 64]) {
        let mut carry = false;
        for (limb, word) in self.checksum.iter_mut().zip(block.as_chunks::<8>().0) {
            let (sum, overflow) = limb.overflowing_add(u64::from_le_bytes(*word));
            *limb = sum.wrapping_add(u64::from(carry));
            // VeraCrypt drops overflow from the incoming carry. Some volume keys depend on this.
            carry = overflow;
        }
    }
}

impl HashMarker for VeraCryptCore {}
impl BlockSizeUser for VeraCryptCore {
    type BlockSize = U64;
}
impl BufferKindUser for VeraCryptCore {
    type BufferKind = Eager;
}
impl OutputSizeUser for VeraCryptCore {
    type OutputSize = U64;
}

impl UpdateCore for VeraCryptCore {
    fn update_blocks(&mut self, blocks: &[Block<Self>]) {
        for block in blocks {
            let bytes: &[u8; 64] = block.as_ref();
            self.add_to_checksum(bytes);
            self.inner.update_blocks(std::slice::from_ref(bytes.into()));
        }
    }
}

impl FixedOutputCore for VeraCryptCore {
    fn finalize_fixed_core(&mut self, buffer: &mut Buffer<Self>, out: &mut Output<Self>) {
        let mut final_block = [0; 64];
        let tail = buffer.get_data();
        final_block[..tail.len()].copy_from_slice(tail);
        final_block[tail.len()] = 1;
        self.add_to_checksum(&final_block);

        // RustCrypto adds the padded block during finalization. Seed its serialized checksum
        // (after the 64-byte hash and 64-byte counter) with our desired sum minus that block.
        let mut state = self.inner.serialize();
        let mut borrow = false;
        for ((dst, &sum), word) in state[128..]
            .chunks_exact_mut(8)
            .zip(&self.checksum)
            .zip(final_block.as_chunks::<8>().0)
        {
            let (difference, word_borrow) = sum.overflowing_sub(u64::from_le_bytes(*word));
            let (difference, carry_borrow) = difference.overflowing_sub(u64::from(borrow));
            dst.copy_from_slice(&difference.to_le_bytes());
            borrow = word_borrow || carry_borrow;
        }
        let mut inner = StreebogVarCore::deserialize(&state).unwrap();
        let mut digest = Default::default();
        inner.finalize_variable_core(&mut GostBuffer::<StreebogVarCore>::new(tail), &mut digest);
        out.copy_from_slice(&digest);
        state.as_mut_slice().zeroize();
        digest.as_mut_slice().zeroize();
        final_block.zeroize();
    }
}

pub(super) fn matches_dropped_carry_vector() -> bool {
    use hmac::digest::Digest;
    let mut message = [0; 128];
    message[..16].fill(0xff);
    message[64] = 1;
    Streebog512::digest(message)[..]
        == [
            0xf0, 0x7f, 0x6f, 0xae, 0x81, 0x90, 0xe4, 0x9d, 0x54, 0xe6, 0x98, 0x5a, 0x30, 0x44,
            0xb3, 0x3d, 0xd8, 0xdb, 0x37, 0x08, 0x6b, 0x81, 0x83, 0x16, 0xcb, 0x19, 0xe2, 0x33,
            0xf1, 0xa5, 0x81, 0x08, 0xb1, 0x2e, 0x7f, 0x02, 0x74, 0x48, 0x32, 0x31, 0x1c, 0x09,
            0x44, 0x68, 0x70, 0xb4, 0xbb, 0x45, 0x4b, 0xb5, 0x4f, 0xa3, 0x41, 0x39, 0x2a, 0xfd,
            0xdd, 0x62, 0x25, 0x2b, 0xaf, 0x8a, 0x08, 0x09,
        ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn matches_veracrypt_dropped_carry_vector() {
        assert!(super::matches_dropped_carry_vector());
    }
}
