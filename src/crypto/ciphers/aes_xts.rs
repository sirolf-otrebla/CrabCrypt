use super::{DATA_UNIT_SIZE, Layer};
use aes::{
    Aes256,
    cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit, consts::U16},
};
use xts_mode::get_tweak_default;
use zeroize::Zeroizing;

type Block = Array<u8, U16>;

pub(super) struct AesXts {
    data: Aes256,
    tweak: Aes256,
}

impl AesXts {
    pub(super) fn new(data_key: &[u8], tweak_key: &[u8]) -> Self {
        Self {
            data: Aes256::new_from_slice(data_key).expect("256-bit data key"),
            tweak: Aes256::new_from_slice(tweak_key).expect("256-bit tweak key"),
        }
    }

    fn transform<const DECRYPT: bool>(&self, first_unit: u64, data: &mut [u8]) {
        let mut masks = Zeroizing::new([0u128; DATA_UNIT_SIZE / size_of::<Block>()]);
        for (index, unit) in data.chunks_mut(DATA_UNIT_SIZE).enumerate() {
            let mut initial = get_tweak_default(u128::from(first_unit) + index as u128);
            self.tweak.encrypt_block(&mut initial);
            let mut mask = u128::from_le_bytes(initial.0);
            let (blocks, tail) = Block::slice_as_chunks_mut(unit);
            assert!(
                tail.is_empty(),
                "VeraCrypt XTS input consists of full AES blocks"
            );
            let masks = &mut masks[..blocks.len()];
            for (block, saved) in blocks.iter_mut().zip(masks.iter_mut()) {
                *saved = mask;
                block.0 = (u128::from_le_bytes(block.0) ^ mask).to_le_bytes();
                // Multiply by x in GF(2^128), reducing with the XTS polynomial.
                mask = (mask << 1) ^ (0u128.wrapping_sub(mask >> 127) & 0x87);
            }
            if DECRYPT {
                self.data.decrypt_blocks(blocks);
            } else {
                self.data.encrypt_blocks(blocks);
            }
            for (block, &mask) in blocks.iter_mut().zip(masks.iter()) {
                block.0 = (u128::from_le_bytes(block.0) ^ mask).to_le_bytes();
            }
        }
    }
}

impl Layer for AesXts {
    fn decrypt(&self, first_unit: u64, data: &mut [u8]) {
        self.transform::<true>(first_unit, data);
    }

    fn encrypt(&self, first_unit: u64, data: &mut [u8]) {
        self.transform::<false>(first_unit, data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xts_mode::Xts128;

    #[test]
    fn batches_match_the_reference_for_headers_and_multiple_data_units() {
        let data_key = [0x6e; 32];
        let tweak_key = [0x41; 32];
        let reference = Xts128::new(
            Aes256::new(&data_key.into()),
            Aes256::new(&tweak_key.into()),
        );
        let batch = AesXts::new(&data_key, &tweak_key);
        for (start, length) in [
            (0, 448),
            (0, 64 * 1024 - 64),
            (u64::MAX - 2, 3 * DATA_UNIT_SIZE),
        ] {
            let plaintext: Vec<_> = (0..length).map(|i| (i ^ (i >> 8)) as u8).collect();
            let mut encrypted = plaintext.clone();
            reference.encrypt(start, &mut encrypted);
            let mut actual = plaintext.clone();
            batch.encrypt(start, &mut actual);
            assert_eq!(actual, encrypted);
            batch.decrypt(start, &mut encrypted);
            assert_eq!(encrypted, plaintext);
        }
    }
}
