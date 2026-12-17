use aes::cipher::{
    Block, BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt, BlockCipherEncBackend,
    BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, Key, KeyInit, KeySizeUser,
    ParBlocksSizeUser,
    consts::{U1, U16, U32},
    inout::InOut,
};
use aes_software::{BlockDecrypt, BlockEncrypt, NewBlockCipher};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Adapts RustCrypto's software-only AES-256 to the cipher traits used by XTS.
pub(super) struct SoftwareAes256(aes_software::Aes256);

// These properties of the pinned provider are part of our key-erasure contract.
const _: () = {
    let word_bytes = if cfg!(target_pointer_width = "64") {
        8
    } else {
        4
    };
    assert!(std::mem::size_of::<aes_software::Aes256>() == 120 * word_bytes);
    assert!(!std::mem::needs_drop::<aes_software::Aes256>());
};

impl Zeroize for SoftwareAes256 {
    fn zeroize(&mut self) {
        // With force-soft, aes 0.7.5 stores only [u32; 120] or [u64; 120].
        // There are no pointers or destructors and an all-zero schedule is a valid value.
        unsafe { zeroize::zeroize_flat_type(&mut self.0) }
    }
}

impl Drop for SoftwareAes256 {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for SoftwareAes256 {}

impl KeySizeUser for SoftwareAes256 {
    type KeySize = U32;
}
impl BlockSizeUser for SoftwareAes256 {
    type BlockSize = U16;
}
impl ParBlocksSizeUser for SoftwareAes256 {
    type ParBlocksSize = U1;
}

impl KeyInit for SoftwareAes256 {
    fn new(key: &Key<Self>) -> Self {
        Self(aes_software::Aes256::new((&key.0).into()))
    }
}

impl BlockCipherEncrypt for SoftwareAes256 {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = U16>) {
        f.call(self);
    }
}

impl BlockCipherEncBackend for SoftwareAes256 {
    fn encrypt_block(&self, block: InOut<'_, '_, Block<Self>>) {
        self.0
            .encrypt_block((&mut block.into_out_with_copied_in().0).into());
    }
}

impl BlockCipherDecrypt for SoftwareAes256 {
    fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = U16>) {
        f.call(self);
    }
}

impl BlockCipherDecBackend for SoftwareAes256 {
    fn decrypt_block(&self, block: InOut<'_, '_, Block<Self>>) {
        self.0
            .decrypt_block((&mut block.into_out_with_copied_in().0).into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_schedule_is_erased() {
        fn schedule_bytes(cipher: &SoftwareAes256) -> &[u8] {
            // The pinned force-soft implementation holds one fully initialized integer array.
            unsafe {
                std::slice::from_raw_parts(
                    std::ptr::from_ref(&cipher.0).cast(),
                    std::mem::size_of_val(&cipher.0),
                )
            }
        }
        let mut cipher = SoftwareAes256::new(&[0xa5; 32].into());
        assert!(schedule_bytes(&cipher).iter().any(|&byte| byte != 0));
        cipher.zeroize();
        assert!(schedule_bytes(&cipher).iter().all(|&byte| byte == 0));
    }
}
