use super::{TestVector, hex_bytes, transform_vector_with_backend, vectors};
use crate::crypto::{
    ciphers::{AES, DATA_UNIT_SIZE, SUITES, Suite, XtsKey, hardware_allowed},
    kdf,
};
use sha2::{Digest, Sha256};
use std::io;

fn verify(passed: bool, algorithm: &str, operation: &str) -> io::Result<()> {
    if passed {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{algorithm} failed the {operation} self-test."
        )))
    }
}

fn raw_blocks(allow_hardware: bool) -> io::Result<()> {
    for &(cipher, key, plaintext, ciphertext) in vectors::BLOCKS {
        let mut test = TestVector {
            cipher: cipher.into(),
            key: key.into(),
            secondary_key: None,
            data_unit: 0,
            block: 0,
            data: plaintext.into(),
            decrypt: false,
        };
        verify(
            transform_vector_with_backend(&test, allow_hardware)? == ciphertext,
            cipher,
            "block encryption",
        )?;
        test.data = ciphertext.into();
        test.decrypt = true;
        verify(
            transform_vector_with_backend(&test, allow_hardware)? == plaintext,
            cipher,
            "block decryption",
        )?;
    }
    Ok(())
}

fn xts(allow_hardware: bool) -> io::Result<()> {
    let key = hex_bytes("reference key", vectors::CASCADE_KEY, 96)?;
    let aes = XtsKey::with_hardware_acceleration(AES, &key[..64], allow_hardware).unwrap();
    let clear: [u8; DATA_UNIT_SIZE] = std::array::from_fn(|n| n as u8);
    for &(unit, expected_digest) in vectors::IEEE_XTS {
        let mut data = clear;
        aes.encrypt_units(unit, &mut data)?;
        verify(
            format!("{:x}", Sha256::digest(data)) == expected_digest,
            "AES",
            "IEEE XTS encryption",
        )?;
        aes.decrypt_units(unit, &mut data)?;
        verify(data == clear, "AES", "IEEE XTS decryption")?;
    }

    let mut tweak_key: [u8; 96] = std::array::from_fn(|n| n as u8);
    tweak_key[..32].copy_from_slice(&key[32..64]);
    let clear: [u8; DATA_UNIT_SIZE * 4] = std::array::from_fn(|n| n as u8);
    verify(
        vectors::CASCADE_CHECKSUMS.len() == SUITES.len(),
        "XTS",
        "algorithm coverage",
    )?;
    for &(name, checksums) in vectors::CASCADE_CHECKSUMS {
        let suite: Suite = name.parse()?;
        let len = suite.key_len();
        let xts = XtsKey::with_hardware_acceleration(
            suite,
            &[&key[..len], &tweak_key[..len]].concat(),
            allow_hardware,
        )
        .unwrap();
        for (offset, checksum) in checksums.into_iter().enumerate() {
            let unit = 0xff_ffff_ffff - offset as u64;
            let mut data = clear;
            xts.encrypt_units(unit, &mut data)?;
            verify(
                crc32fast::hash(&data) == checksum,
                name,
                "four-sector XTS encryption",
            )?;
            xts.decrypt_units(unit, &mut data)?;
            verify(data == clear, name, "four-sector XTS decryption")?;
        }
    }
    Ok(())
}

fn key_derivation() -> io::Result<()> {
    for &(name, expected_digest) in vectors::PBKDF2 {
        let mut key = [0; 192];
        kdf::pbkdf2_key(
            name.parse()?,
            b"password",
            &[0x12, 0x34, 0x56, 0x78],
            5,
            &mut key,
        )?;
        verify(
            format!("{:x}", Sha256::digest(key)) == expected_digest,
            name,
            "PBKDF2",
        )?;
    }
    for (size, prefix) in [
        (
            32,
            "9e8789c8b42834220afc00085ac73acc308651216994abbfddd69b2592032efd",
        ),
        (
            192,
            "488d71bd716e6845aae6e22974182c20e9428d7b3d4bcf54046c3ebe80338f20",
        ),
    ] {
        let mut key = vec![0; size];
        kdf::argon2_key(b"password", b"somesalt", 1, &mut key)?;
        verify(
            key.starts_with(&hex_bytes("reference prefix", prefix, 32)?),
            "Argon2id",
            "key derivation",
        )?;
    }
    Ok(())
}

pub fn run_self_tests() -> io::Result<()> {
    raw_blocks(false)?;
    xts(false)?;
    if hardware_allowed() {
        raw_blocks(true)?;
        xts(true)?;
    }
    key_derivation()?;
    verify(kdf::streebog_self_test(), "Streebog", "checksum carry")?;
    // RFC 7693 Appendix A provides this BLAKE2b-512 digest.
    verify(
        format!("{:x}", blake2::Blake2b512::digest(b"abc"))
            == concat!(
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1",
                "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
            ),
        "BLAKE2b-512",
        "digest",
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn runtime_self_tests_match_the_reference_vectors() {
        super::run_self_tests().unwrap();
    }
}
