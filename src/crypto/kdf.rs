use std::{fmt, io, str::FromStr};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use blake2::Blake2s256;
use hmac::{Hmac, SimpleHmac};
use pbkdf2::pbkdf2;
use whirlpool::Whirlpool;
use zeroize::Zeroizing;

#[path = "kdf/streebog.rs"]
mod vc_streebog;
pub(super) fn streebog_self_test() -> bool {
    vc_streebog::matches_dropped_carry_vector()
}

pub const MAX_PIM: u32 = 2_147_468;
pub(super) const ARGON2_HEADER_KEY_SIZE: usize = 192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prf {
    Sha512,
    Sha256,
    Blake2s,
    Whirlpool,
    Streebog,
    Argon2id,
}

pub(crate) fn validate_new_pim(password: &[u8], pim: u32, prf: Prf) -> io::Result<()> {
    if pim > MAX_PIM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PIM exceeds the VeraCrypt maximum",
        ));
    }
    let default_pim = prf.effective_pim(0);
    if pim != 0 && pim < default_pim && (1..20).contains(&password.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Use a password of at least 20 UTF-8 bytes for a PIM below {default_pim}, or use the default PIM."
            ),
        ));
    }
    Ok(())
}

impl Prf {
    /// Resolve zero to this KDF's standard PIM for a non-system volume.
    pub fn effective_pim(self, pim: u32) -> u32 {
        match (pim, self) {
            (0, Self::Argon2id) => 12,
            (0, _) => 485,
            (pim, _) => pim,
        }
    }

    pub(super) fn iterations(self, pim: u32) -> io::Result<u32> {
        if pim > MAX_PIM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PIM exceeds the VeraCrypt maximum",
            ));
        }
        Ok(match self {
            Self::Argon2id => argon2_cost(pim).1,
            _ => 15_000 + 1_000 * self.effective_pim(pim),
        })
    }
    pub fn automatic() -> &'static [Self] {
        &[
            Self::Sha512,
            Self::Sha256,
            Self::Blake2s,
            Self::Whirlpool,
            Self::Streebog,
            Self::Argon2id,
        ]
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha512 => "sha512",
            Self::Sha256 => "sha256",
            Self::Blake2s => "blake2s",
            Self::Whirlpool => "whirlpool",
            Self::Streebog => "streebog",
            Self::Argon2id => "argon2id",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Sha512 => "HMAC-SHA-512",
            Self::Sha256 => "HMAC-SHA-256",
            Self::Blake2s => "HMAC-BLAKE2s-256",
            Self::Whirlpool => "HMAC-Whirlpool",
            Self::Streebog => "HMAC-Streebog",
            Self::Argon2id => "Argon2",
        }
    }
}

impl fmt::Display for Prf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Prf {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        Prf::automatic()
            .iter()
            .copied()
            .find(|prf| prf.name().eq_ignore_ascii_case(value))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("unknown KDF: {value}"))
            })
    }
}

pub(super) fn derive(
    prf: Prf,
    password: &[u8],
    salt: &[u8; 64],
    pim: u32,
    out: &mut [u8],
) -> io::Result<()> {
    let rounds = prf.iterations(pim)?;
    if prf == Prf::Argon2id {
        return argon2_header_key(password, salt, pim, out);
    }
    pbkdf2_key(prf, password, salt, rounds, out)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub(super) fn derive_system(
    prf: Prf,
    password: &[u8],
    salt: &[u8; 64],
    pim: u32,
    out: &mut [u8],
) -> io::Result<()> {
    if pim > u16::MAX.into() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "system encryption PIM must be 0 through 65535",
        ));
    }
    match prf {
        Prf::Sha256 | Prf::Blake2s => {
            let rounds = boot_rounds(pim);
            pbkdf2_key(prf, password, salt, rounds, out)
        }
        Prf::Argon2id => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Argon2id is unavailable for system-encrypted partitions",
        )),
        _ => derive(prf, password, salt, pim, out),
    }
}

pub(super) fn boot_rounds(pim: u32) -> u32 {
    if pim == 0 { 200_000 } else { 2048 * pim }
}

pub(super) fn pbkdf2_key(
    prf: Prf,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out: &mut [u8],
) -> io::Result<()> {
    let result = match prf {
        #[cfg(target_os = "macos")]
        Prf::Sha512 => return common_crypto_pbkdf2(5, password, salt, rounds, out),
        #[cfg(target_os = "macos")]
        Prf::Sha256 => return common_crypto_pbkdf2(3, password, salt, rounds, out),
        #[cfg(not(target_os = "macos"))]
        Prf::Sha512 => pbkdf2::<Hmac<sha2::Sha512>>(password, salt, rounds, out),
        #[cfg(not(target_os = "macos"))]
        Prf::Sha256 => pbkdf2::<Hmac<sha2::Sha256>>(password, salt, rounds, out),
        Prf::Blake2s => pbkdf2::<SimpleHmac<Blake2s256>>(password, salt, rounds, out),
        Prf::Whirlpool => pbkdf2::<Hmac<Whirlpool>>(password, salt, rounds, out),
        Prf::Streebog => pbkdf2::<Hmac<vc_streebog::Streebog512>>(password, salt, rounds, out),
        Prf::Argon2id => unreachable!("Argon2 uses its own derivation function"),
    };
    result.map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid HMAC key"))
}

#[cfg(target_os = "macos")]
#[link(name = "System")]
unsafe extern "C" {
    fn CCKeyDerivationPBKDF(
        algorithm: u32,
        password: *const u8,
        password_len: usize,
        salt: *const u8,
        salt_len: usize,
        prf: u32,
        rounds: u32,
        out: *mut u8,
        out_len: usize,
    ) -> i32;
}

#[cfg(target_os = "macos")]
fn common_crypto_pbkdf2(
    prf: u32,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out: &mut [u8],
) -> io::Result<()> {
    const K_CC_PBKDF2: u32 = 2;
    // CommonCrypto borrows each slice only for this call and writes exactly out.len() bytes.
    let status = unsafe {
        CCKeyDerivationPBKDF(
            K_CC_PBKDF2,
            password.as_ptr(),
            password.len(),
            salt.as_ptr(),
            salt.len(),
            prf,
            rounds,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    match status {
        0 => Ok(()),
        _ => Err(io::Error::other(format!(
            "CommonCrypto PBKDF2 failed ({status})"
        ))),
    }
}

fn argon2_cost(pim: u32) -> (u32, u32) {
    let pim = Prf::Argon2id.effective_pim(pim);
    let kib = (64 + (pim.min(31) - 1) * 32) * 1024;
    let passes = if pim <= 31 {
        3 + (pim - 1) / 3
    } else {
        pim - 18
    };
    (kib, passes)
}

fn argon2_header_key(password: &[u8], salt: &[u8], pim: u32, out: &mut [u8]) -> io::Result<()> {
    // Argon2 encodes the output length in its input. Every VeraCrypt cipher uses the 192-byte derivation.
    let mut full_key = Zeroizing::new([0u8; ARGON2_HEADER_KEY_SIZE]);
    argon2_key(password, salt, pim, &mut *full_key)?;
    out.copy_from_slice(&full_key[..out.len()]);
    Ok(())
}

pub(crate) fn streebog_digest(data: &[u8]) -> [u8; 64] {
    use hmac::digest::Digest;
    vc_streebog::Streebog512::digest(data).into()
}

pub(super) fn argon2_key(password: &[u8], salt: &[u8], pim: u32, out: &mut [u8]) -> io::Result<()> {
    let (kib, passes) = argon2_cost(pim);
    let params = Params::new(kib, passes, 1, Some(out.len()))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut workspace = Zeroizing::new(vec![Block::default(); params.block_count()]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, out, &mut **workspace)
        .map_err(|e| io::Error::other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_prfs_match_independent_pbkdf2_vectors() {
        for (prf, pim, expected) in [
            (Prf::Sha256, 0, "acd53903416c2bc73b9b67b4a072c644"),
            (Prf::Sha256, 7, "b2f330405e24396689d3ffb47003e94d"),
            (Prf::Blake2s, 0, "f4f94d4d01637e0c08b5449e628c0d4b"),
            (Prf::Blake2s, 7, "6aaf1102e6cbf8f2f7fea65f6964470d"),
        ] {
            let mut key = [0; 16];
            derive_system(
                prf,
                b"public-inactive-system-fixture",
                &[b's'; 64],
                pim,
                &mut key,
            )
            .unwrap();
            let actual: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(actual, expected);
        }
        assert!(derive_system(Prf::Sha512, b"test", &[0; 64], 65536, &mut [0; 16]).is_err());
    }

    #[test]
    fn veracrypt_multiblock_pbkdf2_vectors() {
        // First and last four bytes of VeraCrypt EncryptionTest::TestPkcs5's 192-byte vectors.
        for (prf, first, last) in [
            (
                Prf::Sha512,
                [0x13, 0x64, 0xae, 0xf8],
                [0x71, 0xfc, 0x55, 0x1a],
            ),
            (
                Prf::Sha256,
                [0xf2, 0xa0, 0x4f, 0xb2],
                [0xda, 0x8e, 0xce, 0x85],
            ),
            (
                Prf::Blake2s,
                [0x8d, 0x51, 0xfa, 0x31],
                [0x36, 0xb5, 0xff, 0x24],
            ),
            (
                Prf::Whirlpool,
                [0x50, 0x7c, 0x36, 0x6f],
                [0x82, 0x74, 0xe3, 0x90],
            ),
            (
                Prf::Streebog,
                [0xd0, 0x53, 0xa2, 0x30],
                [0x7f, 0x07, 0xa2, 0xea],
            ),
        ] {
            let mut key = [0; 192];
            pbkdf2_key(prf, b"password", &[0x12, 0x34, 0x56, 0x78], 5, &mut key).unwrap();
            assert_eq!(&key[..4], first, "{prf}");
            assert_eq!(&key[188..], last, "{prf}");
        }
    }

    #[test]
    fn argon2_matches_veracrypt_pim_one_header_key() {
        let mut prefix = [0; 32];
        argon2_header_key(b"password", b"somesalt", 1, &mut prefix).unwrap();
        assert_eq!(
            prefix,
            [
                0x48, 0x8d, 0x71, 0xbd, 0x71, 0x6e, 0x68, 0x45, 0xaa, 0xe6, 0xe2, 0x29, 0x74, 0x18,
                0x2c, 0x20, 0xe9, 0x42, 0x8d, 0x7b, 0x3d, 0x4b, 0xcf, 0x54, 0x04, 0x6c, 0x3e, 0xbe,
                0x80, 0x33, 0x8f, 0x20
            ]
        );
    }

    #[test]
    fn argon2_default_and_memory_cap_follow_veracrypt() {
        assert_eq!(argon2_cost(0), (416 * 1024, 6));
        assert_eq!(argon2_cost(31), (1024 * 1024, 13));
        assert_eq!(argon2_cost(32), (1024 * 1024, 14));
    }
}
