mod ciphers;
mod create;
pub mod diagnostics;
#[path = "headers.rs"]
pub mod headers;
mod kdf;
mod software_aes;

use std::io::{self, Error, ErrorKind};
use zeroize::Zeroizing;

pub use ciphers::Suite as CipherSuite;
use ciphers::{SUITES, Suite, XtsKey};
pub use ciphers::{aes_hardware_enabled, set_hardware_acceleration};
pub(crate) use create::{HEADER_GROUP_SIZE, NewVolumeKeys, VolumeLayout};
pub(crate) use kdf::streebog_digest;
pub(crate) use kdf::validate_new_pim;
pub use kdf::{MAX_PIM, Prf};

const SALT_LEN: usize = 64;
const HEADER_LEN: usize = 512;
const BODY_LEN: usize = HEADER_LEN - SALT_LEN;
const MAX_HEADER_KEY: usize = 192;
const SINGLE_CIPHER_KEY: usize = 64;
const MIN_REQUIRED_VERSION_V2: u16 = 0x010b;
const REFERENCE_VERSION: u16 = 0x0126;

pub struct VolumeKey {
    pub data_offset: u64,
    pub data_len: u64,
    pub sector_size: u32,
    pub hidden: bool,
    required_version: u16,
    cipher: Suite,
    key: XtsKey,
}

impl VolumeKey {
    pub(crate) fn data_key_bits(&self) -> usize {
        self.cipher.key_len() * 8
    }

    pub(crate) fn has_backup_header(&self) -> bool {
        self.required_version >= MIN_REQUIRED_VERSION_V2
    }

    pub fn cipher_name(&self) -> &'static str {
        self.cipher.name()
    }

    /// XTS numbers each 512-byte unit from the beginning of the encrypted host.
    pub fn decrypt_units(&self, first_unit: u64, data: &mut [u8]) -> io::Result<()> {
        self.key.decrypt_units(first_unit, data)
    }

    pub fn encrypt_units(&self, first_unit: u64, data: &mut [u8]) -> io::Result<()> {
        self.key.encrypt_units(first_unit, data)
    }
}

pub fn unlock_header(
    header: &[u8; HEADER_LEN],
    password: &[u8],
    pim: u32,
    prf: Prf,
) -> io::Result<Option<VolumeKey>> {
    Ok(unlock_header_material(header, password, pim, prf)?.map(|header| header.key))
}

pub(crate) fn unlock_automatic_header(
    header: &[u8; HEADER_LEN],
    password: &[u8],
    pim: u32,
    accept: impl Fn(&VolumeKey) -> bool,
) -> io::Result<Option<(VolumeKey, Prf)>> {
    validate_password(password)?;
    let single_cipher =
        |prf| derive_and_probe(header, password, pim, prf, SINGLE_CIPHER_KEY, 0, None);
    let cascades = |prf| {
        derive_and_probe(
            header,
            password,
            pim,
            prf,
            MAX_HEADER_KEY,
            SINGLE_CIPHER_KEY,
            None,
        )
    };

    // Try single ciphers with both SHA-based KDFs before deriving cascade keys.
    let sha512 = match single_cipher(Prf::Sha512)? {
        Some(material) if accept(&material.key) => {
            return Ok(Some((material.key, Prf::Sha512)));
        }
        material => material.is_some(),
    };
    let sha256 = match single_cipher(Prf::Sha256) {
        Ok(Some(material)) if accept(&material.key) => {
            return Ok(Some((material.key, Prf::Sha256)));
        }
        result => result.map(|material| material.is_some()),
    };

    if !sha512
        && let Some(material) = cascades(Prf::Sha512)?
        && accept(&material.key)
    {
        return Ok(Some((material.key, Prf::Sha512)));
    }
    if !sha256?
        && let Some(material) = cascades(Prf::Sha256)?
        && accept(&material.key)
    {
        return Ok(Some((material.key, Prf::Sha256)));
    }

    for &prf in Prf::automatic() {
        if !matches!(prf, Prf::Sha512 | Prf::Sha256)
            && let Some(key) = unlock_header(header, password, pim, prf)?
            && accept(&key)
        {
            return Ok(Some((key, prf)));
        }
    }
    Ok(None)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub(crate) fn unlock_system_header(
    header: &[u8; HEADER_LEN],
    password: &[u8],
    pim: u32,
    prf: Prf,
) -> io::Result<Option<(VolumeKey, u64)>> {
    let mut material = unlock_scoped_header(header, password, pim, prf, Some(kdf::derive_system))?;
    // Windows EFI and the Unix inactive-system reader use different Streebog iteration counts.
    if prf == Prf::Streebog && material.is_none() {
        material = unlock_scoped_header(
            header,
            password,
            pim,
            prf,
            Some(|prf, password, salt, pim, out| {
                kdf::pbkdf2_key(prf, password, salt, kdf::boot_rounds(pim), out)
            }),
        )?;
    }
    Ok(material.map(|material| (material.key, u64::from_be_bytes(field(&material.body, 52)))))
}

struct HeaderMaterial {
    key: VolumeKey,
    body: Zeroizing<[u8; BODY_LEN]>,
}

fn unlock_header_material(
    header: &[u8; HEADER_LEN],
    password: &[u8],
    pim: u32,
    prf: Prf,
) -> io::Result<Option<HeaderMaterial>> {
    unlock_scoped_header(header, password, pim, prf, None)
}

type HeaderDerivation = fn(Prf, &[u8], &[u8; SALT_LEN], u32, &mut [u8]) -> io::Result<()>;

fn unlock_scoped_header(
    header: &[u8; HEADER_LEN],
    password: &[u8],
    pim: u32,
    prf: Prf,
    system_derivation: Option<HeaderDerivation>,
) -> io::Result<Option<HeaderMaterial>> {
    validate_password(password)?;
    // PBKDF2 has a stable prefix. Argon2id commits to the full output length.
    let already_tried = if prf == Prf::Argon2id {
        0
    } else {
        let material = derive_and_probe(
            header,
            password,
            pim,
            prf,
            SINGLE_CIPHER_KEY,
            0,
            system_derivation,
        )?;
        if material.is_some() {
            return Ok(material);
        }
        SINGLE_CIPHER_KEY
    };
    derive_and_probe(
        header,
        password,
        pim,
        prf,
        MAX_HEADER_KEY,
        already_tried,
        system_derivation,
    )
}

fn derive_and_probe(
    header: &[u8; HEADER_LEN],
    password: &[u8],
    pim: u32,
    prf: Prf,
    derive_len: usize,
    already_tried: usize,
    system_derivation: Option<HeaderDerivation>,
) -> io::Result<Option<HeaderMaterial>> {
    let system = system_derivation.is_some();
    let derive = system_derivation.unwrap_or(kdf::derive);
    let (salt, encrypted_body) = header.split_first_chunk::<SALT_LEN>().unwrap();
    let mut derived = Zeroizing::new([0; MAX_HEADER_KEY]);
    let derived = &mut derived[..derive_len];
    derive(prf, password, salt, pim, derived)?;
    probe_suites(encrypted_body, derived, already_tried, system)
}

pub(crate) fn validate_password(password: &[u8]) -> io::Result<()> {
    if password.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput, EmptyPassword));
    }
    if password.len() > 128 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "VeraCrypt passwords must contain 1 to 128 bytes",
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub struct EmptyPassword;

impl std::fmt::Display for EmptyPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VeraCrypt passwords must contain 1 to 128 bytes")
    }
}

impl std::error::Error for EmptyPassword {}

fn probe_suites(
    encrypted_body: &[u8],
    derived: &[u8],
    already_tried: usize,
    system: bool,
) -> io::Result<Option<HeaderMaterial>> {
    let mut body = Zeroizing::new([0; BODY_LEN]);
    for &suite in SUITES {
        let key_len = 2 * suite.key_len();
        if key_len <= already_tried || key_len > derived.len() {
            continue;
        }
        let header_cipher = XtsKey::new(suite, &derived[..key_len]).unwrap();
        body.copy_from_slice(encrypted_body);
        header_cipher.decrypt_header(&mut body);
        if let Some(volume) = parse_header(&body, suite, system)? {
            return Ok(Some(HeaderMaterial { key: volume, body }));
        }
    }
    Ok(None)
}

fn parse_header(
    body: &[u8; BODY_LEN],
    suite: Suite,
    system: bool,
) -> io::Result<Option<VolumeKey>> {
    if &body[..4] != b"VERA" {
        return Ok(None);
    }

    let version = u16::from_be_bytes(field(body, 4));
    if version == 0 {
        return Ok(None);
    }
    if version > 5 {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "unsupported VeraCrypt header version",
        ));
    }
    if version >= 4 && crc32fast::hash(&body[..188]) != u32::from_be_bytes(field(body, 188)) {
        return Ok(None);
    }
    let key_area = &body[192..];
    if crc32fast::hash(key_area) != u32::from_be_bytes(field(body, 8)) {
        return Ok(None);
    }

    let required_version = u16::from_be_bytes(field(body, 6));
    if required_version > REFERENCE_VERSION {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "unsupported VeraCrypt volume layout",
        ));
    }
    let flags = u32::from_be_bytes(field(body, 60));
    if !system && flags & 1 != 0 {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "select the partition and use the system encryption mount option",
        ));
    }
    let data_len = u64::from_be_bytes(field(body, 36));
    if !system
        && required_version >= MIN_REQUIRED_VERSION_V2
        && u64::from_be_bytes(field(body, 52)) != data_len
    {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "partially encrypted volumes are unsupported",
        ));
    }
    let sector_size = if version < 5 {
        512
    } else {
        u32::from_be_bytes(field(body, 64))
    };
    if !(512..=4096).contains(&sector_size) || !sector_size.is_multiple_of(512) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid VeraCrypt sector size",
        ));
    }
    let key = XtsKey::new(suite, &key_area[..2 * suite.key_len()]).unwrap();
    Ok(Some(VolumeKey {
        data_offset: u64::from_be_bytes(field(body, 44)),
        data_len,
        sector_size,
        hidden: u64::from_be_bytes(field(body, 28)) != 0,
        required_version,
        cipher: suite,
        key,
    }))
}

fn field<const N: usize>(body: &[u8; BODY_LEN], offset: usize) -> [u8; N] {
    *body[offset..].first_chunk().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_body() -> [u8; BODY_LEN] {
        let mut body = [0; BODY_LEN];
        body[..4].copy_from_slice(b"VERA");
        body[4..6].copy_from_slice(&5_u16.to_be_bytes());
        body[6..8].copy_from_slice(&0x010b_u16.to_be_bytes());
        body[36..44].copy_from_slice(&1_048_576_u64.to_be_bytes());
        body[44..52].copy_from_slice(&131_072_u64.to_be_bytes());
        body[52..60].copy_from_slice(&1_048_576_u64.to_be_bytes());
        body[64..68].copy_from_slice(&4096_u32.to_be_bytes());
        for (i, byte) in body[192..].iter_mut().enumerate() {
            *byte = i as u8;
        }
        let key_crc = crc32fast::hash(&body[192..]);
        body[8..12].copy_from_slice(&key_crc.to_be_bytes());
        update_header_crc(&mut body);
        body
    }

    fn update_header_crc(body: &mut [u8; BODY_LEN]) {
        let crc = crc32fast::hash(&body[..188]);
        body[188..192].copy_from_slice(&crc.to_be_bytes());
    }

    #[test]
    fn rejects_headers_requiring_a_version_newer_than_the_reference_release() {
        let mut body = valid_body();
        for (minimum, accepted) in [(0x0126_u16, true), (0x0127, false)] {
            body[6..8].copy_from_slice(&minimum.to_be_bytes());
            update_header_crc(&mut body);
            for system in [false, true] {
                let parsed = parse_header(&body, SUITES[0], system);
                if accepted {
                    assert!(parsed.unwrap().is_some());
                } else {
                    assert_eq!(parsed.err().unwrap().kind(), ErrorKind::Unsupported);
                }
            }
        }
    }

    #[test]
    fn reads_big_endian_geometry_and_hidden_volume_size() {
        let mut body = valid_body();
        let normal = parse_header(&body, SUITES[0], false).unwrap().unwrap();
        assert_eq!(normal.data_len, 1_048_576);
        assert_eq!(normal.data_offset, 131_072);
        assert_eq!(normal.sector_size, 4096);
        assert!(!normal.hidden);

        body[28..36].copy_from_slice(&1_048_576_u64.to_be_bytes());
        update_header_crc(&mut body);
        assert!(
            parse_header(&body, SUITES[0], false)
                .unwrap()
                .unwrap()
                .hidden
        );
    }

    #[test]
    fn both_veracrypt_checksums_cover_their_full_regions() {
        for offset in [187, 188, 192, BODY_LEN - 1] {
            let mut body = valid_body();
            body[offset] ^= 1;
            assert!(parse_header(&body, SUITES[0], false).unwrap().is_none());
        }
    }

    #[test]
    fn pre_v5_header_uses_legacy_sector_size() {
        let mut body = valid_body();
        body[4..6].copy_from_slice(&4_u16.to_be_bytes());
        update_header_crc(&mut body);
        assert_eq!(
            parse_header(&body, SUITES[0], false)
                .unwrap()
                .unwrap()
                .sector_size,
            512
        );
    }

    #[test]
    fn refuses_system_and_incomplete_volumes_before_decrypting_data() {
        let mut body = valid_body();
        body[60..64].copy_from_slice(&1_u32.to_be_bytes());
        update_header_crc(&mut body);
        assert!(
            matches!(parse_header(&body, SUITES[0], false), Err(e) if e.kind() == ErrorKind::Unsupported)
        );
        body[60..64].fill(0);
        body[52..60].fill(0);
        update_header_crc(&mut body);
        assert!(
            matches!(parse_header(&body, SUITES[0], false), Err(e) if e.kind() == ErrorKind::Unsupported)
        );
    }
}
