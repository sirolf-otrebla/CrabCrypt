use super::ciphers::{DATA_UNIT_SIZE, Suite, XtsKey};
use super::{BODY_LEN, MAX_HEADER_KEY, Prf, SALT_LEN, kdf, validate_password};
use crate::entropy::Entropy;
use std::io;
use zeroize::Zeroizing;

const HEADER_SLOT_SIZE: usize = crate::HEADER_SLOT as usize;
pub(crate) const HEADER_GROUP_SIZE: usize = 2 * HEADER_SLOT_SIZE;
const KEY_AREA: usize = 192;
const HEADER_CRC: usize = 188;

pub(crate) struct VolumeLayout {
    pub data_len: u64,
    pub hidden_offset: Option<u64>,
    pub sector_size: u32,
}

pub(crate) struct NewVolumeKeys {
    data_key: XtsKey,
    free_space_key: XtsKey,
    primary: Vec<u8>,
    backup: Vec<u8>,
}

impl NewVolumeKeys {
    pub(crate) fn generate(
        password: &[u8],
        layout: VolumeLayout,
        suite: Suite,
        prf: Prf,
        pim: u32,
        entropy: &mut Entropy,
    ) -> io::Result<Self> {
        let VolumeLayout {
            data_len,
            hidden_offset,
            sector_size,
        } = layout;
        validate_password(password)?;
        if !(512..=4096).contains(&sector_size)
            || !sector_size.is_multiple_of(DATA_UNIT_SIZE as u32)
            || !(HEADER_GROUP_SIZE as u64).is_multiple_of(u64::from(sector_size))
            || data_len == 0
            || !data_len.is_multiple_of(u64::from(sector_size))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid VeraCrypt data or sector size",
            ));
        }

        let mut body = Zeroizing::new([0; BODY_LEN]);
        body[..4].copy_from_slice(b"VERA");
        body[4..6].copy_from_slice(&5_u16.to_be_bytes());
        body[6..8].copy_from_slice(&0x010b_u16.to_be_bytes());
        if hidden_offset.is_some() {
            body[28..36].copy_from_slice(&data_len.to_be_bytes());
        }
        body[36..44].copy_from_slice(&data_len.to_be_bytes());
        let offset = hidden_offset.unwrap_or(HEADER_GROUP_SIZE as u64);
        body[44..52].copy_from_slice(&offset.to_be_bytes());
        body[52..60].copy_from_slice(&data_len.to_be_bytes());
        body[64..68].copy_from_slice(&sector_size.to_be_bytes());

        let key_len = 2 * suite.key_len();
        let data_key = generate_xts_key(suite, &mut body[KEY_AREA..KEY_AREA + key_len], entropy)?;
        let key_crc = crc32fast::hash(&body[KEY_AREA..]);
        body[8..12].copy_from_slice(&key_crc.to_be_bytes());
        let header_crc = crc32fast::hash(&body[..HEADER_CRC]);
        body[HEADER_CRC..KEY_AREA].copy_from_slice(&header_crc.to_be_bytes());

        Ok(Self {
            data_key,
            free_space_key: generate_xts_key(
                suite,
                &mut Zeroizing::new([0u8; MAX_HEADER_KEY])[..key_len],
                entropy,
            )?,
            primary: header_group(&body, password, suite, prf, pim, entropy)?,
            backup: header_group(&body, password, suite, prf, pim, entropy)?,
        })
    }

    pub(crate) fn primary_header_group(&self) -> &[u8] {
        &self.primary
    }

    pub(crate) fn backup_header_group(&self) -> &[u8] {
        &self.backup
    }

    pub(crate) fn encrypt_units(&self, first_unit: u64, data: &mut [u8]) -> io::Result<()> {
        self.data_key.encrypt_units(first_unit, data)
    }

    pub(crate) fn initialize_free_units(&self, first_unit: u64, data: &mut [u8]) -> io::Result<()> {
        data.fill(0);
        self.free_space_key.encrypt_units(first_unit, data)
    }
}

fn generate_xts_key(suite: Suite, bytes: &mut [u8], entropy: &mut Entropy) -> io::Result<XtsKey> {
    entropy.fill(bytes)?;
    let (data, tweak) = bytes.split_at(suite.key_len());
    if data == tweak {
        return Err(io::Error::other(
            "random generator returned identical XTS keys",
        ));
    }
    Ok(XtsKey::new(suite, bytes).unwrap())
}

fn header_group(
    body: &[u8; BODY_LEN],
    password: &[u8],
    suite: Suite,
    prf: Prf,
    pim: u32,
    entropy: &mut Entropy,
) -> io::Result<Vec<u8>> {
    let mut group = vec![0; HEADER_GROUP_SIZE];
    let (normal_slot, hidden_slot) = group.split_at_mut(HEADER_SLOT_SIZE);
    entropy.fill(hidden_slot)?;
    encrypt_header_slot(normal_slot, body, password, suite, prf, pim, entropy)?;
    Ok(group)
}

pub(super) fn encrypt_header_slot(
    slot: &mut [u8],
    body: &[u8; BODY_LEN],
    password: &[u8],
    suite: Suite,
    prf: Prf,
    pim: u32,
    entropy: &mut Entropy,
) -> io::Result<()> {
    let (salt, encrypted_body) = slot.split_first_chunk_mut::<SALT_LEN>().unwrap();
    entropy.fill(salt)?;
    let mut header_key = Zeroizing::new([0; MAX_HEADER_KEY]);
    let key = &mut header_key[..2 * suite.key_len()];
    kdf::derive(prf, password, salt, pim, key)?;
    let cipher = XtsKey::new(suite, key).unwrap();
    encrypted_body.fill(0);
    encrypted_body[..BODY_LEN].copy_from_slice(body);
    cipher.encrypt_header(encrypted_body);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{HEADER_LEN, unlock_automatic_header, unlock_header};

    #[test]
    fn creates_every_cipher_with_the_selected_kdf() {
        let password = b"fixture for the creation matrix";
        for (&suite, &prf) in Suite::available()
            .iter()
            .zip(Prf::automatic().iter().cycle())
        {
            let layout = VolumeLayout {
                data_len: 4096,
                sector_size: 512,
                hidden_offset: None,
            };
            let keys =
                NewVolumeKeys::generate(password, layout, suite, prf, 1, &mut Entropy::default())
                    .unwrap();
            let header = keys.primary_header_group().first_chunk().unwrap();
            let opened = unlock_header(header, password, 1, prf).unwrap().unwrap();
            assert_eq!(opened.cipher_name(), suite.name());
            let mut encrypted = [0x71; 1024];
            keys.encrypt_units(256, &mut encrypted).unwrap();
            opened.decrypt_units(256, &mut encrypted).unwrap();
            assert!(encrypted.iter().all(|b| *b == 0x71));
        }
    }

    #[test]
    fn automatically_unlocks_sha_based_cipher_cascades() {
        let password = b"fixture for automatic cascade detection";
        let suite: Suite = "AES-Twofish-Serpent".parse().unwrap();
        for prf in [Prf::Sha512, Prf::Sha256] {
            let layout = VolumeLayout {
                data_len: 4096,
                sector_size: 512,
                hidden_offset: None,
            };
            let keys =
                NewVolumeKeys::generate(password, layout, suite, prf, 1, &mut Entropy::default())
                    .unwrap();
            let header = keys.primary_header_group().first_chunk().unwrap();
            let (opened, detected) = unlock_automatic_header(header, password, 1, |_| true)
                .unwrap()
                .unwrap();
            assert_eq!(detected, prf);
            assert_eq!(opened.cipher_name(), suite.name());
        }
    }

    #[test]
    fn independently_salted_headers_unlock_the_same_data_key() {
        let password = b"VeraCrypt creation test";
        let layout = VolumeLayout {
            data_len: 8192,
            sector_size: 4096,
            hidden_offset: None,
        };
        let keys = NewVolumeKeys::generate(
            password,
            layout,
            Suite::default(),
            Prf::Sha512,
            0,
            &mut Entropy::from_samples(Prf::Sha512.into(), b"fixture events"),
        )
        .unwrap();
        let primary = keys.primary_header_group();
        let backup = keys.backup_header_group();
        assert_eq!(primary.len(), HEADER_GROUP_SIZE);
        assert_eq!(backup.len(), HEADER_GROUP_SIZE);
        assert_ne!(&primary[..SALT_LEN], &backup[..SALT_LEN]);
        assert_ne!(&primary[HEADER_SLOT_SIZE..], &backup[HEADER_SLOT_SIZE..]);

        let start_unit = (HEADER_GROUP_SIZE / DATA_UNIT_SIZE) as u64;
        let mut encrypted = [0x5a; 4096];
        keys.encrypt_units(start_unit, &mut encrypted).unwrap();
        assert_ne!(
            &encrypted[..DATA_UNIT_SIZE],
            &encrypted[DATA_UNIT_SIZE..2 * DATA_UNIT_SIZE]
        );
        let mut unused = [0xff; 4096];
        keys.initialize_free_units(start_unit, &mut unused).unwrap();
        let mut encrypted_zeros = [0; 4096];
        keys.encrypt_units(start_unit, &mut encrypted_zeros)
            .unwrap();
        assert_ne!(
            unused, encrypted_zeros,
            "free space uses an independent key"
        );
        let mut second_unit = [0; DATA_UNIT_SIZE];
        keys.initialize_free_units(start_unit + 1, &mut second_unit)
            .unwrap();
        assert_eq!(&unused[DATA_UNIT_SIZE..2 * DATA_UNIT_SIZE], &second_unit);
        for group in [primary, backup] {
            let header: &[u8; HEADER_LEN] = group.first_chunk().unwrap();
            let opened = unlock_header(header, password, 0, Prf::Sha512)
                .unwrap()
                .unwrap();
            assert_eq!(opened.data_offset, HEADER_GROUP_SIZE as u64);
            assert_eq!(opened.data_len, 8192);
            assert_eq!(opened.sector_size, 4096);
            assert_eq!(opened.cipher_name(), "AES");
            assert!(!opened.hidden);
            let mut clear = encrypted;
            opened.decrypt_units(start_unit, &mut clear).unwrap();
            assert_eq!(clear, [0x5a; 4096]);
        }
    }
}
