use super::software_aes::SoftwareAes256;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit, consts::U16};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{fmt, io, str::FromStr};
use xts_mode::{Xts128, get_tweak_default};

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod aes_xts;

pub(super) const DATA_UNIT_SIZE: usize = 512;
const CIPHER_KEY_BYTES: usize = 32;
static ALLOW_HARDWARE: AtomicBool = AtomicBool::new(true);

/// Set the AES policy for keys initialized from this point forward in this process.
pub fn set_hardware_acceleration(allow: bool) {
    ALLOW_HARDWARE.store(allow, Ordering::Relaxed);
}

/// Whether newly initialized AES keys will use hardware instructions on this host.
pub fn aes_hardware_enabled() -> bool {
    hardware_allowed() && aes::hardware_accelerated()
}

pub(super) fn hardware_allowed() -> bool {
    ALLOW_HARDWARE.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug)]
enum Cipher {
    Aes,
    Serpent,
    Twofish,
    Camellia,
    Kuznyechik,
}

#[derive(Clone, Copy, Debug)]
pub struct Suite(&'static str, &'static [Cipher]);

impl Suite {
    pub(super) fn transform_block(
        self,
        key: &[u8],
        block: &mut [u8; 16],
        decrypt: bool,
        allow_hardware: bool,
    ) -> io::Result<()> {
        let [cipher] = self.1 else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Cipher cascades require XTS mode.",
            ));
        };
        fn transform<C>(key: &[u8], block: &mut [u8; 16], decrypt: bool) -> io::Result<()>
        where
            C: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt + KeyInit,
        {
            let cipher = C::new_from_slice(key).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "A single cipher requires a 32-byte key.",
                )
            })?;
            if decrypt {
                cipher.decrypt_block(block.into());
            } else {
                cipher.encrypt_block(block.into());
            }
            Ok(())
        }
        match cipher {
            Aes if !allow_hardware => transform::<SoftwareAes256>(key, block, decrypt),
            Aes => transform::<aes::Aes256>(key, block, decrypt),
            Serpent => transform::<serpent::Serpent>(key, block, decrypt),
            Twofish => transform::<twofish::Twofish>(key, block, decrypt),
            Camellia => transform::<camellia::Camellia256>(key, block, decrypt),
            Kuznyechik => transform::<kuznyechik::Kuznyechik>(key, block, decrypt),
        }
    }

    pub fn name(self) -> &'static str {
        self.0
    }

    pub fn available() -> &'static [Self] {
        SUITES
    }

    pub(super) fn key_len(self) -> usize {
        CIPHER_KEY_BYTES * self.1.len()
    }
}

impl Default for Suite {
    fn default() -> Self {
        AES
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Suite {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        SUITES
            .iter()
            .copied()
            .find(|suite| suite.name().eq_ignore_ascii_case(value))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown VeraCrypt cipher suite: {value}"),
                )
            })
    }
}

// VeraCrypt stores keys in encryption order. Its displayed name lists the outermost layer first.
use Cipher::*;
pub(super) const AES: Suite = Suite("AES", &[Aes]);
pub(super) const SUITES: &[Suite] = &[
    AES,
    Suite("Serpent", &[Serpent]),
    Suite("Twofish", &[Twofish]),
    Suite("Camellia", &[Camellia]),
    Suite("Kuznyechik", &[Kuznyechik]),
    Suite("AES-Twofish", &[Twofish, Aes]),
    Suite("AES-Twofish-Serpent", &[Serpent, Twofish, Aes]),
    Suite("Camellia-Kuznyechik", &[Kuznyechik, Camellia]),
    Suite("Camellia-Serpent", &[Serpent, Camellia]),
    Suite("Kuznyechik-AES", &[Aes, Kuznyechik]),
    Suite(
        "Kuznyechik-Serpent-Camellia",
        &[Camellia, Serpent, Kuznyechik],
    ),
    Suite("Kuznyechik-Twofish", &[Twofish, Kuznyechik]),
    Suite("Serpent-AES", &[Aes, Serpent]),
    Suite("Serpent-Twofish-AES", &[Aes, Twofish, Serpent]),
    Suite("Twofish-Serpent", &[Serpent, Twofish]),
];

trait Layer: Send + Sync {
    fn decrypt(&self, first_unit: u64, data: &mut [u8]);
    fn encrypt(&self, first_unit: u64, data: &mut [u8]);
}

impl<C> Layer for Xts128<C>
where
    C: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt + Send + Sync,
{
    fn decrypt(&self, first_unit: u64, data: &mut [u8]) {
        self.decrypt_area(
            data,
            DATA_UNIT_SIZE,
            u128::from(first_unit),
            get_tweak_default,
        );
    }

    fn encrypt(&self, first_unit: u64, data: &mut [u8]) {
        self.encrypt_area(
            data,
            DATA_UNIT_SIZE,
            u128::from(first_unit),
            get_tweak_default,
        );
    }
}

fn layer<C>(data_key: &[u8], tweak_key: &[u8]) -> Box<dyn Layer>
where
    C: BlockSizeUser<BlockSize = U16>
        + BlockCipherEncrypt
        + BlockCipherDecrypt
        + KeyInit
        + Send
        + Sync
        + 'static,
{
    Box::new(Xts128::new(
        C::new_from_slice(data_key).expect("256-bit data key"),
        C::new_from_slice(tweak_key).expect("256-bit tweak key"),
    ))
}

pub(super) struct XtsKey {
    layers: Vec<Box<dyn Layer>>,
}

impl XtsKey {
    pub(super) fn new(suite: Suite, key: &[u8]) -> Option<Self> {
        Self::with_hardware_acceleration(suite, key, hardware_allowed())
    }

    pub(super) fn with_hardware_acceleration(
        suite: Suite,
        key: &[u8],
        allow_hardware: bool,
    ) -> Option<Self> {
        let half = suite.key_len();
        if key.len() != 2 * half {
            return None;
        }
        let (data_keys, tweak_keys) = key.split_at(half);
        let layers = suite
            .1
            .iter()
            .zip(data_keys.chunks_exact(CIPHER_KEY_BYTES))
            .zip(tweak_keys.chunks_exact(CIPHER_KEY_BYTES))
            .map(|((cipher, data), tweak)| match cipher {
                Aes if !allow_hardware => layer::<SoftwareAes256>(data, tweak),
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                Aes if aes::hardware_accelerated() => Box::new(aes_xts::AesXts::new(data, tweak)),
                Aes => layer::<aes::Aes256>(data, tweak),
                Serpent => layer::<serpent::Serpent>(data, tweak),
                Twofish => layer::<twofish::Twofish>(data, tweak),
                Camellia => layer::<camellia::Camellia256>(data, tweak),
                Kuznyechik => layer::<kuznyechik::Kuznyechik>(data, tweak),
            })
            .collect();
        Some(Self { layers })
    }

    pub(super) fn decrypt_header(&self, data: &mut [u8; 448]) {
        self.decrypt(0, data);
    }

    pub(super) fn decrypt_units(&self, first_unit: u64, data: &mut [u8]) -> io::Result<()> {
        check_units(data)?;
        self.decrypt(first_unit, data);
        Ok(())
    }

    pub(super) fn encrypt_units(&self, first_unit: u64, data: &mut [u8]) -> io::Result<()> {
        check_units(data)?;
        self.encrypt(first_unit, data);
        Ok(())
    }

    pub(super) fn encrypt_header(&self, body: &mut [u8]) {
        self.encrypt(0, body);
    }

    fn encrypt(&self, first_unit: u64, data: &mut [u8]) {
        for layer in &self.layers {
            layer.encrypt(first_unit, data);
        }
    }

    fn decrypt(&self, first_unit: u64, data: &mut [u8]) {
        for layer in self.layers.iter().rev() {
            layer.decrypt(first_unit, data);
        }
    }
}

fn check_units(data: &[u8]) -> io::Result<()> {
    if !data.len().is_multiple_of(DATA_UNIT_SIZE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "incomplete XTS data unit",
        ));
    }
    Ok(())
}
