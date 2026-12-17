//! Operation-local supplemental entropy for volume and keyfile generation.

use crate::Prf;
use sha2::Digest;
use std::{fmt, io, io::Read, str::FromStr};
use zeroize::{Zeroize, Zeroizing};

pub const POOL_SIZE: usize = 320;
const MIX_INTERVAL: usize = 16;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PoolHash {
    #[default]
    Sha512,
    Sha256,
    Blake2s,
    Whirlpool,
    Streebog,
    Blake2b,
}

impl From<Prf> for PoolHash {
    fn from(prf: Prf) -> Self {
        match prf {
            Prf::Sha512 => Self::Sha512,
            Prf::Sha256 => Self::Sha256,
            Prf::Blake2s => Self::Blake2s,
            Prf::Whirlpool => Self::Whirlpool,
            Prf::Streebog => Self::Streebog,
            Prf::Argon2id => Self::Blake2b,
        }
    }
}

impl FromStr for PoolHash {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "sha512" | "sha-512" => Ok(Self::Sha512),
            "sha256" | "sha-256" => Ok(Self::Sha256),
            "blake2s" | "blake2s-256" => Ok(Self::Blake2s),
            "blake2b" | "blake2b-512" => Ok(Self::Blake2b),
            "whirlpool" => Ok(Self::Whirlpool),
            "streebog" => Ok(Self::Streebog),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown pool mixing hash",
            )),
        }
    }
}

impl fmt::Display for PoolHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sha512 => "SHA-512",
            Self::Sha256 => "SHA-256",
            Self::Blake2s => "BLAKE2s-256",
            Self::Blake2b => "BLAKE2b-512",
            Self::Whirlpool => "Whirlpool",
            Self::Streebog => "Streebog",
        })
    }
}

/// Owns one operation's pool. The default draws directly from the OS.
pub struct Entropy {
    pool: Box<Zeroizing<[u8; POOL_SIZE]>>,
    hash: PoolHash,
    write_offset: usize,
    enriched: bool,
}

impl Default for Entropy {
    fn default() -> Self {
        Self {
            pool: Box::new(Zeroizing::new([0; POOL_SIZE])),
            hash: PoolHash::default(),
            write_offset: 0,
            enriched: false,
        }
    }
}

impl Entropy {
    pub fn from_samples(hash: PoolHash, bytes: &[u8]) -> Self {
        let mut entropy = Self {
            hash,
            ..Self::default()
        };
        entropy.add_sample(bytes);
        entropy
    }

    /// A Unix random source contributes up to 320 bytes and may end sooner.
    pub fn from_reader(hash: PoolHash, reader: impl Read) -> io::Result<Self> {
        let mut sample = Zeroizing::new(Vec::with_capacity(POOL_SIZE));
        reader.take(POOL_SIZE as u64).read_to_end(&mut sample)?;
        Ok(Self::from_samples(hash, &sample))
    }

    pub fn for_collection(hash: PoolHash) -> io::Result<Self> {
        let mut entropy = Self {
            hash,
            enriched: true,
            ..Self::default()
        };
        os_random(&mut entropy.pool[..])?;
        entropy.mix_pool();
        Ok(entropy)
    }

    pub fn pool(&self) -> &[u8; POOL_SIZE] {
        &self.pool
    }

    pub fn set_hash(&mut self, hash: PoolHash) {
        if self.hash != hash {
            self.hash = hash;
            if self.enriched {
                self.mix_pool();
            }
        }
    }

    pub fn add_sample(&mut self, sample: &[u8]) {
        for &byte in sample {
            let value = &mut self.pool[self.write_offset];
            *value = value.wrapping_add(byte);
            self.write_offset = (self.write_offset + 1) % POOL_SIZE;
            if self.write_offset.is_multiple_of(MIX_INTERVAL) {
                self.mix_pool();
            }
        }
        self.enriched |= !sample.is_empty();
    }

    /// Every output byte comes from the OS and is masked with the evolving
    /// supplemental pool when the operation has supplied one.
    pub fn fill(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        self.fill_with(bytes, os_random)
    }

    fn fill_with(
        &mut self,
        bytes: &mut [u8],
        system_random: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        system_random(bytes)?;
        if self.enriched {
            for chunk in bytes.chunks_mut(POOL_SIZE) {
                self.mix_pool();
                for (byte, mask) in chunk.iter_mut().zip(self.pool.iter()) {
                    *byte ^= mask;
                }
            }
        }
        Ok(())
    }

    fn mix_pool(&mut self) {
        match self.hash {
            PoolHash::Sha512 => mix_blocks(&mut self.pool, |data| sha2::Sha512::digest(data)),
            PoolHash::Sha256 => mix_blocks(&mut self.pool, |data| sha2::Sha256::digest(data)),
            PoolHash::Blake2s => {
                mix_blocks(&mut self.pool, |data| blake2::Blake2s256::digest(data))
            }
            PoolHash::Blake2b => {
                mix_blocks(&mut self.pool, |data| blake2::Blake2b512::digest(data))
            }
            PoolHash::Whirlpool => {
                mix_blocks(&mut self.pool, |data| whirlpool::Whirlpool::digest(data))
            }
            PoolHash::Streebog => mix_blocks(&mut self.pool, crate::crypto::streebog_digest),
        }
    }
}

// VeraCrypt hashes the entire updated pool for each successive digest-sized slice.
fn mix_blocks<D: AsMut<[u8]>>(pool: &mut [u8; POOL_SIZE], digest: impl Fn(&[u8]) -> D) {
    let mut offset = 0;
    while offset < pool.len() {
        let mut result = digest(pool);
        let hash = result.as_mut();
        for (byte, &mask) in pool[offset..].iter_mut().zip(hash.iter()) {
            *byte ^= mask;
        }
        offset += hash.len();
        hash.zeroize();
    }
}

fn os_random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|err| io::Error::other(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn pool_mixing_matches_the_upstream_self_test() {
        let input: Vec<_> = (0..POOL_SIZE * 10).map(|n| n as u8).collect();
        for (hash, first, second) in [
            (PoolHash::Blake2s, 0x9c743238, 0xd2d09c8d),
            (PoolHash::Sha256, 0xac95ac1a, 0xb79f3c12),
        ] {
            let mut entropy = Entropy::from_samples(hash, &input);
            assert_eq!(crc32fast::hash(entropy.pool()), first);
            let snapshot = *entropy.pool();
            entropy.add_sample(&snapshot);
            assert_eq!(crc32fast::hash(entropy.pool()), second);
        }
    }

    #[test]
    fn each_draw_requires_every_requested_byte_from_the_os() {
        for mut entropy in [
            Entropy::default(),
            Entropy::from_samples(PoolHash::Blake2b, b"synthetic mouse movement"),
        ] {
            for length in [1, POOL_SIZE, 2 * POOL_SIZE + 7] {
                let mut bytes = vec![0; length];
                let failure = entropy.fill_with(&mut bytes, |requested| {
                    assert_eq!(requested.len(), length);
                    Err(io::ErrorKind::Unsupported.into())
                });
                assert_eq!(failure.unwrap_err().kind(), io::ErrorKind::Unsupported);
            }
        }
    }

    fn draw(hash: PoolHash, sample: &[u8], system: u8) -> [u8; 2 * POOL_SIZE] {
        let mut entropy = Entropy::from_samples(hash, sample);
        let mut bytes = [0; 2 * POOL_SIZE];
        entropy
            .fill_with(&mut bytes, |out| {
                out.fill(system);
                Ok(())
            })
            .unwrap();
        bytes
    }

    #[test]
    fn both_sources_and_the_selected_hash_affect_output() {
        let hashes = [
            PoolHash::Sha512,
            PoolHash::Sha256,
            PoolHash::Blake2s,
            PoolHash::Blake2b,
            PoolHash::Whirlpool,
            PoolHash::Streebog,
        ];
        let mut outputs = Vec::new();
        for hash in hashes {
            let first = draw(hash, b"sample one", 0x12);
            assert_ne!(&first[..POOL_SIZE], &first[POOL_SIZE..]);
            assert_ne!(first, draw(hash, b"sample two", 0x12));
            assert_ne!(first, draw(hash, b"sample one", 0x34));
            assert!(!outputs.contains(&first));
            outputs.push(first);
        }
        assert_eq!(PoolHash::from(Prf::Argon2id), PoolHash::Blake2b);
    }

    #[test]
    fn each_collection_has_its_own_state() {
        let mut first = Entropy::for_collection(PoolHash::Sha512).unwrap();
        let second = Entropy::for_collection(PoolHash::Sha512).unwrap();
        let old_second = *second.pool();
        assert_ne!(first.pool(), second.pool());
        first.add_sample(b"separate operation samples");
        let before_switch = *first.pool();
        first.set_hash(PoolHash::Whirlpool);
        assert_ne!(first.pool(), &before_switch);
        assert_eq!(second.pool(), &old_second);
        assert_eq!(draw(PoolHash::Sha512, b"", 0x17), [0x17; 2 * POOL_SIZE]);
    }

    #[test]
    fn random_source_stops_at_320_bytes_or_eof() {
        let hash = PoolHash::Sha512;
        let mut cursor = Cursor::new(vec![0x41; POOL_SIZE + 29]);
        let full = Entropy::from_reader(hash, &mut cursor).unwrap();
        assert_eq!(cursor.position(), POOL_SIZE as u64);
        assert_eq!(
            full.pool(),
            Entropy::from_samples(hash, &[0x41; POOL_SIZE]).pool()
        );

        for short in [&[][..], b"short".as_slice()] {
            let from_file = Entropy::from_reader(hash, short).unwrap();
            assert_eq!(from_file.pool(), Entropy::from_samples(hash, short).pool());
        }
    }
}
