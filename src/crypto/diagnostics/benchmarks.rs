use crate::crypto::{
    ciphers::{SUITES, XtsKey},
    kdf::{self, Prf},
};
use serde::Serialize;
use sha2::Digest;
use std::{
    hint::black_box,
    io,
    time::{Duration, Instant},
};

const MIB: usize = 1024 * 1024;
const BUFFER_SIZES_MIB: &[usize] = &[1, 5, 10, 50, 100, 200, 500, 1024];

#[derive(Serialize)]
#[serde(untagged)]
pub enum BenchmarkRow {
    Encryption {
        algorithm: &'static str,
        encryption_bytes_per_second: f64,
        decryption_bytes_per_second: f64,
        mean_bytes_per_second: f64,
    },
    Hash {
        algorithm: &'static str,
        mean_bytes_per_second: f64,
    },
    Kdf {
        algorithm: &'static str,
        milliseconds: f64,
        #[serde(skip_serializing_if = "Option::is_none")]
        estimated_boot_milliseconds: Option<u64>,
        iterations: u32,
    },
}

fn buffer(mib: usize) -> io::Result<Vec<u8>> {
    if !BUFFER_SIZES_MIB.contains(&mib) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Choose a buffer size of 1, 5, 10, 50, 100, 200, 500, or 1024 MiB.",
        ));
    }
    Ok(vec![0; mib * MIB])
}

fn measure(
    size: usize,
    minimum: Duration,
    mut operation: impl FnMut() -> io::Result<()>,
) -> io::Result<f64> {
    let start = Instant::now();
    let mut passes = 0u64;
    loop {
        operation()?;
        passes += 1;
        let elapsed = start.elapsed();
        if elapsed >= minimum {
            return Ok(size as f64 * passes as f64 / elapsed.as_secs_f64());
        }
    }
}

impl BenchmarkRow {
    fn mean_speed(&self) -> f64 {
        match self {
            Self::Encryption {
                mean_bytes_per_second,
                ..
            }
            | Self::Hash {
                mean_bytes_per_second,
                ..
            } => *mean_bytes_per_second,
            Self::Kdf { .. } => unreachable!(),
        }
    }
}

pub fn benchmark_encryption(buffer_mib: usize) -> io::Result<Vec<BenchmarkRow>> {
    let mut data = buffer(buffer_mib)?;
    let length = data.len();
    let mut rows = Vec::new();
    for &suite in SUITES {
        let xts = XtsKey::new(suite, &vec![0; 2 * suite.key_len()]).unwrap();
        measure(length, Duration::from_millis(20), || {
            xts.encrypt_units(0, &mut data)
        })?;
        let encryption = measure(length, Duration::from_millis(100), || {
            xts.encrypt_units(0, &mut data)
        })?;
        let decryption = measure(length, Duration::from_millis(100), || {
            xts.decrypt_units(0, &mut data)
        })?;
        black_box(&data);
        rows.push(BenchmarkRow::Encryption {
            algorithm: suite.name(),
            encryption_bytes_per_second: encryption,
            decryption_bytes_per_second: decryption,
            mean_bytes_per_second: (encryption + decryption) / 2.0,
        });
    }
    rows.sort_by(|a, b| b.mean_speed().total_cmp(&a.mean_speed()));
    Ok(rows)
}

fn digest<D: Digest>(data: &[u8]) {
    black_box(D::digest(black_box(data)));
}

pub fn benchmark_hashes(buffer_mib: usize) -> io::Result<Vec<BenchmarkRow>> {
    let data = buffer(buffer_mib)?;
    let mut rows = Vec::new();
    let algorithms: &[(&str, fn(&[u8]))] = &[
        ("SHA-512", digest::<sha2::Sha512>),
        ("SHA-256", digest::<sha2::Sha256>),
        ("BLAKE2s-256", digest::<blake2::Blake2s256>),
        ("Whirlpool", digest::<whirlpool::Whirlpool>),
        ("Streebog", |data| {
            black_box(kdf::streebog_digest(black_box(data)));
        }),
        ("BLAKE2b-512", digest::<blake2::Blake2b512>),
    ];
    for &(algorithm, hash) in algorithms {
        measure(1024, Duration::from_millis(100), || {
            hash(&data[..1024]);
            Ok(())
        })?;
        let mean_bytes_per_second = measure(data.len(), Duration::from_secs(2), || {
            hash(&data);
            Ok(())
        })?;
        rows.push(BenchmarkRow::Hash {
            algorithm,
            mean_bytes_per_second,
        });
    }
    rows.sort_by(|a, b| b.mean_speed().total_cmp(&a.mean_speed()));
    Ok(rows)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PreBoot {
    Mbr,
    Gpt,
}

impl PreBoot {
    fn supports(self, prf: Prf) -> bool {
        match self {
            Self::Mbr => matches!(prf, Prf::Sha256 | Prf::Blake2s),
            Self::Gpt => prf != Prf::Argon2id,
        }
    }

    fn estimate(self, prf: Prf, measured_ms: u64) -> u64 {
        // VeraCrypt's Windows benchmark estimates boot-loader latency from the host measurement.
        match (self, prf) {
            (Self::Gpt, _) => measured_ms * 8 / 5,
            (Self::Mbr, Prf::Sha256) => measured_ms * 26,
            (Self::Mbr, _) => measured_ms * 21 / 5,
        }
    }
}

impl std::str::FromStr for PreBoot {
    type Err = io::Error;
    fn from_str(value: &str) -> io::Result<Self> {
        match value {
            "mbr" => Ok(Self::Mbr),
            "gpt" => Ok(Self::Gpt),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Choose mbr or gpt for the boot type.",
            )),
        }
    }
}

pub fn benchmark_kdfs(
    pim: u32,
    boot: Option<PreBoot>,
    selected: &[Prf],
) -> io::Result<Vec<BenchmarkRow>> {
    if let Some(boot) = boot {
        if pim > u16::MAX.into() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "System encryption PIM must be 0 through 65535.",
            ));
        }
        if let Some(prf) = selected.iter().find(|&&prf| !boot.supports(prf)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is unavailable for this boot type.", prf.display_name()),
            ));
        }
    }
    let pattern: [u8; 24] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    ];
    let salt: [u8; 64] = std::array::from_fn(|i| pattern[i % pattern.len()]);
    let mut output = [0; 256];
    let password = b"passphrase-1234567890";
    let mut rows = Vec::new();
    for &prf in Prf::automatic() {
        if (!selected.is_empty() && !selected.contains(&prf))
            || boot.is_some_and(|boot| !boot.supports(prf))
        {
            continue;
        }
        let iterations =
            if boot.is_some() && matches!(prf, Prf::Sha256 | Prf::Blake2s | Prf::Streebog) {
                kdf::boot_rounds(pim)
            } else {
                prf.iterations(pim)?
            };
        let start = Instant::now();
        for _ in 0..2 {
            if prf == Prf::Argon2id {
                kdf::argon2_key(password, &salt, pim, &mut output)?;
            } else {
                kdf::pbkdf2_key(prf, password, &salt, iterations, &mut output)?;
            }
            black_box(&output);
        }
        let milliseconds = start.elapsed().as_secs_f64() * 1000.0 / 2.0;
        let estimated_boot_milliseconds = boot.map(|boot| boot.estimate(prf, milliseconds as u64));
        rows.push((
            estimated_boot_milliseconds.map_or(milliseconds, |ms| ms as f64),
            BenchmarkRow::Kdf {
                algorithm: prf.display_name(),
                milliseconds,
                estimated_boot_milliseconds,
                iterations,
            },
        ));
    }
    rows.sort_by(|a, b| a.0.total_cmp(&b.0));
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}
