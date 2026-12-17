mod benchmarks;
mod self_test;
mod vectors;

use super::ciphers::{DATA_UNIT_SIZE, Suite, XtsKey};
use serde::Deserialize;
use std::io::{self, Error, ErrorKind};

pub use benchmarks::{
    BenchmarkRow, PreBoot, benchmark_encryption, benchmark_hashes, benchmark_kdfs,
};
pub use self_test::run_self_tests;

#[derive(Deserialize)]
pub struct TestVector {
    pub cipher: String,
    pub key: String,
    pub secondary_key: Option<String>,
    #[serde(default)]
    pub data_unit: u64,
    #[serde(default)]
    pub block: u32,
    pub data: String,
    #[serde(default)]
    pub decrypt: bool,
}

fn hex_bytes(field: &str, value: &str, len: usize) -> io::Result<Vec<u8>> {
    if value.len() != len * 2 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("Enter exactly {} hexadecimal digits for {field}.", len * 2),
        ));
    }
    Ok((0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect())
}

pub fn transform_vector(input: &TestVector) -> io::Result<String> {
    transform_vector_with_backend(input, super::ciphers::hardware_allowed())
}

fn transform_vector_with_backend(input: &TestVector, allow_hardware: bool) -> io::Result<String> {
    let suite: Suite = input.cipher.parse()?;
    let mut key = hex_bytes("the key", &input.key, suite.key_len())?;
    let mut block: [u8; 16] = hex_bytes("the block", &input.data, 16)?.try_into().unwrap();
    if let Some(secondary) = &input.secondary_key {
        if input.data_unit == u64::MAX || input.block == u32::MAX {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "The data unit or block number exceeds VeraCrypt’s supported range.",
            ));
        }
        key.extend(hex_bytes("the secondary key", secondary, suite.key_len())?);
        let xts = XtsKey::with_hardware_acceleration(suite, &key, allow_hardware).unwrap();
        let mut sector = [0; DATA_UNIT_SIZE];
        let start = input.block.min(31) as usize * block.len();
        let range = start..start + block.len();
        sector[range.clone()].copy_from_slice(&block);
        if input.decrypt {
            xts.decrypt_units(input.data_unit, &mut sector)?;
        } else {
            xts.encrypt_units(input.data_unit, &mut sector)?;
        }
        block.copy_from_slice(&sector[range]);
    } else {
        suite.transform_block(&key, &mut block, input.decrypt, allow_hardware)?;
    }
    Ok(block.iter().map(|b| format!("{b:02x}")).collect())
}
