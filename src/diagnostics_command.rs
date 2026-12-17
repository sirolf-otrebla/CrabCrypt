use clap::{Args, Subcommand};
use crabcrypt::diagnostics::{self, TestVector};
use std::io;

pub(super) const SELF_TEST_SUCCESS: &str = "Self-tests of all algorithms passed";

pub(super) fn self_test() -> io::Result<()> {
    diagnostics::run_self_tests()?;
    println!("{SELF_TEST_SUCCESS}");
    Ok(())
}

pub(super) fn test_vector() -> io::Result<()> {
    let request: TestVector = serde_json::from_reader(io::stdin().lock())?;
    println!("{}", diagnostics::transform_vector(&request)?);
    Ok(())
}

#[derive(Args)]
pub(super) struct Benchmark {
    #[command(subcommand)]
    kind: Kind,
}

#[derive(Subcommand)]
enum Kind {
    /// Measure XTS encryption and decryption throughput.
    Encryption(Buffer),
    /// Measure hash throughput.
    Hash(Buffer),
    /// Measure a 256-byte key derivation at the specified PIM.
    Kdf {
        #[arg(long, default_value_t = 0)]
        pim: u32,
        /// Estimate Windows pre-boot latency for MBR or GPT firmware.
        #[arg(long, value_name = "mbr|gpt")]
        pre_boot: Option<diagnostics::PreBoot>,
        /// Limit the benchmark to the selected KDFs. May be repeated.
        #[arg(long)]
        prf: Vec<crabcrypt::Prf>,
    },
}

#[derive(Args)]
struct Buffer {
    /// Benchmark buffer size in MiB (1, 5, 10, 50, 100, 200, 500, or 1024).
    #[arg(long, default_value_t = 5)]
    buffer_mib: usize,
}

impl Benchmark {
    pub(super) fn run(self) -> io::Result<()> {
        let rows = match self.kind {
            Kind::Encryption(size) => diagnostics::benchmark_encryption(size.buffer_mib)?,
            Kind::Hash(size) => diagnostics::benchmark_hashes(size.buffer_mib)?,
            Kind::Kdf { pim, pre_boot, prf } => diagnostics::benchmark_kdfs(pim, pre_boot, &prf)?,
        };
        serde_json::to_writer(io::stdout().lock(), &rows)?;
        println!();
        Ok(())
    }
}
