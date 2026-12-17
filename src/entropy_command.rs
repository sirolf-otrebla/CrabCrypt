use clap::Args;
use crabcrypt::entropy::{Entropy, POOL_SIZE, PoolHash};
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Args, Default)]
pub(super) struct EntropyInput {
    /// Read up to 320 bytes of additional randomness from this source.
    #[arg(long, value_name = "PATH", conflicts_with = "entropy_stdin")]
    random_source: Option<PathBuf>,
    /// Select the mixing hash for the random pool.
    #[arg(long, value_name = "NAME")]
    pool_hash: Option<PoolHash>,
    /// The app prefixes its existing stdin payload with 320 bytes of collected entropy.
    #[arg(long, hide = true)]
    entropy_stdin: bool,
}

impl EntropyInput {
    pub(super) fn read(&self, default_hash: PoolHash) -> io::Result<Entropy> {
        let hash = self.pool_hash.unwrap_or(default_hash);
        if let Some(path) = &self.random_source {
            return from_path(hash, path);
        }
        if self.entropy_stdin {
            let mut seed = Zeroizing::new([0; POOL_SIZE]);
            io::stdin().lock().read_exact(&mut *seed)?;
            return Ok(Entropy::from_samples(hash, &seed[..]));
        }
        if self.pool_hash.is_some() {
            return Entropy::for_collection(hash);
        }
        Ok(Entropy::default())
    }
}

pub(super) fn from_path(hash: PoolHash, path: &Path) -> io::Result<Entropy> {
    #[cfg(unix)]
    if path == Path::new("/dev/stdin") || path == Path::new("/dev/fd/0") {
        return Entropy::from_reader(hash, io::stdin().lock());
    }
    Entropy::from_reader(hash, File::open(path)?)
}

pub(super) fn prompt(hash: PoolHash, display: bool) -> io::Result<Entropy> {
    let mut pool = Entropy::for_collection(hash)?;
    let mut remaining = POOL_SIZE;
    let mut message = format!(
        "\nPlease type at least {remaining} randomly chosen characters and then press Enter:\n"
    );
    while remaining > 0 {
        let line = if !display && io::stdin().is_terminal() {
            super::compat_cli::TerminalInput::read_hidden(&message)?
        } else {
            print!("{message}");
            io::stdout().flush()?;
            let mut line = Zeroizing::new(String::new());
            if io::stdin().read_line(&mut line)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "entropy input ended early",
                ));
            }
            line
        };
        for c in line.trim_end_matches(['\r', '\n']).chars() {
            pool.add_sample(&(c as u32).to_ne_bytes());
            remaining = remaining.saturating_sub(1);
        }
        if remaining > 0 {
            message = format!("Characters remaining: {remaining}\n");
        }
    }
    println!();
    Ok(pool)
}

#[derive(Args)]
pub(super) struct Collector {
    #[arg(long, default_value = "sha512")]
    pool_hash: PoolHash,
}

impl Collector {
    pub(super) fn run(self) -> io::Result<()> {
        let mut pool = Entropy::for_collection(self.pool_hash)?;
        collect(&mut pool, io::stdin().lock(), io::stdout().lock())
    }
}

fn collect(pool: &mut Entropy, mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut op = [0];
    while input.read(&mut op)? != 0 {
        match op[0] {
            1 => {
                let mut sample = Zeroizing::new([0; 24]);
                input.read_exact(&mut *sample)?;
                pool.add_sample(&sample[..]);
            }
            2 => {
                let mut id = [0];
                input.read_exact(&mut id)?;
                let hash = match id[0] {
                    0 => PoolHash::Sha512,
                    1 => PoolHash::Sha256,
                    2 => PoolHash::Blake2s,
                    3 => PoolHash::Whirlpool,
                    4 => PoolHash::Streebog,
                    5 => PoolHash::Blake2b,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "unknown pool hash",
                        ));
                    }
                };
                pool.set_hash(hash);
            }
            3 => {
                output.write_all(&pool.pool()[..24])?;
                output.flush()?;
            }
            4 => {
                let mut seed = Zeroizing::new([0; POOL_SIZE]);
                pool.fill(&mut *seed)?;
                output.write_all(&seed[..])?;
                return output.flush();
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown entropy operation",
                ));
            }
        }
    }
    Ok(())
}
