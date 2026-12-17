use crate::entropy_command::EntropyInput;
use clap::Args;
use crabcrypt::keyfile_generator::{self, KeyfileSize};
use signal_hook::consts::{SIGINT, SIGTERM};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Args)]
pub(super) struct CreateKeyfile {
    #[command(flatten)]
    entropy: EntropyInput,
    /// Path of the first keyfile. Later files get a numbered suffix.
    path: Option<PathBuf>,
    /// Number of keyfiles to create.
    #[arg(long, default_value_t = 1)]
    count: u32,
    /// Bytes per keyfile (64 to 1048576). Defaults to 128.
    #[arg(long, conflicts_with = "random_size")]
    size: Option<u32>,
    /// Choose a random size for each file.
    #[arg(long)]
    random_size: bool,
    #[cfg(unix)]
    #[arg(long, hide = true)]
    parent_pid: Option<u32>,
}

impl CreateKeyfile {
    pub(super) fn run(self) -> io::Result<()> {
        let entropy = self.entropy.read(Default::default())?;
        let count = self.count;
        let path = self.generate(entropy)?;
        if count == 1 {
            println!("Created {}.", path.display());
        } else {
            println!("Created {count} keyfiles.");
        }
        Ok(())
    }

    pub(super) fn generate(mut self, entropy: crabcrypt::entropy::Entropy) -> io::Result<PathBuf> {
        let path = match self.path.take() {
            Some(path) => path,
            None => {
                eprint!("New keyfile path: ");
                io::stderr().flush()?;
                let mut value = String::new();
                io::stdin().read_line(&mut value)?;
                PathBuf::from(value.trim_end_matches(['\r', '\n']))
            }
        };
        self.generate_keyfiles_at(path, entropy)
    }

    pub(super) fn generate_keyfiles_at(
        self,
        path: PathBuf,
        entropy: crabcrypt::entropy::Entropy,
    ) -> io::Result<PathBuf> {
        let size = if self.random_size {
            KeyfileSize::Random
        } else {
            KeyfileSize::Fixed(self.size.unwrap_or(128))
        };
        let stopped = Arc::new(AtomicBool::new(false));
        for signal in [SIGINT, SIGTERM] {
            signal_hook::flag::register(signal, Arc::clone(&stopped))?;
        }
        keyfile_generator::generate_with_entropy(&path, self.count, size, entropy, || {
            #[cfg(unix)]
            if self
                .parent_pid
                .is_some_and(|parent| unsafe { libc::getppid() } as u32 != parent)
            {
                return true;
            }
            stopped.load(Ordering::Relaxed)
        })?;
        Ok(path)
    }
}
