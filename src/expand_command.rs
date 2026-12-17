use clap::Args;
use crabcrypt::headers::expand;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Args)]
pub(super) struct Expand {
    /// Existing dismounted standard file container.
    volume: PathBuf,
    /// Desired total container size in bytes, including headers.
    #[arg(long, value_name = "BYTES")]
    size: u64,
    /// Confirm that the container holds no hidden volume.
    #[arg(long, required = true)]
    no_hidden_volume: bool,
    /// Skip random initialization of new space. The former backup header is still erased.
    #[arg(long)]
    no_initialize: bool,
    /// Confirm replacement of preexisting data beyond the authenticated volume.
    #[arg(long)]
    use_trailing_space: bool,
    #[command(flatten)]
    current: crate::header_command::Current,
    /// Read one JSON object containing password and PIM in an array on stdin.
    #[arg(long)]
    credentials_stdin: bool,
}

impl Expand {
    pub(super) fn run(self) -> io::Result<()> {
        let terminal = io::stderr().is_terminal();
        if terminal {
            eprintln!(
                "Requested container size is {} bytes. The existing filesystem will keep its current capacity.",
                self.size
            );
        }
        let secret = crate::header_command::passwords(
            false,
            self.credentials_stdin,
            &["Volume password: "],
        )?;
        let options = expand::Options {
            no_hidden_volume: self.no_hidden_volume,
            size: self.size,
            initialize: !self.no_initialize,
            use_trailing_space: self.use_trailing_space,
        };
        let mut next_report = Instant::now();
        let capacity = expand::file(
            self.current.target(&self.volume),
            &self.current.credentials(&secret[0]),
            &options,
            |written| {
                if terminal && Instant::now() >= next_report {
                    eprintln!("{written} of {} container bytes", options.size);
                    next_report = Instant::now() + Duration::from_millis(250);
                }
            },
        )?;
        println!(
            "Encrypted data capacity is {capacity} bytes. The existing filesystem retains its previous size."
        );
        Ok(())
    }
}
