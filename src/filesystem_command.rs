use crate::session_command::Selection;
use clap::{Args, ValueEnum};
use std::io::{self, ErrorKind};

#[derive(Args)]
pub(super) struct Filesystem {
    #[arg(value_enum)]
    operation: Operation,
    #[command(flatten)]
    selection: Selection,
    /// Match the exact mount reported by list, including after a slot has been reused.
    #[arg(long, requires = "slot")]
    session_id: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Operation {
    Check,
    Repair,
}

impl Filesystem {
    pub(super) fn run(self) -> io::Result<()> {
        if !self.selection.has_target() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Select a mounted volume by path or --slot.",
            ));
        }
        let mut volumes = self.selection.connections()?;
        let mut connection = volumes.pop().ok_or_else(|| {
            io::Error::new(
                ErrorKind::NotFound,
                "The selected volume is no longer mounted.",
            )
        })?;
        if let Some(id) = self.session_id
            && connection.status["session_id"].as_str() != Some(&id)
        {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                "The selected mount changed. Refresh the mounted volumes list.",
            ));
        }
        print!(
            "{}",
            connection.check_filesystem(matches!(self.operation, Operation::Repair))?
        );
        Ok(())
    }
}
