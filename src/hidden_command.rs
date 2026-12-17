use crate::create_command::{Create, cancellation_event};
use crate::entropy_command::EntropyInput;
use crate::header_command::{Current, passwords};
use clap::{Args, Subcommand};
use crabcrypt::{
    CipherSuite, CreationCancelled, CreationControl, CreationOptions, Prf, VolumeFilesystem,
    hidden_create,
};
use serde_json::json;
use std::io::{self, ErrorKind, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Args)]
pub(super) struct Hidden {
    #[command(subcommand)]
    action: Action,
    /// Read an ordered JSON array of password strings from stdin.
    #[arg(long, global = true)]
    passwords_stdin: bool,
    /// Read ordered JSON objects with password and numeric pim fields on stdin.
    #[arg(long, global = true, conflicts_with = "passwords_stdin")]
    credentials_stdin: bool,
}

#[derive(Subcommand)]
enum Action {
    /// Find the largest safe hidden volume in this dismounted FAT, exFAT, HFS+ or APFS outer volume.
    Capacity {
        volume: PathBuf,
        #[command(flatten)]
        current: Current,
    },
    /// Create a hidden volume in the verified free tail of the outer filesystem.
    Create {
        volume: PathBuf,
        #[command(flatten)]
        entropy: EntropyInput,
        #[command(flatten)]
        current: Current,
        /// Requested hidden extent in bytes, including VeraCrypt's end reserve.
        #[arg(long, value_name = "BYTES")]
        size: u64,
        #[arg(long, default_value = "AES")]
        cipher: CipherSuite,
        #[arg(long, default_value = "sha512")]
        hidden_prf: Prf,
        #[arg(long, default_value_t = 0)]
        hidden_pim: u32,
        #[arg(long = "hidden-keyfile", value_name = "PATH")]
        hidden_keyfiles: Vec<PathBuf>,
        #[arg(long, default_value = "exfat")]
        filesystem: VolumeFilesystem,
        /// Name of the formatted hidden volume as shown in Finder.
        #[arg(long, value_name = "NAME")]
        volume_name: Option<String>,
        /// Confirm creation, which can overwrite a previous hidden volume.
        #[arg(long, required = true)]
        yes: bool,
        #[arg(long, hide = true)]
        app_events: bool,
    },
}

impl Hidden {
    pub(super) fn run(self) -> io::Result<()> {
        match self.action {
            Action::Capacity { volume, current } => {
                let secrets = passwords(
                    self.passwords_stdin,
                    self.credentials_stdin,
                    &["Outer password: "],
                )?;
                let cap = hidden_create::capacity(
                    current.target(&volume),
                    &current.credentials(&secrets[0]),
                )?;
                println!(
                    "{}",
                    json!({"min_size":cap.min_size,"max_size":cap.max_size,"sector_size":cap.sector_size})
                );
            }
            Action::Create {
                volume,
                current,
                size,
                cipher,
                hidden_prf,
                hidden_pim,
                hidden_keyfiles,
                filesystem,
                volume_name,
                entropy,
                app_events,
                ..
            } => {
                let entropy = entropy.read(hidden_prf.into())?;
                let secrets = passwords(
                    self.passwords_stdin,
                    self.credentials_stdin,
                    &["Outer password: ", "New hidden password: "],
                )?;
                if !self.passwords_stdin && !self.credentials_stdin {
                    let confirm =
                        Zeroizing::new(rpassword::prompt_password("Confirm hidden password: ")?);
                    if confirm.as_bytes() != secrets[1].password.as_bytes() {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            "the two hidden passwords differ",
                        ));
                    }
                }
                let options = CreationOptions {
                    cipher,
                    prf: hidden_prf,
                    pim: secrets[1].pim.unwrap_or(hidden_pim),
                    keyfiles: hidden_keyfiles,
                    filesystem,
                    volume_name,
                    ..Default::default()
                };
                let credentials = current.credentials(&secrets[0]);
                let host = hidden_create::HiddenHost::new(current.target(&volume), &credentials);
                let cancelled = Create::cancellation_flag()?;
                let mut output = io::stdout().lock();
                let mut control = CreationControl::new(&cancelled, |progress| {
                    if app_events {
                        let _ = writeln!(output, "{}", Create::progress_event(progress));
                        let _ = output.flush();
                    }
                });
                let result = host.create_hidden_volume(
                    size,
                    secrets[1].password.as_bytes(),
                    &options,
                    entropy,
                    &mut control,
                );
                drop(control);
                if let Err(error) = result {
                    if let Some(cancelled) = error
                        .get_ref()
                        .and_then(|cause| cause.downcast_ref::<CreationCancelled>())
                    {
                        if app_events {
                            writeln!(output, "{}", cancellation_event(cancelled))?;
                        }
                        return Err(Self::cancellation_error(cancelled));
                    }
                    return Err(error);
                }
                writeln!(output, "{}", json!({"event":"created"}))?;
            }
        }
        Ok(())
    }

    fn cancellation_error(cancelled: &CreationCancelled) -> io::Error {
        let mut message = if cancelled.disk_changed {
            "Hidden volume creation cancelled. A previous hidden volume may have been overwritten."
        } else {
            "Hidden volume creation cancelled before writing."
        }
        .to_owned();
        if let Some(error) = &cancelled.flush_error {
            message.push_str(&format!(" Flushing pending writes failed ({error})."));
        }
        io::Error::new(ErrorKind::Interrupted, message)
    }
}
