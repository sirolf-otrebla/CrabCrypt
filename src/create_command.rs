use crate::entropy_command::EntropyInput;
use clap::Args;
use crabcrypt::entropy::Entropy;
use crabcrypt::{
    CipherSuite, ContainerReplacement, CreationCancelled, CreationControl, CreationOptions,
    CreationProgress, CreationStage, Prf, VolumeFilesystem,
};
use serde_json::json;
use std::io::{self, ErrorKind, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, atomic::AtomicBool};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Args)]
pub(super) struct Create {
    #[command(flatten)]
    entropy: EntropyInput,
    /// New container file, or selected external disk or partition.
    target: PathBuf,
    /// Create a file container of this many bytes, without replacing an existing path.
    #[arg(long, value_name = "BYTES", conflicts_with_all = ["device_id", "erase"])]
    size: Option<u64>,
    #[arg(long, hide = true, requires = "size", value_parser = crate::header_command::file_identity)]
    replace_file_id: Option<(u64, u64)>,
    /// IOMedia registry entry ID of the selected disk or partition.
    #[arg(long, required_unless_present = "size")]
    device_id: Option<u64>,
    /// Confirm erasure of the entire selected device.
    #[arg(long, required_unless_present = "size")]
    erase: bool,
    /// Filesystem for the new volume: auto, fat, exfat, hfs+, apfs or none.
    #[arg(long, default_value = "exfat")]
    filesystem: VolumeFilesystem,
    /// Name of the formatted volume as shown in Finder.
    #[arg(long, value_name = "NAME")]
    volume_name: Option<String>,
    /// Skip filling free space with random data. Existing disk contents may remain recoverable.
    #[arg(long)]
    quick: bool,
    /// FAT or exFAT allocation unit size in bytes (default: automatic).
    #[arg(long, value_name = "BYTES")]
    cluster_size: Option<u32>,
    /// VeraCrypt XTS cipher or cascade, e.g. AES or Serpent-Twofish-AES.
    #[arg(long, default_value = "AES")]
    cipher: CipherSuite,
    /// Header key derivation function.
    #[arg(long, default_value = "sha512")]
    prf: Prf,
    /// Personal Iterations Multiplier (zero uses the KDF default).
    #[arg(long)]
    pim: Option<u32>,
    /// Read a PIM line before the password on stdin.
    #[arg(long, requires = "password_stdin", conflicts_with = "pim")]
    pim_stdin: bool,
    /// Use a keyfile or keyfile directory. May be supplied more than once.
    #[arg(long = "keyfile", value_name = "PATH")]
    keyfiles: Vec<PathBuf>,
    /// Read the new password from stdin, accepting a final line ending.
    #[arg(long)]
    password_stdin: bool,
    #[arg(long, hide = true, requires = "password_stdin")]
    app_events: bool,
}

pub(super) enum SelectedHost {
    ExistingFile(ContainerReplacement),
    Device(crabcrypt::TextCreationDevice),
    Hidden(crabcrypt::hidden_create::TextHost),
}

pub(super) enum CreationFeedback {
    Native,
    InteractiveText,
    NonInteractiveText,
}

impl CreationFeedback {
    fn write_text_progress(
        output: &mut impl Write,
        progress: CreationProgress,
        elapsed: Duration,
    ) -> io::Result<()> {
        let CreationProgress {
            stage,
            written,
            total,
        } = progress;
        match stage {
            CreationStage::Preparing => writeln!(output)?,
            CreationStage::WritingData | CreationStage::Finished => {
                let speed = u128::from(written) * 1000 / elapsed.as_millis().max(1);
                let (rate, left) = if speed > 0 {
                    (
                        Self::text_speed(speed),
                        Self::text_time_left(u128::from(total - written) / speed),
                    )
                } else {
                    (String::new(), String::new())
                };
                let percent = 100.0 * written as f64 / total as f64;
                write!(
                    output,
                    "\rDone: {percent:7.3}%  Speed: {rate:>9}  Left: {left}         "
                )?;
            }
            CreationStage::FlushingData | CreationStage::WritingHeaders => return Ok(()),
        }
        output.flush()
    }

    fn text_speed(bytes_per_second: u128) -> String {
        for (unit, bytes, minimum, whole) in [
            ("PiB/s", 1 << 50, 1 << 50, 99 << 50),
            ("TiB/s", 1 << 40, 1 << 40, 99 << 40),
            ("GiB/s", 1 << 30, 999 << 20, 99 << 30),
            ("MiB/s", 1 << 20, 999 << 10, 9 << 20),
        ] {
            if bytes_per_second > minimum {
                return if bytes_per_second > whole {
                    format!("{} {unit}", bytes_per_second / bytes)
                } else {
                    format!("{:.1} {unit}", bytes_per_second as f64 / bytes as f64)
                };
            }
        }
        if bytes_per_second > 1024 {
            format!("{} KiB/s", bytes_per_second / 1024)
        } else {
            format!("{bytes_per_second} B/s")
        }
    }

    fn text_time_left(seconds: u128) -> String {
        for (unit, duration) in [("days", 86_400), ("hours", 3600), ("minutes", 60)] {
            if seconds >= 2 * duration {
                return format!("{} {unit}", seconds / duration);
            }
        }
        format!("{seconds} s")
    }
}

impl Create {
    pub(super) fn run(self) -> io::Result<()> {
        let entropy = self.entropy.read(self.prf.into())?;
        let (pim, password) = self.credentials()?;
        let target = self
            .replace_file_id
            .map(|id| ContainerReplacement::select_expected(&self.target, id))
            .transpose()?
            .map(SelectedHost::ExistingFile);
        self.run_creation(pim, password, entropy, CreationFeedback::Native, target)
    }

    pub(super) fn run_creation(
        self,
        pim: u32,
        password: Zeroizing<Vec<u8>>,
        entropy: Entropy,
        feedback: CreationFeedback,
        target: Option<SelectedHost>,
    ) -> io::Result<()> {
        let cancelled = Self::cancellation_flag()?;
        let options = CreationOptions {
            filesystem: self.filesystem,
            volume_name: self.volume_name,
            cluster_size: self.cluster_size,
            quick: self.quick,
            cipher: self.cipher,
            prf: self.prf,
            pim,
            keyfiles: self.keyfiles,
        };
        let mut output = io::stdout().lock();
        let started = Instant::now();
        let mut next_report = started;
        let mut previous = None;
        let hidden = matches!(&target, Some(SelectedHost::Hidden(_)));
        let text_output = !matches!(feedback, CreationFeedback::Native);
        let quick_warning =
            matches!(feedback, CreationFeedback::NonInteractiveText) && self.quick && !hidden;
        let progress = |progress @ CreationProgress {
                            stage,
                            written,
                            total,
                        }| {
            let now = Instant::now();
            if previous == Some((stage, written != 0)) && written != total && now < next_report {
                return;
            }
            previous = Some((stage, written != 0));
            if self.app_events {
                let _ = writeln!(output, "{}", Self::progress_event(progress));
                let _ = output.flush();
            } else if text_output {
                if quick_warning && stage == CreationStage::WritingData && written == 0 {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "Warning: Quick Format is enabled. Leaving unused space unwritten can weaken plausible deniability. Use full format for a new outer volume that will hold a hidden volume. Initial file allocation depends on sparse file support. Later writes can fail if the host filesystem runs out of space."
                    );
                }
                let _ = CreationFeedback::write_text_progress(&mut output, progress, now - started);
            } else {
                let mut diagnostics = io::stderr().lock();
                let _ = match stage {
                    CreationStage::Preparing => writeln!(diagnostics, "Preparing the volume"),
                    CreationStage::WritingData | CreationStage::Finished => {
                        writeln!(diagnostics, "{written} of {total} bytes")
                    }
                    CreationStage::FlushingData => writeln!(diagnostics, "Flushing encrypted data"),
                    CreationStage::WritingHeaders => {
                        writeln!(diagnostics, "Writing volume headers")
                    }
                };
            }
            next_report = now + Duration::from_millis(if text_output { 100 } else { 250 });
        };
        let mut control = CreationControl::new(&cancelled, progress);
        let result = match (self.size, target) {
            (Some(size), Some(SelectedHost::Hidden(host))) => {
                host.create(size, &password, &options, entropy, &mut control)
            }
            (None, Some(SelectedHost::Device(device))) => {
                device.create_with_control(&password, &options, entropy, &mut control)
            }
            (Some(size), Some(SelectedHost::ExistingFile(selected))) => selected.create(
                &self.target,
                size,
                &password,
                &options,
                entropy,
                &mut control,
            ),
            (Some(size), None) => crabcrypt::create_file_with_control(
                &self.target,
                size,
                &password,
                &options,
                entropy,
                &mut control,
            ),
            (None, None) => crabcrypt::create_disk_with_control(
                &self.target,
                self.device_id.expect("clap requires the disk ID"),
                &password,
                &options,
                entropy,
                &mut control,
            ),
            _ => Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The selected host and volume size do not match.",
            )),
        };
        drop(control);
        if text_output
            && !self.app_events
            && previous.is_some_and(|(stage, _)| stage != CreationStage::Preparing)
        {
            let _ = write!(output, "\n\n");
        }
        if let Err(error) = result {
            if self.app_events
                && let Some(cancelled) = error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<CreationCancelled>())
            {
                writeln!(output, "{}", cancellation_event(cancelled))?;
            }
            return Err(error);
        }
        if self.app_events {
            writeln!(output, "{}", json!({"event":"created"}))
        } else if text_output && hidden {
            writeln!(
                output,
                "The hidden VeraCrypt volume has been successfully created and is ready for use. Mount the outer volume with hidden-volume protection before formatting its filesystem."
            )
        } else if text_output {
            writeln!(
                output,
                "The VeraCrypt volume has been successfully created."
            )
        } else {
            writeln!(
                output,
                "Created encrypted volume on {}.",
                self.target.display()
            )
        }
    }

    pub(super) fn cancellation_flag() -> io::Result<Arc<AtomicBool>> {
        let cancelled = Arc::new(AtomicBool::new(false));
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            signal_hook::flag::register(signal, Arc::clone(&cancelled))?;
        }
        Ok(cancelled)
    }

    pub(super) fn progress_event(progress: CreationProgress) -> serde_json::Value {
        json!({"event":"progress", "stage":progress.stage.name(), "written":progress.written, "total":progress.total})
    }

    fn credentials(&self) -> io::Result<(u32, Zeroizing<Vec<u8>>)> {
        if self.password_stdin {
            let mut bytes = Zeroizing::new(Vec::new());
            io::stdin().lock().read_to_end(&mut bytes)?;
            let (pim, password) =
                super::split_credentials(&bytes, self.pim_stdin, self.app_events)?;
            return Ok((
                pim.or(self.pim).unwrap_or_default(),
                Zeroizing::new(password.to_vec()),
            ));
        }
        let password =
            Zeroizing::new(rpassword::prompt_password("New VeraCrypt password: ")?.into_bytes());
        let confirmation =
            Zeroizing::new(rpassword::prompt_password("Confirm password: ")?.into_bytes());
        if password != confirmation {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The two passwords differ.",
            ));
        }
        Ok((self.pim.unwrap_or_default(), password))
    }
}

pub(super) fn cancellation_event(cancelled: &CreationCancelled) -> serde_json::Value {
    let mut event = json!({"event": "cancelled", "disk_changed": cancelled.disk_changed});
    if let Some(error) = &cancelled.flush_error {
        event["flush_error"] = json!(error.to_string());
    }
    if let Some(error) = &cancelled.cleanup_error {
        event["cleanup_error"] = json!(error.to_string());
    }
    event
}

#[cfg(test)]
mod tests {
    use crate::Cli;
    use clap::Parser;

    #[test]
    fn cancellation_event_includes_the_original_flush_error_when_present() {
        let mut cancelled = crabcrypt::CreationCancelled {
            disk_changed: true,
            flush_error: None,
            cleanup_error: None,
        };
        assert_eq!(
            super::cancellation_event(&cancelled),
            serde_json::json!({"event": "cancelled", "disk_changed": true})
        );
        cancelled.flush_error = Some(std::io::Error::other("simulated cache flush failure"));
        cancelled.cleanup_error = Some(std::io::Error::other("recovery path"));
        assert_eq!(
            super::cancellation_event(&cancelled),
            serde_json::json!({
                "event": "cancelled",
                "disk_changed": true,
                "flush_error": "simulated cache flush failure",
                "cleanup_error": "recovery path"
            })
        );
    }

    #[test]
    fn create_requires_explicit_erasure_and_device_identity() {
        let create = ["crabcrypt", "create", "/dev/disk99"];
        for flags in [&["--device-id", "15"][..], &["--erase"][..]] {
            let error = Cli::try_parse_from(create.iter().copied().chain(flags.iter().copied()))
                .err()
                .unwrap();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            );
        }
        assert!(
            Cli::try_parse_from(create.into_iter().chain(["--device-id", "15", "--erase"])).is_ok()
        );
        assert!(
            Cli::try_parse_from(["crabcrypt", "create", "new.hc", "--size", "4194304"]).is_ok()
        );
        for flags in [&["--device-id", "15"][..], &["--erase"][..]] {
            assert!(
                Cli::try_parse_from(
                    create
                        .into_iter()
                        .chain(["--size", "4194304"])
                        .chain(flags.iter().copied())
                )
                .is_err()
            );
        }
    }
}
