use crate::entropy_command::EntropyInput;
use clap::{Args, Subcommand};
use crabcrypt::Prf;
use crabcrypt::headers::{self, BackupDestination, Credentials, Target};
use std::io::{self, ErrorKind, Read};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Args)]
pub(super) struct Headers {
    #[command(subcommand)]
    action: Action,
    /// Read an ordered JSON array of password strings from stdin instead of prompting.
    #[arg(long, global = true)]
    passwords_stdin: bool,
    /// Read ordered objects with password and numeric pim fields from stdin.
    #[arg(long, global = true, conflicts_with = "passwords_stdin")]
    credentials_stdin: bool,
}

#[derive(Args)]
pub(super) struct Current {
    /// Require this device and inode pair from a previously selected regular file.
    #[arg(long, value_name = "DEV:INO", value_parser = file_identity)]
    file_id: Option<(u64, u64)>,
    /// Require the selected macOS IOMedia registry entry.
    #[cfg(target_os = "macos")]
    #[arg(long, conflicts_with = "file_id")]
    device_id: Option<u64>,
    #[arg(long, default_value_t = 0)]
    pim: u32,
    /// Current KDF; omit to detect it.
    #[arg(long)]
    prf: Option<Prf>,
    #[arg(long = "keyfile", value_name = "PATH")]
    keyfiles: Vec<PathBuf>,
}

pub(super) fn file_identity(value: &str) -> Result<(u64, u64), &'static str> {
    let (dev, ino) = value.split_once(':').ok_or("expected device:inode")?;
    Ok((
        dev.parse().map_err(|_| "invalid device")?,
        ino.parse().map_err(|_| "invalid inode")?,
    ))
}

impl Current {
    pub(super) fn target<'a>(&self, path: &'a Path) -> Target<'a> {
        if let Some((dev, ino)) = self.file_id {
            return Target::File(path, dev, ino);
        }
        #[cfg(target_os = "macos")]
        if let Some(id) = self.device_id {
            return Target::Device(path, id);
        }
        Target::Path(path)
    }

    fn select_target<'a>(&self, path: &'a Path) -> io::Result<Target<'a>> {
        match self.target(path) {
            #[cfg(unix)]
            Target::Path(path) => Target::select(path),
            selected => Ok(selected),
        }
    }

    pub(super) fn credentials<'a>(&'a self, secret: &'a Secret) -> Credentials<'a> {
        Credentials {
            password: secret.password.as_bytes(),
            pim: secret.pim.unwrap_or(self.pim),
            prf: self.prf,
            keyfiles: &self.keyfiles,
        }
    }
}

#[derive(Subcommand)]
enum Action {
    /// Save independently encrypted normal and optional hidden headers to a new backup file.
    Backup {
        volume: PathBuf,
        destination: PathBuf,
        #[cfg(target_os = "macos")]
        #[arg(long, hide = true, value_parser = file_identity)]
        replace_backup_id: Option<(u64, u64)>,
        #[command(flatten)]
        entropy: EntropyInput,
        #[command(flatten)]
        current: Current,
        /// Supply a second password for the hidden volume.
        #[arg(long)]
        include_hidden: bool,
        #[arg(long, requires = "include_hidden")]
        hidden_pim: Option<u32>,
        #[arg(long, requires = "include_hidden")]
        hidden_prf: Option<Prf>,
        #[arg(long = "hidden-keyfile", requires = "include_hidden")]
        hidden_keyfiles: Vec<PathBuf>,
    },
    /// Restore the header matching the supplied backup credentials.
    ///
    /// To restore just the hidden header, use its distinct backup credentials.
    /// An external backup must have been created with the hidden header included.
    Restore {
        volume: PathBuf,
        #[command(flatten)]
        entropy: EntropyInput,
        /// Use an external VeraCrypt backup. Omit to repair from a V2 embedded backup.
        #[arg(long)]
        from: Option<PathBuf>,
        #[cfg(target_os = "macos")]
        #[arg(long, hide = true, requires = "from", value_parser = file_identity)]
        from_id: Option<(u64, u64)>,
        #[command(flatten)]
        current: Current,
        /// Confirm replacement of the selected volume's header from this backup.
        #[arg(long, required = true)]
        yes: bool,
    },
    /// Re-encrypt the volume headers with new credentials while retaining the data encryption keys.
    Change {
        volume: PathBuf,
        #[command(flatten)]
        entropy: EntropyInput,
        #[command(flatten)]
        current: Current,
        /// Reuse the current password when changing other credentials or refreshing the salts.
        #[arg(long)]
        keep_password: bool,
        /// Omit to keep the current PIM.
        #[arg(long)]
        new_pim: Option<u32>,
        /// Omit to keep the current KDF.
        #[arg(long)]
        new_prf: Option<Prf>,
        /// Replace the current keyfiles. May be repeated.
        #[arg(long = "new-keyfile", conflicts_with = "remove_keyfiles")]
        new_keyfiles: Vec<PathBuf>,
        /// Validate the requested PIM and report its KDF without rewriting any header.
        #[arg(long, hide = true, requires = "credentials_stdin")]
        review_pim: bool,
        /// Remove all keyfiles from the new credentials.
        #[arg(long)]
        remove_keyfiles: bool,
        /// Number of salted overwrite passes per header.
        #[arg(long, default_value = "3")]
        wipe_passes: NonZeroU32,
    },
}

impl Headers {
    pub(super) fn run(self) -> io::Result<()> {
        match self.action {
            Action::Backup {
                volume,
                destination,
                #[cfg(target_os = "macos")]
                replace_backup_id,
                current,
                include_hidden,
                hidden_pim,
                hidden_prf,
                hidden_keyfiles,
                entropy,
            } => {
                let target = current.select_target(&volume)?;
                let entropy = entropy.read(current.prf.unwrap_or(Prf::Sha512).into())?;
                let mut prompts = vec!["Normal or outer volume password: "];
                if include_hidden {
                    prompts.push("Hidden volume password: ");
                }
                let secrets = passwords(self.passwords_stdin, self.credentials_stdin, &prompts)?;
                let hidden = secrets.get(1).map(|secret| Credentials {
                    password: secret.password.as_bytes(),
                    pim: secret.pim.or(hidden_pim).unwrap_or(0),
                    prf: hidden_prf,
                    keyfiles: &hidden_keyfiles,
                });
                #[cfg(target_os = "macos")]
                let destination = match replace_backup_id {
                    Some((device, inode)) => {
                        BackupDestination::replacing_selected_file(&destination, device, inode)?
                    }
                    None => BackupDestination::new(&destination),
                };
                #[cfg(not(target_os = "macos"))]
                let destination = BackupDestination::new(&destination);
                let report = headers::BackupReport::save_headers(
                    target,
                    destination,
                    &current.credentials(&secrets[0]),
                    hidden.as_ref(),
                    entropy,
                )?;
                if report.used_embedded {
                    println!(
                        "A primary header could not be opened. The backup used its embedded copy. The volume itself is unchanged."
                    );
                }
                Ok(())
            }
            Action::Restore {
                volume,
                from,
                #[cfg(target_os = "macos")]
                from_id,
                current,
                entropy,
                ..
            } => {
                let target = current.select_target(&volume)?;
                let external = from
                    .as_deref()
                    .map(|path| {
                        #[cfg(target_os = "macos")]
                        if let Some((device, inode)) = from_id {
                            return headers::ExternalBackup::open_selected_file(
                                path, device, inode,
                            );
                        }
                        headers::ExternalBackup::open(path)
                    })
                    .transpose()?;
                let entropy = entropy.read(current.prf.unwrap_or(Prf::Sha512).into())?;
                let secrets = passwords(
                    self.passwords_stdin,
                    self.credentials_stdin,
                    &["Backup password: "],
                )?;
                headers::restore_collecting_entropy(
                    target,
                    external.as_ref(),
                    &current.credentials(&secrets[0]),
                    || Ok(entropy),
                )
                .map(|_| ())
            }
            Action::Change {
                volume,
                current,
                keep_password,
                new_pim,
                new_prf,
                new_keyfiles,
                review_pim,
                remove_keyfiles,
                wipe_passes,
                entropy,
            } => {
                let target = current.select_target(&volume)?;
                let entropy = entropy.read(current.prf.unwrap_or(Prf::Sha512).into())?;
                let mut prompts = vec!["Current volume password: "];
                if !keep_password {
                    prompts.push("New volume password: ");
                }
                let secrets = passwords(self.passwords_stdin, self.credentials_stdin, &prompts)?;
                let password = secrets.last().unwrap();
                if !self.passwords_stdin && !self.credentials_stdin && !keep_password {
                    let confirm = Zeroizing::new(rpassword::prompt_password(
                        "Confirm new volume password: ",
                    )?);
                    if confirm.as_bytes() != password.password.as_bytes() {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            "The new passwords differ.",
                        ));
                    }
                }
                let keyfiles = if remove_keyfiles || !new_keyfiles.is_empty() {
                    &new_keyfiles
                } else {
                    &current.keyfiles
                };
                let new = Credentials {
                    password: password.password.as_bytes(),
                    pim: if keep_password {
                        new_pim
                    } else {
                        password.pim.or(new_pim)
                    }
                    .unwrap_or(secrets[0].pim.unwrap_or(current.pim)),
                    prf: new_prf,
                    keyfiles,
                };
                let old = current.credentials(&secrets[0]);
                if review_pim {
                    let prf = headers::review_change_pim(target, &old, &new)?;
                    println!(
                        "{}",
                        serde_json::json!({"prf":prf.name(), "default_pim":prf.effective_pim(0)})
                    );
                    return Ok(());
                }
                headers::change_with_entropy(target, &old, &new, wipe_passes, entropy)
            }
        }
    }
}

pub(super) struct Secret {
    pub(super) password: Zeroizing<String>,
    pub(super) pim: Option<u32>,
}

pub(super) fn passwords(
    strings: bool,
    structured: bool,
    prompts: &[&str],
) -> io::Result<Vec<Secret>> {
    if !strings && !structured {
        return prompts
            .iter()
            .map(|prompt| {
                Ok(Secret {
                    password: Zeroizing::new(rpassword::prompt_password(prompt)?),
                    pim: None,
                })
            })
            .collect();
    }
    let invalid = || {
        io::Error::new(
            ErrorKind::InvalidInput,
            if structured {
                "Expected password and numeric pim fields in each credential on stdin."
            } else {
                "Expected a JSON array of password strings on stdin."
            },
        )
    };
    let mut input = Zeroizing::new(Vec::new());
    io::stdin().lock().read_to_end(&mut input)?;
    let secrets: Vec<_> = if structured {
        #[derive(serde::Deserialize)]
        struct CredentialRecord {
            password: Zeroizing<String>,
            pim: u32,
        }
        let records: Vec<CredentialRecord> =
            serde_json::from_slice(&input).map_err(|_| invalid())?;
        records
            .into_iter()
            .map(|record| Secret {
                password: record.password,
                pim: Some(record.pim),
            })
            .collect()
    } else {
        let values: Vec<Zeroizing<String>> =
            serde_json::from_slice(&input).map_err(|_| invalid())?;
        values
            .into_iter()
            .map(|password| Secret {
                password,
                pim: None,
            })
            .collect()
    };
    if secrets.len() != prompts.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("Expected {} credentials on stdin.", prompts.len()),
        ));
    }
    Ok(secrets)
}
