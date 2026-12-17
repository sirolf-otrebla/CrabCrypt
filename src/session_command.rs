use crate::{
    compat_cli::TextCancellation,
    sessions::{Connection, LAST_SLOT},
};
use clap::Args;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Args)]
pub(super) struct List {
    /// Include live encryption properties and read/write byte counts.
    #[arg(short, long)]
    verbose: bool,
    #[arg(long, hide = true, conflicts_with_all = ["target", "slot"])]
    app_events: bool,
    #[cfg(target_os = "macos")]
    #[arg(
        long,
        hide = true,
        requires = "app_events",
        conflicts_with = "app_source_device_id"
    )]
    app_source: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    #[arg(long, hide = true, requires = "app_events")]
    app_source_device_id: Option<u64>,
    #[command(flatten)]
    selection: Selection,
}

#[derive(Args)]
pub(super) struct Dismount {
    /// Print the source of each successfully unmounted volume.
    #[arg(short, long)]
    verbose: bool,
    /// Ask the operating system to eject even if files are still open.
    #[arg(long)]
    force: bool,
    #[command(flatten)]
    selection: Selection,
    /// Match the exact mount reported by list, including after a slot has been reused.
    #[arg(long, requires = "slot")]
    session_id: Option<String>,
    /// Dismount all CrabCrypt volumes owned by this account (the default).
    #[arg(long, conflicts_with_all = ["target", "slot"])]
    all: bool,
    #[arg(long, hide = true, conflicts_with = "verbose")]
    app_events: bool,
}

pub(super) enum EjectPresentation {
    Native,
    VeraCryptText,
    VeraCryptInteractive(fn(bool) -> io::Result<()>),
}

#[derive(Args)]
pub(super) struct Selection {
    /// Encrypted source path or filesystem mount point.
    target: Option<PathBuf>,
    /// Mount slot number (1–64).
    #[arg(long, conflicts_with = "target", value_parser = clap::value_parser!(u8).range(1..=LAST_SLOT as i64))]
    slot: Option<u8>,
}

impl Selection {
    pub(super) fn has_target(&self) -> bool {
        self.target.is_some() || self.slot.is_some()
    }

    pub(super) fn connections(&self) -> io::Result<Vec<Connection>> {
        let mut volumes = Connection::current(self.slot)?;
        if let Some(target) = &self.target {
            let path = Self::resolve_target(target)?;
            let matches = volumes.into_iter().filter(|volume| volume.matches(&path));
            volumes = Self::unique_target(matches)?.into_iter().collect();
        }
        if volumes.is_empty() && (self.target.is_some() || self.slot.is_some()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "No matching CrabCrypt volume is mounted.",
            ));
        }
        Ok(volumes)
    }

    fn resolve_target(target: &Path) -> io::Result<PathBuf> {
        target
            .canonicalize()
            .or_else(|_| std::path::absolute(target))
    }

    fn unique_target(
        mut matches: impl Iterator<Item = Connection>,
    ) -> io::Result<Option<Connection>> {
        let first = matches.next();
        if matches.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "More than one mount matches this path. Select a slot.",
            ));
        }
        Ok(first)
    }
}

impl List {
    pub(super) fn explore_record(target: &Path) -> io::Result<Option<serde_json::Value>> {
        let path = Selection::resolve_target(target)?;
        #[cfg(target_os = "macos")]
        let volumes = Connection::current_for_explore(&path)?;
        #[cfg(not(target_os = "macos"))]
        let volumes = Connection::current(None)?;
        let matches = volumes
            .into_iter()
            .filter(|volume| volume.matches_explore_target(&path));
        Ok(Selection::unique_target(matches)?.map(|volume| volume.status))
    }

    pub(super) fn records(&self) -> io::Result<Vec<serde_json::Value>> {
        let mut connections = self.selection.connections()?;
        let volumes: Vec<_> = if self.verbose {
            for c in &mut connections {
                c.request_properties()?;
            }
            connections
                .into_iter()
                .map(Connection::detailed_status)
                .collect::<io::Result<_>>()?
        } else {
            connections.into_iter().map(|c| c.status).collect()
        };
        Ok(volumes)
    }

    pub(super) fn run(self) -> io::Result<()> {
        if self.app_events {
            return Connection::stream_inventory(
                self.verbose,
                #[cfg(target_os = "macos")]
                self.app_source.as_deref(),
                #[cfg(target_os = "macos")]
                self.app_source_device_id,
                io::stdout().lock(),
            );
        }
        println!("{}", serde_json::to_string(&self.records()?)?);
        Ok(())
    }
}

impl Dismount {
    pub(super) fn run(self, presentation: EjectPresentation) -> io::Result<()> {
        let volumes = self.selection.connections()?;
        self.eject(volumes, io::stdout(), presentation)
    }

    pub(super) fn eject(
        self,
        mut volumes: Vec<Connection>,
        mut output: impl io::Write,
        presentation: EjectPresentation,
    ) -> io::Result<()> {
        let empty_selection = volumes.is_empty();
        let multiple = volumes.len() > 1;
        let text = !matches!(presentation, EjectPresentation::Native);
        if text {
            volumes.sort_by_key(|volume| std::cmp::Reverse(volume.mount_order()));
        }
        let native_batch = cfg!(target_os = "macos") && multiple && !text;
        let force_nested_batch = native_batch && self.force;
        let track_remaining = native_batch && (self.force || self.app_events);
        let nested_hosts: Vec<_> = volumes
            .iter()
            .map(|host| native_batch && volumes.iter().any(|volume| host.hosts_volume(volume)))
            .collect();
        let confirm = match presentation {
            EjectPresentation::VeraCryptInteractive(confirm) if !self.force => Some(confirm),
            _ => None,
        };
        let mut errors = Vec::new();
        let mut detached_failures = 0;
        let mut busy_mounts = Vec::new();
        let mut protected_sources = Vec::new();
        let mut pending = Vec::new();
        let mut remaining = Vec::new();
        for (mut volume, hosts_nested) in volumes.into_iter().zip(nested_hosts) {
            if let Some(id) = &self.session_id
                && volume.status["session_id"].as_str() != Some(id)
            {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "The selected mount changed. Refresh the mounted volumes list.",
                ));
            }
            let slot = volume.status["slot"].clone();
            let request = if text || (force_nested_batch && hosts_nested) {
                Ok(())
            } else {
                volume.request_eject(self.force)
            };
            match request {
                Ok(()) => pending.push((slot, volume, hosts_nested)),
                Err(e) => {
                    errors.push(format!("Slot {slot}: {e}"));
                    if track_remaining {
                        remaining.push(volume);
                    }
                }
            }
        }
        if force_nested_batch {
            pending = Self::order_children_before_hosts(pending, |(_, host, _), (_, child, _)| {
                host.hosts_volume(child)
            });
        }
        let mut first_pass = true;
        let mut force = self.force;
        let mut confirmation_error = None;
        let mut verbose_messages = Vec::new();
        'passes: loop {
            let mut deferred = Vec::new();
            let mut busy = false;
            let confirmed_force = force && !self.force;
            for (slot, mut volume, hosts_nested) in pending {
                if !first_pass {
                    match volume.reconnect_to_session() {
                        Ok(selected) => volume = selected,
                        Err(error) if !multiple => return Err(error),
                        Err(error) => {
                            errors.push(format!("Slot {slot}: {error}"));
                            if text && !confirmed_force {
                                break 'passes;
                            }
                            if track_remaining && error.kind() != io::ErrorKind::NotFound {
                                remaining.push(volume);
                            }
                            continue;
                        }
                    }
                }
                if force_nested_batch
                    && hosts_nested
                    && remaining.iter().any(|child| volume.hosts_volume(child))
                {
                    errors.push(format!("Slot {slot}: A nested volume is still mounted."));
                    remaining.push(volume);
                    continue;
                }
                let result = if text || !first_pass || (force_nested_batch && hosts_nested) {
                    volume
                        .request_eject(force)
                        .and_then(|()| volume.eject_result())
                } else {
                    volume.eject_result()
                };
                let in_use = result.as_ref().is_ok_and(|outcome| outcome.busy);
                let transport_failed = result.is_err();
                let failure = match &result {
                    Ok(outcome) => outcome.error.is_some() && !outcome.detached_with_error,
                    Err(_) => true,
                };
                let retry = if text {
                    (multiple && failure) || (confirm.is_some() && in_use)
                } else {
                    !force && in_use && failure && hosts_nested
                };
                if first_pass && retry {
                    busy |= in_use;
                    deferred.push((slot, volume, hosts_nested));
                    continue;
                }
                match result {
                    Ok(outcome) => {
                        let source = volume.status["source"].as_str().unwrap_or_default();
                        if outcome.protection_triggered {
                            if self.app_events {
                                protected_sources.push(source.to_owned());
                            } else if outcome.error.is_none() {
                                eprintln!(
                                    "Warning: Hidden volume damage was prevented in {source}. The outer filesystem may have been affected by the refused writes."
                                );
                            }
                        }
                        if let Some(error) = outcome.error {
                            detached_failures += usize::from(outcome.detached_with_error);
                            let error = if text && outcome.busy && !force {
                                "The volume is in use. Close files and applications using it, then retry unmounting.".into()
                            } else {
                                format!("Slot {slot}: {error}")
                            };
                            // On macOS, force eject cannot close a raw device held open by another process.
                            if self.app_events
                                && outcome.busy
                                && !self.force
                                && (!cfg!(target_os = "macos")
                                    || volume.status["mount_point"]
                                        .as_str()
                                        .is_some_and(|p| !p.is_empty()))
                            {
                                busy_mounts.push(serde_json::json!({
                                    "slot": slot,
                                    "session_id": volume.status["session_id"],
                                    "error": error,
                                }));
                            }
                            errors.push(error);
                        } else if self.verbose {
                            if text {
                                verbose_messages
                                    .push(format!("Volume {source} has been unmounted."));
                            } else {
                                writeln!(output, "Volume {source} has been unmounted.")?;
                            }
                        }
                    }
                    Err(e) => errors.push(format!("Slot {slot}: {e}")),
                }
                if failure && track_remaining {
                    remaining.push(volume);
                }
                if text && failure && !(confirmed_force && transport_failed) {
                    break 'passes;
                }
            }
            if deferred.is_empty() {
                break;
            }
            if let Some(confirm) = confirm
                && busy
            {
                if let Err(error) = confirm(multiple) {
                    if !errors.is_empty() && !TextCancellation::matches_error(&error) {
                        errors.push(error.to_string());
                    }
                    confirmation_error = Some(error);
                    break;
                }
                force = true;
            }
            if native_batch {
                pending =
                    Self::order_children_before_hosts(deferred, |(_, host, _), (_, child, _)| {
                        host.hosts_volume(child)
                    });
            } else {
                pending = deferred;
            }
            first_pass = false;
        }
        if self.app_events {
            if native_batch {
                busy_mounts = Self::order_busy_mounts(busy_mounts, &remaining);
            }
            // Report all per-volume results even when some ejects failed.
            let report = serde_json::json!({
                "protected_sources": protected_sources,
                "errors": errors,
                "detached_with_error": detached_failures != 0,
                "busy_mounts": busy_mounts,
                "empty_selection": empty_selection,
            });
            writeln!(output, "{report}")
        } else {
            if confirmation_error.is_none() && errors.len() == detached_failures {
                for message in verbose_messages {
                    writeln!(output, "{message}")?;
                }
            }
            if errors.is_empty() {
                confirmation_error.map_or(Ok(()), Err)
            } else {
                Err(io::Error::other(errors.join("\n")))
            }
        }
    }

    fn order_children_before_hosts<T>(
        mut volumes: Vec<T>,
        hosts_volume: impl Fn(&T, &T) -> bool,
    ) -> Vec<T> {
        let mut ordered = Vec::with_capacity(volumes.len());
        while let Some(index) = volumes
            .iter()
            .position(|host| !volumes.iter().any(|child| hosts_volume(host, child)))
        {
            ordered.push(volumes.remove(index));
        }
        ordered.extend(volumes);
        ordered
    }

    fn order_busy_mounts(
        mut busy_mounts: Vec<serde_json::Value>,
        remaining: &[Connection],
    ) -> Vec<serde_json::Value> {
        for mount in &mut busy_mounts {
            if let Some(host) = remaining
                .iter()
                .find(|volume| volume.status["session_id"] == mount["session_id"])
            {
                let blocked_by: Vec<_> = remaining
                    .iter()
                    .filter(|child| host.hosts_volume(child))
                    .map(|child| &child.status["session_id"])
                    .collect();
                if !blocked_by.is_empty() {
                    mount["blocked_by"] = serde_json::json!(blocked_by);
                }
            }
        }
        Self::order_children_before_hosts(busy_mounts, |host, child| {
            host["blocked_by"]
                .as_array()
                .is_some_and(|blockers| blockers.contains(&child["session_id"]))
        })
    }
}
