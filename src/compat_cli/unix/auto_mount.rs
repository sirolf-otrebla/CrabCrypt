use super::ask_missing_credentials;
use super::batch_cache::BatchCache;
use super::{
    MountTarget, PreparedMount, TextCli, invalid,
    mount_request::{MountFailure, MountInputs, MountTokenAccess},
};
use crate::{
    compat_cli::AutoMount,
    sessions::{Connection, LAST_SLOT, mountpoint_available},
};
use std::{
    io,
    path::{Path, PathBuf},
};
mod favorites;

struct Mounted {
    source: PathBuf,
    device_id: Option<u64>,
    slot: u8,
    mount_point: PathBuf,
}

impl Mounted {
    fn current() -> io::Result<Vec<Self>> {
        Connection::current(None)?
            .into_iter()
            .map(|c| {
                Ok(Self {
                    source: c.source_path().into(),
                    device_id: c.status["source_device_id"].as_u64(),
                    slot: serde_json::from_value(c.status["slot"].clone())?,
                    mount_point: c.status["mount_point"].as_str().unwrap_or_default().into(),
                })
            })
            .collect()
    }

    fn same_source(&self, target: &MountTarget) -> bool {
        match (self.device_id, target.device_id) {
            (Some(left), Some(right)) => left == right,
            _ => self.source == target.path,
        }
    }

    fn report_existing(&self, favorite: &favorites::Favorite) {
        if !favorite.matches_mount_point(&self.mount_point) {
            println!("The volume {} is already mounted.", self.source.display());
        }
    }
}

fn free_slot(
    start: u8,
    last: u8,
    mounted: &[Mounted],
    mut available: impl FnMut(u8) -> io::Result<bool>,
) -> io::Result<u8> {
    for slot in start..=last {
        if !mounted.iter().any(|m| m.slot == slot) && available(slot)? {
            return Ok(slot);
        }
    }
    Err(invalid(if start == last {
        format!("Mount slot {start} is in use.")
    } else {
        "No free volume slot.".into()
    }))
}

fn scan(
    candidates: Vec<MountTarget>,
    start: Option<u8>,
    mut current: impl FnMut() -> io::Result<Vec<Mounted>>,
    mut available: impl FnMut(u8) -> io::Result<bool>,
    mut attempt: impl FnMut(&MountTarget) -> io::Result<u8>,
) -> io::Result<usize> {
    let mut start = start.unwrap_or(1);
    let mut found = 0;
    for mut target in candidates {
        let mounted = current()?;
        if mounted.iter().any(|m| m.same_source(&target)) {
            continue;
        }
        target.slot = Some(free_slot(start, LAST_SLOT, &mounted, &mut available)?);
        match attempt(&target) {
            Ok(slot) => {
                start = slot;
                found += 1;
            }
            Err(e)
                if e.get_ref()
                    .and_then(|cause| cause.downcast_ref::<MountFailure>())
                    .is_some_and(|cause| {
                        matches!(
                            cause.kind.as_str(),
                            "credentials"
                                | "hidden_credentials"
                                | "not_found"
                                | "volume"
                                | "busy"
                                | "host_io"
                                | "permission"
                                | "disk_restricted"
                                | "filesystem"
                        )
                    }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(found)
}

#[cfg(target_os = "macos")]
fn devices() -> io::Result<Vec<MountTarget>> {
    Ok(crabcrypt::host_device_candidates()?
        .into_iter()
        .map(|(path, id)| MountTarget {
            path,
            device_id: Some(id),
            ..Default::default()
        })
        .collect())
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::devices;

fn slot_from_point(point: &Path) -> Option<u8> {
    #[cfg(target_os = "macos")]
    let prefix = "/Volumes/veracrypt";
    #[cfg(target_os = "linux")]
    let prefix = std::env::var("VERACRYPT_MOUNT_PREFIX")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            ["/media", "/run/media", "/mnt"]
                .iter()
                .find(|dir| Path::new(dir).is_dir())
                .map(|dir| format!("{dir}/veracrypt"))
                .unwrap_or_else(|| {
                    std::env::temp_dir()
                        .join("veracrypt_mnt")
                        .to_string_lossy()
                        .into_owned()
                })
        });
    #[cfg(target_os = "linux")]
    let prefix = prefix.as_str();
    let number = point.to_str()?.trim_end_matches('/').strip_prefix(prefix)?;
    number
        .parse::<u8>()
        .ok()
        .filter(|n| (1..=LAST_SLOT).contains(n) && n.to_string() == number)
}

pub(super) fn run(cli: TextCli) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if cli.can_prompt_for_token_pin() {
        return cli.run_with_token(|cli| cli.mount_batch(MountTokenAccess::Parent));
    }
    cli.mount_batch(MountTokenAccess::Direct)
}

impl TextCli {
    fn report_device_scan_warning(&self) {
        let incorrect_keyfiles = if self
            .keyfiles
            .as_ref()
            .is_some_and(|paths| !paths.is_empty())
        {
            " - Incorrect keyfile(s).\n"
        } else {
            ""
        };
        eprintln!(
            concat!(
                "Warning: Auto-mount failed due to one or more of the following:\n",
                "{} - Incorrect password.\n",
                " - Incorrect Volume PIM number.\n",
                " - Incorrect PRF (hash).\n",
                " - No valid volume found.\n",
                " - Volume uses an old algorithm that has been removed.\n",
                " - TrueCrypt format volumes are no longer supported."
            ),
            incorrect_keyfiles
        );
    }

    fn mount_batch(self, token_access: MountTokenAccess) -> io::Result<()> {
        let mut cli = self;
        let with_devices = cli.auto_mount.contains(&AutoMount::Devices);
        let with_favorites = cli.auto_mount.contains(&AutoMount::Favorites);
        if cli.mount_point.is_some() || (!with_devices && cli.source.is_some()) {
            return Err(invalid("Incorrect parameters for --auto-mount."));
        }
        let start = cli
            .slot
            .or_else(|| cli.source.as_deref().and_then(slot_from_point));
        if cli.source.as_deref() == Some(Path::new("")) {
            cli.filesystem = Some("none".into());
        }
        let raw = cli
            .filesystem
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("none"));
        let mut inputs = None;
        let mut cache = None;
        if with_devices {
            let first = free_slot(
                start.unwrap_or(1),
                start.unwrap_or(LAST_SLOT),
                &Mounted::current()?,
                mountpoint_available,
            )?;
            let defaults = inputs.insert(MountInputs::read(&mut cli, token_access)?);
            defaults.restore(&mut cli);
            loop {
                if !cli.non_interactive {
                    ask_missing_credentials(&mut cli)?;
                }
                let prepared = PreparedMount::prepare(&mut cli, defaults, false, false)?;
                if scan(
                    devices()?,
                    Some(first),
                    Mounted::current,
                    mountpoint_available,
                    |t| {
                        prepared.mount_with_cache(
                            t,
                            true,
                            BatchCache::for_mount(&mut cache, cli.cache_passwords)?,
                        )
                    },
                )? != 0
                {
                    #[cfg(target_os = "macos")]
                    if cli.close_token_sessions_after_mount
                        && token_access == MountTokenAccess::Parent
                    {
                        crabcrypt::tokens::TokenKeyfileChannel::close_provider_sessions();
                    }
                    break;
                }
                cli.report_device_scan_warning();
                if cli.non_interactive {
                    break;
                }
                // A fresh reference scan prompts for another password and PIM, retaining keyfiles.
                let keyfiles = cli.keyfiles.take();
                defaults.restore(&mut cli);
                cli.keyfiles = keyfiles;
                cli.password = None;
                cli.pim = None;
            }
        }
        if with_favorites {
            for favorite in favorites::load()? {
                let mounted = Mounted::current()?;
                if let Some(path) = favorite.path() {
                    let source = path.canonicalize().or_else(|_| std::path::absolute(path))?;
                    if let Some(existing) = mounted.iter().find(|m| m.source == source) {
                        existing.report_existing(&favorite);
                        continue;
                    }
                }
                let mut target = favorite.resolve()?;
                if let Some(existing) = mounted.iter().find(|m| m.same_source(&target)) {
                    existing.report_existing(&favorite);
                    continue;
                }
                if raw {
                    target.mount_point = Some(PathBuf::new());
                }
                let defaults = match &inputs {
                    Some(p) => p,
                    None => inputs.insert(MountInputs::read(&mut cli, token_access)?),
                };
                defaults.restore(&mut cli);
                let cache = BatchCache::for_mount(&mut cache, cli.cache_passwords)?;
                mount_favorite(&mut cli, defaults, &target, cache)?;
            }
        }
        Ok(())
    }
}

fn mount_favorite(
    cli: &mut TextCli,
    inputs: &MountInputs,
    target: &MountTarget,
    mut cache: Option<&mut BatchCache>,
) -> io::Result<u8> {
    let interactive = !cli.non_interactive;
    // Try the batch inputs and any opt-in cache entries before prompting for this favorite.
    cli.non_interactive = true;
    let mut outer = cli.password.clone().unwrap_or_default();
    let first = PreparedMount::prepare(cli, inputs, target.read_only, false);
    cli.non_interactive = !interactive;
    let mut result = first?.mount_with_cache(target, false, cache.as_deref_mut());
    #[cfg(target_os = "macos")]
    let close_token_sessions =
        interactive && result.is_err() && cli.close_token_sessions_after_mount;
    while interactive {
        let Err(ref error) = result else { break };
        let Some(failure) = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<MountFailure>())
        else {
            break;
        };
        match failure.kind.as_str() {
            "credentials" => {
                inputs.restore(cli);
                cli.password = None;
                ask_missing_credentials(cli)?;
                outer = cli.password.clone().unwrap_or_default();
            }
            "hidden_credentials" => {
                cli.password = Some(outer.clone());
                cli.protection_password = Some(super::prompt_password(
                    "Hidden volume password: ",
                    cli.display_password,
                )?);
                cli.protection_pim = None;
                if cli
                    .protection_keyfiles
                    .as_ref()
                    .is_some_and(|paths| !paths.is_empty())
                {
                    cli.protection_keyfiles = None;
                }
            }
            _ => break,
        }
        result = PreparedMount::prepare(cli, inputs, target.read_only, true)?.mount_with_cache(
            target,
            false,
            cache.as_deref_mut(),
        );
    }
    #[cfg(target_os = "macos")]
    if close_token_sessions {
        crabcrypt::tokens::TokenKeyfileChannel::close_provider_sessions();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn targets(names: &[&str]) -> Vec<MountTarget> {
        names
            .iter()
            .map(|name| MountTarget {
                path: name.into(),
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn scan_skips_mounted_and_unavailable_then_reuses_a_slot_after_read_failures() {
        let occupied = RefCell::new(vec![("mounted".to_string(), 5)]);
        let current = || {
            Ok(occupied
                .borrow()
                .iter()
                .map(|(path, slot)| Mounted {
                    source: path.into(),
                    device_id: None,
                    slot: *slot,
                    mount_point: PathBuf::new(),
                })
                .collect())
        };
        let mut attempted = Vec::new();
        let count = scan(
            targets(&["mounted", "denied", "A", "wrong", "B"]),
            Some(4),
            current,
            |n| Ok(n != 6),
            |t| {
                let slot = t.slot.unwrap();
                let name = t.path.to_str().unwrap();
                attempted.push((name.to_owned(), slot));
                match name {
                    "denied" => Err(MountFailure::for_test("permission")),
                    "wrong" => Err(MountFailure::for_test("credentials")),
                    _ => {
                        occupied.borrow_mut().push((name.into(), slot));
                        Ok(slot)
                    }
                }
            },
        )
        .unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            attempted,
            [
                ("denied".into(), 4),
                ("A".into(), 4),
                ("wrong".into(), 7),
                ("B".into(), 7)
            ]
        );
    }

    #[test]
    fn token_failures_stop_the_batch_before_another_pin_attempt() {
        let mut attempts = 0;
        let error = scan(
            targets(&["A", "B"]),
            None,
            || Ok(vec![]),
            |_| Ok(true),
            |_| {
                attempts += 1;
                Err(MountFailure::for_test("token"))
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(error.to_string(), "token");
    }

    #[test]
    fn no_free_slot_fails_before_scanning_even_an_empty_inventory() {
        assert!(free_slot(1, LAST_SLOT, &[], |_| Ok(false)).is_err());
        assert!(free_slot(7, 7, &[], |_| Ok(false)).is_err());
    }
}
