use super::batch_cache::BatchCache;
use super::mount_point::Policy;
use super::{
    MountedFolder, TextCli, TextKeyfiles, add_keyfiles, invalid, password, password_length,
};
use crate::compat_cli::mount_options::{MountFilesystem, MountOptions};
use serde_json::Value;
use std::{
    ffi::OsString,
    fmt,
    io::{self, BufRead, BufReader, Write},
    net::Shutdown,
    os::unix::process::CommandExt,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::PathBuf,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct MountTarget {
    pub path: PathBuf,
    pub mount_point: Option<PathBuf>,
    pub slot: Option<u8>,
    pub device_id: Option<u64>,
    #[cfg(target_os = "linux")]
    pub linux_device_id: Option<String>,
    pub read_only: bool,
    pub system_scope: Option<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MountTokenAccess {
    Direct,
    #[cfg(target_os = "macos")]
    Prompt,
    #[cfg(target_os = "macos")]
    Parent,
}

pub(super) struct PreparedMount {
    args: Vec<OsString>,
    token_bytes: usize,
    empty_outer: bool,
    password: Zeroizing<Vec<u8>>,
    protected: Option<(Vec<OsString>, Zeroizing<Vec<u8>>)>,
    raw: bool,
    point_policy: Policy,
    read_only: bool,
    system_scope: bool,
    verbose: bool,
    explore: bool,
    #[cfg(target_os = "macos")]
    token_access: MountTokenAccess,
    #[cfg(target_os = "macos")]
    show_token_pin: bool,
}

pub(super) struct MountInputs {
    token_args: Vec<OsString>,
    token_prefix: Zeroizing<Vec<u8>>,
    password: Option<Zeroizing<String>>,
    hidden: Option<Zeroizing<String>>,
    pim: Option<u32>,
    keyfiles: Option<TextKeyfiles>,
    hidden_pim: Option<u32>,
    hidden_keyfiles: Option<TextKeyfiles>,
    token_access: MountTokenAccess,
}

struct StartedMount {
    slot: u8,
    folder: Option<MountedFolder>,
    read_only_fallback: bool,
}

impl MountInputs {
    pub(super) fn read(cli: &mut TextCli, token_access: MountTokenAccess) -> io::Result<Self> {
        cli.token.validate()?;
        let mut token_args = Vec::new();
        // Token frames precede volume passwords and every interactive prompt on stdin.
        let token_prefix = token_frame(cli, &mut token_args, token_access)?;
        let password = if cli.stdin {
            let mut bytes = super::read_password(io::stdin().lock())?;
            cli.stdin = false;
            Some(Zeroizing::new(
                String::from_utf8(std::mem::take(&mut *bytes)).expect("validated UTF-8"),
            ))
        } else {
            cli.password.take()
        };
        Ok(Self {
            token_args,
            token_prefix,
            password,
            hidden: cli.protection_password.take(),
            pim: cli.pim,
            keyfiles: cli.keyfiles.clone(),
            hidden_pim: cli.protection_pim,
            hidden_keyfiles: cli.protection_keyfiles.clone(),
            token_access,
        })
    }

    pub(super) fn restore(&self, cli: &mut TextCli) {
        cli.password = self.password.clone();
        cli.protection_password = self.hidden.clone();
        cli.pim = self.pim;
        cli.keyfiles.clone_from(&self.keyfiles);
        cli.protection_pim = self.hidden_pim;
        cli.protection_keyfiles.clone_from(&self.hidden_keyfiles);
    }
}

impl PreparedMount {
    pub(super) fn new(cli: &mut TextCli) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        let token_access = if cli.can_prompt_for_token_pin() {
            MountTokenAccess::Prompt
        } else {
            MountTokenAccess::Direct
        };
        #[cfg(not(target_os = "macos"))]
        let token_access = MountTokenAccess::Direct;
        let inputs = MountInputs::read(cli, token_access)?;
        inputs.restore(cli);
        if !cli.non_interactive {
            super::ask_missing_credentials(cli)?;
        }
        Self::prepare(cli, &inputs, false, true)
    }

    pub(super) fn prepare(
        cli: &mut TextCli,
        inputs: &MountInputs,
        target_read_only: bool,
        ask_protection: bool,
    ) -> io::Result<Self> {
        if cli.size.is_some() {
            return Err(invalid("--size requires --create."));
        }
        let raw = cli.mount_filesystem()? == MountFilesystem::DeviceOnly;
        let mut args = vec![
            "mount".into(),
            "--app-events".into(),
            "--password-stdin".into(),
        ];
        let point_policy = if cli.allow_insecure_mount {
            args.push("--text-mount-point-policy=allow-user-path".into());
            Policy::AllowUserPath
        } else {
            args.push("--text-mount-point-policy=restricted".into());
            Policy::Restricted
        };
        if cli.no_hardware_crypto {
            args.push("--no-hardware-crypto".into());
        }
        #[cfg(target_os = "macos")]
        if cli.force {
            args.push("--allow-shared-container".into());
        }
        let options = cli
            .mount_options
            .as_deref()
            .map(MountOptions::parse)
            .transpose()?
            .unwrap_or_default();
        let read_only = target_read_only || options.read_only;
        if options.backup_header {
            args.push("--backup".into());
        }
        if options.update_timestamps {
            args.push("--update-timestamps".into());
        }
        if let Some(hash) = cli.hash.or(cli.profile_prf) {
            args.extend(["--prf".into(), hash.to_string().into()]);
        }
        let has_outer_keyfiles = add_keyfiles(&mut args, "--keyfile", cli.keyfiles.as_ref());
        let mut protect = protection_requested(cli);
        if ask_protection
            && !read_only
            && !protect
            && cli.protect_hidden.is_none()
            && !cli.non_interactive
        {
            protect = crate::compat_cli::yes_no("Protect hidden volume (if any)?", false)?;
        }
        args.extend_from_slice(&inputs.token_args);
        let outer = password(cli, false)?;
        let empty_outer = outer.is_empty() && !has_outer_keyfiles;
        let pim = cli.pim.unwrap_or_default();
        let pim_line = Zeroizing::new(pim.to_string());
        let credential_len = pim_line.len() + 1 + outer.len();
        // Allocate the final buffer before copying secrets so growth never frees an unwiped PIN.
        let mut plain = Zeroizing::new(Vec::with_capacity(
            inputs.token_prefix.len() + credential_len,
        ));
        plain.extend_from_slice(&inputs.token_prefix);
        let hidden = if protect && !read_only {
            let mut extra = vec!["--protect-hidden".into(), "--credentials-framed".into()];
            if let Some(hash) = cli.protection_hash.or(cli.profile_prf) {
                extra.extend(["--hidden-prf".into(), hash.to_string().into()]);
            }
            let hidden = match cli.protection_password.take() {
                Some(value) => value,
                None if cli.non_interactive => Zeroizing::new(String::new()),
                None => super::prompt_password("Hidden volume password: ", cli.display_password)?,
            };
            password_length(hidden.as_bytes(), cli.legacy_password_maxlength)?;
            if !cli.non_interactive {
                super::ask_pim(
                    &mut cli.protection_pim,
                    "Enter hidden volume PIM: ",
                    cli.display_password,
                )?;
                super::ask_keyfiles(&mut cli.protection_keyfiles, "Enter hidden volume keyfile")?;
            }
            add_keyfiles(
                &mut extra,
                "--hidden-keyfile",
                cli.protection_keyfiles.as_ref(),
            );
            Some((extra, hidden))
        } else {
            None
        };
        if inputs.token_access == MountTokenAccess::Direct
            && !cli.non_interactive
            && !cli.token.token_no_prompt
            && cli.token.token_lib.is_some()
            && plain.is_empty()
            && uses_token(cli)
        {
            let pin = super::prompt_password("Token PIN: ", cli.display_password)?;
            args.push("--token-pin-stdin".into());
            plain.reserve_exact(pin.len() + 1 + credential_len);
            plain.extend_from_slice(pin.as_bytes());
            plain.push(b'\n');
        }
        let token_bytes = plain.len();
        let protected = hidden.map(|(extra, hidden)| {
            let mut frame = Zeroizing::new(Vec::with_capacity(
                plain.len() + 12 + outer.len() + hidden.len(),
            ));
            frame.extend_from_slice(&plain);
            frame.extend_from_slice(&pim.to_be_bytes());
            frame.extend_from_slice(&cli.protection_pim.unwrap_or_default().to_be_bytes());
            frame.extend_from_slice(&(outer.len() as u32).to_be_bytes());
            frame.extend_from_slice(&outer);
            frame.extend_from_slice(hidden.as_bytes());
            (extra, frame)
        });
        plain.extend_from_slice(pim_line.as_bytes());
        plain.push(b'\n');
        plain.extend_from_slice(&outer);
        Ok(Self {
            args,
            token_bytes,
            empty_outer,
            password: plain,
            protected,
            raw,
            point_policy,
            read_only,
            system_scope: options.system_scope,
            verbose: cli.verbose,
            explore: cli.explore,
            #[cfg(target_os = "macos")]
            token_access: inputs.token_access,
            #[cfg(target_os = "macos")]
            show_token_pin: cli.display_password,
        })
    }

    fn invocation(
        &self,
        target: &MountTarget,
        device_scan: bool,
    ) -> io::Result<(Vec<OsString>, &[u8])> {
        let mut args = self.args.clone();
        let read_only = self.read_only || target.read_only;
        args.push(
            if read_only {
                "--read-only"
            } else {
                "--read-write"
            }
            .into(),
        );
        if !read_only {
            args.push("--allow-read-only-fallback".into());
        }
        if device_scan && !read_only {
            args.push("--probe-before-write".into());
        }
        if target.system_scope.unwrap_or(self.system_scope) {
            args.push("--system-scope".into());
        }
        if let Some(slot) = target.slot {
            args.extend([
                if device_scan {
                    "--slot-at-least"
                } else {
                    "--slot"
                }
                .into(),
                slot.to_string().into(),
            ]);
        }
        if let Some(id) = target.device_id {
            args.extend(["--device-id".into(), id.to_string().into()]);
        }
        #[cfg(target_os = "linux")]
        if let Some(id) = &target.linux_device_id {
            args.extend(["--linux-device-id".into(), id.into()]);
        }
        match target.mount_point.as_deref() {
            Some(p) if p.as_os_str().is_empty() => args.push("--no-filesystem".into()),
            #[cfg(target_os = "linux")]
            Some(_) if self.raw => return Err(invalid("A raw attachment has no mount directory.")),
            #[cfg(target_os = "macos")]
            Some(p) if self.raw => {
                self.point_policy.validate(p)?;
                args.push("--no-filesystem".into());
            }
            Some(p) => args.extend([
                "--mount-point".into(),
                self.point_policy.validate(p)?.into_os_string(),
            ]),
            None if self.raw => args.push("--no-filesystem".into()),
            None => {}
        }
        let credentials = match &self.protected {
            Some((extra, frame)) if !read_only => {
                args.extend_from_slice(extra);
                frame.as_slice()
            }
            _ => {
                args.push("--pim-stdin".into());
                self.password.as_slice()
            }
        };
        args.extend(["--".into(), target.path.as_os_str().into()]);
        Ok((args, credentials))
    }

    pub(super) fn mount(&self, target: &MountTarget, device_scan: bool) -> io::Result<u8> {
        self.mount_with_cache(target, device_scan, None)
    }

    pub(super) fn mount_with_cache(
        &self,
        target: &MountTarget,
        device_scan: bool,
        cache: Option<&mut BatchCache>,
    ) -> io::Result<u8> {
        let (args, credentials) = self.invocation(target, device_scan)?;
        let mounted = self.start_worker(args, credentials, cache)?;
        if mounted.read_only_fallback {
            eprintln!(
                "Warning: {} was mounted read-only because writable access was unavailable.",
                target.path.display()
            );
        }
        if self.verbose {
            println!("Volume {} has been mounted.", target.path.display());
        }
        if self.explore
            && let Some(folder) = mounted.folder
            && let Err(error) = folder.open_folder_in_file_manager()
        {
            eprintln!("Warning: {error}");
        }
        Ok(mounted.slot)
    }
}

fn protection_requested(cli: &TextCli) -> bool {
    cli.protect_hidden.as_deref() == Some("yes")
        || cli.protection_password.is_some()
        || cli.protection_pim.is_some()
        || cli.protection_keyfiles.is_some()
}

fn uses_token(cli: &TextCli) -> bool {
    [cli.keyfiles.as_ref(), cli.protection_keyfiles.as_ref()]
        .into_iter()
        .flatten()
        .flat_map(TextKeyfiles::iter)
        .any(|p| p.as_os_str().as_encoded_bytes().starts_with(b"token://"))
}

fn token_frame(
    cli: &mut TextCli,
    args: &mut Vec<OsString>,
    token_access: MountTokenAccess,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut frame = Zeroizing::new(Vec::new());
    let Some(module) = &cli.token.token_lib else {
        return Ok(frame);
    };
    args.extend(["--token-lib".into(), module.as_os_str().into()]);
    if token_access == MountTokenAccess::Direct {
        args.push("--token-no-prompt".into());
    }
    if let Some(serial) = &cli.token.token_serial {
        args.extend(["--token-serial".into(), serial.into()]);
    }
    for (slot, serial) in &cli.token.token_expected_serial {
        args.extend([
            "--token-expected-serial".into(),
            format!("{slot}={serial}").into(),
        ]);
    }
    if cli.token.token_pins_stdin {
        let pins = cli.token.read_slot_pins()?;
        args.push("--token-pins-stdin".into());
        frame.reserve_exact(4 + pins.values().map(|pin| 12 + pin.len()).sum::<usize>());
        frame.extend_from_slice(&(pins.len() as u32).to_be_bytes());
        for (slot, pin) in pins {
            frame.extend_from_slice(&slot.to_be_bytes());
            frame.extend_from_slice(&(pin.len() as u32).to_be_bytes());
            frame.extend_from_slice(&pin);
        }
    } else {
        let text_pin = cli.token.text_pin.is_some() || cli.token.text_pin_framed;
        let pin = match cli.token.read_pin()? {
            None if token_access == MountTokenAccess::Direct
                && uses_token(cli)
                && !cli.non_interactive
                && !cli.token.token_no_prompt =>
            {
                let mut pin = super::prompt_password("Token PIN: ", cli.display_password)?;
                Some(Zeroizing::new(std::mem::take(&mut *pin).into_bytes()))
            }
            pin => pin,
        };
        if let Some(pin) = pin {
            if text_pin {
                args.push("--text-pin-framed".into());
                frame.reserve_exact(4 + pin.len());
                frame.extend_from_slice(&(pin.len() as u32).to_be_bytes());
                frame.extend_from_slice(&pin);
            } else {
                args.push("--token-pin-stdin".into());
                frame.reserve_exact(pin.len() + 1);
                frame.extend_from_slice(&pin);
                frame.push(b'\n');
            }
        }
    }
    Ok(frame)
}

#[derive(Debug)]
pub(super) struct MountFailure {
    pub kind: String,
    detail: String,
}
#[cfg(test)]
impl MountFailure {
    pub(super) fn for_test(kind: &str) -> io::Error {
        io::Error::other(Self {
            kind: kind.into(),
            detail: kind.into(),
        })
    }
}
impl fmt::Display for MountFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}
impl std::error::Error for MountFailure {}

#[cfg(all(test, target_os = "macos"))]
mod request_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn text_token_pin_uses_a_private_frame_and_preserves_line_breaks() {
        let pin = "public\r\nfixture\r";
        let mut cli = TextCli::try_parse_from([
            "crabcrypt",
            "-t",
            "--non-interactive",
            "--password=outer",
            "--pim=13",
            "--token-lib=/example/pkcs11.so",
            "--token-pin",
            pin,
        ])
        .unwrap();
        cli.apply_token_options().unwrap();
        let mount = PreparedMount::new(&mut cli).unwrap();
        let (args, credentials) = mount
            .invocation(
                &MountTarget {
                    path: "example.hc".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        assert!(args.iter().any(|arg| arg == "--text-pin-framed"));
        assert!(!args.iter().any(|arg| {
            arg.as_encoded_bytes()
                .windows(pin.len())
                .any(|w| w == pin.as_bytes())
        }));
        let (framed, outer) = credentials.split_at(mount.token_bytes);
        assert_eq!(&framed[..4], &(pin.len() as u32).to_be_bytes());
        assert_eq!(&framed[4..], pin.as_bytes());
        assert_eq!(outer, b"13\nouter");
    }

    #[test]
    fn protection_hash_alone_leaves_mount_unprotected() {
        let mut cli = TextCli::try_parse_from([
            "crabcrypt",
            "-t",
            "--non-interactive",
            "--password=outer",
            "--protection-hash=sha256",
        ])
        .unwrap();
        let request = PreparedMount::new(&mut cli).unwrap();
        let (args, credentials) = request
            .invocation(
                &MountTarget {
                    path: "example.hc".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        assert!(args.iter().any(|arg| arg == "--read-write"));
        assert!(
            !args
                .iter()
                .any(|arg| arg == "--protect-hidden" || arg == "--hidden-prf")
        );
        assert_eq!(credentials, b"0\nouter");
    }

    #[test]
    fn writable_device_scan_and_readonly_favorite_each_use_their_own_options() {
        let mut cli = TextCli::try_parse_from([
            "crabcrypt",
            "-t",
            "--non-interactive",
            "--password=outer",
            "--pim=13",
            "--protect-hidden=yes",
            "--protection-password=hidden",
            "--protection-pim=3",
            "--mount-options=system",
        ])
        .unwrap();
        let mount = PreparedMount::new(&mut cli).unwrap();
        let mut target = MountTarget {
            path: "/dev/rdisk45s1".into(),
            slot: Some(4),
            device_id: Some(8711),
            system_scope: Some(false),
            ..Default::default()
        };
        let (write, protected) = mount.invocation(&target, true).unwrap();
        assert!(
            write
                .windows(2)
                .any(|w| w[0] == "--device-id" && w[1] == "8711")
        );
        assert!(
            write
                .windows(2)
                .any(|w| w[0] == "--slot-at-least" && w[1] == "4")
        );
        assert!(write.iter().any(|a| a == "--probe-before-write"));
        assert!(write.iter().any(|a| a == "--allow-read-only-fallback"));
        assert!(!write.iter().any(|a| a == "--system-scope"));
        assert_eq!(
            crate::split_protected_credentials(protected).unwrap(),
            (13, 3, &b"outer"[..], &b"hidden"[..])
        );

        target.read_only = true;
        target.mount_point = Some(PathBuf::new());
        let (read, plain) = mount.invocation(&target, false).unwrap();
        for option in ["--read-only", "--slot", "--no-filesystem", "--pim-stdin"] {
            assert!(read.iter().any(|a| a == option));
        }
        for option in [
            "--read-write",
            "--protect-hidden",
            "--probe-before-write",
            "--allow-read-only-fallback",
        ] {
            assert!(!read.iter().any(|a| a == option));
        }
        assert_eq!(plain, b"13\nouter");
        assert!(
            !read
                .iter()
                .chain(&write)
                .any(|a| a == "outer" || a == "hidden")
        );
    }
}

impl PreparedMount {
    fn start_worker(
        &self,
        mut args: Vec<OsString>,
        credentials: &[u8],
        cache: Option<&mut BatchCache>,
    ) -> io::Result<StartedMount> {
        let mut command = Command::new(std::env::current_exe()?);
        let mut socket = if cache.is_some() {
            let (parent, worker) = UnixStream::pair()?;
            command.stdin(Stdio::from(OwnedFd::from(worker)));
            args.insert(1, "--app-password-cache".into());
            Some(parent)
        } else {
            command.stdin(Stdio::piped());
            None
        };
        command.stdout(Stdio::piped());
        #[cfg(target_os = "macos")]
        let token_event_option = match self.token_access {
            MountTokenAccess::Prompt => Some("--text-token-pin-events"),
            MountTokenAccess::Parent => Some("--text-token-keyfile-events"),
            MountTokenAccess::Direct => None,
        };
        #[cfg(target_os = "macos")]
        let mut token_channel = if let Some(option) = token_event_option {
            let (parent, worker) = UnixStream::pair()?;
            command.stdout(Stdio::from(OwnedFd::from(worker)));
            args.insert(1, option.into());
            Some(parent)
        } else {
            None
        };
        let mut child = command
            .args(args)
            .process_group(0)
            .stderr(Stdio::null())
            .spawn()?;
        drop(command);
        let sent = match (&mut socket, cache.as_deref()) {
            (Some(channel), Some(cache)) => {
                let (token, outer) = credentials.split_at(self.token_bytes);
                let sent = channel
                    .write_all(token)
                    .and_then(|()| cache.send(channel, self.empty_outer))
                    .and_then(|()| channel.write_all(outer));
                sent.and(channel.shutdown(Shutdown::Write))
            }
            _ => child.stdin.take().unwrap().write_all(credentials),
        };
        #[cfg(target_os = "macos")]
        let events: Box<dyn BufRead> = if let Some(channel) = &token_channel {
            Box::new(BufReader::new(channel.try_clone()?))
        } else {
            Box::new(BufReader::new(child.stdout.take().unwrap()))
        };
        #[cfg(not(target_os = "macos"))]
        let events = BufReader::new(child.stdout.take().unwrap());
        for line in events.lines() {
            let event: Value = serde_json::from_str(&line?)?;
            match event["event"].as_str() {
                #[cfg(target_os = "macos")]
                Some(kind @ ("token_pin" | "token_keyfile")) => {
                    use crate::token_command::{
                        MountKeyfileRequest, MountPinRequest, MountTokenChannel,
                    };
                    let Some(channel) = &mut token_channel else {
                        return Err(io::Error::other("Unexpected mount token request."));
                    };
                    let response = match (self.token_access, kind) {
                        (MountTokenAccess::Prompt, "token_pin") => {
                            let request: MountPinRequest = serde_json::from_value(event)?;
                            TextCli::prompt_token_pin(
                                request.slot,
                                &request.label,
                                self.show_token_pin,
                                request.retry,
                            )
                        }
                        (MountTokenAccess::Parent, "token_keyfile") => {
                            let request: MountKeyfileRequest = serde_json::from_value(event)?;
                            request.read_keyfile()
                        }
                        _ => return Err(io::Error::other("Unexpected mount token request.")),
                    }
                    .and_then(|secret| MountTokenChannel::write_secret(&mut *channel, &secret));
                    if let Err(error) = response {
                        let _ = channel.shutdown(Shutdown::Write);
                        child.wait()?;
                        if crabcrypt::tokens::is_token_error(&error)
                            && !crate::compat_cli::TextCancellation::matches_error(&error)
                        {
                            return Err(io::Error::other(MountFailure {
                                kind: "token".into(),
                                detail: error.to_string(),
                            }));
                        }
                        return Err(error);
                    }
                }
                Some("mounted") => {
                    let slot = event["slot"]
                        .as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| {
                            io::Error::other("Mount worker reported an invalid slot.")
                        })?;
                    if let (Some(channel), Some(cache)) = (socket.as_mut(), cache) {
                        cache.accept(channel)?;
                    }
                    return Ok(StartedMount {
                        slot,
                        folder: MountedFolder::from_mount_report(&event),
                        read_only_fallback: event["read_only_fallback"] == true,
                    });
                }
                Some("error") => {
                    child.wait()?;
                    return Err(io::Error::other(MountFailure {
                        kind: event["kind"].as_str().unwrap_or("other").into(),
                        detail: event["detail"].as_str().unwrap_or("Mount failed.").into(),
                    }));
                }
                _ => {}
            }
        }
        let status = child.wait()?;
        sent?;
        Err(io::Error::other(format!(
            "Mount worker exited before reporting a mounted volume ({status})."
        )))
    }
}
