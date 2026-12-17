use super::TextKeyfiles;
use super::mount_options::{MountFilesystem, MountOptions};
use super::mount_point::Policy;
use super::preferences::NativeMountProfile;
use crate::sessions::{LAST_SLOT, private_directory, registry};
use crabcrypt::Prf;
use percent_encoding::{NON_ALPHANUMERIC, percent_encode};
use sha2::{Digest, Sha256};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct GuiLaunch {
    source: Option<PathBuf>,
    device_id: Option<u64>,
    keyfile_tool: Option<KeyfileTool>,
    token_module: Option<PathBuf>,
    header_action: Option<HeaderLaunchAction>,
    auto_mount: Option<GuiAutoMount>,
    wait_for_mount: bool,
    load_preferences: bool,
    profile: Option<NativeMountProfile>,
    no_hardware_crypto: bool,
    background: bool,
    explore: bool,
    slot: Option<u8>,
    filesystem: Option<MountFilesystem>,
    mount_point: Option<PathBuf>,
    allow_insecure_mount: bool,
    allow_shared_container: bool,
    mount_options: Option<MountOptions>,
    protect_hidden: Option<bool>,
    protection_prf: Option<Prf>,
    protection_keyfiles: Option<TextKeyfiles>,
    pims: LaunchPims,
    passwords: LaunchPasswords,
    prf: Option<Prf>,
    keyfiles: Option<TextKeyfiles>,
    allow_capture: bool,
    legacy_password_maxlength: bool,
    no_size_check: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyfileTool {
    Generator,
    AllTokens,
    SecurityTokens,
    EmvCards,
}

impl KeyfileTool {
    fn launch_url(self) -> &'static str {
        match self {
            Self::Generator => "crabcrypt://keyfile-generator",
            Self::AllTokens | Self::SecurityTokens | Self::EmvCards => {
                "crabcrypt://security-token-keyfiles"
            }
        }
    }
}

// Keep the parsing result for the most recent occurrence of each preset.
#[derive(Default)]
struct LaunchPresets {
    auto_mount: Option<Result<GuiAutoMount, ()>>,
    slot: Option<Result<u8, ()>>,
    filesystem: Option<Result<MountFilesystem, ()>>,
    mount_options: Option<Result<MountOptions, ()>>,
    protect_hidden: Option<Result<bool, ()>>,
    pim: Option<Result<u32, ()>>,
    protection_pim: Option<Result<u32, ()>>,
    password: Option<Result<Zeroizing<String>, ()>>,
    protection_password: Option<Result<Zeroizing<String>, ()>>,
    prf: Option<Result<Prf, ()>>,
    protection_prf: Option<Result<Prf, ()>>,
    keyfiles: Option<Result<TextKeyfiles, ()>>,
    protection_keyfiles: Option<Result<TextKeyfiles, ()>>,
}

impl LaunchPresets {
    fn apply_presets(self, launch: &mut GuiLaunch) -> Option<()> {
        launch.auto_mount = self.auto_mount.transpose().ok()?;
        launch.slot = self.slot.transpose().ok()?;
        launch.filesystem = self.filesystem.transpose().ok()?;
        launch.mount_options = self.mount_options.transpose().ok()?;
        launch.protect_hidden = self.protect_hidden.transpose().ok()?;
        launch.pims.outer = self.pim.transpose().ok()?;
        launch.pims.hidden = self.protection_pim.transpose().ok()?;
        launch.passwords.outer = self.password.transpose().ok()?;
        launch.passwords.hidden = self.protection_password.transpose().ok()?;
        launch.prf = self.prf.transpose().ok()?;
        launch.protection_prf = self.protection_prf.transpose().ok()?;
        launch.keyfiles = self.keyfiles.transpose().ok()?;
        launch.protection_keyfiles = self.protection_keyfiles.transpose().ok()?;
        Some(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderLaunchAction {
    Backup,
    Restore,
}

impl HeaderLaunchAction {
    fn issue_ticket(self, registry: &Path, query: &str) -> io::Result<MountLaunchTicket> {
        match self {
            Self::Backup => MountLaunchTicket::issue_in(
                registry,
                "crabcrypt://backup-headers",
                "backup-headers-request-",
                query,
            ),
            Self::Restore => MountLaunchTicket::issue_in(
                registry,
                "crabcrypt://restore-headers",
                "restore-headers-request-",
                query,
            ),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GuiAutoMount {
    Devices,
    Favorites,
    DevicesAndFavorites,
}

impl GuiAutoMount {
    fn ticket_prefix(self) -> Option<&'static str> {
        match self {
            Self::Devices => None,
            Self::Favorites => Some("favorite-request-"),
            Self::DevicesAndFavorites => Some("device-favorite-request-"),
        }
    }
}

struct MountLaunchTicket {
    marker: tempfile::TempDir,
    url: String,
    passwords: Option<LaunchPipe>,
    mount_reply: Option<LaunchPipe>,
}

impl MountLaunchTicket {
    const FAVORITES_ENDPOINT: &str = "crabcrypt://auto-mount-favorites";

    fn issue_in(directory: &Path, endpoint: &str, prefix: &str, query: &str) -> io::Result<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
        let name = format!("{prefix}{:032x}", u128::from_be_bytes(bytes));
        let mut marker_name = name.clone();
        let mut url = format!("{endpoint}/{name}");
        if !query.is_empty() {
            marker_name.push_str(&format!("-{:x}", Sha256::digest(query.as_bytes())));
            url.push('?');
            url.push_str(query);
        }
        let marker = tempfile::Builder::new()
            .prefix(&marker_name)
            .rand_bytes(0)
            .tempdir_in(directory)?;
        Ok(Self {
            marker,
            url,
            passwords: None,
            mount_reply: None,
        })
    }

    fn transfer_ticket(mut self) -> io::Result<()> {
        if let Some(reply) = self.mount_reply.take() {
            return reply.await_mount();
        }
        if let Some(passwords) = &self.passwords {
            passwords.await_claim("CrabCrypt did not receive the password request.")?;
        }
        let _ = self.marker.keep();
        Ok(())
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum VolumeReportKind {
    List,
    Properties,
    Error,
}

#[derive(serde::Serialize)]
pub(super) struct VolumeReport {
    pub(super) kind: VolumeReportKind,
    pub(super) text: String,
}

impl VolumeReport {
    pub(super) fn open_window(&self, background: bool, allow_capture: bool) -> io::Result<()> {
        let directory = registry()?;
        private_directory(&directory)?;
        let ticket = MountLaunchTicket::issue_in(
            &directory,
            "crabcrypt://volume-report",
            "volume-report-request-",
            "",
        )?;
        let record = OpenOptions::new()
            .mode(0o600)
            .create_new(true)
            .write(true)
            .open(ticket.marker.path().join("report"))?;
        serde_json::to_writer(record, self)?;
        GuiLaunch {
            background,
            allow_capture,
            ..GuiLaunch::default()
        }
        .open_application(Some(ticket))
    }
}

#[derive(Default)]
struct LaunchPims {
    outer: Option<u32>,
    hidden: Option<u32>,
}

impl LaunchPims {
    fn is_empty(&self) -> bool {
        self.outer.is_none() && self.hidden.is_none()
    }

    fn write_private_record(&self, marker: &Path) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .mode(0o600)
            .create_new(true)
            .write(true)
            .open(marker.join("pims"))?;
        // Use the out-of-range value for an omitted PIM. Zero is an explicit default.
        file.write_all(&self.outer.unwrap_or(u32::MAX).to_be_bytes())?;
        file.write_all(&self.hidden.unwrap_or(u32::MAX).to_be_bytes())
    }

    fn within_limit(&self, limit: u32) -> bool {
        self.outer.is_none_or(|pim| pim <= limit) && self.hidden.is_none_or(|pim| pim <= limit)
    }
}

#[derive(Default)]
struct LaunchPasswords {
    outer: Option<Zeroizing<String>>,
    hidden: Option<Zeroizing<String>>,
}

impl LaunchPasswords {
    fn is_empty(&self) -> bool {
        self.outer.is_none() && self.hidden.is_none()
    }

    fn within_limit(&self, limit: usize) -> bool {
        [&self.outer, &self.hidden]
            .into_iter()
            .all(|password| password.as_ref().is_none_or(|value| value.len() <= limit))
    }

    fn prepare_delivery(&self, marker: &Path) -> io::Result<LaunchPipe> {
        let passwords = [&self.outer, &self.hidden];
        let body_size = passwords
            .into_iter()
            .flatten()
            .map(|value| value.len())
            .sum::<usize>();
        let mut frame = Zeroizing::new(Vec::with_capacity(2 * size_of::<u16>() + body_size));
        for password in passwords {
            let size = password
                .as_ref()
                .map_or(u16::MAX, |value| value.len() as u16);
            frame.extend_from_slice(&size.to_be_bytes());
        }
        for password in passwords.into_iter().flatten() {
            frame.extend_from_slice(password.as_bytes());
        }
        LaunchPipe::queue_password_frame(marker.join("passwords"), &frame)
    }
}

struct LaunchPipe {
    path: PathBuf,
    reader: File,
    writer: Option<File>,
}

impl LaunchPipe {
    fn open_pipe(path: PathBuf) -> io::Result<Self> {
        let name = CString::new(path.as_os_str().as_bytes())?;
        if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&path)?;
        let writer = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&path)?;
        Ok(Self {
            path,
            reader,
            writer: Some(writer),
        })
    }

    fn queue_password_frame(path: PathBuf, frame: &[u8]) -> io::Result<Self> {
        let mut pipe = Self::open_pipe(path)?;
        pipe.writer.take().unwrap().write_all(frame)?;
        // Keep the queued bytes in the pipe until LaunchServices delivers the request.
        Ok(pipe)
    }

    fn await_claim(&self, diagnostic: &str) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(15);
        while self.path.try_exists()? {
            if Instant::now() >= deadline {
                return Err(io::Error::new(ErrorKind::TimedOut, diagnostic.to_owned()));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn await_mount(mut self) -> io::Result<()> {
        self.await_claim("CrabCrypt did not receive the mount request.")?;
        // Once the app holds the writer, its exit must be observable as EOF.
        drop(self.writer.take());
        let fd = self.reader.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } == -1
        {
            return Err(io::Error::last_os_error());
        }
        let mut response = [0];
        loop {
            match self.reader.read_exact(&mut response) {
                Ok(()) if response == [3] => continue,
                Ok(()) if response == [1] => return Ok(()),
                Ok(()) if response == [0] => return Err(super::TextCancellation::error()),
                Ok(()) if response == [2] => {
                    return Err(io::Error::other("Could not mount the volume."));
                }
                Ok(()) if response == [4] => {
                    return Err(io::Error::other("The volume is already mounted."));
                }
                Ok(()) if response == [5] => {
                    return Err(io::Error::other(
                        "CrabCrypt could not open the volume in Finder.",
                    ));
                }
                Ok(()) if response == [6] => {
                    return Err(io::Error::other(
                        "CrabCrypt could not finish closing the volume after cancellation.",
                    ));
                }
                Ok(()) => {
                    return Err(io::Error::other(
                        "CrabCrypt returned an invalid mount result.",
                    ));
                }
                Err(error) if error.kind() == ErrorKind::UnexpectedEof => {
                    return Err(io::Error::other(
                        "CrabCrypt closed without returning the mount result.",
                    ));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl GuiLaunch {
    pub(super) fn start_background_task(allow_capture: bool) -> io::Result<()> {
        Self {
            background: true,
            allow_capture,
            ..Self::default()
        }
        .open_application(None)
    }

    pub(super) fn show_self_test_result(
        result: &io::Result<()>,
        background: bool,
        allow_capture: bool,
    ) -> io::Result<()> {
        let response = tempfile::NamedTempFile::new()?;
        let mut args = vec!["-n".into(), "-W".into()];
        if background {
            args.push("-g".into());
        }
        Self::append_application_arguments(&mut args, &std::env::current_exe()?);
        let (status, message) = match result {
            Ok(()) => (
                "passed",
                crate::diagnostics_command::SELF_TEST_SUCCESS.into(),
            ),
            Err(error) => ("failed", error.to_string()),
        };
        args.extend([
            "--stdout".into(),
            response.path().as_os_str().into(),
            "--args".into(),
            "--show-self-test-result".into(),
            status.into(),
            message.into(),
        ]);
        if background {
            args.push("--background-task".into());
        }
        if allow_capture {
            args.push("--allow-screencapture".into());
        }
        if !Command::new("/usr/bin/open").args(args).status()?.success() {
            return Err(io::Error::other("Could not display the self-test result."));
        }
        if std::fs::read(response.path())? != b"dismissed\n" {
            return Err(io::Error::other(
                "The self-test result closed without a response.",
            ));
        }
        Ok(())
    }

    pub(super) fn confirm_force_eject(multiple: bool) -> io::Result<()> {
        let response = tempfile::NamedTempFile::new()?;
        let mut args = vec!["-n".into(), "-W".into()];
        Self::append_application_arguments(&mut args, &std::env::current_exe()?);
        args.extend([
            "--stdout".into(),
            response.path().as_os_str().into(),
            "--args".into(),
            "--confirm-force-eject".into(),
            if multiple { "multiple" } else { "single" }.into(),
        ]);
        if !Command::new("/usr/bin/open").args(args).status()?.success() {
            return Err(io::Error::other(
                "Could not open the Force Eject confirmation.",
            ));
        }
        match std::fs::read(response.path())?.as_slice() {
            b"force\n" => Ok(()),
            b"cancel\n" => Err(super::TextCancellation::error()),
            _ => Err(io::Error::other(
                "The Force Eject confirmation closed without a response.",
            )),
        }
    }

    fn open_application(&self, ticket: Option<MountLaunchTicket>) -> io::Result<()> {
        let args = self.arguments(&std::env::current_exe()?, ticket.as_ref())?;
        if !Command::new("/usr/bin/open").args(args).status()?.success() {
            return Err(io::Error::other(
                "Could not open the CrabCrypt application.",
            ));
        }
        if let Some(ticket) = ticket {
            ticket.transfer_ticket()?;
        }
        Ok(())
    }

    fn read_preset_value(
        option: &str,
        args: &mut impl Iterator<Item = OsString>,
    ) -> Option<OsString> {
        let value = option_value(option, args)?;
        if !option.contains('=')
            && value.to_str().is_some_and(|value| {
                value.starts_with("--")
                    || value.strip_prefix('-').is_some_and(|flags| {
                        !flags.is_empty()
                            && flags.bytes().all(|flag| b"CcdfhklmptuvV".contains(&flag))
                    })
            })
        {
            return None;
        }
        Some(value)
    }

    fn parse(mut args: impl Iterator<Item = OsString>, native: &clap::Command) -> Option<Self> {
        let mut launch = Self::default();
        let mut presets = LaunchPresets::default();
        let mut positional = false;
        let mut mount_requested = false;
        while let Some(arg) = args.next() {
            if !positional {
                match arg.to_str() {
                    Some("--") => {
                        positional = true;
                        continue;
                    }
                    Some("--mount") => {
                        mount_requested = true;
                        continue;
                    }
                    Some("--load-preferences") => {
                        launch.load_preferences = true;
                        continue;
                    }
                    Some("--no-hardware-crypto") => {
                        launch.no_hardware_crypto = true;
                        continue;
                    }
                    Some(
                        option @ ("--create-keyfile"
                        | "--list-token-keyfiles"
                        | "--list-securitytoken-keyfiles"
                        | "--list-emvtoken-keyfiles"),
                    ) => {
                        let tool = match option {
                            "--create-keyfile" => KeyfileTool::Generator,
                            "--list-token-keyfiles" => KeyfileTool::AllTokens,
                            "--list-securitytoken-keyfiles" => KeyfileTool::SecurityTokens,
                            _ => KeyfileTool::EmvCards,
                        };
                        if launch.keyfile_tool.is_some_and(|earlier| earlier != tool) {
                            return None;
                        }
                        launch.keyfile_tool = Some(tool);
                        continue;
                    }
                    Some(option)
                        if option == "--token-lib" || option.starts_with("--token-lib=") =>
                    {
                        let value = Self::read_preset_value(option, &mut args)?;
                        value.to_str()?;
                        launch.token_module = Some(PathBuf::from(value));
                        continue;
                    }
                    Some(option @ ("--backup-headers" | "--restore-headers")) => {
                        let action = if option == "--backup-headers" {
                            HeaderLaunchAction::Backup
                        } else {
                            HeaderLaunchAction::Restore
                        };
                        if launch
                            .header_action
                            .is_some_and(|earlier| earlier != action)
                        {
                            return None;
                        }
                        launch.header_action = Some(action);
                        continue;
                    }
                    Some(option)
                        if option == "--auto-mount" || option.starts_with("--auto-mount=") =>
                    {
                        let selector = Self::read_preset_value(option, &mut args)?;
                        presets.auto_mount = Some(match selector.to_str() {
                            Some("devices") => Ok(GuiAutoMount::Devices),
                            Some("favorites") => Ok(GuiAutoMount::Favorites),
                            Some("devices,favorites" | "favorites,devices") => {
                                Ok(GuiAutoMount::DevicesAndFavorites)
                            }
                            _ => Err(()),
                        });
                        continue;
                    }
                    Some("--explore") => {
                        launch.explore = true;
                        continue;
                    }
                    Some("--allow-insecure-mount") => {
                        launch.allow_insecure_mount = true;
                        continue;
                    }
                    Some("--force" | "-f") => {
                        launch.allow_shared_container = true;
                        continue;
                    }
                    Some(option) if option == "--slot" || option.starts_with("--slot=") => {
                        let value = Self::read_preset_value(option, &mut args)?;
                        let slot = value.to_str().and_then(|value| value.parse::<u8>().ok());
                        presets.slot =
                            Some(slot.filter(|slot| (1..=LAST_SLOT).contains(slot)).ok_or(()));
                        continue;
                    }
                    Some(option)
                        if option == "--filesystem" || option.starts_with("--filesystem=") =>
                    {
                        let value = Self::read_preset_value(option, &mut args)?;
                        presets.filesystem = Some(
                            value
                                .to_str()
                                .and_then(|v| MountFilesystem::parse_choice(v).ok())
                                .ok_or(()),
                        );
                        continue;
                    }
                    Some(option)
                        if option == "--protect-hidden"
                            || option.starts_with("--protect-hidden=") =>
                    {
                        let value = Self::read_preset_value(option, &mut args)?;
                        presets.protect_hidden = Some(match value.to_str() {
                            Some("yes") => Ok(true),
                            Some("no") => Ok(false),
                            _ => Err(()),
                        });
                        continue;
                    }
                    Some(option)
                        if matches!(
                            option.split('=').next(),
                            Some("--pim" | "--protection-pim")
                        ) =>
                    {
                        let value = Self::read_preset_value(option, &mut args)?;
                        let pim = value.to_str().and_then(|v| v.parse::<u32>().ok());
                        let destination = if option.starts_with("--protection-pim") {
                            &mut presets.protection_pim
                        } else {
                            &mut presets.pim
                        };
                        *destination = Some(pim.ok_or(()));
                        continue;
                    }
                    Some(option)
                        if matches!(
                            option.split('=').next(),
                            Some("--password" | "--protection-password")
                        ) || (option.starts_with("-p") && !option.starts_with("--")) =>
                    {
                        let value =
                            match option.strip_prefix("-p").filter(|value| !value.is_empty()) {
                                Some(value) => value.strip_prefix('=').unwrap_or(value).into(),
                                None => option_value(option, &mut args)?,
                            };
                        let destination = if option.starts_with("--protection-password") {
                            &mut presets.protection_password
                        } else {
                            &mut presets.password
                        };
                        let value = Zeroizing::new(value.into_vec());
                        let _argument = Zeroizing::new(arg.into_vec());
                        let password = str::from_utf8(&value)
                            .ok()
                            .and_then(|v| super::TextCli::parse_volume_password(v).ok());
                        *destination = Some(password.ok_or(()));
                        continue;
                    }
                    Some(option)
                        if matches!(
                            option.split('=').next(),
                            Some("--hash" | "--protection-hash")
                        ) =>
                    {
                        let value = Self::read_preset_value(option, &mut args)?;
                        let prf = value.to_str().and_then(|v| super::prf(v).ok());
                        let destination = if option.starts_with("--protection-hash") {
                            &mut presets.protection_prf
                        } else {
                            &mut presets.prf
                        };
                        *destination = Some(prf.ok_or(()));
                        continue;
                    }
                    Some(option)
                        if option == "--keyfiles"
                            || option.starts_with("--keyfiles=")
                            || option == "--protection-keyfiles"
                            || option.starts_with("--protection-keyfiles=")
                            || option.starts_with("-k") =>
                    {
                        let value =
                            match option.strip_prefix("-k").filter(|value| !value.is_empty()) {
                                Some(value) => value.strip_prefix('=').unwrap_or(value).into(),
                                None => option_value(option, &mut args)?,
                            };
                        if matches!(option, "--keyfiles" | "-k" | "--protection-keyfiles")
                            && value != "-"
                            && value.as_bytes().starts_with(b"-")
                        {
                            return None;
                        }
                        let paths = value
                            .to_str()
                            .and_then(|value| value.parse::<TextKeyfiles>().ok())
                            .filter(|paths| {
                                paths.iter().all(|path| {
                                    let name = path.as_os_str().as_bytes();
                                    !name.starts_with(b"token://") && !name.starts_with(b"emv://")
                                })
                            });
                        let destination = if option.starts_with("--protection-keyfiles") {
                            &mut presets.protection_keyfiles
                        } else {
                            &mut presets.keyfiles
                        };
                        *destination = Some(paths.ok_or(()));
                        continue;
                    }
                    Some(option)
                        if option == "--mount-options"
                            || option.starts_with("--mount-options=")
                            || option.starts_with("-m") =>
                    {
                        let value =
                            match option.strip_prefix("-m").filter(|value| !value.is_empty()) {
                                Some(value) => value.strip_prefix('=').unwrap_or(value).into(),
                                None => Self::read_preset_value(option, &mut args)?,
                            };
                        presets.mount_options = Some(
                            value
                                .to_str()
                                .and_then(|v| MountOptions::parse(v).ok())
                                .ok_or(()),
                        );
                        continue;
                    }
                    Some("--background-task") => {
                        launch.background = true;
                        continue;
                    }
                    Some("--allow-screencapture") => {
                        launch.allow_capture = true;
                        continue;
                    }
                    Some("--display-password") => continue,
                    Some("--legacy-password-maxlength") => {
                        launch.legacy_password_maxlength = true;
                        continue;
                    }
                    Some("--no-size-check") => {
                        launch.no_size_check = true;
                        continue;
                    }
                    Some(value)
                        if value.starts_with('-')
                            || (launch.source.is_none() && value == "help") =>
                    {
                        return None;
                    }
                    _ => {}
                }
                if launch.source.is_none()
                    && native
                        .get_subcommands()
                        .any(|command| arg == OsStr::new(command.get_name()))
                {
                    return None;
                }
            }
            let path = PathBuf::from(arg);
            if launch.source.is_none() {
                if path.is_file() {
                    launch.source = Some(path);
                } else {
                    let (device, id) = crabcrypt::disk_attachment(&path)?;
                    launch.source = Some(device);
                    launch.device_id = Some(id);
                }
            } else if launch.mount_point.is_none() {
                launch.mount_point = Some(path);
            } else {
                return None;
            }
        }
        presets.apply_presets(&mut launch)?;
        if launch.no_hardware_crypto && !launch.load_preferences {
            return None;
        }
        if launch.load_preferences
            && (launch.keyfile_tool.is_some()
                || launch.header_action.is_some()
                || (!mount_requested && launch.source.is_none() && launch.auto_mount.is_none()))
        {
            return None;
        }
        if launch.token_module.is_some()
            && !launch.load_preferences
            && !matches!(
                launch.keyfile_tool,
                Some(KeyfileTool::AllTokens | KeyfileTool::SecurityTokens | KeyfileTool::EmvCards)
            )
        {
            return None;
        }
        let custom_folder = launch
            .mount_point
            .as_ref()
            .is_some_and(|path| !path.as_os_str().is_empty());
        if launch.allow_insecure_mount && !custom_folder {
            return None;
        }
        if launch.header_action.is_some() {
            return (!mount_requested
                && launch.keyfile_tool.is_none()
                && launch.auto_mount.is_none()
                && !launch.has_mount_presets()
                && !launch.no_size_check)
                .then_some(launch);
        }
        launch.wait_for_mount = mount_requested;
        if launch.needs_document_request()
            && launch.source.is_none()
            && launch.auto_mount.is_none()
            && !launch.wait_for_mount
        {
            return None;
        }
        let system_scope = launch
            .mount_options
            .as_ref()
            .is_some_and(|options| options.system_scope);
        if system_scope && launch.device_id.is_none() {
            return None;
        }
        let pim_limit = if system_scope {
            u32::from(u16::MAX)
        } else {
            crabcrypt::MAX_PIM
        };
        if !launch.pims.within_limit(pim_limit) {
            return None;
        }
        if !launch
            .passwords
            .within_limit(if launch.legacy_password_maxlength {
                64
            } else {
                128
            })
        {
            return None;
        }
        if launch.keyfile_tool.is_some() && (mount_requested || launch.source.is_some()) {
            return None;
        }
        if launch.auto_mount.is_some()
            && (mount_requested
                || launch.keyfile_tool.is_some()
                || launch.source.is_some()
                || launch.no_size_check)
        {
            return None;
        }
        if launch
            .auto_mount
            .and_then(GuiAutoMount::ticket_prefix)
            .is_some()
            && (launch.legacy_password_maxlength || launch.allow_capture)
        {
            return None;
        }
        Some(launch)
    }

    fn arguments(
        &self,
        executable: &Path,
        ticket: Option<&MountLaunchTicket>,
    ) -> io::Result<Vec<OsString>> {
        let mut args = Vec::new();
        if self.background {
            args.push("-g".into());
            if self.keyfile_tool.is_none() {
                args.push("-j".into());
            }
        }
        Self::append_application_arguments(&mut args, executable);
        if let Some(ticket) = ticket {
            args.extend(["-u".into(), OsString::from(&ticket.url)]);
        } else if self.needs_ticket() {
            return Err(io::Error::other("The mount launch request is missing."));
        } else if let Some(tool) = self.keyfile_tool {
            args.extend(["-u".into(), tool.launch_url().into()]);
        } else if self.auto_mount == Some(GuiAutoMount::Devices) {
            let query = self.mount_preset_query()?;
            let url = if query.is_empty() {
                "crabcrypt://auto-mount-devices".into()
            } else {
                format!("crabcrypt://auto-mount-devices?{query}")
            };
            args.extend(["-u".into(), url.into()]);
        } else if let Some(path) = &self.source {
            let path = std::path::absolute(path)?;
            if self.needs_document_request() {
                let query = self.document_query(&path)?;
                args.extend([
                    "-u".into(),
                    format!("{}?{query}", self.document_endpoint()).into(),
                ]);
            } else {
                args.push(path.into_os_string());
            }
        } else if self.background {
            // An open-URL event keeps an existing app’s window state.
            args.extend(["-u".into(), "crabcrypt://background-task".into()]);
        }
        if self.background
            || self.allow_capture
            || self.legacy_password_maxlength
            || self.no_size_check
        {
            args.push("--args".into());
            if self.background {
                args.push("--background-task".into());
            }
            if self.allow_capture {
                args.push("--allow-screencapture".into());
            }
            if self.legacy_password_maxlength {
                args.push("--legacy-password-maxlength".into());
            }
            if self.no_size_check {
                args.push("--no-size-check".into());
            }
        }
        Ok(args)
    }

    fn append_application_arguments(args: &mut Vec<OsString>, executable: &Path) {
        if let Some(bundle) = application_bundle(executable) {
            args.extend(["-a".into(), bundle.into_os_string()]);
        } else {
            args.extend(["-b".into(), "local.crabcrypt.CrabCrypt".into()]);
        }
    }

    fn document_endpoint(&self) -> &'static str {
        if self.explore {
            "crabcrypt-mount://explore"
        } else {
            "crabcrypt-mount://open"
        }
    }

    fn source_query(&self, path: &Path) -> String {
        let encoded = percent_encode(path.as_os_str().as_bytes(), NON_ALPHANUMERIC);
        let mut query = format!("path={encoded}");
        if let Some(id) = self.device_id {
            query.push_str(&format!("&device={id}"));
        }
        query
    }

    fn document_query(&self, path: &Path) -> io::Result<String> {
        let mut query = self.source_query(path);
        self.append_unlock_presets(&mut query)?;
        let policy = if self.allow_insecure_mount {
            Policy::AllowUserPath
        } else {
            Policy::Restricted
        };
        let mount_point = self
            .mount_point
            .as_ref()
            .filter(|path| !path.as_os_str().is_empty())
            .map(|path| policy.validate(path))
            .transpose()?;
        if self.filesystem == Some(MountFilesystem::DeviceOnly)
            || (self.mount_point.is_some() && mount_point.is_none())
        {
            query.push_str("&filesystem=none");
        } else if let Some(path) = mount_point {
            let encoded = percent_encode(path.as_os_str().as_bytes(), NON_ALPHANUMERIC);
            query.push_str(&format!("&mountpoint={encoded}"));
            if self.allow_insecure_mount {
                query.push_str("&allow-insecure-mount=1");
            }
        }
        self.append_mount_flags(&mut query);
        Ok(query)
    }

    fn issue_ticket(&self, registry: &Path) -> io::Result<MountLaunchTicket> {
        if let (Some(tool), Some(module)) = (self.keyfile_tool, &self.token_module) {
            let path = if module.as_os_str().is_empty() {
                PathBuf::new()
            } else {
                std::path::absolute(module)?
            };
            let encoded = percent_encode(path.as_os_str().as_bytes(), NON_ALPHANUMERIC);
            return MountLaunchTicket::issue_in(
                registry,
                tool.launch_url(),
                "token-module-request-",
                &format!("module={encoded}"),
            );
        }
        if let Some(action) = self.header_action {
            let query = match &self.source {
                Some(path) => self.source_query(&std::path::absolute(path)?),
                None => String::new(),
            };
            return action.issue_ticket(registry, &query);
        }
        let (endpoint, prefix, query) = match self.auto_mount {
            Some(GuiAutoMount::Devices) => (
                "crabcrypt://auto-mount-devices",
                "device-request-",
                self.mount_preset_query()?,
            ),
            Some(mode) => (
                MountLaunchTicket::FAVORITES_ENDPOINT,
                mode.ticket_prefix().unwrap(),
                self.mount_preset_query()?,
            ),
            None if self.wait_for_mount && self.source.is_none() => (
                "crabcrypt-mount://choose",
                "choose-file-request-",
                self.mount_preset_query()?,
            ),
            None => {
                let path = self
                    .source
                    .as_ref()
                    .ok_or_else(|| io::Error::other("The mount launch request has no source."))?;
                let prefix = match (self.wait_for_mount, self.explore) {
                    (true, true) => "mount-explore-request-",
                    (true, false) => "mount-document-request-",
                    (false, true) => "explore-request-",
                    (false, false) => "document-request-",
                };
                (
                    self.document_endpoint(),
                    prefix,
                    self.document_query(&std::path::absolute(path)?)?,
                )
            }
        };
        let mut ticket = MountLaunchTicket::issue_in(registry, endpoint, prefix, &query)?;
        if !self.pims.is_empty() {
            self.pims.write_private_record(ticket.marker.path())?;
        }
        if !self.passwords.is_empty() {
            ticket.passwords = Some(self.passwords.prepare_delivery(ticket.marker.path())?);
        }
        if self.wait_for_mount {
            ticket.mount_reply = Some(LaunchPipe::open_pipe(
                ticket.marker.path().join("mount-result"),
            )?);
        }
        Ok(ticket)
    }

    fn mount_preset_query(&self) -> io::Result<String> {
        let mut query = String::new();
        if self.explore {
            query.push_str("&explore=1");
        }
        self.append_unlock_presets(&mut query)?;
        if self.filesystem == Some(MountFilesystem::DeviceOnly) {
            query.push_str("&filesystem=none");
        }
        self.append_mount_flags(&mut query);
        if self
            .auto_mount
            .and_then(GuiAutoMount::ticket_prefix)
            .is_some()
            && let Some(profile) = &self.profile
        {
            let file = std::path::absolute(profile.favorites_file())?;
            let encoded = percent_encode(file.as_os_str().as_bytes(), NON_ALPHANUMERIC);
            query.push_str(&format!("&profile-favorites={encoded}"));
        }
        if !query.is_empty() {
            query.remove(0);
        }
        Ok(query)
    }

    fn append_unlock_presets(&self, query: &mut String) -> io::Result<()> {
        if !self.pims.is_empty() {
            query.push_str("&pims=1");
        }
        if !self.passwords.is_empty() {
            query.push_str("&passwords=1");
        }
        if let Some(slot) = self.slot {
            query.push_str(&format!("&slot={slot}"));
        }
        let profile_prf = self.profile.as_ref().and_then(|profile| profile.prf);
        if let Some(prf) = self.prf.or(profile_prf) {
            query.push_str(&format!("&hash={prf}"));
        }
        if let Some(prf) = self.protection_prf.or(profile_prf) {
            query.push_str(&format!("&protection-hash={prf}"));
        }
        let profile_keyfiles = self.profile.as_ref().and_then(NativeMountProfile::keyfiles);
        let keyfiles = self.keyfiles.as_ref().or(profile_keyfiles);
        Self::append_keyfile_paths(query, "keyfile", keyfiles)?;
        let provider = self.token_module.as_ref().or_else(|| {
            self.profile
                .as_ref()
                .and_then(|profile| profile.token_provider.as_ref())
        });
        if keyfiles.is_some_and(|paths| {
            paths
                .iter()
                .any(|path| path.as_os_str().as_bytes().starts_with(b"token://"))
        }) && let Some(provider) = provider
        {
            if !provider.is_absolute() {
                return Err(super::invalid(
                    "The PKCS#11 provider must use an absolute path.",
                ));
            }
            let encoded = percent_encode(provider.as_os_str().as_bytes(), NON_ALPHANUMERIC);
            query.push_str(&format!("&profile-provider={encoded}"));
        }
        Self::append_keyfile_paths(
            query,
            "protection-keyfile",
            self.protection_keyfiles.as_ref(),
        )
    }

    fn append_keyfile_paths(
        query: &mut String,
        parameter: &str,
        paths: Option<&TextKeyfiles>,
    ) -> io::Result<()> {
        if let Some(keyfiles) = paths {
            if keyfiles.is_empty() {
                query.push_str(&format!("&{parameter}="));
            }
            for path in keyfiles.iter() {
                let argument = if let Some(uri) =
                    path.to_str().filter(|uri| uri.starts_with("token://"))
                {
                    OsString::from(uri.parse::<crabcrypt::tokens::TokenPath>()?.to_string())
                } else if let Some(uri) = path.to_str().filter(|uri| uri.starts_with("emv://")) {
                    OsString::from(uri.parse::<crabcrypt::emv::CardPath>()?.to_string())
                } else {
                    std::path::absolute(path)?.into_os_string()
                };
                let encoded = percent_encode(argument.as_bytes(), NON_ALPHANUMERIC);
                query.push_str(&format!("&{parameter}={encoded}"));
            }
        }
        Ok(())
    }

    fn has_protection_options(&self) -> bool {
        self.protect_hidden.is_some()
            || self.protection_prf.is_some()
            || self.protection_keyfiles.is_some()
    }

    fn needs_ticket(&self) -> bool {
        self.header_action.is_some()
            || self.token_module.is_some()
            || self.wait_for_mount
            || self.load_preferences
            || self.allow_shared_container
            || self.has_protection_options()
            || !self.pims.is_empty()
            || !self.passwords.is_empty()
            || (self.explore && self.auto_mount.is_some())
            || self
                .auto_mount
                .and_then(GuiAutoMount::ticket_prefix)
                .is_some()
    }

    fn append_mount_flags(&self, query: &mut String) {
        if self.allow_shared_container {
            query.push_str("&allow-shared-container=1");
        }
        if let Some(protected) = self.protect_hidden {
            query.push_str(if protected {
                "&protect-hidden=1"
            } else {
                "&protect-hidden=0"
            });
        }
        let options = self.mount_options.as_ref();
        let profile = self.profile.as_ref();
        if options.is_some_and(|options| options.read_only)
            || profile.is_some_and(|profile| profile.read_only)
        {
            query.push_str("&readonly=1");
        }
        if options.is_some_and(|options| options.backup_header) {
            query.push_str("&headerbak=1");
        }
        if options.is_some_and(|options| options.update_timestamps)
            || profile.is_some_and(|profile| profile.update_timestamps)
        {
            query.push_str("&timestamp=1");
        }
        if options.is_some_and(|options| options.system_scope) {
            query.push_str("&system=1");
        }
        if let Some(profile) = profile {
            query.push_str("&profile=1");
            if profile.cache_password {
                query.push_str("&cache-password=1");
            }
            if profile.no_hardware_crypto || self.no_hardware_crypto {
                query.push_str("&no-hardware-crypto=1");
            }
            if profile.emv_enabled {
                query.push_str("&profile-emv=1");
            }
            if profile.close_token_sessions {
                query.push_str("&close-token-sessions=1");
            }
        }
    }

    fn apply_mount_profile(&mut self, profile: NativeMountProfile) {
        self.explore |= profile.explore;
        self.profile = Some(profile);
    }

    fn needs_document_request(&self) -> bool {
        self.has_mount_presets() || self.device_id.is_some()
    }

    fn has_mount_presets(&self) -> bool {
        self.explore
            || self.allow_shared_container
            || self.slot.is_some()
            || self.filesystem == Some(MountFilesystem::DeviceOnly)
            || self.mount_options.is_some()
            || self.has_protection_options()
            || !self.pims.is_empty()
            || !self.passwords.is_empty()
            || self.mount_point.is_some()
            || self.prf.is_some()
            || self.keyfiles.is_some()
    }
}

fn option_value(option: &str, args: &mut impl Iterator<Item = OsString>) -> Option<OsString> {
    match option.split_once('=') {
        Some((_, value)) => Some(value.into()),
        None => args.next(),
    }
}

fn application_bundle(executable: &Path) -> Option<PathBuf> {
    let directory = executable.parent()?;
    if directory.ends_with("Contents/MacOS") {
        return Some(directory.parent()?.parent()?.to_owned());
    }
    let mut bundle = directory.join("CrabCrypt.app");
    if directory.file_name() == Some(OsStr::new("debug")) && !bundle.is_dir() {
        bundle = directory.parent()?.join("release/CrabCrypt.app");
    }
    bundle
        .join("Contents/MacOS/CrabCryptUI")
        .is_file()
        .then_some(bundle)
}

pub(super) fn dispatch(native: &clap::Command) -> Option<io::Result<()>> {
    let mut launch = GuiLaunch::parse(std::env::args_os().skip(1), native)?;
    Some((|| {
        if launch.load_preferences {
            launch
                .apply_mount_profile(NativeMountProfile::load_profile(launch.keyfiles.is_none())?);
        }
        let ticket = if launch.needs_ticket() {
            let directory = registry()?;
            private_directory(&directory)?;
            Some(launch.issue_ticket(&directory)?)
        } else {
            None
        };
        launch.open_application(ticket)
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::io::Read;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    #[test]
    fn native_verbs_and_text_selectors_stay_in_the_terminal() {
        let native = crate::Cli::command();
        for args in [
            vec!["mount"],
            vec!["--text"],
            vec!["--help"],
            vec!["--background-task", "-t"],
        ] {
            assert!(GuiLaunch::parse(args.into_iter().map(OsString::from), &native).is_none());
        }
    }

    #[test]
    fn queues_gui_passwords_in_a_private_pipe() {
        let registry = tempfile::tempdir().unwrap();
        let native = crate::Cli::command();
        let superseded_password = format!("--password={}", "x".repeat(129));
        let args = [
            "--auto-mount=devices",
            "--auto-mount=favorites",
            &superseded_password,
            "-pcafe\u{301}",
            "--protection-password=ignored",
            "--protection-password=",
            "--pim=-1",
            "--pim=1",
        ];
        let launch = GuiLaunch::parse(args.into_iter().map(OsString::from), &native).unwrap();
        let ticket = launch.issue_ticket(registry.path()).unwrap();
        assert!(ticket.url.contains("passwords=1") && ticket.url.contains("pims=1"));
        assert!(
            ticket
                .url
                .starts_with(MountLaunchTicket::FAVORITES_ENDPOINT)
        );
        assert!(!ticket.url.contains("caf"));
        assert_eq!(
            std::fs::read(ticket.marker.path().join("pims")).unwrap(),
            b"\x00\x00\x00\x01\xff\xff\xff\xff"
        );
        let pipe = ticket.marker.path().join("passwords");
        let metadata = pipe.metadata().unwrap();
        assert!(metadata.file_type().is_fifo());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let mut reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&pipe)
            .unwrap();
        std::fs::remove_file(pipe).unwrap();
        ticket.transfer_ticket().unwrap();
        let mut frame = Vec::new();
        reader.read_to_end(&mut frame).unwrap();
        assert_eq!(frame, b"\x00\x05\x00\x00caf\xc3\xa9");

        let legacy = [
            "--legacy-password-maxlength".into(),
            "--auto-mount=devices".into(),
            format!("--password={}", "é".repeat(33)).into(),
        ];
        assert!(GuiLaunch::parse(legacy.into_iter(), &native).is_none());
    }

    #[test]
    fn launches_header_tools_with_single_use_paths_and_preserves_text_mode() {
        let native = crate::Cli::command();
        let registry = tempfile::tempdir().unwrap();
        let source = registry.path().join("volume café #1.hc");
        std::fs::write(&source, b"fixture").unwrap();
        let bundle = registry.path().join("CrabCrypt.app");
        let executable = bundle.join("Contents/MacOS/crabcrypt");
        let restore = GuiLaunch::parse(
            [source.clone().into_os_string(), "--restore-headers".into()].into_iter(),
            &native,
        )
        .unwrap();
        let ticket = restore.issue_ticket(registry.path()).unwrap();
        let suffix = ticket
            .url
            .strip_prefix("crabcrypt://restore-headers/")
            .unwrap();
        let (name, query) = suffix.split_once('?').unwrap();
        assert!(name.starts_with("restore-headers-request-"));
        assert_eq!(query, restore.source_query(&source));
        assert!(query.ends_with("volume%20caf%C3%A9%20%231%2Ehc"));
        assert_eq!(
            ticket.marker.path().file_name().unwrap(),
            format!("{name}-{:x}", Sha256::digest(query.as_bytes())).as_str()
        );
        assert_eq!(
            restore.arguments(&executable, Some(&ticket)).unwrap(),
            [
                "-a".into(),
                bundle.into_os_string(),
                "-u".into(),
                ticket.url.as_str().into()
            ]
        );

        let backup = GuiLaunch::parse(
            ["--backup-headers", "--backup-headers"]
                .into_iter()
                .map(OsString::from),
            &native,
        )
        .unwrap();
        let ticket = backup.issue_ticket(registry.path()).unwrap();
        assert!(
            ticket
                .url
                .starts_with("crabcrypt://backup-headers/backup-headers-request-")
        );
        assert!(!ticket.url.contains('?'));

        for args in [
            vec!["-t", "--backup-headers"],
            vec!["--restore-headers", "--text"],
            vec!["--backup-headers", "--restore-headers"],
            vec!["--mount", "--restore-headers"],
            vec!["--backup-headers", "--filesystem=none"],
            vec!["--restore-headers", "--create-keyfile"],
        ] {
            assert!(GuiLaunch::parse(args.into_iter().map(OsString::from), &native).is_none());
        }
    }

    #[test]
    fn launches_its_own_bundle_with_private_path_as_one_file_argument() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("volume café.hc");
        std::fs::write(&file, b"fixture").unwrap();
        let bundle = dir.path().join("Gallery.app");
        let exe = bundle.join("Contents/MacOS/crabcrypt");
        let native = crate::Cli::command();
        let launch = GuiLaunch::parse(
            [
                OsString::from("--background-task"),
                file.clone().into_os_string(),
                "--allow-screencapture".into(),
            ]
            .into_iter(),
            &native,
        )
        .unwrap();
        assert_eq!(
            launch.arguments(&exe, None).unwrap(),
            vec![
                OsString::from("-g"),
                "-j".into(),
                "-a".into(),
                bundle.into_os_string(),
                file.into_os_string(),
                "--args".into(),
                "--background-task".into(),
                "--allow-screencapture".into()
            ]
        );
    }

    #[test]
    fn launches_explicit_mount_with_the_finder_override() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("volume & 50%.hc");
        std::fs::write(&file, []).unwrap();
        let args = ["--explore".into(), file.clone().into_os_string()];
        let launch = GuiLaunch::parse(args.into_iter(), &crate::Cli::command()).unwrap();
        let executable = Path::new("/Applications/CrabCrypt.app/Contents/MacOS/crabcrypt");
        let args = launch.arguments(executable, None).unwrap();
        assert_eq!(args[..3], ["-a", "/Applications/CrabCrypt.app", "-u"]);
        let url = args[3].to_str().unwrap();
        let encoded = url.strip_prefix("crabcrypt-mount://explore?path=").unwrap();
        assert_eq!(
            percent_encoding::percent_decode_str(encoded).collect::<Vec<_>>(),
            file.as_os_str().as_bytes()
        );

        for flag in ["--force", "-f"] {
            let args = ["--mount", flag]
                .into_iter()
                .map(OsString::from)
                .chain([file.clone().into_os_string()]);
            let launch = GuiLaunch::parse(args, &crate::Cli::command()).unwrap();
            assert!(launch.arguments(executable, None).is_err());
            let ticket = launch.issue_ticket(directory.path()).unwrap();
            assert!(
                ticket
                    .url
                    .starts_with("crabcrypt-mount://open/mount-document-request-")
            );
            assert!(ticket.url.ends_with("&allow-shared-container=1"));
            let reply = ticket.marker.path().join("mount-result");
            let mut writer = OpenOptions::new().write(true).open(&reply).unwrap();
            std::fs::remove_file(reply).unwrap();
            writer.write_all(&[3, 1]).unwrap();
            drop(writer);
            ticket.transfer_ticket().unwrap();
        }

        let native = crate::Cli::command();
        let launch = GuiLaunch::parse(["--mount".into()].into_iter(), &native).unwrap();
        let ticket = launch.issue_ticket(directory.path()).unwrap();
        assert!(
            ticket
                .url
                .starts_with("crabcrypt-mount://choose/choose-file-request-")
        );
        assert!(!ticket.url.contains('?'));
        assert!(launch.arguments(executable, None).is_err());
        let reply = ticket.marker.path().join("mount-result");
        let mut writer = OpenOptions::new().write(true).open(&reply).unwrap();
        std::fs::remove_file(reply).unwrap();
        writer.write_all(&[0]).unwrap();
        drop(writer);
        let error = ticket.transfer_ticket().unwrap_err();
        assert!(super::super::TextCancellation::matches_error(&error));

        let launch = GuiLaunch::parse(
            ["--mount", "--password=test"]
                .into_iter()
                .map(OsString::from),
            &native,
        )
        .unwrap();
        let ticket = launch.issue_ticket(directory.path()).unwrap();
        let reply = ticket.marker.path().join("mount-result");
        let writer = OpenOptions::new().write(true).open(&reply).unwrap();
        std::fs::remove_file(reply).unwrap();
        drop(writer);
        assert!(ticket.marker.path().join("passwords").exists());
        let error = ticket.transfer_ticket().unwrap_err();
        assert_eq!(
            error.to_string(),
            "CrabCrypt closed without returning the mount result."
        );

        let args = ["--mount", "--explore", "-f", "--slot=23", "-mro,headerbak"];
        let launch = GuiLaunch::parse(args.into_iter().map(OsString::from), &native).unwrap();
        let ticket = launch.issue_ticket(directory.path()).unwrap();
        assert!(
            ticket
                .url
                .ends_with("?explore=1&slot=23&allow-shared-container=1&readonly=1&headerbak=1")
        );
        assert_eq!(
            launch.arguments(executable, Some(&ticket)).unwrap()[3],
            ticket.url.as_str()
        );
        for args in [
            ["-t", "--mount"],
            ["--non-interactive", "--mount"],
            ["-f", "--slot=23"],
        ] {
            assert!(GuiLaunch::parse(args.into_iter().map(OsString::from), &native).is_none());
        }
    }

    #[test]
    fn forwards_the_requested_slot_and_device_only_mode() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("volume.hc");
        std::fs::write(&file, []).unwrap();
        let native = crate::Cli::command();
        let executable = Path::new("/Applications/CrabCrypt.app/Contents/MacOS/crabcrypt");
        for options in [
            ["--slot", "23", "--filesystem=NONE"],
            ["--slot=23", "--filesystem", "none"],
        ] {
            let args = options
                .into_iter()
                .map(OsString::from)
                .chain([file.clone().into_os_string()]);
            let launch = GuiLaunch::parse(args, &native).unwrap();
            let args = launch.arguments(executable, None).unwrap();
            let url = args[3].to_str().unwrap();
            assert!(url.starts_with("crabcrypt-mount://open?path="));
            assert!(url.ends_with("&slot=23&filesystem=none"));
        }
        for value in ["FAT", "exFAT", "HFS", "HFS+", "MacOsExt", "APFS", "Btrfs"] {
            let args = ["--slot=23", "--filesystem", value]
                .into_iter()
                .map(OsString::from)
                .chain([file.clone().into_os_string()]);
            let launch = GuiLaunch::parse(args, &native).unwrap();
            let args = launch.arguments(executable, None).unwrap();
            let url = args[3].to_str().unwrap();
            assert!(url.starts_with("crabcrypt-mount://open?path="));
            assert!(url.ends_with("&slot=23"), "{url}");
        }
        for option in ["--slot=0", "--slot=65", "--filesystem=bogus", "-t"] {
            let args = [option.into(), file.clone().into_os_string()];
            assert!(GuiLaunch::parse(args.into_iter(), &native).is_none());
        }
    }

    #[test]
    fn forwards_file_mount_options_to_the_unlock_form() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("volume.hc");
        std::fs::write(&file, []).unwrap();
        let native = crate::Cli::command();
        let executable = Path::new("/Applications/CrabCrypt.app/Contents/MacOS/crabcrypt");
        for options in [
            &["--mount-options", "ro,headerbak,timestamp,nokernelcrypto"][..],
            &["-m=readonly,headerbak,ts"][..],
            &["-mro,headerbak,ts"][..],
        ] {
            let args = options
                .iter()
                .map(OsString::from)
                .chain([file.clone().into_os_string()]);
            let launch = GuiLaunch::parse(args, &native).unwrap();
            let args = launch.arguments(executable, None).unwrap();
            assert!(
                args[3]
                    .to_str()
                    .unwrap()
                    .ends_with("&readonly=1&headerbak=1&timestamp=1")
            );
        }
        for option in ["--mount-options=system", "--mount-options=ro,unknown"] {
            let args = [option.into(), file.clone().into_os_string()];
            assert!(GuiLaunch::parse(args.into_iter(), &native).is_none());
        }
        for (answer, suffix) in [("yes", "&protect-hidden=1"), ("no", "&protect-hidden=0")] {
            let args = [
                "--explore".into(),
                "--protect-hidden".into(),
                answer.into(),
                file.clone().into_os_string(),
            ];
            let launch = GuiLaunch::parse(args.into_iter(), &native).unwrap();
            assert!(launch.arguments(executable, None).is_err());
            let ticket = launch.issue_ticket(directory.path()).unwrap();
            assert!(
                ticket
                    .url
                    .starts_with("crabcrypt-mount://explore/explore-request-")
            );
            assert!(ticket.url.ends_with(suffix));
            assert_eq!(
                launch.arguments(executable, Some(&ticket)).unwrap()[3],
                ticket.url.as_str()
            );
        }
        for option in ["--protect-hidden=maybe", "--protect-hidden="] {
            let args = [option.into(), file.clone().into_os_string()];
            assert!(GuiLaunch::parse(args.into_iter(), &native).is_none());
        }
        let hidden = [
            "--protection-hash",
            "HMAC-SHA-256",
            "--protection-keyfiles=keys,, hidden,folder",
        ];
        let args = hidden
            .into_iter()
            .map(OsString::from)
            .chain([file.clone().into_os_string()]);
        let launch = GuiLaunch::parse(args, &native).unwrap();
        assert!(launch.arguments(executable, None).is_err());
        let ticket = launch.issue_ticket(directory.path()).unwrap();
        assert!(
            ticket
                .url
                .contains("&protection-hash=sha256&protection-keyfile=")
        );
        assert!(ticket.url.contains("keys%2C%20hidden&protection-keyfile="));
        assert!(ticket.url.ends_with("%2Ffolder"));
        for option in [
            "--protection-hash=invalid",
            "--protection-keyfiles=token://slot/1/file/test",
        ] {
            let args = [option.into(), file.clone().into_os_string()];
            assert!(GuiLaunch::parse(args.into_iter(), &native).is_none());
        }
        let args = [
            "--pim=1977".into(),
            "--protection-pim".into(),
            "0".into(),
            file.clone().into_os_string(),
        ];
        let launch = GuiLaunch::parse(args.into_iter(), &native).unwrap();
        assert!(launch.arguments(executable, None).is_err());
        let ticket = launch.issue_ticket(directory.path()).unwrap();
        assert!(ticket.url.ends_with("&pims=1"));
        assert_eq!(ticket.url.split_once('?').unwrap().1.split('&').count(), 2);
        let record = ticket.marker.path().join("pims");
        assert_eq!(std::fs::read(&record).unwrap(), [0, 0, 7, 185, 0, 0, 0, 0]);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            record.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        for option in ["--pim=2147469", "--pim=-1", "--protection-pim="] {
            let args = [option.into(), file.clone().into_os_string()];
            assert!(GuiLaunch::parse(args.into_iter(), &native).is_none());
        }
    }

    #[test]
    fn forwards_the_explicit_hash_and_local_keyfile_list() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("volume.hc");
        std::fs::write(&file, []).unwrap();
        let native = crate::Cli::command();
        let executable = Path::new("/Applications/CrabCrypt.app/Contents/MacOS/crabcrypt");
        let args = [
            "--hash".into(),
            "HMAC-SHA-256".into(),
            "-krelative,, key & café.key,,,Second, folder".into(),
            file.clone().into_os_string(),
        ];
        let launch = GuiLaunch::parse(args.into_iter(), &native).unwrap();
        let args = launch.arguments(executable, None).unwrap();
        let url = args[3].to_str().unwrap();
        let (_, encoded) = url.split_once("&hash=sha256&keyfile=").unwrap();
        let (first, second) = encoded.split_once("&keyfile=").unwrap();
        for (encoded, path) in [
            (first, "relative, key & café.key,"),
            (second, "Second folder"),
        ] {
            let absolute = std::path::absolute(path).unwrap();
            assert_eq!(
                percent_encoding::percent_decode_str(encoded).collect::<Vec<_>>(),
                absolute.as_os_str().as_bytes()
            );
        }
        let args = ["--keyfiles=".into(), file.clone().into_os_string()];
        let launch = GuiLaunch::parse(args.into_iter(), &native).unwrap();
        assert!(
            launch.arguments(executable, None).unwrap()[3]
                .to_str()
                .unwrap()
                .ends_with("&keyfile=")
        );
        for option in [
            "--hash=unknown",
            "--keyfiles=token://slot/1/file/item",
            "--keyfiles=emv://slot/1",
            "--text",
        ] {
            assert!(
                GuiLaunch::parse(
                    [option.into(), file.clone().into_os_string()].into_iter(),
                    &native
                )
                .is_none()
            );
        }
        let args = ["-k".into(), "-".into(), file.clone().into_os_string()];
        let launch = GuiLaunch::parse(args.into_iter(), &native).unwrap();
        assert!(launch.keyfiles.unwrap().iter().eq([&PathBuf::from("-")]));
        let args = [
            "--keyfiles".into(),
            "--hash".into(),
            file.clone().into_os_string(),
        ];
        assert!(GuiLaunch::parse(args.into_iter(), &native).is_none());

        std::fs::write(
            directory.path().join("Configuration.xml"),
            r#"<VeraCrypt><configuration>
                <config key="MountVolumesReadOnly">1</config>
                <config key="PreserveTimestamps">0</config>
                <config key="OpenExplorerWindowAfterMount">1</config>
                <config key="DefaultPRF">HMAC-SHA-256</config>
                <config key="UseKeyfiles">1</config>
                <config key="CachePasswords">1</config>
                <config key="NoHardwareCrypto">1</config>
            </configuration></VeraCrypt>"#,
        )
        .unwrap();
        let keyfile = directory.path().join("Key & café, 1");
        std::fs::write(
            directory.path().join("Default Keyfiles.xml"),
            format!(
                "<VeraCrypt><defaultkeyfiles><keyfile>{}</keyfile></defaultkeyfiles></VeraCrypt>",
                keyfile.to_str().unwrap().replace('&', "&amp;")
            ),
        )
        .unwrap();

        let args = [
            "--load-preferences".into(),
            "--mount".into(),
            file.clone().into_os_string(),
        ];
        let mut launch = GuiLaunch::parse(args.into_iter(), &native).unwrap();
        assert!(launch.load_preferences && launch.wait_for_mount);
        launch
            .apply_mount_profile(NativeMountProfile::read_profile(directory.path(), true).unwrap());
        let ticket = launch.issue_ticket(directory.path()).unwrap();
        assert!(
            ticket
                .url
                .starts_with("crabcrypt-mount://explore/mount-explore-request-")
        );
        let query = ticket.url.split_once('?').unwrap().1;
        let encoded_keyfile = percent_encode(keyfile.as_os_str().as_bytes(), NON_ALPHANUMERIC);
        assert!(query.contains(&format!(
            "&hash=sha256&protection-hash=sha256&keyfile={encoded_keyfile}&"
        )));
        assert!(
            query.ends_with(
                "&readonly=1&timestamp=1&profile=1&cache-password=1&no-hardware-crypto=1"
            )
        );

        let args = [
            "--load-preferences".into(),
            "--mount".into(),
            "--hash=sha512".into(),
            "--keyfiles=".into(),
            "--no-hardware-crypto".into(),
            "-mheaderbak".into(),
        ];
        let mut choose = GuiLaunch::parse(args.into_iter(), &native).unwrap();
        choose.apply_mount_profile(
            NativeMountProfile::read_profile(directory.path(), false).unwrap(),
        );
        let ticket = choose.issue_ticket(directory.path()).unwrap();
        assert!(
            ticket
                .url
                .starts_with("crabcrypt-mount://choose/choose-file-request-")
        );
        assert!(ticket.url.ends_with("?explore=1&hash=sha512&protection-hash=sha256&keyfile=&readonly=1&headerbak=1&timestamp=1&profile=1&cache-password=1&no-hardware-crypto=1"));
        for (selector, endpoint, reads_favorites) in [
            (
                "devices",
                "crabcrypt://auto-mount-devices/device-request-",
                false,
            ),
            (
                "favorites",
                "crabcrypt://auto-mount-favorites/favorite-request-",
                true,
            ),
            (
                "devices,favorites",
                "crabcrypt://auto-mount-favorites/device-favorite-request-",
                true,
            ),
        ] {
            let args = [
                "--load-preferences".into(),
                format!("--auto-mount={selector}").into(),
                "--keyfiles=".into(),
            ];
            let mut launch = GuiLaunch::parse(args.into_iter(), &native).unwrap();
            launch.apply_mount_profile(
                NativeMountProfile::read_profile(directory.path(), false).unwrap(),
            );
            assert!(launch.needs_ticket() && !launch.wait_for_mount);
            let ticket = launch.issue_ticket(directory.path()).unwrap();
            assert!(ticket.url.starts_with(endpoint));
            let query = ticket.url.split_once('?').unwrap().1;
            assert!(query.contains("explore=1&hash=sha256&protection-hash=sha256&keyfile=&readonly=1&timestamp=1&profile=1"));
            assert_eq!(query.contains("&profile-favorites="), reads_favorites);
        }
        std::fs::write(
            directory.path().join("Configuration.xml"),
            r#"<VeraCrypt><configuration>
                <config key="UseKeyfiles">1</config>
                <config key="SecurityTokenLibrary">/opt/Provider &amp; Tools.dylib</config>
                <config key="EMVSupportEnabled">1</config>
                <config key="CloseSecurityTokenSessionsAfterMount">1</config>
            </configuration></VeraCrypt>"#,
        )
        .unwrap();
        let label = "cafe\u{301} /%&";
        std::fs::write(
            directory.path().join("Default Keyfiles.xml"),
            format!("<VeraCrypt><defaultkeyfiles><keyfile>token://slot/024/file/{}</keyfile><keyfile>emv://slot/1</keyfile></defaultkeyfiles></VeraCrypt>",
                    label.replace('&', "&amp;"))
        ).unwrap();
        let args = [
            "--load-preferences".into(),
            "--mount".into(),
            file.clone().into_os_string(),
        ];
        let mut launch = GuiLaunch::parse(args.into_iter(), &native).unwrap();
        launch
            .apply_mount_profile(NativeMountProfile::read_profile(directory.path(), true).unwrap());
        let ticket = launch.issue_ticket(directory.path()).unwrap();
        let decoded = percent_encoding::percent_decode_str(ticket.url.split_once('?').unwrap().1)
            .decode_utf8()
            .unwrap();
        assert!(decoded.ends_with(&format!("&keyfile=token://slot/24/file/{label}&keyfile=emv://slot/1&profile-provider=/opt/Provider & Tools.dylib&profile=1&profile-emv=1&close-token-sessions=1")));
        let args = [
            "--load-preferences",
            "--token-lib=/opt/Explicit.dylib",
            "--auto-mount=favorites",
        ];
        let mut launch = GuiLaunch::parse(args.into_iter().map(OsString::from), &native).unwrap();
        launch
            .apply_mount_profile(NativeMountProfile::read_profile(directory.path(), true).unwrap());
        let ticket = launch.issue_ticket(directory.path()).unwrap();
        assert!(
            ticket
                .url
                .contains("&profile-provider=%2Fopt%2FExplicit%2Edylib&profile=1")
        );
        assert!(
            GuiLaunch::parse(
                [
                    "-t".into(),
                    "--load-preferences".into(),
                    "--mount".into(),
                    file.into_os_string()
                ]
                .into_iter(),
                &native
            )
            .is_none()
        );
    }

    #[test]
    fn forwards_the_selected_disk_identity_and_system_scope() {
        let executable = Path::new("/Applications/CrabCrypt.app/Contents/MacOS/crabcrypt");
        let launch = GuiLaunch {
            source: Some(PathBuf::from("/dev/disk60s1")),
            device_id: Some(417),
            mount_options: Some(MountOptions::parse("ro,system").unwrap()),
            ..GuiLaunch::default()
        };
        let args = launch.arguments(executable, None).unwrap();
        let url = args[3].to_str().unwrap();
        assert!(url.ends_with("&device=417&readonly=1&system=1"));
    }

    #[test]
    fn forwards_the_positional_mount_folder_and_empty_device_only_argument() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("volume.hc");
        let folder = directory.path().join("mount & café");
        std::fs::write(&file, []).unwrap();
        std::fs::create_dir(&folder).unwrap();
        let native = crate::Cli::command();
        let executable = Path::new("/Applications/CrabCrypt.app/Contents/MacOS/crabcrypt");
        let launch = GuiLaunch::parse(
            [
                "--allow-insecure-mount".into(),
                file.clone().into_os_string(),
                folder.clone().into_os_string(),
            ]
            .into_iter(),
            &native,
        )
        .unwrap();
        let args = launch.arguments(executable, None).unwrap();
        let url = args[3].to_str().unwrap();
        let encoded = url
            .split_once("&mountpoint=")
            .unwrap()
            .1
            .strip_suffix("&allow-insecure-mount=1")
            .unwrap();
        assert_eq!(
            percent_encoding::percent_decode_str(encoded).collect::<Vec<_>>(),
            folder.canonicalize().unwrap().as_os_str().as_bytes(),
        );
        let launch = GuiLaunch::parse(
            [file.clone().into_os_string(), "".into()].into_iter(),
            &native,
        )
        .unwrap();
        assert!(
            launch.arguments(executable, None).unwrap()[3]
                .to_str()
                .unwrap()
                .ends_with("&filesystem=none")
        );
        let launch = GuiLaunch::parse(
            [
                "--filesystem=none".into(),
                file.clone().into_os_string(),
                folder.join("unused").into_os_string(),
            ]
            .into_iter(),
            &native,
        )
        .unwrap();
        assert!(
            launch.arguments(executable, None).unwrap()[3]
                .to_str()
                .unwrap()
                .ends_with("&filesystem=none")
        );
        let args = [
            file.into_os_string(),
            folder.into_os_string(),
            "extra".into(),
        ];
        assert!(GuiLaunch::parse(args.into_iter(), &native).is_none());
    }

    #[test]
    fn forwards_the_legacy_password_limit_to_the_gui() {
        let native = crate::Cli::command();
        let flag = "--legacy-password-maxlength";
        let launch = GuiLaunch::parse([OsString::from(flag)].into_iter(), &native).unwrap();
        let executable = Path::new("/Applications/CrabCrypt.app/Contents/MacOS/crabcrypt");
        let expected = ["-a", "/Applications/CrabCrypt.app", "--args", flag];
        assert_eq!(
            launch.arguments(executable, None).unwrap(),
            expected.map(OsString::from)
        );
    }

    #[test]
    fn forwards_the_available_space_override_to_the_gui() {
        let native = crate::Cli::command();
        let flag = "--no-size-check";
        let launch = GuiLaunch::parse([OsString::from(flag)].into_iter(), &native).unwrap();
        let executable = Path::new("/Applications/CrabCrypt.app/Contents/MacOS/crabcrypt");
        let expected = ["-a", "/Applications/CrabCrypt.app", "--args", flag];
        assert_eq!(
            launch.arguments(executable, None).unwrap(),
            expected.map(OsString::from)
        );
    }

    #[test]
    fn routes_bare_gui_commands() {
        let native = crate::Cli::command();
        let executable = Path::new("/Applications/CrabCrypt.app/Contents/MacOS/crabcrypt");
        let launch =
            GuiLaunch::parse([OsString::from("--background-task")].into_iter(), &native).unwrap();
        let expected = [
            "-g",
            "-j",
            "-a",
            "/Applications/CrabCrypt.app",
            "-u",
            "crabcrypt://background-task",
            "--args",
            "--background-task",
        ];
        assert_eq!(
            launch.arguments(executable, None).unwrap(),
            expected.map(OsString::from)
        );

        let flag = "--create-keyfile";
        let launch = GuiLaunch::parse([OsString::from(flag)].into_iter(), &native).unwrap();
        let expected = [
            "-a",
            "/Applications/CrabCrypt.app",
            "-u",
            "crabcrypt://keyfile-generator",
        ];
        assert_eq!(
            launch.arguments(executable, None).unwrap(),
            expected.map(OsString::from)
        );
        let launch = GuiLaunch::parse(
            ["--display-password", flag].into_iter().map(OsString::from),
            &native,
        )
        .unwrap();
        assert_eq!(
            launch.arguments(executable, None).unwrap(),
            expected.map(OsString::from)
        );
        let launch = GuiLaunch::parse(
            ["--background-task", flag].into_iter().map(OsString::from),
            &native,
        )
        .unwrap();
        let expected = [
            "-g",
            "-a",
            "/Applications/CrabCrypt.app",
            "-u",
            "crabcrypt://keyfile-generator",
            "--args",
            "--background-task",
        ];
        assert_eq!(
            launch.arguments(executable, None).unwrap(),
            expected.map(OsString::from)
        );
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("keyfile");
        std::fs::write(&output, []).unwrap();
        assert!(
            GuiLaunch::parse(
                [OsString::from(flag), output.into_os_string()].into_iter(),
                &native
            )
            .is_none()
        );
        for args in [["-t", flag], ["--mount", flag], [flag, "--size=64"]] {
            assert!(GuiLaunch::parse(args.into_iter().map(OsString::from), &native).is_none());
        }
        for flag in [
            "--list-token-keyfiles",
            "--list-securitytoken-keyfiles",
            "--list-emvtoken-keyfiles",
        ] {
            let launch = GuiLaunch::parse([OsString::from(flag)].into_iter(), &native).unwrap();
            assert_eq!(
                launch.arguments(executable, None).unwrap(),
                [
                    "-a",
                    "/Applications/CrabCrypt.app",
                    "-u",
                    "crabcrypt://security-token-keyfiles"
                ]
                .map(OsString::from)
            );
            for args in [
                ["-t", flag],
                ["--create-keyfile", flag],
                ["--backup-headers", flag],
                ["--mount", flag],
                ["--auto-mount=favorites", flag],
            ] {
                assert!(GuiLaunch::parse(args.into_iter().map(OsString::from), &native).is_none());
            }
        }
        let aliases = ["--list-securitytoken-keyfiles", "--list-emvtoken-keyfiles"];
        assert!(GuiLaunch::parse(aliases.into_iter().map(OsString::from), &native).is_none());
        let provider = "provider & café.dylib";
        let args = [
            "--token-lib=previous",
            "--list-token-keyfiles",
            "--token-lib",
            provider,
        ];
        let launch = GuiLaunch::parse(args.into_iter().map(OsString::from), &native).unwrap();
        let ticket = launch.issue_ticket(directory.path()).unwrap();
        assert!(launch.arguments(executable, None).is_err());
        assert_eq!(
            launch.arguments(executable, Some(&ticket)).unwrap()[3],
            ticket.url.as_str()
        );
        let (endpoint, query) = ticket.url.split_once("?module=").unwrap();
        assert!(endpoint.starts_with("crabcrypt://security-token-keyfiles/token-module-request-"));
        assert_eq!(
            percent_encoding::percent_decode_str(query).collect::<Vec<_>>(),
            std::path::absolute(provider)
                .unwrap()
                .as_os_str()
                .as_bytes()
        );
        let args = ["--list-emvtoken-keyfiles", "--token-lib="];
        let launch = GuiLaunch::parse(args.into_iter().map(OsString::from), &native).unwrap();
        assert!(
            launch
                .issue_ticket(directory.path())
                .unwrap()
                .url
                .ends_with("?module=")
        );
        for args in [
            ["-t", "--list-token-keyfiles", "--token-lib=provider"],
            [
                "--create-keyfile",
                "--token-lib=provider",
                "--background-task",
            ],
        ] {
            assert!(GuiLaunch::parse(args.into_iter().map(OsString::from), &native).is_none());
        }

        for args in [
            &["--auto-mount=devices"][..],
            &["--auto-mount", "devices"][..],
        ] {
            let launch = GuiLaunch::parse(args.iter().map(OsString::from), &native).unwrap();
            let expected = [
                "-a",
                "/Applications/CrabCrypt.app",
                "-u",
                "crabcrypt://auto-mount-devices",
            ];
            assert_eq!(
                launch.arguments(executable, None).unwrap(),
                expected.map(OsString::from)
            );
        }
        let launch = GuiLaunch::parse(
            ["--background-task", "--auto-mount=devices"]
                .into_iter()
                .map(OsString::from),
            &native,
        )
        .unwrap();
        assert_eq!(
            launch.arguments(executable, None).unwrap(),
            [
                "-g",
                "-j",
                "-a",
                "/Applications/CrabCrypt.app",
                "-u",
                "crabcrypt://auto-mount-devices",
                "--args",
                "--background-task"
            ]
            .map(OsString::from)
        );
        let launch = GuiLaunch::parse(
            [
                "--auto-mount=invalid",
                "--auto-mount",
                "devices",
                "--slot=-1",
                "--slot",
                "23",
                "--filesystem=invalid",
                "--filesystem=none",
                "--hash",
                "-x",
                "--hash=SHA-256",
                "--keyfiles=discarded",
                "--keyfiles=",
                "-mts",
                "-mro,headerbak",
            ]
            .into_iter()
            .map(OsString::from),
            &native,
        )
        .unwrap();
        assert_eq!(
            launch.arguments(executable, None).unwrap(),
            [
                "-a",
                "/Applications/CrabCrypt.app",
                "-u",
                "crabcrypt://auto-mount-devices?slot=23&hash=sha256&keyfile=&filesystem=none&readonly=1&headerbak=1",
            ]
            .map(OsString::from)
        );
        let launch = GuiLaunch::parse(
            ["--auto-mount=devices", "-k/tmp/key,, one,/tmp/keys"]
                .into_iter()
                .map(OsString::from),
            &native,
        )
        .unwrap();
        assert!(
            launch.arguments(executable, None).unwrap()[3]
                .to_str()
                .unwrap()
                .ends_with("?keyfile=%2Ftmp%2Fkey%2C%20one&keyfile=%2Ftmp%2Fkeys")
        );
        let launch = GuiLaunch::parse(
            ["--auto-mount=favorites", "--auto-mount=devices"]
                .into_iter()
                .map(OsString::from),
            &native,
        )
        .unwrap();
        assert!(launch.auto_mount == Some(GuiAutoMount::Devices));
        for args in [
            &["-t", "--auto-mount=devices"][..],
            &["--auto-mount=devices", "--create-keyfile"][..],
            &["--mount", "--auto-mount=devices"][..],
            &["--auto-mount=devices", "--auto-mount=invalid"][..],
            &["--auto-mount", "--text", "--auto-mount=devices"][..],
            &["--auto-mount", "-tv", "--auto-mount=devices"][..],
            &["--auto-mount", "--backup-headers", "--auto-mount=devices"][..],
            &["--auto-mount=devices", "--no-size-check"][..],
            &["--auto-mount=devices", "--mount-options=system"][..],
            &["--auto-mount=devices", "--allow-insecure-mount"][..],
            &["--auto-mount=devices", "--slot=65"][..],
            &["--auto-mount=devices", "--pim=-1"][..],
            &[
                "--auto-mount=devices",
                "--protect-hidden=no",
                "--protect-hidden=invalid",
            ][..],
        ] {
            assert!(GuiLaunch::parse(args.iter().map(OsString::from), &native).is_none());
        }
        for mode in ["devices", "favorites", "devices,favorites"] {
            let arg = format!("--auto-mount={mode}");
            let args = [
                arg.as_str(),
                "-mro",
                "--protect-hidden=no",
                "--protect-hidden=yes",
            ];
            let launch = GuiLaunch::parse(args.into_iter().map(OsString::from), &native).unwrap();
            let ticket = launch.issue_ticket(directory.path()).unwrap();
            assert!(ticket.url.ends_with("?protect-hidden=1&readonly=1"));
            assert!(launch.arguments(executable, None).is_err());

            let launch =
                GuiLaunch::parse([arg, "-f".into()].into_iter().map(OsString::from), &native)
                    .unwrap();
            assert!(launch.arguments(executable, None).is_err());
            let ticket = launch.issue_ticket(directory.path()).unwrap();
            assert!(ticket.url.ends_with("?allow-shared-container=1"));
        }
        let ticket = MountLaunchTicket::issue_in(
            directory.path(),
            MountLaunchTicket::FAVORITES_ENDPOINT,
            "favorite-request-",
            "",
        )
        .unwrap();
        let link = &ticket.url;
        for args in [
            &["--auto-mount=favorites"][..],
            &["--auto-mount", "favorites"][..],
        ] {
            let launch = GuiLaunch::parse(args.iter().map(OsString::from), &native).unwrap();
            assert!(launch.auto_mount == Some(GuiAutoMount::Favorites));
            assert!(launch.arguments(executable, None).is_err());
            assert_eq!(
                launch.arguments(executable, Some(&ticket)).unwrap(),
                ["-a", "/Applications/CrabCrypt.app", "-u", link.as_str()].map(OsString::from)
            );
        }
        for args in [
            &["-t", "--auto-mount=favorites"][..],
            &["--auto-mount=favorites", "--create-keyfile"][..],
            &["--auto-mount=favorites", "--mount"][..],
            &["--auto-mount=favorites", "--no-size-check"][..],
            &["--auto-mount=favorites", "--legacy-password-maxlength"][..],
            &["--auto-mount=favorites", "--allow-screencapture"][..],
        ] {
            assert!(GuiLaunch::parse(args.iter().map(OsString::from), &native).is_none());
        }
        let marker = ticket.marker.path().to_owned();
        assert!(marker.is_dir());
        drop(ticket);
        assert!(!marker.exists());
        let combined = MountLaunchTicket::issue_in(
            directory.path(),
            MountLaunchTicket::FAVORITES_ENDPOINT,
            "device-favorite-request-",
            "",
        )
        .unwrap();
        for args in [
            &["--auto-mount=devices,favorites"][..],
            &["--auto-mount", "favorites,devices"][..],
        ] {
            let launch = GuiLaunch::parse(args.iter().map(OsString::from), &native).unwrap();
            assert!(launch.auto_mount == Some(GuiAutoMount::DevicesAndFavorites));
            assert!(launch.arguments(executable, None).is_err());
            assert!(
                launch.arguments(executable, Some(&combined)).unwrap()[3]
                    .to_str()
                    .unwrap()
                    .starts_with("crabcrypt://auto-mount-favorites/device-favorite-request-")
            );
        }
        for args in [
            &["-t", "--auto-mount=favorites,devices"][..],
            &["--auto-mount=devices,favorites", "--no-size-check"][..],
        ] {
            assert!(GuiLaunch::parse(args.iter().map(OsString::from), &native).is_none());
        }
        for selector in ["--auto-mount=favorites", "--auto-mount=devices,favorites"] {
            let launch = GuiLaunch::parse(
                [
                    selector,
                    "--slot=22",
                    "--hash=SHA-256",
                    "--keyfiles=",
                    "--filesystem=none",
                    "-mro,headerbak",
                ]
                .into_iter()
                .map(OsString::from),
                &native,
            )
            .unwrap();
            let prefix = launch.auto_mount.unwrap().ticket_prefix().unwrap();
            let query = launch.mount_preset_query().unwrap();
            let ticket = MountLaunchTicket::issue_in(
                directory.path(),
                MountLaunchTicket::FAVORITES_ENDPOINT,
                prefix,
                &query,
            )
            .unwrap();
            assert_eq!(
                query,
                "slot=22&hash=sha256&keyfile=&filesystem=none&readonly=1&headerbak=1"
            );
            let url = launch.arguments(executable, Some(&ticket)).unwrap();
            let (path, sent) = url[3].to_str().unwrap().split_once('?').unwrap();
            assert_eq!(sent, query);
            assert_eq!(
                ticket.marker.path().file_name().unwrap().to_str().unwrap(),
                format!(
                    "{}-31968e74c4411b239db1843ed38199b76b5ec176e7bb9f2a0898e785dd8e274d",
                    path.rsplit('/').next().unwrap()
                ),
            );
        }
        for selector in [
            "--auto-mount=devices",
            "--auto-mount=favorites",
            "--auto-mount=devices,favorites",
        ] {
            let launch = GuiLaunch::parse(
                [selector, "--explore"].into_iter().map(OsString::from),
                &native,
            )
            .unwrap();
            assert!(launch.arguments(executable, None).is_err());
            let ticket = launch.issue_ticket(directory.path()).unwrap();
            assert!(ticket.url.ends_with("?explore=1"));
            assert_eq!(
                launch.arguments(executable, Some(&ticket)).unwrap()[3],
                ticket.url.as_str()
            );
            for flag in ["-mtimestamp", "-mts"] {
                let launch =
                    GuiLaunch::parse([selector, flag].into_iter().map(OsString::from), &native)
                        .unwrap();
                let query = launch.mount_preset_query().unwrap();
                assert_eq!(query, "timestamp=1");
                let ticket =
                    launch
                        .auto_mount
                        .and_then(GuiAutoMount::ticket_prefix)
                        .map(|prefix| {
                            MountLaunchTicket::issue_in(
                                directory.path(),
                                MountLaunchTicket::FAVORITES_ENDPOINT,
                                prefix,
                                &query,
                            )
                            .unwrap()
                        });
                assert!(
                    launch.arguments(executable, ticket.as_ref()).unwrap()[3]
                        .to_str()
                        .unwrap()
                        .ends_with("?timestamp=1")
                );
            }
        }
    }
}
