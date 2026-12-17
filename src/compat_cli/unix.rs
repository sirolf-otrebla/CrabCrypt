use super::{
    Command, TextCancellation, TextCli, TextKeyfiles, invalid, mount_options::MountFilesystem,
    native, prompt_password, yes_no,
};
#[cfg(target_os = "macos")]
use crate::create_command::{CreationFeedback, SelectedHost};
use crate::session_command::{EjectPresentation, List};
use serde_json::Value;
use std::{
    ffi::OsString,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

mod auto_mount;
mod batch_cache;
#[cfg(target_os = "macos")]
mod create;
#[cfg(target_os = "macos")]
mod locale;
pub(crate) mod mount_point;
mod mount_request;
use mount_request::{MountTarget, PreparedMount};

struct MountedFolder {
    path: String,
    #[cfg(target_os = "macos")]
    filesystem_id: Option<u64>,
}

impl MountedFolder {
    fn from_mount_report(report: &Value) -> Option<Self> {
        let path = report["mount_point"].as_str()?;
        if path.is_empty() {
            return None;
        }
        Some(Self {
            path: path.into(),
            #[cfg(target_os = "macos")]
            filesystem_id: report["filesystem_id"].as_u64(),
        })
    }

    #[cfg(target_os = "macos")]
    fn matches_root_path(&self, reported: &std::ffi::CStr) -> bool {
        use unicode_normalization::UnicodeNormalization;

        reported
            .to_str()
            .is_ok_and(|path| path.nfc().eq(self.path.nfc()))
    }

    #[cfg(target_os = "macos")]
    fn open_verified_root(&self) -> io::Result<std::fs::File> {
        use std::{
            ffi::CStr,
            fs::File,
            mem::MaybeUninit,
            os::{
                fd::AsRawFd,
                unix::fs::{MetadataExt, OpenOptionsExt},
            },
        };

        let unavailable = || {
            io::Error::new(
                io::ErrorKind::NotFound,
                "This volume is no longer mounted for use in Finder.",
            )
        };
        let root = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.path)
            .map_err(|_| unavailable())?;
        if Some(root.metadata()?.dev()) != self.filesystem_id {
            return Err(unavailable());
        }
        let mut status = MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(root.as_raw_fd(), status.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let status = unsafe { status.assume_init() };
        let root_path = unsafe { CStr::from_ptr(status.f_mntonname.as_ptr()) };
        if !self.matches_root_path(root_path) {
            return Err(unavailable());
        }
        Ok(root)
    }

    fn open_folder_in_file_manager(&self) -> io::Result<()> {
        use std::process::{Command, Stdio};
        #[cfg(target_os = "macos")]
        let _verified_root = self.open_verified_root()?;
        #[cfg(target_os = "macos")]
        let program = "/usr/bin/osascript";
        #[cfg(target_os = "linux")]
        let program = "xdg-open";
        let mut command = Command::new(program);
        #[cfg(target_os = "macos")]
        command.args([
            "-e",
            include_str!("../../macos/Resources/OpenFinderWindow.applescript"),
            "--",
        ]);
        let launch = command
            .arg(&self.path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match launch {
            #[cfg(target_os = "macos")]
            Ok(mut child) => {
                if !child.wait()?.success() {
                    eprintln!("Could not open {} in Finder.", self.path);
                }
            }
            #[cfg(target_os = "linux")]
            Ok(_) => {}
            Err(e) => eprintln!("Could not open {}: {e}", self.path),
        }
        Ok(())
    }
}

pub(super) fn run(mut cli: TextCli) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if cli.create && !cli.non_interactive {
        return create::interactive(cli);
    }
    if !cli.auto_mount.is_empty() {
        return auto_mount::run(cli);
    }
    if cli.list || cli.volume_properties || cli.unmount {
        return cli.run_sessions();
    }
    if cli.source.is_none() && !cli.mount && !cli.create && !cli.change {
        return Err(invalid("Specify a volume or text command. See -t --help."));
    }
    let path = match cli.source.take() {
        Some(path) => path,
        None if !cli.non_interactive => {
            PathBuf::from(prompt_password("Enter volume path: ", true)?.as_str())
        }
        None => return Err(invalid("A volume path is required.")),
    };
    if cli.create {
        create(cli, path)
    } else if cli.change {
        change(cli, &path)
    } else {
        if cli.explore && explore_existing(&cli, &path)? {
            return Ok(());
        }
        // Reject duplicate text mounts before prompting. The worker still claims the
        // opened file atomically in case another process mounts it during unlock.
        #[cfg(target_os = "macos")]
        crate::sessions::Reservation::check_container_available(&path)?;
        if !cli.non_interactive
            && cli.mount_point.is_none()
            && cli.mount_filesystem()? == MountFilesystem::Automatic
        {
            let folder = prompt_password("Enter mount directory [default]: ", true)?;
            if !folder.is_empty() {
                cli.mount_point = Some(PathBuf::from(folder.as_str()));
            }
        }
        mount(cli, path)
    }
}

fn explore_existing(cli: &TextCli, path: &Path) -> io::Result<bool> {
    if let Some(folder) = List::explore_record(path)?
        .as_ref()
        .and_then(MountedFolder::from_mount_report)
    {
        if cli.stdin {
            password_length(
                &read_password(io::stdin().lock())?,
                cli.legacy_password_maxlength,
            )?;
        }
        folder.open_folder_in_file_manager()?;
        return Ok(true);
    }
    Ok(false)
}

impl TextCli {
    fn session_arguments(&self) -> io::Result<Vec<OsString>> {
        #[cfg(not(target_os = "macos"))]
        if self.slot.is_some() && self.source.is_some() {
            return Err(invalid("Specify a volume path or a slot."));
        }
        let mut flags = Vec::new();
        if self.force {
            flags.push("--force".into());
        }
        if self.verbose || self.volume_properties {
            flags.push("--verbose".into());
        }
        if let Some(slot) = self.slot {
            flags.extend(["--slot".into(), slot.to_string().into()]);
        } else if let Some(path) = &self.source {
            flags.extend(["--".into(), path.as_os_str().into()]);
        }
        Ok(flags)
    }

    fn run_sessions(&self) -> io::Result<()> {
        if self.unmount {
            let Command::Dismount(dismount) = native("dismount", self.session_arguments()?)? else {
                unreachable!()
            };
            return dismount
                .run(self.eject_presentation())
                .map_err(Self::mount_selection_error);
        }
        #[cfg(target_os = "macos")]
        if !self.text && !self.non_interactive {
            return self.show_mount_report();
        }
        self.write_mount_report(&mut io::stdout().lock())
    }

    fn eject_presentation(&self) -> EjectPresentation {
        if self.non_interactive {
            return EjectPresentation::VeraCryptText;
        }
        #[cfg(target_os = "macos")]
        if !self.text {
            return EjectPresentation::VeraCryptInteractive(
                super::gui::GuiLaunch::confirm_force_eject,
            );
        }
        EjectPresentation::VeraCryptInteractive(Self::confirm_force_eject)
    }

    fn write_mount_report(&self, out: &mut impl Write) -> io::Result<()> {
        let Command::List(list) = native("list", self.session_arguments()?)? else {
            unreachable!()
        };
        let rows = list.records().map_err(Self::mount_selection_error)?;
        if rows.is_empty() {
            return Err(io::Error::other("No volumes mounted."));
        }
        for row in rows {
            print_record(out, &row, self.verbose || self.volume_properties)?;
        }
        Ok(())
    }

    fn mount_selection_error(error: io::Error) -> io::Error {
        if error.kind() == io::ErrorKind::NotFound
            && error.to_string() == "No matching CrabCrypt volume is mounted."
        {
            io::Error::other("No such volume is mounted.")
        } else {
            error
        }
    }

    #[cfg(target_os = "macos")]
    fn show_mount_report(&self) -> io::Result<()> {
        use super::gui::{VolumeReport, VolumeReportKind};

        let mut output = Vec::new();
        let result = self.write_mount_report(&mut output);
        let report = match &result {
            Ok(()) => VolumeReport {
                kind: if self.verbose || self.volume_properties {
                    VolumeReportKind::Properties
                } else {
                    VolumeReportKind::List
                },
                text: String::from_utf8(output).map_err(io::Error::other)?,
            },
            Err(error) => VolumeReport {
                kind: VolumeReportKind::Error,
                text: error.to_string(),
            },
        };
        report.open_window(self.background_task, self.allow_screencapture)?;
        result
    }

    fn mount_filesystem(&self) -> io::Result<MountFilesystem> {
        self.filesystem.as_deref().map_or(
            Ok(MountFilesystem::Automatic),
            MountFilesystem::parse_choice,
        )
    }

    fn confirm_force_eject(multiple: bool) -> io::Result<()> {
        let prompt = if multiple {
            "Some volumes contain files or folders being used by applications or system.\n\nForce unmount?"
        } else {
            "Volume contains files or folders being used by applications or system.\n\nForce unmount?"
        };
        match yes_no(prompt, true) {
            Ok(true) => Ok(()),
            Ok(false) => Err(TextCancellation::error()),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                Err(TextCancellation::error())
            }
            Err(error) => Err(error),
        }
    }
}

fn print_record(out: &mut impl Write, row: &Value, detail: bool) -> io::Result<()> {
    let s = |key: &str| row[key].as_str().unwrap_or("");
    if !detail {
        let quote = |s: &str| {
            if s.contains(' ') {
                format!("'{}'", s.replace('\'', "''"))
            } else {
                s.to_owned()
            }
        };
        return writeln!(
            out,
            "{}: {} {} {}",
            row["slot"],
            quote(s("source")),
            s("device"),
            if s("mount_point").is_empty() {
                "- ".into()
            } else {
                quote(s("mount_point"))
            }
        );
    }
    let yes = |key: &str| if row[key] == true { "Yes" } else { "No" };
    let kind = match s("volume_type") {
        "normal" => "Normal",
        "hidden" => "Hidden",
        "outer" => "Outer",
        _ => "?",
    };
    let protection = match s("hidden_protection") {
        "not_applicable" => "N/A",
        "enabled" => "Yes",
        "triggered" => "Yes (damage prevented!)",
        _ => "No",
    };
    writeln!(
        out,
        "Slot: {}\nVolume: {}\nVirtual Device: {}\nMount Directory: {}",
        row["slot"],
        s("source"),
        s("device"),
        s("mount_point")
    )?;
    writeln!(
        out,
        "Size: {}\nType: {kind}\nRead-Only: {}\nHidden Volume Protected: {protection}",
        size(row["bytes"].as_u64().unwrap_or_default()),
        yes("read_only")
    )?;
    writeln!(
        out,
        "Encryption Algorithm: {}\nPrimary Key Size: {} bits\nSecondary Key Size (XTS Mode): {} bits\nBlock Size: {} bits",
        s("cipher"),
        row["key_size_bits"],
        row["secondary_key_size_bits"],
        row["block_size_bits"]
    )?;
    writeln!(
        out,
        "Mode of Operation: {}\nKDF: {}\nVolume Format Version: {}\nEmbedded Backup Header: {}",
        s("mode"),
        s("kdf_name"),
        row["format_version"],
        yes("backup_header_available")
    )?;
    writeln!(
        out,
        "Data Read since Mount: {}\nData Written since Mount: {}\n",
        size(row["bytes_read"].as_u64().unwrap_or_default()),
        size(row["bytes_written"].as_u64().unwrap_or_default())
    )
}

fn size(bytes: u64) -> String {
    for (power, unit) in [
        (50, "PiB"),
        (40, "TiB"),
        (30, "GiB"),
        (20, "MiB"),
        (10, "KiB"),
    ] {
        let base = 1 << power;
        if bytes > base {
            return if power == 10 || bytes > 99 * base {
                format!("{} {unit}", bytes / base)
            } else {
                format!("{:.1} {unit}", bytes as f64 / base as f64)
            };
        }
    }
    format!("{bytes} B")
}

fn add_keyfiles(args: &mut Vec<OsString>, option: &str, paths: Option<&TextKeyfiles>) -> bool {
    let Some(paths) = paths else { return false };
    for path in paths.iter() {
        let mut arg = OsString::from(option);
        arg.push("=");
        arg.push(path);
        args.push(arg);
    }
    !paths.is_empty()
}

fn read_password(input: impl BufRead) -> io::Result<Zeroizing<Vec<u8>>> {
    read_password_line(input, true)
}

pub(super) fn check_unused_password(legacy: bool) -> io::Result<()> {
    password_length(&read_password_line(io::stdin().lock(), false)?, legacy)
}

fn read_password_line(mut input: impl BufRead, required: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    // VeraCrypt reads one line, accepting EOF after a nonempty password.
    #[cfg(target_os = "macos")]
    let raw_limit = 128 * 6; // Max password bytes times Darwin's MB_LEN_MAX.
    #[cfg(target_os = "linux")]
    let raw_limit = if cfg!(target_env = "musl") {
        128 * 4
    } else {
        128 * 16
    }; // MB_LEN_MAX from limits.h.
    let mut bytes = Zeroizing::new(Vec::with_capacity(raw_limit as usize + 1));
    if io::Read::take(&mut input, raw_limit + 1).read_until(b'\n', &mut bytes)? == 0 {
        return if required {
            Err(invalid("Cannot read the password from standard input."))
        } else {
            Ok(bytes)
        };
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.len() as u64 > raw_limit {
        if !required {
            input.skip_until(b'\n')?;
            return Ok(Zeroizing::default());
        }
        return Err(invalid("The password from standard input is too long."));
    }
    #[cfg(target_os = "macos")]
    let decoded = locale::decode(&mut bytes, c"");
    #[cfg(not(target_os = "macos"))]
    let decoded = match std::str::from_utf8(&bytes) {
        Ok(_) => Ok(bytes),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The password from standard input is not valid UTF-8.",
        )),
    };
    let decoded = match decoded {
        Err(error) if !required && error.kind() == io::ErrorKind::InvalidData => {
            return Ok(Zeroizing::default());
        }
        other => other?,
    };
    password_length(&decoded, false)?;
    Ok(decoded)
}

fn password(cli: &mut TextCli, creating: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let password = if let Some(value) = cli.password.take() {
        Zeroizing::new(value.as_bytes().to_vec())
    } else if cli.stdin {
        read_password(io::stdin().lock())?
    } else if cli.non_interactive {
        Zeroizing::new(Vec::new())
    } else {
        let mut entered = prompt_password("Enter password: ", cli.display_password)?;
        if creating {
            let repeat = prompt_password("Confirm password: ", cli.display_password)?;
            if entered != repeat {
                return Err(invalid("The two passwords differ."));
            }
        }
        Zeroizing::new(std::mem::take(&mut *entered).into_bytes())
    };
    password_length(&password, cli.legacy_password_maxlength)?;
    Ok(password)
}

fn ask_missing_credentials(cli: &mut TextCli) -> io::Result<()> {
    if cli.password.is_none() {
        cli.password = Some(prompt_password("Enter password: ", cli.display_password)?);
    }
    ask_pim(&mut cli.pim, "Enter PIM: ", cli.display_password)?;
    ask_keyfiles(&mut cli.keyfiles, "Enter keyfile")
}

fn ask_pim(pim: &mut Option<u32>, prompt: &str, display: bool) -> io::Result<()> {
    while pim.is_none() {
        let input = prompt_password(prompt, display)?;
        *pim = if input.is_empty() {
            Some(0)
        } else {
            input.parse().ok().filter(|n| *n <= crabcrypt::MAX_PIM)
        };
        if pim.is_none() {
            eprintln!("Enter a valid PIM.");
        }
    }
    Ok(())
}

fn ask_keyfiles(files: &mut Option<TextKeyfiles>, label: &str) -> io::Result<()> {
    if files.is_some() {
        return Ok(());
    }
    let mut paths = TextKeyfiles::default();
    loop {
        let prompt = format!(
            "{label} [{}]: ",
            if paths.is_empty() { "none" } else { "finish" }
        );
        let line = prompt_password(&prompt, true)?;
        if line.is_empty() {
            break;
        }
        paths.append_path(PathBuf::from(line.as_str()));
    }
    *files = Some(paths);
    Ok(())
}

fn password_length(password: &[u8], legacy: bool) -> io::Result<()> {
    let limit = if legacy { 64 } else { 128 };
    if password.len() > limit {
        return Err(invalid(format!(
            "The password exceeds {limit} UTF-8 bytes."
        )));
    }
    Ok(())
}

fn change(cli: TextCli, path: &Path) -> io::Result<()> {
    use crabcrypt::headers::{self, Credentials, Target};
    use std::num::NonZeroU32;

    let target = Target::select(path)?;
    cli.run_with_token(|mut cli| {
        let old_password = password(&mut cli, false)?;
        if !cli.non_interactive {
            ask_pim(&mut cli.pim, "Enter current PIM: ", cli.display_password)?;
            if cli.keyfiles.is_none() {
                let options = crabcrypt::OpenOptions {
                    pim: cli.pim.unwrap_or_default(),
                    prf: cli.hash,
                    ..Default::default()
                };
                match crabcrypt::Volume::open(path, &old_password, &options) {
                    Ok(_) => {}
                    Err(e)
                        if e.get_ref()
                            .is_some_and(|cause| cause.is::<crabcrypt::NoMatchingHeader>()) =>
                    {
                        ask_keyfiles(&mut cli.keyfiles, "Enter current keyfile")?
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let old_keys = cli
            .keyfiles
            .iter()
            .flat_map(TextKeyfiles::iter)
            .cloned()
            .collect::<Vec<_>>();
        let old = Credentials {
            password: &old_password,
            pim: cli.pim.unwrap_or_default(),
            prf: cli.hash,
            keyfiles: &old_keys,
        };
        let new_password = match cli.new_password.take() {
            Some(value) => value,
            None if cli.non_interactive => Zeroizing::new(String::new()),
            None => {
                let password = prompt_password("New password: ", cli.display_password)?;
                let confirmation = prompt_password("Confirm password: ", cli.display_password)?;
                if password != confirmation {
                    return Err(invalid("The two passwords differ."));
                }
                password
            }
        };
        password_length(new_password.as_bytes(), cli.legacy_password_maxlength)?;
        if !cli.non_interactive {
            ask_pim(&mut cli.new_pim, "Enter new PIM: ", cli.display_password)?;
            if cli.new_keyfiles.is_none() {
                if !old_keys.is_empty() && super::yes_no("Keep current keyfiles?", true)? {
                    cli.new_keyfiles = cli.keyfiles.clone();
                } else {
                    ask_keyfiles(&mut cli.new_keyfiles, "Enter new keyfile")?;
                }
            }
        }
        let new_keys = cli
            .new_keyfiles
            .iter()
            .flat_map(TextKeyfiles::iter)
            .cloned()
            .collect::<Vec<_>>();
        let new = Credentials {
            password: new_password.as_bytes(),
            pim: cli.new_pim.unwrap_or_default(),
            prf: cli.new_hash,
            keyfiles: &new_keys,
        };
        let entropy = cli.entropy()?;
        headers::change_with_entropy(target, &old, &new, NonZeroU32::new(3).unwrap(), entropy)?;
        println!("Password, PIM and/or keyfile(s) successfully changed.");
        Ok(())
    })
}

#[cfg(not(target_os = "macos"))]
fn create(_cli: TextCli, _path: PathBuf) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Text volume creation is unavailable on this platform.",
    ))
}

#[cfg(target_os = "macos")]
impl super::TextSize {
    fn normal_file_bytes(self, path: &Path, no_size_check: bool) -> io::Result<u64> {
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let available = rustix::fs::statvfs(parent)
            .ok()
            .map(|space| space.f_bavail.saturating_mul(space.f_frsize));
        let bytes = match self {
            Self::Bytes(n) => n,
            Self::Maximum => available.filter(|&n| n > 0).ok_or_else(|| {
                invalid("Failed to get available disk space on the selected target.")
            })?,
        };
        let bytes = bytes
            .checked_next_multiple_of(512)
            .ok_or_else(|| invalid("Incorrect volume size"))?;
        if bytes < crabcrypt::MIN_NORMAL_CONTAINER_BYTES
            || (!no_size_check && available.is_some_and(|n| bytes > n))
        {
            return Err(invalid("Incorrect volume size"));
        }
        Ok(bytes)
    }
}

#[cfg(target_os = "macos")]
fn create(cli: TextCli, path: PathBuf) -> io::Result<()> {
    let hidden = match cli.volume_type.as_deref() {
        Some(kind) if kind.eq_ignore_ascii_case("hidden") => true,
        None => false,
        Some(kind) if kind.eq_ignore_ascii_case("normal") => false,
        _ => return Err(invalid("Choose a normal or hidden volume.")),
    };
    let host = select_host(&cli, &path, hidden)?;
    let size = creation_size(host.as_ref(), cli.size, &path, cli.no_size_check)?;
    write_container(cli, path, host, size)
}

#[cfg(target_os = "macos")]
fn select_host(cli: &TextCli, path: &Path, hidden: bool) -> io::Result<Option<SelectedHost>> {
    if hidden {
        return crabcrypt::hidden_create::TextHost::select(path)
            .map(|h| Some(SelectedHost::Hidden(h)));
    }
    if let Some(device) = crabcrypt::TextCreationDevice::select(path)? {
        return Ok(Some(SelectedHost::Device(device)));
    }
    select_replacement(cli, path).map(|f| f.map(SelectedHost::ExistingFile))
}

#[cfg(target_os = "macos")]
fn creation_size(
    host: Option<&SelectedHost>,
    size: Option<super::TextSize>,
    path: &Path,
    no_size_check: bool,
) -> io::Result<u64> {
    if let Some(SelectedHost::Device(disk)) = host {
        return match size {
            None | Some(super::TextSize::Bytes(0))
                if disk.size() >= crabcrypt::MIN_NORMAL_CONTAINER_BYTES =>
            {
                Ok(disk.size())
            }
            None | Some(super::TextSize::Bytes(0)) => Err(invalid("Incorrect volume size")),
            _ => Err(invalid(
                "Volume size cannot be changed for device-hosted volumes.",
            )),
        };
    }
    let size = size.ok_or_else(|| invalid("A file container requires a volume size."))?;
    match (host, size) {
        (Some(SelectedHost::Hidden(file)), super::TextSize::Bytes(bytes)) => {
            file.rounded_size(bytes)
        }
        (Some(SelectedHost::Hidden(_)), super::TextSize::Maximum) => {
            Err(invalid("Specify the hidden volume size explicitly."))
        }
        _ => size.normal_file_bytes(path, no_size_check),
    }
}

#[cfg(target_os = "macos")]
fn select_replacement(
    cli: &TextCli,
    path: &Path,
) -> io::Result<Option<crabcrypt::ContainerReplacement>> {
    match path.metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(metadata) if !metadata.is_file() => {
            return Err(invalid("Choose a regular file for the container."));
        }
        Ok(_) => {}
    }
    let prompt = format!(
        "The file '{}' already exists. Replacing it deletes its current contents. Replace it with a new encrypted container?",
        path.display()
    );
    if !cli.force && cli.non_interactive {
        return Err(invalid(format!(
            "{prompt} Use --force to authorize replacement."
        )));
    }
    let selected = crabcrypt::ContainerReplacement::select(path)?;
    if !cli.force && !super::yes_no(&prompt, false)? {
        return Err(invalid("Volume creation cancelled."));
    }
    Ok(Some(selected))
}

#[cfg(target_os = "macos")]
fn write_container(
    cli: TextCli,
    path: PathBuf,
    host: Option<SelectedHost>,
    size: u64,
) -> io::Result<()> {
    let cipher = cli
        .encryption
        .ok_or_else(|| invalid("Specify --encryption when creating a volume."))?;
    let hash = cli
        .hash
        .ok_or_else(|| invalid("Specify --hash when creating a volume."))?;
    let mut args = match host.as_ref() {
        Some(SelectedHost::Device(device)) => vec![
            "--device-id".into(),
            device.registry_id().to_string().into(),
            "--erase".into(),
        ],
        _ => vec!["--size".into(), size.to_string().into()],
    };
    args.extend([
        "--cipher".into(),
        cipher.to_string().into(),
        "--prf".into(),
        hash.to_string().into(),
        "--filesystem".into(),
        match cli.filesystem.as_deref() {
            Some(name) if !name.eq_ignore_ascii_case("macosext") => name,
            _ => "hfs+",
        }
        .into(),
    ]);
    if cli.quick {
        args.push("--quick".into());
    }
    add_keyfiles(&mut args, "--keyfile", cli.keyfiles.as_ref());
    args.extend(["--".into(), path.into_os_string()]);
    let Command::Create(create) = native("create", args)? else {
        unreachable!()
    };
    let feedback = if cli.non_interactive {
        CreationFeedback::NonInteractiveText
    } else {
        CreationFeedback::InteractiveText
    };
    cli.run_with_token(|mut cli| {
        let password = password(&mut cli, true)?;
        let pim = cli.pim.unwrap_or_default();
        let entropy = cli.entropy()?;
        create.run_creation(pim, password, entropy, feedback, host)
    })
}

fn mount(mut cli: TextCli, path: PathBuf) -> io::Result<()> {
    let target = MountTarget {
        path,
        slot: cli.slot,
        mount_point: cli.mount_point.take(),
        ..Default::default()
    };
    let prepared = PreparedMount::new(&mut cli)?;
    prepared.mount(&target, false).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn text_credentials_and_mount_reports() {
        let arguments = "a,,b,c".parse::<TextKeyfiles>().unwrap();
        assert!(
            arguments
                .iter()
                .map(|path| path.as_path())
                .eq([Path::new("a,b"), Path::new("c")])
        );
        assert!("".parse::<TextKeyfiles>().unwrap().is_empty());
        #[cfg(target_os = "macos")]
        for (input, expected) in [
            ("a,,,b,c", &["a,", "bc"][..]),
            ("a,,,,,b,c", &["a,,", "bc"][..]),
            (",,a,b,c", &[",a", "b", "c"][..]),
            ("a,,,", &["a,"][..]),
        ] {
            let arguments = input.parse::<TextKeyfiles>().unwrap();
            assert!(
                arguments
                    .iter()
                    .map(|path| path.as_path())
                    .eq(expected.iter().map(|path| Path::new(*path))),
                "{input:?}"
            );
        }
        assert_eq!(
            read_password(&b" one\r\ntwo"[..]).unwrap().as_slice(),
            b" one\r"
        );
        assert_eq!(read_password(&b"\nnext"[..]).unwrap().as_slice(), b"");
        assert!(read_password(&b""[..]).is_err());
        assert!(read_password(&[b'x'; 129][..]).is_err());

        #[cfg(target_os = "macos")]
        {
            use clap::Parser;
            use std::os::unix::fs::MetadataExt;

            let directory = tempfile::tempdir().unwrap();
            let folder = directory.path().canonicalize().unwrap();
            let host_device = folder.metadata().unwrap().dev();
            for filesystem_id in [None, Some(host_device ^ 1), Some(host_device)] {
                let report =
                    serde_json::json!({"mount_point": folder, "filesystem_id": filesystem_id});
                let returned = MountedFolder::from_mount_report(&report).unwrap();
                assert_eq!(
                    returned.open_verified_root().unwrap_err().kind(),
                    io::ErrorKind::NotFound
                );
            }
            let device_only = serde_json::json!({"mount_point": ""});
            assert!(MountedFolder::from_mount_report(&device_only).is_none());
            let accented = serde_json::json!({"mount_point": "/Volumes/Café", "filesystem_id": 1});
            let accented = MountedFolder::from_mount_report(&accented).unwrap();
            assert!(accented.matches_root_path(c"/Volumes/Cafe\u{301}"));
            assert!(!accented.matches_root_path(c"/Volumes/Cafe"));

            let decomposed = "Cafe\u{301} — 🦀 ";
            let composed = "Café — 🦀 ";
            let mount = TextCli::try_parse_from([
                "crabcrypt",
                "-t",
                "--mount",
                "--password",
                decomposed,
                "--protection-password",
                decomposed,
                "--token-pin",
                decomposed,
                "fixture.hc",
            ])
            .unwrap();
            assert_eq!(mount.password.unwrap().as_bytes(), composed.as_bytes());
            assert_eq!(
                mount.protection_password.unwrap().as_bytes(),
                composed.as_bytes()
            );
            assert_eq!(mount.token_pin.unwrap().as_bytes(), decomposed.as_bytes());

            let superseded = "x".repeat(129);
            let effective = TextCli::parse_text_arguments(
                [
                    "crabcrypt",
                    "-t",
                    "--auto-mount=invalid",
                    "--password",
                    &superseded,
                    "--auto-mount=devices,favorites",
                    "--password",
                    decomposed,
                    "--token-expected-serial=1=one",
                    "--token-expected-serial=2=two",
                ]
                .into_iter()
                .map(OsString::from)
                .collect(),
            )
            .unwrap();
            assert!(matches!(
                effective.auto_mount.as_slice(),
                [
                    super::super::AutoMount::Devices,
                    super::super::AutoMount::Favorites
                ]
            ));
            assert_eq!(effective.password.unwrap().as_bytes(), composed.as_bytes());
            assert_eq!(
                effective.token.token_expected_serial,
                [(1, "one".into()), (2, "two".into())]
            );

            let effective = TextCli::parse_text_arguments(
                [
                    "crabcrypt",
                    "-t",
                    "--auto-mount=devices",
                    "--auto-mount=favorites",
                ]
                .into_iter()
                .map(OsString::from)
                .collect(),
            )
            .unwrap();
            assert!(matches!(
                effective.auto_mount.as_slice(),
                [super::super::AutoMount::Favorites]
            ));

            let missing_provider = TextCli::parse_text_arguments(
                [
                    "crabcrypt",
                    "-t",
                    "--non-interactive",
                    "--unmount",
                    "--token-lib",
                    "--list",
                ]
                .into_iter()
                .map(OsString::from)
                .collect(),
            );
            assert!(missing_provider.is_err());

            let argument = "e\u{301}".repeat(64);
            let change = TextCli::try_parse_from([
                "crabcrypt",
                "-t",
                "--change",
                "--new-password",
                &argument,
                "fixture.hc",
            ])
            .unwrap();
            assert_eq!(
                change.new_password.unwrap().as_bytes(),
                "é".repeat(64).as_bytes()
            );
        }
    }
}
