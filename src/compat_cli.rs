//! VeraCrypt's Unix text invocation shares the native command implementations.
use super::{Cli, Command};
use clap::{
    ArgGroup, CommandFactory, Parser,
    builder::TypedValueParser,
    error::{ContextKind, ErrorKind},
};
use crabcrypt::Prf;
use std::{
    error::Error,
    ffi::{OsStr, OsString},
    fmt, io,
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;
#[cfg(target_os = "macos")]
mod gui;
#[cfg(unix)]
mod headers;
mod keyfile_list;
use keyfile_list::TextKeyfiles;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod mount_options;
#[cfg(unix)]
mod preferences;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod token_actions;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod unix;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use unix::mount_point;

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum AutoMount {
    Devices,
    Favorites,
}

#[derive(Debug)]
pub(super) struct TextCancellation;

impl fmt::Display for TextCancellation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("Text operation cancelled")
    }
}

impl Error for TextCancellation {}

impl TextCancellation {
    pub(super) fn error() -> io::Error {
        io::Error::new(io::ErrorKind::Interrupted, Self)
    }

    #[cfg(unix)]
    fn cancel_on_eof(error: io::Error) -> io::Error {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::error()
        } else {
            error
        }
    }

    pub(super) fn matches_error(error: &io::Error) -> bool {
        if error.kind() != io::ErrorKind::Interrupted {
            return false;
        }
        let mut current: Option<&(dyn Error + 'static)> = Some(error);
        while let Some(cause) = current {
            if cause.is::<Self>() {
                return true;
            }
            current = if let Some(e) = cause.downcast_ref::<io::Error>() {
                e.get_ref().map(|inner| inner as &(dyn Error + 'static))
            } else {
                cause.source()
            };
        }
        false
    }
}

#[derive(Parser)]
#[cfg_attr(
    target_os = "macos",
    command(args_override_self = true, group(ArgGroup::new("force_action")
        .args(["unmount", "create", "save_preferences", "mount", "auto_mount", "source"])
        .multiple(true)))
)]
#[cfg_attr(
    not(target_os = "macos"),
    command(group(ArgGroup::new("force_action").args(["unmount", "create", "save_preferences"])))
)]
#[command(name = "crabcrypt", version, about = "VeraCrypt-compatible Unix text commands",
    group(ArgGroup::new("action").args(["mount", "auto_mount", "list", "unmount", "volume_properties", "create", "create_keyfile", "change", "backup_headers", "restore_headers", "test", "list_securitytoken_keyfiles", "list_token_keyfiles", "list_emvtoken_keyfiles", "save_preferences", "import_token_keyfiles", "export_token_keyfile", "delete_token_keyfiles"])),
    group(ArgGroup::new("uses_randomness").args(["create", "create_keyfile", "change", "backup_headers", "restore_headers", "save_preferences"])),
    group(ArgGroup::new("size_check_context").args(["create", "save_preferences"])),
    group(ArgGroup::new("credentials").args(["stdin", "password", "pim", "keyfiles", "legacy_password_maxlength"]).multiple(true)),
    group(ArgGroup::new("mount_settings").args(["mount_point", "mount_options", "protect_hidden", "protection_password", "protection_pim", "protection_hash", "protection_keyfiles", "explore"]).multiple(true)))]
struct TextCli {
    /// Load settings saved by the VeraCrypt Unix interface.
    #[arg(long)]
    load_preferences: bool,
    /// Save the Unix text preferences in the VeraCrypt profile.
    #[arg(long)]
    save_preferences: bool,
    /// Allow mounting in a directory on the caller's PATH.
    #[arg(long)]
    allow_insecure_mount: bool,
    /// GUI screen-sharing override; text commands have no application windows.
    #[arg(long)]
    allow_screencapture: bool,
    /// GUI background task switch; a text command runs to completion.
    #[arg(long)]
    background_task: bool,
    #[arg(skip)]
    cache_passwords: bool,
    #[cfg(target_os = "macos")]
    #[arg(skip)]
    close_token_sessions_after_mount: bool,
    #[arg(skip)]
    profile_prf: Option<Prf>,
    #[command(flatten)]
    token: super::token_command::TokenOptions,
    /// Supply a VeraCrypt token PIN. Use --token-pin-stdin to keep it off the caller's command line.
    #[arg(long, value_parser = TextCli::parse_token_pin, allow_hyphen_values = true)]
    token_pin: Option<Zeroizing<String>>,
    /// Test the built-in cryptographic algorithms.
    #[arg(long, conflicts_with_all = ["credentials", "hash", "mount_settings", "filesystem", "size", "source", "slot"])]
    test: bool,
    /// List the keyfile paths on the selected PKCS#11 module.
    #[arg(long, conflicts_with_all = ["stdin", "password", "pim", "keyfiles", "hash", "mount_settings", "filesystem", "size", "source", "slot"])]
    list_securitytoken_keyfiles: bool,
    /// List keyfile paths from PKCS#11 modules and EMV cards.
    #[arg(long, conflicts_with_all = ["stdin", "password", "pim", "keyfiles", "hash", "mount_settings", "filesystem", "size", "source", "slot"])]
    list_token_keyfiles: bool,
    /// List virtual keyfiles from EMV cards.
    #[arg(long, conflicts_with_all = ["stdin", "password", "pim", "keyfiles", "hash", "mount_settings", "filesystem", "size", "source", "slot"])]
    list_emvtoken_keyfiles: bool,
    /// Import keyfiles into a selected security token.
    #[arg(long)]
    import_token_keyfiles: bool,
    /// Export a selected security token keyfile.
    #[arg(long)]
    export_token_keyfile: bool,
    /// Delete selected security token keyfiles.
    #[arg(long)]
    delete_token_keyfiles: bool,
    /// Use the text interface.
    #[arg(short, long)]
    text: bool,
    /// Mount a volume (the default action).
    #[arg(long)]
    mount: bool,
    /// Open the mounted directory in the system file manager.
    #[arg(long)]
    explore: bool,
    /// Mount matching devices, saved favorites, or both.
    #[arg(long, value_delimiter = ',', value_enum)]
    #[cfg_attr(target_os = "macos", arg(action = clap::ArgAction::Set))]
    auto_mount: Vec<AutoMount>,
    /// List the current user's mounted volumes.
    #[arg(short, long, conflicts_with_all = ["credentials", "hash", "mount_settings", "filesystem", "size"])]
    list: bool,
    /// Unmount the selected volume, or all when no selection is supplied.
    #[arg(short = 'u', long, visible_short_alias = 'd', visible_alias = "dismount",
        conflicts_with_all = ["credentials", "hash", "mount_settings", "filesystem", "size"])]
    unmount: bool,
    #[cfg_attr(
        target_os = "macos",
        doc = "Allow mounting a container in use, force an unmount, or authorize replacing a file."
    )]
    #[cfg_attr(
        not(target_os = "macos"),
        doc = "Force an unmount or authorize replacing the selected file during creation."
    )]
    #[arg(short = 'f', long, requires = "force_action")]
    #[cfg_attr(target_os = "macos", arg(conflicts_with_all = [
        "change", "backup_headers", "restore_headers", "list", "volume_properties",
        "create_keyfile", "test", "list_securitytoken_keyfiles", "list_token_keyfiles",
        "list_emvtoken_keyfiles", "import_token_keyfiles", "export_token_keyfile",
        "delete_token_keyfiles",
    ]))]
    force: bool,
    /// Print detailed properties of mounted volumes.
    #[arg(long, conflicts_with_all = ["credentials", "hash", "mount_settings", "filesystem", "size"])]
    volume_properties: bool,
    /// Create an encrypted file container or format the entire selected disk or partition.
    #[arg(short, long, conflicts_with_all = ["mount_settings", "slot"])]
    create: bool,
    /// Change the password, keyfiles, PIM, or KDF of the selected volume.
    #[arg(short = 'C', long, conflicts_with_all = ["mount_settings", "slot", "filesystem", "size"])]
    change: bool,
    /// Back up volume headers using the text prompts.
    #[arg(long, conflicts_with_all = ["mount_settings", "slot", "filesystem", "size"])]
    backup_headers: bool,
    /// Restore volume headers using the text prompts.
    #[arg(long, conflicts_with_all = ["mount_settings", "slot", "filesystem", "size"])]
    restore_headers: bool,
    #[arg(long, requires = "change", value_parser = TextCli::parse_volume_password, allow_hyphen_values = true)]
    new_password: Option<Zeroizing<String>>,
    #[arg(long, requires = "change", value_parser = clap::value_parser!(u32).range(..=i64::from(crabcrypt::MAX_PIM)))]
    new_pim: Option<u32>,
    #[arg(long, requires = "change", value_parser = prf)]
    new_hash: Option<Prf>,
    #[arg(long, requires = "change")]
    new_keyfiles: Option<TextKeyfiles>,
    /// Mix bytes from this source into the random pool.
    #[arg(long, requires = "uses_randomness")]
    random_source: Option<PathBuf>,
    /// Generate a new keyfile.
    #[arg(long, conflicts_with_all = ["credentials", "mount_settings", "filesystem", "slot"])]
    create_keyfile: bool,
    /// Do not prompt for credentials.
    #[arg(long)]
    non_interactive: bool,
    /// Read one password line from standard input.
    #[arg(long)]
    #[cfg_attr(
        not(target_os = "macos"),
        arg(requires = "non_interactive", conflicts_with = "password")
    )]
    stdin: bool,
    /// Supply the volume password. Use --stdin to keep it out of process arguments.
    #[arg(short, long, value_parser = TextCli::parse_volume_password, allow_hyphen_values = true)]
    password: Option<Zeroizing<String>>,
    /// Show passwords while entering them at the terminal.
    #[arg(long)]
    display_password: bool,
    /// Limit each entered password to the legacy 64 UTF-8 bytes.
    #[arg(long)]
    legacy_password_maxlength: bool,
    /// Personal Iterations Multiplier. Zero selects the volume KDF's default.
    #[arg(long, value_parser = clap::value_parser!(u32).range(..=i64::from(crabcrypt::MAX_PIM)))]
    pim: Option<u32>,
    /// Select the KDF, such as SHA-512, SHA-256, or Argon2id.
    #[arg(long, value_parser = prf)]
    hash: Option<Prf>,
    /// Comma-separated keyfiles. Use two commas for a literal comma.
    #[arg(short, long, value_name = "PATHS")]
    keyfiles: Option<TextKeyfiles>,
    /// Use ro/readonly, headerbak, system, timestamp/ts, or nokernelcrypto, separated by commas.
    #[arg(short = 'm', long)]
    mount_options: Option<String>,
    /// Protect a hidden volume during writes to its outer volume.
    #[arg(long, value_parser = ["yes", "no"])]
    protect_hidden: Option<String>,
    #[arg(long, value_parser = TextCli::parse_volume_password, allow_hyphen_values = true)]
    protection_password: Option<Zeroizing<String>>,
    #[arg(long, value_parser = clap::value_parser!(u32).range(..=i64::from(crabcrypt::MAX_PIM)))]
    protection_pim: Option<u32>,
    #[arg(long, value_parser = prf)]
    protection_hash: Option<Prf>,
    #[arg(long)]
    protection_keyfiles: Option<TextKeyfiles>,
    /// Select a mount slot from 1 to 64.
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=64))]
    slot: Option<u8>,
    /// Cipher or XTS cascade for the new volume, such as AES or Serpent-Twofish-AES.
    #[arg(long, requires = "create")]
    encryption: Option<crabcrypt::CipherSuite>,
    /// Choose a creation filesystem. For Mac mounts, use none for device-only access or FAT, exFAT, HFS, HFS+, MacOsExt, APFS, or Btrfs for automatic detection.
    #[arg(long)]
    filesystem: Option<String>,
    /// Choose normal or hidden. Text hidden creation uses an unformatted outer container.
    #[arg(long, requires = "create")]
    volume_type: Option<String>,
    /// Skip encrypting unused space when creating the volume.
    #[arg(long, requires = "create")]
    quick: bool,
    /// Bytes, a number with a K/M/G/T or KiB/MiB/GiB/TiB suffix, or max for available space.
    #[arg(long, value_parser = parse_size)]
    size: Option<TextSize>,
    /// Permit an explicit container size larger than the destination's free space.
    #[arg(long, requires = "size_check_context")]
    no_size_check: bool,
    // Preserve the existing long-flag spelling of the native keyfile subcommand.
    #[arg(long, requires = "create_keyfile", hide = true)]
    count: Option<u32>,
    #[arg(
        long,
        requires = "create_keyfile",
        conflicts_with = "size",
        hide = true
    )]
    random_size: bool,
    #[arg(long, requires = "create_keyfile", hide = true)]
    parent_pid: Option<u32>,
    #[arg(short, long)]
    verbose: bool,
    /// Use the software AES implementation (CrabCrypt extension).
    #[arg(long)]
    no_hardware_crypto: bool,
    #[arg(value_name = "VOLUME", value_parser = clap::builder::OsStringValueParser::new().map(PathBuf::from))]
    source: Option<PathBuf>,
    #[arg(value_name = "MOUNT_DIRECTORY", value_parser = clap::builder::OsStringValueParser::new().map(PathBuf::from))]
    mount_point: Option<PathBuf>,
}

pub(super) fn dispatch() -> Option<ExitCode> {
    let native = Cli::command();
    #[cfg(target_os = "macos")]
    if let Some(result) = gui::dispatch(&native) {
        return Some(match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) if TextCancellation::matches_error(&e) => ExitCode::FAILURE,
            Err(e) => {
                eprintln!("Error: {e}");
                ExitCode::FAILURE
            }
        });
    }
    let mut args = std::env::args_os();
    let mut prefix = vec![args.next()?];
    let mut first = args.next()?;
    while let Some(long) = first.as_encoded_bytes().strip_prefix(b"--") {
        let equal = long.iter().position(|&byte| byte == b'=');
        let name = &long[..equal.unwrap_or(long.len())];
        let Some(option) = native.get_arguments().find(|option| {
            option.is_global_set() && option.get_long().is_some_and(|key| key.as_bytes() == name)
        }) else {
            break;
        };
        let takes_value = equal.is_none() && option.get_action().takes_values();
        prefix.push(first);
        if takes_value {
            prefix.push(args.next()?);
        }
        first = args.next()?;
    }
    if matches!(
        first.to_str(),
        Some("-h" | "--help" | "-V" | "--version" | "help" | "--app-argv-base64")
    ) || native
        .get_subcommands()
        .any(|c| first == OsStr::new(c.get_name()))
    {
        return None;
    }
    prefix.push(first);
    if prefix.last().is_some_and(|arg| arg == "--create-keyfile") {
        // Preserve the native long-flag alias, including its binary entropy input.
        // The text selector or text-only switches choose the VeraCrypt spelling.
        let text_only = std::env::args_os().skip(1).any(|arg| {
            let name = arg.as_encoded_bytes().split(|&b| b == b'=').next();
            matches!(
                name,
                Some(b"--non-interactive" | b"-t" | b"--text" | b"--hash")
            )
        });
        if !text_only {
            return None;
        }
    }
    let args = prefix.into_iter().chain(args);
    #[cfg(target_os = "macos")]
    let cli = TextCli::parse_text_arguments(args.collect());
    #[cfg(not(target_os = "macos"))]
    let cli = TextCli::try_parse_from(args);
    let result = match cli {
        Ok(cli) => cli.run(),
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            print!("{e}");
            return Some(ExitCode::SUCCESS);
        }
        Err(e) => Err(parse_error(&e)),
    };
    Some(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if TextCancellation::matches_error(&e) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    })
}

// An argv value can be a credential even when parsing fails. Report option names only.
fn parse_error(error: &clap::Error) -> io::Error {
    let option = error
        .get(ContextKind::InvalidArg)
        .map(ToString::to_string)
        .and_then(|arg| {
            arg.split(['=', ' '])
                .next()
                .filter(|s| s.starts_with('-'))
                .map(str::to_owned)
        });
    match (error.kind(), option) {
        (ErrorKind::UnknownArgument, Some(name)) => {
            invalid(format!("Unsupported text option {name}."))
        }
        (_, Some(name)) => invalid(format!("Incorrect parameters for {name}. See -t --help.")),
        _ => invalid("Incorrect parameters. See -t --help."),
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn native(command: &str, flags: Vec<OsString>) -> io::Result<Command> {
    Cli::try_parse_from(
        [OsString::from("crabcrypt"), command.into()]
            .into_iter()
            .chain(flags),
    )
    .map(|cli| cli.command)
    .map_err(|e| parse_error(&e))
}

fn prompt_password(prompt: &str, display: bool) -> io::Result<Zeroizing<String>> {
    use std::io::{IsTerminal, Write};
    if !display && io::stdin().is_terminal() {
        let line = TerminalInput::read_hidden(prompt)?;
        println!();
        return Ok(line);
    }
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = Zeroizing::new(String::new());
    if io::stdin().read_line(&mut line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "End of input before the prompt was answered.",
        ));
    }
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Ok(line)
}

pub(super) struct TerminalInput {
    #[cfg(unix)]
    input: io::StdinLock<'static>,
    #[cfg(unix)]
    settings: libc::termios,
}

impl TerminalInput {
    pub(super) fn read_hidden(prompt: &str) -> io::Result<Zeroizing<String>> {
        use io::Write as _;
        let config = rpassword::ConfigBuilder::new().output_discard();
        #[cfg(unix)]
        let config = config.input_reader(Self::disable_terminal_echo()?);
        print!("{prompt}");
        io::stdout().flush()?;
        rpassword::read_password_with_config(config.build()).map(Zeroizing::new)
    }

    #[cfg(unix)]
    fn disable_terminal_echo() -> io::Result<Self> {
        let input = io::stdin().lock();
        let mut settings = std::mem::MaybeUninit::uninit();
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, settings.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let settings = unsafe { settings.assume_init() };
        let mut hidden = settings;
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG);
        hidden.c_cc[libc::VMIN] = 1;
        hidden.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &hidden) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { input, settings })
    }

    #[cfg(unix)]
    fn restore_terminal_settings(&self) {
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.settings) };
    }
}

#[cfg(unix)]
impl io::Read for TerminalInput {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self.input.read(bytes)?;
        if bytes[..count].contains(&3) {
            self.restore_terminal_settings();
            unsafe { libc::raise(libc::SIGINT) };
            return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
        }
        Ok(count)
    }
}

#[cfg(unix)]
impl Drop for TerminalInput {
    fn drop(&mut self) {
        self.restore_terminal_settings();
    }
}

fn yes_no(prompt: &str, default: bool) -> io::Result<bool> {
    let prompt = format!(
        "{prompt} (y=Yes/n=No) [{}]: ",
        if default { "Yes" } else { "No" }
    );
    loop {
        let answer = prompt_password(&prompt, true)?;
        match answer.to_ascii_lowercase().as_str() {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => continue,
        }
    }
}

fn prf(value: &str) -> io::Result<Prf> {
    let name = value.to_ascii_lowercase();
    match name.strip_prefix("hmac-").unwrap_or(&name) {
        "sha-512" => Ok(Prf::Sha512),
        "sha-256" => Ok(Prf::Sha256),
        "blake2s-256" => Ok(Prf::Blake2s),
        "argon2" => Ok(Prf::Argon2id),
        name => name.parse(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextSize {
    Bytes(u64),
    Maximum,
}

fn parse_size(value: &str) -> Result<TextSize, &'static str> {
    if value.eq_ignore_ascii_case("max") {
        return Ok(TextSize::Maximum);
    }
    let at = value.bytes().take_while(u8::is_ascii_digit).count();
    let (digits, unit) = value.split_at(at);
    let shift = match unit.to_ascii_lowercase().as_str() {
        "" => 0,
        "k" | "kib" => 10,
        "m" | "mib" => 20,
        "g" | "gib" => 30,
        "t" | "tib" => 40,
        _ => return Err("Unsupported container size."),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1 << shift))
        .map(TextSize::Bytes)
        .ok_or("Invalid container size.")
}

impl TextCli {
    const TOKEN_LIBRARY_REQUIRED: &str =
        "Select a PKCS#11 library with --token-lib or --load-preferences.";

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn check_token_module(&self, initialization: io::Result<()>) -> io::Result<bool> {
        match initialization {
            Ok(()) => Ok(true),
            Err(error) if self.non_interactive => Err(error),
            Err(error) => {
                eprintln!("Error: {error}");
                Ok(false)
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn format_emv_service_error(error: io::Error) -> io::Error {
        if error.kind() == io::ErrorKind::NotConnected {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "Error when loading the WinSCard / PCSC library.",
            )
        } else {
            error
        }
    }

    #[cfg(target_os = "macos")]
    fn parse_text_arguments(args: Vec<OsString>) -> Result<Self, clap::Error> {
        use clap::{builder::OsStringValueParser, parser::ValueSource};

        let parsed = Self::try_parse_from(&args);
        if !parsed.as_ref().is_err_and(|error| {
            matches!(
                error.kind(),
                ErrorKind::InvalidValue
                    | ErrorKind::InvalidUtf8
                    | ErrorKind::ValueValidation
                    | ErrorKind::UnknownArgument
                    | ErrorKind::TooFewValues
                    | ErrorKind::WrongNumberOfValues
            )
        }) {
            return parsed;
        }

        // The reference validates the last value. Recover effective arguments before applying typed parsers.
        let command = Self::command();
        let matches = command
            .clone()
            .mut_args(|argument| {
                if argument.get_action().takes_values() && !argument.is_positional() {
                    // A switch-looking value must still fail validation if it survives an override.
                    let typed_value = matches!(
                        argument.get_id().as_str(),
                        "hash"
                            | "new_hash"
                            | "protection_hash"
                            | "pim"
                            | "new_pim"
                            | "protection_pim"
                            | "slot"
                            | "size"
                            | "auto_mount"
                            | "encryption"
                            | "protect_hidden"
                    );
                    let allow_hyphens = typed_value || argument.is_allow_hyphen_values_set();
                    argument
                        .value_parser(OsStringValueParser::new())
                        .allow_hyphen_values(allow_hyphens)
                        .value_delimiter(None)
                } else {
                    argument
                }
            })
            .try_get_matches_from(&args)?;
        let mut flags = vec![args[0].clone()];
        let mut positions = Vec::new();
        for argument in command.get_arguments() {
            let id = argument.get_id().as_str();
            if matches.value_source(id) != Some(ValueSource::CommandLine) {
                continue;
            }
            if let Some(name) = argument.get_long() {
                let flag = format!("--{name}");
                if argument.get_action().takes_values() {
                    for value in matches.get_raw(id).into_iter().flatten() {
                        let mut option = OsString::from(&flag);
                        option.push("=");
                        option.push(value);
                        flags.push(option);
                    }
                } else {
                    flags.push(flag.into());
                }
            } else {
                positions.extend(
                    matches
                        .get_raw(id)
                        .into_iter()
                        .flatten()
                        .map(OsStr::to_owned),
                );
            }
        }
        flags.push("--".into());
        flags.extend(positions);
        Self::try_parse_from(flags)
    }

    fn parse_volume_password(value: &str) -> Result<Zeroizing<String>, &'static str> {
        // VeraCrypt on macOS composes volume password arguments. Stdin decoding leaves the Unicode spelling intact.
        #[cfg(target_os = "macos")]
        let value = {
            use unicode_normalization::UnicodeNormalization;
            value.nfc().collect::<String>()
        };
        #[cfg(not(target_os = "macos"))]
        let value = value.to_owned();
        Self::check_secret_length(Zeroizing::new(value))
    }

    fn parse_token_pin(value: &str) -> Result<Zeroizing<String>, &'static str> {
        Self::check_secret_length(Zeroizing::new(value.to_owned()))
    }

    fn check_secret_length(value: Zeroizing<String>) -> Result<Zeroizing<String>, &'static str> {
        if value.len() > 128 {
            return Err("A VeraCrypt password can contain at most 128 UTF-8 bytes.");
        }
        Ok(value)
    }

    fn error_for_path(path: &Path, error: io::Error) -> io::Error {
        let message = error.to_string();
        let reason = message.split(" (os error ").next().unwrap_or(&message);
        io::Error::new(error.kind(), format!("{reason}:\n{}", path.display()))
    }

    fn entropy(&self) -> io::Result<crabcrypt::entropy::Entropy> {
        let hash = self.hash.unwrap_or(Prf::Sha512).into();
        match self.random_source.as_deref() {
            Some(path) => crate::entropy_command::from_path(hash, path)
                .map_err(|error| Self::error_for_path(path, error)),
            None if self.text && !self.non_interactive => {
                crate::entropy_command::prompt(hash, self.display_password)
            }
            None => Ok(crabcrypt::entropy::Entropy::default()),
        }
    }

    fn apply_token_options(&mut self) -> io::Result<()> {
        if let Some(mut pin) = self.token_pin.take().filter(|pin| !pin.is_empty()) {
            if self.legacy_password_maxlength && pin.len() > 64 {
                return Err(invalid("The token PIN exceeds 64 UTF-8 bytes."));
            }
            self.token.text_pin = Some(Zeroizing::new(std::mem::take(&mut *pin).into_bytes()));
        }
        self.token.token_no_prompt |= self.non_interactive;
        self.token.validate()
    }

    #[cfg(target_os = "macos")]
    fn can_prompt_for_token_pin(&self) -> bool {
        self.token.token_lib.is_some()
            && !self.non_interactive
            && !self.token.token_no_prompt
            && !self.token.token_pin_stdin
            && !self.token.token_pins_stdin
    }

    #[cfg(unix)]
    fn run_with_token<T>(mut self, operation: impl FnOnce(Self) -> io::Result<T>) -> io::Result<T> {
        let token = std::mem::take(&mut self.token);
        let visible = self.display_password;
        token.run_with_pin_prompt(
            Some(Box::new(move |slot, label, retry| {
                Self::prompt_token_pin(slot, label, visible, retry)
            })),
            || operation(self),
        )
    }

    #[cfg(unix)]
    fn prompt_token_pin(
        slot: u64,
        label: &str,
        visible: bool,
        retry: bool,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        use io::IsTerminal as _;
        if retry {
            eprintln!("Error: Password for security token is incorrect.");
        }
        let name = if label.is_empty() {
            format!("#{slot}")
        } else {
            label.to_owned()
        };
        let mut pin = prompt_password(&format!("Enter password/PIN for token '{name}': "), visible)
            .map_err(TextCancellation::cancel_on_eof)?;
        if visible || !io::stdin().is_terminal() {
            println!();
        }
        Ok(Zeroizing::new(std::mem::take(&mut *pin).into_bytes()))
    }

    fn run(mut self) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        if self.stdin {
            if !self.non_interactive {
                return Err(invalid("--stdin is supported only in non-interactive mode"));
            }
            if self.password.is_some() {
                return Err(invalid("--password cannot be used with --stdin"));
            }
        }
        if self.save_preferences {
            #[cfg(unix)]
            return preferences::save(&self);
            #[cfg(not(unix))]
            return Err(invalid("Saving Unix preferences requires Unix."));
        }
        if self.load_preferences {
            #[cfg(unix)]
            preferences::apply(&mut self)?;
            #[cfg(not(unix))]
            return Err(invalid("Unix preference loading requires Unix."));
        }
        self.apply_token_options()?;
        crabcrypt::set_hardware_acceleration(!self.no_hardware_crypto);
        if self.import_token_keyfiles || self.export_token_keyfile || self.delete_token_keyfiles {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            return token_actions::run(self);
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            return Err(invalid(
                "Unix text token management requires macOS or Linux.",
            ));
        }
        if self.backup_headers || self.restore_headers {
            #[cfg(unix)]
            return headers::run(self);
            #[cfg(not(unix))]
            return Err(invalid(
                "The interactive Unix header commands require Unix.",
            ));
        }
        if self.test {
            return self.run_self_test();
        }
        if self.list_emvtoken_keyfiles {
            #[cfg(target_os = "macos")]
            {
                if let Some(module) = &self.token.token_lib {
                    self.check_token_module(crabcrypt::tokens::initialize_module(module))?;
                }
                for (key, _) in crabcrypt::emv::list().map_err(Self::format_emv_service_error)? {
                    println!("{key}");
                }
                return Ok(());
            }
            #[cfg(not(target_os = "macos"))]
            return Err(invalid("EMV keyfiles currently require macOS."));
        }
        if self.list_token_keyfiles {
            #[cfg(target_os = "macos")]
            return token_actions::run(self);
            #[cfg(not(target_os = "macos"))]
            return Err(invalid("EMV keyfiles currently require macOS."));
        }
        if self.list_securitytoken_keyfiles {
            if self.token.token_lib.is_none() {
                return Err(invalid(Self::TOKEN_LIBRARY_REQUIRED));
            }
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            return token_actions::run(self);
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            return self
                .token
                .run(|| super::run(native("token", vec!["list".into()])?));
        }
        if self.create_keyfile {
            let mut args = Vec::new();
            match self.size {
                Some(TextSize::Bytes(n)) => args.extend(["--size".into(), n.to_string().into()]),
                Some(TextSize::Maximum) => {
                    return Err(invalid("A keyfile requires a numeric byte size."));
                }
                None => {}
            }
            if let Some(n) = self.count {
                args.extend(["--count".into(), n.to_string().into()]);
            }
            if let Some(n) = self.parent_pid {
                args.extend(["--parent-pid".into(), n.to_string().into()]);
            }
            if self.random_size {
                args.push("--random-size".into());
            }
            if let Some(path) = self.source.as_deref() {
                args.extend(["--".into(), path.as_os_str().into()]);
            }
            let Command::CreateKeyfile(keyfile) = native("create-keyfile", args)? else {
                unreachable!()
            };
            let entropy = self.entropy()?;
            if self.source.is_some() {
                keyfile.generate(entropy)?;
            } else {
                let filename = match prompt_password("Enter filename: ", true) {
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        return Err(TextCancellation::error());
                    }
                    result => result?,
                };
                if filename.is_empty() {
                    return Ok(());
                }
                keyfile.generate_keyfiles_at(filename.as_str().into(), entropy)?;
            }
            println!("Keyfiles have been successfully created.");
            return Ok(());
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            unix::run(self)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "The text-mode volume commands need a supported disk backend.",
            ))
        }
    }

    fn run_self_test(&self) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        if !self.text && !self.non_interactive {
            let result = crabcrypt::diagnostics::run_self_tests();
            gui::GuiLaunch::show_self_test_result(
                &result,
                self.background_task,
                self.allow_screencapture,
            )?;
            result?;
            if self.background_task {
                gui::GuiLaunch::start_background_task(self.allow_screencapture)?;
            }
            return Ok(());
        }
        crate::diagnostics_command::self_test()
    }
}
