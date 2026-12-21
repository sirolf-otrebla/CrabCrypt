mod compat_cli;
#[cfg(target_os = "macos")]
mod create_command;
mod diagnostics_command;
mod entropy_command;
mod expand_command;
#[cfg(target_os = "macos")]
mod filesystem_command;
mod header_command;
#[cfg(target_os = "macos")]
mod hidden_command;
mod keyfile_command;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod mount_output;
#[cfg(unix)]
mod password_cache;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod session_command;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod sessions;
mod token_command;

use clap::{Args, Parser, Subcommand};
use crabcrypt::{HeaderRecovery, OpenOptions, Prf, Volume};
use serde_json::json;
use std::io::{self, Error, ErrorKind, Read};
#[cfg(target_os = "macos")]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::ExitCode;
use zeroize::Zeroizing;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use {
    crabcrypt::mount,
    mount_output::MountOutput,
    signal_hook::consts::{SIGHUP, SIGINT, SIGTERM},
    std::{
        fs,
        path::Path,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    },
};

#[derive(Parser)]
#[command(version, about = "Work with VeraCrypt volumes")]
struct Cli {
    /// Use software AES for all encryption and decryption in this worker.
    #[arg(long, global = true)]
    no_hardware_crypto: bool,
    #[command(flatten)]
    token: token_command::TokenOptions,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show the selected AES backend and whether this machine supports accelerated AES.
    AesBackend,
    #[command(hide = true)]
    Entropy(entropy_command::Collector),
    /// Run known-answer self-tests for the encryption and key derivation algorithms.
    Test,
    /// Transform one hexadecimal test block using a JSON request on standard input.
    ///
    /// Supply "cipher" (for example "AES"), "key" (hex) and "data" (one 16-byte
    /// block in hex). For XTS, also supply "secondary_key" (hex), "data_unit"
    /// and "block" (0–31). Both numbers default to zero. Set "decrypt" to true
    /// to decrypt. The result is one line of hexadecimal text.
    TestVector,
    /// Benchmark encryption, hash, and key derivation algorithms in memory.
    Benchmark(diagnostics_command::Benchmark),
    /// Manage PKCS#11 token keyfiles.
    Token(token_command::TokenCommand),
    /// Back up, restore or change the credentials of volume headers.
    Headers(header_command::Headers),
    /// Grow encrypted container capacity. The filesystem retains its current size.
    Expand(expand_command::Expand),
    /// Check or repair the filesystem on a selected mounted volume.
    #[cfg(target_os = "macos")]
    Filesystem(filesystem_command::Filesystem),
    /// Inspect free space or create a hidden volume inside an existing outer volume.
    #[cfg(target_os = "macos")]
    Hidden(hidden_command::Hidden),
    /// Generate one or more random keyfiles.
    #[command(long_flag = "create-keyfile")]
    CreateKeyfile(keyfile_command::CreateKeyfile),
    /// List mounted CrabCrypt volumes.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    List(session_command::List),
    /// Dismount one or more CrabCrypt volumes.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Dismount(session_command::Dismount),
    /// Create an encrypted file container or erase a selected external disk.
    #[cfg(target_os = "macos")]
    Create(create_command::Create),
    /// Mount the filesystem until ejected or interrupted with Ctrl-C.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Mount {
        #[command(flatten)]
        unlock: Unlock,
        #[command(flatten)]
        access: MountAccess,
        #[command(flatten)]
        slots: sessions::MountSlots,
        #[command(flatten)]
        destination: MountDestination,
        #[arg(long, hide = true)]
        parent_pid: Option<u32>,
        #[arg(long, hide = true)]
        app_events: bool,
        #[cfg(target_os = "macos")]
        #[arg(long, requires = "app_events", hide = true)]
        app_eject_events: bool,
        #[cfg(target_os = "macos")]
        #[arg(long, requires = "app_events", hide = true)]
        text_token_pin_events: bool,
        #[cfg(target_os = "macos")]
        #[arg(
            long,
            requires = "app_events",
            conflicts_with = "text_token_pin_events",
            hide = true
        )]
        text_token_keyfile_events: bool,
    },
    /// Unlock the header and print the volume geometry without mounting.
    Inspect(Unlock),
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Args)]
struct MountDestination {
    /// Mount in an existing empty directory.
    #[arg(long)]
    mount_point: Option<PathBuf>,
    /// Attach the decrypted virtual disk without mounting its filesystem.
    #[arg(long, conflicts_with = "mount_point")]
    no_filesystem: bool,
    #[arg(long, hide = true, value_enum)]
    text_mount_point_policy: Option<compat_cli::mount_point::Policy>,
}

#[derive(Args, Default)]
struct MountAccess {
    /// Allow applications to save changes to the encrypted volume.
    #[arg(long)]
    read_write: bool,
    /// Mount read-only if opening the source for writing is denied.
    #[arg(long, requires = "read_write")]
    allow_read_only_fallback: bool,
    #[cfg(target_os = "macos")]
    #[arg(long, hide = true)]
    allow_shared_container: bool,
    /// Authenticate a discovered volume before requesting writable access to its host.
    #[arg(long, hide = true, requires = "read_write")]
    probe_before_write: bool,
    /// Open without allowing changes (the CLI default).
    #[arg(long, conflicts_with = "read_write")]
    read_only: bool,
    /// Allow the container file's access and modification times to change.
    #[arg(long)]
    update_timestamps: bool,
    /// Verify the IOMedia registry ID of a disk selected in the app.
    #[cfg_attr(target_os = "macos", arg(long, hide = true))]
    #[cfg_attr(not(target_os = "macos"), arg(skip))]
    device_id: Option<u64>,
    /// Prevent outer-volume writes from damaging the specified hidden volume.
    #[arg(long, requires = "read_write")]
    protect_hidden: bool,
    /// Hidden volume's key derivation function.
    #[arg(long, requires = "protect_hidden")]
    hidden_prf: Option<Prf>,
    /// Hidden volume's PIM (zero selects its default).
    #[arg(long, requires = "protect_hidden")]
    hidden_pim: Option<u32>,
    /// Add a keyfile for the hidden volume. May be repeated.
    #[arg(long = "hidden-keyfile", requires = "protect_hidden")]
    hidden_keyfiles: Vec<PathBuf>,
    #[arg(long, requires_all = ["protect_hidden","password_stdin"], conflicts_with_all = ["pim_stdin","pim","hidden_pim"], hide = true)]
    credentials_framed: bool,
    #[cfg(unix)]
    #[arg(long, requires_all = ["app_events","password_stdin"], hide = true)]
    app_password_cache: bool,
    #[arg(long, value_parser = parse_header_recovery, requires_all = ["app_events", "password_stdin"], conflicts_with_all = ["backup", "system_scope"], hide = true)]
    app_recover_header: Option<HeaderRecovery>,
}

fn parse_header_recovery(value: &str) -> Result<HeaderRecovery, &'static str> {
    match value {
        "outer" => Ok(HeaderRecovery::Outer),
        "hidden" => Ok(HeaderRecovery::Hidden),
        "both" => Ok(HeaderRecovery::Both),
        _ => Err("choose outer, hidden, or both"),
    }
}

#[derive(Args)]
struct Unlock {
    #[cfg_attr(windows, doc = "VeraCrypt container file.")]
    #[cfg_attr(
        target_os = "macos",
        doc = "VeraCrypt container or disk partition, such as /dev/disk4s1."
    )]
    #[cfg_attr(
        target_os = "linux",
        doc = "VeraCrypt container or disk partition, such as /dev/sdb1."
    )]
    source: PathBuf,
    /// Verify the device number and disk sequence of a selected Linux partition or disk.
    #[cfg(target_os = "linux")]
    #[arg(long, hide = true)]
    linux_device_id: Option<crabcrypt::LinuxDeviceId>,
    /// Read the password from standard input through EOF, accepting a final line ending.
    #[arg(long)]
    password_stdin: bool,
    /// Read a PIM line from standard input before the password.
    #[arg(long, requires = "password_stdin", conflicts_with = "pim")]
    pim_stdin: bool,
    /// Use this Personal Iterations Multiplier (zero is VeraCrypt's default).
    #[arg(long)]
    pim: Option<u32>,
    /// Select a known KDF to skip autodetection.
    #[arg(long, value_name = "NAME")]
    prf: Option<Prf>,
    /// Use the system encryption key scope of a partition on an inactive Windows disk.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[arg(long, conflicts_with = "backup")]
    system_scope: bool,
    /// Use the embedded backup headers.
    #[arg(long)]
    backup: bool,
    /// Add a keyfile or keyfile directory. May be repeated.
    #[arg(long = "keyfile", value_name = "PATH")]
    keyfiles: Vec<PathBuf>,
}

struct Unlocked {
    volume: Volume,
    recovered_backup_header: bool,
    #[cfg(unix)]
    cache: Option<password_cache::CacheReply>,
}

impl Unlock {
    fn open(self, app_events: bool, access: MountAccess) -> io::Result<Unlocked> {
        #[cfg(unix)]
        let cache = access
            .app_password_cache
            .then(password_cache::CacheRequest::receive)
            .transpose()?;
        let mut pim = self.pim.unwrap_or(0);
        let mut hidden_pim = access.hidden_pim.unwrap_or(0);
        let mut hidden_password = None;
        let password = if self.password_stdin {
            // The protected mount frame can contain two 128-byte credentials and a 12-byte header.
            let mut input = Zeroizing::new(Vec::with_capacity(12 + 2 * 128 + 1));
            #[cfg(unix)]
            token_command::credential_input()?.read_to_end(&mut input)?;
            #[cfg(windows)]
            io::stdin().lock().read_to_end(&mut input)?;
            if access.credentials_framed {
                let (outer, hidden, outer_pw, hidden_pw) = split_protected_credentials(&input)?;
                pim = outer;
                hidden_pim = hidden;
                hidden_password = Some(Zeroizing::new(hidden_pw.to_vec()));
                Zeroizing::new(outer_pw.to_vec())
            } else {
                let (pim_line, pass) = split_credentials(&input, self.pim_stdin, app_events)?;
                if let Some(value) = pim_line {
                    pim = value;
                }
                Zeroizing::new(pass.to_vec())
            }
        } else {
            Zeroizing::new(rpassword::prompt_password("Volume password: ")?.into_bytes())
        };
        let options = OpenOptions {
            pim,
            prf: self.prf,
            backup: self.backup,
            keyfiles: self.keyfiles,
        };
        let host = crabcrypt::HostOptions {
            read_write: access.read_write,
            #[cfg(unix)]
            allow_read_only_fallback: access.allow_read_only_fallback,
            #[cfg(target_os = "macos")]
            allow_shared_container: false,
            device_id: access.device_id,
            #[cfg(target_os = "linux")]
            linux_device_id: self.linux_device_id,
            update_timestamps: access.update_timestamps,
        };
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if self.system_scope && access.protect_hidden {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "Hidden-volume protection requires an outer data volume.",
            ));
        }
        #[cfg(unix)]
        let (password, options) = password_cache::resolve(password, options)?;
        let hidden_credentials = if access.protect_hidden {
            let hidden_password = match hidden_password {
                Some(password) => password,
                None => Zeroizing::new(
                    rpassword::prompt_password("Hidden volume password: ")?.into_bytes(),
                ),
            };
            let hidden_options = OpenOptions {
                pim: hidden_pim,
                prf: access.hidden_prf,
                keyfiles: access.hidden_keyfiles,
                backup: options.backup,
            };
            #[cfg(unix)]
            let (hidden_password, hidden_options) =
                password_cache::resolve(hidden_password, hidden_options)?;
            Some((hidden_password, hidden_options))
        } else {
            None
        };
        let open = |candidate: &[u8], cached| {
            let recovery = if cached {
                match access.app_recover_header {
                    Some(HeaderRecovery::Hidden | HeaderRecovery::Both) => {
                        Some(HeaderRecovery::Hidden)
                    }
                    _ => None,
                }
            } else {
                access.app_recover_header
            };
            let attempt = |host, protection| {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                if self.system_scope {
                    return Volume::open_system_for_mount(&self.source, candidate, &options, host)
                        .map(|volume| (volume, false));
                }
                Volume::open_for_mount_recovering(
                    &self.source,
                    candidate,
                    &options,
                    host,
                    protection,
                    recovery,
                )
            };
            if access.probe_before_write {
                drop(attempt(
                    crabcrypt::HostOptions {
                        read_write: false,
                        ..host
                    },
                    None,
                )?);
            }
            let protection = hidden_credentials
                .as_ref()
                .map(|(secret, options)| (secret.as_slice(), options));
            let result = attempt(host, protection);
            #[cfg(target_os = "macos")]
            if access.allow_shared_container
                && result
                    .as_ref()
                    .is_err_and(|error| error.kind() == ErrorKind::ResourceBusy)
                && self.source.is_file()
            {
                let source = self.source.canonicalize()?;
                sessions::Connection::check_shared_container(&source)?;
                return attempt(
                    crabcrypt::HostOptions {
                        allow_shared_container: true,
                        ..host
                    },
                    protection,
                );
            }
            result
        };
        #[cfg(unix)]
        if let Some(cache) = cache {
            return cache.unlock(password, open);
        }
        let (volume, recovered_backup_header) = open(&password, false)?;
        Ok(Unlocked {
            volume,
            recovered_backup_header,
            #[cfg(unix)]
            cache: None,
        })
    }
}

fn split_protected_credentials(input: &[u8]) -> io::Result<(u32, u32, &[u8], &[u8])> {
    let invalid = || {
        Error::new(
            ErrorKind::InvalidInput,
            "incomplete protected-mount credentials",
        )
    };
    let (header, passwords) = input.split_first_chunk::<12>().ok_or_else(invalid)?;
    let outer_pim = u32::from_be_bytes(header[..4].try_into().unwrap());
    let hidden_pim = u32::from_be_bytes(header[4..8].try_into().unwrap());
    let outer_len = u32::from_be_bytes(header[8..].try_into().unwrap()) as usize;
    let (outer, hidden) = passwords.split_at_checked(outer_len).ok_or_else(invalid)?;
    Ok((outer_pim, hidden_pim, outer, hidden))
}

fn split_credentials(
    input: &[u8],
    has_pim: bool,
    exact_password: bool,
) -> io::Result<(Option<u32>, &[u8])> {
    let (pim, password) = if has_pim {
        let delimiter = input.iter().position(|b| *b == b'\n').ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "expected a PIM line before the password",
            )
        })?;
        let line = input[..delimiter]
            .strip_suffix(b"\r")
            .unwrap_or(&input[..delimiter]);
        let pim = std::str::from_utf8(line)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                Error::new(ErrorKind::InvalidInput, "PIM must be a nonnegative integer")
            })?;
        (Some(pim), &input[delimiter + 1..])
    } else {
        (None, input)
    };
    let password = if exact_password {
        password
    } else {
        password
            .strip_suffix(b"\r\n")
            .or_else(|| password.strip_suffix(b"\n"))
            .unwrap_or(password)
    };
    Ok((pim, password))
}

fn main() -> ExitCode {
    if let Some(status) = compat_cli::dispatch() {
        return status;
    }
    let cli = match token_command::native_args() {
        Ok(Some(args)) => Cli::parse_from(args),
        Ok(None) => Cli::parse(),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    crabcrypt::set_hardware_acceleration(!cli.no_hardware_crypto);
    let result = (|| {
        #[cfg(target_os = "macos")]
        if matches!(
            cli.command,
            Command::Mount {
                text_token_keyfile_events: true,
                ..
            }
        ) {
            let mut channel = token_command::MountTokenChannel::from_worker_output()?;
            return crabcrypt::tokens::TokenKeyfileChannel::read_keyfiles_through(
                move |path| channel.request_keyfile(path),
                || run(cli.command),
            );
        }
        #[cfg(target_os = "macos")]
        if match &cli.command {
            Command::Mount {
                text_token_pin_events: true,
                ..
            } => true,
            Command::Token(command) => command.is_mount_session(),
            _ => false,
        } {
            let prompt = token_command::MountPinRequest::worker_prompt()?;
            return cli
                .token
                .run_with_pin_prompt(Some(prompt), || run(cli.command));
        }
        cli.token.run(|| run(cli.command))
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> io::Result<()> {
    match command {
        Command::AesBackend => {
            println!(
                "{}",
                json!({
                    "backend": if crabcrypt::aes_hardware_enabled() { "hardware" } else { "software" },
                    "hardware_available": aes::hardware_accelerated(),
                })
            );
            Ok(())
        }
        Command::Entropy(args) => args.run(),
        Command::Test => diagnostics_command::self_test(),
        Command::TestVector => diagnostics_command::test_vector(),
        Command::Benchmark(args) => args.run(),
        Command::Token(command) => command.run(),
        Command::CreateKeyfile(args) => args.run(),
        Command::Headers(args) => args.run(),
        Command::Expand(args) => args.run(),
        #[cfg(target_os = "macos")]
        Command::Filesystem(args) => args.run(),
        #[cfg(target_os = "macos")]
        Command::Hidden(args) => args.run(),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Command::List(args) => args.run(),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Command::Dismount(args) => args.run(session_command::EjectPresentation::Native),
        #[cfg(target_os = "macos")]
        Command::Create(args) => args.run(),
        Command::Inspect(args) => {
            let source = args.source.clone();
            let volume = args.open(false, MountAccess::default())?.volume;
            let mut properties = volume.properties()?;
            properties["source"] = json!(source);
            println!("{properties}");
            Ok(())
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Command::Mount {
            unlock,
            access,
            slots,
            destination,
            parent_pid,
            app_events,
            #[cfg(target_os = "macos")]
            app_eject_events,
            ..
        } => {
            let mut output = MountOutput::start(app_events)?;
            #[cfg(target_os = "macos")]
            output.enable_eject_events(app_eject_events);
            let source = unlock.source.clone();
            #[cfg(target_os = "macos")]
            let single_container_mount =
                access.allow_shared_container || destination.text_mount_point_policy.is_some();
            let volume = unlock.open(app_events, access);
            crabcrypt::tokens::close_sessions();
            volume
                .and_then(|unlocked| {
                    output.cache = unlocked.cache;
                    output.recovered_backup_header = unlocked.recovered_backup_header;
                    run_mount(
                        unlocked.volume,
                        &source,
                        slots,
                        destination,
                        #[cfg(target_os = "macos")]
                        single_container_mount,
                        parent_pid,
                        &mut output,
                    )
                })
                .inspect_err(|e| output.failed(e))
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_mount(
    volume: Volume,
    source: &Path,
    slots: sessions::MountSlots,
    destination: MountDestination,
    #[cfg(target_os = "macos")] single_container_mount: bool,
    parent_pid: Option<u32>,
    output: &mut MountOutput,
) -> io::Result<()> {
    if parent_exited(parent_pid) {
        return Ok(());
    }
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register(signal, Arc::clone(&stop))?;
    }
    let reservation = sessions::Reservation::acquire(slots)?;
    #[cfg(target_os = "macos")]
    let (reservation, volume) = {
        let mut reservation = reservation;
        let mut volume = volume;
        reservation.claim_container(&mut volume, single_container_mount)?;
        (reservation, volume)
    };
    let volume = Arc::new(volume);
    let info = sessions::MountInfo {
        source,
        #[cfg(target_os = "macos")]
        source_device_id: volume.source_device_id(),
        #[cfg(target_os = "linux")]
        source_device_id: None,
        custom_mount_point: destination.mount_point.is_some(),
        read_only: !volume.can_write(),
    };
    if destination.no_filesystem {
        return serve(volume, info, reservation, None, &stop, parent_pid, output);
    }
    if let Some(path) = destination.mount_point {
        let path = match destination.text_mount_point_policy {
            Some(policy) => policy.validate(&path)?,
            None => path.canonicalize()?,
        };
        if path.read_dir()?.next().transpose()?.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "The mount folder must be empty.",
            ));
        }
        return serve(
            volume,
            info,
            reservation,
            Some(&path),
            &stop,
            parent_pid,
            output,
        );
    }
    #[cfg(target_os = "linux")]
    let parent = mount::default_mount_parent()?;
    #[cfg(target_os = "macos")]
    let parent = tempfile::Builder::new()
        .prefix("CrabCrypt-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let path = parent.path().join("Volume");
    fs::create_dir(&path)?;
    let path = match destination.text_mount_point_policy {
        Some(policy) => policy.validate(&path)?,
        None => path.canonicalize()?,
    };
    let parent = parent.keep();
    let result = serve(
        volume,
        info,
        reservation,
        Some(&path),
        &stop,
        parent_pid,
        output,
    );
    // Never recurse into a mount point, even if detach failed.
    let cleanup = match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    result.and(cleanup.and_then(|()| fs::remove_dir(parent)))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn parent_exited(pid: Option<u32>) -> bool {
    pid.is_some_and(|parent| unsafe { libc::getppid() } as u32 != parent)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn finish_eject(mounted: &mut mount::MountedVolume) -> io::Result<()> {
    loop {
        let result = mounted.detach();
        let busy = result.as_ref().is_err_and(|error| {
            error.kind() == ErrorKind::ResourceBusy
                && !error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<crabcrypt::DetachedError>())
        });
        if !busy || mounted.is_attached()? {
            return result;
        }
        // A client can still hold the backing image open after the public disk ejects.
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn serve(
    volume: Arc<Volume>,
    info: sessions::MountInfo<'_>,
    reservation: sessions::Reservation,
    path: Option<&Path>,
    stop: &AtomicBool,
    mut parent_pid: Option<u32>,
    output: &mut MountOutput,
) -> io::Result<()> {
    output.attaching()?;
    let mut mounted = match path {
        #[cfg(target_os = "macos")]
        Some(path) => mount::mount_at_resolved_path(Arc::clone(&volume), path)?,
        #[cfg(target_os = "linux")]
        Some(path) => mount::mount(Arc::clone(&volume), path)?,
        None => mount::mount_device(Arc::clone(&volume))?,
    };
    let mut control = reservation.publish(
        &info,
        mounted.device(),
        mounted.mount_point(),
        mounted.filesystem_id(),
    )?;
    #[cfg(target_os = "macos")]
    if let Some(read_only) = mounted.filesystem_read_only() {
        control.record_filesystem_access(read_only);
    }
    let can_release_parent = parent_pid.is_some() && output.has_parent_control();
    if let Err(e) = output.mounted(&mounted, &volume, &control, can_release_parent) {
        finish_eject(&mut mounted)?;
        return Err(e);
    }
    let mut reported_protection = false;
    let mut pending = Vec::new();
    let mut automatic_eject = true;
    let mut source_was_removed = false;
    loop {
        if !reported_protection && volume.hidden_protection_triggered() {
            output.hidden_protection_triggered();
            reported_protection = true;
        }
        if can_release_parent && parent_pid.is_some() {
            output.prepare_parent_release();
        }
        let mut orphaned = parent_exited(parent_pid);
        if orphaned && output.parent_release_committed() {
            parent_pid = None;
            orphaned = false;
        }

        #[cfg(target_os = "macos")]
        let source_removed = volume.observe_source_removal();
        #[cfg(target_os = "linux")]
        let source_removed = false;
        let source_just_removed = source_removed && !source_was_removed;
        source_was_removed = source_removed;
        #[cfg(target_os = "macos")]
        if source_just_removed {
            control.mark_source_disconnected();
            output.source_disconnected();
        }
        #[cfg(target_os = "macos")]
        let filesystem = |repair| {
            if source_removed {
                return Err(Error::new(
                    ErrorKind::NotConnected,
                    "Cannot check the filesystem after its encrypted source has disconnected.",
                ));
            }
            mounted.check_filesystem(repair)
        };
        #[cfg(target_os = "linux")]
        let filesystem = |_| {
            Err(Error::new(
                ErrorKind::Unsupported,
                "Filesystem maintenance requires a macOS mount.",
            ))
        };
        let request = control.next_eject_or_maintain(
            || volume.properties(),
            || volume.hidden_protection_triggered(),
            filesystem,
        )?;
        let force = request.as_ref().is_some_and(|request| request.force);
        pending.extend(request);
        let public_gone = !source_removed && !mounted.is_attached()?;
        let requested_by_signal = stop.swap(false, Ordering::Relaxed);
        if requested_by_signal
            || !pending.is_empty()
            || source_just_removed
            || (automatic_eject && (source_removed || orphaned || public_gone))
        {
            control.update_eject_status(true);
            let (result, registry) = control.while_serving(
                &|| volume.properties(),
                &|| volume.hidden_protection_triggered(),
                |disk_detached| {
                    #[cfg(target_os = "macos")]
                    {
                        mounted.detach_volume(force, || {
                            disk_detached();
                            output.public_disk_detached();
                        })
                    }
                    #[cfg(target_os = "linux")]
                    {
                        let _ = disk_detached;
                        if force {
                            mounted.force_detach()
                        } else {
                            mounted.detach()
                        }
                    }
                },
            );
            if let Err(error) = registry {
                eprintln!("Could not serve the mount registry during eject: {error}");
            }
            let terminal = result.as_ref().err().is_none_or(|error| {
                error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<crabcrypt::DetachedError>())
            });
            if terminal {
                // After a dismount reply, a caller can immediately reuse the source and slot.
                pending.extend(control.take_queued_ejects());
                drop(mounted);
                let protection_triggered = volume.hidden_protection_triggered();
                if protection_triggered && !reported_protection {
                    output.hidden_protection_triggered();
                }
                #[cfg(target_os = "macos")]
                if result.is_err() && !source_removed && volume.observe_source_removal() {
                    output.source_disconnected();
                }
                drop(volume);
                drop(control);
                for request in pending {
                    output.dismount_reply_delivered |= request.reply(&result, protection_triggered);
                }
                return result;
            }
            let error = result.as_ref().unwrap_err();
            let busy = error.kind() == ErrorKind::ResourceBusy;
            #[cfg(target_os = "macos")]
            let public_detached = mounted.public_image_detached();
            #[cfg(not(target_os = "macos"))]
            let public_detached = false;
            let waiting_for_private_client =
                busy && (public_detached || !source_removed && !mounted.is_attached()?);
            control.update_eject_status(waiting_for_private_client);
            automatic_eject = busy || (!source_removed && !public_detached);
            if !waiting_for_private_client || force || source_removed {
                let scheduled_source_retry = source_removed
                    && !source_just_removed
                    && !requested_by_signal
                    && pending.is_empty();
                let mut delivered = false;
                for request in pending.drain(..) {
                    delivered |= request.reply(&result, false);
                }
                // The app also needs a busy event for a signal or disconnect when a socket caller gets a reply.
                if (!busy || requested_by_signal || source_just_removed || !delivered)
                    && (!waiting_for_private_client || source_removed)
                    && !(busy && (orphaned || scheduled_source_retry))
                {
                    output.eject_failed(error, public_detached);
                }
            }
            // Keep the control socket responsive while a private image client delays normal eject.
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::{split_credentials, split_protected_credentials};

    #[test]
    fn protected_credentials_keep_two_exact_passwords_and_pims() {
        let mut frame = Vec::new();
        for field in [3_u32, 7, 2] {
            frame.extend_from_slice(&field.to_be_bytes());
        }
        frame.extend_from_slice(b"a\n\rb\n");
        assert_eq!(
            split_protected_credentials(&frame).unwrap(),
            (3, 7, &b"a\n"[..], &b"\rb\n"[..])
        );
        assert!(split_protected_credentials(&frame[..11]).is_err());
        assert!(split_protected_credentials(&frame[..13]).is_err());
    }

    #[test]
    fn preserves_whitespace_and_keyfile_only_passwords() {
        assert_eq!(
            split_credentials(b"13\n  pass \r\n", true, false).unwrap(),
            (Some(13), &b"  pass "[..])
        );
        assert_eq!(
            split_credentials(b"13\n  pass \r\n", true, true).unwrap(),
            (Some(13), &b"  pass \r\n"[..])
        );
        assert_eq!(
            split_credentials(b"", false, false).unwrap(),
            (None, &b""[..])
        );
        assert!(split_credentials(b"broken\npass", true, false).is_err());
    }
}
