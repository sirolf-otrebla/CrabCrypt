use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::{Args, Subcommand};
use crabcrypt::keyfile_generator::KeyfileDestination;
use crabcrypt::tokens::{self, TokenPath};
use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// Foundation converts Process arguments to their filesystem representation,
/// decomposing Unicode labels. The app encodes its non-secret native arguments
/// as one ASCII string. Volume credentials and token PINs still travel on stdin.
pub(super) fn native_args() -> io::Result<Option<Vec<OsString>>> {
    let mut args = std::env::args_os();
    let program = args.next().unwrap_or_default();
    if args.next().as_deref() != Some(OsStr::new("--app-argv-base64")) {
        return Ok(None);
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid native application arguments",
        )
    };
    let payload = args.next().ok_or_else(invalid)?;
    if args.next().is_some() {
        return Err(invalid());
    }
    let bytes = STANDARD
        .decode(payload.as_encoded_bytes())
        .map_err(|_| invalid())?;
    let values: Vec<String> = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if values.iter().any(|arg| arg.contains('\0')) {
        return Err(invalid());
    }
    Ok(Some(
        std::iter::once(program)
            .chain(values.into_iter().map(OsString::from))
            .collect(),
    ))
}

#[derive(Args, Default)]
pub(super) struct TokenOptions {
    /// Absolute path to the selected PKCS#11 provider library.
    #[arg(long, global = true, value_name = "MODULE")]
    pub(super) token_lib: Option<PathBuf>,
    /// Check the selected token's serial before authentication.
    #[arg(long, global = true)]
    pub(super) token_serial: Option<String>,
    /// Check an expected serial for a slot, for example 3=SERIAL. May be repeated.
    #[arg(long, global = true, value_name = "SLOT=SERIAL", value_parser = parse_slot_serial)]
    pub(super) token_expected_serial: Vec<(u64, String)>,
    /// Read one token PIN line from stdin, before volume credentials.
    #[arg(long, global = true)]
    pub(super) token_pin_stdin: bool,
    /// Read PINs for multiple slots from a length-prefixed binary frame on stdin.
    #[arg(long, global = true)]
    pub(super) token_pins_stdin: bool,
    // A text-mode mount passes its reusable PIN to the detached worker on stdin.
    #[arg(long, global = true, hide = true)]
    pub(super) text_pin_framed: bool,
    #[arg(skip)]
    pub(super) text_pin: Option<Zeroizing<Vec<u8>>>,
    #[arg(long, global = true, hide = true)]
    pub(super) token_no_prompt: bool,
}

pub(super) type TextPinPrompt = Box<dyn FnMut(u64, &str, bool) -> io::Result<Zeroizing<Vec<u8>>>>;

#[cfg(target_os = "macos")]
#[derive(serde::Deserialize)]
pub(super) struct MountPinRequest {
    pub slot: u64,
    pub label: String,
    pub retry: bool,
}

#[cfg(target_os = "macos")]
impl MountPinRequest {
    pub(super) fn worker_prompt() -> io::Result<TextPinPrompt> {
        let mut channel = MountTokenChannel::from_worker_output()?;
        Ok(Box::new(move |slot, label, retry| {
            channel.send_request(serde_json::json!({
                "event": "token_pin", "slot": slot, "label": label, "retry": retry,
            }))?;
            read_framed_pin(&mut channel.stream)
        }))
    }
}

#[cfg(target_os = "macos")]
#[derive(serde::Deserialize)]
pub(super) struct MountKeyfileRequest {
    keyfile: String,
}

#[cfg(target_os = "macos")]
impl MountKeyfileRequest {
    pub(super) fn read_keyfile(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        tokens::TokenKeyfileChannel::read_mount_keyfile(&self.keyfile.parse()?)
    }
}

#[cfg(target_os = "macos")]
#[derive(serde::Deserialize)]
struct SelectedMountKeyfile {
    keyfile: String,
    serial: Option<String>,
}

#[cfg(target_os = "macos")]
impl SelectedMountKeyfile {
    fn read_keyfile(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        tokens::TokenKeyfileChannel::read_selected_mount_keyfile(
            &self.keyfile.parse()?,
            self.serial.as_deref(),
        )
    }
}

#[cfg(target_os = "macos")]
pub(super) struct MountTokenChannel {
    stream: fs::File,
}

#[cfg(target_os = "macos")]
impl MountTokenChannel {
    pub(super) fn from_worker_output() -> io::Result<Self> {
        use std::os::fd::AsFd;
        let output = io::stdout();
        if rustix::net::sockopt::socket_type(&output) != Ok(rustix::net::SocketType::STREAM) {
            return Err(io::Error::other(
                "Mount token requests require a private stream.",
            ));
        }
        Ok(Self {
            stream: fs::File::from(output.as_fd().try_clone_to_owned()?),
        })
    }

    fn send_request(&mut self, request: serde_json::Value) -> io::Result<()> {
        serde_json::to_writer(&mut self.stream, &request)?;
        self.stream.write_all(b"\n")
    }

    pub(super) fn request_keyfile(&mut self, path: &TokenPath) -> io::Result<Zeroizing<Vec<u8>>> {
        self.send_request(
            serde_json::json!({"event": "token_keyfile", "keyfile": path.to_string()}),
        )?;
        read_secret_frame(&mut self.stream, "Incomplete token keyfile frame")
    }

    pub(super) fn write_secret(mut stream: impl Write, secret: &[u8]) -> io::Result<()> {
        let length = u32::try_from(secret.len()).map_err(io::Error::other)?;
        stream.write_all(&length.to_be_bytes())?;
        stream.write_all(secret)
    }

    fn serve_mount_session(&mut self) -> io::Result<()> {
        use io::BufRead;
        // Each request completes before the client sends another. PIN frames
        // arrive only in response to a PIN event, on the same socket.
        let reader = io::BufReader::new(self.stream.try_clone()?);
        for line in reader.lines() {
            let request: SelectedMountKeyfile = serde_json::from_str(&line?)?;
            match request.read_keyfile() {
                Ok(keyfile) => {
                    self.send_request(serde_json::json!({"event": "token_keyfile"}))?;
                    Self::write_secret(&mut self.stream, &keyfile)?;
                }
                Err(error) => {
                    self.send_request(
                        serde_json::json!({"event": "error", "detail": error.to_string()}),
                    )?;
                }
            }
        }
        Ok(())
    }
}

impl TokenOptions {
    pub(super) fn read_pin(&mut self) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if self.text_pin_framed {
            return read_framed_pin(&mut credential_input()?).map(Some);
        }
        if self.text_pin.is_some() {
            return Ok(self.text_pin.take());
        }
        if !self.token_pin_stdin {
            return Ok(None);
        }
        let mut input = credential_input()?;
        let mut byte = Zeroizing::new([0; 1]);
        let mut line = Zeroizing::new(Vec::new());
        loop {
            if input.read(&mut byte[..])? == 0 {
                if line.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Expected a token PIN on stdin",
                    ));
                }
                break;
            }
            if byte[0] == b'\n' {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                break;
            }
            // Wipe each old allocation when growing the secret buffer.
            if line.len() == line.capacity() {
                let mut next =
                    Zeroizing::new(Vec::with_capacity((line.len() + 1).next_power_of_two()));
                next.extend_from_slice(&line);
                line = next;
            }
            line.push(byte[0]);
        }
        Ok(Some(line))
    }

    pub(super) fn read_slot_pins(&self) -> io::Result<HashMap<u64, Zeroizing<Vec<u8>>>> {
        if self.token_pins_stdin {
            read_slot_pins(credential_input()?)
        } else {
            Ok(HashMap::new())
        }
    }

    pub(super) fn validate(&self) -> io::Result<()> {
        let pin_sources = [
            self.token_pin_stdin,
            self.token_pins_stdin,
            self.text_pin_framed,
            self.text_pin.is_some(),
        ]
        .into_iter()
        .filter(|selected| *selected)
        .count();
        if self.token_lib.is_none()
            && (pin_sources != 0
                || self.token_serial.is_some()
                || !self.token_expected_serial.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Token options require --token-lib",
            ));
        }
        if pin_sources > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Choose one token PIN input method",
            ));
        }
        Ok(())
    }

    pub(super) fn run<T>(self, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        self.run_with_pin_prompt(None, operation)
    }

    pub(super) fn run_with_pin_prompt<T>(
        mut self,
        mut text_prompt: Option<TextPinPrompt>,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.validate()?;
        let Some(module) = self.token_lib.take() else {
            return operation();
        };
        let use_text_pin = self.text_pin.is_some() || self.text_pin_framed;
        let mut provided = self.read_pin()?;
        let mut text_pin = if use_text_pin { provided.take() } else { None };
        let mut slot_pins = self.read_slot_pins()?;
        tokens::with_pin_handler(
            &module,
            tokens::TokenSelection {
                serial: self.token_serial,
                slot_serials: self.token_expected_serial.into_iter().collect(),
            },
            move |slot, label, rejected| {
                let retry = rejected.is_some();
                if let Some(error) = rejected {
                    if text_prompt.is_none() || self.token_pin_stdin || self.token_pins_stdin {
                        return Err(error);
                    }
                    if self.token_no_prompt {
                        eprintln!("Error: Password for security token is incorrect.");
                    }
                    text_pin.take();
                }
                if self.token_pins_stdin {
                    slot_pins.remove(&slot).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("A PIN is required for token slot {slot}"),
                        )
                    })
                } else if let Some(pin) = &text_pin {
                    Ok(pin.clone())
                } else if self.token_pin_stdin {
                    provided.take().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "A second token requires its own PIN. Use interactive PIN entry for multiple tokens."))
                } else if self.token_no_prompt && text_prompt.is_some() {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "A required argument is missing.",
                    ))
                } else if self.token_no_prompt {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "This token requires a PIN. Supply --token-pin-stdin.",
                    ))
                } else if let Some(prompt) = &mut text_prompt {
                    prompt(slot, label, retry)
                } else {
                    rpassword::prompt_password(format!("PIN for token {label}: "))
                        .map(|s| Zeroizing::new(s.into_bytes()))
                }
            },
            operation,
        )
    }
}

// std::io::Stdin keeps a process-wide read-ahead buffer. Token credentials
// precede every other stdin field; read exactly that prefix directly.
pub(super) fn credential_input() -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        Ok(fs::File::from(io::stdin().as_fd().try_clone_to_owned()?))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        Ok(fs::File::from(
            io::stdin().as_handle().try_clone_to_owned()?,
        ))
    }
}

fn parse_slot_serial(value: &str) -> Result<(u64, String), String> {
    let (slot, serial) = value.split_once('=').ok_or("Use SLOT=SERIAL")?;
    let slot = slot.parse().map_err(|_| "Use a numeric token slot")?;
    Ok((slot, serial.to_owned()))
}

fn number<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut buf = [0; N];
    input.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_framed_pin(input: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    read_secret_frame(input, "Incomplete token PIN frame")
}

fn read_secret_frame(
    input: &mut impl Read,
    incomplete: &'static str,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let len = u32::from_be_bytes(number(input)?);
    let mut secret = Zeroizing::new(Vec::new());
    secret
        .try_reserve_exact(len as usize)
        .map_err(io::Error::other)?;
    input.take(u64::from(len)).read_to_end(&mut secret)?;
    if secret.len() != len as usize {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, incomplete));
    }
    Ok(secret)
}

fn read_slot_pins(mut input: impl Read) -> io::Result<HashMap<u64, Zeroizing<Vec<u8>>>> {
    let mut pins = HashMap::new();
    for _ in 0..u32::from_be_bytes(number(&mut input)?) {
        let slot = u64::from_be_bytes(number(&mut input)?);
        let pin = read_framed_pin(&mut input)?;
        if pins.insert(slot, pin).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Duplicate slot in token PIN frame",
            ));
        }
    }
    Ok(pins)
}

#[derive(Args)]
pub(super) struct TokenCommand {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    #[cfg(target_os = "macos")]
    #[command(hide = true)]
    MountSession,
    /// List read-only EMV card keyfiles.
    #[cfg(target_os = "macos")]
    EmvList {
        #[arg(long)]
        json: bool,
    },
    /// Save a read-only EMV card keyfile to a new, private file.
    #[cfg(target_os = "macos")]
    EmvExport {
        keyfile: crabcrypt::emv::CardPath,
        destination: PathBuf,
    },
    /// Show initialized tokens and their numeric slots.
    Slots {
        #[arg(long)]
        json: bool,
    },
    /// List VeraCrypt keyfile paths on a token, or on every initialized token.
    List {
        slot: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Copy a local keyfile into a token as a private persistent data object.
    Import {
        #[arg(long)]
        json: bool,
        slot: u64,
        file: PathBuf,
        /// Token object label. Defaults to the source file's name.
        #[arg(long)]
        name: Option<String>,
        /// Confirm creation of the token object.
        #[arg(long, required = true)]
        yes: bool,
    },
    /// Save the token keyfile to a new, private file.
    Export {
        keyfile: TokenPath,
        destination: PathBuf,
    },
    /// Permanently remove a token keyfile.
    Delete {
        keyfile: TokenPath,
        /// Confirm deletion of the token object.
        #[arg(long, required = true)]
        yes: bool,
    },
}

impl TokenCommand {
    #[cfg(target_os = "macos")]
    pub(super) fn is_mount_session(&self) -> bool {
        matches!(self.action, Action::MountSession)
    }

    pub(super) fn run(self) -> io::Result<()> {
        match self.action {
            #[cfg(target_os = "macos")]
            Action::MountSession => {
                MountTokenChannel::from_worker_output()?.serve_mount_session()?
            }
            #[cfg(target_os = "macos")]
            Action::EmvList { json } => {
                let keys = crabcrypt::emv::list()?;
                if json {
                    let rows = keys.into_iter().map(|(path, label)| {
                        serde_json::json!({"uri": path.to_string(), "label": label})
                    }).collect::<Vec<_>>();
                    println!("{}", serde_json::json!(rows));
                } else {
                    for (path, _) in keys {
                        println!("{path}");
                    }
                }
            }
            #[cfg(target_os = "macos")]
            Action::EmvExport {
                keyfile,
                destination,
            } => {
                export_keyfile(&destination, &crabcrypt::emv::read(keyfile)?)?;
            }
            Action::Slots { json } => {
                let slots = tokens::slots()?;
                if json {
                    let slots = slots.into_iter().map(|s| serde_json::json!({"slot": s.slot, "label": s.label, "serial": s.serial, "login_required": s.login_required, "protected_authentication_path": s.protected_authentication_path})).collect::<Vec<_>>();
                    println!("{}", serde_json::json!(slots));
                } else {
                    for slot in slots {
                        println!("{}\t{}", slot.slot, slot.label);
                    }
                }
            }
            Action::List { slot, json } => {
                let slots = match slot {
                    Some(slot) => vec![slot],
                    None => tokens::slots()?.into_iter().map(|s| s.slot).collect(),
                };
                let mut keys = Vec::new();
                for slot in slots {
                    keys.extend(tokens::list(slot)?.into_iter().map(|k| k.to_string()));
                }
                if json {
                    println!("{}", serde_json::json!(keys));
                } else {
                    for key in keys {
                        println!("{key}");
                    }
                }
            }
            Action::Import {
                json,
                slot,
                file,
                name,
                yes: _,
            } => {
                let name = name
                    .or_else(|| file.file_name()?.to_str().map(str::to_owned))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Set --name to a UTF-8 token keyfile label",
                        )
                    })?;
                let key = TokenPath::new(slot, name)?;
                let contents = Zeroizing::new(fs::read(file)?);
                tokens::import(&key, contents)?;
                if json {
                    println!("{}", serde_json::json!(key.to_string()));
                } else {
                    println!("{key}");
                }
            }
            Action::Export {
                keyfile,
                destination,
            } => {
                export_keyfile(&destination, &tokens::read(&keyfile)?)?;
            }
            Action::Delete { keyfile, yes: _ } => tokens::delete(&keyfile)?,
        }
        Ok(())
    }
}

fn export_keyfile(destination: &Path, contents: &[u8]) -> io::Result<()> {
    KeyfileDestination::new(destination).write_keyfile(|mut file| {
        file.write_all(contents)?;
        file.sync_all()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    impl MountTokenChannel {
        fn verify_keyfile_frame() {
            use std::{
                io::{BufRead, BufReader},
                os::{fd::OwnedFd, unix::net::UnixStream},
            };

            let (mut parent, worker) = UnixStream::pair().unwrap();
            let uri = "token://slot/5/file/cafe\u{301}/fixture";
            let bytes = b"fixture keyfile\x00\n\xff";
            std::thread::scope(|scope| {
                let reader = scope.spawn(move || {
                    let mut channel = Self {
                        stream: fs::File::from(OwnedFd::from(worker)),
                    };
                    let path: TokenPath = uri.parse().unwrap();
                    let result = tokens::TokenKeyfileChannel::read_keyfiles_through(
                        move |path| channel.request_keyfile(path),
                        || tokens::read(&path),
                    )
                    .unwrap();
                    assert!(tokens::read(&path).is_err());
                    result
                });
                let mut event = String::new();
                BufReader::new(&parent).read_line(&mut event).unwrap();
                let event: serde_json::Value = serde_json::from_str(&event).unwrap();
                assert_eq!(
                    event,
                    serde_json::json!({"event": "token_keyfile", "keyfile": uri})
                );
                Self::write_secret(&mut parent, bytes).unwrap();
                assert_eq!(reader.join().unwrap().as_slice(), bytes);
            });
        }
    }

    #[test]
    fn private_slot_frames_preserve_pin_bytes_and_remaining_credentials() {
        let mut frame = Vec::from(2u32.to_be_bytes());
        for (slot, pin) in [(5u64, &b"a\n\xff"[..]), (7, b"second")] {
            frame.extend(slot.to_be_bytes());
            frame.extend((pin.len() as u32).to_be_bytes());
            frame.extend(pin);
        }
        let mut truncated = &frame[..frame.len() - 1];
        assert_eq!(
            read_slot_pins(&mut truncated).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        frame.extend(b"volume password");
        let mut input = frame.as_slice();
        let pins = read_slot_pins(&mut input).unwrap();
        assert_eq!(pins[&5].as_slice(), b"a\n\xff");
        assert_eq!(pins[&7].as_slice(), b"second");
        assert_eq!(input, b"volume password");
        #[cfg(target_os = "macos")]
        MountTokenChannel::verify_keyfile_frame();
    }
}
