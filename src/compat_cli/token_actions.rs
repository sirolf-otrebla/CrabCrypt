use super::{TextCancellation, TextCli, TextKeyfiles, invalid, prompt_password};
use crabcrypt::tokens::{self, TokenPath};
use std::fs::{File, FileTimes, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

fn prompt(message: &str, visible: bool) -> io::Result<Zeroizing<String>> {
    prompt_password(message, visible).map_err(TextCancellation::cancel_on_eof)
}

fn ask_keyfiles() -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    loop {
        let label = if files.is_empty() {
            "Enter keyfile [none]: "
        } else {
            "Enter keyfile [finish]: "
        };
        let path = prompt(label, true)?;
        if path.is_empty() {
            return if files.is_empty() {
                Err(TextCancellation::error())
            } else {
                Ok(files)
            };
        }
        files.push(PathBuf::from(path.as_str()));
    }
}

fn select_slot() -> io::Result<(u64, Option<String>)> {
    let slots = tokens::slots_for_text()?;
    let first = slots.first().ok_or_else(|| invalid("No security token found.\n\nPlease make sure your security token is connected to your computer and the correct device driver for your token is installed."))?;
    if slots.len() == 1 {
        return Ok((first.slot, Some(first.serial.clone())));
    }
    for token in &slots {
        println!("[{}] Slot {}  {}", token.slot, token.slot, token.label);
    }
    let message = format!("Select [{}]: ", first.slot);
    loop {
        let answer = prompt(&message, true)?;
        if answer.is_empty() {
            return Ok((first.slot, Some(first.serial.clone())));
        }
        // VeraCrypt uses the last slot as the selector's upper bound, and
        // accepts an empty answer for the first slot independently of its ID.
        if let Ok(id) = answer.parse::<u32>().map(u64::from)
            && id > 0
            && id <= slots.last().unwrap().slot
        {
            return Ok((
                id,
                slots
                    .iter()
                    .find(|s| s.slot == id)
                    .map(|s| s.serial.clone()),
            ));
        }
    }
}

fn read_keyfile(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut file = File::open(path).map_err(|e| TextCli::error_for_path(path, e))?;
    let metadata = file
        .metadata()
        .map_err(|e| TextCli::error_for_path(path, e))?;
    let insufficient = || invalid(format!("Not enough data available:\n{}", path.display()));
    if metadata.len() == 0 {
        return Err(insufficient());
    }
    let too_large = || invalid(format!("Parameter too large:\n{}", path.display()));
    let size = usize::try_from(metadata.len()).map_err(|_| too_large())?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(size).map_err(|_| too_large())?;
    bytes.resize(size, 0);
    let result = file.read_exact(&mut bytes);
    if metadata.is_file()
        && let Ok(atime) = metadata.accessed()
    {
        let _ = file.set_times(FileTimes::new().set_accessed(atime));
    }
    result.map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => insufficient(),
        _ => TextCli::error_for_path(path, e),
    })?;
    Ok(bytes)
}

fn import(keyfiles: Option<&TextKeyfiles>, non_interactive: bool) -> io::Result<()> {
    let (slot, serial) = select_slot()?;
    let files = if let Some(keys) = keyfiles.filter(|keys| !keys.is_empty()) {
        keys.iter().cloned().collect()
    } else {
        if non_interactive {
            return Err(invalid("A required argument is missing."));
        }
        ask_keyfiles()?
    };
    for file in files {
        let bytes = read_keyfile(&file)?;
        let label = file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| invalid("A token keyfile needs a UTF-8 file name."))?;
        let path = TokenPath::new(slot, label.to_owned())?;
        tokens::import_selected(&path, bytes, serial.as_deref()).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => {
                invalid("A security token keyfile with the same name already exists.")
            }
            _ => e,
        })?;
    }
    Ok(())
}

fn uri(path: &str) -> io::Result<TokenPath> {
    path.parse()
        .map_err(|_| invalid("Security token keyfile path is invalid."))
}

fn lookup_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::NotFound || TextCancellation::matches_error(&error) {
        invalid("Security token keyfile not found.")
    } else {
        error
    }
}

fn export(module_failed_to_initialize: bool) -> io::Result<()> {
    let source = prompt("Enter token keyfile path: ", true)?;
    if source.is_empty() {
        return Err(TextCancellation::error());
    }
    let bytes = if source.starts_with("emv://") {
        #[cfg(target_os = "macos")]
        {
            crabcrypt::emv::read(source.parse()?).map_err(TextCli::format_emv_service_error)?
        }
        #[cfg(not(target_os = "macos"))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Exporting a virtual EMV keyfile requires EMV reader support.",
        ));
    } else {
        let path = uri(&source)?;
        if module_failed_to_initialize {
            return Err(invalid(TextCli::TOKEN_LIBRARY_REQUIRED));
        }
        tokens::read(&path).map_err(lookup_error)?
    };
    let destination = prompt("Enter filename: ", true)?;
    if destination.is_empty() {
        return Err(TextCancellation::error());
    }
    let path = Path::new(destination.as_str());
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| TextCli::error_for_path(path, e))?;
    file.write_all(&bytes)
        .map_err(|e| TextCli::error_for_path(path, e))
}

fn delete() -> io::Result<()> {
    for file in ask_keyfiles()? {
        let path = uri(file
            .to_str()
            .ok_or_else(|| invalid("Security token keyfile path is invalid."))?)?;
        tokens::delete(&path).map_err(lookup_error)?;
    }
    Ok(())
}

fn security_keyfiles() -> io::Result<Vec<TokenPath>> {
    let mut keys = Vec::new();
    let mut unrecognized = false;
    for slot in tokens::slots_for_text()? {
        match tokens::list(slot.slot) {
            Ok(mut paths) => keys.append(&mut paths),
            Err(error) if TextCancellation::matches_error(&error) => continue,
            Err(err) if tokens::is_unrecognized_token(&err) => unrecognized = true,
            Err(err) => return Err(err),
        }
    }
    if keys.is_empty() && unrecognized {
        return Err(invalid("Security token error:\n\nTOKEN NOT RECOGNIZED"));
    }
    Ok(keys)
}

pub(super) fn run(cli: TextCli) -> io::Result<()> {
    let module_configured = cli.token.token_lib.is_some();
    cli.run_with_token(|cli| {
        if cli.import_token_keyfiles {
            import(cli.keyfiles.as_ref(), cli.non_interactive)
        } else if cli.export_token_keyfile {
            let module_failed_to_initialize = cfg!(target_os = "macos")
                && module_configured
                && !cli.check_token_module(tokens::Provider::initialize_selected_module())?;
            export(module_failed_to_initialize)
        } else if cli.delete_token_keyfiles {
            delete()
        } else {
            let has_module = if module_configured && cli.list_token_keyfiles {
                cli.check_token_module(tokens::Provider::initialize_selected_module())?
            } else {
                module_configured
            };
            let mut keys = Vec::new();
            if has_module {
                keys.extend(security_keyfiles()?.into_iter().map(|key| key.to_string()));
            }
            #[cfg(target_os = "macos")]
            if cli.list_token_keyfiles {
                match crabcrypt::emv::list() {
                    Ok(cards) => keys.extend(cards.into_iter().map(|(key, _)| key.to_string())),
                    Err(error)
                        if error.kind() == io::ErrorKind::NotConnected
                            && (!keys.is_empty() || !has_module) =>
                    {
                        ()
                    }
                    Err(error) => return Err(TextCli::format_emv_service_error(error)),
                }
            }
            if keys.is_empty() && cli.list_token_keyfiles && !has_module {
                return Err(invalid(TextCli::TOKEN_LIBRARY_REQUIRED));
            }
            for key in keys {
                println!("{key}");
            }
            Ok(())
        }
    })
}
