use super::{TextCli, invalid, prompt_password, yes_no};
use crabcrypt::headers::{self, BackupDestination, Credentials, Target};
use crabcrypt::{MAX_PIM, NoMatchingHeader, Prf};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(super) fn run(cli: TextCli) -> io::Result<()> {
    cli.run_with_token(|mut cli| {
        if cli.stdin {
            // VeraCrypt consumes the global stdin password before these commands ask for their own.
            io::stdin().lock().skip_until(b'\n')?;
        }
        let source = match cli.source.take() {
            Some(path) => path,
            None => path_input("Enter volume path: ")?,
        }
        .canonicalize()?;
        if cli.backup_headers {
            backup(&source, &cli)
        } else {
            restore(&source, &cli)
        }
    })
}

struct Entered {
    password: Zeroizing<String>,
    pim: u32,
    keyfiles: Vec<PathBuf>,
}

impl Entered {
    fn credentials(&self, prf: Option<Prf>) -> Credentials<'_> {
        Credentials {
            password: self.password.as_bytes(),
            pim: self.pim,
            prf,
            keyfiles: &self.keyfiles,
        }
    }
}

fn path_input(prompt: &str) -> io::Result<PathBuf> {
    let line = prompt_password(prompt, true)?;
    if line.is_empty() {
        return Err(invalid("No path was supplied."));
    }
    Ok(PathBuf::from(line.as_str()))
}

fn ask_credentials(cli: &TextCli, password_prompt: &str, pim_prompt: &str) -> io::Result<Entered> {
    let password = prompt_password(password_prompt, cli.display_password)?;
    if password.len()
        > if cli.legacy_password_maxlength {
            64
        } else {
            128
        }
    {
        return Err(invalid("The password exceeds the selected maximum length."));
    }
    let pim = loop {
        let entered = prompt_password(pim_prompt, cli.display_password)?;
        if entered.is_empty() {
            break 0;
        }
        if let Ok(value) = entered.parse::<u32>() {
            if value <= MAX_PIM {
                break value;
            }
            eprintln!("PIM must be at most {MAX_PIM}.");
        }
    };
    let mut keyfiles = Vec::new();
    loop {
        let prompt = if keyfiles.is_empty() {
            "Enter keyfile [none]: "
        } else {
            "Enter keyfile [finish]: "
        };
        let path = prompt_password(prompt, true)?;
        if path.is_empty() {
            break;
        }
        keyfiles.push(PathBuf::from(path.as_str()));
    }
    Ok(Entered {
        password,
        pim,
        keyfiles,
    })
}

fn authenticated<T>(
    cli: &TextCli,
    password_prompt: &str,
    pim_prompt: &str,
    mut feedback: impl Write,
    mut action: impl FnMut(&Credentials<'_>) -> io::Result<T>,
) -> io::Result<(Entered, T)> {
    loop {
        let input = ask_credentials(cli, password_prompt, pim_prompt)?;
        if input.password.is_empty() && input.keyfiles.is_empty() {
            writeln!(feedback, "Enter a password or at least one keyfile.")?;
            continue;
        }
        match action(&input.credentials(cli.hash)) {
            Ok(value) => return Ok((input, value)),
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<NoMatchingHeader>()) =>
            {
                writeln!(feedback, "Incorrect password, PIM or keyfiles.")?;
            }
            Err(error) => return Err(error),
        }
    }
}

fn warn_if_identical(identical: bool) {
    if identical {
        eprintln!(
            "Warning: This volume uses identical XTS master keys. Create a new volume and move the data to it."
        );
    }
}

fn backup(source: &Path, cli: &TextCli) -> io::Result<()> {
    let target = Target::select(source)?;
    println!(
        "Enter the normal or outer volume credentials first. You can include a hidden header using its separate credentials."
    );
    let mut vulnerable = false;
    let mut verify = |hidden, password_prompt, pim_prompt| {
        let (entered, status) = authenticated(
            cli,
            password_prompt,
            pim_prompt,
            io::stdout(),
            |credentials| headers::check_backup_credentials(target, hidden, credentials),
        )?;
        if status.used_embedded {
            println!("The primary header could not be opened. Using the embedded backup.");
        }
        warn_if_identical(status.identical_xts_keys);
        vulnerable |= status.identical_xts_keys;
        Ok::<_, io::Error>(entered)
    };
    let normal = verify(
        false,
        "Enter password for the normal/outer volume: ",
        "Enter PIM for the normal/outer volume: ",
    )?;
    let hidden = if yes_no("Does the volume contain a hidden volume?", false)? {
        Some(verify(
            true,
            "Enter password for the hidden volume: ",
            "Enter PIM for the hidden volume: ",
        )?)
    } else {
        None
    };
    if !yes_no(
        &format!("Create a volume header backup for {}?", source.display()),
        true,
    )? {
        return Ok(());
    }
    let filename = path_input("Enter filename: ")?;
    let destination = BackupDestination::replacing(&filename)?;
    headers::backup_to(
        target,
        destination,
        &normal.credentials(cli.hash),
        hidden
            .as_ref()
            .map(|input| input.credentials(cli.hash))
            .as_ref(),
        cli.entropy()?,
    )?;
    println!(
        "Volume header backup has been successfully created. Keep the credentials used for this backup."
    );
    warn_if_identical(vulnerable);
    Ok(())
}

fn restore(source: &Path, cli: &TextCli) -> io::Result<()> {
    let target = Target::select(source)?;
    println!(
        "Choose the backup to restore.\n1) Use the backup embedded in the volume\n2) Use an external backup file"
    );
    let external = loop {
        match prompt_password("Select: ", true)?.as_str() {
            "1" => break None,
            "2" => {
                println!(
                    "Restoring a header also restores the password, PIM and keyfiles used when the backup was created."
                );
                if !yes_no(
                    &format!("Restore the volume header of {}?", source.display()),
                    true,
                )? {
                    return Ok(());
                }
                let path = path_input("Enter filename: ")?;
                break Some(headers::ExternalBackup::open(&path)?);
            }
            _ => continue,
        }
    };
    let (password, pim) = if external.is_some() {
        ("Enter password for the header backup: ", "Enter PIM: ")
    } else {
        ("Enter password: ", "Enter new PIM: ")
    };
    let feedback: Box<dyn Write> = if external.is_some() {
        Box::new(io::stderr())
    } else {
        Box::new(io::stdout())
    };
    let (_, vulnerable) = authenticated(cli, password, pim, feedback, |credentials| {
        headers::restore_collecting_entropy(target, external.as_ref(), credentials, || {
            cli.entropy()
        })
    })?;
    println!("The volume header has been successfully restored.");
    warn_if_identical(vulnerable);
    Ok(())
}
