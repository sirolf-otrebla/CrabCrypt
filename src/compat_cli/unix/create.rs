use super::{
    TextCli, TextKeyfiles, ask_keyfiles, ask_pim, invalid, password_length, prompt_password,
};
use crate::compat_cli::{TextSize, parse_size, yes_no};
use crate::create_command::SelectedHost;
use crabcrypt::{CipherSuite, Prf};
use std::io;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(super) fn interactive(cli: TextCli) -> io::Result<()> {
    cli.run_with_token(create_volume)
}

fn create_volume(mut cli: TextCli) -> io::Result<()> {
    let kind = match cli.volume_type.as_deref() {
        Some(kind) => kind,
        None => select("Volume type", &["Normal", "Hidden"], 1)?,
    };
    let hidden = kind.eq_ignore_ascii_case("hidden");
    if hidden {
        println!(
            "\nSelect a fully initialized outer container before creating its filesystem. After hidden volume creation, mount the outer volume with hidden protection before formatting it."
        );
    } else if !kind.eq_ignore_ascii_case("normal") {
        return Err(invalid("Choose a normal or hidden volume."));
    }
    let path = volume_path(cli.source.take())?;
    let host = super::select_host(&cli, &path, hidden)?;
    let size = volume_size(cli.size, &path, cli.no_size_check, host.as_ref())?;
    if cli.encryption.is_none() {
        cli.encryption = Some(select_cipher()?);
    }
    let prf = match cli.hash {
        Some(prf) => prf,
        None => select_hash()?,
    };
    cli.hash = Some(prf);
    if cli.filesystem.is_none() {
        let payload = if hidden {
            crabcrypt::hidden_create::hidden_data_size(size)
        } else {
            size - (256 << 10)
        };
        let sector = match &host {
            Some(SelectedHost::Device(device)) => u64::from(device.sector_size()),
            Some(SelectedHost::Hidden(host)) => u64::from(host.sector_size()),
            _ => 512,
        };
        cli.filesystem = Some(select_filesystem(payload, sector)?.to_owned());
    }
    if cli.quick
        && !hidden
        && !yes_no(
            "WARNING: Quick Format leaves unused space unwritten. Use it only on a device with no sensitive data when plausible deniability is unnecessary, or on a device that was fully encrypted.\n\nAre you sure you want to use Quick Format?",
            false,
        )?
    {
        return Err(invalid("Volume creation cancelled."));
    }
    let password = match cli.password.take() {
        Some(password) => password,
        None => creation_password(cli.display_password, cli.legacy_password_maxlength)?,
    };
    password_length(password.as_bytes(), cli.legacy_password_maxlength)?;
    confirm_pim(&mut cli.pim, password.len(), prf, cli.display_password)?;
    ask_keyfiles(&mut cli.keyfiles, "Enter keyfile path")?;
    if password.is_empty() && cli.keyfiles.as_ref().is_none_or(TextKeyfiles::is_empty) {
        return Err(invalid(
            "Password cannot be empty when no keyfile is specified.",
        ));
    }
    cli.password = Some(password);
    super::write_container(cli, path, host, size)
}

fn select_cipher() -> io::Result<CipherSuite> {
    let suites = CipherSuite::available();
    let labels: Vec<_> = suites
        .iter()
        .map(|suite| {
            let name = suite.name();
            name.replace('-', "(") + &")".repeat(name.matches('-').count())
        })
        .collect();
    Ok(suites[select_index("\nEncryption Algorithm", &labels, 1)?])
}

fn select_hash() -> io::Result<Prf> {
    let hashes = Prf::automatic();
    let labels: Vec<_> = hashes.iter().map(|hash| hash.display_name()).collect();
    Ok(hashes[select_index("\nKey derivation function", &labels, 1)?])
}

fn select_index(title: &str, labels: &[impl AsRef<str>], default: usize) -> io::Result<usize> {
    println!("{title}:");
    for (index, label) in labels.iter().enumerate() {
        println!(" {}) {}", index + 1, label.as_ref());
    }
    let prompt = format!("Select [{default}]: ");
    loop {
        let value = prompt_password(&prompt, true)?;
        if value.is_empty() {
            return Ok(default - 1);
        }
        let number = value.trim_start();
        let number = number.strip_prefix('+').unwrap_or(number);
        let digits = number.bytes().take_while(u8::is_ascii_digit).count();
        if let Ok(index) = number[..digits].parse::<usize>()
            && (1..=labels.len()).contains(&index)
        {
            return Ok(index - 1);
        }
    }
}

fn select<'a>(title: &str, labels: &[&'a str], default: usize) -> io::Result<&'a str> {
    Ok(labels[select_index(title, labels, default)?])
}

fn volume_path(path: Option<PathBuf>) -> io::Result<PathBuf> {
    if let Some(path) = path
        && !path.as_os_str().is_empty()
    {
        return Ok(path);
    }
    loop {
        let value = prompt_password("\nEnter volume path: ", true)?;
        if !value.is_empty() {
            return Ok(PathBuf::from(value.as_str()));
        }
    }
}

fn volume_size(
    size: Option<TextSize>,
    path: &Path,
    no_size_check: bool,
    host: Option<&SelectedHost>,
) -> io::Result<u64> {
    if matches!(host, Some(SelectedHost::Device(_)))
        || size.is_some_and(|s| s != TextSize::Bytes(0))
    {
        return super::creation_size(host, size, path, no_size_check);
    }
    let hidden = matches!(host, Some(SelectedHost::Hidden(_)));
    loop {
        let prompt = if hidden {
            "\nEnter hidden volume size (sizeK/size[M]/sizeG/sizeT): "
        } else {
            "\nEnter volume size (sizeK/size[M]/sizeG.sizeT/max): "
        };
        let input = prompt_password(prompt, true)?;
        // A bare number at this prompt is in MiB. --size takes bytes.
        let size = if !input.is_empty() && input.bytes().all(|b| b.is_ascii_digit()) {
            parse_size(&format!("{}MiB", input.as_str()))
        } else {
            parse_size(&input)
        };
        if let Ok(size) = size {
            match super::creation_size(host, Some(size), path, no_size_check) {
                Ok(bytes) => return Ok(bytes),
                Err(e) if hidden && size == TextSize::Maximum => return Err(e),
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => eprintln!("Error: {e}"),
                Err(e) => return Err(e),
            }
        }
    }
}

fn select_filesystem(payload: u64, sector: u64) -> io::Result<&'static str> {
    if (36 * 1024..=(1u64 << 32) * sector).contains(&payload) {
        select(
            "\nFilesystem",
            &["None", "FAT", "Mac OS Extended", "exFAT", "APFS"],
            2,
        )
    } else {
        select(
            "\nFilesystem",
            &["None", "Mac OS Extended", "exFAT", "APFS"],
            2,
        )
    }
}

fn creation_password(display: bool, legacy: bool) -> io::Result<Zeroizing<String>> {
    loop {
        let password = prompt_password("\nEnter password: ", display)?;
        password_length(password.as_bytes(), legacy)?;
        if password.is_empty() {
            return Ok(password);
        }
        if password.len() < 12
            && !yes_no(
                "WARNING: Short passwords are easy to guess. Are you sure you want to use a short password?",
                false,
            )?
        {
            continue;
        }
        let confirmation = prompt_password("\nRe-enter password: ", display)?;
        password_length(confirmation.as_bytes(), legacy)?;
        if password == confirmation {
            return Ok(password);
        }
        println!("Passwords do not match.");
    }
}

fn confirm_pim(pim: &mut Option<u32>, length: usize, prf: Prf, display: bool) -> io::Result<()> {
    let supplied = pim.is_some();
    let default = prf.effective_pim(0);
    loop {
        ask_pim(pim, "\nEnter PIM: ", display)?;
        let value = pim.unwrap_or_default();
        if length == 0 || value == 0 || value >= default {
            return Ok(());
        }
        if length < 20 {
            eprintln!(
                "Error: A password shorter than 20 bytes requires a PIM of at least {default} or the default PIM."
            );
        } else if yes_no(
            "The selected PIM is smaller than the default VeraCrypt value. Do you confirm that you are using a strong password?",
            false,
        )? {
            return Ok(());
        }
        if supplied {
            return Err(invalid("Volume creation cancelled."));
        }
        *pim = None;
    }
}
