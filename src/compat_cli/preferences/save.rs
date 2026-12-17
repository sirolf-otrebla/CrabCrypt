use super::{TextCli, optional_xml, read_values};
use quick_xml::{Reader, events::Event};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

// Keep the reference write order, including its repeated BackgroundTaskEnabled entry.
const FIELDS: &[(&str, &str)] = &[
    ("BackgroundTaskEnabled", "1"),
    ("BackgroundTaskMenuDismountItemsEnabled", "1"),
    ("BackgroundTaskMenuMountItemsEnabled", "1"),
    ("BackgroundTaskMenuOpenItemsEnabled", "1"),
    ("BeepAfterHotkeyMountDismount", "0"),
    ("CachePasswords", "0"),
    ("CloseBackgroundTaskOnNoVolumes", "1"),
    ("CloseExplorerWindowsOnDismount", "1"),
    ("CloseSecurityTokenSessionsAfterMount", "0"),
    ("EMVSupportEnabled", "0"),
    ("DisableKernelEncryptionModeWarning", "0"),
    #[cfg(target_os = "macos")]
    ("DisableScreenProtection", "0"),
    ("DismountOnInactivity", "0"),
    ("DismountOnLogOff", "1"),
    ("DismountOnPowerSaving", "0"),
    ("DismountOnScreenSaver", "0"),
    ("DisplayMessageAfterHotkeyDismount", "0"),
    ("BackgroundTaskEnabled", "1"),
    ("FilesystemOptions", ""),
    ("ForceAutoDismount", "1"),
    ("Language", "system"),
    ("LastSelectedSlotNumber", "0"),
    ("MaxVolumeIdleTime", "60"),
    ("MountDevicesOnLogon", "0"),
    ("MountFavoritesOnLogon", "0"),
    ("MountVolumesReadOnly", "0"),
    #[cfg(target_os = "linux")]
    ("MountNtfsWithKernelDriver", "0"),
    ("MountVolumesRemovable", "0"),
    ("NoHardwareCrypto", "0"),
    ("NoKernelCrypto", "0"),
    ("OpenExplorerWindowAfterMount", "0"),
    ("PreserveTimestamps", "1"),
    ("SaveHistory", "0"),
    ("SecurityTokenLibrary", ""),
    ("StartOnLogon", "0"),
    ("UseKeyfiles", "0"),
    ("WipeCacheOnAutoDismount", "1"),
    ("WipeCacheOnClose", "0"),
    ("DefaultPRF", "autodetection"),
];

pub(super) fn run(cli: &TextCli, directory: &Path) -> io::Result<()> {
    validate_options(cli)?;
    let config = directory.join("Configuration.xml");
    let keyfiles = directory.join("Default Keyfiles.xml");
    let (mut values, paths) = if cli.load_preferences {
        let values = read_values(&optional_xml(&config)?, |s| Ok(decode(s))).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", config.display()),
            )
        })?;
        (values, read_paths(&optional_xml(&keyfiles)?)?)
    } else {
        (BTreeMap::new(), Vec::new())
    };
    #[cfg(target_os = "linux")]
    if let Some(legacy) = values.remove("MountNtfsWithNtfs3") {
        values
            .entry("MountNtfsWithKernelDriver".into())
            .or_insert(legacy);
    }
    if cli.explore {
        values.insert("OpenExplorerWindowAfterMount".into(), "1".into());
    }
    if let Some(path) = &cli.token.token_lib {
        let path = path.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "The token library path must be UTF-8 to save it in VeraCrypt preferences.",
            )
        })?;
        values.insert("SecurityTokenLibrary".into(), path.into());
    }
    let mut contents = document("configuration");
    for &(key, default) in FIELDS {
        let value = match values.get(key) {
            Some(value) => normalized(key, value)?,
            None => default.to_owned(),
        };
        write_entry(&mut contents, key, &value);
    }
    for (key, value) in &values {
        if !FIELDS.iter().any(|(name, _)| name == key) {
            write_entry(&mut contents, key, value);
        }
    }
    contents.push_str("\t</configuration>\n</VeraCrypt>\n");
    if let Some(module) = values.get("SecurityTokenLibrary").filter(|s| !s.is_empty()) {
        if let Err(error) = crabcrypt::tokens::initialize_module(Path::new(module)) {
            if cli.non_interactive {
                return Err(error);
            }
            eprintln!("Error: {error}");
        }
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if cli.stdin {
        super::super::unix::check_unused_password(cli.legacy_password_maxlength)?;
    }
    if !directory.is_dir() {
        match fs::DirBuilder::new().mode(0o700).create(directory) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && directory.is_dir() => {}
            result => result?,
        }
    }
    replace(&config, &contents)?;
    if paths.is_empty() {
        if keyfiles.is_file() {
            fs::remove_file(&keyfiles)?;
        }
    } else {
        let mut contents = document("defaultkeyfiles");
        for key in paths {
            if key.is_empty() {
                contents.push_str("\t\t<keyfile/>\n");
            } else {
                contents.push_str(&format!("\t\t<keyfile>{}</keyfile>\n", encode(&key)));
            }
        }
        contents.push_str("\t</defaultkeyfiles>\n</VeraCrypt>\n");
        replace(&keyfiles, &contents)?;
    }
    Ok(())
}

fn validate_options(cli: &TextCli) -> io::Result<()> {
    use super::super::invalid;
    if cli.volume_type.as_ref().is_some_and(|kind| {
        !kind.eq_ignore_ascii_case("normal") && !kind.eq_ignore_ascii_case("hidden")
    }) {
        return Err(invalid("Choose a normal or hidden volume."));
    }
    if cli.no_hardware_crypto {
        return Err(invalid(
            "--no-hardware-crypto is not a VeraCrypt preference-saving option.",
        ));
    }
    if cli.legacy_password_maxlength {
        for input in [
            &cli.password,
            &cli.protection_password,
            &cli.new_password,
            &cli.token_pin,
        ]
        .into_iter()
        .flatten()
        {
            if input.len() > 64 {
                return Err(invalid("The password exceeds 64 UTF-8 bytes."));
            }
        }
    }
    if let Some(options) = &cli.mount_options {
        #[cfg(target_os = "macos")]
        let options = super::super::mount_options::MountOptions::split_options(options);
        #[cfg(not(target_os = "macos"))]
        let options = options.split(',').filter(|value| !value.is_empty());
        for value in options {
            if value == "system"
                && [cli.pim, cli.protection_pim, cli.new_pim]
                    .into_iter()
                    .flatten()
                    .any(|pim| pim > u16::MAX.into())
            {
                return Err(invalid("System encryption PIM must be 0 through 65535."));
            }
            if !matches!(
                value,
                "headerbak" | "nokernelcrypto" | "readonly" | "ro" | "system" | "timestamp" | "ts"
            ) && !(cfg!(target_os = "linux") && matches!(value, "kernelntfs" | "kernel-ntfs"))
            {
                return Err(invalid("Unknown --mount-options value."));
            }
        }
    }
    if let Some(fs) = &cli.filesystem {
        let fs = fs.to_ascii_lowercase();
        let supported = match fs.as_str() {
            "none" | "fat" | "exfat" | "btrfs" => true,
            "hfs" | "hfs+" | "macosext" | "apfs" => cfg!(target_os = "macos"),
            "ext2" | "ext3" | "ext4" | "ntfs" | "kernel-ntfs" | "ntfs-kernel" | "ntfs3" => {
                cfg!(target_os = "linux")
            }
            _ => false,
        };
        if !supported {
            return Err(invalid("Unknown --filesystem value."));
        }
    }
    Ok(())
}

fn normalized(key: &str, value: &str) -> io::Result<String> {
    Ok(match key {
        "Language" | "SecurityTokenLibrary" | "FilesystemOptions" => value.to_owned(),
        "LastSelectedSlotNumber" => numeric(value, u64::MAX)?.to_string(),
        "MaxVolumeIdleTime" => (numeric(value, u32::MAX.into())? as i32).to_string(),
        "DefaultPRF" => match value {
            "HMAC-SHA-512" | "HMAC-SHA-256" | "HMAC-BLAKE2s-256" | "HMAC-Whirlpool"
            | "HMAC-Streebog" => value,
            "Argon2" | "Argon2id" => "Argon2",
            _ => "autodetection",
        }
        .to_owned(),
        // Do not turn an ambiguous hand-edited value into a saved opt-in.
        "CachePasswords" => u8::from(value == "1").to_string(),
        _ => u8::from(value != "0").to_string(),
    })
}

fn numeric(input: &str, max: u64) -> io::Result<u64> {
    if input.is_empty() {
        return Ok(0);
    }
    let input = input.trim_start();
    let digits = input.strip_prefix(['-', '+']).unwrap_or(input);
    let count = digits.bytes().take_while(u8::is_ascii_digit).count();
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid numeric value in VeraCrypt preferences.",
        )
    };
    let magnitude: u64 = digits[..count].parse().map_err(|_| invalid())?;
    if magnitude > max {
        return Err(invalid());
    }
    let result = if input.starts_with('-') {
        magnitude.wrapping_neg() & max
    } else {
        magnitude
    };
    if result == max {
        return Err(invalid());
    }
    Ok(result)
}

fn document(root: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<VeraCrypt>\n\t<{root}>\n")
}

fn write_entry(document: &mut String, key: &str, value: &str) {
    if !value.is_empty() {
        document.push_str(&format!(
            "\t\t<config key=\"{}\">{}</config>\n",
            encode(key),
            encode(value)
        ));
    }
}

fn decode(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&amp;", "&")
}

fn encode(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub(super) fn read_paths(xml: &str) -> io::Result<Vec<String>> {
    let mut paths = Vec::new();
    let mut reader = Reader::from_str(xml);
    let invalid = |error| io::Error::new(io::ErrorKind::InvalidData, error);
    loop {
        match reader.read_event().map_err(invalid)? {
            Event::Start(tag) if tag.name().0 == "keyfile" => {
                paths.push(decode(&reader.read_text(tag.name()).map_err(invalid)?));
            }
            Event::Empty(tag) if tag.name().0 == "keyfile" => paths.push(String::new()),
            Event::Eof => return Ok(paths),
            _ => {}
        }
    }
}

fn replace(path: &Path, xml: &str) -> io::Result<()> {
    // Follow the user's profile link and keep the permissions of an existing file.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(xml.as_bytes())
}
