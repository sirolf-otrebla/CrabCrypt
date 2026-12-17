#[cfg(target_os = "macos")]
use super::TextKeyfiles;
use super::{TextCli, prf};
use quick_xml::{Reader, escape::unescape, events::Event};
use std::{
    collections::BTreeMap,
    env, fs, io,
    path::{Path, PathBuf},
};
mod save;

pub(super) fn save(cli: &TextCli) -> io::Result<()> {
    save::run(cli, &directory()?)
}

pub(super) fn reference_directory(home: &Path, xdg: Option<&Path>) -> PathBuf {
    if let Some(root) = xdg {
        return root.join("VeraCrypt");
    }
    #[cfg(target_os = "macos")]
    {
        home.join("Library/Application Support/VeraCrypt")
    }
    #[cfg(not(target_os = "macos"))]
    {
        let directory = home.join(".config/VeraCrypt");
        let legacy = home.join(".VeraCrypt");
        if !directory.is_dir() && legacy.is_dir() {
            legacy
        } else {
            directory
        }
    }
}

fn directory() -> io::Result<PathBuf> {
    let home =
        env::home_dir().ok_or_else(|| io::Error::other("Cannot locate the home directory."))?;
    let xdg = env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    Ok(reference_directory(&home, xdg.as_deref()))
}

fn optional_xml(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    }
}

fn configuration(path: &Path) -> io::Result<BTreeMap<String, String>> {
    let xml = optional_xml(path)?;
    let values = read(&xml).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {error}", path.display()),
        )
    })?;
    Ok(values)
}

pub(super) fn apply(cli: &mut TextCli) -> io::Result<()> {
    apply_values(
        cli,
        &configuration(&directory()?.join("Configuration.xml"))?,
    )
}

#[cfg(target_os = "macos")]
pub(super) struct NativeMountProfile {
    directory: PathBuf,
    pub(super) read_only: bool,
    pub(super) update_timestamps: bool,
    pub(super) explore: bool,
    pub(super) cache_password: bool,
    pub(super) no_hardware_crypto: bool,
    pub(super) emv_enabled: bool,
    pub(super) close_token_sessions: bool,
    pub(super) prf: Option<crabcrypt::Prf>,
    pub(super) token_provider: Option<PathBuf>,
    keyfiles: Option<TextKeyfiles>,
}

#[cfg(target_os = "macos")]
impl NativeMountProfile {
    pub(super) fn load_profile(use_default_keyfiles: bool) -> io::Result<Self> {
        Self::read_profile(&directory()?, use_default_keyfiles)
    }

    pub(super) fn read_profile(directory: &Path, use_default_keyfiles: bool) -> io::Result<Self> {
        let values = configuration(&directory.join("Configuration.xml"))?;
        let enabled = |key: &str| values.get(key).is_some_and(|s| s != "0");
        let keyfiles = if !use_default_keyfiles {
            None
        } else if enabled("UseKeyfiles") {
            let xml = optional_xml(&directory.join("Default Keyfiles.xml"))?;
            let mut keyfiles = TextKeyfiles::default();
            for path in save::read_paths(&xml)? {
                keyfiles.append_path(path.into());
            }
            Some(keyfiles)
        } else {
            Some(TextKeyfiles::default())
        };
        Ok(Self {
            directory: directory.to_owned(),
            read_only: enabled("MountVolumesReadOnly"),
            update_timestamps: values.get("PreserveTimestamps").is_some_and(|s| s == "0"),
            explore: enabled("OpenExplorerWindowAfterMount"),
            cache_password: values.get("CachePasswords").is_some_and(|s| s == "1"),
            no_hardware_crypto: enabled("NoHardwareCrypto"),
            emv_enabled: enabled("EMVSupportEnabled"),
            close_token_sessions: enabled("CloseSecurityTokenSessionsAfterMount"),
            prf: values.get("DefaultPRF").and_then(|value| prf(value).ok()),
            token_provider: values
                .get("SecurityTokenLibrary")
                .filter(|path| !path.is_empty())
                .map(PathBuf::from),
            keyfiles,
        })
    }

    pub(super) fn keyfiles(&self) -> Option<&TextKeyfiles> {
        self.keyfiles.as_ref()
    }

    pub(super) fn favorites_file(&self) -> PathBuf {
        self.directory.join("Favorite Volumes.xml")
    }
}

fn apply_values(cli: &mut TextCli, values: &BTreeMap<String, String>) -> io::Result<()> {
    let enabled = |key: &str| values.get(key).is_some_and(|s| s != "0");
    // VeraCrypt writes 1 for an explicit opt-in. A malformed value must not retain credentials.
    cli.cache_passwords = values.get("CachePasswords").is_some_and(|s| s == "1");
    #[cfg(target_os = "macos")]
    {
        cli.close_token_sessions_after_mount = enabled("CloseSecurityTokenSessionsAfterMount");
    }
    cli.no_hardware_crypto |= enabled("NoHardwareCrypto");
    if cli.token.token_lib.is_none() {
        cli.token.token_lib = values
            .get("SecurityTokenLibrary")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
    }
    cli.profile_prf = values.get("DefaultPRF").and_then(|value| prf(value).ok());
    cli.explore |= enabled("OpenExplorerWindowAfterMount");
    for (active, option) in [
        (enabled("MountVolumesReadOnly"), "ro"),
        (
            values.get("PreserveTimestamps").is_some_and(|s| s == "0"),
            "timestamp",
        ),
    ] {
        if active {
            let options = cli.mount_options.get_or_insert_with(String::new);
            if !options.is_empty() {
                options.insert(0, ',');
            }
            options.insert_str(0, option);
        }
    }
    #[cfg(not(target_os = "macos"))]
    let mounting = !cli.auto_mount.is_empty()
        || cli.mount
        || (cli.source.is_some()
            && !cli.unmount
            && !cli.list
            && !cli.volume_properties
            && !cli.change
            && !cli.create
            && !cli.backup_headers
            && !cli.restore_headers
            && !cli.create_keyfile);
    #[cfg(not(target_os = "macos"))]
    if mounting
        && !cli
            .filesystem
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("none"))
    {
        if values
            .get("FilesystemOptions")
            .is_some_and(|s| !s.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "This worker cannot apply the saved FilesystemOptions.",
            ));
        }
        #[cfg(target_os = "linux")]
        if values
            .get("MountNtfsWithKernelDriver")
            .or_else(|| values.get("MountNtfsWithNtfs3"))
            .is_some_and(|s| s != "0")
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "This worker cannot select the saved NTFS kernel driver.",
            ));
        }
    }
    Ok(())
}

fn read(xml: &str) -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
    read_values(xml, |value| Ok(unescape(value)?.into_owned()))
}

fn read_values(
    xml: &str,
    decode: impl Fn(&str) -> Result<String, Box<dyn std::error::Error>>,
) -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
    let mut values = BTreeMap::new();
    let mut reader = Reader::from_str(xml);
    loop {
        let event = reader.read_event()?;
        match &event {
            Event::Start(tag) | Event::Empty(tag) if tag.name().0 == "config" => {
                let mut key = None;
                for attr in tag.attributes() {
                    let attr = attr?;
                    if attr.key.0 == "key" {
                        key = Some(decode(&attr.value)?);
                    }
                }
                let value = if matches!(event, Event::Start(_)) {
                    decode(&reader.read_text(tag.name())?)?
                } else {
                    String::new()
                };
                if let Some(key) = key {
                    values.insert(key, value);
                }
            }
            Event::Eof => return Ok(values),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn cache_requires_the_explicit_saved_value() {
        for value in [
            None,
            Some("0"),
            Some(""),
            Some("false"),
            Some("2"),
            Some("1"),
        ] {
            let mut cli = TextCli::try_parse_from(["crabcrypt", "-t"]).unwrap();
            let mut prefs = BTreeMap::new();
            if let Some(value) = value {
                prefs.insert("CachePasswords".to_owned(), value.to_owned());
            }
            apply_values(&mut cli, &prefs).unwrap();
            assert_eq!(cli.cache_passwords, value == Some("1"));
        }
    }

    #[test]
    fn configuration_values_decode_xml_and_use_the_last_entry() {
        let values = read("<VeraCrypt><configuration><config key=\"CachePasswords\">0</config><config key=\"CachePasswords\">1</config><config key=\"SecurityTokenLibrary\">/tmp/a &amp; b</config></configuration></VeraCrypt>").unwrap();
        assert_eq!(values["CachePasswords"], "1");
        assert_eq!(values["SecurityTokenLibrary"], "/tmp/a & b");
        assert!(read("<config key=\"CachePasswords\">1").is_err());

        let mount_values = read("<configuration><config key=\"FilesystemOptions\">noexec,nodev</config><config key=\"MountVolumesReadOnly\">1</config></configuration>").unwrap();
        let mut cli =
            TextCli::try_parse_from(["crabcrypt", "-t", "--mount", "--mount-options=headerbak,"])
                .unwrap();
        let result = apply_values(&mut cli, &mount_values);
        #[cfg(target_os = "macos")]
        {
            result.unwrap();
            use super::super::mount_options::MountOptions;

            let options = MountOptions::parse(cli.mount_options.as_deref().unwrap()).unwrap();
            assert!(options.read_only && options.backup_header);
            assert!(MountOptions::parse("").is_ok());
            assert!(MountOptions::parse("ro,,headerbak").is_err());
        }
        #[cfg(not(target_os = "macos"))]
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
    }
}
