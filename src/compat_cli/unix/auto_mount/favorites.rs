use super::super::MountTarget;
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use std::{
    env,
    ffi::OsString,
    fs, io,
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
};

#[cfg(target_os = "macos")]
mod disk;
#[cfg(test)]
mod tests;
mod xml;

pub(super) fn load() -> io::Result<Vec<Favorite>> {
    let home =
        env::home_dir().ok_or_else(|| io::Error::other("Cannot locate the home directory."))?;
    let xdg = env::var_os("XDG_CONFIG_HOME")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    load_profile(&home, xdg.as_deref())
}

fn load_profile(home: &Path, xdg: Option<&Path>) -> io::Result<Vec<Favorite>> {
    #[cfg(target_os = "macos")]
    let data = home.join("Library/Application Support");
    #[cfg(target_os = "linux")]
    let data = xdg
        .map(Path::to_owned)
        .unwrap_or_else(|| home.join(".config"));

    let native = data.join("CrabCrypt/Favorites.json");
    match fs::read(&native) {
        Ok(bytes) => return serde_json::from_slice(&bytes).map_err(|e| profile_error(&native, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }

    let directory = crate::compat_cli::preferences::reference_directory(home, xdg);
    let reference = directory.join("Favorite Volumes.xml");
    match fs::read_to_string(&reference) {
        Ok(contents) => xml::read(&contents).map_err(|e| profile_error(&reference, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn profile_error(path: &Path, error: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {error}", path.display()),
    )
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
struct FileUrl(PathBuf);

impl TryFrom<String> for FileUrl {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let path = value
            .strip_prefix("file://localhost")
            .or_else(|| value.strip_prefix("file://"))
            .filter(|path| path.starts_with('/'))
            .ok_or("Expected a local file URL in Favorites.json.")?;
        Ok(Self(
            OsString::from_vec(percent_decode_str(path).collect()).into(),
        ))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Source {
    File {
        #[serde(rename = "_0")]
        url: FileUrl,
    },
    Disk {
        name: String,
        #[cfg(target_os = "macos")]
        identity: disk::Identity,
    },
    UnverifiedDisk {
        #[serde(rename = "_0")]
        path: PathBuf,
    },
    #[serde(skip)]
    VeraCrypt(PathBuf),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Favorite {
    source: Source,
    read_only: bool,
    slot: Option<u32>,
    mount_point: Option<FileUrl>,
    #[serde(default)]
    no_filesystem: bool,
    #[serde(default)]
    system_scope: bool,
    #[cfg(target_os = "macos")]
    original_folder: Option<String>,
}

fn unverified(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "{}: select this device in CrabCrypt's Manage Favorites to verify its identity.",
            path.display()
        ),
    )
}

impl Favorite {
    #[cfg(target_os = "macos")]
    fn reference_default_folder(&self) -> Option<&Path> {
        self.original_folder
            .as_deref()
            .filter(|s| s.starts_with("/Volumes/veracrypt"))
            .map(Path::new)
    }

    pub(super) fn path(&self) -> Option<&Path> {
        match &self.source {
            Source::File { url } => Some(&url.0),
            Source::VeraCrypt(path) => Some(path),
            _ => None,
        }
    }

    pub(super) fn matches_mount_point(&self, live: &Path) -> bool {
        if self.no_filesystem || live.as_os_str().is_empty() {
            return self.no_filesystem && live.as_os_str().is_empty();
        }
        let Some(FileUrl(folder)) = &self.mount_point else {
            return true;
        };
        if matches!(self.source, Source::VeraCrypt(_)) {
            return folder == live;
        }
        #[cfg(target_os = "macos")]
        if self.reference_default_folder().is_some() {
            return true;
        }
        folder == live
            || matches!((folder.canonicalize(), live.canonicalize()), (Ok(a), Ok(b)) if a == b)
    }

    pub(super) fn resolve(&self) -> io::Result<MountTarget> {
        let slot = match self.slot {
            None | Some(0) => None,
            Some(n @ 1..=64) => Some(n as u8),
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Favorite slot must be between 1 and 64.",
                ));
            }
        };
        let (path, device_id) = match &self.source {
            Source::File { url } => (regular_file(&url.0)?, None),
            Source::UnverifiedDisk { path } => return Err(unverified(path)),
            #[cfg(target_os = "macos")]
            Source::Disk { name, identity } => {
                let (path, id) = disk::resolve(identity)
                    .map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))?;
                (path, Some(id))
            }
            #[cfg(target_os = "linux")]
            Source::Disk { name } => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("{name}: this disk favorite uses a macOS media identity."),
                ));
            }
            #[cfg(target_os = "linux")]
            Source::VeraCrypt(path) => (path.clone(), None),
            #[cfg(target_os = "macos")]
            Source::VeraCrypt(path) => (regular_file(path)?, None),
        };
        let mut target = MountTarget {
            path,
            device_id,
            #[cfg(target_os = "linux")]
            linux_device_id: None,
            slot,
            read_only: self.read_only,
            system_scope: Some(self.system_scope),
            mount_point: self.mount_point.as_ref().map(|url| url.0.clone()),
        };
        #[cfg(target_os = "macos")]
        if let Some(folder) = self.reference_default_folder() {
            target.mount_point = None;
            target.slot = target.slot.or_else(|| super::slot_from_point(folder));
        }
        if self.no_filesystem {
            target.mount_point = Some(PathBuf::new());
        }
        Ok(target)
    }
}

fn regular_file(path: &Path) -> io::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    if path.starts_with("/dev") {
        return Err(unverified(path));
    }
    let resolved = path
        .canonicalize()
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    if resolved.metadata()?.is_file() {
        Ok(resolved)
    } else {
        Err(unverified(path))
    }
}
