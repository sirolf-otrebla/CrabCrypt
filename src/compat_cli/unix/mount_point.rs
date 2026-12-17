use std::{
    env,
    ffi::OsStr,
    fs, io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Policy {
    Restricted,
    AllowUserPath,
}

const SYSTEM_DIRECTORIES: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    #[cfg(target_os = "linux")]
    "/lib32",
    #[cfg(target_os = "linux")]
    "/lib64",
    #[cfg(target_os = "linux")]
    "/libx32",
    "/etc",
    "/boot",
    "/root",
    "/proc",
    "/sys",
    "/dev",
];

fn resolve(path: &Path) -> io::Result<PathBuf> {
    let raw = path.as_os_str().as_bytes();
    let end = raw
        .iter()
        .rposition(|&b| b != b'/')
        .map_or(raw.len().min(1), |i| i + 1);
    let bytes = &raw[..end];
    let path = Path::new(OsStr::from_bytes(bytes));
    match fs::canonicalize(path) {
        Ok(resolved) => Ok(resolved),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Only a missing final directory can be resolved through its existing parent.
            match fs::symlink_metadata(path) {
                Ok(_) => return Err(error),
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                Err(_) => {}
            }
            let leaf = bytes.rsplit(|&b| b == b'/').next().unwrap_or_default();
            if matches!(leaf, b"" | b"." | b"..") {
                return Err(error);
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            Ok(fs::canonicalize(parent)?.join(OsStr::from_bytes(leaf)))
        }
        Err(error) => Err(error),
    }
}

fn is_protected(directory: &Path) -> bool {
    directory == Path::new("/")
        || SYSTEM_DIRECTORIES.iter().any(|root| {
            directory.starts_with(root)
                || fs::canonicalize(root).is_ok_and(|real| directory.starts_with(real))
        })
}

fn on_user_path(directory: &Path, user_path: &OsStr) -> bool {
    env::split_paths(user_path).any(|entry| {
        if entry.as_os_str().is_empty() || entry == Path::new("/") {
            return false;
        }
        directory.starts_with(&entry)
            || resolve(&entry)
                .is_ok_and(|real| real != Path::new("/") && directory.starts_with(real))
    })
}

impl Policy {
    pub(crate) fn validate(self, path: &Path) -> io::Result<PathBuf> {
        self.validate_with_path(path, &env::var_os("PATH").unwrap_or_default())
    }

    fn validate_with_path(self, path: &Path, user_path: &OsStr) -> io::Result<PathBuf> {
        let directory = resolve(path)?;
        if is_protected(&directory) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ERROR: The volume mount point is blocked because it overrides a protected system directory.\n\nPlease choose a different mount point.",
            ));
        }
        if matches!(self, Self::Restricted) && on_user_path(&directory, user_path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ERROR: The volume mount point is not allowed because it overrides a directory that is part of the PATH environment variable.\n\nPlease choose a different mount point.",
            ));
        }
        Ok(directory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn system_roots_and_their_children_are_protected() {
        assert!(is_protected(Path::new("/")));
        for root in SYSTEM_DIRECTORIES {
            assert!(is_protected(Path::new(root)));
            assert!(is_protected(&Path::new(root).join("child")));
        }
        assert!(!is_protected(Path::new("/usr-sibling")));
        assert!(
            Policy::AllowUserPath
                .validate_with_path(Path::new("/"), OsStr::new(""))
                .is_err()
        );
        if let Ok(etc) = Path::new("/etc").canonicalize() {
            assert!(is_protected(&etc));
        }
    }

    #[test]
    fn user_search_directories_compare_by_path_component_and_resolved_location() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let entry = root.join("entry");
        let alias = root.join("alias");
        let child = entry.join("child");
        let sibling = root.join("entry-sibling");
        fs::create_dir_all(&child).unwrap();
        fs::create_dir(&sibling).unwrap();
        symlink(&entry, &alias).unwrap();
        let search = env::join_paths(["", "/", alias.to_str().unwrap(), ""]).unwrap();
        for path in [&entry, &child, &entry.join("missing")] {
            assert_eq!(
                Policy::Restricted
                    .validate_with_path(path, &search)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                Policy::AllowUserPath
                    .validate_with_path(path, &search)
                    .unwrap(),
                *path
            );
        }
        assert_eq!(
            Policy::Restricted
                .validate_with_path(&sibling, &search)
                .unwrap(),
            sibling
        );
        assert!(on_user_path(
            &entry.join("missing"),
            alias.join("missing").as_os_str()
        ));
        assert!(!on_user_path(&entry, OsStr::new(":/::")));
    }

    #[test]
    fn a_missing_leaf_requires_a_resolved_parent() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let missing = root.join("missing");
        assert_eq!(resolve(&missing.join("")).unwrap(), missing);
        assert!(resolve(&missing.join("child")).is_err());
        let dangling = root.join("dangling");
        symlink(&missing, &dangling).unwrap();
        assert!(resolve(&dangling).is_err());
    }
}
