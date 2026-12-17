use std::fs::File;
use std::io;
use std::path::Path;
use tempfile::NamedTempFile;

pub struct BackupDestination<'a> {
    pub(super) path: &'a Path,
    #[cfg(unix)]
    selected: Option<File>,
}

impl<'a> BackupDestination<'a> {
    /// Selects an unused backup path without allowing replacement.
    pub fn new(path: &'a Path) -> Self {
        Self {
            path,
            #[cfg(unix)]
            selected: None,
        }
    }

    /// Selects a new path or a writable regular file. exFAT replacement also needs read access.
    #[cfg(unix)]
    pub fn replacing(path: &'a Path) -> io::Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let metadata = match path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => metadata,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "choose a regular file for the header backup",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::new(path)),
            Err(error) => return Err(error),
        };
        let file = std::fs::File::options()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let opened = file.metadata()?;
        if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino()) {
            return Err(io::Error::other("the selected header backup file changed"));
        }
        Ok(Self {
            path,
            selected: Some(file),
        })
    }

    /// Binds replacement to the regular file the user selected earlier.
    #[cfg(target_os = "macos")]
    pub fn replacing_selected_file(path: &'a Path, device: u64, inode: u64) -> io::Result<Self> {
        let destination = Self::replacing(path)?;
        if destination.identity()? != Some((device, inode)) {
            return Err(io::Error::other("the selected header backup file changed"));
        }
        Ok(destination)
    }

    pub(super) fn identity(&self) -> io::Result<Option<(u64, u64)>> {
        #[cfg(unix)]
        if let Some(file) = &self.selected {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.metadata()?;
            return Ok(Some((metadata.dev(), metadata.ino())));
        }
        Ok(None)
    }

    pub(super) fn write_backup(
        &self,
        write: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        let parent = self.parent_directory();
        #[cfg(target_os = "macos")]
        if self.selected.is_none() {
            return crate::create::write_new_file(self.path, parent, write);
        }

        let ready = NamedTempFile::new_in(parent)?;
        write(ready.as_file())?;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(expected) = self.identity()? {
            return self.replace_selected_backup(ready, expected);
        }
        ready.persist_noclobber(self.path)?;
        Ok(())
    }

    fn parent_directory(&self) -> &Path {
        self.path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn replace_selected_backup(
        &self,
        mut ready: NamedTempFile,
        expected: (u64, u64),
    ) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let destination = self.path;
        let identity = |meta: std::fs::Metadata| (meta.dev(), meta.ino());
        let changed = || io::Error::other("the selected header backup file changed");
        if identity(destination.symlink_metadata()?) != expected {
            return Err(changed());
        }
        let replacement = identity(ready.as_file().metadata()?);
        if let Err(error) = exchange(ready.path(), destination) {
            #[cfg(target_os = "macos")]
            if error.raw_os_error() == Some(libc::ENOTSUP)
                && let Some(file) = &self.selected
                && Self::file_is_exfat(file)?
            {
                return self.replace_exfat_backup(ready, expected);
            }
            return Err(error);
        }
        // The staging name now holds the displaced file. Only remove it after identifying it.
        ready.disable_cleanup(true);
        if ready.path().symlink_metadata().map(&identity).ok() == Some(expected) {
            return ready.close();
        }
        if destination.symlink_metadata().map(&identity).ok() == Some(replacement)
            && exchange(ready.path(), destination).is_ok()
            && ready.path().symlink_metadata().map(identity).ok() == Some(replacement)
        {
            ready.close()?;
            return Err(changed());
        }
        Err(io::Error::other(format!(
            "the destination changed during backup; the displaced file is preserved at {}",
            ready.path().display()
        )))
    }

    #[cfg(target_os = "macos")]
    fn file_is_exfat(file: &File) -> io::Result<bool> {
        use std::ffi::CStr;
        use std::mem::MaybeUninit;
        use std::os::fd::AsRawFd;

        let mut stat = MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        let kind = unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) };
        Ok(kind.to_bytes() == b"exfat")
    }

    #[cfg(target_os = "macos")]
    fn replace_exfat_backup(
        &self,
        replacement: NamedTempFile,
        expected: (u64, u64),
    ) -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let original = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_EXLOCK)
            .open(self.path)?;
        let check_file = |metadata: std::fs::Metadata| {
            if metadata.is_file() && (metadata.dev(), metadata.ino()) == expected {
                Ok(())
            } else {
                Err(io::Error::other("the selected header backup file changed"))
            }
        };
        check_file(original.metadata()?)?;
        let parent = self.parent_directory();
        let mut recovery = NamedTempFile::with_prefix_in(".CrabCrypt-header-recovery-", parent)?;
        recovery.disable_cleanup(true);
        let preparation = Self::write_file_contents(&original, recovery.as_file())
            .and_then(|()| File::open(parent)?.sync_all())
            .and_then(|()| check_file(self.path.symlink_metadata()?));
        if preparation.is_err() {
            drop(replacement);
            return Self::remove_recovery_copy(recovery, preparation);
        }
        let outcome = Self::write_file_contents(replacement.as_file(), &original)
            .and_then(|()| check_file(self.path.symlink_metadata()?));
        drop(replacement);
        if let Err(error) = &outcome
            && let Err(restore_error) = Self::write_file_contents(recovery.as_file(), &original)
        {
            return Err(io::Error::other(format!(
                "{error}. Could not restore the previous backup: {restore_error}. The previous backup is preserved at {}",
                recovery.path().display()
            )));
        }
        Self::remove_recovery_copy(recovery, outcome)
    }

    #[cfg(target_os = "macos")]
    fn remove_recovery_copy(recovery: NamedTempFile, outcome: io::Result<()>) -> io::Result<()> {
        if let Err(cleanup) =
            crate::create::remove_reserved_file(recovery.as_file(), recovery.path())
        {
            let result = match outcome {
                Ok(()) => "The replacement backup was saved.".to_owned(),
                Err(error) => error.to_string(),
            };
            return Err(io::Error::other(format!(
                "{result} Could not remove the recovery copy at {}: {cleanup}",
                recovery.path().display()
            )));
        }
        outcome
    }

    #[cfg(target_os = "macos")]
    fn write_file_contents(mut source: &File, mut destination: &File) -> io::Result<()> {
        use std::io::Seek;
        source.rewind()?;
        destination.rewind()?;
        let len = io::copy(&mut source, &mut destination)?;
        destination.set_len(len)?;
        destination.sync_all()
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn exchange(first: &Path, second: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let first = CString::new(first.as_os_str().as_bytes())?;
    let second = CString::new(second.as_os_str().as_bytes())?;
    #[cfg(target_os = "macos")]
    let status = unsafe { libc::renamex_np(first.as_ptr(), second.as_ptr(), libc::RENAME_SWAP) };
    #[cfg(target_os = "linux")]
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            first.as_ptr(),
            libc::AT_FDCWD,
            second.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
