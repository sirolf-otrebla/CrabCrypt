use super::{
    CreationControl, CreationOptions, CreationStage, Entropy, FormatTarget, IMAGE_SECTOR_SIZE,
    format_volume,
};
use crate::source::file_use::check_file_holders;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// A writable regular file pinned for container replacement.
pub struct ContainerReplacement {
    file: File,
    path: PathBuf,
}

impl ContainerReplacement {
    /// Pins the existing inode without changing its contents.
    pub fn select(path: &Path) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        let selected = path.metadata()?;
        if !selected.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Select a regular file to overwrite.",
            ));
        }
        let file = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_EXLOCK | libc::O_NONBLOCK)
            .open(path.canonicalize()?)
            .map_err(|error| match error.raw_os_error() {
                Some(libc::EWOULDBLOCK | libc::EBUSY) => io::Error::new(
                    ErrorKind::ResourceBusy,
                    "The container file is in use. Eject its other mounts first.",
                ),
                _ => error,
            })?;
        let replacement = Self { file, path };
        replacement.check_identity(&selected)?;
        replacement.check_selected()?;
        Ok(replacement)
    }

    /// Opens the same regular file that was selected for replacement in the app.
    pub fn select_expected(path: &Path, expected: (u64, u64)) -> io::Result<Self> {
        let metadata = path.metadata()?;
        if !metadata.is_file() || (metadata.dev(), metadata.ino()) != expected {
            return Err(io::Error::other("The selected container file changed."));
        }
        let replacement = Self::select(path)?;
        replacement.check_identity(&metadata)?;
        Ok(replacement)
    }

    fn check_identity(&self, selected: &fs::Metadata) -> io::Result<()> {
        let opened = self.file.metadata()?;
        if selected.is_file() && (selected.dev(), selected.ino()) == (opened.dev(), opened.ino()) {
            Ok(())
        } else {
            Err(io::Error::other("The selected container file changed."))
        }
    }

    fn check_selected(&self) -> io::Result<()> {
        self.check_identity(&self.path.metadata()?)?;
        check_file_holders(&self.file)
    }

    pub(super) fn resize(
        &self,
        size: u64,
        quick: bool,
        control: &CreationControl<'_>,
    ) -> io::Result<()> {
        self.check_selected()?;
        let current_size = self.file.metadata()?.len();
        control.check(false)?;
        if quick && current_size > 0 {
            if current_size < size {
                // Let the filesystem reject growth while the original bytes are still intact.
                self.file.set_len(size)?;
                if let Err(cancelled) = control.check(true) {
                    return Err(cancelled.after_flush(crate::source::sync_target(&self.file, true)));
                }
            }
            // VeraCrypt truncates even when the new size matches: quick format leaves holes.
            self.file.set_len(0)?;
        }
        self.file.set_len(size)
    }

    /// Formats the selected inode in place. Once writing begins, cancellation can leave
    /// a partial volume visible through every hard link to this file.
    pub fn create(
        self,
        path: &Path,
        size: u64,
        password: &[u8],
        options: &CreationOptions,
        entropy: Entropy,
        control: &mut CreationControl<'_>,
    ) -> io::Result<()> {
        control.report(CreationStage::Preparing, 0, size);
        control.check(false)?;
        if std::path::absolute(path)? != self.path {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The destination differs from the selected container file.",
            ));
        }
        let metadata = self.file.metadata()?;
        let password =
            options.effective_password(password, Some((metadata.dev(), metadata.ino())))?;
        format_volume(
            &self.file,
            size,
            IMAGE_SECTOR_SIZE,
            &password,
            options,
            entropy,
            control,
            FormatTarget::Replacing(&self),
        )?;
        self.check_identity(&self.path.metadata()?)?;
        control.report(CreationStage::Finished, size, size);
        Ok(())
    }
}
