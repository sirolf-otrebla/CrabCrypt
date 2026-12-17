use super::{Access, Source};
use std::fs::FileTimes;
use std::io;
use std::path::Path;

impl Source {
    pub(crate) fn open_with_timestamps(
        path: &Path,
        access: Access,
        preserve: bool,
    ) -> io::Result<Self> {
        Self::with_timestamps(path, preserve, || Self::open(path, access))
    }

    pub(crate) fn with_timestamps(
        path: &Path,
        preserve: bool,
        open: impl FnOnce() -> io::Result<Self>,
    ) -> io::Result<Self> {
        if !preserve {
            return open();
        }
        Self::capture_file_times(path, true, open)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn open_host_for_header_backup(path: &Path) -> io::Result<Self> {
        // A mounted writer still owns the file's modification time.
        Self::capture_file_times(path, false, || {
            Self::open_mount_host(path, Access::ReadOnly, false, true)
        })
    }

    fn capture_file_times(
        path: &Path,
        preserve_modified: bool,
        open: impl FnOnce() -> io::Result<Self>,
    ) -> io::Result<Self> {
        // macOS can advance atime during open(), before any header bytes are read.
        #[cfg(unix)]
        let before = path.metadata()?;
        #[cfg(windows)]
        let previous = super::metadata_handle(path)?;
        #[cfg(windows)]
        let before = previous.metadata()?;
        let mut source = open()?;
        let opened = source.file.metadata()?;
        if !opened.is_file() {
            return Ok(source);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "The container changed while opening it.",
                ));
            }
        }
        #[cfg(windows)]
        if super::file_identity(&previous)? != source.file_identity()? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "The container changed while opening it.",
            ));
        }
        let mut times = FileTimes::new().set_accessed(before.accessed()?);
        if preserve_modified {
            times = times.set_modified(before.modified()?);
        }
        source.saved_times = Some(times);
        Ok(source)
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        if let Some(times) = self.saved_times.take() {
            // VeraCrypt permits reading a container even when its owner alone can set timestamps.
            let _ = self.file.set_times(times);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::{Access, Source};
    use std::fs::{self, File, FileTimes};
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn restoring_times_follows_the_open_container_after_rename() {
        let dir = tempfile::tempdir().unwrap();
        let name = dir.path().join("container");
        let moved = dir.path().join("moved");
        let modified = UNIX_EPOCH + Duration::new(1_610_000_000, 123_456_700);
        let original = File::create(&name).unwrap();
        original.set_len(512).unwrap();
        original
            .set_times(FileTimes::new().set_modified(modified))
            .unwrap();
        drop(original);
        let before = name.metadata().unwrap().modified().unwrap();
        let source = Source::open_with_timestamps(&name, Access::ReadWrite, true).unwrap();
        #[cfg(target_os = "macos")]
        {
            let accessed = name.metadata().unwrap().accessed().unwrap();
            let backup = Source::open_host_for_header_backup(&name).unwrap();
            source.write_all_at(b"changed", 0).unwrap();
            let modified_by_writer = name.metadata().unwrap().modified().unwrap();
            assert_ne!(modified_by_writer, before);
            drop(backup);
            let metadata = name.metadata().unwrap();
            assert_eq!(metadata.accessed().unwrap(), accessed);
            assert_eq!(metadata.modified().unwrap(), modified_by_writer);
        }
        fs::rename(&name, &moved).unwrap();
        fs::write(&name, b"replacement").unwrap();
        let replacement = name.metadata().unwrap().modified().unwrap();
        source.write_all_at(b"changed", 0).unwrap();
        source.sync().unwrap();
        drop(source);
        assert_eq!(moved.metadata().unwrap().modified().unwrap(), before);
        assert_eq!(name.metadata().unwrap().modified().unwrap(), replacement);
    }
}
