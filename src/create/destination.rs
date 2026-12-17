use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use tempfile::NamedTempFile;

pub(crate) fn write_new_file(
    path: &Path,
    parent: &Path,
    write: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let stage = NamedTempFile::new_in(parent)?;
    match publication_method(stage.as_file())? {
        Publication::ReserveName => {
            drop(stage);
            return write_reserved(path, write);
        }
        Publication::HardLink => {
            write(stage.as_file())?;
            return fs::hard_link(stage.path(), path);
        }
        Publication::ExclusiveRename => (),
    }
    write(stage.as_file())?;
    stage.persist_noclobber(path).map_err(|error| error.error)?;
    Ok(())
}

enum Publication {
    ExclusiveRename,
    HardLink,
    ReserveName,
}

fn publication_method(file: &File) -> io::Result<Publication> {
    use std::os::fd::AsRawFd;

    #[repr(C)]
    struct VolumeAttributes {
        length: u32,
        volume: libc::vol_capabilities_attr_t,
    }
    let mut request = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: 0,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_CAPABILITIES,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut attributes = VolumeAttributes {
        length: 0,
        volume: libc::vol_capabilities_attr_t {
            capabilities: [0; 4],
            valid: [0; 4],
        },
    };
    // The Darwin result is a four-byte length followed by the requested capabilities record.
    let result = unsafe {
        libc::fgetattrlist(
            file.as_raw_fd(),
            (&raw mut request).cast(),
            (&raw mut attributes).cast(),
            size_of::<VolumeAttributes>(),
            0,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Unsupported {
            return Ok(Publication::ReserveName);
        }
        return Err(error);
    }
    let supported = |group: usize, flag: u32| {
        attributes.volume.capabilities[group] & attributes.volume.valid[group] & flag != 0
    };
    Ok(
        if supported(
            libc::VOL_CAPABILITIES_INTERFACES,
            libc::VOL_CAP_INT_RENAME_EXCL,
        ) {
            Publication::ExclusiveRename
        } else if supported(libc::VOL_CAPABILITIES_FORMAT, libc::VOL_CAP_FMT_HARDLINKS) {
            Publication::HardLink
        } else {
            Publication::ReserveName
        },
    )
}

fn write_reserved(path: &Path, write: impl FnOnce(&File) -> io::Result<()>) -> io::Result<()> {
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let mut error = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| write(&file))) {
        Ok(Ok(())) if same_file(&file, path)? => return Ok(()),
        Ok(Ok(())) => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "The destination name changed before writing finished.",
            ));
        }
        Ok(Err(error)) => error,
        Err(panic) => {
            let _ = remove_reserved_file(&file, path);
            std::panic::resume_unwind(panic);
        }
    };
    if let Err(cleanup) = remove_reserved_file(&file, path) {
        let cleanup = io::Error::new(
            cleanup.kind(),
            format!("Could not finish cleanup for {}: {cleanup}", path.display()),
        );
        if let Some(cancelled) = error
            .get_mut()
            .and_then(|cause| cause.downcast_mut::<super::CreationCancelled>())
        {
            cancelled.cleanup_error = Some(cleanup);
        } else {
            return Err(io::Error::new(error.kind(), format!("{error}. {cleanup}")));
        }
    }
    Err(error)
}

fn same_file(file: &File, path: &Path) -> io::Result<bool> {
    let original = file.metadata()?;
    match path.symlink_metadata() {
        Ok(current) => Ok(current.dev() == original.dev() && current.ino() == original.ino()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn remove_reserved_file(file: &File, path: &Path) -> io::Result<()> {
    if same_file(file, path)? {
        withdraw_reservation(file, path)?;
    }
    Ok(())
}

fn withdraw_reservation(file: &File, path: &Path) -> io::Result<()> {
    // Darwin cannot unlink an open file by descriptor. Move the public name out of circulation
    // before checking which entry will actually be deleted.
    let folder = tempfile::Builder::new()
        .prefix(".crabcrypt-recovery-")
        .tempdir_in(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
    let withdrawn = folder.path().join("recovered-file");
    match fs::rename(path, &withdrawn) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    let retained = folder.keep();
    match same_file(file, &withdrawn) {
        Ok(true) => {
            fs::remove_file(&withdrawn).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "The unfinished file remains at {}: {error}",
                        withdrawn.display()
                    ),
                )
            })?;
            fs::remove_dir(retained)
        }
        _ => Err(io::Error::other(format!(
            "The selected file changed or could not be identified during cleanup. It was preserved at {}.",
            withdrawn.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_arriving_during_withdrawal_is_retained() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.hc");
        let original = File::create_new(&path).unwrap();
        fs::rename(&path, dir.path().join("moved.hc")).unwrap();
        fs::write(&path, b"new occupant").unwrap();
        let error = withdraw_reservation(&original, &path).unwrap_err();
        let folder = dir
            .path()
            .read_dir()
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.is_dir())
            .unwrap();
        let preserved = folder.join("recovered-file");
        assert_eq!(fs::read(&preserved).unwrap(), b"new occupant");
        assert!(error.to_string().contains(&preserved.display().to_string()));
    }

    #[test]
    fn reserving_never_replaces_an_existing_file_or_unlinks_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.hc");
        fs::write(&path, b"existing file").unwrap();
        let error = write_reserved(&path, |_| panic!("overwrote an existing file")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"existing file");

        fs::remove_file(&path).unwrap();
        let error = write_reserved(&path, |_| {
            fs::rename(&path, dir.path().join("moved.hc"))?;
            fs::write(&path, b"new occupant")?;
            Err(io::Error::from(io::ErrorKind::Interrupted))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(fs::read(&path).unwrap(), b"new occupant");
    }
}
