use super::Access;
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
use security_framework::authorization::{Authorization, AuthorizationItemSetBuilder, Flags};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, ErrorKind, IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug)]
pub enum DiskAccessError {
    Authorization(PathBuf, security_framework::base::Error),
    Restricted(PathBuf),
}

impl fmt::Display for DiskAccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authorization(path, error) => {
                write!(
                    f,
                    "macOS authorization for access to {} failed: {error}",
                    path.display()
                )
            }
            Self::Restricted(path) => write!(
                f,
                "macOS restricted access to {} (operation not permitted)",
                path.display()
            ),
        }
    }
}

impl std::error::Error for DiskAccessError {}

pub(super) fn is_disk_path(path: &Path) -> bool {
    bsd_disk_name(path).is_some()
}

pub(crate) fn bsd_disk_name(path: &Path) -> Option<&str> {
    let name = path.to_str()?.strip_prefix("/dev/")?;
    let bsd = name.strip_prefix('r').unwrap_or(name);
    bsd.strip_prefix("disk")?
        .split('s')
        .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .then_some(bsd)
}

pub(super) fn is_read_only_media(file: &File) -> bool {
    const DKIOCISWRITABLE: libc::c_ulong = 0x4004_641d;
    let mut writable: u32 = 0;
    unsafe { libc::ioctl(file.as_raw_fd(), DKIOCISWRITABLE, &mut writable) == 0 && writable == 0 }
}

pub(super) fn open_if_denied(path: &Path, access: Access, error: io::Error) -> io::Result<File> {
    if error.kind() != ErrorKind::PermissionDenied || !is_disk_path(path) {
        return Err(error);
    }
    let selected = fs::symlink_metadata(path)?;
    if !selected.file_type().is_block_device() && !selected.file_type().is_char_device() {
        return Err(error);
    }
    // authopen can authorize a Unix mode denial (EACCES). macOS enforces EPERM separately.
    if error.raw_os_error() == Some(libc::EPERM) {
        return Err(restricted(path));
    }
    // macOS publishes immutable disk images with a read-only device node. Authorization
    // cannot make that media writable, even if the caller has administrator privileges.
    if access == Access::ReadWrite && File::open(path).is_ok_and(|disk| is_read_only_media(&disk)) {
        return Err(io::Error::from_raw_os_error(libc::EROFS));
    }
    let (right, mode, purpose) = match access {
        Access::ReadOnly => (
            "readonly",
            libc::O_RDONLY,
            "to unlock your volume read-only",
        ),
        Access::ReadWrite => (
            "readwrite",
            libc::O_RDWR,
            "to read and write files in your encrypted volume",
        ),
    };
    let authorization = request_access(
        path,
        &[right],
        format!("CrabCrypt needs access to {} {purpose}.", path.display()),
    )
    .map_err(|error| {
        io::Error::new(
            ErrorKind::PermissionDenied,
            DiskAccessError::Authorization(path.to_owned(), error),
        )
    })?;
    let file =
        open_with_authorization(path, &authorization, mode | access.flags()).map_err(|error| {
            if error.raw_os_error() == Some(libc::EPERM) {
                restricted(path)
            } else {
                error
            }
        })?;
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino(), opened.rdev())
        != (selected.dev(), selected.ino(), selected.rdev())
    {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            "the selected disk changed during authorization",
        ));
    }
    Ok(file)
}

fn restricted(path: &Path) -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        DiskAccessError::Restricted(path.to_owned()),
    )
}

pub(super) fn request_creation_access(
    path: &Path,
    needs_read_right: bool,
) -> io::Result<Authorization> {
    let rights: &[&str] = if needs_read_right {
        &["readonly", "readwrite"]
    } else {
        &["readwrite"]
    };
    request_access(
        path,
        rights,
        format!(
            "CrabCrypt needs permission to erase {} and create the encrypted volume.",
            path.display()
        ),
    )
    .map_err(|e| {
        io::Error::new(
            ErrorKind::PermissionDenied,
            format!("macOS did not authorize erasing {}: {e}", path.display()),
        )
    })
}

fn request_access(
    path: &Path,
    modes: &[&str],
    prompt: String,
) -> security_framework::base::Result<Authorization> {
    let mut rights = AuthorizationItemSetBuilder::new();
    for mode in modes {
        rights = rights.add_right(format!("sys.openfile.{mode}.{}", path.display()))?;
    }
    let environment = AuthorizationItemSetBuilder::new()
        .add_string("prompt", prompt)?
        .build();
    Authorization::new(
        Some(rights.build()),
        Some(environment),
        Flags::EXTEND_RIGHTS | Flags::INTERACTION_ALLOWED,
    )
}

pub(super) fn open_with_authorization(
    path: &Path,
    authorization: &Authorization,
    flags: i32,
) -> io::Result<File> {
    let mut form = authorization
        .make_external_form()
        .map_err(io::Error::other)?;
    let bytes = Zeroizing::new(form.bytes.map(|byte| byte as u8));
    form.bytes.zeroize();
    let (socket, sender) = UnixStream::pair()?;
    let mut child = Command::new("/usr/libexec/authopen")
        .args(["-stdoutpipe", "-extauth"])
        .arg("-o")
        .arg(flags.to_string())
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(OwnedFd::from(sender))
        .stderr(Stdio::piped())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(bytes.as_ref());
    drop(bytes);
    let result = child.wait_with_output()?;
    let file = receive_file(&socket);
    if !result.status.success() {
        if let Err(error) = &file
            && error.raw_os_error().is_some()
        {
            return file;
        }
        return Err(io::Error::other(format!(
            "authopen could not open {} ({}): {}",
            path.display(),
            result.status,
            String::from_utf8_lossy(&result.stderr).trim()
        )));
    }
    sent?;
    file
}

fn receive_file(socket: &UnixStream) -> io::Result<File> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut status = [0; 2];
    recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut status)],
        &mut control,
        RecvFlags::empty(),
    )?;
    if status[1] != 0 {
        return Err(io::Error::from_raw_os_error(i32::from(status[1])));
    }
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(mut files) = message
            && let Some(fd) = files.next()
        {
            fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
            return Ok(File::from(fd));
        }
    }
    Err(io::Error::new(
        ErrorKind::InvalidData,
        "authopen did not return a disk descriptor",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    #[test]
    fn only_bsd_disk_paths_qualify_for_authorization() {
        for disk in ["/dev/disk10", "/dev/disk4s2", "/dev/rdisk4s2s1"] {
            assert!(is_disk_path(Path::new(disk)));
        }
        for other in [
            "/tmp/disk4",
            "/dev/null",
            "/dev/disk",
            "/dev/disk4s",
            "/dev/disk1/../disk2",
            "/dev/disk1.hc",
        ] {
            let denied = io::Error::from_raw_os_error(libc::EACCES);
            assert_eq!(
                open_if_denied(Path::new(other), Access::ReadWrite, denied)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
        }
        let missing = io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(
            open_if_denied(Path::new("/dev/disk12345"), Access::ReadOnly, missing)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOENT)
        );
    }

    #[test]
    fn descriptor_protocol_preserves_errno_and_rejects_missing_descriptor() {
        for (bytes, errno) in [([0, libc::EPERM as u8], Some(libc::EPERM)), ([0, 0], None)] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(&bytes).unwrap();
            drop(writer);
            let error = receive_file(&reader).unwrap_err();
            assert_eq!(error.raw_os_error(), errno);
            if errno.is_none() {
                assert_eq!(error.kind(), ErrorKind::InvalidData);
            }
        }
    }

    #[test]
    #[ignore = "uses macOS Authorization Services and authopen on a user-readable fixture without prompting"]
    fn apple_helper_returns_the_read_only_veracrypt_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("volume.hc");
        let bytes = fs::read("tests/fixtures/test.sha512.hc").unwrap();
        fs::write(&path, &bytes).unwrap();
        let authorization = Authorization::default().unwrap();
        let mut opened = open_with_authorization(&path, &authorization, libc::O_RDONLY).unwrap();
        assert!(
            rustix::io::fcntl_getfd(&opened)
                .unwrap()
                .contains(FdFlags::CLOEXEC)
        );
        assert_eq!(
            opened.write(b"x").unwrap_err().raw_os_error(),
            Some(libc::EBADF)
        );
        let mut contents = Vec::new();
        opened.read_to_end(&mut contents).unwrap();
        assert!(
            contents == bytes,
            "authopen returned different VeraCrypt data"
        );
        drop(opened);
        let writer = open_with_authorization(
            &path,
            &authorization,
            libc::O_RDWR | libc::O_EXLOCK | libc::O_NONBLOCK,
        )
        .unwrap();
        assert_eq!(writer.metadata().unwrap().len(), bytes.len() as u64);
        assert!(
            File::options()
                .read(true)
                .write(true)
                .custom_flags(libc::O_EXLOCK | libc::O_NONBLOCK)
                .open(&path)
                .is_err()
        );
        assert_eq!(
            open_with_authorization(&dir.path().join("missing"), &authorization, libc::O_RDONLY)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOENT)
        );
    }
}
