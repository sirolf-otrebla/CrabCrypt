mod filesystem;

use super::EjectMode;
use crate::Volume;
use filesystem::{FILE_NAME, ImageFilesystem, MAX_TRANSFER};
use nfs3_server::test_reexports::{RPCContext, process_socket};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use tokio::runtime::Builder;
use tokio::sync::oneshot;

pub(super) struct WritableBridge {
    file: PathBuf,
    session: Option<Session>,
}

struct Session {
    root: PathBuf,
    mount: MountState,
    server: Option<Server>,
    volume: Arc<Volume>,
    final_sync: fn(&Volume) -> io::Result<()>,
    force_sync: fn(&fs::File) -> io::Result<()>,
}

struct MountedImage {
    root: fs::File,
    device: u64,
}

enum MountState {
    Unmounted,
    Mounted(Option<MountedImage>),
}

impl WritableBridge {
    pub(super) fn start(volume: Arc<Volume>) -> io::Result<Self> {
        // Darwin limits sockaddr_un paths to 104 bytes, including the trailing NUL.
        let temp = tempfile::Builder::new()
            .prefix("CrabCrypt-rw-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")?;
        let mountpoint = temp.path().join("image");
        fs::DirBuilder::new().mode(0o700).create(&mountpoint)?;
        let socket = temp.path().join("nfs.sock");
        let (server, root_handle) = Server::start(&socket, Arc::clone(&volume))?;
        let mut bridge = Self {
            file: mountpoint.join(FILE_NAME),
            session: Some(Session {
                root: temp.keep(),
                mount: MountState::Unmounted,
                server: Some(server),
                volume,
                final_sync: Volume::sync,
                force_sync: super::force::sync,
            }),
        };
        // The root handle lets macOS skip the separate MOUNT protocol.
        // Use the advertised transfer size to reduce stable write requests.
        let options = format!(
            "nolocks,vers=3,netid=ticotsord,port={},fh={root_handle},rwsize={MAX_TRANSFER},retrycnt=0,nobrowse,nodev,nosuid,noexec,soft",
            socket.display(),
        );
        let result = Command::new("/sbin/mount_nfs")
            .args(["-o", &options, ":/"])
            .arg(&mountpoint)
            .output()?;
        if !result.status.success() {
            return Err(io::Error::other(format!(
                "Could not mount the private disk image: {}",
                String::from_utf8_lossy(&result.stderr).trim()
            )));
        }
        let session = bridge.session.as_mut().unwrap();
        // Even if opening the root fails, this session owns the new NFS mount.
        session.mount = MountState::Mounted(None);
        // An event-only descriptor pins the exact mount without blocking normal unmount.
        let root = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_EVTONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&mountpoint)?;
        session.mount = MountState::Mounted(Some(MountedImage {
            device: root.metadata()?.dev(),
            root,
        }));
        Ok(bridge)
    }

    pub(super) fn path(&self) -> &Path {
        &self.file
    }

    pub(super) fn is_serving(&self) -> bool {
        self.session.is_some()
    }

    pub(super) fn can_write(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| session.volume.can_write())
    }

    pub(super) fn volume(&self) -> Option<&Volume> {
        self.session.as_ref().map(|session| session.volume.as_ref())
    }

    pub(super) fn stop(&mut self, mode: EjectMode) -> io::Result<()> {
        if let Some(session) = &mut self.session {
            let result = session.close(mode);
            if session.server.is_none() {
                self.session.take();
            }
            return result;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn set_final_sync(&mut self, sync: fn(&Volume) -> io::Result<()>) {
        self.session.as_mut().unwrap().final_sync = sync;
    }

    #[cfg(test)]
    pub(super) fn set_force_sync(&mut self, sync: fn(&fs::File) -> io::Result<()>) {
        self.session.as_mut().unwrap().force_sync = sync;
    }

    #[cfg(test)]
    pub(super) fn record_backing_write_failure(&self, error: io::Error) {
        self.session
            .as_ref()
            .unwrap()
            .server
            .as_ref()
            .unwrap()
            .filesystem
            .record_write_failure("write", error);
    }
}

impl Session {
    fn close(&mut self, mode: EjectMode) -> io::Result<()> {
        let mountpoint = self.root.join("image");
        if let MountState::Mounted(image) = &self.mount {
            let device = image.as_ref().map(|image| image.device);
            let mounted = match device {
                None => true,
                Some(expected) => {
                    let current = fs::metadata(&mountpoint)?.dev();
                    if current != expected && current != fs::metadata(&self.root)?.dev() {
                        return Err(io::Error::other(
                            "The private image mount changed before eject",
                        ));
                    }
                    current == expected
                }
            };
            if mounted && mode != EjectMode::Normal {
                let root = fs::File::open(&mountpoint)?;
                if Some(root.metadata()?.dev()) != device {
                    return Err(io::Error::other(
                        "The private image mount changed before force eject",
                    ));
                }
                super::force::unmount(root, None, |root| {
                    if mode == EjectMode::Force {
                        (self.force_sync)(root)?;
                    }
                    Ok(())
                })?;
            } else if mounted {
                let result = if let Some(image) = image {
                    // A normal unmount flushes kernel buffers and reports EBUSY.
                    unsafe { super::force::funmount(image.root.as_raw_fd(), 0) }
                } else {
                    let path = std::ffi::CString::new(mountpoint.as_os_str().as_bytes())?;
                    unsafe { libc::unmount(path.as_ptr(), 0) }
                };
                if result != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            self.mount = MountState::Unmounted;
        }
        let earlier_failure = self.server.take().map_or(Ok(()), Server::finish_requests);
        let writeback = (self.final_sync)(&self.volume)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("Final write to the encrypted volume failed: {error}"),
                )
            })
            .and(earlier_failure);
        // Remove only our socket and empty directories; never traverse a mounted filesystem.
        for result in [
            fs::remove_file(self.root.join("nfs.sock")),
            fs::remove_dir(mountpoint),
            fs::remove_dir(&self.root),
        ] {
            if let Err(error) = result
                && error.kind() != io::ErrorKind::NotFound
            {
                return writeback.and(Err(error));
            }
        }
        writeback
    }
}

impl Drop for WritableBridge {
    fn drop(&mut self) {
        let Some(mut session) = self.session.take() else {
            return;
        };
        if let Err(error) = session.close(EjectMode::Normal) {
            if session.server.is_some() && error.kind() == io::ErrorKind::ResourceBusy {
                // A library caller may drop the handle with the backing image still open.
                // Serve pending writes until the last client releases it.
                thread::spawn(move || {
                    loop {
                        thread::sleep(std::time::Duration::from_millis(500));
                        match session.close(EjectMode::Normal) {
                            Ok(()) => break,
                            Err(error)
                                if session.server.is_some()
                                    && error.kind() == io::ErrorKind::ResourceBusy =>
                            {
                                continue;
                            }
                            Err(error) => {
                                eprintln!("Could not close CrabCrypt's private image: {error}");
                                break;
                            }
                        }
                    }
                });
            } else {
                eprintln!("Could not close CrabCrypt's private image: {error}");
            }
        }
    }
}

struct Server {
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
    filesystem: Arc<ImageFilesystem>,
}

impl Server {
    fn start(path: &Path, volume: Arc<Volume>) -> io::Result<(Self, String)> {
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let listener = {
            let _entered = runtime.enter();
            tokio::net::UnixListener::from_std(listener)?
        };
        let filesystem = Arc::new(ImageFilesystem::new(volume));
        // This pinned crate exposes its stream-based RPC engine through test_reexports;
        // its standard server would expose a TCP port instead of a private Unix socket.
        let context = RPCContext::test_ctx("/", Arc::clone(&filesystem));
        let root = context.root_dir().data;
        let mut root_handle = String::with_capacity(root.len() * 2);
        for byte in root.iter() {
            write!(root_handle, "{byte:02x}").expect("writing to a String cannot fail");
        }
        let (shutdown, mut closing) = oneshot::channel();
        let thread = thread::Builder::new().name("disk-writes".into()).spawn(move || {
            runtime.block_on(async move {
                loop {
                    tokio::select! {
                        _ = &mut closing => break,
                        connection = listener.accept() => {
                            let Ok((stream, _)) = connection else { break };
                            let context = context.clone();
                            tokio::spawn(async move { let _ = process_socket(stream, context).await; });
                        }
                    }
                }
            });
        })?;
        Ok((
            Self {
                shutdown: Some(shutdown),
                thread: Some(thread),
                filesystem,
            },
            root_handle,
        ))
    }
    fn finish_requests(mut self) -> io::Result<()> {
        self.stop_thread();
        self.filesystem.take_write_failure()
    }

    fn stop_thread(&mut self) {
        if let Some(signal) = self.shutdown.take() {
            let _ = signal.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop_thread();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OpenOptions, Prf};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::{Duration, Instant};

    #[test]
    #[ignore = "forces only the pinned private filesystem on a disposable encrypted image"]
    fn private_force_requires_the_recorded_mount_identity() -> io::Result<()> {
        let host = tempfile::tempdir()?;
        let copy = host.path().join("private.hc");
        fs::copy("tests/fixtures/test.sha512.hc", &copy)?;
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Volume::open_writable(&copy, b"test", &options)?;
        let mut bridge = WritableBridge::start(Arc::new(volume))?;
        let held = fs::File::options()
            .read(true)
            .write(true)
            .open(bridge.path())?;
        let id = held.metadata()?.dev();
        let root = bridge.session.as_ref().unwrap().root.clone();
        let MountState::Mounted(Some(image)) = &mut bridge.session.as_mut().unwrap().mount else {
            unreachable!()
        };
        image.device = id + 1;
        assert!(
            bridge
                .stop(EjectMode::Force)
                .unwrap_err()
                .to_string()
                .contains("mount changed")
        );
        held.write_all_at(b"persisted", 510)?;
        let MountState::Mounted(Some(image)) = &mut bridge.session.as_mut().unwrap().mount else {
            unreachable!()
        };
        image.device = id;
        bridge.stop(EjectMode::Force)?;
        assert!(!root.exists());
        drop(held);
        let volume = Volume::open(&copy, b"test", &options)?;
        let mut data = [0; 9];
        volume.read_at(510, &mut data)?;
        assert_eq!(&data, b"persisted");
        Ok(())
    }

    #[test]
    #[ignore = "mounts a disposable protected image through the macOS NFS client"]
    fn mounted_image_reports_eio_on_both_protected_writes() -> io::Result<()> {
        let host = tempfile::tempdir()?;
        let copy = host.path().join("outer.hc");
        let fixture = "tests/fixtures/outer-hidden.hc";
        fs::copy(fixture, &copy)?;
        let volume = Arc::new(Volume::open_writable_protected(
            &copy,
            b"crabcrypt-outer-test-password",
            &OpenOptions {
                prf: Some(Prf::Sha512),
                pim: 1,
                ..Default::default()
            },
            None,
            b"crabcrypt-hidden-test-password",
            &OpenOptions {
                prf: Some(Prf::Sha256),
                pim: 2,
                ..Default::default()
            },
        )?);
        let mut bridge = WritableBridge::start(Arc::clone(&volume))?;
        let file = fs::File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_SYNC)
            .open(bridge.path())?;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) } == -1 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(
            file.write_at(&[b'X'; 1024], 128 * 1024 - 512)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EIO)
        );
        assert!(volume.hidden_protection_triggered());
        assert_eq!(
            file.write_at(&[b'Y'; 512], 1024)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EIO)
        );
        drop(file);
        bridge.stop(EjectMode::Normal)?;
        let after = fs::read(copy)?;
        let before = fs::read(fixture)?;
        // A smaller transfer size used to split this write at 128 KiB and save its outer half.
        assert!(after == before, "a refused write changed the container");
        Ok(())
    }

    #[test]
    #[ignore = "mounts a disposable private NFS image and holds a backing file open across Drop"]
    fn busy_private_image_closes_after_last_handle() -> io::Result<()> {
        let host = tempfile::tempdir()?;
        let copy = host.path().join("test.hc");
        fs::copy("tests/fixtures/test.sha512.hc", &copy)?;
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Volume::open_writable(&copy, b"test", &options)?;
        let mut bridge = WritableBridge::start(Arc::new(volume))?;
        let private = bridge.session.as_ref().unwrap().root.clone();
        let file = fs::File::options()
            .write(true)
            .read(true)
            .open(bridge.path())?;
        assert_eq!(
            bridge.stop(EjectMode::Normal).unwrap_err().kind(),
            io::ErrorKind::ResourceBusy
        );
        drop(bridge);
        let marker = b"written after dropping a busy private image";
        file.write_all_at(marker, 511)?;
        file.sync_all()?;
        drop(file);
        let deadline = Instant::now() + Duration::from_secs(15);
        while private.exists() {
            assert!(
                Instant::now() < deadline,
                "private NFS image survived its last client"
            );
            thread::sleep(Duration::from_millis(50));
        }
        let volume = Volume::open(&copy, b"test", &options)?;
        let mut saved = vec![0; marker.len()];
        assert_eq!(volume.read_at(511, &mut saved)?, marker.len());
        assert_eq!(saved, marker);
        Ok(())
    }
}
