use crate::Volume;
use fuser::{
    BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
    Generation, INodeNo, LockOwner, MountOption, OpenAccMode, OpenFlags, ReplyAttr, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite, Request, Session, WriteFlags,
};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const IMAGE: INodeNo = INodeNo(2);
const NAME: &str = "volume";

pub(super) struct Image {
    session: Option<BackgroundSession>,
    identity: (u64, u64),
    connection: OwnedFd,
    path: PathBuf,
}

impl Image {
    pub(super) fn start(volume: Arc<Volume>) -> io::Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix("CrabCrypt-image-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let mut root = FileAttr::try_from(&directory.path().metadata()?)?;
        root.ino = INodeNo::ROOT;
        let mut config = Config::default();
        config.mount_options.push(MountOption::DefaultPermissions);
        let writable = volume.can_write();
        if !writable {
            config.mount_options.push(MountOption::RO);
        }
        let session = Session::new(
            ImageFilesystem {
                volume,
                root,
                writable,
            },
            directory.path(),
            &config,
        )?;
        let connection = session.as_fd().try_clone_to_owned()?;
        let session = session.spawn()?;
        let identity = super::mount_identity(directory.path())?;
        Ok(Self {
            session: Some(session),
            identity,
            connection,
            path: directory.keep().join(NAME),
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn is_running(&self) -> bool {
        self.session.is_some()
    }

    pub(super) fn stop(&mut self) -> io::Result<()> {
        if self.session.is_some() {
            if let Some(path) = super::owned_mount_path(self.identity.0, self.identity.1, None)? {
                if super::mount_identity(&path)? != self.identity {
                    return Err(io::Error::new(
                        io::ErrorKind::ResourceBusy,
                        "Another filesystem covers the private image.",
                    ));
                }
                // An eager unmount keeps the FUSE worker reachable if the image is busy.
                super::unmount(&path)?;
            }
            // Removing this mount path can leave a live FUSE connection in another namespace.
            // Linux signals POLLERR on /dev/fuse when its last mount is gone.
            let mut connection = libc::pollfd {
                fd: self.connection.as_raw_fd(),
                events: 0,
                revents: 0,
            };
            if unsafe { libc::poll(&mut connection, 1, 0) } < 0 {
                return Err(io::Error::last_os_error());
            }
            if connection.revents & libc::POLLERR == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    "The private image is still in use.",
                ));
            }
            self.session.take().unwrap().join()?;
        }
        match fs::remove_dir(self.path.parent().unwrap()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            drop(session);
            // A failed unmount can leave a filesystem here. Remove only the empty directory.
            let _ = fs::remove_dir(self.path.parent().unwrap());
        }
    }
}

struct ImageFilesystem {
    volume: Arc<Volume>,
    root: FileAttr,
    writable: bool,
}

impl ImageFilesystem {
    fn image_attr(&self) -> FileAttr {
        FileAttr {
            ino: IMAGE,
            kind: FileType::RegularFile,
            nlink: 1,
            size: self.volume.len(),
            blocks: self.volume.len().div_ceil(512),
            perm: if self.writable { 0o600 } else { 0o400 },
            ..self.root
        }
    }

    fn sync(&self, reply: ReplyEmpty) {
        match self.volume.sync() {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(errno(error)),
        }
    }
}

fn errno(error: io::Error) -> Errno {
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<crate::HiddenWriteBlocked>())
    {
        return Errno::EPERM;
    }
    match error.kind() {
        io::ErrorKind::ReadOnlyFilesystem => Errno::EROFS,
        io::ErrorKind::PermissionDenied => Errno::EACCES,
        io::ErrorKind::InvalidInput => Errno::EINVAL,
        _ => error.into(),
    }
}

impl Filesystem for ImageFilesystem {
    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if parent == INodeNo::ROOT && name == NAME {
            reply.entry(&Duration::ZERO, &self.image_attr(), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        match ino {
            INodeNo::ROOT => reply.attr(&Duration::ZERO, &self.root),
            IMAGE => reply.attr(&Duration::ZERO, &self.image_attr()),
            _ => reply.error(Errno::ENOENT),
        }
    }

    fn readdir(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        if ino != INodeNo::ROOT {
            return reply.error(Errno::ENOTDIR);
        }
        let entries = [
            (INodeNo::ROOT, FileType::Directory, "."),
            (INodeNo::ROOT, FileType::Directory, ".."),
            (IMAGE, FileType::RegularFile, NAME),
        ];
        for (index, (ino, kind, name)) in entries.into_iter().enumerate() {
            let next = index as u64 + 1;
            if next > offset && reply.add(ino, next, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn open(&self, _: &Request, ino: INodeNo, flags: OpenFlags, _: bool, reply: ReplyOpen) {
        if ino != IMAGE {
            return reply.error(Errno::EISDIR);
        }
        if flags.acc_mode() != OpenAccMode::O_RDONLY && !self.writable {
            return reply.error(Errno::EROFS);
        }
        // The loop device owns the filesystem cache. Apply image writes and hidden-range
        // checks before acknowledging them to the block layer.
        reply.opened(FileHandle(0), FopenFlags::FOPEN_DIRECT_IO);
    }

    fn read(
        &self,
        _: &Request,
        _: INodeNo,
        _: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let size = u64::from(size).min(self.volume.len().saturating_sub(offset));
        let mut data = Zeroizing::new(vec![0; size as usize]);
        match self.volume.read_at(offset, &mut data) {
            Ok(count) => reply.data(&data[..count]),
            Err(error) => reply.error(errno(error)),
        }
    }

    fn write(
        &self,
        _: &Request,
        _: INodeNo,
        _: FileHandle,
        offset: u64,
        data: &[u8],
        _: WriteFlags,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        match self.volume.write_at(offset, data) {
            Ok(count) => reply.written(count as u32),
            Err(error) => reply.error(errno(error)),
        }
    }

    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        self.sync(reply);
    }

    fn fsync(&self, _: &Request, _: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        self.sync(reply);
    }

    fn syncfs(&self, _: &Request, _: INodeNo, reply: ReplyEmpty) {
        self.sync(reply);
    }
}
