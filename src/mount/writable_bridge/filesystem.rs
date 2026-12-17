use crate::Volume;
use nfs3_server::nfs3_types::nfs3::{
    FSF3_CANSETTIME, FSINFO3resok, Nfs3Option, createverf3, fattr3, filename3, ftype3, nfspath3,
    nfsstat3, nfstime3, sattr3, set_atime, set_mtime, specdata3, stable_how,
};
use nfs3_server::vfs::{
    DirEntryPlus, FileHandleU64 as Handle, NextResult, NfsFileSystem, NfsReadFileSystem,
    ReadDirPlusIterator,
};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub(super) const FILE_NAME: &str = "volume.img";
pub(super) const MAX_TRANSFER: u32 = 1024 * 1024;
const ROOT: u64 = 1;
const IMAGE: u64 = 2;

#[derive(Clone, Copy)]
struct Times {
    accessed: nfstime3,
    modified: nfstime3,
    changed: nfstime3,
}

pub(super) struct ImageFilesystem {
    volume: Arc<Volume>,
    root_times: Times,
    image_times: Mutex<Times>,
    write_failure: Mutex<Option<io::Error>>,
}

impl ImageFilesystem {
    pub(super) fn new(volume: Arc<Volume>) -> Self {
        let now = timestamp();
        let times = Times {
            accessed: now,
            modified: now,
            changed: now,
        };
        Self {
            volume,
            root_times: times,
            image_times: Mutex::new(times),
            write_failure: Mutex::new(None),
        }
    }

    pub(super) fn take_write_failure(&self) -> io::Result<()> {
        self.write_failure
            .lock()
            .unwrap()
            .take()
            .map_or(Ok(()), Err)
    }

    pub(super) fn record_write_failure(&self, action: &str, error: io::Error) -> nfsstat3 {
        if error
            .get_ref()
            .is_some_and(|cause| cause.is::<crate::HiddenWriteBlocked>())
        {
            return nfsstat3::NFS3ERR_IO;
        }
        let status = io_status(&error);
        self.write_failure.lock().unwrap().get_or_insert_with(|| {
            io::Error::new(
                error.kind(),
                format!("Earlier encrypted {action} failed: {error}"),
            )
        });
        status
    }

    fn attributes(&self, id: &Handle) -> Result<fattr3, nfsstat3> {
        let (type_, mode, size, nlink) = match id.as_u64() {
            ROOT => (ftype3::NF3DIR, 0o700, 0, 2),
            IMAGE => (ftype3::NF3REG, 0o600, self.volume.len(), 1),
            _ => return Err(nfsstat3::NFS3ERR_STALE),
        };
        let times = if id.as_u64() == ROOT {
            self.root_times
        } else {
            *self.image_times.lock().unwrap()
        };
        Ok(fattr3 {
            type_,
            mode,
            size,
            nlink,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            used: size,
            rdev: specdata3::default(),
            fsid: ROOT,
            fileid: id.as_u64(),
            atime: times.accessed,
            mtime: times.modified,
            ctime: times.changed,
        })
    }
}

fn timestamp() -> nfstime3 {
    nfstime3::try_from(SystemTime::now()).unwrap_or_default()
}

fn require(id: &Handle, required: u64) -> Result<(), nfsstat3> {
    match id.as_u64() {
        value if value == required => Ok(()),
        ROOT => Err(nfsstat3::NFS3ERR_ISDIR),
        IMAGE => Err(nfsstat3::NFS3ERR_NOTDIR),
        _ => Err(nfsstat3::NFS3ERR_STALE),
    }
}

fn io_status(error: &io::Error) -> nfsstat3 {
    match error.kind() {
        io::ErrorKind::StorageFull => nfsstat3::NFS3ERR_NOSPC,
        io::ErrorKind::ReadOnlyFilesystem => nfsstat3::NFS3ERR_ROFS,
        io::ErrorKind::PermissionDenied => nfsstat3::NFS3ERR_ACCES,
        _ => nfsstat3::NFS3ERR_IO,
    }
}

struct Directory(Option<DirEntryPlus<Handle>>);
impl ReadDirPlusIterator<Handle> for Directory {
    async fn next(&mut self) -> NextResult<DirEntryPlus<Handle>> {
        self.0.take().map_or(NextResult::Eof, NextResult::Ok)
    }
}

impl NfsReadFileSystem for ImageFilesystem {
    type Handle = Handle;

    fn root_dir(&self) -> Handle {
        ROOT.into()
    }

    async fn lookup(&self, dir: &Handle, name: &filename3<'_>) -> Result<Handle, nfsstat3> {
        require(dir, ROOT)?;
        if name.0.as_ref() == FILE_NAME.as_bytes() {
            Ok(IMAGE.into())
        } else {
            Err(nfsstat3::NFS3ERR_NOENT)
        }
    }

    async fn getattr(&self, id: &Handle) -> Result<fattr3, nfsstat3> {
        self.attributes(id)
    }

    async fn read(
        &self,
        id: &Handle,
        offset: u64,
        count: u32,
    ) -> Result<(Vec<u8>, bool), nfsstat3> {
        require(id, IMAGE)?;
        let remaining = self.volume.len().saturating_sub(offset);
        let mut bytes = vec![0; u64::from(count.min(MAX_TRANSFER)).min(remaining) as usize];
        let count = self
            .volume
            .read_at(offset, &mut bytes)
            .map_err(|error| io_status(&error))?;
        bytes.truncate(count);
        self.image_times.lock().unwrap().accessed = timestamp();
        Ok((bytes, count as u64 == remaining))
    }

    async fn readdirplus(
        &self,
        dir: &Handle,
        cookie: u64,
    ) -> Result<impl ReadDirPlusIterator<Handle>, nfsstat3> {
        require(dir, ROOT)?;
        let entry = match cookie {
            0 => Some(DirEntryPlus {
                fileid: IMAGE,
                name: FILE_NAME.as_bytes().into(),
                cookie: IMAGE,
                name_attributes: Some(self.attributes(&IMAGE.into())?),
                name_handle: Some(IMAGE.into()),
            }),
            IMAGE => None,
            _ => return Err(nfsstat3::NFS3ERR_BAD_COOKIE),
        };
        Ok(Directory(entry))
    }

    async fn readlink(&self, _id: &Handle) -> Result<nfspath3<'_>, nfsstat3> {
        Err(nfsstat3::NFS3ERR_INVAL)
    }

    async fn fsinfo(&self, id: &Handle) -> Result<FSINFO3resok, nfsstat3> {
        Ok(FSINFO3resok {
            obj_attributes: Nfs3Option::Some(self.attributes(id)?),
            rtmax: MAX_TRANSFER,
            rtpref: MAX_TRANSFER,
            rtmult: 512,
            wtmax: MAX_TRANSFER,
            wtpref: MAX_TRANSFER,
            wtmult: 512,
            dtpref: 4096,
            maxfilesize: self.volume.len(),
            time_delta: nfstime3 {
                seconds: 0,
                nseconds: 1,
            },
            properties: FSF3_CANSETTIME,
        })
    }
}

impl NfsFileSystem for ImageFilesystem {
    async fn write(
        &self,
        id: &Handle,
        offset: u64,
        data: &[u8],
        stable: stable_how,
    ) -> Result<(fattr3, stable_how), nfsstat3> {
        require(id, IMAGE)?;
        if offset > self.volume.len() || data.len() as u64 > self.volume.len() - offset {
            return Err(nfsstat3::NFS3ERR_FBIG);
        }
        let count = self
            .volume
            .write_at(offset, data)
            .map_err(|error| self.record_write_failure("write", error))?;
        if count != data.len() {
            return Err(nfsstat3::NFS3ERR_IO);
        }
        if stable != stable_how::UNSTABLE {
            self.volume
                .sync()
                .map_err(|error| self.record_write_failure("flush", error))?;
        }
        {
            let mut times = self.image_times.lock().unwrap();
            times.modified = timestamp();
            times.changed = times.modified;
        }
        Ok((self.attributes(id)?, stable))
    }

    async fn commit(&self, id: &Handle, _offset: u64, _count: u32) -> Result<(), nfsstat3> {
        require(id, IMAGE)?;
        self.volume
            .sync()
            .map_err(|error| self.record_write_failure("flush", error))
    }

    async fn setattr(&self, id: &Handle, attr: sattr3) -> Result<fattr3, nfsstat3> {
        let original = self.attributes(id)?;
        if let Nfs3Option::Some(size) = attr.size
            && size != original.size
        {
            return Err(nfsstat3::NFS3ERR_FBIG);
        }
        if matches!(attr.mode, Nfs3Option::Some(m) if m != original.mode)
            || matches!(attr.uid, Nfs3Option::Some(uid) if uid != original.uid)
            || matches!(attr.gid, Nfs3Option::Some(gid) if gid != original.gid)
        {
            return Err(nfsstat3::NFS3ERR_PERM);
        }
        if !matches!(attr.atime, set_atime::DONT_CHANGE)
            || !matches!(attr.mtime, set_mtime::DONT_CHANGE)
        {
            require(id, IMAGE)?;
            let now = timestamp();
            let mut times = self.image_times.lock().unwrap();
            times.accessed = match attr.atime {
                set_atime::DONT_CHANGE => times.accessed,
                set_atime::SET_TO_SERVER_TIME => now,
                set_atime::SET_TO_CLIENT_TIME(value) => value,
            };
            times.modified = match attr.mtime {
                set_mtime::DONT_CHANGE => times.modified,
                set_mtime::SET_TO_SERVER_TIME => now,
                set_mtime::SET_TO_CLIENT_TIME(value) => value,
            };
            times.changed = now;
        }
        self.attributes(id)
    }
    async fn create(
        &self,
        _: &Handle,
        _: &filename3<'_>,
        _: sattr3,
    ) -> Result<(Handle, fattr3), nfsstat3> {
        Err(nfsstat3::NFS3ERR_ACCES)
    }
    async fn create_exclusive(
        &self,
        _: &Handle,
        _: &filename3<'_>,
        _: createverf3,
    ) -> Result<Handle, nfsstat3> {
        Err(nfsstat3::NFS3ERR_ACCES)
    }
    async fn mkdir(&self, _: &Handle, _: &filename3<'_>) -> Result<(Handle, fattr3), nfsstat3> {
        Err(nfsstat3::NFS3ERR_ACCES)
    }
    async fn remove(&self, _: &Handle, _: &filename3<'_>) -> Result<(), nfsstat3> {
        Err(nfsstat3::NFS3ERR_ACCES)
    }
    async fn rename<'a>(
        &self,
        _: &Handle,
        _: &filename3<'a>,
        _: &Handle,
        _: &filename3<'a>,
    ) -> Result<(), nfsstat3> {
        Err(nfsstat3::NFS3ERR_ACCES)
    }
    async fn symlink<'a>(
        &self,
        _: &Handle,
        _: &filename3<'a>,
        _: &nfspath3<'a>,
        _: &sattr3,
    ) -> Result<(Handle, fattr3), nfsstat3> {
        Err(nfsstat3::NFS3ERR_ACCES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OpenOptions, Prf};

    #[tokio::test]
    async fn a_single_protected_nfs_request_rejects_every_byte_with_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("outer.hc");
        let original = std::fs::read("tests/fixtures/outer-hidden.hc").unwrap();
        std::fs::write(&copy, &original).unwrap();
        let volume = Volume::open_writable_protected(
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
        )
        .unwrap();
        let filesystem = ImageFilesystem::new(Arc::new(volume));
        let image = IMAGE.into();
        for (offset, size) in [(128 * 1024 - 512, 1024), (1024, 512)] {
            assert_eq!(
                filesystem
                    .write(&image, offset, &vec![b'X'; size], stable_how::FILE_SYNC)
                    .await
                    .unwrap_err(),
                nfsstat3::NFS3ERR_IO
            );
        }
        assert!(std::fs::read(&copy).unwrap() == original);
        filesystem.take_write_failure().unwrap();
        assert_eq!(
            io_status(&io::Error::from_raw_os_error(libc::EROFS)),
            nfsstat3::NFS3ERR_ROFS
        );
    }

    #[tokio::test]
    async fn fixed_image_honors_nfs_write_and_eof_contracts() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("disk.hc");
        std::fs::copy("tests/fixtures/test.sha512.hc", &copy).unwrap();
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Volume::open_writable(&copy, b"test", &options).unwrap();
        let size = volume.len();
        let filesystem = ImageFilesystem::new(Arc::new(volume));
        let root = filesystem.root_dir();
        let root_mtime = filesystem.getattr(&root).await.unwrap().mtime;
        let id = filesystem
            .lookup(&root, &FILE_NAME.as_bytes().into())
            .await
            .unwrap();
        assert_eq!(filesystem.fsinfo(&id).await.unwrap().maxfilesize, size);

        for stability in [
            stable_how::UNSTABLE,
            stable_how::DATA_SYNC,
            stable_how::FILE_SYNC,
        ] {
            let (attrs, confirmed) = filesystem
                .write(&id, size - 2, b"ok", stability)
                .await
                .unwrap();
            assert_eq!(attrs.size, size);
            assert_eq!(confirmed, stability);
        }
        assert_eq!(
            filesystem
                .write(&id, size - 1, b"xx", stable_how::FILE_SYNC)
                .await
                .unwrap_err(),
            nfsstat3::NFS3ERR_FBIG
        );
        filesystem.commit(&id, size - 2, 0).await.unwrap();
        assert_eq!(
            filesystem.read(&id, size - 2, 4).await.unwrap(),
            (b"ok".to_vec(), true)
        );
        assert_eq!(filesystem.read(&id, size, 4).await.unwrap(), (vec![], true));
        assert_eq!(filesystem.getattr(&root).await.unwrap().mtime, root_mtime);
    }
}
