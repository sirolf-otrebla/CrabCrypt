mod apfs_check;
mod bridge;
mod force;
mod maintenance;
#[cfg(target_os = "macos")]
mod writable_bridge;

use crate::Volume;
use crate::apple_media::{disk_changed, registry_id};
pub(crate) use apfs_check::verify_apfs;
use bridge::Bridge;
pub(crate) use maintenance::verify_hfs;
use plist::{Dictionary, Value};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{self, Cursor, Write};
use std::num::NonZeroU64;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub struct MountedVolume {
    source: Option<ImageSource>,
    device: PathBuf,
    mountpoint: PathBuf,
    attachment: Attachment,
    public_image_detached: bool,
}

enum Attachment {
    Filesystem { id: u64, read_only: bool },
    Device { name: CString, id: NonZeroU64 },
}

impl Attachment {
    fn directory_is_read_only(directory: &fs::File) -> io::Result<bool> {
        let mut stat = std::mem::MaybeUninit::uninit();
        // fstatvfs initializes the structure on success for the filesystem behind this directory.
        if unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { stat.assume_init() }.f_flag & libc::ST_RDONLY != 0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EjectMode {
    Normal,
    Force,
    SourceRemoved,
}

enum ImageSource {
    ReadOnly(Bridge),
    #[cfg(target_os = "macos")]
    Writable {
        bridge: writable_bridge::WritableBridge,
        image: String,
    },
}

impl ImageSource {
    fn start(volume: Arc<Volume>, writable: bool) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        if writable {
            let bridge = writable_bridge::WritableBridge::start(volume)?;
            let image = bridge
                .path()
                .canonicalize()?
                .into_os_string()
                .into_string()
                .map_err(|_| io::Error::other("invalid disk image path"))?;
            return Ok(Self::Writable { bridge, image });
        }
        Ok(Self::ReadOnly(Bridge::start(volume)?))
    }

    fn image(&self) -> &str {
        match self {
            Self::ReadOnly(bridge) => &bridge.url,
            #[cfg(target_os = "macos")]
            Self::Writable { image, .. } => image,
        }
    }

    fn eject_mode(&self, force: bool) -> EjectMode {
        let volume = match self {
            Self::ReadOnly(bridge) => bridge.volume(),
            Self::Writable { bridge, .. } => bridge.volume(),
        };
        if volume.is_some_and(Volume::observe_source_removal) {
            EjectMode::SourceRemoved
        } else if force {
            EjectMode::Force
        } else {
            EjectMode::Normal
        }
    }

    fn stop(&mut self) -> io::Result<()> {
        let mode = self.eject_mode(false);
        if let Self::Writable { bridge, .. } = self {
            bridge.stop(mode)?;
        }
        Ok(())
    }
}

pub(crate) fn hdiutil<I, S>(args: I) -> io::Result<Vec<u8>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = Command::new("/usr/bin/hdiutil")
        .args(args)
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .output()?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let kind = match output.status.code() {
            Some(libc::EBUSY) => io::ErrorKind::ResourceBusy,
            _ => io::ErrorKind::Other,
        };
        Err(io::Error::new(
            kind,
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ))
    }
}

fn parse_plist(bytes: &[u8]) -> io::Result<Dictionary> {
    Value::from_reader(Cursor::new(bytes))
        .map_err(io::Error::other)?
        .into_dictionary()
        .ok_or_else(|| io::Error::other("unexpected hdiutil property list"))
}

fn records<'a>(dict: &'a Dictionary, key: &str) -> impl Iterator<Item = &'a Dictionary> {
    dict.get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_dictionary)
}

fn string<'a>(dict: &'a Dictionary, key: &str) -> Option<&'a str> {
    dict.get(key).and_then(Value::as_string)
}

pub fn mount(volume: Arc<Volume>, mountpoint: &Path) -> io::Result<MountedVolume> {
    mount_at_resolved_path(volume, &mountpoint.canonicalize()?)
}

/// Uses the canonical directory selected and validated by the caller.
pub fn mount_at_resolved_path(volume: Arc<Volume>, mountpoint: &Path) -> io::Result<MountedVolume> {
    let writable = volume.can_write();
    attach_volume(volume, Some(mountpoint), writable)
}

/// Exposes the decrypted virtual disk without mounting a filesystem.
pub fn mount_device(volume: Arc<Volume>) -> io::Result<MountedVolume> {
    let writable = volume.can_write();
    attach_volume(volume, None, writable)
}

fn attach_volume(
    volume: Arc<Volume>,
    mountpoint: Option<&Path>,
    writable: bool,
) -> io::Result<MountedVolume> {
    volume
        .source
        .check_mount_sector_size(volume.sector_size())?;
    volume.source.watch_host_unmount()?;
    let sector_size = filesystem_sector_size(&volume)?.to_string();
    let mut source = ImageSource::start(volume, writable)?;
    let result = attach(source.image(), &sector_size, mountpoint, writable);
    match result {
        Ok((device, attachment)) => Ok(MountedVolume {
            source: Some(source),
            device,
            mountpoint: mountpoint.unwrap_or_else(|| Path::new("")).into(),
            attachment,
            public_image_detached: false,
        }),
        Err(error) => {
            detach_owned(source.image())?;
            source.stop()?;
            Err(error)
        }
    }
}

mod sector_size;
use sector_size::filesystem_sector_size;

fn attach(
    url: &str,
    sector_size: &str,
    mountpoint: Option<&Path>,
    writable: bool,
) -> io::Result<(PathBuf, Attachment)> {
    let mut args: Vec<&OsStr> = [
        "attach",
        if writable { "-readwrite" } else { "-readonly" },
        "-noautoopen",
        "-noautofsck",
        "-noverify",
        "-plist",
        "-imagekey",
        "diskimage-class=CRawDiskImage",
        "-blocksize",
        sector_size,
    ]
    .into_iter()
    .map(OsStr::new)
    .collect();
    if let Some(path) = mountpoint {
        args.extend([
            OsStr::new("-mount"),
            OsStr::new("required"),
            OsStr::new("-mountpoint"),
            path.as_os_str(),
        ]);
    } else {
        args.push(OsStr::new("-nomount"));
    }
    args.push(OsStr::new(url));
    let info = parse_plist(&hdiutil(args)?)?;
    let device = records(&info, "system-entities")
        .find_map(|entity| string(entity, "dev-entry"))
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("hdiutil did not return an attached device"))?;
    let attachment = if let Some(mountpoint) = mountpoint {
        let directory = writable.then(|| fs::File::open(mountpoint)).transpose()?;
        let requested = match directory.as_ref() {
            Some(root) => root.metadata()?,
            None => fs::metadata(mountpoint)?,
        };
        // DiskImages can report a different Unicode spelling for the same directory.
        let matches = records(&info, "system-entities")
            .filter_map(|entity| string(entity, "mount-point"))
            .filter_map(|path| fs::metadata(path).ok())
            .any(|reported| (reported.dev(), reported.ino()) == (requested.dev(), requested.ino()));
        if !matches {
            return Err(io::Error::other(
                "hdiutil did not mount the filesystem at the requested path",
            ));
        }
        Attachment::Filesystem {
            id: requested.dev(),
            read_only: match directory.as_ref() {
                Some(root) => Attachment::directory_is_read_only(root)?,
                None => true,
            },
        }
    } else {
        let name = CString::new(crate::source::bsd_disk_name(&device).ok_or_else(disk_changed)?)?;
        let id = NonZeroU64::new(registry_id(&name)).ok_or_else(disk_changed)?;
        // Bind the registry ID to our DiskImages backing before polling the BSD name.
        if find_image(url)?.is_none_or(|image| image.device != device)
            || registry_id(&name) != id.get()
        {
            return Err(disk_changed());
        }
        Attachment::Device { name, id }
    };
    Ok((device, attachment))
}

pub(crate) struct OwnedImage {
    pub(crate) device: PathBuf,
    pub(crate) mountpoint: Option<PathBuf>,
    mounted_device: Option<PathBuf>,
}

pub(crate) fn find_image(url: &str) -> io::Result<Option<OwnedImage>> {
    let inventory = parse_plist(&hdiutil(["info", "-plist"])?)?;
    let Some(image) =
        records(&inventory, "images").find(|im| string(im, "image-path") == Some(url))
    else {
        return Ok(None);
    };
    let device = records(image, "system-entities")
        .find_map(|e| string(e, "dev-entry"))
        .ok_or_else(|| io::Error::other("hdiutil inventory entry missing image device"))?;
    let mounted = records(image, "system-entities").find(|e| string(e, "mount-point").is_some());
    let mountpoint = mounted
        .and_then(|e| string(e, "mount-point"))
        .map(PathBuf::from);
    let mounted_device = mounted
        .and_then(|e| string(e, "dev-entry"))
        .map(PathBuf::from);
    Ok(Some(OwnedImage {
        device: device.into(),
        mountpoint,
        mounted_device,
    }))
}

pub(crate) fn detach_owned(url: &str) -> io::Result<()> {
    let Some(image) = find_image(url)? else {
        return Ok(());
    };
    let result = if let Some(path) = image.mountpoint {
        hdiutil([OsStr::new("detach"), path.as_os_str()]).map(|_| ())
    } else {
        eject_unmounted(url, &image.device)
    };
    match result {
        Err(_) if find_image(url)?.is_none() => Ok(()),
        result => result,
    }
}

fn eject_unmounted(url: &str, device: &Path) -> io::Result<()> {
    let disk = fs::File::open(device)?;
    // Bind the open descriptor to this image before requesting ejection.
    // Disk Arbitration can recycle a BSD device name after a Finder eject.
    let Some(image) = find_image(url)? else {
        return Ok(());
    };
    if image.device != device || image.mountpoint.is_some() {
        return Err(io::Error::other(
            "disk image attachment changed during eject",
        ));
    }
    // Darwin sys/disk.h: DKIOCEJECT = _IO('d', 21), with no argument.
    const DKIOCEJECT: libc::c_ulong = 0x2000_6415;
    if unsafe { libc::ioctl(disk.as_raw_fd(), DKIOCEJECT) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl MountedVolume {
    pub fn device(&self) -> &Path {
        &self.device
    }
    /// Returns an empty path for a device-only attachment.
    pub fn mount_point(&self) -> &Path {
        &self.mountpoint
    }

    pub fn filesystem_id(&self) -> Option<u64> {
        match self.attachment {
            Attachment::Filesystem { id, .. } => Some(id),
            Attachment::Device { .. } => None,
        }
    }

    pub fn filesystem_read_only(&self) -> Option<bool> {
        match self.attachment {
            Attachment::Filesystem { read_only, .. } => Some(read_only),
            Attachment::Device { .. } => None,
        }
    }

    pub fn is_attached(&self) -> io::Result<bool> {
        if self.public_image_detached {
            return Ok(false);
        }
        match &self.attachment {
            Attachment::Filesystem { id, .. } => match fs::metadata(&self.mountpoint) {
                Ok(meta) => Ok(meta.dev() == *id),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            },
            Attachment::Device { name, id } => {
                Ok(self.source.is_some() && registry_id(name) == id.get())
            }
        }
    }

    pub fn force_detach(&mut self) -> io::Result<()> {
        self.detach_volume(true, || {})
    }

    pub fn public_image_detached(&self) -> bool {
        self.public_image_detached
    }

    pub fn detach(&mut self) -> io::Result<()> {
        self.detach_volume(false, || {})
    }

    /// Calls `disk_detached` after DiskImages releases the disk and before flushing the private bridge.
    pub fn detach_volume(&mut self, force: bool, disk_detached: impl FnOnce()) -> io::Result<()> {
        let filesystem = self.filesystem_id();
        let Some(source) = &mut self.source else {
            return Ok(());
        };
        let mode = source.eject_mode(force);
        if !self.public_image_detached
            && mode != EjectMode::Normal
            && let Some(image) = find_image(source.image())?
            && let Some(path) = image.mountpoint
        {
            let root = fs::File::open(&path)?;
            let identity = root.metadata()?.dev();
            if filesystem.is_some_and(|expected| identity != expected) {
                return Err(io::Error::other(
                    "The mounted filesystem changed before force eject",
                ));
            }
            let current = find_image(source.image())?;
            if current.as_ref().is_none_or(|current| {
                current.device != image.device || current.mountpoint.as_ref() != Some(&path)
            }) || fs::metadata(&path)?.dev() != identity
            {
                return Err(io::Error::other(
                    "The disk image changed before force eject",
                ));
            }
            let device = image
                .mounted_device
                .as_deref()
                .ok_or_else(|| io::Error::other("The mounted image has no filesystem device."))?;
            force::unmount(root, Some(device), |root| {
                if mode == EjectMode::Force && matches!(source, ImageSource::Writable { .. }) {
                    force::sync(root)?;
                }
                Ok(())
            })?;
        }
        if !self.public_image_detached {
            detach_owned(source.image())?;
            self.public_image_detached = true;
            disk_detached();
        }
        let stopped = match source {
            ImageSource::Writable { bridge, .. } => bridge.stop(mode),
            ImageSource::ReadOnly(bridge) => bridge.volume().map_or(Ok(()), |volume| {
                volume.observe_source_removal();
                volume.source.check_host_connection()
            }),
        };
        if stopped.is_err()
            && matches!(source, ImageSource::Writable { bridge, .. } if bridge.is_serving())
        {
            // A pre-unmount error leaves the private filesystem and its clients live.
            return stopped;
        }
        self.source.take();
        stopped.map_err(crate::DetachedError::after_eject)
    }
}

impl Drop for MountedVolume {
    fn drop(&mut self) {
        if let Err(error) = self.detach() {
            let _ = writeln!(
                io::stderr().lock(),
                "Could not eject CrabCrypt image: {error}"
            );
            #[cfg(target_os = "macos")]
            if let Some(mut source) = self.source.take() {
                // Keep serving an image dropped while a filesystem client still has files open.
                std::thread::spawn(move || {
                    while let Err(error) = detach_owned(source.image()) {
                        if error.kind() != io::ErrorKind::ResourceBusy {
                            eprintln!("Could not eject CrabCrypt image: {error}");
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_secs(1));
                    }
                    if let Err(error) = source.stop() {
                        eprintln!("Could not flush CrabCrypt image: {error}");
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OpenOptions, Prf};

    #[test]
    #[ignore = "uses two disposable device-only DiskImages attachments on macOS"]
    fn device_only_liveness_tracks_the_original_attachment() -> io::Result<()> {
        let host = tempfile::tempdir()?;
        let path = host.path().join("device-only.hc");
        fs::copy("tests/fixtures/test.sha512.hc", &path)?;
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Arc::new(Volume::open(&path, b"test", &options)?);
        let mut original = mount_device(Arc::clone(&volume))?;
        assert!(original.is_attached()?);
        detach_owned(original.source.as_ref().unwrap().image())?;
        assert!(!original.is_attached()?);

        let mut replacement = mount_device(volume)?;
        assert_eq!(original.device(), replacement.device());
        assert!(replacement.is_attached()?);
        assert!(!original.is_attached()?);
        original.detach()?;
        assert!(replacement.is_attached()?);
        replacement.detach()?;
        assert!(!replacement.is_attached()?);
        Ok(())
    }

    #[test]
    #[ignore = "uses DiskImages to mount a disposable read-only fixture in an accented folder"]
    fn accented_mount_folder_matches_the_diskimages_directory() -> io::Result<()> {
        let host = tempfile::tempdir()?;
        let directory = host.path().join("mount folder & café");
        fs::create_dir(&directory)?;
        let volume = Volume::open(
            Path::new("tests/fixtures/test.sha512.hc"),
            b"test",
            &OpenOptions {
                prf: Some(Prf::Sha512),
                ..Default::default()
            },
        )?;
        let expected = directory.canonicalize()?;
        let mut mounted = mount(Arc::new(volume), &directory)?;
        assert_eq!(mounted.mount_point(), expected);
        assert_eq!(
            mounted.filesystem_id(),
            Some(fs::metadata(&directory)?.dev())
        );
        assert_eq!(fs::read(directory.join("Dummy.txt"))?, b"Dummy");
        mounted.detach()?;
        assert_eq!(directory.read_dir()?.count(), 0);
        Ok(())
    }

    #[test]
    #[ignore = "force-ejects a disposable parent with a nested mount and an open container"]
    fn forced_parent_eject_preserves_nested_mounts_and_revokes_open_files() -> io::Result<()> {
        let host = tempfile::tempdir()?;
        let copy = host.path().join("outer.hc");
        let fixture = Path::new("tests/fixtures/test.sha512.hc");
        let create = crate::CreationOptions {
            filesystem: crate::VolumeFilesystem::HfsPlus,
            quick: true,
            ..Default::default()
        };
        crate::create_file(&copy, 64 << 20, b"test", &create, |_, _| {})?;
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let outer_volume = Volume::open_writable(&copy, b"test", &options)?;
        let outer_folder = host.path().join("outer");
        fs::create_dir(&outer_folder)?;
        let mut outer = mount(Arc::new(outer_volume), &outer_folder)
            .map_err(|error| io::Error::other(format!("mounting outer fixture: {error}")))?;
        let inner_folder = outer.mount_point().join("Inner");
        fs::create_dir(&inner_folder)?;
        let inner_volume = Volume::open(fixture, b"test", &options)?;
        let mut inner = mount(Arc::new(inner_volume), &inner_folder)
            .map_err(|error| io::Error::other(format!("mounting inner fixture: {error}")))?;
        assert_eq!(
            outer.force_detach().unwrap_err().kind(),
            io::ErrorKind::ResourceBusy
        );
        assert!(inner.is_attached()? && outer.is_attached()?);
        assert_eq!(fs::read(inner.mount_point().join("Dummy.txt"))?, b"Dummy");
        inner.detach()?;

        let container = outer.mount_point().join("Contained.hc");
        fs::copy(fixture, &container)?;
        let independent = host.path().join("independent");
        fs::create_dir(&independent)?;
        let source = Arc::new(Volume::open(&container, b"test", &options)?);
        let mut hosted = mount(Arc::clone(&source), &independent)?;
        fs::rename(&container, outer.mount_point().join("Renamed.hc"))?;
        assert!(!source.observe_source_removal());
        assert_eq!(fs::read(hosted.mount_point().join("Dummy.txt"))?, b"Dummy");

        let error = hosted
            .detach_volume(false, || outer.force_detach().unwrap())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert!(error.get_ref().unwrap().is::<crate::DetachedError>());
        assert!(source.observe_source_removal());
        assert!(!hosted.is_attached()?);
        Ok(())
    }

    #[test]
    #[ignore = "injects a private filesystem flush error while a client holds a disposable image open"]
    fn failed_private_flush_retains_the_mount_until_its_client_closes() -> io::Result<()> {
        use std::os::unix::fs::FileExt;
        let host = tempfile::tempdir()?;
        let file = host.path().join("copy.hc");
        fs::copy("tests/fixtures/test.sha512.hc", &file)?;
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Volume::open_writable(&file, b"test", &options)?;
        let public = host.path().join("mounted");
        fs::create_dir(&public)?;
        let mut mounted = mount(Arc::new(volume), &public)?;
        let Some(ImageSource::Writable { bridge, image }) = &mut mounted.source else {
            unreachable!()
        };
        let image = image.clone();
        let held = fs::File::options()
            .read(true)
            .write(true)
            .open(bridge.path())?;
        bridge.set_force_sync(|_| Err(io::Error::from_raw_os_error(libc::EIO)));
        let error = mounted.force_detach().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert!(!mounted.is_attached()?);
        assert!(find_image(&image)?.is_none());
        let offset = held.metadata()?.len() - 4;
        held.write_all_at(b"keep", offset)?;
        held.sync_all()?;
        assert_eq!(
            mounted.detach().unwrap_err().kind(),
            io::ErrorKind::ResourceBusy
        );
        drop(held);
        mounted.detach()?;
        assert!(!Path::new(&image).exists());
        let reopened = Volume::open(&file, b"test", &options)?;
        let mut saved = [0; 4];
        assert_eq!(reopened.read_at(offset, &mut saved)?, saved.len());
        assert_eq!(&saved, b"keep");
        Ok(())
    }

    #[test]
    #[ignore = "injects backing write failures while ejecting disposable encrypted images"]
    fn failed_final_write_is_terminal_and_releases_the_volume() -> io::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static FLUSHES: AtomicUsize = AtomicUsize::new(0);
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        for earlier in [false, true] {
            let host = tempfile::tempdir()?;
            let file = host.path().join("copy.hc");
            fs::copy("tests/fixtures/test.sha512.hc", &file)?;
            let volume = Arc::new(Volume::open_writable(&file, b"test", &options)?);
            let owner = Arc::downgrade(&volume);
            let public = host.path().join("mounted");
            fs::create_dir(&public)?;
            let mut mounted = mount(volume, &public)?;
            let Some(ImageSource::Writable { bridge, image }) = &mut mounted.source else {
                panic!("expected a writable image");
            };
            let image = image.clone();
            let private = bridge.path().parent().unwrap().parent().unwrap().to_owned();
            let message = if earlier {
                bridge.record_backing_write_failure(io::Error::other("first backing failure"));
                bridge.record_backing_write_failure(io::Error::other("second backing failure"));
                bridge.set_final_sync(|volume| {
                    FLUSHES.fetch_add(1, Ordering::Relaxed);
                    volume.sync()
                });
                "Earlier encrypted write failed: first backing failure"
            } else {
                bridge.set_final_sync(|_| {
                    FLUSHES.fetch_add(1, Ordering::Relaxed);
                    Err(io::Error::from_raw_os_error(libc::EIO))
                });
                "Final write to the encrypted volume failed"
            };

            let error = mounted.detach().unwrap_err();
            assert!(
                error
                    .get_ref()
                    .is_some_and(|e| e.is::<crate::DetachedError>())
            );
            assert!(error.to_string().contains(message), "{error}");
            assert!(!mounted.is_attached()?);
            assert!(find_image(&image)?.is_none());
            assert!(!private.exists());
            assert!(
                owner.upgrade().is_none(),
                "the encrypted backing is still open"
            );
            mounted.detach()?;
        }
        assert_eq!(FLUSHES.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[test]
    #[ignore = "holds a disposable read-only macOS disk image busy while its owner is dropped"]
    fn busy_read_only_mount_remains_readable_until_last_handle_closes() -> io::Result<()> {
        use std::io::Read;
        use std::time::{Duration, Instant};
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Arc::new(Volume::open(
            Path::new("tests/fixtures/test.sha512.hc"),
            b"test",
            &options,
        )?);
        let owner = Arc::downgrade(&volume);
        let dir = tempfile::tempdir()?;
        let mut mounted = mount(volume, dir.path())?;
        let url = mounted.source.as_ref().unwrap().image().to_owned();
        let mut open = fs::File::open(mounted.mount_point().join("Dummy.txt"))?;
        assert_eq!(
            mounted.detach().unwrap_err().kind(),
            io::ErrorKind::ResourceBusy
        );
        drop(mounted);
        assert!(
            owner.upgrade().is_some(),
            "busy drop released the encrypted backing"
        );
        let mut contents = Vec::new();
        open.read_to_end(&mut contents)?;
        assert_eq!(contents, b"Dummy");
        drop(open);
        let deadline = Instant::now() + Duration::from_secs(15);
        while owner.upgrade().is_some() {
            assert!(
                Instant::now() < deadline,
                "read-only backing still held after close"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(find_image(&url)?.is_none());
        Ok(())
    }

    #[test]
    #[ignore = "mounts and unmounts a disposable read-only macOS disk image"]
    fn plain_unmount_releases_the_backing_image_on_drop() {
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Volume::open(
            Path::new("tests/fixtures/test.sha512.hc"),
            b"test",
            &options,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mounted = mount(Arc::new(volume), dir.path()).unwrap();
        let url = mounted.source.as_ref().unwrap().image().to_owned();
        let status = Command::new("/usr/sbin/diskutil")
            .arg("unmount")
            .arg(mounted.mount_point())
            .status()
            .unwrap();
        assert!(status.success());
        assert!(!mounted.is_attached().unwrap());
        assert!(find_image(&url).unwrap().unwrap().mountpoint.is_none());
        drop(mounted);
        assert!(find_image(&url).unwrap().is_none());
    }
}
