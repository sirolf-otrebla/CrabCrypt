#[path = "linux_image.rs"]
mod image;
#[path = "linux_permissions.rs"]
mod permissions;
mod sector_size;

use crate::Volume;
use image::Image;
use linux_raw_sys::loop_device::{
    LO_FLAGS_AUTOCLEAR, LO_FLAGS_READ_ONLY, LOOP_CONFIGURE, LOOP_CTL_GET_FREE, LOOP_GET_STATUS64,
    loop_config, loop_info64,
};
pub use permissions::default_mount_parent;
use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub struct MountedVolume {
    attachment: Option<Attachment>,
    device: PathBuf,
    mountpoint: PathBuf,
    filesystem: Option<u64>,
}

struct Attachment {
    public_mount: Option<(u64, u64)>,
    device: PathBuf,
    backing: (u64, u64),
    loop_device: Option<File>,
    image: Image,
    volume: Arc<Volume>,
}

fn attach_loop(image: &Path, writable: bool, sector_size: u32) -> io::Result<(File, PathBuf)> {
    let backing = File::options().read(true).write(writable).open(image)?;
    let control = File::open("/dev/loop-control")?;
    // LOOP_CONFIGURE requires all unused fields and reserved bits to be zero.
    let mut config: loop_config = unsafe { std::mem::zeroed() };
    config.fd = backing.as_raw_fd() as u32;
    config.block_size = sector_size;
    config.info.lo_flags = LO_FLAGS_AUTOCLEAR as u32;
    if !writable {
        config.info.lo_flags |= LO_FLAGS_READ_ONLY as u32;
    }

    loop {
        let index = unsafe { libc::ioctl(control.as_raw_fd(), LOOP_CTL_GET_FREE.into()) };
        if index < 0 {
            return Err(io::Error::last_os_error());
        }
        let path = PathBuf::from(format!("/dev/loop{index}"));
        let device = File::options().read(true).write(writable).open(&path)?;
        if unsafe { libc::ioctl(device.as_raw_fd(), LOOP_CONFIGURE.into(), &config) } == 0 {
            return Ok((device, path));
        }
        let error = io::Error::last_os_error();
        // GET_FREE does not reserve the device. Another mount can configure it first.
        if error.raw_os_error() != Some(libc::EBUSY) {
            return Err(error);
        }
    }
}

pub fn mount(volume: Arc<Volume>, mountpoint: &Path) -> io::Result<MountedVolume> {
    let mountpoint = mountpoint.canonicalize()?;
    let mut mounted = mount_device(volume)?;
    let writable = mounted.attachment.as_ref().unwrap().volume.can_write();
    let output = Command::new("/bin/mount")
        .args([
            if writable { "-w" } else { "-r" },
            "-o",
            &permissions::filesystem_options(&mounted.device)?,
            "--",
        ])
        .arg(&mounted.device)
        .arg(&mountpoint)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    let (mount_id, filesystem) = public_mount_identity(&mounted.device, &mountpoint)?;
    mounted.attachment.as_mut().unwrap().public_mount = Some((mount_id, filesystem));
    if mount_identity(&mountpoint)? != (mount_id, filesystem) {
        return Err(io::Error::other(
            "Another filesystem covers the mount point.",
        ));
    }
    mounted.mountpoint = mountpoint;
    mounted.filesystem = Some(filesystem);
    Ok(mounted)
}

pub fn mount_device(volume: Arc<Volume>) -> io::Result<MountedVolume> {
    let sector_size = sector_size::filesystem_sector_size(&volume)?;
    let image = Image::start(Arc::clone(&volume))?;
    let backing = fs::metadata(image.path())?;
    let (loop_device, device) = attach_loop(image.path(), volume.can_write(), sector_size)?;
    Ok(MountedVolume {
        attachment: Some(Attachment {
            public_mount: None,
            device: device.clone(),
            backing: (backing.dev(), backing.ino()),
            loop_device: Some(loop_device),
            image,
            volume,
        }),
        device,
        mountpoint: PathBuf::new(),
        filesystem: None,
    })
}

fn mount_identity(path: &Path) -> io::Result<(u64, u64)> {
    let file = File::open(path)?;
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    let id = info
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
        .ok_or_else(|| io::Error::other("Linux did not report the mount ID"))?;
    Ok((id, file.metadata()?.dev()))
}

// mountinfo escapes space, tab, newline and backslash as three octal digits.
fn mount_path(field: &[u8]) -> PathBuf {
    let mut path = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\'
            && let Some(digits) = field.get(i + 1..i + 4)
            && digits.iter().all(|digit| (b'0'..=b'7').contains(digit))
        {
            path.push(((digits[0] - b'0') << 6) | ((digits[1] - b'0') << 3) | (digits[2] - b'0'));
            i += 4;
        } else {
            path.push(field[i]);
            i += 1;
        }
    }
    OsString::from_vec(path).into()
}

struct MountEntry<'a> {
    id: &'a [u8],
    device: &'a [u8],
    path: &'a [u8],
    source: &'a [u8],
}

fn mount_entries(table: &[u8]) -> impl Iterator<Item = MountEntry<'_>> {
    table.split(|&byte| byte == b'\n').filter_map(|line| {
        let mut fields = line.split(|&byte| byte == b' ');
        let id = fields.next()?;
        let device = fields.nth(1)?;
        let path = fields.nth(1)?;
        fields.find(|field| *field == b"-")?;
        let source = fields.nth(1)?;
        Some(MountEntry {
            id,
            device,
            path,
            source,
        })
    })
}

fn public_mount_identity(device: &Path, path: &Path) -> io::Result<(u64, u64)> {
    let table = fs::read("/proc/self/mountinfo")?;
    mount_entries(&table)
        .find_map(|entry| {
            if mount_path(entry.source) != device || mount_path(entry.path) != path {
                return None;
            }
            let id = std::str::from_utf8(entry.id).ok()?.parse().ok()?;
            let (major, minor) = std::str::from_utf8(entry.device).ok()?.split_once(':')?;
            Some((id, libc::makedev(major.parse().ok()?, minor.parse().ok()?)))
        })
        .ok_or_else(|| {
            io::Error::other("The virtual disk is no longer mounted at the requested path.")
        })
}

fn owned_mount_path(
    id: u64,
    filesystem: u64,
    source: Option<&Path>,
) -> io::Result<Option<PathBuf>> {
    let expected = id.to_string();
    let major_minor = format!("{}:{}", libc::major(filesystem), libc::minor(filesystem));
    let table = fs::read("/proc/self/mountinfo")?;
    Ok(mount_entries(&table)
        .find(|entry| {
            entry.id == expected.as_bytes()
                && entry.device == major_minor.as_bytes()
                && source.is_none_or(|expected| mount_path(entry.source) == expected)
        })
        .map(|entry| mount_path(entry.path)))
}

fn unmount(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::umount2(path.as_ptr(), libc::UMOUNT_NOFOLLOW) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Attachment {
    fn loop_still_bound(&self) -> io::Result<bool> {
        let file = File::open(&self.device)?;
        let mut info = std::mem::MaybeUninit::<loop_info64>::uninit();
        if unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                LOOP_GET_STATUS64.into(),
                info.as_mut_ptr(),
            )
        } < 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                return Ok(false);
            }
            return Err(error);
        }
        let info = unsafe { info.assume_init() };
        Ok((info.lo_device, info.lo_inode) == self.backing)
    }

    fn release_loop(&mut self) -> io::Result<()> {
        if self.loop_device.is_some() {
            if let Some((id, filesystem)) = self.public_mount
                && let Some(path) = owned_mount_path(id, filesystem, Some(&self.device))?
            {
                if mount_identity(&path)? != (id, filesystem) {
                    return Err(io::Error::new(
                        ErrorKind::ResourceBusy,
                        "Another filesystem covers the mount point.",
                    ));
                }
                unmount(&path)?;
            }
            drop(self.loop_device.take());
        }
        if self.loop_still_bound()? {
            return Err(io::Error::new(
                ErrorKind::ResourceBusy,
                "The virtual disk is still in use.",
            ));
        }
        Ok(())
    }

    fn close(&mut self) -> io::Result<()> {
        self.release_loop()?;
        let cleanup = self.image.stop();
        if cleanup.is_err() && self.image.is_running() {
            return cleanup;
        }
        let sync = self.volume.sync();
        cleanup.and(sync).map_err(crate::DetachedError::after_eject)
    }
}

impl MountedVolume {
    pub fn device(&self) -> &Path {
        &self.device
    }
    pub fn mount_point(&self) -> &Path {
        &self.mountpoint
    }
    pub fn filesystem_id(&self) -> Option<u64> {
        self.filesystem
    }
    pub fn is_attached(&self) -> io::Result<bool> {
        match &self.attachment {
            Some(attachment) => match attachment.public_mount {
                Some((id, filesystem)) => {
                    Ok(owned_mount_path(id, filesystem, Some(&self.device))?.is_some())
                }
                None => attachment.loop_still_bound(),
            },
            None => Ok(false),
        }
    }
    pub fn force_detach(&mut self) -> io::Result<()> {
        // VeraCrypt's Unix --force uses normal unmount on Linux, including its busy-file check.
        self.detach()
    }

    pub fn detach(&mut self) -> io::Result<()> {
        if let Some(attachment) = &mut self.attachment {
            let result = attachment.close();
            if result.is_ok()
                || result.as_ref().is_err_and(|e| {
                    e.get_ref()
                        .is_some_and(|cause| cause.is::<crate::DetachedError>())
                })
            {
                self.attachment.take();
            }
            return result;
        }
        Ok(())
    }
}

impl Drop for MountedVolume {
    fn drop(&mut self) {
        if self.detach().is_err()
            && let Some(mut attachment) = self.attachment.take()
        {
            // An open file can keep the filesystem busy after the library caller drops its handle.
            std::thread::spawn(move || {
                while let Err(error) = attachment.close() {
                    if error
                        .get_ref()
                        .is_some_and(|cause| cause.is::<crate::DetachedError>())
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            });
        }
    }
}
