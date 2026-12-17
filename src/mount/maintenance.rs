mod guard;

use super::{ImageSource, MountedVolume, attach_volume, hdiutil, parse_plist, records, string};
use crate::Volume;
use crate::apple_media::{apfs_container_for_store, diskutil_plist};
use guard::EjectGuard;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub(crate) fn verify_hfs(volume: Arc<Volume>) -> io::Result<()> {
    let mut mounted = attach_volume(volume, None, false)?;
    let checked = mounted.check_filesystem(false).map(|_| ());
    let detached = mounted.detach();
    checked.and(detached)
}

struct PinnedFilesystem {
    node: PathBuf,
    _arbitration: EjectGuard,
}

struct MountedFilesystem {
    device: PathBuf,
    root: std::fs::Metadata,
}

impl MountedFilesystem {
    fn open_root(mountpoint: &Path, expected_filesystem: u64) -> io::Result<Self> {
        let file = File::open(mountpoint)?;
        let root = file.metadata()?;
        if root.dev() != expected_filesystem {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                "The selected filesystem changed.",
            ));
        }
        let mut stat = std::mem::MaybeUninit::uninit();
        if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        // Darwin returns a NUL-terminated mount source in f_mntfromname.
        let name = unsafe { CStr::from_ptr(stat.f_mntfromname.as_ptr()) };
        let device = PathBuf::from(OsStr::from_bytes(name.to_bytes()));
        Ok(Self { device, root })
    }

    fn matches_root(&self, path: &Path) -> bool {
        std::fs::metadata(path).is_ok_and(|reported| {
            reported.dev() == self.root.dev() && reported.ino() == self.root.ino()
        })
    }
}

impl MountedVolume {
    /// Runs macOS filesystem verification or repair on this attachment's filesystem.
    pub fn check_filesystem(&self, repair: bool) -> io::Result<String> {
        let target = self.maintenance_target(repair)?;
        run_diskutil(&target.node, repair)
    }

    fn maintenance_target(&self, repair: bool) -> io::Result<PinnedFilesystem> {
        let detached = || {
            io::Error::new(
                ErrorKind::NotFound,
                "The selected filesystem is no longer mounted.",
            )
        };
        let source = self.source.as_ref().ok_or_else(detached)?;
        if repair && !matches!(source, ImageSource::Writable { bridge, .. } if bridge.can_write()) {
            return Err(io::Error::new(
                ErrorKind::ReadOnlyFilesystem,
                "Repair requires a writable volume. Check Filesystem is available in read-only mode.",
            ));
        }
        let mounted = self
            .filesystem_id()
            .map(|filesystem| MountedFilesystem::open_root(self.mount_point(), filesystem))
            .transpose()?;
        let node = mounted
            .as_ref()
            .map_or_else(|| self.device(), |filesystem| filesystem.device.as_path());
        let name = node
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(detached)?;
        if node.parent() != Some(Path::new("/dev")) || !name.starts_with("disk") {
            return Err(detached());
        }
        // Darwin denies a second open of a mounted block vnode. Pin its raw IOMedia node.
        let raw = Path::new("/dev").join(format!("r{name}"));
        let pin = File::open(&raw).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("Cannot pin the selected virtual device: {error}"),
            )
        })?;
        let inventory = parse_plist(&hdiutil(["info", "-plist"])?)?;
        let image = records(&inventory, "images")
            .find(|image| string(image, "image-path") == Some(source.image()))
            .ok_or_else(detached)?;
        let entities = || {
            records(image, "system-entities").filter(|entity| string(entity, "dev-entry").is_some())
        };
        let owns_node = entities().any(|entity| {
            string(entity, "dev-entry").map(Path::new) == Some(node)
                && match (&mounted, string(entity, "mount-point")) {
                    (Some(filesystem), Some(path)) => filesystem.matches_root(Path::new(path)),
                    (None, None) => true,
                    _ => false,
                }
        });
        let pinned = pin.metadata()?;
        if !owns_node
            || !pinned.file_type().is_char_device()
            || pinned.rdev() != std::fs::metadata(&raw)?.rdev()
        {
            return Err(detached());
        }
        if mounted.is_none() {
            require_filesystem(name, entities().nth(1).is_some())?;
        }
        // fsck_msdos needs exclusive device access for repair. Hand eject protection
        // to Disk Arbitration before the temporary raw descriptor closes.
        let image = CString::new(self.device().as_os_str().as_bytes())?;
        let filesystem = CString::new(node.as_os_str().as_bytes())?;
        let arbitration = EjectGuard::hold(&image, &filesystem).ok_or_else(|| {
            io::Error::other("Could not retain the virtual device during filesystem maintenance.")
        })?;
        Ok(PinnedFilesystem {
            node: node.to_owned(),
            _arbitration: arbitration,
        })
    }
}

fn require_filesystem(device: &str, additional_devices: bool) -> io::Result<()> {
    let disk = diskutil_plist(&["info", "-plist", device])?;
    // A device-only APFS image lists its synthesized container and volumes as additional devices.
    if apfs_container_for_store(&disk, device)?.is_some() {
        return Ok(());
    }
    if additional_devices {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "This device has partitions. Mount the filesystem you want to check or repair.",
        ));
    }
    if string(&disk, "FilesystemType").is_none_or(str::is_empty) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "macOS could not identify a filesystem on the attached virtual device.",
        ));
    }
    Ok(())
}
fn run_diskutil(target: &Path, repair: bool) -> io::Result<String> {
    let verb = if repair {
        "repairVolume"
    } else {
        "verifyVolume"
    };
    let output = Command::new("/usr/sbin/diskutil")
        .arg(verb)
        .arg(target)
        .output()?;
    let mut report = String::from_utf8_lossy(&output.stdout).into_owned();
    report.push_str(&String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "diskutil {verb} failed ({})\n{}",
            output.status,
            report.trim_end()
        )));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CreationOptions, OpenOptions, Prf, Volume, VolumeFilesystem, create_file};
    use std::{fs, sync::Arc};

    #[test]
    #[ignore = "repairs a disposable APFS allocation inconsistency without mounting its filesystem"]
    fn macos_maintains_device_only_apfs_container() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("APFS.hc");
        let password = b"public APFS maintenance fixture";
        create_file(
            &path,
            64 << 20,
            password,
            &CreationOptions {
                filesystem: VolumeFilesystem::Apfs,
                quick: true,
                pim: 1,
                ..Default::default()
            },
            |_, _| {},
        )?;
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            pim: 1,
            ..Default::default()
        };
        let volume = Arc::new(Volume::open_writable(&path, password, &options)?);
        let mut anchor = [0; 512];
        volume.read_at(0, &mut anchor)?;
        assert_eq!(&anchor[32..36], b"NXSB");
        let block_size = u64::from(u32::from_le_bytes(anchor[36..40].try_into().unwrap()));
        let data_block_count = u64::from(u32::from_le_bytes(anchor[108..112].try_into().unwrap()));
        let data_start = u64::from_le_bytes(anchor[120..128].try_into().unwrap());
        assert!(data_block_count > 0 && data_start + data_block_count <= volume.len() / block_size);
        let mut block = vec![0; block_size as usize];
        let mut latest = None;
        for address in data_start..data_start + data_block_count {
            volume.read_at(address * block_size, &mut block)?;
            let object_type = u32::from_le_bytes(block[24..28].try_into().unwrap());
            if object_type == 0x8000_0005 {
                let transaction = u64::from_le_bytes(block[16..24].try_into().unwrap());
                latest = latest.max(Some((transaction, address)));
            }
        }
        let (_, address) = latest.expect("the formatted image has an APFS space manager");
        volume.read_at(address * block_size, &mut block)?;
        // APFS spaceman_phys_t stores its first device's sm_free_count at byte 72.
        let free = u64::from_le_bytes(block[72..80].try_into().unwrap());
        block[72..80].copy_from_slice(&(free + 1).to_le_bytes());
        let modulus = u64::from(u32::MAX);
        let (mut low, mut high) = (0, 0);
        for word in block[8..].chunks_exact(4) {
            low = (low + u64::from(u32::from_le_bytes(word.try_into().unwrap()))) % modulus;
            high = (high + low) % modulus;
        }
        let first = modulus - (low + high) % modulus;
        let second = modulus - (low + first) % modulus;
        block[..8].copy_from_slice(&(first | (second << 32)).to_le_bytes());
        volume.write_at(address * block_size, &block)?;
        volume.sync()?;

        let mut disk = crate::mount::mount_device(volume)?;
        assert!(disk.mount_point().as_os_str().is_empty());
        let damage = disk.check_filesystem(false).unwrap_err();
        assert!(damage.to_string().contains("sm_free_count"), "{damage}");
        disk.check_filesystem(true)?;
        let report = disk.check_filesystem(false)?;
        assert!(!report.contains("sm_free_count"), "{report}");
        disk.detach()?;

        let mut disk =
            crate::mount::mount_device(Arc::new(Volume::open(&path, password, &options)?))?;
        disk.check_filesystem(false)
            .expect("verify read-only APFS device");
        assert_eq!(
            disk.check_filesystem(true).unwrap_err().kind(),
            ErrorKind::ReadOnlyFilesystem
        );
        disk.detach()
    }

    #[test]
    #[ignore = "checks and repairs a disposable encrypted FAT image with macOS DiskManagement"]
    fn macos_repairs_a_damaged_fat_directory_entry_and_preserves_its_mount() {
        let directory = tempfile::tempdir().unwrap();
        let mount = directory.path().join("Mounted & café");
        fs::create_dir(&mount).unwrap();
        let path = directory.path().join("damaged.hc");
        fs::copy("tests/fixtures/test.sha512.hc", &path).unwrap();
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Arc::new(Volume::open_writable(&path, b"test", &options).unwrap());
        let mut boot = [0; 512];
        volume.read_at(0, &mut boot).unwrap();
        assert_eq!(&boot[54..62], b"FAT12   ");
        let le16 = |offset| u16::from_le_bytes([boot[offset], boot[offset + 1]]) as u64;
        let sector = le16(11);
        let fat_start = le16(14) * sector;
        let fat_size = le16(22) * sector;
        // FAT12 stores two 12-bit entries in three bytes.
        let cluster: u64 = 32;
        for copy in 0..u64::from(boot[16]) {
            let entry = fat_start + fat_size * copy + cluster * 3 / 2;
            let mut pair = [0; 2];
            volume.read_at(entry, &mut pair).unwrap();
            assert_eq!(u16::from_le_bytes(pair) & 0xfff, 0);
            pair[0] = 0xff;
            pair[1] |= 0x0f;
            volume.write_at(entry, &pair).unwrap();
        }
        let root_offset = fat_start + u64::from(boot[16]) * fat_size;
        let mut root = vec![0; le16(17) as usize * 32];
        volume.read_at(root_offset, &mut root).unwrap();
        let index = root
            .chunks_exact(32)
            .position(|entry| entry[0] == 0)
            .unwrap();
        let entry = &mut root[index * 32..(index + 1) * 32];
        let cluster_size = sector * u64::from(boot[13]);
        entry[..11].copy_from_slice(b"BADSIZE BIN");
        entry[11] = 0x20;
        entry[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
        entry[28..32].copy_from_slice(&((cluster_size * 4) as u32).to_le_bytes());
        volume.write_at(root_offset, &root).unwrap();
        volume.sync().unwrap();
        let size_location = root_offset + index as u64 * 32 + 28;
        let read_size = || {
            let mut stored = [0; 4];
            volume.read_at(size_location, &mut stored).unwrap();
            u64::from(u32::from_le_bytes(stored))
        };
        assert_eq!(read_size(), cluster_size * 4);
        // A normal writable FAT mount repairs this inconsistency during attachment.
        // Keep the disposable image unmounted until diskutil finishes the repair.
        let mut disk = crate::mount::mount_device(Arc::clone(&volume)).unwrap();
        let diagnosis = disk
            .check_filesystem(false)
            .unwrap_or_else(|error| error.to_string());
        assert!(diagnosis.to_uppercase().contains("BADSIZE"), "{diagnosis}");
        let repaired = disk.check_filesystem(true).unwrap();
        assert!(
            repaired.contains("Finished file system repair"),
            "{repaired}"
        );
        disk.detach().unwrap();
        assert_eq!(read_size(), cluster_size);
        let mut mounted = crate::mount::mount(Arc::clone(&volume), &mount).unwrap();
        assert!(
            mounted
                .check_filesystem(false)
                .unwrap()
                .contains("Finished file system verification")
        );
        assert!(
            mounted
                .check_filesystem(true)
                .unwrap()
                .contains("Finished file system repair")
        );
        assert_eq!(fs::read(mount.join("DUMMY.TXT")).unwrap(), b"Dummy");
        assert_eq!(
            fs::metadata(mount.join("BADSIZE.BIN")).unwrap().len(),
            cluster_size
        );
        mounted.detach().unwrap();
        drop(volume);
        let volume = Arc::new(Volume::open(&path, b"test", &options).unwrap());
        let mut read_only = crate::mount::mount(Arc::clone(&volume), &mount).unwrap();
        assert_eq!(
            read_only.check_filesystem(true).unwrap_err().kind(),
            ErrorKind::ReadOnlyFilesystem
        );
        assert!(read_only.check_filesystem(false).is_ok());
        let target = read_only.maintenance_target(false).unwrap();
        let error = hdiutil([OsStr::new("detach"), target.node.as_os_str()]).unwrap_err();
        assert!(error.to_string().contains("Resource busy"), "{error}");
        assert!(
            crate::mount::find_image(read_only.source.as_ref().unwrap().image())
                .unwrap()
                .is_some()
        );
        drop(target);
        read_only.detach().unwrap();
        drop(volume);

        let volume = Arc::new(Volume::open_writable(&path, b"test", &options).unwrap());
        let zeros = vec![0; volume.len() as usize];
        volume.write_at(0, &zeros).unwrap();
        volume.sync().unwrap();
        let mut unformatted = crate::mount::mount_device(Arc::clone(&volume)).unwrap();
        assert_eq!(
            unformatted.check_filesystem(true).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        unformatted.detach().unwrap();
        let mut actual = vec![1; zeros.len()];
        volume.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, zeros);
    }
}
