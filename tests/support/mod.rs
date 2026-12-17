use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub fn with_veracrypt(
    image: &Path,
    password: &str,
    mount_options: Option<&str>,
    action: impl FnOnce(&Path) -> io::Result<()>,
) {
    with_veracrypt_credentials(
        image,
        password,
        &["--hash=sha512", "--keyfiles=", "--pim=0"],
        mount_options,
        action,
    )
}

// The macOS reference scans every VeraCrypt auxiliary mount before mounting a volume.
// Dismounting another fixture during that scan can invalidate its inventory.
pub fn veracrypt_mount_lock() -> fs::File {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(std::env::temp_dir().join(".crabcrypt-veracrypt-interop.lock"))
        .unwrap();
    file.lock().unwrap();
    file
}

pub fn with_veracrypt_credentials(
    image: &Path,
    password: &str,
    credentials: &[&str],
    mount_options: Option<&str>,
    action: impl FnOnce(&Path) -> io::Result<()>,
) {
    let _reference_transaction = veracrypt_mount_lock();
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().canonicalize().unwrap();
    let parent_device = fs::metadata(directory.path()).unwrap().dev();
    let mut command = Command::new("veracrypt");
    command.env("CRABCRYPT_INTEROP_MOUNT", &marker);
    command
        .args(["-t", "--non-interactive", "--mount", "--protect-hidden=no"])
        .args(credentials)
        .arg(format!("--password={password}"));
    if let Some(options) = mount_options {
        command.arg(format!("--mount-options={options}"));
    }
    let result = command.arg(image).arg(directory.path()).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let check = fs::metadata(directory.path()).and_then(|mounted| {
        if mounted.dev() == parent_device {
            return Err(io::Error::other(
                "VeraCrypt did not mount its filesystem at the test path",
            ));
        }
        action(directory.path())
    });
    let detach = Command::new("veracrypt")
        .args(["-t", "--non-interactive", "--unmount"])
        .arg(image)
        .output()
        .unwrap();
    if !detach.status.success() {
        panic!(
            "VeraCrypt could not unmount {:?}: {}",
            directory.keep(),
            String::from_utf8_lossy(&detach.stderr)
        );
    }
    let cleanup = Command::new("python3")
        .arg("tests/cleanup_veracrypt_fixture.py")
        .arg(image)
        .arg(&marker)
        .status()
        .unwrap();
    assert!(
        cleanup.success(),
        "could not release the VeraCrypt test fixture"
    );
    check.unwrap();
}

fn device_entries(info: &plist::Value) -> impl Iterator<Item = &str> {
    info.as_dictionary()
        .and_then(|dict| dict.get("system-entities"))
        .and_then(plist::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entity| entity.as_dictionary()?.get("dev-entry")?.as_string())
}

pub struct AttachedImage {
    pub device: PathBuf,
    backing: PathBuf,
}

impl AttachedImage {
    pub fn attach(image: &Path, sector_size: u32) -> Self {
        Self::attach_with_access(image, Some(sector_size), None, None)
    }

    pub fn attach_read_only(image: &Path, sector_size: u32) -> Self {
        Self::attach_with_access(image, Some(sector_size), Some("-readonly"), None)
    }

    pub fn attach_sparsebundle(image: &Path) -> Self {
        Self::attach_with_access(image, None, None, None)
    }

    pub fn attach_image_at(image: &Path, mountpoint: &Path) -> Self {
        Self::attach_with_access(image, None, None, Some(mountpoint))
    }

    fn attach_with_access(
        image: &Path,
        sector_size: Option<u32>,
        access: Option<&str>,
        mountpoint: Option<&Path>,
    ) -> Self {
        let image = image.canonicalize().unwrap();
        let mut command = Command::new("/usr/bin/hdiutil");
        command
            .arg("attach")
            .args(access)
            .args(["-noautoopen", "-plist"]);
        if let Some(path) = mountpoint {
            command.args(["-nobrowse", "-mountpoint"]).arg(path);
        } else {
            command.arg("-nomount");
        }
        if let Some(sector_size) = sector_size {
            command.args([
                "-blocksize",
                &sector_size.to_string(),
                "-imagekey",
                "diskimage-class=CRawDiskImage",
            ]);
        }
        let attach = command.arg(&image).output().unwrap();
        assert!(
            attach.status.success(),
            "{}",
            String::from_utf8_lossy(&attach.stderr)
        );
        let attachment = plist::Value::from_reader(io::Cursor::new(attach.stdout)).unwrap();
        let node = device_entries(&attachment)
            .find_map(|path| path.strip_prefix("/dev/disk")?.parse::<u32>().ok())
            .expect("hdiutil returned no whole image device");
        let disk = Self {
            device: format!("/dev/disk{node}").into(),
            backing: image,
        };
        assert!(disk.matches_backing());
        disk
    }
    pub fn matches_backing(&self) -> bool {
        let inventory = Command::new("/usr/bin/hdiutil")
            .args(["info", "-plist"])
            .output()
            .unwrap();
        assert!(inventory.status.success());
        let inventory = plist::Value::from_reader(io::Cursor::new(inventory.stdout)).unwrap();
        inventory.as_dictionary().unwrap()["images"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| {
                let source = entry
                    .as_dictionary()
                    .and_then(|e| e.get("image-path"))
                    .and_then(plist::Value::as_string);
                device_entries(entry).any(|dev| Path::new(dev) == self.device)
                    && source
                        .and_then(|p| Path::new(p).canonicalize().ok())
                        .as_ref()
                        == Some(&self.backing)
            })
    }
}

impl Drop for AttachedImage {
    fn drop(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while self.matches_backing() {
            let detach = Command::new("/usr/bin/hdiutil")
                .arg("detach")
                .arg(&self.device)
                .output()
                .unwrap();
            if detach.status.success() {
                return;
            }
            if detach.status.code() != Some(libc::EBUSY) || Instant::now() > deadline {
                eprintln!(
                    "Could not detach test image {:?}: {}",
                    self.device,
                    String::from_utf8_lossy(&detach.stderr)
                );
                assert!(std::thread::panicking(), "test disk detach failed");
                return;
            }
            // The mount helpers can release their device references after dismount returns.
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}
