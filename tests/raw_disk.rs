#![cfg(target_os = "macos")]

use crabcrypt::{OpenOptions, Prf, Volume};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

struct AttachedDisk(String);

impl Drop for AttachedDisk {
    fn drop(&mut self) {
        let result = Command::new("/usr/bin/hdiutil")
            .args(["detach", &self.0])
            .status();
        if !matches!(result, Ok(status) if status.success()) {
            eprintln!("Failed to detach test disk {}: {result:?}", self.0);
            assert!(std::thread::panicking(), "test disk detach failed");
        }
    }
}

#[test]
#[ignore = "attaches a disposable encrypted image using macOS DiskImages"]
fn opens_veracrypt_through_block_and_raw_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("disposable.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &image).unwrap();
    let attach = Command::new("/usr/bin/hdiutil")
        .args([
            "attach",
            "-readonly",
            "-nomount",
            "-blocksize",
            "4096",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
        ])
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        attach.status.success(),
        "{}",
        String::from_utf8_lossy(&attach.stderr)
    );
    let stdout = String::from_utf8(attach.stdout).unwrap();
    let number = stdout
        .split_whitespace()
        .find_map(|field| field.strip_prefix("/dev/disk")?.parse::<u32>().ok())
        .expect("hdiutil returned no whole disk");
    let device = AttachedDisk(format!("/dev/disk{number}"));
    let raw = format!("/dev/rdisk{number}");

    for node in [&device.0, &raw] {
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..OpenOptions::default()
        };
        let volume = Volume::open(Path::new(node), b"test", &options).unwrap();
        let mut plaintext = vec![0; volume.len() as usize];
        assert_eq!(volume.read_at(0, &mut plaintext).unwrap(), plaintext.len());
        // SHA-256 published by VeraCrypt's Tests/test_volume_read.py.
        assert_eq!(
            format!("{:x}", Sha256::digest(&plaintext)),
            "eef460d147e613d70df39a8e6e83b624fc1d258d8ae35875caf6579a05cba95b"
        );
    }
}
