#![cfg(target_os = "macos")]

use crabcrypt::{NoMatchingHeader, OpenOptions, Prf, Volume, create_volume, mount};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use support::{AttachedImage, with_veracrypt};

mod support;

const PASSWORD: &str = "disposable creation test password";
const DEVICE_LEN: u64 = 32 * 1024 * 1024;
const HEADER_GROUP: u64 = 128 * 1024;

fn create_image(image: &Path, sector: u32) {
    let mut file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(image)
        .unwrap();
    let old_data = vec![0x5a; 1024 * 1024];
    for _ in 0..DEVICE_LEN / old_data.len() as u64 {
        file.write_all(&old_data).unwrap();
    }
    let mut progress = (0, 0);
    create_volume(
        &file,
        DEVICE_LEN,
        sector,
        PASSWORD.as_bytes(),
        |written, total| {
            assert!(written >= progress.0 && written <= total);
            progress = (written, total);
        },
    )
    .unwrap();
    assert!(progress.0 > 0 && progress.0 == progress.1);
    assert_eq!(file.metadata().unwrap().len(), DEVICE_LEN);
    let mut block = [0; 512];
    for offset in [
        0,
        HEADER_GROUP,
        DEVICE_LEN / 2,
        DEVICE_LEN - HEADER_GROUP,
        DEVICE_LEN - 512,
    ] {
        file.read_exact_at(&mut block, offset).unwrap();
        assert_ne!(block, [0x5a; 512], "old plaintext at offset {offset}");
    }
}

fn open_image(image: &Path, password: &str, backup: bool) -> io::Result<Volume> {
    Volume::open(
        image,
        password.as_bytes(),
        &OpenOptions {
            prf: Some(Prf::Sha512),
            backup,
            ..Default::default()
        },
    )
}

#[test]
fn invalid_creation_input_preserves_existing_device_bytes() {
    let file = tempfile::tempfile().unwrap();
    let existing = vec![0x5a; 2 * 1024 * 1024];
    file.write_all_at(&existing, 0).unwrap();
    let length = existing.len() as u64;
    for (len, sector, password) in [
        (length, 512, &b""[..]),
        (length, 512, &[0x61; 129]),
        (length - 1, 4096, PASSWORD.as_bytes()),
    ] {
        let error = create_volume(&file, len, sector, password, |_, _| {}).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        if password.is_empty() || password.len() > 128 {
            assert!(error.to_string().contains("password"));
        }
        let mut after = vec![0; existing.len()];
        file.read_exact_at(&mut after, 0).unwrap();
        assert!(
            after == existing,
            "creation changed existing data before validating input"
        );
    }
}

#[test]
#[ignore = "uses macOS DiskImages to format disposable files with 512-byte and 4KiB sectors"]
fn primary_and_backup_unlock_the_same_exfat_filesystem_across_physical_sector_sizes() {
    for sector in [512_u32, 1024, 2048, 4096] {
        let temp = tempfile::tempdir().unwrap();
        let image = temp.path().join("device.hc");
        create_image(&image, sector);
        let mut primary_boot = [0; 512];
        for backup in [false, true] {
            let volume = open_image(&image, PASSWORD, backup).unwrap();
            assert_eq!(volume.cipher(), "AES");
            assert_eq!(volume.sector_size(), sector);
            assert_eq!(volume.len(), DEVICE_LEN - 2 * HEADER_GROUP);
            let mut boot = [0; 512];
            assert_eq!(volume.read_at(0, &mut boot).unwrap(), boot.len());
            assert_eq!(&boot[3..11], b"EXFAT   ");
            assert_eq!(&boot[510..], &[0x55, 0xaa]);
            let exfat_sector = 1_u64 << boot[108];
            assert_eq!(exfat_sector, 512);
            let sectors = u64::from_le_bytes(boot[72..80].try_into().unwrap());
            assert_eq!(sectors * exfat_sector, volume.len());
            if backup {
                assert_eq!(boot, primary_boot);
            } else {
                primary_boot = boot;
            }
            let wrong_password = open_image(&image, "wrong test password", backup)
                .err()
                .unwrap();
            assert!(wrong_password.get_ref().unwrap().is::<NoMatchingHeader>());
        }
    }
}

#[test]
#[ignore = "mounts a CrabCrypt-created exFAT disk with the installed VeraCrypt CLI and macOS DiskImages"]
fn veracrypt_writes_a_file_and_recovers_it_using_the_backup_header() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("device.hc");
    create_image(&image, 512);
    check_veracrypt_round_trip(&image);
}

fn check_veracrypt_round_trip(image: &Path) {
    let filename = "Created with CrabCrypt.txt";
    let data = "Written by VeraCrypt on exFAT.\n".repeat(2048);
    with_veracrypt(image, PASSWORD, None, |mountpoint| {
        let mut marker = File::create_new(mountpoint.join(filename))?;
        marker.write_all(data.as_bytes())?;
        marker.sync_all()
    });

    let volume = open_image(image, PASSWORD, false).unwrap();
    let mountpoint = tempfile::tempdir().unwrap();
    let mut mounted = mount::mount(Arc::new(volume), mountpoint.path()).unwrap();
    let read = fs::read(mounted.mount_point().join(filename));
    mounted.detach().unwrap();
    assert_eq!(read.unwrap(), data.as_bytes());

    let device = File::options().write(true).open(image).unwrap();
    device.write_all_at(&[0; 512], 0).unwrap();
    device.sync_all().unwrap();
    drop(device);
    with_veracrypt(image, PASSWORD, Some("headerbak,ro"), |mountpoint| {
        if fs::read(mountpoint.join(filename))? != data.as_bytes() {
            return Err(io::Error::other(
                "backup-header mount returned different file contents",
            ));
        }
        Ok(())
    });
}

#[test]
#[ignore = "formats a disposable 4Kn raw disk image and opens its backing file using VeraCrypt"]
fn formats_a_disposable_4kn_raw_disk_and_opens_it_in_veracrypt() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().canonicalize().unwrap().join("disposable.hc");
    File::create_new(&image)
        .unwrap()
        .set_len(DEVICE_LEN)
        .unwrap();
    let disk = AttachedImage::attach(&image, 4096);
    let raw = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_EXLOCK | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(
            disk.device
                .to_str()
                .unwrap()
                .replace("/dev/disk", "/dev/rdisk"),
        )
        .unwrap();
    assert!(disk.matches_backing());
    let mut original = [0; 4096];
    raw.read_exact_at(&mut original, 0).unwrap();
    for (len, sector) in [(DEVICE_LEN - 4096, 4096), (DEVICE_LEN, 512)] {
        let error = create_volume(&raw, len, sector, PASSWORD.as_bytes(), |_, _| {}).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let mut first_sector = [0; 4096];
        raw.read_exact_at(&mut first_sector, 0).unwrap();
        assert_eq!(original, first_sector);
    }
    create_volume(&raw, DEVICE_LEN, 4096, PASSWORD.as_bytes(), |_, _| {}).unwrap();
    drop(raw);
    assert!(disk.matches_backing());
    let marker = "Written through the 4Kn device.txt";
    let data = b"VeraCrypt wrote to the block device itself.";
    with_veracrypt(&disk.device, PASSWORD, None, |path| {
        let mut file = File::create_new(path.join(marker))?;
        file.write_all(data)?;
        file.sync_all()
    });
    let volume = open_image(&disk.device, PASSWORD, false).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut mounted = mount::mount(Arc::new(volume), directory.path()).unwrap();
    let contents = fs::read(mounted.mount_point().join(marker));
    mounted.detach().unwrap();
    assert_eq!(contents.unwrap(), data);
    drop(disk);
    check_veracrypt_round_trip(&image);
}
