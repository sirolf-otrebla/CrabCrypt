#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::{
    CreationOptions, OpenOptions, Prf, Volume, VolumeFilesystem, create_file,
    create_volume_with_options, mount,
};
use std::os::unix::fs::FileExt;
use std::{fs, io, sync::Arc};

const PASSWORD: &str = "disposable filesystem test password";
const SIZE: u64 = 64 << 20;

fn mount_with_reference(
    size: u64,
    fs_type: VolumeFilesystem,
    quick: bool,
    cluster_size: Option<u32>,
) {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("volume.hc");
    let options = CreationOptions {
        filesystem: fs_type,
        quick,
        cluster_size,
        pim: 1,
        ..Default::default()
    };
    create_file(&image, size, PASSWORD.as_bytes(), &options, |_, _| {}).unwrap();
    let open = OpenOptions {
        prf: Some(Prf::Sha512),
        pim: 1,
        ..Default::default()
    };
    let volume = Volume::open_writable(&image, PASSWORD.as_bytes(), &open).unwrap();
    let mut boot = [0; 512];
    volume.read_at(0, &mut boot).unwrap();
    if let Some(expected) = cluster_size {
        let bytes = if fs_type == VolumeFilesystem::Exfat {
            1 << (boot[108] + boot[109])
        } else {
            u32::from(u16::from_le_bytes([boot[11], boot[12]])) * u32::from(boot[13])
        };
        assert_eq!(bytes, expected);
    }
    let mountpoint = dir.path().join("mounted");
    fs::create_dir(&mountpoint).unwrap();
    let mut mounted = mount::mount(Arc::new(volume), &mountpoint).unwrap();
    fs::write(mounted.mount_point().join("fromcrab.txt"), b"native write").unwrap();
    mounted.detach().unwrap();
    support::with_veracrypt_credentials(
        &image,
        PASSWORD,
        &["--hash=sha512", "--keyfiles=", "--pim=1"],
        None,
        |at| {
            if fs::read(at.join("fromcrab.txt"))? != b"native write" {
                return Err(io::Error::other("reference mount read incorrect contents"));
            }
            fs::write(at.join("fromvera.txt"), b"reference write")
        },
    );
    let volume = Volume::open(&image, PASSWORD.as_bytes(), &open).unwrap();
    let mut mounted = mount::mount(Arc::new(volume), &mountpoint).unwrap();
    assert_eq!(
        fs::read(mounted.mount_point().join("fromvera.txt")).unwrap(),
        b"reference write"
    );
    mounted.detach().unwrap();
}

#[test]
#[ignore = "mounts a private FAT container with macOS and VeraCrypt"]
fn fat_cross_mount_and_cluster_size() {
    for (size, cluster) in [(SIZE, 4096), (SIZE, 512), (66_176 << 10, 1024)] {
        mount_with_reference(size, VolumeFilesystem::Fat, true, Some(cluster));
    }
}

#[test]
#[ignore = "mounts a private exFAT container with macOS and VeraCrypt"]
fn exfat_cross_mount_and_cluster_size() {
    mount_with_reference(SIZE, VolumeFilesystem::Exfat, false, Some(16384))
}

#[test]
#[ignore = "mounts a private HFS+ container with macOS and VeraCrypt"]
fn hfs_cross_mount() {
    mount_with_reference(SIZE, VolumeFilesystem::HfsPlus, false, None)
}

#[test]
#[ignore = "mounts a private APFS container with macOS and VeraCrypt"]
fn apfs_cross_mount() {
    mount_with_reference(SIZE, VolumeFilesystem::Apfs, true, None)
}

#[test]
fn quick_unformatted_preserves_prior_payload_while_full_format_replaces_it() {
    let file = tempfile::tempfile().unwrap();
    let len = (256 + 36) << 10;
    let previous = vec![0xa7; len];
    for quick in [true, false] {
        file.write_all_at(&previous, 0).unwrap();
        let options = CreationOptions {
            filesystem: VolumeFilesystem::None,
            quick,
            pim: 1,
            ..Default::default()
        };
        create_volume_with_options(
            &file,
            len as u64,
            4096,
            PASSWORD.as_bytes(),
            &options,
            |_, _| {},
        )
        .unwrap();
        let mut actual = vec![0; 36 << 10];
        file.read_exact_at(&mut actual, 128 << 10).unwrap();
        assert_eq!(actual == previous[..actual.len()], quick);
        let mut header = [0; 512];
        file.read_exact_at(&mut header, 0).unwrap();
        assert_ne!(header, [0xa7; 512]);
    }
}

#[test]
fn invalid_cluster_size_leaves_destination_uncreated() {
    let dir = tempfile::tempdir().unwrap();
    for (filesystem, size) in [
        (VolumeFilesystem::Fat, 1023),
        (VolumeFilesystem::Apfs, 4096),
    ] {
        let path = dir.path().join("invalid.hc");
        let options = CreationOptions {
            filesystem,
            cluster_size: Some(size),
            pim: 1,
            ..Default::default()
        };
        assert_eq!(
            create_file(&path, SIZE, PASSWORD.as_bytes(), &options, |_, _| {})
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!path.exists());
    }
}

#[test]
#[ignore = "opens the smallest FAT12 container and a 4 KiB-host FAT volume in macOS and VeraCrypt"]
fn fat_uses_usable_size_and_device_sector_size() {
    for (sector, len, expected_cluster) in [(512u32, 292u64 << 10, 512u32), (4096, 64 << 20, 1024)]
    {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("fat.hc");
        let file = fs::File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&image)
            .unwrap();
        file.set_len(len).unwrap();
        let options = CreationOptions {
            filesystem: VolumeFilesystem::Automatic,
            quick: true,
            pim: 1,
            ..Default::default()
        };
        create_volume_with_options(&file, len, sector, PASSWORD.as_bytes(), &options, |_, _| {})
            .unwrap();
        drop(file);
        let open = OpenOptions {
            prf: Some(Prf::Sha512),
            pim: 1,
            ..Default::default()
        };
        let volume = Volume::open(&image, PASSWORD.as_bytes(), &open).unwrap();
        let mut boot = [0; 512];
        volume.read_at(0, &mut boot).unwrap();
        assert_eq!(volume.sector_size(), sector);
        assert_eq!(u16::from_le_bytes([boot[11], boot[12]]), 512);
        assert_eq!(512 * u32::from(boot[13]), expected_cluster);
        let mountpoint = dir.path().join("mount");
        fs::create_dir(&mountpoint).unwrap();
        let mut mounted = mount::mount(Arc::new(volume), &mountpoint).unwrap();
        fs::read_dir(mounted.mount_point()).unwrap();
        mounted.detach().unwrap();
        support::with_veracrypt_credentials(
            &image,
            PASSWORD,
            &["--hash=sha512", "--keyfiles=", "--pim=1"],
            Some("ro"),
            |folder| fs::read_dir(folder).map(|_| ()),
        );
    }
}

#[test]
#[ignore = "checks free sectors on disposable HFS+ and APFS quick-format targets"]
fn quick_apple_formats_preserve_sectors_outside_native_format_extents() {
    for filesystem in [VolumeFilesystem::HfsPlus, VolumeFilesystem::Apfs] {
        let target = tempfile::tempfile().unwrap();
        target.set_len(SIZE).unwrap();
        // Apple APFS clears the first/last 2 MiB and 64 KiB at the midpoint.
        // Check an unmodified block in the same 1 MiB band as native formatter writes.
        let probe = match filesystem {
            VolumeFilesystem::HfsPlus => SIZE - (128 << 10) - (512 << 10),
            _ => SIZE / 2 - (256 << 10),
        };
        target.write_all_at(&[0x53; 4096], probe).unwrap();
        let options = CreationOptions {
            filesystem,
            quick: true,
            pim: 1,
            ..Default::default()
        };
        create_volume_with_options(
            &target,
            SIZE,
            4096,
            PASSWORD.as_bytes(),
            &options,
            |_, _| {},
        )
        .unwrap();
        let mut readback = [0; 4096];
        target.read_exact_at(&mut readback, probe).unwrap();
        assert!(
            readback == [0x53; 4096],
            "{filesystem} rewrote the free-space sentinel"
        );
    }
}

#[test]
#[ignore = "mounts a new unformatted container as a raw device using VeraCrypt"]
fn reference_reads_bare_volume_through_backup_header() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("bare.hc");
    let options = CreationOptions {
        filesystem: VolumeFilesystem::None,
        quick: true,
        pim: 1,
        ..Default::default()
    };
    create_file(&image, 1 << 20, PASSWORD.as_bytes(), &options, |_, _| {}).unwrap();
    let open = OpenOptions {
        prf: Some(Prf::Sha512),
        pim: 1,
        ..Default::default()
    };
    let volume = Volume::open_writable(&image, PASSWORD.as_bytes(), &open).unwrap();
    volume.write_at(4096, b"raw volume plaintext").unwrap();
    volume.sync().unwrap();
    drop(volume);
    let status = std::process::Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg("tests/check_unformatted.py")
        .arg(image)
        .status()
        .unwrap();
    assert!(status.success());
}
