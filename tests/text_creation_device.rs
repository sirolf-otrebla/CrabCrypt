#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::{
    CreationControl, CreationOptions, OpenOptions, Prf, TextCreationDevice, Volume,
    VolumeFilesystem, create_disk_with_options,
    entropy::Entropy,
    headers::{Credentials, Target},
    hidden_create, mount,
};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::FileExt,
    path::Path,
    process::{Command, Output, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use support::AttachedImage;

const PASSWORD: &[u8] = b"selected private fixture password";
const MIB: u64 = 1 << 20;
const MARKER: &[u8] = b"File created on a device-hosted FAT volume";

fn text_create(device: &Path, extra: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .args([
            "-t",
            "--create",
            "--volume-type=normal",
            "--encryption=AES",
            "--hash=SHA-512",
            "--pim=1",
            "--filesystem=fat",
            "--keyfiles=",
            "--quick",
            "--random-source=/dev/urandom",
        ])
        .arg(format!("--password={}", str::from_utf8(PASSWORD).unwrap()))
        .args(extra)
        .arg(device)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn options(backup: bool) -> OpenOptions {
    OpenOptions {
        backup,
        pim: 1,
        prf: Some(Prf::Sha512),
        ..Default::default()
    }
}

fn check_create_cli(disk: &AttachedImage, device: &Path, backing: &Path) -> Vec<u8> {
    let original = fs::read(backing).unwrap();
    for size in ["--size=1M", "--size=max"] {
        assert!(disk.matches_backing());
        let output = text_create(device, &["--non-interactive", size], b"");
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("Volume size cannot be changed"));
        assert!(
            original == fs::read(backing).unwrap(),
            "size rejection changed the device"
        );
    }
    assert!(disk.matches_backing());
    let cancelled = text_create(device, &[], b"n\n");
    assert_eq!(cancelled.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&cancelled.stderr).contains("cancelled"));
    assert!(
        original == fs::read(backing).unwrap(),
        "cancelling changed the device"
    );
    assert!(disk.matches_backing());
    let output = text_create(device, &["--non-interactive"], b"");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("successfully created"));
    original
}

fn check_mounted_files(selected: &TextCreationDevice, mountpoint: &Path) {
    let primary = Volume::open_writable_device(
        selected.path(),
        PASSWORD,
        &options(false),
        selected.registry_id(),
    )
    .unwrap();
    assert_eq!(primary.len(), selected.size() - (256 << 10));
    let mut mounted = mount::mount(Arc::new(primary), mountpoint).unwrap();
    fs::write(mounted.mount_point().join("MARKER.TXT"), MARKER).unwrap();
    mounted.detach().unwrap();
    drop(mounted);
    let backup = Volume::open_read_only_device(
        selected.path(),
        PASSWORD,
        &options(true),
        selected.registry_id(),
    )
    .unwrap();
    let mut mounted = mount::mount(Arc::new(backup), mountpoint).unwrap();
    assert_eq!(
        fs::read(mounted.mount_point().join("MARKER.TXT")).unwrap(),
        MARKER
    );
    mounted.detach().unwrap();
}

fn check_reference_file(container: &Path) {
    support::with_veracrypt_credentials(
        container,
        str::from_utf8(PASSWORD).unwrap(),
        &["--hash=sha512", "--keyfiles=", "--pim=1"],
        Some("ro,headerbak"),
        |at| {
            if fs::read(at.join("MARKER.TXT"))? != MARKER {
                return Err(io::Error::other("VeraCrypt read different file contents"));
            }
            Ok(())
        },
    );
}

#[test]
fn only_explicit_bsd_disk_paths_are_considered_devices() {
    let directory = tempfile::tempdir().unwrap();
    for name in ["disk1", "rdisk0", "volume.hc"] {
        assert!(
            TextCreationDevice::select(&directory.path().join(name))
                .unwrap()
                .is_none()
        );
    }
    for invalid in [
        "/dev/null",
        "/dev/zero",
        "/dev/disk1/",
        "/dev/rdisk1s",
        "/dev/../etc/hosts",
    ] {
        assert_eq!(
            TextCreationDevice::select(Path::new(invalid))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let alias = directory.path().join("volume.hc");
    std::os::unix::fs::symlink("/dev/null", &alias).unwrap();
    assert!(TextCreationDevice::select(&alias).is_err());
}

#[test]
#[ignore = "creates on private hdiutil devices, mounts FAT, and cross-opens the results with VeraCrypt"]
fn pinned_text_target_formats_the_whole_image_or_only_its_partition() {
    let directory = tempfile::tempdir().unwrap();
    for partitioned in [false, true] {
        let sector_size = if partitioned { 512 } else { 4096 };
        let path = directory.path().join(if partitioned {
            "partition.img"
        } else {
            "whole.img"
        });
        let backing = fs::File::create_new(&path).unwrap();
        backing.set_len(16 * MIB).unwrap();
        if partitioned {
            let mut mbr = [0u8; 512];
            mbr[446 + 4] = 0x07;
            mbr[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
            mbr[446 + 12..446 + 16].copy_from_slice(&16384u32.to_le_bytes());
            mbr[510..].copy_from_slice(&[0x55, 0xaa]);
            backing.write_all_at(&mbr, 0).unwrap();
            backing
                .write_all_at(b"outside partition", 10 * MIB)
                .unwrap();
        }
        let disk = AttachedImage::attach(&path, sector_size);
        let selected_path = if partitioned {
            assert!(
                TextCreationDevice::select(&disk.device)
                    .unwrap_err()
                    .to_string()
                    .contains("contains partitions")
            );
            disk.device.with_file_name(format!(
                "{}s1",
                disk.device.file_name().unwrap().to_str().unwrap()
            ))
        } else {
            disk.device.clone()
        };
        let raw = selected_path.with_file_name(format!(
            "r{}",
            selected_path.file_name().unwrap().to_str().unwrap()
        ));
        let selected = TextCreationDevice::select(&raw).unwrap().unwrap();
        assert_eq!(selected.path(), selected_path);
        assert_eq!(
            selected.size(),
            if partitioned { 8 * MIB } else { 16 * MIB }
        );
        assert_eq!(selected.sector_size(), sector_size);
        assert_eq!(
            selected.registry_id(),
            TextCreationDevice::select(&selected_path)
                .unwrap()
                .unwrap()
                .registry_id()
        );
        let options = CreationOptions {
            filesystem: VolumeFilesystem::None,
            quick: true,
            pim: 1,
            ..Default::default()
        };
        assert!(disk.matches_backing());
        let before_native = fs::read(&path).unwrap();
        let conflicting = CreationOptions {
            keyfiles: vec![path.clone()],
            ..options.clone()
        };
        let error = create_disk_with_options(
            selected.path(),
            selected.registry_id(),
            PASSWORD,
            &conflicting,
            |_, _| {},
        )
        .unwrap_err();
        assert!(error.to_string().contains("keyfile"), "{error}");
        assert!(before_native == fs::read(&path).unwrap());
        assert!(disk.matches_backing());
        create_disk_with_options(
            selected.path(),
            selected.registry_id(),
            PASSWORD,
            &options,
            |_, _| {},
        )
        .unwrap();
        for backup in [false, true] {
            let volume = Volume::open_read_only_device(
                selected.path(),
                PASSWORD,
                &self::options(backup),
                selected.registry_id(),
            )
            .unwrap();
            assert_eq!(volume.len(), selected.size() - (256 << 10));
        }
        let outer = Credentials {
            password: PASSWORD,
            pim: 1,
            prf: Some(Prf::Sha512),
            keyfiles: &[],
        };
        let target = Target::Device(selected.path(), selected.registry_id());
        let after_native = fs::read(&path).unwrap();
        assert!(disk.matches_backing());
        for keyfile in [&path, &selected_path, &raw] {
            let hidden = CreationOptions {
                keyfiles: vec![keyfile.clone()],
                ..options.clone()
            };
            let outer_with_alias = Credentials {
                keyfiles: &hidden.keyfiles,
                ..outer
            };
            let error = hidden_create::capacity(target, &outer_with_alias)
                .err()
                .expect("an outer credential keyfile aliased its target");
            assert!(error.to_string().contains("keyfile"), "{error}");
            let error = hidden_create::create(
                target,
                &outer,
                MIB,
                b"private fixture hidden password",
                &hidden,
            )
            .unwrap_err();
            assert!(error.to_string().contains("keyfile"), "{error}");
        }
        assert!(after_native == fs::read(&path).unwrap());
        if partitioned {
            let (start, end) = (MIB as usize, 9 * MIB as usize);
            assert!(before_native[..start] == after_native[..start]);
            assert!(before_native[end..] == after_native[end..]);
        }
        let stop = AtomicBool::new(false);
        let mut control = CreationControl::new(&stop, |_| {});
        let cli_path = if partitioned { &selected_path } else { &raw };
        let original = check_create_cli(&disk, cli_path, &path);
        assert!(disk.matches_backing());
        let mountpoint = tempfile::tempdir().unwrap();
        check_mounted_files(&selected, mountpoint.path());
        drop(disk);
        if partitioned {
            let after = fs::read(&path).unwrap();
            let (start, end) = (MIB as usize, 9 * MIB as usize);
            assert!(
                original[..start] == after[..start] && original[end..] == after[end..],
                "creation crossed the partition boundary"
            );
            let slice = directory.path().join("partition.hc");
            fs::write(&slice, &after[start..end]).unwrap();
            check_reference_file(&slice);
        } else {
            check_reference_file(&path);
        }
        let fresh_disk = AttachedImage::attach(&path, sector_size);
        assert!(fresh_disk.matches_backing());
        assert_eq!(
            selected
                .create_with_control(PASSWORD, &options, Entropy::default(), &mut control)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    let bundle = directory.path().join("whole.sparsebundle");
    let created = Command::new("/usr/bin/hdiutil")
        .args([
            "create",
            "-size",
            "16m",
            "-layout",
            "NONE",
            "-type",
            "SPARSEBUNDLE",
        ])
        .arg(&bundle)
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let disk = AttachedImage::attach_sparsebundle(&bundle);
    let selected = TextCreationDevice::select(&disk.device).unwrap().unwrap();
    let options = CreationOptions {
        filesystem: VolumeFilesystem::Fat,
        pim: 1,
        ..Default::default()
    };
    assert!(disk.matches_backing());
    create_disk_with_options(
        selected.path(),
        selected.registry_id(),
        PASSWORD,
        &options,
        |_, _| {},
    )
    .unwrap();
    let bands = bundle.join("bands");
    let band = bands.join("0");
    let hardlink = directory.path().join("band-hardlink");
    let symlink = directory.path().join("band-symlink");
    fs::hard_link(&band, &hardlink).unwrap();
    std::os::unix::fs::symlink(&band, &symlink).unwrap();
    let tail_band = bands.join("1");
    let original = [fs::read(&band).unwrap(), fs::read(&tail_band).unwrap()];
    let outer = Credentials {
        password: PASSWORD,
        pim: 1,
        prf: Some(Prf::Sha512),
        keyfiles: &[],
    };
    let target = Target::Device(selected.path(), selected.registry_id());
    let private = b"private fixture hidden password";
    for alias in [&bundle, &bands, &band, &hardlink, &symlink] {
        let conflicting = CreationOptions {
            keyfiles: vec![alias.to_path_buf()],
            ..options.clone()
        };
        assert!(disk.matches_backing());
        let error = create_disk_with_options(
            selected.path(),
            selected.registry_id(),
            PASSWORD,
            &conflicting,
            |_, _| {},
        )
        .unwrap_err();
        assert!(error.to_string().contains("own keyfile"), "{error}");
        let error = hidden_create::create(target, &outer, MIB, private, &conflicting).unwrap_err();
        assert!(error.to_string().contains("own keyfile"), "{error}");
        assert!(original == [fs::read(&band).unwrap(), fs::read(&tail_band).unwrap()]);
    }

    let independent_keyfile = directory.path().join("separate-keyfile");
    fs::write(
        &independent_keyfile,
        b"independent public test fixture bytes",
    )
    .unwrap();
    let hidden = CreationOptions {
        keyfiles: vec![independent_keyfile],
        ..options
    };
    assert!(disk.matches_backing());
    hidden_create::create(target, &outer, MIB, private, &hidden).unwrap();
    for backup in [false, true] {
        let hidden_options = OpenOptions {
            keyfiles: hidden.keyfiles.clone(),
            ..self::options(backup)
        };
        let volume = Volume::open_read_only_device(
            selected.path(),
            private,
            &hidden_options,
            selected.registry_id(),
        )
        .unwrap();
        assert!(volume.is_hidden());
    }
}
