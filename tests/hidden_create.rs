#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::entropy::{Entropy, PoolHash};
use crabcrypt::headers::{Credentials, Target};
use crabcrypt::{
    CreationCancelled, CreationControl, CreationOptions, CreationStage, OpenOptions, Prf, Volume,
    VolumeFilesystem, hidden_create, mount,
};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

const OUTER: &str = "disposable outer volume password";
const HIDDEN: &str = "disposable hidden volume password";
const EXTENT: u64 = 8 * 1024 * 1024;

fn credentials(password: &str, pim: u32) -> Credentials<'_> {
    Credentials {
        password: password.as_bytes(),
        pim,
        prf: Some(Prf::Sha512),
        ..Default::default()
    }
}

fn options(prf: Prf, pim: u32, backup: bool) -> OpenOptions {
    OpenOptions {
        prf: Some(prf),
        pim,
        backup,
        ..Default::default()
    }
}

#[test]
fn hidden_creation_refusals_preserve_the_complete_outer_container() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("disposable.hc");
    let original = fs::read("tests/fixtures/test.sha512.hc").unwrap();
    fs::write(&image, &original).unwrap();
    let target = Target::Path(&image);
    let c = credentials("test", 0);
    let cap = hidden_create::capacity(target, &c).unwrap();
    assert!(cap.max_size > 128 * 1024 && cap.max_size < 256 * 1024);
    assert_eq!(cap.sector_size, 512);
    let opts = CreationOptions {
        filesystem: VolumeFilesystem::None,
        ..Default::default()
    };
    for size in [1, 131073, cap.max_size + u64::from(cap.sector_size)] {
        assert_eq!(
            hidden_create::create(target, &c, size, HIDDEN.as_bytes(), &opts)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(hidden_create::create(target, &c, 131072, b"test", &opts).is_err());
    for (prf, pim) in [(Prf::Sha512, 485), (Prf::Argon2id, 12)] {
        let alias = CreationOptions {
            prf,
            pim,
            ..opts.clone()
        };
        assert!(
            hidden_create::create(target, &c, 131072, b"test", &alias)
                .unwrap_err()
                .to_string()
                .contains("different credentials")
        );
    }
    let meta = image.metadata().unwrap();
    let stale = Target::File(&image, meta.dev(), meta.ino().wrapping_add(1));
    assert_eq!(
        hidden_create::create(stale, &c, 131072, HIDDEN.as_bytes(), &opts)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    let keys = CreationOptions {
        keyfiles: vec![image.clone()],
        ..opts
    };
    assert!(
        hidden_create::create(target, &c, 131072, HIDDEN.as_bytes(), &keys)
            .unwrap_err()
            .to_string()
            .contains("own keyfile")
    );
    assert_eq!(fs::read(&image).unwrap(), original);
}

#[test]
fn hidden_layout_preserves_outer_slots_files_and_guarded_writes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("copy.hc");
    let original = fs::read("tests/fixtures/test.sha512.hc").unwrap();
    fs::write(&path, &original).unwrap();
    let size = 128 * 1024;
    let opts = CreationOptions {
        prf: Prf::Sha256,
        pim: 1,
        filesystem: VolumeFilesystem::None,
        ..Default::default()
    };
    hidden_create::create_with_entropy(
        Target::Path(&path),
        &credentials("test", 0),
        size,
        HIDDEN.as_bytes(),
        &opts,
        Entropy::from_samples(PoolHash::Blake2b, b"hidden creation fixture"),
    )
    .unwrap();
    let after = fs::read(&path).unwrap();
    let slot = 65536;
    let end = after.len();
    assert_eq!(&after[..slot], &original[..slot]);
    assert_eq!(
        &after[2 * slot..end - slot],
        &original[2 * slot..end - slot]
    );
    assert_ne!(&after[slot..slot + 64], &after[end - slot..end - slot + 64]);
    let outer_opts = options(Prf::Sha512, 0, false);
    let hidden_opts = options(Prf::Sha256, 1, false);
    for backup in [false, true] {
        let outer = Volume::open(&path, b"test", &options(Prf::Sha512, 0, backup)).unwrap();
        let hidden =
            Volume::open(&path, HIDDEN.as_bytes(), &options(Prf::Sha256, 1, backup)).unwrap();
        assert!(hidden.is_hidden());
        assert!(!outer.is_hidden());
        assert_eq!(hidden.len(), size - 4096);
        let mut data = vec![0; outer.len() as usize];
        outer.read_at(0, &mut data).unwrap();
        assert!(data.windows(5).any(|w| w == b"Dummy"));
    }
    let outer = Volume::open_writable_protected(
        &path,
        b"test",
        &outer_opts,
        None,
        HIDDEN.as_bytes(),
        &hidden_opts,
    )
    .unwrap();
    let overlap = outer.len() - size;
    assert_eq!(
        outer.write_at(overlap, &[1]).unwrap_err().kind(),
        io::ErrorKind::ReadOnlyFilesystem
    );
    assert!(outer.hidden_protection_triggered());
    assert_eq!(
        outer.write_at(0, &[1]).unwrap_err().kind(),
        io::ErrorKind::ReadOnlyFilesystem
    );
    assert_eq!(fs::read(&path).unwrap(), after);
    CancelledHiddenCreation::verify_outer_volume(temp.path(), &after, size);
}

struct CancelledHiddenCreation;

impl CancelledHiddenCreation {
    fn verify_outer_volume(directory: &Path, original: &[u8], size: u64) {
        let replacement = b"disposable replacement hidden password";
        let current = credentials("test", 0);
        let opts = CreationOptions {
            prf: Prf::Sha256,
            pim: 1,
            filesystem: VolumeFilesystem::Fat,
            ..Default::default()
        };
        for cancel_after_write in [false, true] {
            let path = directory.join(format!("cancelled-hidden-{cancel_after_write}.hc"));
            fs::write(&path, original).unwrap();
            let cancelled = AtomicBool::new(false);
            let mut control = CreationControl::new(&cancelled, |progress| {
                if progress.stage == CreationStage::WritingData
                    && (progress.written != 0) == cancel_after_write
                {
                    cancelled.store(true, Ordering::Relaxed);
                }
            });
            let host = hidden_create::HiddenHost::new(Target::Path(&path), &current);
            let error = host
                .create_hidden_volume(size, replacement, &opts, Entropy::default(), &mut control)
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
            let state = error
                .get_ref()
                .unwrap()
                .downcast_ref::<CreationCancelled>()
                .unwrap();
            assert_eq!(state.disk_changed, cancel_after_write);
            assert!(state.flush_error.is_none());
            let after = fs::read(&path).unwrap();
            if cancel_after_write {
                let slot = 65_536;
                let end = original.len();
                let start = end - 2 * slot - size as usize;
                assert_ne!(
                    &after[start..end - 2 * slot],
                    &original[start..end - 2 * slot]
                );
                assert_eq!(&after[..slot], &original[..slot]);
                assert_eq!(&after[2 * slot..start], &original[2 * slot..start]);
                assert_eq!(
                    &after[end - 2 * slot..end - slot],
                    &original[end - 2 * slot..end - slot]
                );
            } else {
                assert_eq!(after, original);
            }
            for backup in [false, true] {
                let outer = Volume::open(&path, b"test", &options(Prf::Sha512, 0, backup)).unwrap();
                assert!(!outer.is_hidden());
                let old = Volume::open(&path, HIDDEN.as_bytes(), &options(Prf::Sha256, 1, backup));
                if cancel_after_write {
                    assert!(old.is_err());
                } else {
                    assert!(old.unwrap().is_hidden());
                }
                assert!(
                    Volume::open(&path, replacement, &options(Prf::Sha256, 1, backup)).is_err()
                );
            }
        }
    }
}

fn write_marker(directory: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    let mut file = fs::File::create_new(directory.join(name))?;
    file.write_all(data)?;
    file.sync_all()
}

fn check_marker(directory: &Path, name: &str, data: &[u8], other_name: &str) -> io::Result<()> {
    if fs::read(directory.join(name))? == data && !directory.join(other_name).exists() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "unexpected file contents in {} filesystem",
            name
        )))
    }
}

fn read_crabcrypt(path: &Path, password: &str, opts: &OpenOptions, name: &str, data: &[u8]) {
    let vol = Volume::open(path, password.as_bytes(), opts).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut session = mount::mount(Arc::new(vol), dir.path()).unwrap();
    let contents = fs::read(session.mount_point().join(name));
    session.detach().unwrap();
    assert_eq!(contents.unwrap(), data);
}

#[test]
#[ignore = "mounts fresh encrypted filesystems on a private 4 KiB disk image with both products"]
fn veracrypt_and_crabcrypt_open_both_populated_volumes_on_a_pinned_disk() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().canonicalize().unwrap().join("disposable.hc");
    let len = 32 * 1024 * 1024;
    let file = fs::File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(len).unwrap();
    crabcrypt::create_volume(&file, len, 4096, OUTER.as_bytes(), |_, _| {}).unwrap();
    drop(file);
    let public = b"Existing public files have to survive hidden creation.";
    let private = b"Independent filesystem inside the free tail.";
    support::with_veracrypt(&path, OUTER, None, |dir| {
        write_marker(dir, "public.txt", public)
    });
    let disk = support::AttachedImage::attach(&path, 4096);
    let target = Target::select(&disk.device).unwrap();
    assert!(matches!(target, Target::Device(_, 1..)) && disk.matches_backing());
    let c = credentials(OUTER, 0);
    let cap = hidden_create::capacity(target, &c).unwrap();
    assert_eq!(cap.sector_size, 4096);
    assert!(cap.max_size >= EXTENT);
    let hidden = CreationOptions {
        prf: Prf::Sha256,
        pim: 1,
        ..Default::default()
    };
    assert!(disk.matches_backing());
    hidden_create::create(target, &c, EXTENT, HIDDEN.as_bytes(), &hidden).unwrap();
    let creds = ["--hash=sha256", "--pim=1", "--keyfiles="];
    support::with_veracrypt_credentials(&disk.device, HIDDEN, &creds, None, |dir| {
        write_marker(dir, "hidden.txt", private)
    });
    for backup in [false, true] {
        let flags = Some(if backup { "headerbak,ro" } else { "ro" });
        support::with_veracrypt(&disk.device, OUTER, flags, |dir| {
            check_marker(dir, "public.txt", public, "hidden.txt")
        });
        support::with_veracrypt_credentials(&disk.device, HIDDEN, &creds, flags, |dir| {
            check_marker(dir, "hidden.txt", private, "public.txt")
        });
        read_crabcrypt(
            &disk.device,
            OUTER,
            &options(Prf::Sha512, 0, backup),
            "public.txt",
            public,
        );
        read_crabcrypt(
            &disk.device,
            HIDDEN,
            &options(Prf::Sha256, 1, backup),
            "hidden.txt",
            private,
        );
    }
}

#[test]
#[ignore = "formats and mounts a hidden FAT file container with installed VeraCrypt and DiskImages"]
fn cli_creates_populated_hidden_fat_in_an_upstream_file_fixture() {
    use std::process::{Command, Stdio};
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().canonicalize().unwrap().join("upstream.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &image).unwrap();
    support::with_veracrypt(&image, "test", None, |_| {
        let opts = CreationOptions {
            filesystem: VolumeFilesystem::None,
            ..Default::default()
        };
        match hidden_create::create(
            Target::Path(&image),
            &credentials("test", 0),
            131072,
            HIDDEN.as_bytes(),
            &opts,
        ) {
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy => Ok(()),
            Err(e) => Err(e),
            Ok(()) => Err(io::Error::other(
                "creation accepted an outer FAT container mounted in VeraCrypt",
            )),
        }
    });
    let run = |action, flags: &[&str], secrets: serde_json::Value| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
        cmd.args(["hidden", action])
            .arg(&image)
            .args(["--credentials-stdin", "--prf", "sha512"])
            .args(flags);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        serde_json::to_writer(child.stdin.take().unwrap(), &secrets).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let outer = serde_json::json!({"password":"test","pim":0});
    let capacity = run("capacity", &[], serde_json::json!([outer]));
    assert!(capacity["max_size"].as_u64().unwrap() >= 131072);
    let new = serde_json::json!({"password":HIDDEN,"pim":1});
    assert_eq!(
        run(
            "create",
            &[
                "--size",
                "131072",
                "--filesystem",
                "fat",
                "--cipher",
                "Serpent-AES",
                "--hidden-prf",
                "sha256",
                "--yes"
            ],
            serde_json::json!([outer, new])
        )["event"],
        "created"
    );
    support::with_veracrypt_credentials(
        &image,
        HIDDEN,
        &["--hash=sha256", "--keyfiles=", "--pim=1"],
        None,
        |mount| write_marker(mount, "secret.txt", b"Independent secret file"),
    );
    support::with_veracrypt(&image, "test", Some("headerbak,ro"), |mount| {
        check_marker(mount, "Dummy.txt", b"Dummy", "secret.txt")
    });
    read_crabcrypt(
        &image,
        HIDDEN,
        &options(Prf::Sha256, 1, true),
        "secret.txt",
        b"Independent secret file",
    );
}

#[test]
#[ignore = "builds FAT16 and FAT32 outer filesystems with the installed reference implementation"]
fn preserves_files_on_veracrypt_created_fat16_and_fat32_hosts() {
    let temp = tempfile::tempdir().unwrap();
    let credentials = credentials(OUTER, 1);
    let flags = ["--hash=sha512", "--pim=1", "--keyfiles="];
    let hidden = CreationOptions {
        filesystem: VolumeFilesystem::Fat,
        prf: Prf::Sha256,
        pim: 1,
        ..Default::default()
    };
    for (size, label_offset, label) in [(8, 54, b"FAT16"), (96, 82, b"FAT32")] {
        let path = temp
            .path()
            .canonicalize()
            .unwrap()
            .join(format!("outer-{size}.hc"));
        let created = std::process::Command::new("veracrypt")
            .args(["-t", "--non-interactive", "--create"])
            .arg(&path)
            .arg(format!("--size={size}MiB"))
            .args([
                "--volume-type=normal",
                "--encryption=AES",
                "--filesystem=FAT",
                "--random-source=/dev/urandom",
            ])
            .args(flags)
            .arg(format!("--password={OUTER}"))
            .output()
            .unwrap();
        assert!(
            created.status.success(),
            "{}",
            String::from_utf8_lossy(&created.stderr)
        );
        let volume =
            Volume::open(&path, OUTER.as_bytes(), &options(Prf::Sha512, 1, false)).unwrap();
        let mut boot = [0; 512];
        volume.read_at(0, &mut boot).unwrap();
        assert_eq!(&boot[label_offset..label_offset + 5], label);
        drop(volume);
        support::with_veracrypt_credentials(&path, OUTER, &flags, None, |dir| {
            write_marker(dir, "outer.txt", label)
        });
        let target = Target::Path(&path);
        assert!(
            hidden_create::capacity(target, &credentials)
                .unwrap()
                .max_size
                >= 1024 * 1024
        );
        hidden_create::create(
            target,
            &credentials,
            1024 * 1024,
            HIDDEN.as_bytes(),
            &hidden,
        )
        .unwrap();
        support::with_veracrypt_credentials(
            &path,
            HIDDEN,
            &["--hash=sha256", "--pim=1", "--keyfiles="],
            None,
            |dir| write_marker(dir, "hidden.txt", b"hidden"),
        );
        support::with_veracrypt_credentials(&path, OUTER, &flags, Some("ro"), |dir| {
            check_marker(dir, "outer.txt", label, "hidden.txt")
        });
        read_crabcrypt(
            &path,
            HIDDEN,
            &options(Prf::Sha256, 1, true),
            "hidden.txt",
            b"hidden",
        );
    }
}

#[test]
#[ignore = "formats hidden HFS+ and APFS filesystems and mounts each in both products"]
fn reference_writes_hidden_hfs_and_apfs_without_changing_the_outer_file() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().canonicalize().unwrap().join("outer.hc");
    let normal = CreationOptions {
        pim: 1,
        ..Default::default()
    };
    let outer = credentials(OUTER, 1);
    let outer_flags = ["--hash=sha512", "--pim=1", "--keyfiles="];
    let hidden_flags = ["--hash=sha256", "--pim=1", "--keyfiles="];
    crabcrypt::create_file(&path, 128 << 20, OUTER.as_bytes(), &normal, |_, _| {}).unwrap();
    support::with_veracrypt_credentials(&path, OUTER, &outer_flags, None, |dir| {
        write_marker(dir, "outer.txt", b"decoy")
    });
    for filesystem in [VolumeFilesystem::HfsPlus, VolumeFilesystem::Apfs] {
        let hidden = CreationOptions {
            filesystem,
            prf: Prf::Sha256,
            pim: 1,
            ..Default::default()
        };
        hidden_create::create(
            Target::Path(&path),
            &outer,
            64 << 20,
            HIDDEN.as_bytes(),
            &hidden,
        )
        .unwrap();
        let marker = filesystem.to_string();
        support::with_veracrypt_credentials(&path, HIDDEN, &hidden_flags, None, |dir| {
            write_marker(dir, "hidden.txt", marker.as_bytes())
        });
        read_crabcrypt(
            &path,
            HIDDEN,
            &options(Prf::Sha256, 1, true),
            "hidden.txt",
            marker.as_bytes(),
        );
        support::with_veracrypt_credentials(&path, OUTER, &outer_flags, Some("ro"), |dir| {
            check_marker(dir, "outer.txt", b"decoy", "hidden.txt")
        });
    }
}

#[test]
#[ignore = "mounts a disposable journaled HFS+ outer container and checks the hidden filesystem with VeraCrypt"]
fn hfs_plus_outer_preserves_files_and_alternate_header() {
    for (padding, extent) in [(0, 1 << 20), (512, 8 << 20)] {
        check_hfs_plus_hidden_creation(padding, extent);
    }
}

fn check_hfs_plus_hidden_creation(padding: u64, size: u64) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("hfs-outer.hc");
    if padding == 0 {
        let original = temp.path().join("veracrypt-outer.hc");
        let created = std::process::Command::new("veracrypt")
            .args(["-t", "--non-interactive", "--create"])
            .arg(&original)
            .args([
                "--size=32MiB",
                "--volume-type=normal",
                "--encryption=AES",
                "--hash=sha512",
                "--keyfiles=",
                "--pim=1",
                "--filesystem=HFS+",
                "--random-source=/dev/urandom",
            ])
            .arg(format!("--password={OUTER}"))
            .output()
            .unwrap();
        assert!(
            created.status.success(),
            "{}",
            String::from_utf8_lossy(&created.stderr)
        );
        fs::copy(&original, &path).unwrap();
    } else {
        let outer_options = CreationOptions {
            filesystem: VolumeFilesystem::HfsPlus,
            pim: 1,
            ..Default::default()
        };
        crabcrypt::create_file(
            &path,
            (32 << 20) + padding,
            OUTER.as_bytes(),
            &outer_options,
            |_, _| {},
        )
        .unwrap();
    }
    let outer_open = options(Prf::Sha512, 1, false);
    let public = b"Public HFS+ contents";
    {
        let volume = Volume::open_writable(&path, OUTER.as_bytes(), &outer_open).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut mounted = mount::mount(Arc::new(volume), directory.path()).unwrap();
        let result = write_marker(mounted.mount_point(), "public.txt", public);
        mounted.detach().unwrap();
        result.unwrap();
    }

    let read_headers = || {
        let volume = Volume::open(&path, OUTER.as_bytes(), &outer_open).unwrap();
        let mut headers = [[0; 512]; 2];
        volume.read_at(1024, &mut headers[0]).unwrap();
        volume
            .read_at(volume.len() - 1024, &mut headers[1])
            .unwrap();
        headers
    };
    let before = read_headers();
    assert_eq!(&before[0][..2], b"H+");
    assert_eq!(&before[1][..2], b"H+");
    let target = Target::Path(&path);
    let current = credentials(OUTER, 1);
    let capacity = hidden_create::capacity(target, &current).unwrap();
    if padding != 0 {
        assert_eq!(capacity.min_size, 2 << 20);
        let too_small = CreationOptions::default();
        assert_eq!(
            hidden_create::create(target, &current, 1 << 20, HIDDEN.as_bytes(), &too_small)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!((capacity.min_size..=capacity.max_size).contains(&size));
    let hidden_options = CreationOptions {
        filesystem: VolumeFilesystem::Fat,
        prf: Prf::Sha256,
        pim: 1,
        ..Default::default()
    };
    hidden_create::create(target, &current, size, HIDDEN.as_bytes(), &hidden_options).unwrap();
    assert_eq!(read_headers(), before);

    let private = b"VeraCrypt wrote this in the hidden FAT filesystem.";
    support::with_veracrypt_credentials(
        &path,
        HIDDEN,
        &["--hash=sha256", "--pim=1", "--keyfiles="],
        None,
        |directory| write_marker(directory, "private.txt", private),
    );
    read_crabcrypt(
        &path,
        HIDDEN,
        &options(Prf::Sha256, 1, true),
        "private.txt",
        private,
    );
    read_crabcrypt(&path, OUTER, &outer_open, "public.txt", public);
}

#[test]
#[ignore = "mounts a disposable APFS outer container and checks the hidden filesystem with VeraCrypt"]
fn apfs_outer_preserves_files_and_rejects_a_damaged_current_checkpoint() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("apfs-outer.hc");
    let outer_options = CreationOptions {
        filesystem: VolumeFilesystem::Apfs,
        pim: 1,
        ..Default::default()
    };
    crabcrypt::create_file(&path, 64 << 20, OUTER.as_bytes(), &outer_options, |_, _| {}).unwrap();
    let outer_open = options(Prf::Sha512, 1, false);
    let public = b"Public APFS contents";
    {
        let volume = Volume::open_writable(&path, OUTER.as_bytes(), &outer_open).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut mounted = mount::mount(Arc::new(volume), directory.path()).unwrap();
        let result = write_marker(mounted.mount_point(), "public.txt", public);
        mounted.detach().unwrap();
        result.unwrap();
    }

    let target = Target::Path(&path);
    let current = credentials(OUTER, 1);
    let capacity = hidden_create::capacity(target, &current).unwrap();
    assert!(capacity.max_size >= EXTENT);
    let hidden_options = CreationOptions {
        filesystem: VolumeFilesystem::Fat,
        prf: Prf::Sha256,
        pim: 1,
        ..Default::default()
    };
    for damage in ["checksum", "magic", "allocation"] {
        let damaged_path = directory.path().join(format!("{damage}.hc"));
        fs::copy(&path, &damaged_path).unwrap();
        {
            let volume =
                Volume::open_writable(&damaged_path, OUTER.as_bytes(), &outer_open).unwrap();
            let (block, mut nx) = latest_apfs_checkpoint(&volume);
            match damage {
                "allocation" => change_apfs_allocation_without_changing_popcount(&volume, &nx),
                name => {
                    let offset = if name == "magic" { 32 } else { 0 };
                    nx[offset] ^= 1;
                    volume.write_at(block * 4096, &nx).unwrap();
                }
            }
            volume.sync().unwrap();
        }
        let before = fs::read(&damaged_path).unwrap();
        let error = hidden_create::create(
            Target::Path(&damaged_path),
            &current,
            EXTENT,
            HIDDEN.as_bytes(),
            &hidden_options,
        )
        .unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "{damage}: {error}"
        );
        if damage == "allocation" {
            assert!(
                error.to_string().contains("macOS could not verify"),
                "{error}"
            );
        }
        assert_eq!(fs::read(&damaged_path).unwrap(), before);
    }
    hidden_create::create(
        target,
        &current,
        capacity.max_size,
        HIDDEN.as_bytes(),
        &hidden_options,
    )
    .unwrap();
    let private = b"VeraCrypt wrote this in the hidden FAT filesystem.";
    support::with_veracrypt_credentials(
        &path,
        HIDDEN,
        &["--hash=sha256", "--pim=1", "--keyfiles="],
        None,
        |directory| write_marker(directory, "private.txt", private),
    );
    read_crabcrypt(
        &path,
        HIDDEN,
        &options(Prf::Sha256, 1, true),
        "private.txt",
        private,
    );
    read_crabcrypt(&path, OUTER, &outer_open, "public.txt", public);
    support::with_veracrypt_credentials(
        &path,
        OUTER,
        &["--hash=sha512", "--pim=1", "--keyfiles="],
        Some("ro"),
        |directory| check_marker(directory, "public.txt", public, "private.txt"),
    );
}

fn apfs_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn apfs_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn apfs_block(volume: &Volume, address: u64) -> [u8; 4096] {
    let mut block = [0; 4096];
    assert_eq!(
        volume.read_at(address * 4096, &mut block).unwrap(),
        block.len()
    );
    block
}

fn latest_apfs_checkpoint(volume: &Volume) -> (u64, [u8; 4096]) {
    let anchor = apfs_block(volume, 0);
    assert_eq!(&anchor[32..36], b"NXSB");
    assert_eq!(apfs_u32(&anchor, 36), 4096);
    let base = apfs_u64(&anchor, 112);
    let count = u64::from(apfs_u32(&anchor, 104));
    (base..base + count)
        .map(|block| (block, apfs_block(volume, block)))
        .filter(|(_, bytes)| &bytes[32..36] == b"NXSB")
        .max_by_key(|(_, bytes)| apfs_u64(bytes, 16))
        .unwrap()
}

fn change_apfs_allocation_without_changing_popcount(volume: &Volume, nx: &[u8]) {
    let map = apfs_block(volume, apfs_u64(nx, 112) + u64::from(apfs_u32(nx, 136)));
    let spaceman_oid = apfs_u64(nx, 152);
    let entries = apfs_u32(&map, 36) as usize;
    let entry = map[40..][..entries * 40]
        .chunks_exact(40)
        .find(|entry| apfs_u64(entry, 24) == spaceman_oid)
        .unwrap();
    let spaceman = apfs_block(volume, apfs_u64(entry, 32));
    assert_eq!(apfs_u32(&spaceman, 64), 1, "test container uses one CIB");
    let cib = apfs_block(
        volume,
        apfs_u64(&spaceman, apfs_u32(&spaceman, 80) as usize),
    );
    assert_eq!(
        apfs_u32(&cib, 36),
        1,
        "test container uses one allocation chunk"
    );
    let address = apfs_u64(&cib, 64);
    let mut bitmap = apfs_block(volume, address);
    let used = (0..4096 * 8)
        .rfind(|block| bitmap[block / 8] & (1 << (block % 8)) != 0)
        .unwrap();
    let free = (used + 1..4096 * 8)
        .find(|block| bitmap[block / 8] & (1 << (block % 8)) == 0)
        .unwrap();
    bitmap[used / 8] &= !(1 << (used % 8));
    bitmap[free / 8] |= 1 << (free % 8);
    volume.write_at(address * 4096, &bitmap).unwrap();
}
