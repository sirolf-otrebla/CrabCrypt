#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::{
    CreationCancelled, CreationControl, CreationOptions, CreationProgress, CreationStage,
    NoMatchingHeader, OpenOptions, Prf, Volume, VolumeFilesystem, create_volume_with_control,
};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

const PASSWORD: &[u8] = b"disposable creation cancellation password";

#[test]
#[ignore = "creates and mounts a private exFAT image as the destination directory"]
fn exfat_destination_preserves_existing_files_and_removes_cancelled_reservations() {
    use std::os::unix::fs::MetadataExt;

    let temporary = tempfile::tempdir().unwrap();
    let host = temporary.path().join("external.dmg");
    let mount = temporary.path().join("mount");
    fs::create_dir(&mount).unwrap();
    let result = Command::new("/usr/bin/hdiutil")
        .args([
            "create", "-size", "64m", "-fs", "ExFAT", "-volname", "CrabHost", "-layout", "NONE",
        ])
        .arg(&host)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let image = support::AttachedImage::attach(&host, 512);
    let result = Command::new("/usr/sbin/diskutil")
        .args(["mount", "-mountPoint"])
        .arg(&mount)
        .arg(&image.device)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_ne!(
        mount.metadata().unwrap().dev(),
        temporary.path().metadata().unwrap().dev()
    );

    let path = mount.join("container.hc");
    let size = 16 << 20;
    let options = CreationOptions {
        filesystem: VolumeFilesystem::Automatic,
        pim: 1,
        ..Default::default()
    };
    let stop = AtomicBool::new(false);
    let create = |report: &mut dyn FnMut(CreationProgress)| {
        crabcrypt::create_file_with_control(
            &path,
            size,
            PASSWORD,
            &options,
            Default::default(),
            &mut CreationControl::new(&stop, report),
        )
    };
    let mut saw_headers = false;
    let error = create(&mut |progress| {
        if progress.stage == CreationStage::WritingHeaders {
            saw_headers = true;
            for backup in [false, true] {
                let error = open_header(&path, backup)
                    .err()
                    .expect("prematurely published header");
                assert!(
                    error.get_ref().is_some_and(|e| e.is::<NoMatchingHeader>()),
                    "{error}"
                );
            }
            stop.store(true, Ordering::Relaxed);
        }
    })
    .unwrap_err();
    assert!(saw_headers);
    assert!(!cancelled(&error).disk_changed);
    assert!(!path.exists());
    stop.store(false, Ordering::Relaxed);
    create(&mut |_| {}).unwrap();
    for backup in [false, true] {
        let mut boot = [0; 512];
        open_header(&path, backup)
            .unwrap()
            .read_at(0, &mut boot)
            .unwrap();
        assert_eq!(boot[510..], [0x55, 0xaa]);
    }
    assert_eq!(
        create(&mut |_| {}).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    open_header(&path, false).unwrap();
    let new_size = size + size / 2;
    let quick = CreationOptions {
        quick: true,
        ..options.clone()
    };
    crabcrypt::ContainerReplacement::select(&path)
        .unwrap()
        .create(
            &path,
            new_size,
            PASSWORD,
            &quick,
            Default::default(),
            &mut CreationControl::new(&stop, |_| {}),
        )
        .unwrap();
    for backup in [false, true] {
        assert_eq!(
            open_header(&path, backup).unwrap().len(),
            new_size - 2 * 128 * 1024
        );
    }
    let result = Command::new("/usr/sbin/diskutil")
        .arg("unmount")
        .arg(&image.device)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn open_header(path: &Path, backup: bool) -> io::Result<Volume> {
    Volume::open(
        path,
        PASSWORD,
        &OpenOptions {
            prf: Some(Prf::Sha512),
            pim: 1,
            backup,
            ..Default::default()
        },
    )
}

fn run_file_creation(path: &Path, size: u64, interrupt: bool) -> (ExitStatus, Vec<Value>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .arg("create")
        .arg(path)
        .arg("--size")
        .arg(size.to_string())
        .args([
            "--filesystem",
            "none",
            "--cipher",
            "Serpent-Twofish-AES",
            "--pim",
            "1",
            "--password-stdin",
            "--app-events",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(PASSWORD).unwrap();
    let mut events = Vec::new();
    let mut interrupted = false;
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let event: Value = serde_json::from_str(&line.unwrap()).unwrap();
        if event["event"] == "progress" {
            let written = event["written"].as_u64().unwrap();
            let total = event["total"].as_u64().unwrap();
            assert_eq!(total, size);
            assert!(written <= total);
            if interrupt
                && !interrupted
                && event["stage"] == "writing_data"
                && written > 0
                && written < total
            {
                let result = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
                assert_eq!(result, 0, "{}", io::Error::last_os_error());
                interrupted = true;
            }
        }
        events.push(event);
    }
    let status = child.wait().unwrap();
    assert_eq!(
        interrupted, interrupt,
        "unexpected creation events: {events:?}"
    );
    (status, events)
}

#[test]
fn sigint_during_file_creation_removes_the_partial_file_and_allows_retry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("volume.hc");
    let size = 16 * 1024 * 1024;
    let (status, events) = run_file_creation(&path, size, true);
    assert!(!status.success());
    let last = events.last().unwrap();
    assert_eq!(last["event"], "cancelled");
    assert_eq!(last["disk_changed"], false);
    assert!(!events.iter().any(|e| e["event"] == "created"));
    assert!(!path.exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

    let (status, events) = run_file_creation(&path, size, false);
    assert!(status.success(), "{events:?}");
    assert_eq!(events.last().unwrap()["event"], "created");
    let mut stages = events
        .iter()
        .filter(|e| e["event"] == "progress")
        .map(|e| e["stage"].as_str().unwrap());
    for expected in [
        "preparing",
        "writing_data",
        "flushing_data",
        "writing_headers",
    ] {
        assert!(
            stages.any(|stage| stage == expected),
            "missing or out-of-order {expected}: {events:?}"
        );
    }
    assert_eq!(fs::metadata(&path).unwrap().len(), size);
    for backup in [false, true] {
        assert_eq!(
            open_header(&path, backup).unwrap().cipher(),
            "Serpent-Twofish-AES"
        );
    }
}

fn cancelled(error: &io::Error) -> &CreationCancelled {
    error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<CreationCancelled>())
        .unwrap_or_else(|| panic!("expected a creation cancellation: {error}"))
}

#[test]
fn descriptor_cancellation_reports_whether_erasure_started_and_allows_retry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disposable-device.hc");
    let sentinel = vec![0x5a; 8 * 1024 * 1024];
    let size = sentinel.len() as u64;
    fs::write(&path, &sentinel).unwrap();
    let file = File::options().read(true).write(true).open(&path).unwrap();
    let options = CreationOptions {
        filesystem: VolumeFilesystem::None,
        pim: 1,
        ..Default::default()
    };
    let create = |control: &mut CreationControl<'_>| {
        create_volume_with_control(&file, size, 512, PASSWORD, &options, control)
    };

    let stop = AtomicBool::new(true);
    let error = create(&mut CreationControl::new(&stop, |_| {})).unwrap_err();
    assert!(!cancelled(&error).disk_changed);
    assert!(fs::read(&path).unwrap() == sentinel);

    stop.store(false, Ordering::Relaxed);
    let on_progress = |event: CreationProgress| {
        if event.stage == CreationStage::WritingData
            && event.written > 0
            && event.written < event.total
        {
            stop.store(true, Ordering::Relaxed);
        }
    };
    let error = create(&mut CreationControl::new(&stop, on_progress)).unwrap_err();
    assert!(cancelled(&error).disk_changed);
    let header_group = 128 * 1024;
    for offset in [0, size - header_group] {
        let mut bytes = [0; 512];
        file.read_exact_at(&mut bytes, offset).unwrap();
        assert_ne!(bytes, [0x5a; 512], "old bytes at {offset}");
    }
    for backup in [false, true] {
        let err = open_header(&path, backup)
            .err()
            .expect("interrupted volume unlocked");
        assert!(
            err.get_ref().is_some_and(|e| e.is::<NoMatchingHeader>()),
            "{err}"
        );
    }

    stop.store(false, Ordering::Relaxed);
    create(&mut CreationControl::new(&stop, |_| {})).unwrap();
    for backup in [false, true] {
        assert_eq!(
            open_header(&path, backup).unwrap().len(),
            size - 2 * header_group
        );
    }
}

fn assert_own_keyfile(error: io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    assert!(error.to_string().contains("its own keyfile"), "{error}");
}

#[test]
fn existing_container_cannot_be_its_own_keyfile_through_a_directory_or_hardlink() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("existing.hc");
    let keys = dir.path().join("keys");
    fs::create_dir(&keys).unwrap();
    let sentinel = vec![0x51; 2 * 1024 * 1024];
    fs::write(&image, &sentinel).unwrap();
    let alias = keys.join("alias");
    fs::hard_link(&image, &alias).unwrap();
    let file = File::options().read(true).write(true).open(&image).unwrap();
    let stop = AtomicBool::new(false);
    for path in [&image, &alias, &keys] {
        let options = CreationOptions {
            filesystem: VolumeFilesystem::None,
            pim: 1,
            keyfiles: vec![path.to_path_buf()],
            ..Default::default()
        };
        let error = create_volume_with_control(
            &file,
            sentinel.len() as u64,
            512,
            PASSWORD,
            &options,
            &mut CreationControl::new(&stop, |_| {}),
        )
        .unwrap_err();
        assert_own_keyfile(error);
        assert!(fs::read(&image).unwrap() == sentinel);
    }
    let seed = dir.path().join("separate.key");
    fs::write(&seed, b"independent keyfile").unwrap();
    let options = CreationOptions {
        filesystem: VolumeFilesystem::None,
        quick: true,
        pim: 1,
        keyfiles: vec![seed],
        ..Default::default()
    };
    create_volume_with_control(
        &file,
        sentinel.len() as u64,
        512,
        PASSWORD,
        &options,
        &mut CreationControl::new(&stop, |_| {}),
    )
    .unwrap();
    let credentials = OpenOptions {
        prf: Some(options.prf),
        pim: options.pim,
        keyfiles: options.keyfiles,
        ..Default::default()
    };
    Volume::open(&image, PASSWORD, &credentials).unwrap();
}

#[test]
#[ignore = "checks raw and block aliases of a read-only disposable DiskImages attachment"]
fn raw_and_block_aliases_are_rejected_before_accessing_the_creation_device() {
    use crabcrypt::create_disk_with_control;
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let backing = dir.path().join("readonly.hc");
    let sentinel = vec![0x51; 2 * 1024 * 1024];
    fs::write(&backing, &sentinel).unwrap();
    let disk = support::AttachedImage::attach_read_only(&backing, 512);
    let raw = Path::new("/dev").join(format!(
        "r{}",
        disk.device.file_name().unwrap().to_str().unwrap()
    ));
    let alias = dir.path().join("keyfile-alias");
    symlink(&raw, &alias).unwrap();
    let file = File::open(&raw).unwrap();
    let stop = AtomicBool::new(false);
    for path in [&disk.device, &raw, &alias] {
        assert!(disk.matches_backing());
        let options = CreationOptions {
            filesystem: VolumeFilesystem::None,
            pim: 1,
            keyfiles: vec![path.to_path_buf()],
            ..Default::default()
        };
        assert_own_keyfile(
            create_volume_with_control(
                &file,
                sentinel.len() as u64,
                512,
                PASSWORD,
                &options,
                &mut CreationControl::new(&stop, |_| {}),
            )
            .unwrap_err(),
        );
        // A zero registry ID cannot authorize a destructive open.
        assert_own_keyfile(
            create_disk_with_control(
                &disk.device,
                0,
                PASSWORD,
                &options,
                Default::default(),
                &mut CreationControl::new(&stop, |_| {}),
            )
            .unwrap_err(),
        );
    }
    drop(file);
    drop(disk);
    assert!(fs::read(&backing).unwrap() == sentinel);
}
