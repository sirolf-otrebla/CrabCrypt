#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::{OpenOptions, Prf, Volume};
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .args(args)
        .output()
        .unwrap()
}

fn list(source: &Path) -> Vec<Value> {
    let output = cli(&["list", source.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

struct Mount(Child);

impl Mount {
    fn start(path: &Path, options: &[&str]) -> (Self, Value) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
        command
            .arg("mount")
            .arg(path)
            .args(["--password-stdin", "--prf", "sha512"])
            .args(options);
        let mut mount = Mount(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        mount.0.stdin.take().unwrap().write_all(b"test").unwrap();
        let mut line = String::new();
        BufReader::new(mount.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        (mount, serde_json::from_str(&line).unwrap())
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            unsafe {
                libc::kill(self.0.id() as i32, libc::SIGTERM);
            }
            let _ = self.0.wait();
        }
    }
}

fn set_fixture_mtime(path: &Path) -> SystemTime {
    let modified = UNIX_EPOCH + Duration::new(1_610_000_000, 123_456_700);
    fs::File::open(path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    path.metadata().unwrap().modified().unwrap()
}

#[test]
#[ignore = "writes through writable macOS mounts of a disposable container"]
fn native_dismount_restores_exact_container_mtime_unless_requested() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("copy.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &path).unwrap();
    for update in [false, true] {
        let original = set_fixture_mtime(&path);
        let mut options = vec!["--read-write"];
        if update {
            options.push("--update-timestamps");
        }
        let (mut mount, record) = Mount::start(&path, &options);
        let folder = Path::new(record["mount_point"].as_str().unwrap());
        fs::write(
            folder.join("TIMES.TXT"),
            if update { b"update" } else { b"retain" },
        )
        .unwrap();
        assert!(cli(&["dismount", path.to_str().unwrap()]).status.success());
        let after = path.metadata().unwrap().modified().unwrap();
        if update {
            assert!(after > original);
        } else {
            assert_eq!(after, original);
        }
        assert!(mount.0.wait().unwrap().success());
    }
}

#[test]
#[ignore = "requires VeraCrypt 1.26.31 on PATH to compare writable container timestamps"]
fn veracrypt_timestamp_mount_option_controls_container_modification_time() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("reference.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &path).unwrap();
    for update in [false, true] {
        let original = set_fixture_mtime(&path);
        support::with_veracrypt(&path, "test", update.then_some("ts"), |folder| {
            fs::write(
                folder.join("TIMES.TXT"),
                if update { b"update" } else { b"retain" },
            )
        });
        let after = path.metadata().unwrap().modified().unwrap();
        if update {
            assert!(after > original);
        } else {
            // VeraCrypt's Unix File::Close uses utime, which has whole-second precision.
            assert_eq!(
                after.duration_since(UNIX_EPOCH).unwrap().as_secs(),
                original.duration_since(UNIX_EPOCH).unwrap().as_secs()
            );
        }
    }
}

#[test]
#[ignore = "mounts two disposable fixture copies through macOS DiskImages"]
fn list_and_dismount_independent_workers_without_ejecting_a_recycled_slot() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("first.hc");
    let b = dir.path().join("second.hc");
    for path in [&a, &b] {
        fs::copy("tests/fixtures/test.sha512.hc", path).unwrap();
    }
    let (mut first, first_ready) = Mount::start(&a, &[]);
    let (mut second, second_ready) = Mount::start(&b, &[]);
    let alias = dir.path().join("first-alias.hc");
    fs::hard_link(&a, &alias).unwrap();
    for mode in ["--mount-options=ro", "--force"] {
        let duplicate = cli(&[
            "-t",
            "--non-interactive",
            "--stdin",
            mode,
            alias.to_str().unwrap(),
        ]);
        assert_eq!(duplicate.status.code(), Some(1));
        assert_eq!(
            duplicate.stderr,
            b"Error: The volume you are trying to mount is already mounted.\n"
        );
    }
    let status_a = list(&a).pop().unwrap();
    let status_b = list(&b).pop().unwrap();
    assert_eq!(status_a["slot"], first_ready["slot"]);
    assert_ne!(status_a["slot"], status_b["slot"]);
    assert_eq!(status_b["mount_point"], second_ready["mount_point"]);
    assert_eq!(status_a["read_only"], true);
    assert_eq!(status_a.get("source_device_id"), Some(&Value::Null));
    assert_eq!(status_a.get("custom_mount_point"), Some(&Value::Null));
    let slot = status_a["slot"].as_u64().unwrap();
    let slot_value = slot.to_string();
    let detail = cli(&["list", "--verbose", "--slot", &slot_value]);
    assert!(
        detail.status.success(),
        "{}",
        String::from_utf8_lossy(&detail.stderr)
    );
    let detail: Vec<Value> = serde_json::from_slice(&detail.stdout).unwrap();
    assert_eq!(detail[0]["session_id"], status_a["session_id"]);
    assert_eq!(detail[0]["cipher"], "AES");
    assert_eq!(detail[0]["mode"], "XTS");
    assert!(detail[0]["bytes_read"].as_u64().unwrap() > 0);
    assert_eq!(detail[0]["bytes_written"], 0);
    let session_id = status_a["session_id"].as_str().unwrap();
    let args = [
        "dismount",
        "--slot",
        &slot_value,
        "--session-id",
        session_id,
    ];
    assert!(cli(&args).status.success());
    assert!(first.0.wait().unwrap().success());
    let (mut replacement, _) = Mount::start(&a, &["--slot", &slot_value]);
    let refused = cli(&args);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("changed"));
    assert_ne!(list(&a)[0]["session_id"], status_a["session_id"]);
    let release = Command::new("/usr/bin/hdiutil")
        .arg("detach")
        .arg(status_b["device"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(release.status.success());
    assert!(second.0.wait().unwrap().success());
    assert!(!cli(&["list", b.to_str().unwrap()]).status.success());
    assert!(cli(&["dismount", a.to_str().unwrap()]).status.success());
    assert!(replacement.0.wait().unwrap().success());
}

#[test]
fn selected_read_only_disk_cannot_be_replaced_with_a_container() {
    let result = cli(&[
        "mount",
        "tests/fixtures/test.sha512.hc",
        "--read-only",
        "--device-id",
        "1",
        "--password-stdin",
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("expected a selected disk device"));
}

#[test]
#[ignore = "reattaches a disposable encrypted image and mounts its raw node read-only"]
fn read_only_disk_selection_survives_mount_and_rejects_a_stale_identity() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("copy.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &image).unwrap();
    let options = OpenOptions {
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    let identify = |disk: &Path| {
        Volume::open(disk, b"test", &options)
            .unwrap()
            .source_device_id()
            .unwrap()
    };
    let first = support::AttachedImage::attach(&image, 512);
    let previous_id = identify(&first.device);
    drop(first);
    let second = support::AttachedImage::attach(&image, 512);
    let current_id = identify(&second.device);
    assert_ne!(previous_id, current_id);
    let name = second.device.file_name().unwrap().to_str().unwrap();
    let raw = second.device.with_file_name(format!("r{name}"));
    let alias = temp.path().join("disk-alias");
    std::os::unix::fs::symlink(&raw, &alias).unwrap();
    assert_eq!(identify(&alias), current_id);
    let rejected = cli(&[
        "mount",
        raw.to_str().unwrap(),
        "--password-stdin",
        "--read-only",
        "--device-id",
        &previous_id.to_string(),
    ]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("disconnected or changed"));

    let folder = temp.path().join("custom");
    fs::create_dir(&folder).unwrap();
    let folder = folder.canonicalize().unwrap();
    let (mut mount, _) = Mount::start(
        &raw,
        &[
            "--read-only",
            "--device-id",
            &current_id.to_string(),
            "--mount-point",
            folder.to_str().unwrap(),
        ],
    );
    let status = list(&raw).pop().unwrap();
    assert_eq!(status["source_device_id"], current_id);
    assert_eq!(status["read_only"], true);
    assert_eq!(status["custom_mount_point"], folder.to_str().unwrap());
    assert_eq!(status["mount_point"], status["custom_mount_point"]);
    let mut lookup = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .args([
            "list",
            "--app-events",
            "--app-source-device-id",
            &current_id.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut events = BufReader::new(lookup.stdout.take().unwrap()).lines();
    let manifest: Value = serde_json::from_str(&events.next().unwrap().unwrap()).unwrap();
    assert!(
        manifest["slots"]
            .as_array()
            .unwrap()
            .contains(&status["slot"])
    );
    let event = events
        .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
        .find(|event| event["slot"] == status["slot"])
        .unwrap();
    assert_eq!(event["record"]["session_id"], status["session_id"]);
    drop(lookup.stdin.take());
    assert!(lookup.wait().unwrap().success());
    assert_eq!(fs::read(folder.join("Dummy.txt")).unwrap(), b"Dummy");
    assert_eq!(
        fs::write(folder.join("new"), [])
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EROFS)
    );
    assert!(cli(&["dismount", raw.to_str().unwrap()]).status.success());
    assert!(mount.0.wait().unwrap().success());
    assert!(folder.is_dir());
}
