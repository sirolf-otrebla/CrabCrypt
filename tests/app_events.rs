#![cfg(target_os = "macos")]

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use serde_json::Value;

fn mount_worker(path: &Path, pim: u32, password: &[u8]) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .arg("mount")
        .arg(path)
        .arg("--parent-pid")
        .arg(std::process::id().to_string())
        .args([
            "--app-events",
            "--password-stdin",
            "--prf",
            "sha512",
            "--pim",
        ])
        .arg(pim.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(password).unwrap();
    child
}

#[test]
fn gui_distinguishes_credentials_missing_files_and_invalid_volumes() {
    let dir = tempfile::tempdir().unwrap();
    let small = dir.path().join("not-a-volume");
    std::fs::write(&small, b"ordinary file").unwrap();
    for (path, kind) in [
        (Path::new("tests/fixtures/outer-hidden.hc"), "credentials"),
        (&dir.path().join("missing"), "not_found"),
        (&small, "volume"),
    ] {
        let output = mount_worker(path, 1, b"incorrect")
            .wait_with_output()
            .unwrap();
        assert!(!output.status.success());
        let events: Vec<Value> = serde_json::Deserializer::from_slice(&output.stdout)
            .into_iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["event"], "unlocking");
        assert_eq!(events[1]["event"], "error");
        assert_eq!(events[1]["kind"], kind);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn create_worker_refuses_a_regular_file_as_a_disk() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("disk2");
    let before = b"original contents";
    std::fs::write(&target, before).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .arg("create")
        .arg(&target)
        .args([
            "--device-id",
            "123",
            "--erase",
            "--app-events",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"disposable test password")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("Choose an external disk or partition")
    );
    assert!(result.stdout.is_empty());
    assert_eq!(std::fs::read(target).unwrap(), before);
}

#[test]
#[ignore = "mounts a disposable fixture and temporarily keeps its file open"]
fn gui_receives_mount_progress_and_can_retry_a_busy_eject() {
    let mut child = mount_worker(Path::new("tests/fixtures/test.sha512.hc"), 0, b"test");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next = || serde_json::from_str::<Value>(&lines.next().unwrap().unwrap()).unwrap();
    assert_eq!(next()["event"], "unlocking");
    assert_eq!(next()["event"], "attaching");
    let mounted = next();
    assert_eq!(mounted["event"], "mounted");
    let path = Path::new(mounted["mount_point"].as_str().unwrap());
    let file = std::fs::File::open(path.join("Dummy.txt")).unwrap();
    let request_eject = || unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(request_eject(), 0);
    let error = next();
    drop(file);
    assert_eq!(request_eject(), 0);
    assert!(child.wait().unwrap().success());
    assert_eq!(error["event"], "error");
    assert_eq!(error["kind"], "busy", "{error}");
    assert!(!path.exists());
}
