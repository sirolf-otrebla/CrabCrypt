#![cfg(target_os = "macos")]

use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
            let _ = self.0.wait();
        }
    }
}

fn command(source: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
    command.arg("mount").arg(source).args([
        "--app-events",
        "--password-stdin",
        "--app-password-cache",
        "--prf",
        "sha512",
    ]);
    command
}

fn launch(
    source: &Path,
    options: &[&str],
    candidates: &[&[u8]],
    password: &[u8],
) -> (Worker, UnixStream) {
    let (mut parent, child) = UnixStream::pair().unwrap();
    parent
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let worker = command(source)
        .args(options)
        .stdin(Stdio::from(OwnedFd::from(child)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    parent.write_all(&[candidates.len() as u8]).unwrap();
    for candidate in candidates {
        parent.write_all(&[candidate.len() as u8]).unwrap();
        parent.write_all(candidate).unwrap();
    }
    parent.write_all(password).unwrap();
    parent.shutdown(Shutdown::Write).unwrap();
    (Worker(worker), parent)
}

fn wait_for_mount(worker: &mut Worker, socket: &mut UnixStream) -> Zeroizing<Vec<u8>> {
    let mut events = BufReader::new(worker.0.stdout.take().unwrap());
    let mut frame_len = [0u8];
    socket.read_exact(&mut frame_len).unwrap();
    let mut effective = Zeroizing::new(vec![0; frame_len[0] as usize]);
    socket.read_exact(&mut effective).unwrap();
    for expected in ["unlocking", "attaching", "mounted"] {
        let mut line = String::new();
        events.read_line(&mut line).unwrap();
        let event: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(event["event"], expected);
        if !effective.is_empty() {
            assert!(
                !line
                    .as_bytes()
                    .windows(effective.len())
                    .any(|bytes| bytes == effective.as_slice())
            );
        }
        if expected == "mounted" {
            assert!(Path::new(event["mount_point"].as_str().unwrap()).is_dir());
        }
    }
    assert_eq!(
        unsafe { libc::kill(worker.0.id() as i32, libc::SIGTERM) },
        0
    );
    assert!(worker.0.wait().unwrap().success());
    effective
}

#[test]
fn a_one_way_input_pipe_cannot_receive_app_cache_credentials() {
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(b"\0test").unwrap();
    drop(writer);
    let dir = tempfile::tempdir().unwrap();
    let result = command(Path::new("tests/fixtures/test.sha512.hc"))
        .arg("--mount-point")
        .arg(dir.path().join("absent"))
        .stdin(reader)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let events: Vec<Value> = serde_json::Deserializer::from_slice(&result.stdout)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        events.iter().any(|event| event["event"] == "error"
            && event["detail"].as_str().unwrap().contains("socket"))
    );
    assert!(!events.iter().any(|event| event["event"] == "attaching"));
}

#[test]
#[ignore = "mounts two copies of a disposable keyfile-protected VeraCrypt fixture"]
fn a_successful_keyfile_mount_returns_only_the_effective_credential_to_its_parent() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.hc");
    let second = dir.path().join("second.hc");
    let keyfile = dir.path().join("keyfile");
    fs::copy("tests/fixtures/keyfile.hc", &first).unwrap();
    fs::copy(&first, &second).unwrap();
    fs::copy("tests/fixtures/example.key", &keyfile).unwrap();
    let expected = crabcrypt::effective_unix_password(b"", std::slice::from_ref(&keyfile)).unwrap();
    let (mut worker, mut socket) = launch(
        &first,
        &["--pim", "1", "--keyfile", keyfile.to_str().unwrap()],
        &[],
        b"",
    );
    let effective = wait_for_mount(&mut worker, &mut socket);
    assert!(effective.as_slice() == expected.as_slice());
    fs::remove_file(keyfile).unwrap();
    let (mut worker, mut socket) = launch(&second, &["--pim", "1"], &[b"wrong", &effective], b"");
    assert!(wait_for_mount(&mut worker, &mut socket).is_empty());
}

#[test]
fn an_unmountable_target_never_returns_the_unlocked_password() {
    let dir = tempfile::tempdir().unwrap();
    let keyfile = Path::new("tests/fixtures/example.key")
        .canonicalize()
        .unwrap();
    let image = dir.path().join("copy.hc");
    fs::copy("tests/fixtures/keyfile.hc", &image).unwrap();
    let (mut worker, mut socket) = launch(
        &image,
        &[
            "--pim",
            "1",
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--mount-point",
            dir.path().to_str().unwrap(),
        ],
        &[],
        b"",
    );
    assert!(!worker.0.wait().unwrap().success());
    let mut byte = [0];
    assert_eq!(socket.read(&mut byte).unwrap(), 0);
}

#[test]
#[ignore = "mounts a disposable protected outer volume"]
fn protected_mounts_cache_only_the_outer_password_and_stop_on_a_hidden_failure() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("protected.hc");
    fs::copy("tests/fixtures/outer-hidden.hc", &image).unwrap();
    let options = [
        "--read-write",
        "--protect-hidden",
        "--credentials-framed",
        "--hidden-prf",
        "sha256",
    ];
    let outer = b"crabcrypt-outer-test-password";
    let hidden = b"crabcrypt-hidden-test-password";
    let frame = |outer: &[u8], hidden: &[u8]| {
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.extend(1u32.to_be_bytes());
        bytes.extend(2u32.to_be_bytes());
        bytes.extend((outer.len() as u32).to_be_bytes());
        bytes.extend(outer);
        bytes.extend(hidden);
        bytes
    };
    let (mut worker, mut socket) = launch(&image, &options, &[], &frame(outer, hidden));
    let effective = wait_for_mount(&mut worker, &mut socket);
    assert!(effective.as_slice() == outer);
    let (mut worker, mut socket) = launch(
        &image,
        &options,
        &[&effective, b"wrong outer"],
        &frame(b"", b"wrong hidden"),
    );
    assert!(!worker.0.wait().unwrap().success());
    let events: Vec<Value> = serde_json::Deserializer::from_reader(worker.0.stdout.take().unwrap())
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(events.last().unwrap()["kind"], "hidden_credentials");
    assert_eq!(socket.read(&mut [0u8]).unwrap(), 0);
}
