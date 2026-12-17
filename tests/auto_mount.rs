#![cfg(target_os = "macos")]

use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
};

fn worker_error(path: &Path, password: &[u8], probe: bool) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
    cmd.args([
        "mount",
        "--app-events",
        "--password-stdin",
        "--prf",
        "sha512",
        "--read-write",
    ]);
    if probe {
        cmd.arg("--probe-before-write");
    }
    let mut child = cmd
        .arg("--")
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(password).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    let events = String::from_utf8(out.stdout).unwrap();
    events
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|v| v["event"] == "error")
        .unwrap()["kind"]
        .as_str()
        .unwrap()
        .into()
}

#[test]
fn scan_probes_read_only_and_keeps_a_competing_readers_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scan.hc");
    let data = include_bytes!("fixtures/test.sha512.hc");
    fs::write(&path, data).unwrap();
    let _reader = File::options()
        .read(true)
        .custom_flags(libc::O_SHLOCK)
        .open(&path)
        .unwrap();
    assert_eq!(worker_error(&path, b"wrong", false), "busy");
    assert_eq!(worker_error(&path, b"wrong", true), "credentials");
    assert_eq!(worker_error(&path, b"test", true), "busy");
    assert_eq!(fs::read(&path).unwrap().as_slice(), data);
}

fn favorite_retry(
    fixture: &[u8],
    readonly: bool,
    flags: &[&str],
    inputs: impl FnOnce(&Path) -> String,
) {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let profile = home.join("config/VeraCrypt");
    let point = home.join("occupied-folder");
    fs::create_dir_all(&profile).unwrap();
    fs::create_dir(&point).unwrap();
    fs::write(point.join("keep"), b"occupied").unwrap();
    let source = home.join("test.hc");
    fs::write(&source, fixture).unwrap();
    let keyfile = home.join("wrong.key");
    fs::write(&keyfile, b"unrelated").unwrap();
    fs::write(
        profile.join("Favorite Volumes.xml"),
        format!(
            r#"<favorites><volume readonly="{}" mountpoint="{}">{}</volume></favorites>"#,
            u8::from(readonly),
            point.display(),
            source.display()
        ),
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
    cmd.args(["-t", "--auto-mount=favorites", "--hash=sha512"])
        .args(flags);
    if !readonly {
        cmd.arg(format!("--protection-keyfiles={}", keyfile.display()));
    }
    let mut child = cmd
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(inputs(&keyfile).as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    // This mount-point error is reached only after both required headers authenticated.
    assert!(error.contains("mount folder must be empty"), "{error}");
    assert_eq!(fs::read(point.join("keep")).unwrap(), b"occupied");
    assert_eq!(fs::read(source).unwrap(), fixture);
}

#[test]
fn interactive_favorite_can_correct_its_own_pim_and_keyfile() {
    favorite_retry(
        include_bytes!("fixtures/test.sha512.hc"),
        true,
        &[],
        |key| format!("test\n2\n{}\n\ntest\n0\n\n", key.display()),
    );
}

#[test]
fn correcting_hidden_credentials_preserves_the_authenticated_outer_options() {
    favorite_retry(
        include_bytes!("fixtures/outer-hidden.hc"),
        false,
        &[
            "--password=crabcrypt-outer-test-password",
            "--pim=1",
            "--protect-hidden=yes",
            "--protection-password=wrong",
            "--protection-pim=4",
            "--protection-hash=sha256",
        ],
        |_| "crabcrypt-hidden-test-password\n2\n\n".into(),
    );
}
