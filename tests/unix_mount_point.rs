#![cfg(target_os = "macos")]

use std::{
    env, fs,
    path::Path,
    process::{Command, Stdio},
};

fn exercise(program: &Path) {
    let folder = tempfile::tempdir().unwrap();
    let source = folder.path().join("plain-marker");
    fs::write(&source, b"ordinary non-volume marker data").unwrap();
    let search = folder.path().join("search");
    let nested = search.join("nested");
    let sibling = folder.path().join("search-sibling");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir(&sibling).unwrap();
    let env_path = env::var_os("PATH").unwrap_or_default();
    let search_path = env::join_paths(env::split_paths(&env_path).chain([search.clone()])).unwrap();
    let run = |path: Option<&Path>, override_path: bool| {
        let mut cmd = Command::new(program);
        cmd.env("PATH", &search_path).args([
            "-t",
            "--non-interactive",
            "--mount",
            "--mount-options=ro",
            "--protect-hidden=no",
            "--password=disposable",
            "--hash=SHA-512",
            "--keyfiles=",
        ]);
        if override_path {
            cmd.arg("--allow-insecure-mount");
        }
        let output = cmd
            .arg(&source)
            .args(path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8(output.stderr).unwrap()
    };
    let marker_error = run(None, false);
    assert!(!marker_error.is_empty());
    assert!(
        !marker_error.contains("mount point is not allowed"),
        "{marker_error}"
    );
    assert_eq!(run(Some(&sibling), false), marker_error);
    for destination in [&search, &nested] {
        let blocked = run(Some(destination), false);
        assert!(
            blocked.contains("directory that is part of the PATH environment variable"),
            "{blocked}"
        );
        assert_eq!(run(Some(destination), true), marker_error);
    }
}

#[test]
fn text_mount_validates_the_selected_directory_before_opening_the_source() {
    exercise(env!("CARGO_BIN_EXE_crabcrypt").as_ref());
}

#[test]
#[ignore = "authenticates a disposable fixture and checks its automatically chosen mount directory"]
fn worker_validates_its_generated_mount_directory() {
    let folder = tempfile::tempdir().unwrap();
    let source = folder.path().join("marker.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &source).unwrap();
    let scratch = folder.path().join("temporary");
    fs::create_dir(&scratch).unwrap();
    let env_path = env::var_os("PATH").unwrap_or_default();
    let search = env::join_paths(env::split_paths(&env_path).chain([scratch.clone()])).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
    command.env("TMPDIR", &scratch).env("PATH", &search);
    let output = command
        .args([
            "-t",
            "--non-interactive",
            "--mount",
            "--mount-options=ro",
            "--protect-hidden=no",
            "--password=test",
            "--hash=SHA-512",
            "--keyfiles=",
        ])
        .arg(&source)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    if output.status.success() {
        let cleanup = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
            .env("TMPDIR", &scratch)
            .args(["-t", "--non-interactive", "--unmount"])
            .arg(&source)
            .output()
            .unwrap();
        assert!(
            cleanup.status.success(),
            "{}",
            String::from_utf8_lossy(&cleanup.stderr)
        );
    }
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("directory that is part of the PATH environment variable"),
        "{error}"
    );
    for entry in fs::read_dir(scratch).unwrap() {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.starts_with("CrabCrypt-") || name == "CrabCrypt-sessions",
            "{name}"
        );
    }
}

#[test]
#[ignore = "compares mount-point decisions with VeraCrypt 1.26.31 using an ordinary marker file"]
fn signed_reference_has_the_same_path_policy() {
    let oracle = env::var_os("VERACRYPT").unwrap();
    let version = Command::new(&oracle)
        .args(["-t", "--version"])
        .output()
        .unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        "VeraCrypt 1.26.31"
    );
    exercise(oracle.as_ref());
}
