#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
            let _ = self.0.wait();
        }
    }
}

fn start(source: &Path) -> (Worker, PathBuf) {
    let mut worker = Worker(
        Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
            .arg("mount")
            .arg(source)
            .args(["--password-stdin", "--prf", "sha512"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    worker.0.stdin.take().unwrap().write_all(b"test").unwrap();
    let mut line = String::new();
    BufReader::new(worker.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let state: Value = serde_json::from_str(&line).expect("the worker reported its mount");
    assert!(state["device"].as_str().unwrap().starts_with("/dev/disk"));
    (worker, state["mount_point"].as_str().unwrap().into())
}

#[test]
#[ignore = "attaches a disposable read-only volume through macOS DiskImages"]
fn mounted_file_is_readable_and_readonly_until_ejected() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("reference.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &source).unwrap();
    let digest = Sha256::digest(fs::read(&source).unwrap());
    enum Finish {
        Quit,
        Eject,
        UnmountFilesystem,
    }
    for finish in [Finish::Quit, Finish::Eject, Finish::UnmountFilesystem] {
        let (mut worker, path) = start(&source);
        assert_eq!(fs::read(path.join("Dummy.txt")).unwrap(), b"Dummy");
        let error = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path.join("should-be-read-only"))
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EROFS));
        match finish {
            Finish::Quit => assert_eq!(
                unsafe { libc::kill(worker.0.id() as i32, libc::SIGTERM) },
                0
            ),
            Finish::Eject => assert!(
                Command::new("/usr/bin/hdiutil")
                    .arg("detach")
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success()
            ),
            Finish::UnmountFilesystem => assert!(
                Command::new("/usr/sbin/diskutil")
                    .arg("unmount")
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success()
            ),
        }
        let start = Instant::now();
        loop {
            if let Some(status) = worker.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "mount worker did not exit"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!path.exists());
        assert_eq!(Sha256::digest(fs::read(&source).unwrap()), digest);
    }
}

#[test]
#[ignore = "attaches a disposable image and exits its GUI stand-in"]
fn gui_parent_exit_dismounts_the_volume() {
    let mut parent = Command::new("/bin/sh")
        .args([
            "-c",
            r#"
            printf %s test | "$1" mount "$2" --prf sha512 --password-stdin --parent-pid "$$" &
            read -r release
        "#,
            "crabcrypt-app",
        ])
        .arg(env!("CARGO_BIN_EXE_crabcrypt"))
        .arg("tests/fixtures/test.sha512.hc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(parent.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let state: Value = serde_json::from_str(&line).unwrap();
    let mount_point = Path::new(state["mount_point"].as_str().unwrap());
    assert_eq!(fs::read(mount_point.join("Dummy.txt")).unwrap(), b"Dummy");
    parent.stdin.take().unwrap().write_all(b"exit\n").unwrap();
    assert!(parent.wait().unwrap().success());
    let start = Instant::now();
    while mount_point.exists() {
        assert!(start.elapsed() < Duration::from_secs(30), "orphaned mount");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "attaches a disposable VeraCrypt volume as a decrypted device without mounting a filesystem"]
fn attaches_a_device_without_a_filesystem_and_dismounts_by_slot() {
    use std::io::Read;
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("device-only.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &source).unwrap();
    let mut expected = [0; 512];
    let options = crabcrypt::OpenOptions {
        prf: Some(crabcrypt::Prf::Sha512),
        ..Default::default()
    };
    crabcrypt::Volume::open(&source, b"test", &options)
        .unwrap()
        .read_at(0, &mut expected)
        .unwrap();
    for access in ["--read-only", "--read-write"] {
        let mut worker = Worker(
            Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
                .arg("mount")
                .arg(&source)
                .args([
                    access,
                    "--no-filesystem",
                    "--app-events",
                    "--prf",
                    "sha512",
                    "--password-stdin",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        worker.0.stdin.take().unwrap().write_all(b"test").unwrap();
        let state = BufReader::new(worker.0.stdout.take().unwrap())
            .lines()
            .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
            .find(|event| event["event"] == "mounted")
            .expect("the disposable volume did not mount");
        assert_eq!(state["mount_point"], "");
        assert!(state["filesystem_id"].is_null());
        let mut sector = [0; 512];
        let device = state["device"].as_str().unwrap();
        fs::File::open(device)
            .unwrap()
            .read_exact(&mut sector)
            .unwrap();
        assert_eq!(sector, expected);
        let raw_device = format!("/dev/r{}", device.strip_prefix("/dev/").unwrap());
        let mut held = fs::File::open(raw_device).unwrap();
        let refused = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
            .args(["-t", "--non-interactive", "--dismount"])
            .arg(&source)
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(
            refused.stderr,
            b"Error: The volume is in use. Close files and applications using it, then retry unmounting.\n"
        );
        held.read_exact(&mut sector).unwrap();
        assert_eq!(sector, expected);
        drop(held);
        let status = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
            .arg("dismount")
            .arg("--slot")
            .arg(state["slot"].to_string())
            .arg("--session-id")
            .arg(state["session_id"].as_str().unwrap())
            .status()
            .unwrap();
        assert!(status.success());
        assert!(worker.0.wait().unwrap().success());
    }
}

#[test]
#[ignore = "exits a disposable GUI parent while a writable file is open"]
fn gui_parent_exit_waits_until_the_last_writer_closes() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("busy.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &source).unwrap();
    let mut parent = Command::new("/bin/sh").args([
        "-c", r#"printf %s test | "$1" mount "$2" --read-write --prf sha512 --password-stdin --parent-pid "$$" & read -r release"#,
        "crabcrypt-app",
    ]).arg(env!("CARGO_BIN_EXE_crabcrypt")).arg(&source)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(parent.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let state: Value = serde_json::from_str(&line).unwrap();
    let point = Path::new(state["mount_point"].as_str().unwrap());
    let mut file = fs::File::create_new(point.join("SAVED.TXT")).unwrap();
    file.write_all(b"before app exit").unwrap();
    parent.stdin.take().unwrap().write_all(b"exit\n").unwrap();
    assert!(parent.wait().unwrap().success());
    std::thread::sleep(Duration::from_secs(2));
    file.write_all(b", after app exit").unwrap();
    drop(file);
    let start = Instant::now();
    while point.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "busy orphaned mount"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let (mut worker, path) = self::start(&source);
    let contents = fs::read(path.join("SAVED.TXT")).unwrap();
    assert_eq!(contents, b"before app exit, after app exit");
    unsafe { libc::kill(worker.0.id() as i32, libc::SIGTERM) };
    assert!(worker.0.wait().unwrap().success());
}

#[test]
#[ignore = "creates and mounts disposable exFAT and HFS+ containers with the VeraCrypt CLI"]
fn reads_files_written_by_veracrypt_on_exfat_and_hfs_plus() {
    for filesystem in ["exFAT", "HFS+"] {
        let temp = tempfile::Builder::new()
            .prefix("CrabCrypt-interop-")
            .tempdir()
            .unwrap();
        let source = temp.path().join("filesystem.hc");
        let create = Command::new("veracrypt")
            .args(["-t", "--non-interactive", "--create"])
            .arg(&source)
            .args([
                "--size=32MiB",
                "--volume-type=normal",
                "--encryption=AES",
                "--hash=sha512",
                "--keyfiles=",
                "--password=test",
                "--pim=0",
                "--random-source=/dev/urandom",
            ])
            .arg(format!("--filesystem={filesystem}"))
            .output()
            .unwrap();
        assert!(
            create.status.success(),
            "{filesystem}: {}",
            String::from_utf8_lossy(&create.stderr)
        );

        let reference = temp.path().join("reference");
        fs::create_dir(&reference).unwrap();
        let reference_transaction = support::veracrypt_mount_lock();
        let mount = Command::new("veracrypt")
            .args([
                "-t",
                "--non-interactive",
                "--mount",
                "--protect-hidden=no",
                "--hash=sha512",
                "--keyfiles=",
                "--password=test",
                "--pim=0",
            ])
            .arg(&source)
            .arg(&reference)
            .output()
            .unwrap();
        assert!(
            mount.status.success(),
            "{filesystem}: {}",
            String::from_utf8_lossy(&mount.stderr)
        );

        let contents = format!("CrabCrypt compatibility test for {filesystem}\n").repeat(512);
        let marker = "VeraCrypt interoperability.txt";
        let write = (|| -> std::io::Result<()> {
            if fs::metadata(&reference)?.dev() == fs::metadata(temp.path())?.dev() {
                return Err(std::io::Error::other(
                    "VeraCrypt did not mount at the test path",
                ));
            }
            let mut file = fs::File::create(reference.join(marker))?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()
        })();
        let detach = Command::new("veracrypt")
            .args(["-t", "--non-interactive", "--unmount"])
            .arg(&source)
            .output()
            .unwrap();
        if !detach.status.success() {
            let path = temp.keep();
            panic!(
                "VeraCrypt could not unmount {path:?}: {}",
                String::from_utf8_lossy(&detach.stderr)
            );
        }
        drop(reference_transaction);
        write.unwrap();
        let (_worker, mountpoint) = start(&source);
        assert_eq!(
            fs::read(mountpoint.join(marker)).unwrap(),
            contents.as_bytes()
        );
    }
}
