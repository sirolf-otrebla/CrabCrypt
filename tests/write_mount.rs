#![cfg(target_os = "macos")]

mod support;

use crabcrypt::create_volume;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use support::{AttachedImage, with_veracrypt};

struct Worker(Child);

impl Worker {
    fn mount(source: &Path, password: &str, writable: bool) -> (Self, PathBuf) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
        command
            .arg("mount")
            .arg(source)
            .args(["--password-stdin", "--prf", "sha512"]);
        if writable {
            command.arg("--read-write");
        }
        let mut worker = Self(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        worker
            .0
            .stdin
            .take()
            .unwrap()
            .write_all(password.as_bytes())
            .unwrap();
        let mut ready = String::new();
        BufReader::new(worker.0.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let event: serde_json::Value =
            serde_json::from_str(&ready).expect("mount worker returned no ready state");
        let path = PathBuf::from(event["mount_point"].as_str().unwrap());
        assert_ne!(
            fs::metadata(&path).unwrap().dev(),
            fs::metadata(path.parent().unwrap()).unwrap().dev()
        );
        (worker, path)
    }

    fn eject(&mut self) {
        assert_eq!(unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) }, 0);
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            unsafe {
                libc::kill(self.0.id() as i32, libc::SIGTERM);
            }
            let _ = self.0.wait();
        }
    }
}

const HEADER_GROUP: usize = 128 * 1024;

fn header_groups(container: &Path) -> Vec<u8> {
    let host = File::open(container).unwrap();
    let mut groups = vec![0; HEADER_GROUP * 2];
    let (first, last) = groups.split_at_mut(HEADER_GROUP);
    host.read_exact_at(first, 0).unwrap();
    host.read_exact_at(last, host.metadata().unwrap().len() - HEADER_GROUP as u64)
        .unwrap();
    groups
}

fn modify_files(mountpoint: &Path) -> io::Result<Vec<u8>> {
    let dir = mountpoint.join("Documents");
    fs::create_dir(&dir)?;
    let draft = dir.join("Draft.txt");
    let mut data = b"created by CrabCrypt\n".repeat(503);
    fs::write(&draft, &data)?;
    let mut editor = File::options().write(true).open(&draft)?;
    editor.seek(SeekFrom::Start(509))?;
    let replacement = b"edited across sector boundaries\n".repeat(113);
    editor.write_all(&replacement)?;
    data[509..509 + replacement.len()].copy_from_slice(&replacement);
    editor.set_len(7001)?;
    data.truncate(7001);
    let trailer = b"appended after truncation\n".repeat(193);
    editor.seek(SeekFrom::End(0))?;
    editor.write_all(&trailer)?;
    data.extend_from_slice(&trailer);
    editor.sync_all()?;
    drop(editor);
    fs::rename(draft, dir.join("Saved.txt"))?;
    fs::write(dir.join("Deleted.txt"), b"delete this")?;
    fs::remove_file(dir.join("Deleted.txt"))?;
    Ok(data)
}

fn verify_files(mountpoint: &Path, expected: &[u8]) -> io::Result<()> {
    let dir = mountpoint.join("Documents");
    if fs::read(dir.join("Saved.txt"))? != expected {
        return Err(io::Error::other("reopened file contents differ"));
    }
    for absent in ["Draft.txt", "Deleted.txt"] {
        match fs::metadata(dir.join(absent)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => {
                return Err(io::Error::other(format!(
                    "unexpected directory entry {absent}"
                )));
            }
        }
    }
    Ok(())
}

fn round_trip(source: &Path, backing: &Path, password: &str) {
    let before = header_groups(backing);
    let (mut writer, folder) = Worker::mount(source, password, true);
    let expected = modify_files(&folder).unwrap();
    writer.eject();
    assert!(!folder.exists());
    let (mut reader, folder) = Worker::mount(source, password, false);
    verify_files(&folder, &expected).unwrap();
    assert_eq!(
        File::create_new(folder.join("read-only.txt"))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EROFS)
    );
    reader.eject();
    with_veracrypt(source, password, Some("ro"), |folder| {
        verify_files(folder, &expected)
    });
    let host = fs::read(backing).unwrap();
    assert!(
        !host
            .windows(64)
            .any(|candidate| candidate == &expected[509..573]),
        "file contents were written to the host in plaintext"
    );
    assert!(
        header_groups(backing) == before,
        "writable mounting changed a reserved header region"
    );
}

#[test]
#[ignore = "writes to a disposable copy of upstream VeraCrypt's FAT volume and reopens it in both applications"]
fn edits_to_a_veracrypt_fat_container_persist_after_eject() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("test.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &image).unwrap();
    round_trip(&image, &image, "test");
}

#[test]
#[ignore = "writes through a disposable 4 KiB-sector exFAT disk device and verifies its files with VeraCrypt"]
fn edits_to_a_new_encrypted_disk_persist_after_eject() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("new.hc");
    let password = "disposable write test password";
    let size = 32 * 1024 * 1024;
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    file.set_len(size).unwrap();
    create_volume(&file, size, 4096, password.as_bytes(), |_, _| {}).unwrap();
    drop(file);
    let disk = AttachedImage::attach(&image, 4096);
    assert!(disk.matches_backing());
    round_trip(&disk.device, &image, password);
}
