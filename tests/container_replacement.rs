#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::{
    ContainerReplacement, CreationCancelled, CreationControl, CreationOptions, CreationStage,
    OpenOptions, Volume, VolumeFilesystem,
};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

const SIZE: u64 = 655_360;
const PASSWORD: &[u8] = b"disposable file-replacement test password";

fn options() -> CreationOptions {
    CreationOptions {
        quick: true,
        filesystem: VolumeFilesystem::None,
        pim: 1,
        ..Default::default()
    }
}

fn replace(path: &Path, size: u64, options: &CreationOptions) -> io::Result<()> {
    ContainerReplacement::select(path)?.create(
        path,
        size,
        PASSWORD,
        options,
        Default::default(),
        &mut CreationControl::new(&AtomicBool::new(false), |_| {}),
    )
}

#[test]
fn quick_format_preserves_inode_mode_and_aliases_and_removes_old_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("container");
    let alias = dir.path().join("second-name");
    let link = dir.path().join("symlink");
    fs::write(&path, vec![0x51; SIZE as usize]).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    fs::hard_link(&path, &alias).unwrap();
    symlink(&path, &link).unwrap();
    let original = path.metadata().unwrap();
    replace(&link, SIZE, &options()).unwrap();
    assert!(link.is_symlink());
    for name in [&alias, &path, &link] {
        let after = name.metadata().unwrap();
        assert_eq!(
            (after.dev(), after.ino(), after.mode()),
            (original.dev(), original.ino(), original.mode())
        );
        assert_eq!(after.len(), SIZE);
    }
    let encrypted = fs::read(&alias).unwrap();
    let area = 128 * 1024..encrypted.len() - 128 * 1024;
    assert!(encrypted[area].iter().all(|byte| *byte == 0));
    for backup in [false, true] {
        let credentials = OpenOptions {
            pim: 1,
            prf: Some(options().prf),
            backup,
            ..Default::default()
        };
        let held = Volume::open(&alias, PASSWORD, &credentials).unwrap();
        assert_eq!(held.len(), SIZE - 2 * 128 * 1024);
        let error = ContainerReplacement::select(&link).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy, "{error}");
    }
}

#[test]
fn bad_size_filesystem_or_keyfile_preserve_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("container");
    let keys = dir.path().join("keys");
    fs::create_dir(&keys).unwrap();
    let alias = keys.join("alias");
    fs::write(&path, b"keep these bytes").unwrap();
    fs::hard_link(&path, &alias).unwrap();
    let mut requests = vec![
        (SIZE - 1, options()),
        (
            SIZE,
            CreationOptions {
                cluster_size: Some(512),
                ..options()
            },
        ),
    ];
    for key in [&path, &alias, &keys] {
        requests.push((
            SIZE,
            CreationOptions {
                keyfiles: vec![key.clone()],
                ..options()
            },
        ));
    }
    for (size, options) in requests {
        let error = replace(&path, size, &options).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert_eq!(fs::read(&path).unwrap(), b"keep these bytes");
    }
    assert_eq!(
        ContainerReplacement::select(&keys).err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn replacing_or_retargeting_the_selected_name_before_first_write_preserves_both_files() {
    let dir = tempfile::tempdir().unwrap();
    for via_symlink in [false, true] {
        let path = dir.path().join(format!("selected-{via_symlink}"));
        let saved = dir.path().join(format!("original-{via_symlink}"));
        let other = dir.path().join(format!("other-{via_symlink}"));
        fs::write(&other, b"unrelated file").unwrap();
        if via_symlink {
            fs::write(&saved, b"original inode").unwrap();
            symlink(&saved, &path).unwrap();
        } else {
            fs::write(&path, b"original inode").unwrap();
        }
        let selected = ContainerReplacement::select(&path).unwrap();
        let stop = AtomicBool::new(false);
        let mut control = CreationControl::new(&stop, |event| {
            if event.stage == CreationStage::WritingData && event.written == 0 {
                if via_symlink {
                    fs::remove_file(&path).unwrap();
                    symlink(&other, &path).unwrap();
                } else {
                    fs::rename(&path, &saved).unwrap();
                    fs::hard_link(&other, &path).unwrap();
                }
            }
        });
        let error = selected
            .create(
                &path,
                SIZE,
                PASSWORD,
                &options(),
                Default::default(),
                &mut control,
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("selected container file changed"),
            "{error}"
        );
        assert_eq!(fs::read(&saved).unwrap(), b"original inode");
        assert_eq!(fs::read(&other).unwrap(), b"unrelated file");
    }
}

#[test]
fn an_unlocked_descriptor_in_another_process_blocks_an_authorized_rewrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("volume");
    fs::write(&path, b"open container").unwrap();
    let selected = ContainerReplacement::select(&path).unwrap();
    // The child holds the file without taking flock, like VeraCrypt on macOS.
    let mut holder = Command::new("/bin/sh")
        .args(["-c", "echo ready; read -r line"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(File::open(&path).unwrap())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(holder.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "ready");
    let error = selected
        .create(
            &path,
            SIZE,
            PASSWORD,
            &options(),
            Default::default(),
            &mut CreationControl::new(&AtomicBool::new(false), |_| {}),
        )
        .unwrap_err();
    drop(holder.stdin.take());
    holder.wait().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy, "{error}");
    assert_eq!(fs::read(&path).unwrap(), b"open container");
}

#[test]
fn cancellation_records_whether_the_selected_inode_was_changed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("container");
    let original = b"cancel before writing";
    for stage in [CreationStage::WritingData, CreationStage::FlushingData] {
        fs::write(&path, original).unwrap();
        let selected = ContainerReplacement::select(&path).unwrap();
        let stop = AtomicBool::new(false);
        let mut control = CreationControl::new(&stop, |event| {
            if event.stage == stage {
                stop.store(true, Ordering::Relaxed);
            }
        });
        let error = selected
            .create(
                &path,
                SIZE,
                PASSWORD,
                &options(),
                Default::default(),
                &mut control,
            )
            .unwrap_err();
        let cancelled = error
            .get_ref()
            .unwrap()
            .downcast_ref::<CreationCancelled>()
            .unwrap();
        if stage == CreationStage::WritingData {
            assert!(!cancelled.disk_changed);
            assert_eq!(fs::read(&path).unwrap(), original);
        } else {
            assert!(cancelled.disk_changed);
            assert_eq!(path.metadata().unwrap().len(), SIZE);
        }
    }
}

#[test]
fn file_size_limit_rejects_growth_before_truncation() {
    use std::os::unix::process::CommandExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tiny-file");
    fs::write(&path, b"original before growth").unwrap();
    let mut create = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
    create
        .args([
            "-t",
            "--create",
            "--force",
            "--non-interactive",
            "--volume-type=normal",
            "--size=640K",
            "--encryption=AES",
            "--hash=SHA-512",
            "--filesystem=none",
            "--pim=1",
            "--keyfiles=",
            "--quick",
            "--random-source=/dev/urandom",
            "--password=disposable file-replacement test password",
        ])
        .arg(&path);
    unsafe {
        create.pre_exec(|| {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let limit = libc::rlimit {
                rlim_cur: 32 * 1024,
                rlim_max: 32 * 1024,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = create.output().unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains(&io::Error::from_raw_os_error(libc::EFBIG).to_string()),
        "{error}"
    );
    assert_eq!(fs::read(&path).unwrap(), b"original before growth");
}

#[test]
#[ignore = "mounts a disposable replaced FAT container with VeraCrypt 1.26.31 on PATH"]
fn veracrypt_mounts_both_replacement_headers_and_prevents_reformatting() {
    let reference = Command::new("veracrypt")
        .args(["-t", "--version"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&reference.stdout).trim(),
        "VeraCrypt 1.26.31"
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("replace.hc");
    fs::write(&path, b"old container").unwrap();
    let fat = CreationOptions {
        filesystem: VolumeFilesystem::Fat,
        ..options()
    };
    replace(&path, 16 << 20, &fat).unwrap();
    for mode in ["ro", "headerbak,ro"] {
        support::with_veracrypt_credentials(
            &path,
            std::str::from_utf8(PASSWORD).unwrap(),
            &["--hash=sha512", "--pim=1", "--keyfiles="],
            Some(mode),
            |mounted| {
                fs::read_dir(mounted)?;
                match ContainerReplacement::select(&path) {
                    Err(error) if error.kind() == io::ErrorKind::ResourceBusy => Ok(()),
                    Err(error) => Err(error),
                    Ok(_) => Err(io::Error::other(
                        "selected a container mounted in VeraCrypt",
                    )),
                }
            },
        );
    }
}
