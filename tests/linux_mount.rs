#![cfg(target_os = "linux")]

use crabcrypt::{OpenOptions, Prf, Volume, mount};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::sync::Arc;

fn volume(path: &Path, writable: bool) -> Arc<Volume> {
    let options = OpenOptions {
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    let open = if writable {
        Volume::open_writable
    } else {
        Volume::open
    };
    Arc::new(open(path, b"test", &options).unwrap())
}

#[test]
#[ignore = "requires a disposable Linux guest with root, FUSE and loop devices"]
fn protected_writes_report_eperm_on_fuse_and_eio_on_the_loop_device() {
    use std::os::unix::fs::{FileExt, OpenOptionsExt};

    #[repr(align(4096))]
    struct Aligned([u8; 1024]);

    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("outer.hc");
    let fixture = include_bytes!("fixtures/outer-hidden.hc");
    for private in [true, false] {
        fs::write(&image, fixture).unwrap();
        let volume = Arc::new(
            Volume::open_writable_protected(
                &image,
                b"crabcrypt-outer-test-password",
                &OpenOptions {
                    prf: Some(Prf::Sha512),
                    pim: 1,
                    ..Default::default()
                },
                None,
                b"crabcrypt-hidden-test-password",
                &OpenOptions {
                    prf: Some(Prf::Sha256),
                    pim: 2,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let mut mounted = mount::mount_device(Arc::clone(&volume)).unwrap();
        let mut options = File::options();
        options.write(true);
        let (path, errno) = if private {
            let name = mounted.device().file_name().unwrap();
            let backing =
                fs::read_to_string(Path::new("/sys/block").join(name).join("loop/backing_file"))
                    .unwrap();
            (Path::new(backing.trim_end()).to_owned(), libc::EPERM)
        } else {
            options.custom_flags(libc::O_DIRECT);
            (mounted.device().to_owned(), libc::EIO)
        };
        let bytes = Aligned([b'X'; 1024]);
        let fd = options.open(&path).unwrap();
        assert_eq!(
            fd.write_at(&bytes.0, 128 * 1024 - 512)
                .unwrap_err()
                .raw_os_error(),
            Some(errno)
        );
        assert!(volume.hidden_protection_triggered());
        drop(fd);
        let fd = options.open(&path).unwrap();
        assert_eq!(
            fd.write_at(&bytes.0[..512], 1024)
                .unwrap_err()
                .raw_os_error(),
            Some(errno)
        );
        drop(fd);
        mounted.detach().unwrap();
        assert!(fs::read(&image).unwrap() == fixture.as_slice());
    }
}

#[test]
#[ignore = "requires a disposable Linux guest with FUSE, loop, vfat and mount privileges"]
fn writes_persist_across_eject_and_the_next_read_only_mount() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("fixture.hc");
    let mountpoint = directory.path().join("mounted folder");
    fs::create_dir(&mountpoint).unwrap();
    let original = include_bytes!("fixtures/test.sha512.hc");
    fs::write(&source, original).unwrap();

    let mut mounted = mount::mount(volume(&source, true), &mountpoint).unwrap();
    assert_eq!(fs::read(mountpoint.join("Dummy.txt")).unwrap(), b"Dummy");
    let file = mountpoint.join("created.txt");
    let mut open_file = File::create(&file).unwrap();
    open_file.write_all(b"Linux loop fixture").unwrap();
    open_file.sync_all().unwrap();
    assert_eq!(
        mounted.detach().unwrap_err().kind(),
        ErrorKind::ResourceBusy
    );
    assert!(mounted.is_attached().unwrap());
    assert_eq!(
        mounted.force_detach().unwrap_err().kind(),
        ErrorKind::ResourceBusy
    );
    drop(open_file);
    mounted.detach().unwrap();

    assert!(!mounted.is_attached().unwrap());
    let ciphertext = fs::read(&source).unwrap();
    assert_ne!(ciphertext.as_slice(), original);
    assert!(
        !ciphertext
            .windows(18)
            .any(|bytes| bytes == b"Linux loop fixture")
    );
    let mut reopened = mount::mount(volume(&source, false), &mountpoint).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"Linux loop fixture");
    assert_eq!(
        fs::write(file, b"rejected").unwrap_err().kind(),
        ErrorKind::ReadOnlyFilesystem
    );
    reopened.detach().unwrap();
    assert_eq!(fs::read(source).unwrap(), ciphertext);
}

#[test]
#[ignore = "requires a disposable Linux guest with FUSE, loop and mount privileges"]
fn device_only_mount_exposes_the_fat_boot_sector_and_retains_a_busy_reader() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("fixture.hc");
    fs::write(&source, include_bytes!("fixtures/test.sha512.hc")).unwrap();
    let mut mounted = mount::mount_device(volume(&source, false)).unwrap();
    assert!(mounted.mount_point().as_os_str().is_empty());
    assert_eq!(mounted.filesystem_id(), None);
    let mut reader = File::open(mounted.device()).unwrap();
    let mut boot = [0; 512];
    reader.read_exact(&mut boot).unwrap();
    assert_eq!(boot[510..], [0x55, 0xaa]);
    assert_eq!(
        mounted.detach().unwrap_err().kind(),
        ErrorKind::ResourceBusy
    );
    assert!(mounted.is_attached().unwrap());
    drop(reader);
    mounted.detach().unwrap();
    assert!(!mounted.is_attached().unwrap());
}

#[test]
#[ignore = "requires a disposable Linux guest with root, FUSE, loop, vfat and a temporary directory with POSIX ACLs"]
fn sudo_requester_can_write_and_another_user_in_the_same_group_cannot_read() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    const REQUESTER: u32 = 1001;
    const GROUP: u32 = 1002;
    const OTHER: u32 = 1003;
    if std::env::var_os("CRABCRYPT_TEST_SUDO_ACCESS").is_none() {
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "sudo_requester_can_write_and_another_user_in_the_same_group_cannot_read",
            ])
            .env("CRABCRYPT_TEST_SUDO_ACCESS", "1")
            .env("SUDO_UID", REQUESTER.to_string())
            .env("SUDO_GID", GROUP.to_string())
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let fixture = tempfile::tempdir().unwrap();
    let source = fixture.path().join("volume.hc");
    fs::write(&source, include_bytes!("fixtures/test.sha512.hc")).unwrap();
    let parent = mount::default_mount_parent().unwrap();
    let path = parent.path().join("Volume");
    fs::create_dir(&path).unwrap();
    let mut mounted = mount::mount(volume(&source, true), &path).unwrap();
    let meta = path.join("Dummy.txt").metadata().unwrap();
    assert_eq!(
        (meta.uid(), meta.gid(), meta.mode() & 0o077),
        (REQUESTER, GROUP, 0)
    );
    assert_eq!(parent.path().metadata().unwrap().uid(), 0);

    let run_as = |uid, script| {
        Command::new("/bin/sh")
            .args(["-c", script, "sh"])
            .arg(&path)
            .arg(parent.path())
            .uid(uid)
            .gid(GROUP)
            .status()
            .unwrap()
            .success()
    };
    assert!(
        run_as(REQUESTER, r#"cd "$2""#),
        "requester could not traverse {parent:?}"
    );
    assert!(
        !run_as(REQUESTER, r#"echo marker > "$2/denied""#),
        "requester modified the parent"
    );
    assert!(
        run_as(REQUESTER, r#"echo saved > "$1/SAVED.TXT""#),
        "requester could not write to {path:?}"
    );
    assert_eq!(fs::read(path.join("SAVED.TXT")).unwrap(), b"saved\n");
    assert!(
        !run_as(OTHER, r#"cd "$2""#),
        "another user entered the mount parent"
    );
    assert!(
        !run_as(OTHER, r#"cat "$1/Dummy.txt""#),
        "another user read the encrypted volume"
    );
    mounted.detach().unwrap();
}

#[test]
#[ignore = "requires a disposable Linux guest with root, FUSE, loop and bind mounts"]
fn private_image_remains_owned_until_the_last_reader_and_bind_mount_release_it() {
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("fixture.hc");
    fs::write(&source, include_bytes!("fixtures/test.sha512.hc")).unwrap();
    let mut mounted = mount::mount_device(volume(&source, true)).unwrap();
    let loop_name = mounted.device().file_name().unwrap();
    let sysfs = Path::new("/sys/block")
        .join(loop_name)
        .join("loop/backing_file");
    let backing = fs::read_to_string(sysfs).unwrap();
    let image = Path::new(backing.trim_end_matches('\n'));
    let private = image.parent().unwrap();
    assert_eq!(private.metadata().unwrap().mode() & 0o777, 0o700);
    assert_eq!(image.metadata().unwrap().mode() & 0o777, 0o600);

    let reader = File::open(image).unwrap();
    assert_eq!(
        mounted.detach().unwrap_err().kind(),
        ErrorKind::ResourceBusy
    );
    assert!(image.exists());
    let alias = directory.path().join("alias");
    fs::create_dir(&alias).unwrap();
    assert!(
        Command::new("/bin/mount")
            .arg("--bind")
            .arg(private)
            .arg(&alias)
            .status()
            .unwrap()
            .success()
    );
    drop(reader);

    let detach = std::thread::scope(|scope| {
        let (sender, receiver) = mpsc::channel();
        let owner = &mut mounted;
        scope.spawn(move || {
            let _ = sender.send(owner.detach());
        });
        let result = receiver.recv_timeout(Duration::from_secs(10));
        assert!(
            Command::new("/bin/umount")
                .arg(&alias)
                .status()
                .unwrap()
                .success()
        );
        result
    });
    assert_eq!(detach.unwrap().unwrap_err().kind(), ErrorKind::ResourceBusy);
    mounted.detach().unwrap();
    assert!(!private.exists());
}

#[test]
#[ignore = "requires a disposable Linux guest with loop and mount privileges"]
fn four_k_read_only_block_source_matches_the_veracrypt_file() {
    use std::path::PathBuf;
    use std::process::Command;

    struct ReadOnlyLoop(PathBuf);
    impl Drop for ReadOnlyLoop {
        fn drop(&mut self) {
            let _ = Command::new("/sbin/losetup")
                .arg("--detach")
                .arg(&self.0)
                .status();
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.hc");
    fs::write(&source, include_bytes!("fixtures/test.sha512.hc")).unwrap();
    let output = Command::new("/sbin/losetup")
        .args([
            "--read-only",
            "--sector-size",
            "4096",
            "--find",
            "--show",
            "--",
        ])
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let raw = ReadOnlyLoop(PathBuf::from(
        String::from_utf8(output.stdout).unwrap().trim(),
    ));
    let file = volume(&source, false);
    let block = volume(&raw.0, false);
    let mut reference = vec![0; file.len() as usize];
    let mut actual = vec![0; reference.len()];
    file.read_at(0, &mut reference).unwrap();
    block.read_at(0, &mut actual).unwrap();
    assert!(reference == actual);
    drop(block);
    assert!(
        Volume::open_writable(
            &raw.0,
            b"test",
            &OpenOptions {
                prf: Some(Prf::Sha512),
                ..Default::default()
            }
        )
        .is_err()
    );
}
