#![cfg(target_os = "macos")]
#[allow(dead_code)]
mod support;

use crabcrypt::{HostOptions, NoMatchingHeader, OpenOptions, Prf, Volume};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

const CRAB: &str = env!("CARGO_BIN_EXE_crabcrypt");

fn open(path: &Path, password: &[u8], fallback: bool) -> io::Result<Volume> {
    let host = HostOptions {
        read_write: true,
        allow_read_only_fallback: fallback,
        ..Default::default()
    };
    let options = OpenOptions {
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    Volume::open_for_mount(path, password, &options, host, None)
}

#[test]
fn permission_fallback_keeps_lock_credential_and_keyfile_failures() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("encrypted.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &path).unwrap();
    let reader = Volume::open(&path, b"test", &OpenOptions::default()).unwrap();
    assert_eq!(
        open(&path, b"test", true).err().unwrap().kind(),
        io::ErrorKind::ResourceBusy
    );
    drop(reader);
    if unsafe { libc::geteuid() } == 0 {
        // File mode bits cannot deny root; the read-only device test covers that case.
        return;
    }
    let denied_keyfile = dir.path().join("denied");
    fs::write(&denied_keyfile, b"no access").unwrap();
    fs::set_permissions(&denied_keyfile, fs::Permissions::from_mode(0o000)).unwrap();
    let options = OpenOptions {
        keyfiles: vec![denied_keyfile],
        ..Default::default()
    };
    let host = HostOptions {
        read_write: true,
        allow_read_only_fallback: true,
        ..Default::default()
    };
    assert_eq!(
        Volume::open_for_mount(&path, b"test", &options, host, None)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(open(&path, b"test", false).is_err());
    let mut strict = Command::new(CRAB)
        .arg("mount")
        .arg(&path)
        .args([
            "--read-write",
            "--password-stdin",
            "--prf",
            "sha512",
            "--app-events",
            // If strict access regresses, finish before attaching a filesystem.
            "--parent-pid",
            "0",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    strict.stdin.take().unwrap().write_all(b"test").unwrap();
    let output = strict.wait_with_output().unwrap();
    assert!(!output.status.success());
    let events = String::from_utf8(output.stdout).unwrap();
    assert!(
        events.contains(r#""kind":"permission""#) && !events.contains("attaching"),
        "{events}"
    );
    let wrong = open(&path, b"incorrect", true).err().unwrap();
    assert!(wrong.get_ref().unwrap().is::<NoMatchingHeader>());
    let ro = open(&path, b"test", true).unwrap();
    assert!(ro.read_only_fallback() && !ro.can_write());
    assert!(ro.write_at(0, b"x").is_err());
}

fn assert_read_only(
    tool: &str,
    host: &Path,
    mounted: &Path,
    volume_read_only: bool,
) -> io::Result<()> {
    if fs::read(mounted.join("DUMMY.TXT"))? != b"Dummy" {
        return Err(io::Error::other("fixture marker differs"));
    }
    let refused = fs::write(mounted.join("refused.txt"), b"must fail");
    if refused.err().and_then(|error| error.raw_os_error()) != Some(libc::EROFS) {
        return Err(io::Error::other(
            "mount did not reject a write as read-only",
        ));
    }
    let properties = Command::new(tool)
        .args(["-t", "--non-interactive", "--volume-properties"])
        .arg(host)
        .output()?;
    if !properties.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&properties.stderr).into_owned(),
        ));
    }
    let properties = String::from_utf8_lossy(&properties.stdout);
    let access = if volume_read_only {
        "Read-Only: Yes"
    } else {
        "Read-Only: No"
    };
    if !properties
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(access))
    {
        return Err(io::Error::other(format!(
            "Expected volume access {access}: {properties}"
        )));
    }
    Ok(())
}

fn crabcrypt_mount(host: &Path) {
    let dir = tempfile::tempdir().unwrap();
    let mounted = Command::new(CRAB)
        .args([
            "-t",
            "--non-interactive",
            "--mount",
            "--password=test",
            "--pim=0",
            "--keyfiles=",
            "--hash=sha512",
            "--protect-hidden=no",
        ])
        .arg(host)
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(
        mounted.status.success(),
        "{}",
        String::from_utf8_lossy(&mounted.stderr)
    );
    let checked = std::panic::catch_unwind(|| {
        assert!(String::from_utf8_lossy(&mounted.stderr).contains("mounted read-only"));
        assert_read_only(CRAB, host, dir.path(), true).unwrap();
    });
    let eject = Command::new(CRAB)
        .args(["-t", "--non-interactive", "--unmount"])
        .arg(host)
        .output()
        .unwrap();
    assert!(
        eject.status.success(),
        "{}",
        String::from_utf8_lossy(&eject.stderr)
    );
    if let Err(error) = checked {
        std::panic::resume_unwind(error);
    }
}

fn compare(host: &Path) {
    support::with_veracrypt(host, "test", None, |dir| {
        assert_read_only("veracrypt", host, dir, true)
    });
    crabcrypt_mount(host);
}

fn hdiutil(args: &[&str], path: &Path) {
    let result = Command::new("/usr/bin/hdiutil")
        .args(args)
        .arg(path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
#[ignore = "compares read-only hosts and a read-only ISO filesystem through disposable mounts in VeraCrypt and CrabCrypt"]
fn reference_and_crabcrypt_report_effective_access_on_write_protected_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let files = dir.path().join("source");
    fs::create_dir(&files).unwrap();
    let file = files.join("fixture.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &file).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        compare(&file);
    }
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let flag = |name| {
        Command::new("/usr/bin/chflags")
            .arg(name)
            .arg(&file)
            .status()
            .unwrap()
            .success()
    };
    assert!(flag("uchg"));
    let checked = std::panic::catch_unwind(|| {
        assert_eq!(
            fs::File::options()
                .write(true)
                .open(&file)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
        compare(&file);
    });
    assert!(flag("nouchg"));
    if let Err(error) = checked {
        std::panic::resume_unwind(error);
    }

    let image = dir.path().join("host.dmg");
    hdiutil(
        &[
            "create",
            "-format",
            "UDRO",
            "-fs",
            "HFS+",
            "-srcfolder",
            files.to_str().unwrap(),
        ],
        &image,
    );
    let mount = dir.path().join("host");
    fs::create_dir(&mount).unwrap();
    hdiutil(
        &[
            "attach",
            "-readonly",
            "-nobrowse",
            "-noautoopen",
            "-mountpoint",
            mount.to_str().unwrap(),
        ],
        &image,
    );
    let checked = std::panic::catch_unwind(|| {
        let file = mount.join("fixture.hc");
        assert_eq!(
            fs::File::options()
                .write(true)
                .open(&file)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EROFS)
        );
        compare(&file);
    });
    hdiutil(&["detach"], &mount);
    if let Err(error) = checked {
        std::panic::resume_unwind(error);
    }
    OpticalVolume::compare_access(dir.path());
}

struct OpticalVolume;

impl OpticalVolume {
    fn compare_access(directory: &Path) {
        let files = directory.join("iso-files");
        fs::create_dir(&files).unwrap();
        fs::write(files.join("DUMMY.TXT"), b"Dummy").unwrap();
        let image = directory.join("readonly.iso");
        hdiutil(
            &[
                "makehybrid",
                "-quiet",
                "-iso",
                "-joliet",
                "-o",
                image.to_str().unwrap(),
            ],
            &files,
        );
        let image = fs::read(image).unwrap();
        let host = directory.join("optical.hc");
        let password = "CrabCrypt optical test fixture";
        let size = image.len() + (256 << 10);
        let credentials = ["--hash=sha512", "--pim=1", "--keyfiles="];
        let create = Command::new("veracrypt")
            .args(["-t", "--non-interactive", "--create"])
            .arg(&host)
            .args([
                "--volume-type=normal",
                "--encryption=AES",
                "--filesystem=none",
                "--random-source=/dev/urandom",
            ])
            .args(credentials)
            .arg(format!("--size={size}"))
            .arg(format!("--password={password}"))
            .output()
            .unwrap();
        assert!(
            create.status.success(),
            "{}",
            String::from_utf8_lossy(&create.stderr)
        );
        {
            let options = OpenOptions {
                pim: 1,
                prf: Some(Prf::Sha512),
                ..Default::default()
            };
            let volume = Volume::open_writable(&host, password.as_bytes(), &options).unwrap();
            assert_eq!(volume.len(), image.len() as u64);
            assert_eq!(volume.write_at(0, &image).unwrap(), image.len());
            volume.sync().unwrap();
        }
        let container = fs::read(&host).unwrap();
        let mount = directory.join("optical");
        fs::create_dir(&mount).unwrap();
        for mount_options in [None, Some("ro")] {
            let read_only = mount_options.is_some();
            support::with_veracrypt_credentials(
                &host,
                password,
                &credentials,
                mount_options,
                |root| assert_read_only("veracrypt", &host, root, read_only),
            );
            let mut command = Command::new(CRAB);
            command
                .args(["-t", "--non-interactive", "--mount", "--protect-hidden=no"])
                .args(credentials)
                .arg(format!("--password={password}"));
            if let Some(options) = mount_options {
                command.arg(format!("--mount-options={options}"));
            }
            let mounted = command.arg(&host).arg(&mount).output().unwrap();
            assert!(
                mounted.status.success(),
                "{}",
                String::from_utf8_lossy(&mounted.stderr)
            );
            let check = std::panic::catch_unwind(|| {
                assert_read_only(CRAB, &host, &mount, read_only).unwrap();
                let listed = Command::new(CRAB).arg("list").arg(&host).output().unwrap();
                assert!(listed.status.success());
                let status: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
                assert_eq!(status[0]["filesystem_read_only"], true);
                assert_eq!(status[0]["read_only"], read_only);
            });
            let detach = Command::new(CRAB)
                .arg("dismount")
                .arg(&host)
                .output()
                .unwrap();
            assert!(
                detach.status.success(),
                "{}",
                String::from_utf8_lossy(&detach.stderr)
            );
            if let Err(error) = check {
                std::panic::resume_unwind(error);
            }
            assert_eq!(fs::read(&host).unwrap(), container);
        }
    }
}

#[test]
#[ignore = "mounts a genuinely immutable virtual disk without administrator authorization"]
fn crabcrypt_reports_effective_access_for_a_read_only_device() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("disk.hc");
    let original = fs::read("tests/fixtures/test.sha512.hc").unwrap();
    fs::write(&file, &original).unwrap();
    let device = support::AttachedImage::attach_read_only(&file, 512);
    assert_eq!(
        open(&device.device, b"test", false)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(libc::EROFS)
    );
    crabcrypt_mount(&device.device);
    drop(device);
    assert_eq!(fs::read(&file).unwrap(), original);
}
