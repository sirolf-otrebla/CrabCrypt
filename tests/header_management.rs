use crabcrypt::headers::{self, Credentials, Target};
use crabcrypt::{OpenOptions, Prf, Volume};
use std::fs;
use std::io::{self, Write};
use std::num::NonZeroU32;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const SLOT: usize = 65_536;
const GROUP: usize = 2 * SLOT;
const OUTER: Credentials<'static> = Credentials {
    password: b"crabcrypt-outer-test-password",
    pim: 1,
    prf: Some(Prf::Sha512),
    keyfiles: &[],
};
const HIDDEN: Credentials<'static> = Credentials {
    password: b"crabcrypt-hidden-test-password",
    pim: 2,
    prf: Some(Prf::Sha256),
    keyfiles: &[],
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn host(dir: &tempfile::TempDir) -> PathBuf {
    let path = dir.path().join("outer.hc");
    fs::copy(fixture("outer-hidden.hc"), &path).unwrap();
    path
}

fn volume(path: &Path, user: &Credentials<'_>, backup: bool) -> io::Result<Volume> {
    Volume::open(
        path,
        user.password,
        &OpenOptions {
            pim: user.pim,
            prf: user.prf,
            keyfiles: user.keyfiles.to_vec(),
            backup,
        },
    )
}

fn plaintext(path: &Path, user: &Credentials<'_>, backup: bool) -> Vec<u8> {
    let volume = volume(path, user, backup).unwrap();
    let mut plain = vec![0; volume.len() as usize];
    assert_eq!(volume.read_at(0, &mut plain).unwrap(), plain.len());
    plain
}

fn erase_headers(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let end = bytes.len();
    bytes[..GROUP].fill(0);
    bytes[end - GROUP..].fill(0);
    fs::write(path, bytes).unwrap();
}

#[test]
fn external_backup_recovers_both_credentials_after_both_header_groups_are_lost() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let target = Target::Path(&path);
    let backup = dir.path().join("headers");
    let pristine = fs::read(&path).unwrap();
    let end = pristine.len();
    let normal = plaintext(&path, &OUTER, false);
    let hidden = plaintext(&path, &HIDDEN, false);
    #[cfg(target_os = "macos")]
    let active_writer = {
        let file = fs::File::options()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.try_lock().unwrap();
        headers::check_backup_credentials(Target::select(&path).unwrap(), false, &OUTER).unwrap();
        file
    };
    headers::backup(target, &backup, &OUTER, Some(&HIDDEN)).unwrap();
    #[cfg(target_os = "macos")]
    {
        assert_eq!(
            headers::restore(target, Some(&backup), &OUTER)
                .unwrap_err()
                .kind(),
            io::ErrorKind::ResourceBusy
        );
        drop(active_writer);
    }
    let saved = fs::read(&backup).unwrap();
    assert_eq!(saved.len(), GROUP);
    for at in [0, SLOT] {
        assert_ne!(saved[at..at + 64], pristine[at..at + 64]);
        assert_ne!(
            saved[at..at + 64],
            pristine[end - GROUP + at..end - GROUP + at + 64]
        );
    }
    assert!(fs::read(&path).unwrap() == pristine);
    erase_headers(&path);
    headers::restore(target, Some(&backup), &OUTER).unwrap();
    for at in [SLOT, end - SLOT] {
        assert!(
            fs::read(&path).unwrap()[at..at + SLOT]
                .iter()
                .all(|&b| b == 0)
        );
    }
    let after_normal = fs::read(&path).unwrap();
    headers::restore(target, Some(&backup), &HIDDEN).unwrap();
    let after_both = fs::read(&path).unwrap();
    assert!(after_both[GROUP..end - GROUP] == pristine[GROUP..end - GROUP]);
    for at in [0, end - GROUP] {
        assert!(after_normal[at..at + SLOT] == after_both[at..at + SLOT]);
    }
    for embedded in [false, true] {
        assert!(plaintext(&path, &OUTER, embedded) == normal);
        assert!(plaintext(&path, &HIDDEN, embedded) == hidden);
    }
    for at in [0, SLOT] {
        assert_ne!(
            after_both[at..at + 64],
            after_both[end - GROUP + at..end - GROUP + at + 64]
        );
        assert_ne!(after_both[at..at + 64], saved[at..at + 64]);
    }

    // A subsequent hidden-only repair must work with just its embedded copy.
    let mut damaged = after_both;
    damaged[SLOT..GROUP].fill(0);
    fs::write(&path, &damaged).unwrap();
    headers::restore(target, None, &HIDDEN).unwrap();
    let repaired = fs::read(&path).unwrap();
    assert!(repaired[..SLOT] == damaged[..SLOT]);
    assert!(repaired[GROUP..] == damaged[GROUP..]);
    assert!(plaintext(&path, &HIDDEN, false) == hidden);
    assert!(plaintext(&path, &OUTER, false) == normal);
}

#[test]
fn backup_uses_embedded_copy_and_internal_repair_preserves_remaining_headers() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let target = Target::Path(&path);
    let mut damaged = fs::read(&path).unwrap();
    damaged[..SLOT].fill(0);
    fs::write(&path, &damaged).unwrap();
    let backup = dir.path().join("headers");
    headers::backup(target, &backup, &OUTER, None).unwrap();
    assert!(
        headers::restore(target, Some(&backup), &HIDDEN).is_err(),
        "normal-only backup must omit the hidden header"
    );
    assert!(fs::read(&path).unwrap() == damaged);
    headers::restore(target, None, &OUTER).unwrap();
    let repaired = fs::read(&path).unwrap();
    assert!(repaired[SLOT..] == damaged[SLOT..]);
    assert!(plaintext(&path, &OUTER, false) == plaintext(&path, &OUTER, true));
    assert_eq!(
        headers::backup(target, &backup, &OUTER, None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
}

#[test]
fn changes_hidden_credentials_and_preserves_the_outer_volume_and_encrypted_payload() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let target = Target::Path(&path);
    let pristine = fs::read(&path).unwrap();
    let plain = plaintext(&path, &HIDDEN, false);
    let keys = [fixture("example.key")];
    let new = Credentials {
        password: b"",
        keyfiles: &keys,
        prf: Some(Prf::Sha512),
        pim: 3,
    };
    headers::change(target, &HIDDEN, &new, NonZeroU32::new(3).unwrap()).unwrap();
    let current = fs::read(&path).unwrap();
    let end = pristine.len();
    assert!(current[..SLOT] == pristine[..SLOT]);
    assert!(current[GROUP..end - SLOT] == pristine[GROUP..end - SLOT]);
    assert_ne!(
        current[SLOT..SLOT + 64],
        current[end - SLOT..end - SLOT + 64]
    );
    for embedded in [false, true] {
        assert!(volume(&path, &HIDDEN, embedded).is_err());
        assert!(plaintext(&path, &new, embedded) == plain);
        assert!(volume(&path, &OUTER, embedded).is_ok());
    }
    headers::change(target, &new, &HIDDEN, NonZeroU32::MIN).unwrap();
    assert!(plaintext(&path, &HIDDEN, false) == plain);
}

#[test]
fn failed_operations_preserve_the_source_and_existing_backups() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let target = Target::Path(&path);
    let wrong = Credentials {
        password: b"incorrect",
        ..OUTER
    };
    let invalid = Credentials {
        pim: u32::MAX,
        ..OUTER
    };
    let pristine = fs::read(&path).unwrap();
    let backup = dir.path().join("headers");
    assert!(headers::backup(target, &backup, &wrong, None).is_err());
    assert!(!backup.exists());
    fs::write(&backup, b"existing file").unwrap();
    assert!(headers::backup(target, &backup, &OUTER, None).is_err());
    assert_eq!(fs::read(&backup).unwrap(), b"existing file");
    assert!(headers::restore(target, Some(&backup), &OUTER).is_err());
    assert!(headers::restore(target, None, &wrong).is_err());
    assert!(headers::change(target, &wrong, &OUTER, NonZeroU32::MIN).is_err());
    assert!(headers::change(target, &OUTER, &invalid, NonZeroU32::MIN).is_err());
    let _mount = volume(&path, &OUTER, false).unwrap();
    assert_eq!(
        headers::change(target, &OUTER, &OUTER, NonZeroU32::MIN)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ResourceBusy
    );
    assert!(fs::read(&path).unwrap() == pristine);
}

#[test]
fn refuses_keyfiles_changed_by_the_header_operation() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let target = Target::Path(&path);
    let original = fs::read(&path).unwrap();
    let keys_dir = dir.path().join("keys");
    fs::create_dir(&keys_dir).unwrap();
    let alias = keys_dir.join("link.key");
    fs::hard_link(&path, &alias).unwrap();
    for entry in [&path, &alias, &keys_dir] {
        let keys = std::slice::from_ref(entry);
        let new = Credentials {
            password: b"",
            keyfiles: keys,
            ..OUTER
        };
        assert!(
            headers::change(target, &OUTER, &new, NonZeroU32::MIN)
                .unwrap_err()
                .to_string()
                .contains("own keyfile")
        );
    }
    assert!(fs::read(&path).unwrap() == original);
    fs::remove_file(alias).unwrap();
    fs::copy(fixture("example.key"), keys_dir.join("key")).unwrap();
    let user = Credentials {
        password: b"",
        keyfiles: std::slice::from_ref(&keys_dir),
        ..OUTER
    };
    let backup = keys_dir.join("backup");
    let host = dir.path().join("keyfile.hc");
    fs::copy(fixture("keyfile.hc"), &host).unwrap();
    assert!(headers::backup(Target::Path(&host), &backup, &user, None).is_err());
    assert!(!backup.exists());
    assert!(volume(&host, &user, false).is_ok());
}

#[test]
fn header_operations_preserve_regular_container_timestamps() {
    use std::time::{Duration, SystemTime};
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let target = Target::Path(&path);
    let backup = dir.path().join("headers");
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let file = fs::File::options()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_times(fs::FileTimes::new().set_modified(time).set_accessed(time))
        .unwrap();
    drop(file);
    let check = || {
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.modified().unwrap(), time);
        assert_eq!(meta.accessed().unwrap(), time);
    };
    headers::backup(target, &backup, &OUTER, None).unwrap();
    check();
    headers::restore(target, None, &OUTER).unwrap();
    check();
    headers::restore(target, Some(&backup), &OUTER).unwrap();
    check();
    headers::change(target, &OUTER, &OUTER, NonZeroU32::MIN).unwrap();
    check();
    let short = Credentials {
        password: b"too short",
        ..OUTER
    };
    let previous = fs::read(&path).unwrap();
    assert!(
        headers::change(target, &OUTER, &short, NonZeroU32::MIN)
            .unwrap_err()
            .to_string()
            .contains("20")
    );
    assert!(fs::read(&path).unwrap() == previous);
}

#[test]
fn unrelated_decryptable_header_cannot_overwrite_valid_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let file = dir.path().join("other-volume.hc");
    fs::copy(fixture("keyfile.hc"), &file).unwrap();
    let keyfiles = [fixture("example.key")];
    let key = Credentials {
        password: b"",
        keyfiles: &keyfiles,
        ..OUTER
    };
    headers::change(Target::Path(&file), &key, &OUTER, NonZeroU32::MIN).unwrap();
    let other = dir.path().join("other.headers");
    headers::backup(Target::Path(&file), &other, &OUTER, None).unwrap();
    let target = Target::Path(&path);
    let mut original = fs::read(&path).unwrap();
    assert!(
        headers::restore(target, Some(&other), &OUTER)
            .unwrap_err()
            .to_string()
            .contains("different volume")
    );
    assert!(fs::read(&path).unwrap() == original);
    let end = original.len();
    original[end - GROUP..end - SLOT].copy_from_slice(&fs::read(&other).unwrap()[..SLOT]);
    fs::write(&path, &original).unwrap();
    assert!(headers::restore(target, None, &OUTER).is_err());
    assert!(headers::change(target, &OUTER, &OUTER, NonZeroU32::MIN).is_err());
    assert!(fs::read(&path).unwrap() == original);
}

fn feed(command: &mut Command, stdin: &str) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
#[cfg(unix)]
fn desktop_worker_checks_selected_identity_and_reads_both_credentials_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let meta = fs::metadata(&path).unwrap();
    let keyfile = dir.path().join("replacement keyfile");
    fs::write(&keyfile, b"disposable keyfile material").unwrap();
    let command = |id: String| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
        cmd.args(["headers", "change"])
            .arg(&path)
            .args([
                "--prf",
                "sha512",
                "--new-prf",
                "sha256",
                "--wipe-passes",
                "1",
                "--credentials-stdin",
                "--file-id",
            ])
            .arg(id)
            .arg("--new-keyfile")
            .arg(&keyfile);
        cmd
    };
    let input = r#"[{"password":"crabcrypt-outer-test-password","pim":1},{"password":"replacement for desktop worker","pim":2}]"#;
    let before = fs::read(&path).unwrap();
    let failure = feed(
        &mut command(format!("{}:{}", meta.dev(), meta.ino() + 1)),
        input,
    );
    assert!(!failure.status.success());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("replaced"));
    assert!(fs::read(&path).unwrap() == before);
    let result = feed(
        &mut command(format!("{}:{}", meta.dev(), meta.ino())),
        input,
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let new = Credentials {
        password: b"replacement for desktop worker",
        pim: 2,
        prf: Some(Prf::Sha256),
        keyfiles: std::slice::from_ref(&keyfile),
    };
    let expected = plaintext(&fixture("outer-hidden.hc"), &OUTER, false);
    let password_only = Credentials {
        keyfiles: &[],
        ..new
    };
    for backup in [false, true] {
        assert!(volume(&path, &OUTER, backup).is_err());
        assert!(volume(&path, &password_only, backup).is_err());
        assert!(plaintext(&path, &new, backup) == expected);
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let mut remove = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
        remove
            .args([
                "-t",
                "-C",
                "--non-interactive",
                "--stdin",
                "--hash=sha256",
                "--pim=2",
                "--new-password=replacement for desktop worker",
                "--new-pim=2",
                "--new-keyfiles=",
                "--random-source=/dev/urandom",
                "--keyfiles",
            ])
            .arg(&keyfile)
            .arg(&path);
        let result = feed(&mut remove, "replacement for desktop worker\n");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        for backup in [false, true] {
            assert!(volume(&path, &new, backup).is_err());
            assert!(plaintext(&path, &password_only, backup) == expected);
        }
    }
}

fn veracrypt() -> Command {
    Command::new(std::env::var_os("VERACRYPT").unwrap_or_else(|| "veracrypt".into()))
}

fn header_oracle(path: &Path, action: &str, hash: Option<&str>, input: &str) {
    let mut cmd = veracrypt();
    cmd.args(["-t", action, "--random-source=/dev/urandom"])
        .arg(path);
    if let Some(hash) = hash {
        cmd.arg(format!("--hash={hash}"));
    }
    let output = feed(&mut cmd, input);
    assert!(output.status.success(), "VeraCrypt {action}: {output:?}");
}

const LEGACY: Credentials<'static> = Credentials {
    password: b"crabcrypt-legacy-layout-password",
    pim: 1,
    prf: Some(Prf::Sha512),
    keyfiles: &[],
};

#[test]
fn legacy_tools_modify_only_the_single_512_byte_header() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.hc");
    fs::copy(fixture("legacy-v1-aes.hc"), &path).unwrap();
    let target = Target::Path(&path);
    let original = fs::read(&path).unwrap();
    let plain = plaintext(&path, &LEGACY, false);
    let backup = dir.path().join("legacy.headers");
    assert!(headers::backup(target, &backup, &LEGACY, Some(&HIDDEN)).is_err());
    headers::backup(target, &backup, &LEGACY, None).unwrap();
    let saved = fs::read(&backup).unwrap();
    assert_eq!(saved.len(), 1024);
    assert_ne!(&saved[..64], &original[..64]);
    assert!(headers::restore(target, None, &LEGACY).is_err());
    let new = Credentials {
        password: b"updated legacy test password",
        prf: Some(Prf::Sha256),
        ..LEGACY
    };
    headers::change(target, &LEGACY, &new, NonZeroU32::new(3).unwrap()).unwrap();
    assert!(volume(&path, &LEGACY, false).is_err());
    assert!(plaintext(&path, &new, false) == plain);
    let mut damaged = fs::read(&path).unwrap();
    assert!(damaged[512..] == original[512..]);
    damaged[..512].fill(0);
    fs::write(&path, &damaged).unwrap();
    headers::restore(target, Some(&backup), &LEGACY).unwrap();
    assert!(plaintext(&path, &LEGACY, false) == plain);
    assert!(fs::read(&path).unwrap()[512..] == original[512..]);
    let invalid = dir.path().join("wrong-size");
    let mut disguised = saved.clone();
    disguised.resize(GROUP, 0);
    fs::write(&invalid, disguised).unwrap();
    assert!(headers::restore(target, Some(&invalid), &LEGACY).is_err());
}

#[test]
#[ignore = "runs the VeraCrypt CLI on a disposable legacy-layout copy"]
fn exchanges_legacy_header_backups_with_veracrypt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.hc");
    fs::copy(fixture("legacy-v1-aes.hc"), &path).unwrap();
    let target = Target::Path(&path);
    let original = fs::read(&path).unwrap();
    let plain = plaintext(&path, &LEGACY, false);
    let ours = dir.path().join("ours.headers");
    let upstream = dir.path().join("upstream.headers");
    headers::backup(target, &ours, &LEGACY, None).unwrap();
    header_oracle(
        &path,
        "--backup-headers",
        Some("sha512"),
        &format!(
            "crabcrypt-legacy-layout-password\n1\n\nn\ny\n{}\n",
            upstream.display()
        ),
    );
    assert_eq!(fs::metadata(&upstream).unwrap().len(), 1024);
    let mut damaged = original.clone();
    damaged[..512].fill(0);
    fs::write(&path, &damaged).unwrap();
    headers::restore(target, Some(&upstream), &LEGACY).unwrap();
    assert!(plaintext(&path, &LEGACY, false) == plain);
    fs::write(&path, &damaged).unwrap();
    header_oracle(
        &path,
        "--restore-headers",
        Some("sha512"),
        &format!(
            "2\ny\n{}\ncrabcrypt-legacy-layout-password\n1\n\n",
            ours.display()
        ),
    );
    assert!(plaintext(&path, &LEGACY, false) == plain);
    assert!(fs::read(&path).unwrap()[512..] == original[512..]);
}

#[test]
#[ignore = "runs the VeraCrypt CLI to change credentials on a disposable container"]
fn exchanges_password_keyfile_pim_and_kdf_changes_with_veracrypt() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let original = fs::read(&path).unwrap();
    let plain = plaintext(&path, &OUTER, false);
    let keys = [fixture("example.key")];
    let new = Credentials {
        password: b"",
        prf: Some(Prf::Sha256),
        pim: 2,
        keyfiles: &keys,
    };
    headers::change(
        Target::Path(&path),
        &OUTER,
        &new,
        NonZeroU32::new(3).unwrap(),
    )
    .unwrap();
    let output = veracrypt()
        .args([
            "-t",
            "--non-interactive",
            "--change",
            "--random-source=/dev/urandom",
            "--password=",
            "--hash=sha256",
            "--pim=2",
            "--new-password=another test password",
            "--new-hash=sha512",
            "--new-pim=0",
            "--new-keyfiles=",
        ])
        .arg(format!("--keyfiles={}", keys[0].display()))
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success(), "VeraCrypt --change: {output:?}");
    let recovered = Credentials {
        password: b"another test password",
        pim: 0,
        ..OUTER
    };
    for backup in [false, true] {
        assert!(volume(&path, &new, backup).is_err());
        assert!(plaintext(&path, &recovered, backup) == plain);
        assert!(volume(&path, &HIDDEN, backup).is_ok());
    }
    let after = fs::read(&path).unwrap();
    assert!(after[SLOT..after.len() - GROUP] == original[SLOT..original.len() - GROUP]);
    assert!(after[after.len() - SLOT..] == original[original.len() - SLOT..]);
}

#[test]
#[ignore = "runs VeraCrypt on disposable fixtures and mounts an exFAT backup drive on macOS"]
fn exchanges_encrypted_header_backups_with_veracrypt() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let target = Target::Path(&path);
    let pristine = fs::read(&path).unwrap();
    let normal = plaintext(&path, &OUTER, false);
    let hidden = plaintext(&path, &HIDDEN, false);
    #[cfg(target_os = "macos")]
    let (backup_directory, _backup_disk) = {
        let disk = dir.path().join("backups.dmg");
        let directory = dir.path().join("backup disk");
        fs::create_dir(&directory).unwrap();
        let output = Command::new("/usr/bin/hdiutil")
            .args([
                "create",
                "-size",
                "32m",
                "-fs",
                "ExFAT",
                "-volname",
                "Backup Test",
            ])
            .arg(&disk)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let attached = support::AttachedImage::attach_image_at(&disk, &directory);
        assert_ne!(
            fs::metadata(&directory).unwrap().dev(),
            fs::metadata(dir.path()).unwrap().dev(),
            "The backup image did not mount at the test destination"
        );
        (directory, attached)
    };
    #[cfg(not(target_os = "macos"))]
    let backup_directory = dir.path();
    let ours = backup_directory.join("crabcrypt.headers");
    let upstream = backup_directory.join("veracrypt.headers");
    headers::backup(target, &ours, &OUTER, Some(&HIDDEN)).unwrap();
    #[cfg(target_os = "macos")]
    {
        let previous = fs::read(&ours).unwrap();
        let selected = fs::metadata(&ours).unwrap();
        let destination = headers::BackupDestination::replacing_selected_file(
            &ours,
            selected.dev(),
            selected.ino(),
        )
        .unwrap();
        headers::backup_to(
            target,
            destination,
            &OUTER,
            Some(&HIDDEN),
            crabcrypt::entropy::Entropy::default(),
        )
        .unwrap();
        assert_ne!(fs::read(&ours).unwrap(), previous);
        assert_eq!(fs::metadata(&ours).unwrap().ino(), selected.ino());
    }
    let vc = |action: &str, hash: Option<&str>, input: &str| {
        header_oracle(&path, action, hash, input);
    };
    vc(
        "--backup-headers",
        None,
        &format!(
            "crabcrypt-outer-test-password\n1\n\ny\ncrabcrypt-hidden-test-password\n2\n\ny\n{}\n",
            upstream.display()
        ),
    );
    erase_headers(&path);
    for user in [&OUTER, &HIDDEN] {
        headers::restore(target, Some(&upstream), user).unwrap();
    }
    for backup in [false, true] {
        assert!(plaintext(&path, &OUTER, backup) == normal);
        assert!(plaintext(&path, &HIDDEN, backup) == hidden);
    }
    erase_headers(&path);
    for user in [&OUTER, &HIDDEN] {
        let hash = user.prf.unwrap().name();
        vc(
            "--restore-headers",
            Some(hash),
            &format!(
                "2\ny\n{}\n{}\n{}\n\n",
                ours.display(),
                std::str::from_utf8(user.password).unwrap(),
                user.pim
            ),
        );
    }
    for backup in [false, true] {
        assert!(plaintext(&path, &OUTER, backup) == normal);
        assert!(plaintext(&path, &HIDDEN, backup) == hidden);
    }
    let after = fs::read(&path).unwrap();
    assert!(after[GROUP..after.len() - GROUP] == pristine[GROUP..pristine.len() - GROUP]);
    #[cfg(target_os = "macos")]
    ExfatBackupFixture::verify_replacement_on_full_image(&backup_directory, target);
}

#[cfg(target_os = "macos")]
struct ExfatBackupFixture;

#[cfg(target_os = "macos")]
impl ExfatBackupFixture {
    fn verify_replacement_on_full_image(directory: &Path, target: Target<'_>) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::time::{Duration, SystemTime};

        let backup = directory.join("full-drive.headers");
        let prior = b"previous backup fixture";
        let mut file = fs::File::create_new(&backup).unwrap();
        file.write_all(prior).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        drop(file);
        let identity = fs::metadata(&backup).unwrap();
        let selected = || {
            headers::BackupDestination::replacing_selected_file(
                &backup,
                identity.dev(),
                identity.ino(),
            )
            .unwrap()
        };
        let save = || {
            headers::backup_to(
                target,
                selected(),
                &OUTER,
                Some(&HIDDEN),
                crabcrypt::entropy::Entropy::default(),
            )
        };

        let path = CString::new(directory.as_os_str().as_bytes()).unwrap();
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        assert_eq!(
            unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) },
            0
        );
        let stats = unsafe { stats.assume_init() };
        // Leave room for staging and recovery so the write to the selected file hits ENOSPC.
        let mut remaining = (u64::from(stats.f_bavail) * stats.f_frsize)
            .checked_sub(224 << 10)
            .unwrap();
        let filler = directory.join("test filler");
        let mut file = fs::File::create_new(&filler).unwrap();
        let zeroes = [0; 64 << 10];
        while remaining != 0 {
            let count = remaining.min(zeroes.len() as u64) as usize;
            file.write_all(&zeroes[..count]).unwrap();
            remaining -= count as u64;
        }
        file.sync_all().unwrap();
        drop(file);

        assert_eq!(save().unwrap_err().raw_os_error(), Some(libc::ENOSPC));
        assert_eq!(fs::read(&backup).unwrap(), prior);
        assert_ne!(
            fs::metadata(&backup).unwrap().modified().unwrap(),
            identity.modified().unwrap(),
            "The write did not reach rollback"
        );
        for entry in fs::read_dir(directory).unwrap() {
            let name = entry.unwrap().file_name();
            let name = name.to_string_lossy();
            for prefix in [
                ".CrabCrypt-header-recovery-",
                ".crabcrypt-recovery-",
                ".tmp",
            ] {
                assert!(
                    !name.starts_with(prefix),
                    "Left a temporary backup artifact: {name}"
                );
            }
        }
        fs::remove_file(filler).unwrap();
        fs::File::open(directory).unwrap().sync_all().unwrap();
        save().unwrap();
        assert_eq!(fs::metadata(&backup).unwrap().len(), GROUP as u64);
    }
}

#[test]
#[ignore = "runs VeraCrypt after KDF-only changes at each reference wipe count"]
fn veracrypt_reads_kdf_only_changes_at_all_reference_wipe_counts() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let original = fs::read(&path).unwrap();
    let normal = plaintext(&path, &OUTER, false);
    let mut current = OUTER;
    for passes in [1, 3, 7, 35, 256] {
        let next = Credentials {
            prf: Some(if current.prf == Some(Prf::Sha256) {
                Prf::Sha512
            } else {
                Prf::Sha256
            }),
            ..OUTER
        };
        headers::change(
            Target::Path(&path),
            &current,
            &next,
            NonZeroU32::new(passes).unwrap(),
        )
        .unwrap();
        let output = dir.path().join(format!("headers-{passes}"));
        header_oracle(
            &path,
            "--backup-headers",
            Some(next.prf.unwrap().name()),
            &format!(
                "crabcrypt-outer-test-password\n1\n\nn\ny\n{}\n",
                output.display()
            ),
        );
        assert_eq!(fs::metadata(output).unwrap().len(), GROUP as u64);
        for embedded in [false, true] {
            assert!(plaintext(&path, &next, embedded) == normal);
            assert!(volume(&path, &current, embedded).is_err());
        }
        current = next;
    }
    let after = fs::read(&path).unwrap();
    assert!(after[SLOT..after.len() - GROUP] == original[SLOT..original.len() - GROUP]);
    assert!(after[after.len() - SLOT..] == original[original.len() - SLOT..]);
}

#[test]
#[cfg(unix)] // Observes raw header writes through a second open file descriptor.
fn interrupted_credential_change_keeps_a_readable_primary() {
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir);
    let original_time = fs::metadata(&path).unwrap().modified().unwrap();
    let original = fs::read(&path).unwrap();
    let offset = original.len() - GROUP;
    let mut worker = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .args(["headers", "change"])
        .arg(&path)
        .args([
            "--prf",
            "sha512",
            "--new-prf",
            "sha256",
            "--credentials-stdin",
            "--wipe-passes",
            "256",
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    worker.stdin.take().unwrap().write_all(br#"[{"password":"crabcrypt-outer-test-password","pim":1},{"password":"different test password","pim":2}]"#).unwrap();
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        assert!(
            worker.try_wait().unwrap().is_none(),
            "worker stopped before writing the embedded copy"
        );
        if fs::metadata(&path).unwrap().modified().unwrap() != original_time
            || Instant::now() >= until
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    worker.kill().unwrap();
    worker.wait().unwrap();
    let current = fs::read(&path).unwrap();
    assert_ne!(current[offset..offset + 64], original[offset..offset + 64]);
    assert!(current[..offset] == original[..offset]);
    assert!(current[offset + SLOT..] == original[offset + SLOT..]);
    assert!(
        plaintext(&path, &OUTER, false) == plaintext(&fixture("outer-hidden.hc"), &OUTER, false)
    );
}

#[cfg(target_os = "macos")]
#[allow(dead_code)]
mod support;

#[cfg(target_os = "macos")]
#[test]
#[ignore = "tests header tools on a private 4 KiB-sector disk image"]
fn header_operations_on_a_registry_pinned_4k_device() {
    let temp = tempfile::tempdir().unwrap();
    let path = host(&temp);
    let original = fs::read(&path).unwrap();
    let normal = plaintext(&path, &OUTER, false);
    let hidden = plaintext(&path, &HIDDEN, false);
    let attached = support::AttachedImage::attach(&path, 4096);
    let bsd_name = attached.device.file_name().unwrap().to_str().unwrap();
    assert!(attached.matches_backing());
    let raw = attached.device.with_file_name(format!("r{bsd_name}"));
    drop(
        fs::File::options()
            .read(true)
            .write(true)
            .open(&raw)
            .unwrap(),
    );
    let target = Target::select(&raw).unwrap();
    assert!(matches!(target, Target::Device(_, 1..)));
    let backup = temp.path().join("disk.headers");
    let new = Credentials {
        password: b"new outer disk test password",
        pim: 2,
        prf: Some(Prf::Sha256),
        keyfiles: &[],
    };
    let stale = Target::Device(&raw, 0);
    assert!(headers::change(stale, &OUTER, &new, NonZeroU32::MIN).is_err());
    headers::backup(target, &backup, &OUTER, Some(&HIDDEN)).unwrap();
    assert!(attached.matches_backing());
    headers::change(target, &OUTER, &new, NonZeroU32::new(3).unwrap()).unwrap();
    for embedded in [false, true] {
        assert!(plaintext(&raw, &new, embedded) == normal);
        assert!(plaintext(&raw, &HIDDEN, embedded) == hidden);
    }
    headers::restore(target, None, &new).unwrap();
    headers::restore(target, Some(&backup), &OUTER).unwrap();
    drop(attached);
    for embedded in [false, true] {
        assert!(plaintext(&path, &OUTER, embedded) == normal);
        assert!(plaintext(&path, &HIDDEN, embedded) == hidden);
        assert!(volume(&path, &new, embedded).is_err());
    }
    let after = fs::read(&path).unwrap();
    assert!(after[SLOT..after.len() - GROUP] == original[SLOT..original.len() - GROUP]);
    assert!(after[after.len() - SLOT..] == original[original.len() - SLOT..]);
}
