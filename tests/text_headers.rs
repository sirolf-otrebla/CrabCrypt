#![cfg(unix)]

use crabcrypt::{OpenOptions, Prf, Volume};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const CRAB: &str = env!("CARGO_BIN_EXE_crabcrypt");
const LEGACY: &str = "crabcrypt-legacy-layout-password";
const OUTER: &str = "crabcrypt-outer-test-password";
const HIDDEN: &str = "crabcrypt-hidden-test-password";

fn run(program: &OsStr, flags: &[&str], host: Option<&Path>, input: &str) -> Output {
    let mut command = Command::new(program);
    command.arg("-t").args(flags);
    if let Some(host) = host {
        command.arg(host);
    }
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
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn fixture(directory: &Path, name: &str) -> PathBuf {
    let path = directory.join(name);
    fs::copy(Path::new("tests/fixtures").join(name), &path).unwrap();
    path
}

fn plaintext(host: &Path, password: &str, pim: u32, prf: Prf, backup: bool) -> Vec<u8> {
    let volume = Volume::open(
        host,
        password.as_bytes(),
        &OpenOptions {
            pim,
            backup,
            prf: Some(prf),
            ..Default::default()
        },
    )
    .unwrap();
    let mut bytes = vec![0; volume.len() as usize];
    assert_eq!(volume.read_at(0, &mut bytes).unwrap(), bytes.len());
    bytes
}

#[test]
fn text_backup_prompts_retry_and_restore_a_legacy_volume() {
    let dir = tempfile::tempdir().unwrap();
    let host = fixture(dir.path(), "legacy-v1-aes.hc");
    let backup = dir.path().join("previous backup");
    fs::write(&backup, b"previous backup").unwrap();
    let original = fs::read(&host).unwrap();
    let before = plaintext(&host, LEGACY, 1, Prf::Sha512, false);
    let flags = [
        "--non-interactive",
        "--backup-headers",
        "--hash=sha512",
        "--password=ignore-this-decoy",
        "--pim=72",
    ];
    let transcript = success(run(
        CRAB.as_ref(),
        &flags,
        None,
        &format!(
            "{}\nwrong\n1\n\n{LEGACY}\n1\n\n\n\n{}\n",
            host.display(),
            backup.display()
        ),
    ));
    for expected in [
        "Enter volume path",
        "Incorrect password",
        "Enter filename",
        "successfully created",
    ] {
        assert!(transcript.contains(expected), "missing {expected}");
    }
    assert!(!transcript.contains(LEGACY));
    assert_eq!(fs::metadata(&backup).unwrap().len(), 1024);
    let mut damaged = original.clone();
    damaged[..512].fill(0);
    fs::write(&host, damaged).unwrap();
    let restore = [
        "--restore-headers",
        "--non-interactive",
        "--stdin",
        "--hash=sha512",
    ];
    success(run(
        CRAB.as_ref(),
        &restore,
        Some(&host),
        &format!(
            "discarded global stdin password\n2\n\n{}\nwrong\n1\n\n{LEGACY}\n1\n\n",
            backup.display()
        ),
    ));
    assert!(plaintext(&host, LEGACY, 1, Prf::Sha512, false) == before);
    assert!(fs::read(&host).unwrap()[512..] == original[512..]);
}

#[test]
fn interrupted_cancelled_and_conflicting_backup_destinations_leave_files_intact() {
    let dir = tempfile::tempdir().unwrap();
    let host = fixture(dir.path(), "legacy-v1-aes.hc");
    let original = fs::read(&host).unwrap();
    let base = ["--backup-headers", "--non-interactive", "--hash=sha512"];
    let run_backup = |input: &str| run(CRAB.as_ref(), &base, Some(&host), input);
    assert!(!run_backup("wrong\n1\n\n").status.success());
    success(run_backup(&format!("{LEGACY}\n1\n\n\nn\n")));
    success(run(
        CRAB.as_ref(),
        &["--restore-headers"],
        Some(&host),
        "2\nn\n",
    ));
    let alias = dir.path().join("source-alias");
    fs::hard_link(&host, &alias).unwrap();
    let link = dir.path().join("symlink");
    std::os::unix::fs::symlink(&host, &link).unwrap();
    for path in [&host, &alias, &link] {
        assert!(
            !run_backup(&format!("{LEGACY}\n1\n\n\n\n{}\n", path.display()))
                .status
                .success()
        );
    }
    assert!(fs::read(&host).unwrap() == original);
    assert!(fs::read(&alias).unwrap() == original);
    assert!(link.symlink_metadata().unwrap().is_symlink());
    let keyhost = fixture(dir.path(), "keyfile.hc");
    let keyfile = fixture(dir.path(), "example.key");
    let keydata = fs::read(&keyfile).unwrap();
    let result = run(
        CRAB.as_ref(),
        &base,
        Some(&keyhost),
        &format!("\n1\n{}\n\n\n\n{}\n", keyfile.display(), keyfile.display()),
    );
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("own keyfile"));
    assert_eq!(fs::read(&keyfile).unwrap(), keydata);
    let saved = dir.path().join("existing.headers");
    fs::write(&saved, b"old backup").unwrap();
    let missing_randomness = format!("--random-source={}", dir.path().join("missing").display());
    let mut bad_entropy = base.to_vec();
    bad_entropy.push(&missing_randomness);
    assert!(
        !run(
            CRAB.as_ref(),
            &bad_entropy,
            Some(&host),
            &format!("{LEGACY}\n1\n\n\n\n{}\n", saved.display())
        )
        .status
        .success()
    );
    assert_eq!(fs::read(saved).unwrap(), b"old backup");
}

#[test]
fn interactive_selections_survive_changes_to_backup_paths() {
    use crabcrypt::headers::{self, BackupDestination, Credentials, ExternalBackup, Target};
    let dir = tempfile::tempdir().unwrap();
    let host = fixture(dir.path(), "legacy-v1-aes.hc");
    let target = Target::select(&host).unwrap();
    let credentials = Credentials {
        password: LEGACY.as_bytes(),
        pim: 1,
        prf: Some(Prf::Sha512),
        keyfiles: &[],
    };
    let expected = plaintext(&host, LEGACY, 1, Prf::Sha512, false);
    let backup = dir.path().join("backup");
    headers::backup(target, &backup, &credentials, None).unwrap();
    let selected = ExternalBackup::open(&backup).unwrap();
    let destination = BackupDestination::replacing(&backup).unwrap();
    fs::rename(&backup, dir.path().join("moved")).unwrap();
    fs::write(&backup, b"unrelated replacement").unwrap();
    let failure = headers::backup_to(target, destination, &credentials, None, Default::default())
        .unwrap_err();
    assert!(failure.to_string().contains("changed"));
    assert_eq!(fs::read(&backup).unwrap(), b"unrelated replacement");
    let mut contents = fs::read(&host).unwrap();
    contents[..512].fill(0);
    fs::write(&host, contents).unwrap();
    headers::restore_collecting_entropy(target, Some(&selected), &credentials, || {
        Ok(Default::default())
    })
    .unwrap();
    assert!(plaintext(&host, LEGACY, 1, Prf::Sha512, false) == expected);
    fs::rename(&host, dir.path().join("selected host")).unwrap();
    fs::write(&host, b"another volume").unwrap();
    assert!(
        headers::restore_collecting_entropy(target, Some(&selected), &credentials, || Ok(
            Default::default()
        ))
        .is_err()
    );
    assert_eq!(fs::read(&host).unwrap(), b"another volume");
}

#[test]
fn internal_restore_and_primary_fallback_use_embedded_header() {
    let dir = tempfile::tempdir().unwrap();
    let host = fixture(dir.path(), "outer-hidden.hc");
    let expected = plaintext(&host, OUTER, 1, Prf::Sha512, false);
    let original = fs::read(&host).unwrap();
    let mut damaged = original.clone();
    damaged[..512].fill(0);
    fs::write(&host, &damaged).unwrap();
    let backup = dir.path().join("saved");
    let transcript = success(run(
        CRAB.as_ref(),
        &["--backup-headers", "--non-interactive", "--hash=sha512"],
        Some(&host),
        &format!("{OUTER}\n1\n\nn\ny\n{}\n", backup.display()),
    ));
    assert!(transcript.contains("Using the embedded backup"));
    let saved = fs::read(&backup).unwrap();
    for selection in ["1\n".to_owned(), format!("2\ny\n{}\n", backup.display())] {
        for (password, message) in [
            ("wrong", "Incorrect password"),
            (OUTER, "entropy input ended early"),
        ] {
            let failed = run(
                CRAB.as_ref(),
                &["--restore-headers", "--hash=sha512"],
                Some(&host),
                &format!("{selection}{password}\n1\n\n"),
            );
            assert!(!failed.status.success());
            let output = [failed.stdout, failed.stderr].concat();
            let output = String::from_utf8_lossy(&output);
            assert!(output.contains(message), "{output}");
            assert!(fs::read(&host).unwrap() == damaged);
            assert!(fs::read(&backup).unwrap() == saved);
        }
    }
    success(run(
        CRAB.as_ref(),
        &[
            "--restore-headers",
            "--hash=sha512",
            "--random-source=/dev/urandom",
        ],
        Some(&host),
        &format!("0\n1\n{OUTER}\n1\n\n"),
    ));
    assert!(plaintext(&host, OUTER, 1, Prf::Sha512, false) == expected);
    assert!(fs::read(&host).unwrap()[65_536..] == original[65_536..]);
}

#[test]
#[ignore = "exchanges text-mode backup and restore commands with the VeraCrypt CLI on disposable files"]
fn text_header_commands_exchange_outer_and_hidden_backups_with_veracrypt() {
    let reference = std::env::var_os("VERACRYPT").unwrap_or_else(|| "veracrypt".into());
    let dir = tempfile::tempdir().unwrap();
    let host = fixture(dir.path(), "outer-hidden.hc");
    let original = fs::read(&host).unwrap();
    let group = 128 * 1024;
    let end = original.len() - group;
    let outer = plaintext(&host, OUTER, 1, Prf::Sha512, false);
    let hidden = plaintext(&host, HIDDEN, 2, Prf::Sha256, false);
    for (i, (creator, restorer)) in [
        (OsStr::new(CRAB), reference.as_os_str()),
        (reference.as_os_str(), OsStr::new(CRAB)),
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(&host, &original).unwrap();
        let backup = dir.path().join(format!("backup-{i}"));
        fs::write(&backup, b"an existing backup selected for replacement").unwrap();
        let create = success(run(
            creator,
            &["--backup-headers", "--random-source=/dev/urandom"],
            Some(&host),
            &format!("{OUTER}\n1\n\ny\n{HIDDEN}\n2\n\ny\n{}\n", backup.display()),
        ));
        assert!(create.contains("Enter filename"));
        assert_eq!(fs::metadata(&backup).unwrap().len(), group as u64);
        let mut damaged = original.clone();
        damaged[..group].fill(0);
        damaged[end..].fill(0);
        fs::write(&host, damaged).unwrap();
        for (password, pim, prf, expected) in [
            (OUTER, 1, Prf::Sha512, &outer),
            (HIDDEN, 2, Prf::Sha256, &hidden),
        ] {
            let hash = format!("--hash={}", prf.name());
            success(run(
                restorer,
                &["--restore-headers", &hash, "--random-source=/dev/urandom"],
                Some(&host),
                &format!("2\ny\n{}\n{password}\n{pim}\n\n", backup.display()),
            ));
            for embedded in [false, true] {
                assert!(plaintext(&host, password, pim, prf, embedded) == *expected);
            }
        }
        assert!(fs::read(&host).unwrap()[group..end] == original[group..end]);
    }
}
