use crabcrypt::headers::{Credentials, Target, expand};
use crabcrypt::{OpenOptions, Prf, Volume};
use std::{
    fs,
    path::{Path, PathBuf},
};

const KIB: u64 = 1024;
const GROUP: u64 = 128 * KIB;
const LEGACY: &[u8] = b"crabcrypt-legacy-layout-password";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn host(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    let path = dir.path().join(name);
    fs::copy(fixture(name), &path).unwrap();
    path
}
fn credentials(password: &[u8], pim: u32) -> Credentials<'_> {
    Credentials {
        password,
        prf: Some(Prf::Sha512),
        pim,
        keyfiles: &[],
    }
}
fn options(size: u64) -> expand::Options {
    expand::Options {
        size,
        no_hidden_volume: true,
        initialize: true,
        use_trailing_space: false,
    }
}
fn plain(path: &Path, user: &Credentials<'_>, backup: bool) -> Vec<u8> {
    let volume = Volume::open(
        path,
        user.password,
        &OpenOptions {
            pim: user.pim,
            prf: user.prf,
            backup,
            keyfiles: user.keyfiles.to_vec(),
        },
    )
    .unwrap();
    let mut buf = vec![0; volume.len() as usize];
    assert_eq!(volume.read_at(0, &mut buf).unwrap(), buf.len());
    buf
}

#[test]
fn minimum_growth_preserves_original_data_and_erases_the_overlapping_old_backup() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir, "keyfile.hc");
    let original = fs::read(&path).unwrap();
    let old = original.len() as u64;
    let keyfiles = [fixture("example.key")];
    let user = Credentials {
        keyfiles: &keyfiles,
        ..credentials(b"", 1)
    };
    let before = plain(&path, &user, false);
    let size = old + 64 * KIB;
    assert_eq!(
        expand::file(Target::Path(&path), &user, &options(size), |_| {}).unwrap(),
        size - 2 * GROUP
    );
    let primary = plain(&path, &user, false);
    assert_eq!(primary.len() as u64, size - 2 * GROUP);
    assert!(primary[..before.len()] == before);
    assert!(plain(&path, &user, true) == primary);
    let after = fs::read(&path).unwrap();
    assert!(
        after[GROUP as usize..(old - GROUP) as usize]
            == original[GROUP as usize..(old - GROUP) as usize]
    );
    assert_ne!(
        &after[..64],
        &after[(size - GROUP) as usize..(size - GROUP + 64) as usize]
    );
    let truncated = dir.path().join("former-size.hc");
    fs::write(&truncated, &after[..old as usize]).unwrap();
    assert!(
        Volume::open(
            &truncated,
            user.password,
            &OpenOptions {
                pim: 1,
                backup: true,
                prf: user.prf,
                keyfiles: keyfiles.to_vec()
            }
        )
        .is_err()
    );
}

#[test]
fn initialization_choice_controls_only_new_space_and_keeps_legacy_header() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir, "legacy-v1-aes.hc");
    let original = fs::read(&path).unwrap();
    let old = original.len();
    let user = credentials(LEGACY, 1);
    let old_plain = plain(&path, &user, false);
    for initialize in [false, true] {
        fs::write(&path, &original).unwrap();
        let result_size = old as u64 + 2 * 1024 * KIB;
        let opts = expand::Options {
            initialize,
            ..options(result_size)
        };
        let result = expand::file(Target::Path(&path), &user, &opts, |_| {}).unwrap();
        assert_eq!(result, result_size - 512);
        let after = fs::read(&path).unwrap();
        assert!(after[..old] == original);
        assert_eq!(after[old..].iter().all(|&b| b == 0), !initialize);
        let read = plain(&path, &user, false);
        assert!(read[..old_plain.len()] == old_plain);
    }
}

#[test]
fn incorrect_credentials_hidden_credentials_and_invalid_sizes_leave_container_intact() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir, "outer-hidden.hc");
    let bytes = fs::read(&path).unwrap();
    let len = bytes.len() as u64;
    let hidden = Credentials {
        password: b"crabcrypt-hidden-test-password",
        pim: 2,
        prf: Some(Prf::Sha256),
        keyfiles: &[],
    };
    for (user, size) in [
        (credentials(b"wrong", 1), len + GROUP),
        (hidden, len + GROUP),
        (credentials(b"crabcrypt-outer-test-password", 1), len),
        (credentials(b"crabcrypt-outer-test-password", 1), len - 512),
        (
            credentials(b"crabcrypt-outer-test-password", 1),
            len + 65535,
        ),
        (
            credentials(b"crabcrypt-outer-test-password", 1),
            len + 65537,
        ),
        (
            credentials(b"crabcrypt-outer-test-password", 1),
            (1 << 50) + 512,
        ),
    ] {
        assert!(expand::file(Target::Path(&path), &user, &options(size), |_| {}).is_err());
        assert!(fs::read(&path).unwrap() == bytes);
    }
    let refused = expand::Options {
        no_hidden_volume: false,
        ..options(len + GROUP)
    };
    assert!(
        expand::file(
            Target::Path(&path),
            &credentials(b"crabcrypt-outer-test-password", 1),
            &refused,
            |_| {}
        )
        .is_err()
    );
    assert!(fs::read(&path).unwrap() == bytes);
    let selected = Target::File(&path, 0, 0);
    assert!(
        expand::file(
            selected,
            &credentials(b"crabcrypt-outer-test-password", 1),
            &options(len + GROUP),
            |_| {}
        )
        .is_err()
    );
}

#[test]
fn preexisting_tail_requires_consent_and_uninitialized_growth_erases_only_obsolete_headers() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir, "keyfile.hc");
    let keys = [fixture("example.key")];
    let user = Credentials {
        keyfiles: &keys,
        ..credentials(b"", 1)
    };
    let mut backing = fs::read(&path).unwrap();
    let old = backing.len();
    let size = old as u64 + 4 * GROUP;
    backing.resize(size as usize, 0x7b);
    fs::write(&path, &backing).unwrap();
    let target = Target::Path(&path);
    assert!(
        expand::file(target, &user, &options(size), |_| {})
            .unwrap_err()
            .to_string()
            .contains("trailing data")
    );
    assert!(fs::read(&path).unwrap() == backing);
    let quick = expand::Options {
        initialize: false,
        use_trailing_space: true,
        ..options(size)
    };
    expand::file(target, &user, &quick, |_| {}).unwrap();
    let after = fs::read(&path).unwrap();
    assert!(
        after[old..(size - GROUP) as usize]
            .iter()
            .all(|&b| b == 0x7b)
    );
    assert_ne!(
        &after[old - GROUP as usize..old - GROUP as usize + 64],
        &backing[old - GROUP as usize..old - GROUP as usize + 64]
    );
    assert!(plain(&path, &user, false) == plain(&path, &user, true));
}

#[test]
fn interrupted_growth_can_resume_with_durable_original_geometry() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir, "keyfile.hc");
    let keyfiles = [fixture("example.key")];
    let user = Credentials {
        keyfiles: &keyfiles,
        ..credentials(b"", 1)
    };
    let original = plain(&path, &user, false);
    let size = fs::metadata(&path).unwrap().len() + 3 * 1024 * KIB;
    let target = Target::Path(&path);
    let interrupted = std::panic::catch_unwind(|| {
        expand::file(target, &user, &options(size), |_| {
            panic!("interrupt after a data chunk")
        })
        .unwrap();
    });
    assert!(interrupted.is_err());
    assert!(plain(&path, &user, false) == original);
    assert!(plain(&path, &user, true) == original);
    let pending = fs::read(&path).unwrap();
    let refusal = expand::file(target, &user, &options(size), |_| {}).unwrap_err();
    assert!(refusal.to_string().contains("trailing data"));
    assert!(fs::read(&path).unwrap() == pending);
    let confirmed = expand::Options {
        use_trailing_space: true,
        ..options(size)
    };
    expand::file(target, &user, &confirmed, |_| {}).unwrap();
    assert!(plain(&path, &user, false)[..original.len()] == original);
    assert!(plain(&path, &user, true) == plain(&path, &user, false));
}

#[test]
fn finalizing_after_durable_expanded_backup_preserves_all_exposed_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir, "keyfile.hc");
    let old = fs::read(&path).unwrap();
    let keyfiles = [fixture("example.key")];
    let user = Credentials {
        keyfiles: &keyfiles,
        ..credentials(b"", 1)
    };
    let size = old.len() as u64 + 256 * KIB;
    expand::file(Target::Path(&path), &user, &options(size), |_| {}).unwrap();
    let mut staged = fs::read(&path).unwrap();
    staged[..GROUP as usize].copy_from_slice(&old[..GROUP as usize]);
    fs::write(&path, &staged).unwrap();
    expand::file(Target::Path(&path), &user, &options(size), |_| {}).unwrap();
    let after = fs::read(&path).unwrap();
    assert!(staged[GROUP as usize..] == after[GROUP as usize..]);
    assert!(plain(&path, &user, false) == plain(&path, &user, true));
}

#[test]
fn cli_requires_confirmation_and_reports_encrypted_capacity() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let dir = tempfile::tempdir().unwrap();
    let path = host(&dir, "legacy-v1-aes.hc");
    let old = fs::read(&path).unwrap();
    let size = old.len() as u64 + 64 * KIB;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
    cmd.arg("expand")
        .arg(&path)
        .args(["--prf", "sha512", "--credentials-stdin", "--size"])
        .arg(size.to_string());
    let refused = cmd.output().unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--no-hidden-volume"));
    assert!(fs::read(&path).unwrap() == old);
    let mut child = cmd
        .arg("--no-hidden-volume")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"[{"password":"crabcrypt-legacy-layout-password","pim":1}]"#)
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains(&(size - 512).to_string()));
}

#[cfg(target_os = "macos")]
#[allow(dead_code)]
mod support;

#[cfg(target_os = "macos")]
#[test]
#[ignore = "opens temporary expanded containers with the installed VeraCrypt CLI"]
fn veracrypt_reads_existing_fat_files_through_expanded_headers() {
    let dir = tempfile::tempdir().unwrap();
    for (name, password, pim, filename, want) in [
        ("test.sha512.hc", "test", 0, "DUMMY.TXT", &b"Dummy"[..]),
        (
            "legacy-v1-aes.hc",
            "crabcrypt-legacy-layout-password",
            1,
            "LEGACY.TXT",
            &b"Legacy VeraCrypt file.\n"[..],
        ),
    ] {
        let path = host(&dir, name);
        let size = fs::metadata(&path).unwrap().len() + GROUP;
        let user = credentials(password.as_bytes(), pim);
        if name == "test.sha512.hc" {
            support::with_veracrypt_credentials(
                &path,
                password,
                &["--hash=sha512", "--keyfiles=", "--pim=0"],
                Some("ro"),
                |_| {
                    let error = expand::file(Target::Path(&path), &user, &options(size), |_| {})
                        .unwrap_err();
                    assert_eq!(error.kind(), std::io::ErrorKind::ResourceBusy);
                    Ok(())
                },
            );
        }
        let expected_size =
            expand::file(Target::Path(&path), &user, &options(size), |_| {}).unwrap();
        let pim_flag = format!("--pim={pim}");
        let options = if name.starts_with("legacy") {
            vec!["ro"]
        } else {
            vec!["ro", "ro,headerbak"]
        };
        for how in options {
            support::with_veracrypt_credentials(
                &path,
                password,
                &["--hash=sha512", "--keyfiles=", &pim_flag],
                Some(how),
                |mounted| {
                    let props = std::process::Command::new("veracrypt")
                        .args(["-t", "--non-interactive", "--volume-properties"])
                        .arg(&path)
                        .output()?;
                    let reference_size = format!("Size: {} KiB", expected_size / KIB);
                    if !props.status.success()
                        || !String::from_utf8_lossy(&props.stdout)
                            .lines()
                            .any(|line| line == reference_size)
                    {
                        return Err(std::io::Error::other(format!(
                            "expected {reference_size}, got {}",
                            String::from_utf8_lossy(&props.stdout)
                        )));
                    }
                    if fs::read(mounted.join(filename))? != want {
                        return Err(std::io::Error::other(
                            "unexpected existing file after expansion",
                        ));
                    }
                    Ok(())
                },
            );
        }
    }
}
