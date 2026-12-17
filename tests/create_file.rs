#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::entropy::{Entropy, PoolHash};
use crabcrypt::{
    CreationOptions, OpenOptions, Prf, Volume, VolumeFilesystem, create_file,
    create_file_with_entropy,
};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};

const SIZE: u64 = 8 * 1024 * 1024;
const PASSWORD: &[u8] = b"disposable container test password";

#[test]
fn invalid_file_requests_preserve_existing_names_and_contents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("volume.hc");
    let options = CreationOptions::default();
    fs::write(&path, b"keep").unwrap();
    assert_eq!(
        create_file(&path, SIZE, PASSWORD, &options, |_, _| {})
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), b"keep");
    let link = dir.path().join("link");
    symlink(dir.path().join("missing"), &link).unwrap();
    assert_eq!(
        create_file(&link, SIZE, PASSWORD, &options, |_, _| {})
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(link.is_symlink());
    let missing = dir.path().join("absent");
    let keydir = CreationOptions {
        keyfiles: vec![dir.path().into()],
        ..options.clone()
    };
    assert!(
        create_file(&missing, SIZE, PASSWORD, &keydir, |_, _| {})
            .unwrap_err()
            .to_string()
            .contains("outside the keyfile directory")
    );
    for (len, pim, password) in [
        (SIZE - 1, 0, PASSWORD),
        (SIZE, 1, b"short".as_slice()),
        (SIZE, 2_147_469, PASSWORD),
    ] {
        let options = CreationOptions {
            pim,
            ..options.clone()
        };
        assert_eq!(
            create_file(&missing, len, password, &options, |_, _| {})
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(!missing.exists());
}

#[test]
fn publishing_a_container_cannot_add_it_to_its_keyfile_directory_through_a_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir(&keys).unwrap();
    fs::write(keys.join("seed"), b"seed keyfile").unwrap();
    let options = CreationOptions {
        filesystem: VolumeFilesystem::None,
        quick: true,
        pim: 1,
        keyfiles: vec![keys.clone()],
        ..Default::default()
    };
    let destination = dir.path().join(".container");
    symlink("../.container", keys.join("alias")).unwrap();
    let check = || {
        let error = create_file(&destination, SIZE, PASSWORD, &options, |_, _| {}).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("keyfile directory"));
        assert!(!destination.exists());
    };
    check();
    fs::remove_file(keys.join("alias")).unwrap();
    symlink(".container", dir.path().join("indirect")).unwrap();
    symlink("../indirect", keys.join("chain")).unwrap();
    check();
    fs::remove_file(keys.join("chain")).unwrap();
    if keys.join("SEED").is_file() {
        symlink("../.CONTAINER", keys.join("other-case")).unwrap();
        check();
        fs::remove_file(keys.join("other-case")).unwrap();
    }

    symlink("../other", keys.join("unrelated")).unwrap();
    symlink("../.container/", keys.join("directory-only")).unwrap();
    symlink("../.container", keys.join(".ignored")).unwrap();
    create_file_with_entropy(
        &destination,
        SIZE,
        PASSWORD,
        &options,
        Entropy::from_samples(PoolHash::Whirlpool, b"file creation fixture"),
        |_, _| {},
    )
    .unwrap();
    let opened = OpenOptions {
        keyfiles: vec![keys],
        pim: 1,
        prf: Some(options.prf),
        ..Default::default()
    };
    Volume::open(&destination, PASSWORD, &opened).unwrap();
}

#[test]
#[ignore = "uses macOS DiskImages to build the filesystem"]
fn competing_creation_preserves_the_racer_and_cleans_partial_container() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("volume.hc");
    let mut first = true;
    let result = create_file(
        &path,
        SIZE,
        PASSWORD,
        &CreationOptions::default(),
        |_, _| {
            if first {
                assert!(!path.exists());
                fs::write(&path, b"competing file").unwrap();
                first = false;
            }
        },
    );
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path).unwrap(), b"competing file");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
#[ignore = "uses VeraCrypt and macOS DiskImages to mount new disposable file containers"]
fn veracrypt_mounts_new_keyfile_only_cascades_with_custom_pbkdf2_and_argon2_pims() {
    let dir = tempfile::tempdir().unwrap();
    let keyfiles = dir.path().join("keyfiles");
    fs::create_dir(&keyfiles).unwrap();
    fs::write(keyfiles.join("first"), b"sample keyfile").unwrap();
    fs::write(keyfiles.join("second"), b"another keyfile").unwrap();
    for (prf, reference_hash, cipher) in [
        (Prf::Sha256, "sha256", "AES-Twofish-Serpent"),
        (Prf::Argon2id, "argon2id", "Kuznyechik-Serpent-Camellia"),
    ] {
        let path = dir.path().join(format!("{prf}.hc"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
            .arg("create")
            .arg(&path)
            .arg("--size")
            .arg(SIZE.to_string())
            .args(["--cipher", cipher, "--prf", prf.name(), "--keyfile"])
            .arg(&keyfiles)
            .args(["--pim-stdin", "--password-stdin", "--app-events"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"1\n").unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(fs::metadata(&path).unwrap().len(), SIZE);
        for backup in [false, true] {
            let options = OpenOptions {
                prf: Some(prf),
                pim: 1,
                backup,
                keyfiles: vec![keyfiles.clone()],
            };
            let volume = Volume::open(&path, b"", &options).unwrap();
            assert_eq!(volume.cipher(), cipher);
            let mut boot = [0; 512];
            volume.read_at(0, &mut boot).unwrap();
            assert_eq!(&boot[3..11], b"EXFAT   ");
            let hash = format!("--hash={reference_hash}");
            let keys = format!("--keyfiles={}", keyfiles.display());
            support::with_veracrypt_credentials(
                &path,
                "",
                &[&hash, "--pim=1", &keys],
                Some(if backup { "headerbak,ro" } else { "ro" }),
                |mounted| {
                    fs::read_dir(mounted)?;
                    Ok(())
                },
            );
        }
    }
}
