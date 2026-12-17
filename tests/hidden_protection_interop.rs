#![cfg(target_os = "macos")]

use crabcrypt::{OpenOptions, Prf, Volume};
use std::{fs, io::ErrorKind, path::Path, process::Command};

#[allow(dead_code)]
mod support;

#[test]
#[ignore = "requires VeraCrypt CLI, FUSE-T and macOS DiskImages"]
fn protected_outer_writes_match_veracrypt_and_preserve_the_entire_hidden_volume() {
    let temp = tempfile::tempdir().unwrap();
    let reference = temp.path().join("veracrypt.hc");
    let candidate = temp.path().join("crabcrypt.hc");
    let fixture = Path::new("tests/fixtures/outer-hidden.hc");
    fs::copy(fixture, &candidate).unwrap();

    let mounted_oracle = support::veracrypt_mount_lock();
    let oracle = Command::new("python3")
        .arg("tests/veracrypt_protected_outer.py")
        .arg(&reference)
        .arg(temp.path().join("mounted CrabCrypt volume.hc"))
        .arg(env!("CARGO_BIN_EXE_crabcrypt"))
        .output()
        .unwrap();
    assert!(
        oracle.status.success(),
        "{}",
        String::from_utf8_lossy(&oracle.stderr)
    );
    drop(mounted_oracle);

    let outer = OpenOptions {
        prf: Some(Prf::Sha512),
        pim: 1,
        ..Default::default()
    };
    let hidden = OpenOptions {
        prf: Some(Prf::Sha256),
        pim: 2,
        ..Default::default()
    };
    let hidden_password = b"crabcrypt-hidden-test-password";
    let volume = Volume::open_writable_protected(
        &candidate,
        b"crabcrypt-outer-test-password",
        &outer,
        None,
        hidden_password,
        &hidden,
    )
    .unwrap();
    assert!(volume.hidden_protected() && !volume.hidden_protection_triggered());
    volume.write_at(32 * 1024, &[b'Z'; 512]).unwrap();
    assert_eq!(
        volume
            .write_at(128 * 1024 - 512, &[b'X'; 1024])
            .unwrap_err()
            .kind(),
        ErrorKind::ReadOnlyFilesystem
    );
    assert!(volume.hidden_protection_triggered() && !volume.can_write());
    assert_eq!(
        volume.write_at(1024, &[b'Y'; 512]).unwrap_err().kind(),
        ErrorKind::ReadOnlyFilesystem
    );
    volume.sync().unwrap();
    drop(volume);

    let encrypted = fs::read(&candidate).unwrap();
    assert!(
        encrypted != fs::read(fixture).unwrap(),
        "safe write was lost"
    );
    assert!(
        encrypted == fs::read(reference).unwrap(),
        "VeraCrypt and CrabCrypt produced different ciphertext"
    );
}
