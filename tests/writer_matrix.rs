#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::{
    CipherSuite, CreationOptions, OpenOptions, Prf, Volume, VolumeFilesystem, create_file,
};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::Command;

const PASSWORD: &str = "public writer matrix test password";
const FILENAME: &str = "MATRIX.BIN";

struct FatSeed {
    filesystem: Vec<u8>,
    offset: u64,
    host_bytes: u64,
    original: Vec<u8>,
}

// Seed one contiguous FAT file through the reference filesystem. Its offset lets the two
// implementations verify the same bytes through their filesystem and encrypted-sector interfaces.
fn fat_seed(dir: &Path) -> FatSeed {
    let file_bytes: Vec<u8> = (0..4096).map(|i| ((i * 37 + i / 23) % 251) as u8).collect();
    let source = dir.join("seed.hc");
    let host_bytes = fs::copy("tests/fixtures/test.sha512.hc", &source).unwrap();
    support::with_veracrypt(&source, "test", None, |directory| {
        let file = File::create_new(directory.join(FILENAME))?;
        file.write_all_at(&file_bytes, 0)?;
        file.sync_all()
    });
    let reader = Volume::open(&source, b"test", &OpenOptions::default()).unwrap();
    let mut fat = vec![0; reader.len() as usize];
    assert_eq!(reader.read_at(0, &mut fat).unwrap(), fat.len());
    let offset = fat
        .windows(file_bytes.len())
        .position(|bytes| bytes == file_bytes)
        .expect("the fresh FAT file must occupy contiguous clusters");
    assert!(offset.is_multiple_of(512));
    FatSeed {
        filesystem: fat,
        offset: offset as u64,
        host_bytes,
        original: file_bytes,
    }
}

#[test]
#[ignore = "mounts 90 disposable file containers using the reference VeraCrypt CLI on PATH"]
fn bidirectional_writes_for_every_cipher_and_kdf() {
    let temp = tempfile::tempdir().unwrap();
    let seed = fat_seed(temp.path());
    assert_eq!(CipherSuite::available().len(), 15);
    assert_eq!(Prf::automatic().len(), 6);
    for &suite in CipherSuite::available() {
        for &prf in Prf::automatic() {
            writer_exchange(temp.path(), &seed, suite, prf, 1, false);
        }
    }
}

#[test]
#[ignore = "compares explicit and automatic KDF selection at each default PIM with VeraCrypt"]
fn bidirectional_writes_with_default_pim_and_kdf_autodetection() {
    let temp = tempfile::tempdir().unwrap();
    let seed = fat_seed(temp.path());
    for &prf in Prf::automatic() {
        writer_exchange(temp.path(), &seed, CipherSuite::default(), prf, 0, true);
    }
}

fn writer_exchange(
    directory: &Path,
    seed: &FatSeed,
    suite: CipherSuite,
    prf: Prf,
    pim: u32,
    autodetect: bool,
) {
    let container = directory.join(format!("{suite}-{prf}.hc"));
    let creation = CreationOptions {
        cipher: suite,
        prf,
        pim,
        filesystem: VolumeFilesystem::None,
        ..Default::default()
    };
    create_file(
        &container,
        seed.host_bytes,
        PASSWORD.as_bytes(),
        &creation,
        |_, _| {},
    )
    .unwrap();
    let options = OpenOptions {
        pim,
        prf: Some(prf),
        ..Default::default()
    };
    let mut expected = seed.original.clone();
    crabcrypt_edit(&container, seed, &options, suite, &mut expected);
    veracrypt_exchange(&container, suite, prf, pim, autodetect, &mut expected);
    let reader = Volume::open(
        &container,
        PASSWORD.as_bytes(),
        &OpenOptions {
            backup: true,
            prf: if autodetect { None } else { Some(prf) },
            ..options
        },
    )
    .unwrap();
    let mut returned = vec![0; expected.len()];
    assert_eq!(
        reader.read_at(seed.offset, &mut returned).unwrap(),
        returned.len()
    );
    assert_eq!(
        returned, expected,
        "CrabCrypt read different bytes for {suite}/{prf}"
    );
    assert_eq!(reader.prf(), prf);
    eprintln!("verified {suite}/{prf} PIM {pim}");
}

fn crabcrypt_edit(
    container: &Path,
    seed: &FatSeed,
    options: &OpenOptions,
    suite: CipherSuite,
    expected: &mut [u8],
) {
    let volume = Volume::open_writable(container, PASSWORD.as_bytes(), options).unwrap();
    assert_eq!(volume.cipher(), suite.name());
    assert_eq!(Some(volume.prf()), options.prf);
    assert_eq!(volume.len(), seed.filesystem.len() as u64);
    assert_eq!(
        volume.write_at(0, &seed.filesystem).unwrap(),
        seed.filesystem.len()
    );
    let patch = &mut expected[509..1029];
    patch.fill(0xa7);
    assert_eq!(
        volume.write_at(seed.offset + 509, patch).unwrap(),
        patch.len()
    );
    volume.sync().unwrap();
}

fn veracrypt_exchange(
    container: &Path,
    suite: CipherSuite,
    prf: Prf,
    pim: u32,
    autodetect: bool,
    expected: &mut [u8],
) {
    let hash = format!("--hash={prf}");
    let pim_arg = format!("--pim={pim}");
    let mut credentials = vec!["--keyfiles=", &pim_arg];
    if !autodetect {
        credentials.push(&hash);
    }
    support::with_veracrypt_credentials(container, PASSWORD, &credentials, None, |directory| {
        check_reference_algorithm(container, suite, prf)?;
        let path = directory.join(FILENAME);
        if fs::read(&path)? != expected {
            return Err(io::Error::other(format!(
                "VeraCrypt read different bytes for {suite}/{prf}"
            )));
        }
        // This overlaps CrabCrypt's previous write and crosses two more data units.
        let patch = &mut expected[1021..2049];
        patch.fill(0x3c);
        let file = File::options().write(true).open(path)?;
        file.write_all_at(patch, 1021)?;
        file.sync_all()
    });
}

fn check_reference_algorithm(container: &Path, suite: CipherSuite, prf: Prf) -> io::Result<()> {
    let result = Command::new("veracrypt")
        .args(["-t", "--non-interactive", "--volume-properties"])
        .arg(container)
        .output()?;
    if !result.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&result.stderr).into_owned(),
        ));
    }
    let output = String::from_utf8_lossy(&result.stdout);
    for (name, expected) in [
        ("Encryption Algorithm", suite.name()),
        ("KDF", prf.display_name()),
    ] {
        let value = output
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(field, _)| *field == name)
            .map(|(_, value)| value);
        if value != Some(expected) {
            return Err(io::Error::other(format!(
                "VeraCrypt reported {name} as {value:?}, expected {expected}"
            )));
        }
    }
    Ok(())
}
