use crabcrypt::{NoMatchingHeader, OpenOptions, Prf, Volume};
use sha2::{Digest, Sha256};
use std::{fs, io::ErrorKind, path::Path};

const FIXTURE: &str = "tests/fixtures/legacy-v1-aes.hc";
const PASSWORD: &str = "crabcrypt-legacy-layout-password";
const SECTOR: usize = 512;

fn options() -> OpenOptions {
    OpenOptions {
        pim: 1,
        prf: Some(Prf::Sha512),
        ..Default::default()
    }
}

#[test]
fn v1_reads_and_writes_from_the_first_data_sector_to_host_eof() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("legacy.hc");
    fs::copy(FIXTURE, &path).unwrap();
    let original = fs::read(&path).unwrap();
    let mut expected = vec![0; original.len() - SECTOR];
    let volume = Volume::open_writable(&path, PASSWORD.as_bytes(), &options()).unwrap();
    assert_eq!(volume.len(), expected.len() as u64);
    assert_eq!(volume.sector_size(), SECTOR as u32);
    assert_eq!(volume.properties().unwrap()["format_version"], 1);
    assert_eq!(
        volume.properties().unwrap()["backup_header_available"],
        false
    );
    assert_eq!(volume.read_at(0, &mut expected).unwrap(), expected.len());
    assert_eq!(
        format!("{:x}", Sha256::digest(&expected)),
        "effba44cba8316da63ca7626d81867b095681c290c800b4f5b69be01f884e91e"
    );
    let end = expected.len();
    assert_eq!(&expected[end - 16..], b"final V1 sector!");
    for (at, update) in [(0, b"begin".as_slice()), (end - 4, b"end!")] {
        assert_eq!(volume.write_at(at as u64, update).unwrap(), update.len());
        expected[at..at + update.len()].copy_from_slice(update);
    }
    assert_eq!(
        volume.write_at(end as u64, b"x").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    volume.sync().unwrap();
    drop(volume);

    let host = fs::read(&path).unwrap();
    assert_eq!(&host[..SECTOR], &original[..SECTOR]);
    assert_eq!(&host[2 * SECTOR..end], &original[2 * SECTOR..end]);
    let volume = Volume::open(&path, PASSWORD.as_bytes(), &options()).unwrap();
    let mut actual = vec![0; end];
    assert_eq!(volume.read_at(0, &mut actual).unwrap(), end);
    assert!(actual == expected);
}

#[test]
fn v1_has_no_embedded_backup_and_cannot_unlock_with_the_wrong_password() {
    let backup = OpenOptions {
        backup: true,
        ..options()
    };
    for (password, options) in [(PASSWORD, backup), ("wrong", options())] {
        let err = Volume::open(Path::new(FIXTURE), password.as_bytes(), &options)
            .err()
            .unwrap();
        assert!(err.get_ref().unwrap().is::<NoMatchingHeader>());
    }
}

#[test]
fn on_a_128_kib_v1_host_the_reference_backup_probe_reaches_the_primary_header() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("legacy-small.hc");
    let mut host = fs::read(FIXTURE).unwrap();
    host.truncate(128 * 1024);
    fs::write(&path, &host).unwrap();
    let backup = OpenOptions {
        backup: true,
        ..options()
    };
    let volume = Volume::open(&path, PASSWORD.as_bytes(), &backup).unwrap();
    assert_eq!(volume.len(), (host.len() - SECTOR) as u64);
    assert_eq!(
        volume.properties().unwrap()["backup_header_available"],
        false
    );
    drop(volume);
    host[..SECTOR].fill(0);
    fs::write(&path, &host).unwrap();
    assert!(Volume::open(&path, PASSWORD.as_bytes(), &backup).is_err());
}

#[cfg(target_os = "macos")]
#[allow(dead_code)]
mod support;

#[cfg(target_os = "macos")]
#[test]
#[ignore = "attaches a disposable V1 image with 4096-byte hardware sectors"]
fn v1_device_preserves_the_header_sharing_its_first_hardware_sector_with_data() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("legacy-disk.hc");
    let original = fs::read(FIXTURE).unwrap();
    fs::write(&path, &original).unwrap();
    let disk = support::AttachedImage::attach(&path, 4096);
    let node = disk
        .device
        .to_str()
        .unwrap()
        .replace("/dev/disk", "/dev/rdisk");
    let volume = Volume::open_writable(Path::new(&node), PASSWORD.as_bytes(), &options()).unwrap();
    assert_eq!(volume.len() as usize, original.len() - SECTOR);
    volume.write_at(2, b"first sector").unwrap();
    volume.write_at(volume.len() - 4, b"last").unwrap();
    volume.sync().unwrap();
    drop(volume);
    drop(disk);
    let actual = fs::read(&path).unwrap();
    assert_eq!(&actual[..SECTOR], &original[..SECTOR]);
    assert_eq!(
        &actual[2 * SECTOR..actual.len() - SECTOR],
        &original[2 * SECTOR..actual.len() - SECTOR]
    );
    let volume = Volume::open(&path, PASSWORD.as_bytes(), &options()).unwrap();
    let mut start = [0; 12];
    let mut end = [0; 4];
    volume.read_at(2, &mut start).unwrap();
    volume.read_at(volume.len() - 4, &mut end).unwrap();
    assert_eq!(&start, b"first sector");
    assert_eq!(&end, b"last");
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "mounts a disposable copy of the V1 filesystem using the reference VeraCrypt CLI on PATH"]
fn reference_mounts_the_v1_filesystem_and_reads_crabcrypt_writes() {
    use std::process::Command;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("legacy.hc");
    fs::copy(FIXTURE, &path).unwrap();
    let volume = Volume::open_writable(&path, PASSWORD.as_bytes(), &options()).unwrap();
    volume.write_at(4 * SECTOR as u64, b"Edited").unwrap();
    volume.sync().unwrap();
    drop(volume);

    let credentials = ["--hash=sha512", "--keyfiles=", "--pim=1"];
    support::with_veracrypt_credentials(&path, PASSWORD, &credentials, None, |folder| {
        assert_eq!(
            fs::read(folder.join("LEGACY.TXT"))?,
            b"Edited VeraCrypt file.\n"
        );
        fs::write(
            folder.join("RETURN.TXT"),
            b"written by the independent VeraCrypt mount\n",
        )
    });
    let volume = Volume::open(&path, PASSWORD.as_bytes(), &options()).unwrap();
    let mut bytes = vec![0; volume.len() as usize];
    volume.read_at(0, &mut bytes).unwrap();
    let reply = b"written by the independent VeraCrypt mount\n";
    assert!(bytes.windows(reply.len()).any(|chunk| chunk == reply));
    drop(volume);

    let _reference_transaction = support::veracrypt_mount_lock();
    let backup = Command::new("veracrypt")
        .args([
            "-t",
            "--non-interactive",
            "--mount",
            "--filesystem=none",
            "--mount-options=ro,headerbak",
        ])
        .args(credentials)
        .arg(format!("--password={PASSWORD}"))
        .arg(&path)
        .output()
        .unwrap();
    if backup.status.success() {
        let _ = Command::new("veracrypt")
            .args(["-t", "--non-interactive", "--unmount"])
            .arg(&path)
            .status();
        panic!("the reference unexpectedly accepted an embedded backup on a V1 volume");
    }
    let error = String::from_utf8_lossy(&backup.stderr);
    assert!(
        error.to_lowercase().contains("password") || error.to_lowercase().contains("incorrect"),
        "{error}"
    );
}
