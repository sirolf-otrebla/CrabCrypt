use crabcrypt::{OpenOptions, Prf, Volume};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Arc, Barrier};

fn read_all(volume: &Volume) -> Vec<u8> {
    let mut bytes = vec![0; volume.len() as usize];
    assert_eq!(volume.read_at(0, &mut bytes).unwrap(), bytes.len());
    bytes
}

#[test]
fn writes_require_exclusive_access_and_preserve_the_rest_of_the_container() {
    let dir = tempfile::tempdir().unwrap();
    let source = Path::new("tests/fixtures/test.sha512.hc");
    let path = dir.path().join("copy.hc");
    fs::copy(source, &path).unwrap();
    let options = OpenOptions {
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    let reader = Volume::open(&path, b"test", &options).unwrap();
    assert!(!reader.can_write());
    assert_eq!(
        reader.write_at(0, b"x").unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(Volume::open(&path, b"test", &options).is_ok());
    assert_eq!(
        Volume::open_writable(&path, b"test", &options)
            .err()
            .unwrap()
            .kind(),
        ErrorKind::ResourceBusy
    );
    let mut expected = read_all(&reader);
    let before = fs::read(&path).unwrap();
    drop(reader);

    let volume = Volume::open_writable(&path, b"test", &options).unwrap();
    assert!(volume.can_write());
    assert_eq!(
        Volume::open(&path, b"test", &options).err().unwrap().kind(),
        ErrorKind::ResourceBusy
    );
    assert_eq!(
        Volume::open_writable(&path, b"test", &options)
            .err()
            .unwrap()
            .kind(),
        ErrorKind::ResourceBusy
    );
    assert!(volume.write_at(volume.len() - 1, &[9, 8]).is_err());
    assert!(volume.write_at(u64::MAX, &[0]).is_err());
    assert_eq!(volume.write_at(volume.len(), &[]).unwrap(), 0);
    drop(volume);
    assert!(fs::read(&path).unwrap() == before);

    let volume = Volume::open_writable(&path, b"test", &options).unwrap();
    for (offset, count) in [(3, 8), (511, 514), (4096, 8192), (expected.len() - 17, 17)] {
        let input = vec![0x5a; count];
        assert_eq!(volume.write_at(offset as u64, &input).unwrap(), count);
        expected[offset..offset + count].copy_from_slice(&input);
    }
    volume.sync().unwrap();
    assert!(read_all(&volume) == expected);
    drop(volume);
    let after = fs::read(&path).unwrap();
    let data_offset = 128 * 1024;
    assert!(before[..data_offset] == after[..data_offset]);
    assert!(before[data_offset + expected.len()..] == after[data_offset + expected.len()..]);
    assert_ne!(
        &after[data_offset + 4096..data_offset + 4128],
        &expected[4096..4128]
    );
    assert!(read_all(&Volume::open(&path, b"test", &options).unwrap()) == expected);
}

#[test]
fn concurrent_unaligned_writes_to_one_xts_unit_survive_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("copy.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &path).unwrap();
    let options = OpenOptions {
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    let volume = Volume::open_writable(&path, b"test", &options).unwrap();
    let count = 8;
    let barrier = Arc::new(Barrier::new(count));
    std::thread::scope(|threads| {
        for index in 0..count {
            let barrier = Arc::clone(&barrier);
            let volume = &volume;
            threads.spawn(move || {
                for round in 1..=30 {
                    barrier.wait();
                    volume
                        .write_at(index as u64, &[round + index as u8])
                        .unwrap();
                }
            });
        }
    });
    let mut result = [0u8; 8];
    volume.read_at(0, &mut result).unwrap();
    assert_eq!(result, [30, 31, 32, 33, 34, 35, 36, 37]);
}

#[test]
fn hidden_and_cascaded_volumes_write_with_their_backup_header() {
    for (name, password, prf, pim, hidden) in [
        (
            "outer-hidden.hc",
            "crabcrypt-hidden-test-password",
            Prf::Sha256,
            2,
            true,
        ),
        (
            "cascade-argon2.hc",
            "crabcrypt-cascade-test-password",
            Prf::Argon2id,
            1,
            false,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        fs::copy(Path::new("tests/fixtures").join(name), &path).unwrap();
        let mut options = OpenOptions {
            prf: Some(prf),
            pim,
            backup: true,
            ..Default::default()
        };
        let before = fs::read(&path).unwrap();
        let volume = Volume::open_writable(&path, password.as_bytes(), &options).unwrap();
        assert_eq!(volume.is_hidden(), hidden);
        let mut expected = read_all(&volume);
        let offset = expected.len() - 12;
        volume.write_at(offset as u64, b"backup write").unwrap();
        expected[offset..].copy_from_slice(b"backup write");
        volume.sync().unwrap();
        drop(volume);
        options.backup = false;
        let reader = Volume::open(&path, password.as_bytes(), &options).unwrap();
        assert!(read_all(&reader) == expected);
        let after = fs::read(&path).unwrap();
        assert!(before[..128 * 1024] == after[..128 * 1024]);
        assert!(before[before.len() - 128 * 1024..] == after[after.len() - 128 * 1024..]);
    }
}

#[test]
fn protected_outer_mount_blocks_the_entire_overlapping_write_and_latches_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("protected.hc");
    let fixture = Path::new("tests/fixtures/outer-hidden.hc");
    let hidden_password = b"crabcrypt-hidden-test-password";
    let outer_password = b"crabcrypt-outer-test-password";
    let hidden = OpenOptions {
        prf: Some(Prf::Sha256),
        pim: 2,
        ..Default::default()
    };
    let hidden_before = read_all(&Volume::open(fixture, hidden_password, &hidden).unwrap());
    // VeraCrypt created this fixture with a requested 128 KiB hidden volume.
    let hidden_start = 128 * 1024;
    for backup in [false, true] {
        fs::copy(fixture, &path).unwrap();
        let outer = OpenOptions {
            prf: Some(Prf::Sha512),
            pim: 1,
            backup,
            ..Default::default()
        };
        let open = |password: &[u8]| {
            Volume::open_writable_protected(&path, outer_password, &outer, None, password, &hidden)
        };
        let error = open(b"incorrect").err().unwrap();
        assert!(
            error
                .get_ref()
                .unwrap()
                .is::<crabcrypt::HiddenCredentialsError>()
        );
        assert!(fs::read(&path).unwrap() == fs::read(fixture).unwrap());
        let volume = open(hidden_password).unwrap();
        assert!(
            volume.can_write()
                && volume.hidden_protected()
                && !volume.hidden_protection_triggered()
        );
        volume.write_at(hidden_start - 1, b"a").unwrap();
        drop(volume);
        let before_rejection = fs::read(&path).unwrap();
        let volume = open(hidden_password).unwrap();
        assert_eq!(
            volume.write_at(hidden_start - 1, b"bc").unwrap_err().kind(),
            ErrorKind::ReadOnlyFilesystem
        );
        assert!(
            !volume.can_write()
                && volume.hidden_protected()
                && volume.hidden_protection_triggered()
        );
        assert_eq!(
            volume.write_at(0, b"x").unwrap_err().kind(),
            ErrorKind::ReadOnlyFilesystem
        );
        volume.sync().unwrap();
        let mut byte = [0];
        volume.read_at(hidden_start - 1, &mut byte).unwrap();
        assert_eq!(&byte, b"a");
        drop(volume);
        assert!(fs::read(&path).unwrap() == before_rejection);
        let reopened = open(hidden_password).unwrap();
        assert!(reopened.can_write() && !reopened.hidden_protection_triggered());
        reopened.write_at(hidden_start - 1, b"z").unwrap();
        reopened.read_at(hidden_start - 1, &mut byte).unwrap();
        assert_eq!(&byte, b"z");
        drop(reopened);
        assert!(read_all(&Volume::open(&path, hidden_password, &hidden).unwrap()) == hidden_before);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn selected_device_identity_rejects_a_file_before_it_can_change() {
    let path = Path::new("tests/fixtures/test.sha512.hc");
    let error = Volume::open_writable_device(path, b"test", &OpenOptions::default(), 1)
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[test]
fn wrong_password_read_only_and_hidden_protected_opens_preserve_times() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("outer-hidden.hc");
    fs::copy("tests/fixtures/outer-hidden.hc", &path).unwrap();
    let time = std::time::UNIX_EPOCH + std::time::Duration::new(1_610_000_000, 123_456_700);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_accessed(time).set_modified(time))
        .unwrap();
    let timestamps = || {
        let meta = path.metadata().unwrap();
        (meta.accessed().unwrap(), meta.modified().unwrap())
    };
    let original = timestamps();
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
    assert!(Volume::open(&path, b"incorrect", &outer).is_err());
    assert_eq!(timestamps(), original);
    let read_only = Volume::open(&path, b"crabcrypt-hidden-test-password", &hidden).unwrap();
    assert!(read_only.is_hidden());
    read_only.read_at(0, &mut [0; 512]).unwrap();
    drop(read_only);
    assert_eq!(timestamps(), original);
    let protected = Volume::open_writable_protected(
        &path,
        b"crabcrypt-outer-test-password",
        &outer,
        None,
        b"crabcrypt-hidden-test-password",
        &hidden,
    )
    .unwrap();
    protected.write_at(0, b"test write").unwrap();
    protected.sync().unwrap();
    drop(protected);
    assert_eq!(timestamps(), original);
}
