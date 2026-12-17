use crabcrypt::entropy::{Entropy, PoolHash};
use crabcrypt::keyfile_generator::{self, KeyfileSize, MAX_COUNT, MAX_SIZE, MIN_SIZE};
use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "macos")]
#[allow(dead_code)]
mod support;

fn generate(path: &Path, count: u32, size: KeyfileSize) {
    keyfile_generator::generate(path, count, size).unwrap();
}

#[test]
fn fixed_and_random_size_keys_follow_veracrypt_batch_naming() {
    let folder = tempfile::tempdir().unwrap();
    for (base, second) in [
        ("archive.tar.key", "archive.tar_1.key"),
        ("key", "key_1"),
        ("archive.", "archive_1."),
    ] {
        generate(&folder.path().join(base), 2, KeyfileSize::Fixed(MIN_SIZE));
        let one = fs::read(folder.path().join(base)).unwrap();
        let two = fs::read(folder.path().join(second)).unwrap();
        assert_eq!(one.len(), MIN_SIZE as usize);
        assert_eq!(two.len(), MIN_SIZE as usize);
        assert_ne!(one, two);
        #[cfg(unix)]
        let mode = fs::metadata(folder.path().join(base))
            .unwrap()
            .permissions()
            .mode();
        #[cfg(unix)]
        assert_eq!(mode & 0o077, 0);
    }
    keyfile_generator::generate_with_entropy(
        &folder.path().join("random"),
        2,
        KeyfileSize::Random,
        Entropy::from_samples(PoolHash::Blake2s, b"keyfile fixture"),
        || false,
    )
    .unwrap();
    for name in ["random", "random_1"] {
        let size = fs::metadata(folder.path().join(name)).unwrap().len();
        assert!((u64::from(MIN_SIZE)..=u64::from(MAX_SIZE)).contains(&size));
    }
    generate(
        &folder.path().join("maximum"),
        1,
        KeyfileSize::Fixed(MAX_SIZE),
    );
    assert_eq!(
        fs::metadata(folder.path().join("maximum")).unwrap().len(),
        u64::from(MAX_SIZE)
    );
}

#[test]
fn collisions_preserve_completed_keys_and_leave_existing_files_untouched() {
    let folder = tempfile::tempdir().unwrap();
    let untouched = folder.path().join("original");
    fs::write(&untouched, b"previous credential").unwrap();
    #[cfg(unix)]
    symlink(&untouched, folder.path().join("batch_1.key")).unwrap();
    #[cfg(windows)]
    fs::hard_link(&untouched, folder.path().join("batch_1.key")).unwrap();
    let path = folder.path().join("batch.key");
    let error = keyfile_generator::generate(&path, 3, KeyfileSize::Fixed(128)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
    assert!(error.to_string().contains("Created 1 of 3 keyfiles."));
    assert_eq!(fs::read(&untouched).unwrap(), b"previous credential");
    assert_eq!(fs::read(&path).unwrap().len(), 128);
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 3);
}

#[test]
fn cancellation_retains_finished_keys_and_removes_unpublished_key_material() {
    let folder = tempfile::tempdir().unwrap();
    let first = folder.path().join("key");
    let result =
        keyfile_generator::generate_until_cancelled(&first, 3, KeyfileSize::Fixed(64), || {
            // The second key has been staged but is not published.
            first.exists() && fs::read_dir(folder.path()).unwrap().count() == 2
        });
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Interrupted);
    assert_eq!(fs::read(&first).unwrap().len(), 64);
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
}

#[test]
#[cfg(unix)]
fn worker_stops_when_the_requesting_app_has_exited() {
    let folder = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .arg("create-keyfile")
        .arg(folder.path().join("key"))
        .args(["--parent-pid", "0", "--count", "10"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Created 0 of 10 keyfiles."));
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 0);
}

#[test]
fn invalid_input_creates_no_files_and_cli_defaults_to_128_bytes() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("default.key");
    for (count, size) in [
        (0, MIN_SIZE),
        (MAX_COUNT + 1, MIN_SIZE),
        (1, MIN_SIZE - 1),
        (1, MAX_SIZE + 1),
    ] {
        let error =
            keyfile_generator::generate(&path, count, KeyfileSize::Fixed(size)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 0);
    let output = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .arg("create-keyfile")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::metadata(path).unwrap().len(), 128);
    let alias = folder.path().join("alias.key");
    let output = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .arg("--create-keyfile")
        .arg(&alias)
        .args(["--size", "64"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::metadata(alias).unwrap().len(), 64);
}

#[test]
#[ignore = "creates a VeraCrypt fixture and mounts a disposable exFAT keyfile drive on macOS"]
fn veracrypt_can_encrypt_with_a_generated_keyfile_and_crabcrypt_can_unlock_it() {
    use crabcrypt::entropy::{Entropy, PoolHash};
    use crabcrypt::{OpenOptions, Prf, Volume};
    let folder = tempfile::tempdir().unwrap();
    #[cfg(target_os = "macos")]
    let (keyfile_directory, _drive) = {
        use std::os::unix::fs::MetadataExt;
        let image = folder.path().join("keyfiles.dmg");
        let directory = folder.path().join("keyfiles");
        fs::create_dir(&directory).unwrap();
        let output = Command::new("/usr/bin/hdiutil")
            .args([
                "create",
                "-size",
                "32m",
                "-fs",
                "ExFAT",
                "-volname",
                "Key Tests",
            ])
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let attached = support::AttachedImage::attach_image_at(&image, &directory);
        assert_ne!(
            fs::metadata(&directory).unwrap().dev(),
            fs::metadata(folder.path()).unwrap().dev()
        );
        (directory, attached)
    };
    #[cfg(not(target_os = "macos"))]
    let keyfile_directory = folder.path();
    let path = keyfile_directory.join("generated.key");
    let volume = folder.path().join("disposable.hc");
    keyfile_generator::generate_with_entropy(
        &path,
        1,
        KeyfileSize::Random,
        Entropy::from_samples(PoolHash::Blake2b, b"test-only keyfile entropy source"),
        || false,
    )
    .unwrap();
    let original = fs::read(&path).unwrap();
    assert_eq!(
        keyfile_generator::generate(&path, 1, KeyfileSize::Fixed(128))
            .unwrap_err()
            .kind(),
        ErrorKind::AlreadyExists
    );
    assert!(fs::read(&path).unwrap() == original);
    #[cfg(target_os = "macos")]
    {
        let first = keyfile_directory.join("cancelled.key");
        let second = keyfile_directory.join("cancelled_1.key");
        let error =
            keyfile_generator::generate_until_cancelled(&first, 3, KeyfileSize::Fixed(128), || {
                second.exists()
            })
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Interrupted);
        assert!(error.to_string().contains("Created 1 of 3 keyfiles."));
        assert_eq!(fs::metadata(&first).unwrap().len(), 128);
        assert!(!second.exists());
        assert!(!keyfile_directory.join("cancelled_2.key").exists());
    }
    let reference = std::env::var_os("VERACRYPT").unwrap_or_else(|| "veracrypt".into());
    let result = Command::new(reference)
        .args(["-t", "--non-interactive", "--create"])
        .arg(&volume)
        .args([
            "--size=512KiB",
            "--volume-type=normal",
            "--encryption=AES",
            "--hash=sha512",
            "--filesystem=FAT",
            "--password=",
            "--pim=1",
            "--random-source=/dev/urandom",
            "--keyfiles",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut options = OpenOptions {
        keyfiles: vec![path],
        pim: 1,
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    for backup in [false, true] {
        options.backup = backup;
        let unlocked = Volume::open(&volume, b"", &options).unwrap();
        let mut boot = [0; 512];
        assert_eq!(unlocked.read_at(0, &mut boot).unwrap(), boot.len());
        assert_eq!(&boot[54..62], b"FAT12   ");
    }
    let wrong = folder.path().join("other.key");
    generate(&wrong, 1, KeyfileSize::Random);
    options.keyfiles = vec![wrong];
    assert!(Volume::open(&volume, b"", &options).is_err());
}
