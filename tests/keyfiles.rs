use crabcrypt::{OpenOptions, Prf, Volume};
use sha2::{Digest, Sha256};
use std::path::Path;

#[test]
fn veracrypt_keyfile_only_volume_reads_with_primary_and_backup_headers() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let path = fixtures.join("keyfile.hc");
    let mut options = OpenOptions {
        keyfiles: vec![fixtures.join("example.key")],
        pim: 1,
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    for backup in [false, true] {
        options.backup = backup;
        let volume = Volume::open(&path, b"", &options).unwrap();
        let mut fat = vec![0; 262144];
        assert_eq!(volume.len(), fat.len() as u64);
        assert_eq!(volume.read_at(0, &mut fat).unwrap(), fat.len());
        assert_eq!(&fat[54..62], b"FAT12   ");
        assert_eq!(
            format!("{:x}", Sha256::digest(&fat)),
            "a2972bd2dde11bc3c5b6bddc29ac41183d9dd939ee7853f4bc921259d5cf4784"
        );
    }
    assert!(Volume::open(&path, b"different", &options).is_err());
}

#[cfg(windows)]
#[test]
fn windows_directory_uses_hidden_attributes_and_skips_the_container() {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, SetFileAttributesW,
    };

    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("volume.hc");
    std::fs::copy(fixtures.join("keyfile.hc"), &path).unwrap();
    let key = dir.path().join(".visible");
    let hidden = dir.path().join("hidden");
    std::fs::copy(fixtures.join("example.key"), &key).unwrap();
    std::fs::write(&hidden, b"ignored").unwrap();
    for (file, attributes) in [
        (key, FILE_ATTRIBUTE_NORMAL),
        (hidden, FILE_ATTRIBUTE_HIDDEN),
    ] {
        let name: Vec<_> = file.as_os_str().encode_wide().chain(Some(0)).collect();
        assert_ne!(unsafe { SetFileAttributesW(name.as_ptr(), attributes) }, 0);
    }
    let options = OpenOptions {
        keyfiles: vec![dir.path().to_owned()],
        pim: 1,
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    let volume = Volume::open_writable(&path, b"", &options).unwrap();
    let mut sector = [0; 512];
    volume.read_at(0, &mut sector).unwrap();
    assert_eq!(&sector[54..62], b"FAT12   ");
}
