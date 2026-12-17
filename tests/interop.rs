use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crabcrypt::{OpenOptions, Prf, Volume};
use sha2::{Digest, Sha256};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn options(prf: Prf, pim: u32) -> OpenOptions {
    OpenOptions {
        prf: Some(prf),
        pim,
        ..Default::default()
    }
}

fn read_all(volume: &Volume) -> Vec<u8> {
    let mut data = vec![0; volume.len() as usize];
    assert_eq!(volume.read_at(0, &mut data).unwrap(), data.len());
    data
}

fn assert_plaintext(data: &[u8], expected_digest: &str) {
    assert_eq!(format!("{:x}", Sha256::digest(data)), expected_digest);
    assert_eq!(&data[510..512], &[0x55, 0xaa]);
}

fn dummy_file(data: &[u8]) -> &[u8] {
    let field = |offset| usize::from(u16::from_le_bytes([data[offset], data[offset + 1]]));
    let sector = field(11);
    let cluster = usize::from(data[13]) * sector;
    let root = (field(14) + usize::from(data[16]) * field(22)) * sector;
    let root_size = field(17) * 32;
    let entry = data[root..root + root_size]
        .chunks_exact(32)
        .find(|entry| &entry[..11] == b"DUMMY   TXT")
        .expect("the upstream FAT root contains DUMMY.TXT");
    let first_cluster = usize::from(u16::from_le_bytes(entry[26..28].try_into().unwrap()));
    let len = u32::from_le_bytes(entry[28..32].try_into().unwrap()) as usize;
    let offset = root + root_size.next_multiple_of(sector) + (first_cluster - 2) * cluster;
    &data[offset..offset + len]
}

#[test]
fn upstream_volumes_match_veracrypts_full_plaintext_and_file_contents() {
    for (prf, digest) in [
        (
            Prf::Sha512,
            "eef460d147e613d70df39a8e6e83b624fc1d258d8ae35875caf6579a05cba95b",
        ),
        (
            Prf::Sha256,
            "2b15dbe4544a853ca15311dd1dc83162c6cc06c6c470d98ca427b26093a9fb41",
        ),
        (
            Prf::Blake2s,
            "21cc4f2f8db13fadca82bebb2ad574184dcbb441d447a5dee7363ceac729e0c0",
        ),
        (
            Prf::Whirlpool,
            "cb194e676678b7c40eead878df102eee0c93d453ca9d0a9e4eab7a3847edd1e0",
        ),
        (
            Prf::Streebog,
            "4c890502857a6360ed059c4d1dc736179fe29bffc9af72bfbff63bb691d34d82",
        ),
    ] {
        let path = fixture(&format!("test.{prf}.hc"));
        let volume = Volume::open(&path, b"test", &options(prf, 0)).unwrap();
        let data = read_all(&volume);
        assert_plaintext(&data, digest);
        assert_eq!(dummy_file(&data), b"Dummy");
    }
}

#[test]
fn reads_match_veracrypt_across_unaligned_sectors_and_eof() {
    let volume =
        Volume::open(&fixture("test.sha512.hc"), b"test", &OpenOptions::default()).unwrap();
    let data = read_all(&volume);
    let mut bytes = [0xa5; 1553];
    for offset in [511, 16_387, data.len() - 577, data.len(), data.len() + 1] {
        let len = volume.read_at(offset as u64, &mut bytes).unwrap();
        let expected = data.get(offset..).unwrap_or_default();
        assert_eq!(&bytes[..len], &expected[..expected.len().min(bytes.len())]);
    }
    assert_eq!(volume.read_at(17, &mut []).unwrap(), 0);
}

#[test]
fn automatic_sha256_matches_veracrypt_when_opening_either_header() {
    let path = fixture("test.sha256.hc");
    for backup in [false, true] {
        let volume = Volume::open(
            &path,
            b"test",
            &OpenOptions {
                backup,
                ..OpenOptions::default()
            },
        )
        .unwrap();
        assert_eq!(volume.prf(), Prf::Sha256);
        assert_eq!(dummy_file(&read_all(&volume)), b"Dummy");
    }
}

const OUTER_PASSWORD: &[u8] = b"crabcrypt-outer-test-password";
const HIDDEN_PASSWORD: &[u8] = b"crabcrypt-hidden-test-password";
const OUTER_DIGEST: &str = "424151a8c9526c33dc4804798813013de7f0bd6f8b03482ff3fe68d5e5f2a19f";

#[test]
fn outer_and_hidden_filesystems_open_with_their_own_credentials_and_backups() {
    let path = fixture("outer-hidden.hc");
    for (password, prf, pim, digest) in [
        (OUTER_PASSWORD, Prf::Sha512, 1, OUTER_DIGEST),
        (
            HIDDEN_PASSWORD,
            Prf::Sha256,
            2,
            "5de760e7093933934b3497c5a537a9727020b374cde9bfe5503bf1ea1364a739",
        ),
    ] {
        for backup in [false, true] {
            let opts = OpenOptions {
                backup,
                pim,
                ..OpenOptions::default()
            };
            let volume = Volume::open(&path, password, &opts).unwrap();
            assert_eq!(volume.prf(), prf);
            assert_eq!(volume.is_hidden(), password == HIDDEN_PASSWORD);
            assert_plaintext(&read_all(&volume), digest);
        }
    }
}

#[test]
fn credentials_and_header_selection_are_enforced() {
    let pristine = fixture("outer-hidden.hc");
    let opts = options(Prf::Sha512, 1);
    assert!(Volume::open(&pristine, b"incorrect test password", &opts).is_err());
    assert!(Volume::open(&pristine, OUTER_PASSWORD, &options(Prf::Sha512, 2)).is_err());
    assert!(Volume::open(&pristine, OUTER_PASSWORD, &options(Prf::Sha256, 1)).is_err());

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("damaged.hc");
    let mut image = fs::read(pristine).unwrap();
    image[..512].fill(0);
    fs::write(&path, image).unwrap();
    assert!(Volume::open(&path, OUTER_PASSWORD, &opts).is_err());
    let volume = Volume::open(
        &path,
        OUTER_PASSWORD,
        &OpenOptions {
            backup: true,
            ..opts
        },
    )
    .unwrap();
    assert_plaintext(&read_all(&volume), OUTER_DIGEST);
}

#[test]
fn argon2id_unlocks_a_three_cipher_cascade() {
    let path = fixture("cascade-argon2.hc");
    let volume = Volume::open(
        &path,
        b"crabcrypt-cascade-test-password",
        &OpenOptions {
            pim: 1,
            ..OpenOptions::default()
        },
    )
    .unwrap();
    assert_eq!(volume.prf(), Prf::Argon2id);
    assert_plaintext(
        &read_all(&volume),
        "2cdaf1c9adf945bfd11d0245d3306f1725a13a846b49623e4507d6896cd82950",
    );
}

#[test]
#[ignore = "creates fresh FAT volumes with the installed VeraCrypt CLI"]
fn read_every_cipher_suite_created_by_veracrypt() {
    let temp = tempfile::tempdir().unwrap();
    let password = "crabcrypt-cipher-matrix-test-password";
    for suite in [
        "AES",
        "Serpent",
        "Twofish",
        "Camellia",
        "Kuznyechik",
        "AES-Twofish",
        "AES-Twofish-Serpent",
        "Camellia-Kuznyechik",
        "Camellia-Serpent",
        "Kuznyechik-AES",
        "Kuznyechik-Serpent-Camellia",
        "Kuznyechik-Twofish",
        "Serpent-AES",
        "Serpent-Twofish-AES",
        "Twofish-Serpent",
    ] {
        let path = temp.path().join(format!("{suite}.hc"));
        let output = Command::new("veracrypt")
            .args(["-t", "--non-interactive", "--create"])
            .arg(&path)
            .args([
                "--size=304KiB",
                "--volume-type=normal",
                "--hash=sha512",
                "--filesystem=FAT",
                "--keyfiles=",
                "--pim=1",
                "--random-source=/dev/urandom",
            ])
            .arg(format!("--encryption={suite}"))
            .arg(format!("--password={password}"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "VeraCrypt {suite}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let volume = Volume::open(
            &path,
            password.as_bytes(),
            &OpenOptions {
                pim: 1,
                ..OpenOptions::default()
            },
        )
        .unwrap();
        assert_eq!(volume.cipher(), suite);
        assert_eq!(volume.prf(), Prf::Sha512);
        let data = read_all(&volume);
        assert_eq!(data.len(), 48 * 1024, "{suite}");
        assert_eq!(&data[54..62], b"FAT12   ", "{suite}");
        assert_eq!(&data[510..512], &[0x55, 0xaa], "{suite}");
    }
}
