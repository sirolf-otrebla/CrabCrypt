use crabcrypt::{OpenOptions, Prf, Volume, set_hardware_acceleration};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const FIXTURE: &str = "tests/fixtures/test.sha512.hc";
const SOFTWARE: &str = "--no-hardware-crypto";

fn successful(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn cli(args: &[&str], force_software: bool, input: &[u8]) -> Vec<u8> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
    command.args(args);
    if force_software {
        command.arg(SOFTWARE);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    successful(child.wait_with_output().unwrap())
}

#[test]
fn backend_report_distinguishes_cpu_capability_from_user_selection() {
    let backend =
        |force| serde_json::from_slice::<Value>(&cli(&["aes-backend"], force, b"")).unwrap();
    let automatic = backend(false);
    let forced = backend(true);
    let available = automatic["hardware_available"].as_bool().unwrap();
    assert_eq!(available, aes::hardware_accelerated());
    assert_eq!(
        automatic["backend"],
        if available { "hardware" } else { "software" }
    );
    assert_eq!(forced["hardware_available"], available);
    assert_eq!(forced["backend"], "software");
}

#[test]
fn both_modes_pass_self_tests_unlock_the_fixture_and_match_ieee_xts() {
    let vector = json!({
        "cipher": "AES",
        "key": "2718281828459045235360287471352662497757247093699959574966967627",
        "secondary_key": "3141592653589793238462643383279502884197169399375105820974944592",
        "data_unit": 0xffffffffff_u64,
        "block": 31,
        "data": "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
    });
    for force_software in [false, true] {
        assert_eq!(
            cli(&["test"], force_software, b""),
            b"Self-tests of all algorithms passed\n"
        );
        assert_eq!(
            cli(
                &["test-vector"],
                force_software,
                &serde_json::to_vec(&vector).unwrap()
            ),
            b"d609d273ad5b0d59631c531f6a0a57b9\n"
        );
        let report = cli(
            &["inspect", FIXTURE, "--prf", "sha512", "--password-stdin"],
            force_software,
            b"test\n",
        );
        let report: Value = serde_json::from_slice(&report).unwrap();
        assert_eq!(report["cipher"], "AES");
        assert_eq!(report["kdf"], "sha512");
        assert_eq!(report["bytes"], 262_144);
    }
    assert_eq!(
        cli(&["-t", "--non-interactive", "--test"], true, b""),
        b"Self-tests of all algorithms passed\n"
    );
}

fn plaintext(volume: &Volume) -> Vec<u8> {
    let mut data = vec![0; volume.len() as usize];
    assert_eq!(volume.read_at(0, &mut data).unwrap(), data.len());
    data
}

#[test]
fn volume_io_matches_openssl_under_both_backends() {
    const CHILD: &str = "CRABCRYPT_AES_VOLUME_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        successful(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "volume_io_matches_openssl_under_both_backends"])
                .env(CHILD, "1")
                .output()
                .unwrap(),
        );
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let options = OpenOptions {
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    for enabled in [false, true] {
        set_hardware_acceleration(enabled);
        let path = directory.path().join(format!("copy-{enabled}.hc"));
        fs::copy(FIXTURE, &path).unwrap();
        let volume = Volume::open_writable(&path, b"test", &options).unwrap();
        let mut expected = plaintext(&volume);
        assert_eq!(
            format!("{:x}", Sha256::digest(&expected)),
            "eef460d147e613d70df39a8e6e83b624fc1d258d8ae35875caf6579a05cba95b"
        );
        let patch = [0xa5; 1539];
        assert_eq!(volume.write_at(509, &patch).unwrap(), patch.len());
        expected[509..509 + patch.len()].copy_from_slice(&patch);
        volume.sync().unwrap();
        drop(volume);
        // OpenSSL AES-256-XTS applied the same four-sector edit to the upstream image.
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&path).unwrap())),
            "0dd3057ed85462455de88a7868c844a1b808abba7035d9601304bf0875dc9ad6"
        );
        set_hardware_acceleration(!enabled);
        let other_backend = Volume::open(&path, b"test", &options).unwrap();
        assert!(plaintext(&other_backend) == expected);
    }
    #[cfg(target_os = "macos")]
    check_full_initialization(directory.path());
}

#[cfg(target_os = "macos")]
fn check_full_initialization(directory: &std::path::Path) {
    use crabcrypt::{CreationOptions, VolumeFilesystem, create_file};
    let path = directory.join("initialized.hc");
    let password = b"disposable full initialization test";
    let creation = CreationOptions {
        filesystem: VolumeFilesystem::None,
        quick: false,
        pim: 1,
        ..Default::default()
    };
    let mut options = OpenOptions {
        pim: 1,
        prf: Some(Prf::Sha512),
        ..Default::default()
    };
    set_hardware_acceleration(false);
    create_file(&path, 512 * 1024, password, &creation, |_, _| {}).unwrap();
    let image = fs::read(&path).unwrap();
    let header_group = 128 * 1024;
    assert!(
        image[header_group..image.len() - header_group]
            .chunks_exact(512)
            .all(|sector| sector.iter().any(|&byte| byte != 0))
    );
    let volume = Volume::open_writable(&path, password, &options).unwrap();
    volume.write_at(511, b"marker").unwrap();
    volume.sync().unwrap();
    let expected = plaintext(&volume);
    assert_eq!(&expected[511..517], b"marker");
    drop(volume);
    set_hardware_acceleration(true);
    options.backup = true;
    let reopened = Volume::open(&path, password, &options).unwrap();
    assert!(plaintext(&reopened) == expected);
}
