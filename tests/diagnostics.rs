use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Output, Stdio};

const AES_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const PLAINTEXT: &str = "00112233445566778899aabbccddeeff";

fn crabcrypt(arguments: &[&str], input: Option<&Value>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(value) = input {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{value}").unwrap();
    }
    child.wait_with_output().unwrap()
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn check_vector(mut request: Value, cipher_text: &str) {
    let plain_text = request["data"].as_str().unwrap().to_owned();
    let encrypted = stdout(crabcrypt(&["test-vector"], Some(&request)));
    assert_eq!(encrypted, format!("{cipher_text}\n"));
    request["data"] = json!(cipher_text);
    request["decrypt"] = json!(true);
    let decrypted = stdout(crabcrypt(&["test-vector"], Some(&request)));
    assert_eq!(decrypted, format!("{plain_text}\n"));
}

#[test]
fn manual_aes_block_matches_fips_197() {
    check_vector(
        json!({"cipher": "AES", "key": AES_KEY, "data": PLAINTEXT}),
        "8ea2b7ca516745bfeafc49904b496089",
    );
}

#[test]
fn manual_xts_matches_openssl_at_zero_and_ieee_1619_vector_14_at_block_31() {
    let mut request = json!({
        "cipher": "AES",
        "key": "2718281828459045235360287471352662497757247093699959574966967627",
        "secondary_key": "3141592653589793238462643383279502884197169399375105820974944592",
        "data": "000102030405060708090a0b0c0d0e0f",
    });
    check_vector(request.clone(), "3a060a8cad115a6f44572e3759e43c8f");
    request["data_unit"] = json!(0xffffffffff_u64);
    request["block"] = json!(31);
    request["data"] = json!("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    check_vector(request.clone(), "d609d273ad5b0d59631c531f6a0a57b9");
    request["block"] = json!(32);
    check_vector(request.clone(), "d609d273ad5b0d59631c531f6a0a57b9");
    request["data_unit"] = json!(u64::MAX);
    assert!(!crabcrypt(&["test-vector"], Some(&request)).status.success());
}

#[test]
fn malformed_test_vectors_return_errors() {
    let valid = json!({"cipher": "AES", "key": AES_KEY, "data": PLAINTEXT});
    for (field, value) in [
        ("cipher", json!("unknown cipher")),
        ("key", json!("abc")),
        ("secondary_key", json!("11")),
        ("data", json!("not hex")),
        ("data", json!("00")),
    ] {
        let mut request = valid.clone();
        request[field] = value;
        let output = crabcrypt(&["test-vector"], Some(&request));
        assert!(output.status.code().is_some_and(|c| c != 0 && c != 101));
        assert!(!output.stderr.is_empty());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn self_tests_run_from_the_cli() {
    let native = stdout(crabcrypt(&["test"], None));
    assert_eq!(native.trim(), "Self-tests of all algorithms passed");
    let compatibility = stdout(crabcrypt(&["-t", "--test"], None));
    assert_eq!(compatibility, native);
    let non_interactive = stdout(crabcrypt(&["--non-interactive", "--test"], None));
    assert_eq!(non_interactive, native);
}

fn benchmark_rows(options: &[&str]) -> Vec<Value> {
    let mut arguments = vec!["benchmark"];
    arguments.extend_from_slice(options);
    serde_json::from_str(&stdout(crabcrypt(&arguments, None))).unwrap()
}

#[test]
fn benchmark_rejects_invalid_buffer_sizes() {
    for mode in ["encryption", "hash"] {
        let output = crabcrypt(&["benchmark", mode, "--buffer-mib", "0"], None);
        assert!(output.status.code().is_some_and(|c| c != 0 && c != 101));
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn pre_boot_kdfs_use_the_windows_algorithm_sets_rounds_and_estimates() {
    for (boot, algorithms) in [
        (
            "mbr",
            vec![("HMAC-SHA-256", 2048), ("HMAC-BLAKE2s-256", 2048)],
        ),
        (
            "gpt",
            vec![
                ("HMAC-SHA-512", 16_000),
                ("HMAC-SHA-256", 2048),
                ("HMAC-BLAKE2s-256", 2048),
                ("HMAC-Whirlpool", 16_000),
                ("HMAC-Streebog", 2048),
            ],
        ),
    ] {
        let rows = benchmark_rows(&["kdf", "--pim", "1", "--pre-boot", boot]);
        assert_eq!(rows.len(), algorithms.len());
        for (name, rounds) in algorithms {
            let row = rows.iter().find(|row| row["algorithm"] == name).unwrap();
            assert_eq!(row["iterations"], rounds);
            let ms = row["milliseconds"].as_f64().unwrap() as u64;
            let estimate = match (boot, name) {
                ("gpt", _) => ms * 8 / 5,
                ("mbr", "HMAC-SHA-256") => ms * 26,
                _ => ms * 21 / 5,
            };
            assert_eq!(row["estimated_boot_milliseconds"], estimate);
        }
    }
    let selected = benchmark_rows(&["kdf", "--pre-boot", "gpt", "--prf", "sha256", "--pim", "1"]);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0]["algorithm"], "HMAC-SHA-256");
    let invalid = crabcrypt(
        &["benchmark", "kdf", "--pre-boot", "mbr", "--prf", "argon2id"],
        None,
    );
    assert!(!invalid.status.success());
}

#[test]
#[ignore = "measures encryption and decryption throughput for all fifteen cipher suites"]
fn encryption_benchmark_reports_bytes_per_second_for_each_suite() {
    let rows = benchmark_rows(&["encryption", "--buffer-mib", "1"]);
    assert_eq!(rows.len(), crabcrypt::CipherSuite::available().len());
    for suite in crabcrypt::CipherSuite::available() {
        let row = rows
            .iter()
            .find(|row| row["algorithm"] == suite.name())
            .unwrap();
        for field in [
            "encryption_bytes_per_second",
            "decryption_bytes_per_second",
            "mean_bytes_per_second",
        ] {
            assert!(row[field].as_f64().unwrap() > 0.0, "{row}");
        }
    }
}

#[test]
#[ignore = "measures throughput for all six hashes"]
fn hash_benchmark_reports_bytes_per_second_for_each_hash() {
    let rows = benchmark_rows(&["hash", "--buffer-mib", "1"]);
    let hashes = [
        "SHA-512",
        "SHA-256",
        "BLAKE2s-256",
        "Whirlpool",
        "Streebog",
        "BLAKE2b-512",
    ];
    assert_eq!(rows.len(), hashes.len());
    for hash in hashes {
        let row = rows.iter().find(|row| row["algorithm"] == hash).unwrap();
        assert!(
            row["mean_bytes_per_second"].as_f64().unwrap() > 0.0,
            "{row}"
        );
    }
}

#[test]
#[ignore = "times all six KDFs, including Argon2id"]
fn kdf_benchmark_reports_iterations_and_milliseconds_for_pim_one() {
    let rows = benchmark_rows(&["kdf", "--pim", "1"]);
    assert_eq!(rows.len(), crabcrypt::Prf::automatic().len());
    for &prf in crabcrypt::Prf::automatic() {
        let row = rows
            .iter()
            .find(|row| row["algorithm"] == prf.display_name())
            .unwrap();
        let expected_iterations = if prf == crabcrypt::Prf::Argon2id {
            3
        } else {
            16_000
        };
        assert_eq!(row["iterations"], expected_iterations);
        assert!(row["milliseconds"].as_f64().unwrap() > 0.0, "{row}");
    }
}
