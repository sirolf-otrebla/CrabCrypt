use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn run(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn success(args: &[&str], input: &[u8]) -> Vec<u8> {
    let output = run(args, input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
fn local_collector_changes_preview_and_supplies_a_keyfile_worker() {
    let mut events = vec![3, 2, 5, 1];
    events.extend(0..24);
    events.extend([3, 4]);
    let result = success(&["entropy", "--pool-hash", "sha256"], &events);
    assert_eq!(result.len(), 24 + 24 + 320);
    assert_ne!(result[..24], result[24..48]);
    assert!(success(&["entropy"], &[]).is_empty());
    assert!(!run(&["entropy"], &[1, 42]).status.success());

    let folder = tempfile::tempdir().unwrap();
    let key = folder.path().join("key");
    let args = [
        "create-keyfile",
        key.to_str().unwrap(),
        "--entropy-stdin",
        "--pool-hash",
        "blake2b",
        "--size",
        "64",
    ];
    assert!(!run(&args, &result[49..]).status.success());
    assert!(!key.exists());
    success(&args, &result[48..]);
    assert_eq!(fs::metadata(key).unwrap().len(), 64);
}

#[cfg(unix)]
#[test]
fn interactive_text_collection_counts_characters_and_fails_on_early_eof() {
    let folder = tempfile::tempdir().unwrap();
    let key = folder.path().join("text.key");
    let args = ["-t", "--create-keyfile", key.to_str().unwrap()];
    let mut characters = "界".repeat(319);
    characters.push('\n');
    let early = run(&args, characters.as_bytes());
    assert!(!early.status.success());
    assert!(!key.exists());
    assert!(String::from_utf8_lossy(&early.stdout).contains("Characters remaining: 1"));
    characters.push_str("𝄞\n");
    success(&args, characters.as_bytes());
    assert_eq!(fs::metadata(key).unwrap().len(), 128);

    let prompted = folder.path().join("prompted key with spaces");
    let answers = format!("{characters}{}\n", prompted.display());
    let output = run(&["-t", "--create-keyfile"], answers.as_bytes());
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert!(
        output
            .stdout
            .ends_with(b"Enter filename: Keyfiles have been successfully created.\n")
    );
    assert_eq!(fs::metadata(prompted).unwrap().len(), 128);
}

#[cfg(target_os = "macos")]
#[test]
fn creation_consumes_only_the_entropy_prefix_before_credentials() {
    use crabcrypt::{OpenOptions, Prf, Volume};
    let folder = tempfile::tempdir().unwrap();
    let image = folder.path().join("new.hc");
    let password = b"test-only entropy integration password";
    let mut stdin: Vec<u8> = (0..320).map(|byte| byte as u8).collect();
    stdin.extend(password);
    success(
        &[
            "create",
            image.to_str().unwrap(),
            "--entropy-stdin",
            "--pool-hash",
            "sha256",
            "--size",
            "524288",
            "--filesystem",
            "none",
            "--quick",
            "--pim",
            "1",
            "--password-stdin",
        ],
        &stdin,
    );
    let options = OpenOptions {
        prf: Some(Prf::Sha512),
        pim: 1,
        ..Default::default()
    };
    let volume = Volume::open(&image, password, &options).unwrap();
    assert_eq!(volume.len(), 262144);
}

#[cfg(target_os = "macos")]
#[test]
fn hidden_creation_reads_framed_entropy_before_both_credentials() {
    use crabcrypt::{OpenOptions, Prf, Volume};
    let folder = tempfile::tempdir().unwrap();
    let image = folder.path().join("outer.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &image).unwrap();
    let hidden = "test-only hidden volume entropy password";
    let mut stdin = vec![0; 320];
    serde_json::to_writer(
        &mut stdin,
        &serde_json::json!([
            {"password": "test", "pim": 0}, {"password": hidden, "pim": 1}
        ]),
    )
    .unwrap();
    success(
        &[
            "hidden",
            "create",
            image.to_str().unwrap(),
            "--entropy-stdin",
            "--pool-hash",
            "BLAKE2b-512",
            "--size",
            "131072",
            "--filesystem",
            "none",
            "--prf",
            "sha512",
            "--hidden-prf",
            "sha256",
            "--yes",
            "--credentials-stdin",
        ],
        &stdin,
    );
    let options = OpenOptions {
        prf: Some(Prf::Sha256),
        pim: 1,
        ..Default::default()
    };
    assert!(
        Volume::open(&image, hidden.as_bytes(), &options)
            .unwrap()
            .is_hidden()
    );
}
