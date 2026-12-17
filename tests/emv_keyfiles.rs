#![cfg(target_os = "macos")]

use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const CRAB: &str = env!("CARGO_BIN_EXE_crabcrypt");
const CARD: &str = "emv://slot/1";
const KEYFILE: &[u8] = &[0xA1, 0xB1, 0xB2, 0x9F, 0x7F, 2, 0xE0, 0xE1];

fn assert_status(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn simulated_library(folder: &Path) -> PathBuf {
    let path = folder.join("libsimulated_pcsc.dylib");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/emv_pcsc_sim.rs");
    let compiled = Command::new(option_env!("RUSTC").unwrap_or("rustc"))
        .args(["--edition", "2024", "--crate-type", "cdylib"])
        .arg(source)
        .arg("-o")
        .arg(&path)
        .output()
        .unwrap();
    assert_status(&compiled, 0);
    path
}

#[test]
fn simulated_emv_card_and_exported_keyfile_unlock_the_same_headers() {
    let folder = tempfile::tempdir().unwrap();
    let library = simulated_library(folder.path());
    let command = |mode: &str| {
        let mut command = Command::new(CRAB);
        command
            .current_dir(folder.path())
            .env("CFFIXED_USER_HOME", folder.path())
            .env("DYLD_INSERT_LIBRARIES", &library)
            .env("CRABCRYPT_EMV_SIM", mode);
        command
    };

    // Verify the worker's PC/SC bindings before a command can enumerate readers.
    let version = command("")
        .env("DYLD_PRINT_INTERPOSING", "1")
        .arg("--version")
        .output()
        .unwrap();
    assert_status(&version, 0);
    let trace = String::from_utf8_lossy(&version.stderr);
    for symbol in [
        "SCardEstablishContext",
        "SCardReleaseContext",
        "SCardListReaders",
        "SCardConnect",
        "SCardDisconnect",
        "SCardReconnect",
        "SCardBeginTransaction",
        "SCardEndTransaction",
        "SCardTransmit",
    ] {
        let binding =
            format!("libsimulated_pcsc.dylib has interposed '_{symbol}' to replacing binds to ");
        let (original, replacement) = trace
            .lines()
            .find_map(|line| line.split_once(&binding))
            .and_then(|(_, addresses)| addresses.split_once(" with "))
            .unwrap_or_else(|| panic!("The simulated binding for {symbol} is unavailable"));
        assert!(trace.contains(&format!(
            "interpose replaced {original} with {replacement} in {CRAB}"
        )));
    }

    let run = |mode: &str, args: &[&str], input: &[u8]| {
        let mut process = command(mode)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        process.stdin.take().unwrap().write_all(input).unwrap();
        process.wait_with_output().unwrap()
    };

    let list = ["-t", "--list-emvtoken-keyfiles"];
    let service_error = b"Error: Error when loading the WinSCard / PCSC library.\n";
    let offline = run("service-off", &list, b"");
    assert_status(&offline, 1);
    assert!(offline.stdout.is_empty());
    assert_eq!(offline.stderr, service_error);
    for mode in ["service-off", "no-readers", "removed"] {
        let no_providers = run(mode, &["-t", "--list-token-keyfiles"], b"");
        assert_status(&no_providers, 1);
        assert!(no_providers.stdout.is_empty());
        assert!(String::from_utf8_lossy(&no_providers.stderr).contains("Select a PKCS#11 library"));
    }
    for mode in ["no-readers", "removed"] {
        let output = run(mode, &list, b"");
        assert_status(&output, 0);
        assert!(output.stdout.is_empty());
        assert!(output.stderr.is_empty());
    }
    let missing_module = folder.path().join("missing-pkcs11.dylib");
    for flag in ["--list-emvtoken-keyfiles", "--list-token-keyfiles"] {
        for mode in ["", "pan-only"] {
            let output = run(mode, &["-t", flag], b"");
            assert_status(&output, 0);
            assert_eq!(output.stdout, format!("{CARD}\n").as_bytes());
            assert!(output.stderr.is_empty());
        }
        let token_lib = ["--token-lib", missing_module.to_str().unwrap()];
        let interactive = run("", &["-t", flag, token_lib[0], token_lib[1]], b"");
        assert_status(&interactive, 0);
        assert_eq!(interactive.stdout, format!("{CARD}\n").as_bytes());
        assert!(String::from_utf8_lossy(&interactive.stderr).contains("missing-pkcs11.dylib"));
        let unavailable = run(
            "",
            &["-t", "--non-interactive", flag, token_lib[0], token_lib[1]],
            b"",
        );
        assert_status(&unavailable, 1);
        assert!(unavailable.stdout.is_empty());
        assert!(String::from_utf8_lossy(&unavailable.stderr).contains("missing-pkcs11.dylib"));
    }
    let listed = run("", &["token", "emv-list", "--json"], b"");
    assert_status(&listed, 0);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&listed.stdout).unwrap(),
        serde_json::json!([{"uri": CARD, "label": "EMV card **** 1234"}])
    );

    let native_export = ["token", "emv-export", CARD, "exported.key"];
    assert_status(&run("", &native_export, b""), 0);
    assert_status(&run("", &native_export, b""), 1);
    assert_eq!(
        fs::read(folder.path().join("exported.key")).unwrap(),
        KEYFILE
    );
    let text_export = run(
        "",
        &["-t", "--export-token-keyfile"],
        format!("{CARD}\ntext-exported.key\n").as_bytes(),
    );
    assert_status(&text_export, 0);
    assert_eq!(
        text_export.stdout,
        b"Enter token keyfile path: Enter filename: "
    );
    assert!(text_export.stderr.is_empty());
    assert_eq!(
        fs::read(folder.path().join("text-exported.key")).unwrap(),
        KEYFILE
    );
    let unavailable = run(
        "",
        &[
            "-t",
            "--non-interactive",
            "--export-token-keyfile",
            "--token-lib",
            missing_module.to_str().unwrap(),
        ],
        b"",
    );
    assert_status(&unavailable, 1);
    assert!(unavailable.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unavailable.stderr).contains("missing-pkcs11.dylib"));
    let interactive_export = [
        "-t",
        "--export-token-keyfile",
        "--token-lib",
        missing_module.to_str().unwrap(),
    ];
    let emv_after_warning = run(
        "",
        &interactive_export,
        format!("{CARD}\nafter-warning.key\n").as_bytes(),
    );
    assert_status(&emv_after_warning, 0);
    assert!(String::from_utf8_lossy(&emv_after_warning.stderr).contains("missing-pkcs11.dylib"));
    assert_eq!(
        fs::read(folder.path().join("after-warning.key")).unwrap(),
        KEYFILE
    );
    let pkcs_after_warning = run("", &interactive_export, b"token://slot/1/file/test\n");
    assert_status(&pkcs_after_warning, 1);
    assert_eq!(pkcs_after_warning.stdout, b"Enter token keyfile path: ");
    assert!(
        String::from_utf8_lossy(&pkcs_after_warning.stderr)
            .ends_with("Error: Select a PKCS#11 library with --token-lib or --load-preferences.\n")
    );
    for mode in ["service-off", "pan-only"] {
        let unavailable = run(
            mode,
            &["-t", "--export-token-keyfile"],
            format!("{CARD}\nunavailable.key\n").as_bytes(),
        );
        assert_status(&unavailable, 1);
        assert_eq!(unavailable.stdout, b"Enter token keyfile path: ");
        assert!(!folder.path().join("unavailable.key").exists());
        if mode == "service-off" {
            assert_eq!(unavailable.stderr, service_error);
        } else {
            assert!(String::from_utf8_lossy(&unavailable.stderr).contains("card production data"));
        }
    }
    assert_eq!(
        fs::metadata(folder.path().join("exported.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    for (name, create_key, open_key) in [
        ("from-card.hc", CARD, "exported.key"),
        ("from-file.hc", "text-exported.key", CARD),
    ] {
        let created = run(
            "",
            &[
                "create",
                name,
                "--size",
                "1048576",
                "--filesystem",
                "fat",
                "--pim",
                "1",
                "--password-stdin",
                "--keyfile",
                create_key,
            ],
            b"",
        );
        assert_status(&created, 0);
        let mut inspect = vec![
            "inspect",
            name,
            "--pim",
            "1",
            "--prf",
            "sha512",
            "--password-stdin",
            "--keyfile",
            open_key,
        ];
        assert_status(&run("", &inspect, b""), 0);
        inspect.push("--backup");
        assert_status(&run("", &inspect, b""), 0);
        if open_key == CARD {
            let missing = run("removed", &inspect, b"");
            assert_status(&missing, 1);
            assert!(
                String::from_utf8_lossy(&missing.stderr)
                    .contains("Could not connect to the EMV card")
            );
        }
    }
}
