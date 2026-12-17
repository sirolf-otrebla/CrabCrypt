use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    object::{Attribute, ObjectClass},
    session::UserType,
    types::AuthPin,
};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
#[path = "support/terminal.rs"]
mod terminal;

#[cfg(target_os = "macos")]
impl terminal::Pseudoterminal {
    fn check_token_pin(mut command: Command, visible: bool, result: &str) {
        use std::time::{Duration, Instant};
        let reference = command.get_program() != env!("CARGO_BIN_EXE_crabcrypt");
        if visible {
            command.arg("--display-password");
        }
        let mut terminal = Self::open_terminal();
        let child = terminal.spawn_child(command);
        let deadline = Instant::now() + Duration::from_secs(10);
        terminal.await_prompt(
            &format!("Enter password/PIN for token '{LABEL}': "),
            deadline,
        );
        if reference {
            while terminal.terminal_echo() != visible && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert_eq!(terminal.terminal_echo(), visible);
        terminal.write_input(&format!("{USER_PIN}\n"));
        terminal.await_prompt(result, deadline);
        assert!(Self::await_exit(child, deadline).success());
        assert_eq!(terminal.contains_output(USER_PIN), visible);
    }
}

fn invoke(program: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn success(out: Output) -> String {
    assert!(
        out.status.success(),
        "{} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn crab(args: &[&str], input: &[u8]) -> Output {
    invoke(Path::new(env!("CARGO_BIN_EXE_crabcrypt")), args, input)
}

#[test]
fn token_management_requires_an_explicit_provider_and_confirmation() {
    let error = crab(&["token", "slots"], b"");
    assert!(!error.status.success());
    assert!(String::from_utf8_lossy(&error.stderr).contains("--token-lib"));
    for args in [
        vec!["token", "delete", "token://slot/1/file/x"],
        vec!["token", "import", "1", "missing.file"],
    ] {
        let error = crab(&args, b"");
        assert!(!error.status.success());
        assert!(String::from_utf8_lossy(&error.stderr).contains("--yes"));
    }
}

const USER_PIN: &str = "public-fixture-pin";
const SO_PIN: &str = "public-fixture-security-officer";
const LABEL: &str = "CrabCrypt test token";

fn initialize_disposable_token(module_path: &Path, label: &str, pin: &str) {
    let module = Pkcs11::new(module_path).unwrap();
    module
        .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
        .unwrap();
    let info = module.get_library_info().unwrap();
    assert_eq!(info.manufacturer_id(), "SoftHSM");
    let slots = module.get_slots_with_token().unwrap();
    let free = slots
        .into_iter()
        .find(|&slot| !module.get_token_info(slot).unwrap().token_initialized())
        .unwrap();
    let so = AuthPin::new(SO_PIN.into());
    let user = AuthPin::new(pin.into());
    module.init_token(free, &so, label).unwrap();
    let slot = module
        .get_slots_with_token()
        .unwrap()
        .into_iter()
        .find(|&s| module.get_token_info(s).unwrap().label() == label)
        .unwrap();
    let session = module.open_rw_session(slot).unwrap();
    session.login(UserType::So, Some(&so)).unwrap();
    session.init_pin(&user).unwrap();
    session.logout().unwrap();
    session.login(UserType::User, Some(&user)).unwrap();
    session
        .create_object(&[
            Attribute::Class(ObjectClass::DATA),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Label(b"public-object".to_vec()),
            Attribute::Value(b"public fixture".to_vec()),
        ])
        .unwrap();
    session.close().unwrap();
    module.finalize().unwrap();
}

fn check_multiple_pins(module: &Path, original: u64, keyfile: &Path) {
    const SECOND: &str = "Second disposable token";
    const PIN: &str = "different-second-pin";
    initialize_disposable_token(module, SECOND, PIN);
    let module = module.to_str().unwrap();
    let slots: Vec<serde_json::Value> = serde_json::from_str(&success(crab(
        &["token", "slots", "--token-lib", module, "--json"],
        b"",
    )))
    .unwrap();
    let second = slots.iter().find(|s| s["label"] == SECOND).unwrap()["slot"]
        .as_u64()
        .unwrap();
    let import = [
        "token",
        "import",
        &second.to_string(),
        keyfile.to_str().unwrap(),
        "--yes",
        "--token-lib",
        module,
        "--token-pin-stdin",
    ];
    let uri = success(crab(&import, format!("{PIN}\n").as_bytes()))
        .trim()
        .to_string();
    let mut frame = Zeroizing::new(2u32.to_be_bytes().to_vec());
    for (slot, pin) in [(original, USER_PIN), (second, PIN)] {
        frame.extend(slot.to_be_bytes());
        frame.extend((pin.len() as u32).to_be_bytes());
        frame.extend(pin.as_bytes());
    }
    let all: Vec<String> = serde_json::from_str(&success(crab(
        &[
            "token",
            "list",
            "--json",
            "--token-lib",
            module,
            "--token-pins-stdin",
        ],
        &frame,
    )))
    .unwrap();
    assert_eq!(all.len(), 3);
    assert!(all.contains(&uri));
    #[cfg(unix)]
    {
        let provider = Pkcs11::new(module).unwrap();
        provider
            .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
            .unwrap();
        let session = provider
            .open_rw_session(second.try_into().unwrap())
            .unwrap();
        let old = AuthPin::new(PIN.into());
        session.login(UserType::User, Some(&old)).unwrap();
        session
            .set_pin(&old, &AuthPin::new(USER_PIN.into()))
            .unwrap();
        session.close().unwrap();
        provider.finalize().unwrap();
        let shared = success(crab(
            &[
                "-t",
                "--non-interactive",
                "--list-securitytoken-keyfiles",
                "--token-lib",
                module,
                &format!("--token-pin={USER_PIN}"),
            ],
            b"",
        ));
        let mut actual: Vec<_> = shared.lines().collect();
        let mut expected: Vec<_> = all.iter().map(String::as_str).collect();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }
}

#[cfg(unix)]
fn check_text_token_pin(module: &str, uri: &str, native_list: &str, fixture: &Path, work: &Path) {
    let list = |pin: &str| {
        crab(
            &[
                "-t",
                "--non-interactive",
                "--list-securitytoken-keyfiles",
                "--token-lib",
                module,
                &format!("--token-pin={pin}"),
            ],
            b"",
        )
    };
    let assert_private = |out: &Output, value: &str| {
        for stream in [&out.stdout, &out.stderr] {
            assert!(
                !stream
                    .windows(value.len())
                    .any(|part| part == value.as_bytes()),
                "Secret was echoed"
            );
        }
    };
    let out = list(USER_PIN);
    assert_private(&out, USER_PIN);
    assert_eq!(success(out), native_list);
    let invalid = "incorrect-public-test-pin";
    let out = list(invalid);
    assert!(!out.status.success());
    assert_private(&out, invalid);

    let copy = work.join("text-token-credential-change.hc");
    fs::copy(fixture.join("keyfile.hc"), &copy).unwrap();
    let replacement = "public text-mode replacement password";
    let result = crab(
        &[
            "-t",
            "--non-interactive",
            "--change",
            "--stdin",
            "--hash=SHA-512",
            "--pim=1",
            "--keyfiles",
            uri,
            "--token-lib",
            module,
            &format!("--token-pin={USER_PIN}"),
            "--new-hash=SHA-512",
            "--new-pim=2",
            "--new-keyfiles=",
            &format!("--new-password={replacement}"),
            "--random-source=/dev/urandom",
            copy.to_str().unwrap(),
        ],
        b"\n",
    );
    assert_private(&result, USER_PIN);
    assert_private(&result, replacement);
    success(result);
    for backup in [false, true] {
        let options = crabcrypt::OpenOptions {
            backup,
            pim: 2,
            prf: Some(crabcrypt::Prf::Sha512),
            ..Default::default()
        };
        let volume = crabcrypt::Volume::open(&copy, replacement.as_bytes(), &options).unwrap();
        let mut fat = vec![0; volume.len() as usize];
        assert_eq!(volume.read_at(0, &mut fat).unwrap(), fat.len());
        use sha2::{Digest, Sha256};
        assert_eq!(
            format!("{:x}", Sha256::digest(&fat)),
            "a2972bd2dde11bc3c5b6bddc29ac41183d9dd939ee7853f4bc921259d5cf4784"
        );
    }
}

fn initialized_token(test_name: &str) -> Option<(PathBuf, PathBuf, u64)> {
    let module = PathBuf::from(
        env::var_os("CRABCRYPT_TEST_SOFTHSM").expect("Select the test SoftHSM2 library"),
    );
    assert!(module.is_absolute());
    assert!(matches!(
        module.file_name().and_then(|v| v.to_str()),
        Some("libsofthsm2.so" | "libsofthsm2.dylib")
    ));
    // Set SoftHSM's process-wide configuration before the child starts so
    // concurrently running Rust tests never see a changed environment.
    let Ok(work) = env::var("CRABCRYPT_TEST_TOKEN_CHILD") else {
        let root = tempfile::tempdir().unwrap();
        let objects = root.path().join("objects");
        fs::create_dir(&objects).unwrap();
        let config = root.path().join("softhsm2.conf");
        fs::write(
            &config,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                objects.display()
            ),
        )
        .unwrap();
        let status = Command::new(env::current_exe().unwrap())
            .args(["--exact", test_name, "--ignored", "--nocapture"])
            .env("CRABCRYPT_TEST_TOKEN_CHILD", root.path())
            .env("XDG_CONFIG_HOME", root.path().join("xdg"))
            .env("SOFTHSM2_CONF", config)
            .status()
            .unwrap();
        assert!(status.success(), "Disposable token test worker: {status}");
        return None;
    };
    let dir = Path::new(&work);
    assert_eq!(
        env::var_os("SOFTHSM2_CONF").unwrap(),
        dir.join("softhsm2.conf")
    );
    let objects = dir.join("objects");
    assert!(fs::read_dir(&objects).unwrap().next().is_none());
    // Exercise the production loader on this worker thread before initializing
    // the fixture; SoftHSM installs thread-local cleanup in its dependencies.
    crabcrypt::tokens::with_module(
        &module,
        Default::default(),
        |_, _| panic!("unexpected PIN request"),
        || {
            assert!(crabcrypt::tokens::slots()?.is_empty());
            Ok(())
        },
    )
    .unwrap();
    initialize_disposable_token(&module, LABEL, USER_PIN);
    let module_arg = module.to_str().unwrap();
    // SoftHSM assigns a permanent, random slot ID on the first reopen.
    let slots = success(crab(&["token", "--token-lib", module_arg, "slots"], b""));
    let (slot_arg, label) = slots.trim().split_once('\t').unwrap();
    assert_eq!(label, LABEL);
    Some((module, dir.to_owned(), slot_arg.parse().unwrap()))
}

/// CRABCRYPT_TEST_SOFTHSM must point to libsofthsm2.so or libsofthsm2.dylib.
/// This test also needs VeraCrypt's text CLI on PATH.
#[test]
#[ignore = "requires the explicitly selected SoftHSM2 module and VeraCrypt CLI"]
fn token_keyfiles_match_veracrypt() {
    let Some((module, work, slot)) = initialized_token("token_keyfiles_match_veracrypt") else {
        return;
    };
    let dir = work.as_path();
    let objects = dir.join("objects");
    let module_arg = module.to_str().unwrap();
    let slot_string = slot.to_string();
    let slot_arg = slot_string.as_str();
    let path = format!("token://slot/{slot}/file/café/key");
    crabcrypt::tokens::with_module(
        &module,
        Default::default(),
        |_, _| panic!("a replacement token must not receive a PIN"),
        || {
            let err = crabcrypt::tokens::import_selected(
                &path.parse()?,
                Zeroizing::new(vec![1]),
                Some("serial seen before opening the picker"),
            )
            .unwrap_err();
            assert!(err.to_string().contains("selected token has changed"));
            Ok(())
        },
    )
    .unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let example = fixture.join("example.key");
    let reference_bytes = fs::read(&example).unwrap();
    let pin = Zeroizing::new(format!("{USER_PIN}\n").into_bytes());
    let management = |args: &[&str], input: &[u8]| {
        let mut full = vec!["token", "--token-lib", module_arg, "--token-pin-stdin"];
        full.extend_from_slice(args);
        crab(&full, input)
    };
    let import = [
        "import",
        slot_arg,
        example.to_str().unwrap(),
        "--name",
        "café/key",
        "--yes",
    ];
    assert_eq!(success(management(&import, &pin)).trim(), path);
    assert!(!management(&import, &pin).status.success());
    let native_list = success(management(&["list", slot_arg], &pin));
    assert_eq!(native_list.trim(), path);
    #[cfg(unix)]
    check_text_token_pin(module_arg, &path, &native_list, &fixture, dir);
    let export = dir.join("export.key");
    success(management(
        &["export", &path, export.to_str().unwrap()],
        &pin,
    ));
    assert_eq!(fs::read(&export).unwrap(), reference_bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&export).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(
        !management(&["export", &path, export.to_str().unwrap()], &pin)
            .status
            .success()
    );
    let volume = fixture.join("keyfile.hc");
    for backup in [false, true] {
        let mut args = vec![
            "inspect",
            volume.to_str().unwrap(),
            "--keyfile",
            &path,
            "--token-lib",
            module_arg,
            "--token-pin-stdin",
            "--password-stdin",
            "--prf",
            "sha512",
            "--pim",
            "1",
        ];
        if backup {
            args.push("--backup");
        }
        let json: serde_json::Value = serde_json::from_str(&success(crab(&args, &pin))).unwrap();
        assert_eq!(json["bytes"], 262_144);
    }
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    for label in ["café", "cafe\u{301}"] {
        let args = [
            "token",
            "import",
            slot_arg,
            example.to_str().unwrap(),
            "--name",
            label,
            "--yes",
            "--json",
            "--token-lib",
            module_arg,
            "--token-pin-stdin",
        ];
        let payload = STANDARD.encode(serde_json::to_vec(&args).unwrap());
        let uri: String =
            serde_json::from_str(&success(crab(&["--app-argv-base64", &payload], &pin))).unwrap();
        assert_eq!(uri, format!("token://slot/{slot}/file/{label}"));
        success(management(&["delete", &uri, "--yes"], &pin));
    }

    let slot_json: serde_json::Value = serde_json::from_str(&success(crab(
        &["token", "slots", "--json", "--token-lib", module_arg],
        b"",
    )))
    .unwrap();
    assert_eq!(slot_json[0]["label"], LABEL);
    let serial = slot_json[0]["serial"].as_str().unwrap();
    assert!(!serial.is_empty());
    let mut frame = Zeroizing::new(Vec::new());
    frame.extend(1u32.to_be_bytes());
    frame.extend(slot.to_be_bytes());
    frame.extend((USER_PIN.len() as u32).to_be_bytes());
    frame.extend(USER_PIN.as_bytes());
    let args = [
        "token",
        "list",
        slot_arg,
        "--json",
        "--token-lib",
        module_arg,
        "--token-serial",
        serial,
        "--token-pins-stdin",
    ];
    let rows: Vec<String> = serde_json::from_str(&success(crab(&args, &frame))).unwrap();
    assert_eq!(rows, vec![path.clone()]);
    let mut replaced = args;
    replaced[7] = "different-serial";
    let serial_error = crab(&replaced, &frame);
    assert!(!serial_error.status.success());
    assert!(String::from_utf8_lossy(&serial_error.stderr).contains("selected token has changed"));

    use sha2::{Digest, Sha256};
    let volume = crabcrypt::tokens::with_module(
        &module,
        Default::default(),
        |_, _| Ok(Zeroizing::new(USER_PIN.as_bytes().to_vec())),
        || {
            crabcrypt::Volume::open(
                &volume,
                b"",
                &crabcrypt::OpenOptions {
                    keyfiles: vec![PathBuf::from(&path)],
                    pim: 1,
                    prf: Some(crabcrypt::Prf::Sha512),
                    ..Default::default()
                },
            )
        },
    )
    .unwrap();
    let mut fat = vec![0; volume.len() as usize];
    assert_eq!(volume.read_at(0, &mut fat).unwrap(), fat.len());
    assert_eq!(
        format!("{:x}", Sha256::digest(&fat)),
        "a2972bd2dde11bc3c5b6bddc29ac41183d9dd939ee7853f4bc921259d5cf4784"
    );

    let mixed_order: Vec<String> = serde_json::from_str(&success(crab(
        &[
            "--token-expected-serial",
            &format!("{slot}={serial}"),
            "token",
            "--token-lib",
            module_arg,
            "list",
            slot_arg,
            "--json",
            "--token-pin-stdin",
        ],
        &pin,
    )))
    .unwrap();
    assert_eq!(mixed_order, vec![path.clone()]);
    let cancelled = crabcrypt::tokens::with_module(
        &module,
        Default::default(),
        |_, _| Err(std::io::ErrorKind::Interrupted.into()),
        || crabcrypt::tokens::list(slot),
    );
    assert_eq!(
        cancelled.unwrap_err().kind(),
        std::io::ErrorKind::Interrupted
    );

    let wrong = management(&["list", slot_arg], b"wrong-fixture-pin\n");
    assert!(!wrong.status.success());
    assert!(!String::from_utf8_lossy(&wrong.stderr).contains("wrong-fixture-pin"));

    let reference_export = dir.join("reference-export.key");
    let export_input = Zeroizing::new(
        format!("{path}\n{USER_PIN}\n{}\n", reference_export.display()).into_bytes(),
    );
    let upstream = invoke(
        Path::new("veracrypt"),
        &["-t", "--export-token-keyfile", "--token-lib", module_arg],
        &export_input,
    );
    assert_eq!(fs::read(&reference_export).unwrap(), reference_bytes);
    success(upstream);

    // SoftHSM also exposes an uninitialized slot. In VeraCrypt's text picker
    // the default choice is the initialized token, followed by its PIN prompt.
    let select_and_pin = Zeroizing::new(format!("\n{USER_PIN}\n").into_bytes());
    success(invoke(
        Path::new("veracrypt"),
        &[
            "-t",
            "--import-token-keyfiles",
            "--token-lib",
            module_arg,
            "--keyfiles",
            example.to_str().unwrap(),
        ],
        &select_and_pin,
    ));
    let from_veracrypt = format!("token://slot/{slot}/file/example.key");
    let reverse_export = dir.join("from-veracrypt.key");
    success(management(
        &["export", &from_veracrypt, reverse_export.to_str().unwrap()],
        &pin,
    ));
    assert_eq!(fs::read(reverse_export).unwrap(), reference_bytes);
    success(management(&["delete", &from_veracrypt, "--yes"], &pin));

    success(management(&["delete", &path, "--yes"], &pin));
    assert!(success(management(&["list", slot_arg], &pin)).is_empty());
    assert!(
        !management(&["delete", &path, "--yes"], &pin)
            .status
            .success()
    );
    // Model third-party provisioning of two private data objects with the same
    // label. A URI cannot identify which object a destructive command should remove.
    let provider = Pkcs11::new(&module).unwrap();
    provider
        .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
        .unwrap();
    let session = provider.open_rw_session(slot.try_into().unwrap()).unwrap();
    session
        .login(UserType::User, Some(&AuthPin::new(USER_PIN.into())))
        .unwrap();
    for value in [b'1', b'2'] {
        session
            .create_object(&[
                Attribute::Class(ObjectClass::DATA),
                Attribute::Private(true),
                Attribute::Token(true),
                Attribute::Label(b"duplicate".to_vec()),
                Attribute::Value(vec![value]),
            ])
            .unwrap();
    }
    session.close().unwrap();
    provider.finalize().unwrap();
    let duplicate = format!("token://slot/{slot}/file/duplicate");
    let denied = management(&["delete", &duplicate, "--yes"], &pin);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("Several token objects"));
    let labels = success(management(&["list", slot_arg], &pin));
    assert_eq!(
        labels.lines().collect::<Vec<_>>(),
        vec![duplicate.as_str(); 2]
    );

    let token_store = fs::read_dir(&objects)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::rename(&token_store, dir.join("removed-token")).unwrap();
    let slots = success(crab(
        &["token", "slots", "--json", "--token-lib", module_arg],
        b"",
    ));
    assert_eq!(slots.trim(), "[]");
    assert!(!management(&["list", slot_arg], &pin).status.success());
    fs::rename(dir.join("removed-token"), token_store).unwrap();
    check_multiple_pins(&module, slot, &example);
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "attaches a temporary read-only virtual disk; requires CRABCRYPT_TEST_SOFTHSM and signed VeraCrypt 1.26.31 in VERACRYPT"]
fn detached_text_token_mount_and_signed_listing() {
    let Some((module, work, slot)) =
        initialized_token("detached_text_token_mount_and_signed_listing")
    else {
        return;
    };
    let module = module.to_str().unwrap();
    let stable = PathBuf::from(
        env::var_os("VERACRYPT").expect("Set VERACRYPT to the signed 1.26.31 text executable"),
    );
    assert_eq!(
        success(invoke(&stable, &["-t", "--version"], b"")).trim(),
        "VeraCrypt 1.26.31"
    );
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let file = fixtures.join("example.key");
    let source = work.join("detached-token.hc");
    fs::copy(fixtures.join("keyfile.hc"), &source).unwrap();
    let source = source.canonicalize().unwrap();
    let source = source.to_str().unwrap();
    let native = |command: &[&str]| {
        let mut args = vec!["token", "--token-lib", module, "--token-pin-stdin"];
        args.extend_from_slice(command);
        success(crab(&args, format!("{USER_PIN}\n").as_bytes()))
    };
    let slot_arg = slot.to_string();
    let import = |label: &str| {
        native(&[
            "import",
            &slot_arg,
            file.to_str().unwrap(),
            "--name",
            label,
            "--yes",
        ])
    };
    let key = import("signed test key");
    let key = key.trim_end();
    let pin = format!("--token-pin={USER_PIN}");
    let list_args = [
        "-t",
        "--non-interactive",
        "--list-securitytoken-keyfiles",
        "--token-lib",
        module,
        &pin,
    ];

    struct Mounted<'a>(Option<&'a str>);
    impl Drop for Mounted<'_> {
        fn drop(&mut self) {
            if let Some(source) = self.0 {
                let _ = crab(&["-t", "--non-interactive", "--dismount", source], b"");
            }
        }
    }
    let mut mount = Mounted(Some(source));
    success(crab(
        &[
            "-t",
            "--non-interactive",
            "--mount",
            "--filesystem=none",
            "-m",
            "ro",
            "--stdin",
            "--hash=SHA-512",
            "--pim=1",
            "--keyfiles",
            key,
            "--token-lib",
            module,
            &pin,
            source,
        ],
        b"\n",
    ));
    let listed = success(crab(&["-t", "--non-interactive", "--list", source], b""));
    assert!(
        listed.contains(source)
            && listed.contains("/dev/disk")
            && listed.trim_end().ends_with(" -"),
        "{listed}"
    );
    let details = success(crab(&["-t", "--volume-properties", source], b""));
    assert!(details.lines().any(|l| l == "Read-Only: Yes"));
    success(crab(
        &["-t", "--non-interactive", "--dismount", source],
        b"",
    ));
    mount.0 = None;
    let absent = crab(&["-t", "--non-interactive", "--list", source], b"");
    assert!(!absent.status.success());
    assert_eq!(
        String::from_utf8_lossy(&absent.stderr).trim(),
        "Error: No such volume is mounted."
    );

    for (visible, retry, cancel) in [
        (false, false, false),
        (true, true, false),
        (false, false, true),
    ] {
        use std::time::{Duration, Instant};
        let mut mounted = Mounted(Some(source));
        let mut command = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
        command.args([
            "-t",
            "--mount",
            "--verbose",
            "--filesystem=none",
            "-m",
            "ro,headerbak",
            "--hash=SHA-512",
            "--keyfiles",
            key,
            "--token-lib",
            module,
            source,
        ]);
        if visible {
            command.arg("--display-password");
        }
        if retry {
            command.arg("--token-pin=public-incorrect-pin");
        }
        let mut terminal = terminal::Pseudoterminal::open_terminal();
        let child = terminal.spawn_child(command);
        let deadline = Instant::now() + Duration::from_secs(10);
        terminal.await_prompt("Enter password: ", deadline);
        terminal.write_input("\n");
        terminal.await_prompt("Enter PIM: ", deadline);
        terminal.write_input("1\n");
        if retry {
            terminal.await_prompt("Password for security token is incorrect.", deadline);
        }
        terminal.await_prompt(
            &format!("Enter password/PIN for token '{LABEL}': "),
            deadline,
        );
        assert_eq!(terminal.terminal_echo(), visible);
        if cancel {
            terminal.write_input("\x04");
            let status = terminal::Pseudoterminal::await_exit(child, deadline);
            assert_eq!(status.code(), Some(1));
        } else {
            terminal.write_input(&format!("{USER_PIN}\n"));
            terminal.await_prompt("has been mounted.", deadline);
            assert!(terminal::Pseudoterminal::await_exit(child, deadline).success());
            assert_eq!(terminal.contains_output(USER_PIN), visible);
            assert!(
                success(crab(&["-t", "--volume-properties", source], b""))
                    .lines()
                    .any(|line| line == "Read-Only: Yes")
            );
            success(crab(
                &["-t", "--non-interactive", "--dismount", source],
                b"",
            ));
        }
        assert!(terminal.terminal_echo());
        assert!(
            !crab(&["-t", "--non-interactive", "--list", source], b"")
                .status
                .success()
        );
        mounted.0 = None;
    }

    let reference = success(invoke(&stable, &list_args, b""));
    let actual = success(crab(&list_args, b""));
    assert_eq!(reference, format!("{key}\n"));
    assert_eq!(actual, reference);
    native(&["delete", key, "--yes"]);
    // The signed macOS text binary writes single-byte characters and stops
    // at the first character outside that range. Native token URIs carry UTF-8.
    for (label, rendered) in [
        ("café", &b"caf\xe9\n"[..]),
        ("日", b""),
        ("😀", b""),
        ("a🍎z", b"a"),
        ("e\u{301}", b"e"),
    ] {
        let uri = import(label);
        let prefix = format!("token://slot/{slot}/file/");
        for locale in ["C", "en_US.UTF-8"] {
            let reference = Command::new(&stable)
                .args(list_args)
                .env("LC_ALL", locale)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(reference.status.success() && reference.stderr.is_empty());
            assert_eq!(
                reference.stdout,
                [prefix.as_bytes(), rendered].concat(),
                "{label:?} in {locale}"
            );
        }
        assert_eq!(native(&["list", &slot_arg]), uri);
        native(&["delete", uri.trim_end(), "--yes"]);
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires the signed 1.26.31 text executable and a disposable SoftHSM token"]
fn text_token_management_matches_signed_release() {
    let Some((module, work, slot)) =
        initialized_token("text_token_management_matches_signed_release")
    else {
        return;
    };
    let module = module.to_str().unwrap();
    let stable = PathBuf::from(env::var_os("VERACRYPT").unwrap());
    let file = work.join("source.key");
    fs::write(&file, b"public demo key").unwrap();
    let uri = format!("token://slot/{slot}/file/source.key");
    let empty = work.join("empty.key");
    fs::write(&empty, b"").unwrap();
    let extra = work.join("extra,key");
    fs::write(&extra, b"second public token input").unwrap();
    let target = work.join("export");
    let supplied = format!("--token-pin={USER_PIN}");
    assert_eq!(
        success(invoke(&stable, &["-t", "--version"], b"")).trim(),
        "VeraCrypt 1.26.31"
    );
    let suite = |program: &Path| {
        let mut events = Vec::new();
        let mut action =
            |case: &'static str, verb: &str, options: &[&str], input: &str, ok: bool| {
                let mut args = vec!["-t", verb, "--token-lib", module];
                args.extend_from_slice(options);
                let output = invoke(program, &args, input.as_bytes());
                assert_eq!(
                    output.status.success(),
                    ok,
                    "{} {case}: {}",
                    program.display(),
                    String::from_utf8_lossy(&output.stderr)
                );
                for stream in [&output.stdout, &output.stderr] {
                    assert!(
                        !stream
                            .windows(USER_PIN.len())
                            .any(|part| part == USER_PIN.as_bytes())
                    );
                }
                events.push((case, output.status.code(), output.stdout, output.stderr));
            };

        let get = "--export-token-keyfile";
        let put = "--import-token-keyfiles";
        let delete = "--delete-token-keyfiles";
        let unattended = ["--non-interactive", &supplied];
        let fixed = [
            "--non-interactive",
            &supplied,
            "--keyfiles",
            file.to_str().unwrap(),
        ];
        action("import cancel", put, &[], "\n\n", false);
        action("missing input", put, &["--non-interactive"], "\n", false);
        action(
            "missing source",
            put,
            &[
                "--non-interactive",
                &supplied,
                "--keyfiles",
                work.join("missing-file").to_str().unwrap(),
            ],
            "\n",
            false,
        );
        action(
            "empty source",
            put,
            &[
                "--non-interactive",
                &supplied,
                "--keyfiles",
                empty.to_str().unwrap(),
            ],
            "\n",
            false,
        );
        action(
            "import prompted",
            put,
            &[],
            &format!("bad\n\n{}\n\n{USER_PIN}\n", file.display()),
            true,
        );
        action("duplicate", put, &fixed, &format!("{slot}\n\n"), false);
        action(
            "list corrects PIN",
            "--list-securitytoken-keyfiles",
            &[],
            &format!("wrong\n{USER_PIN}\n"),
            true,
        );
        for visible in [false, true] {
            let mut list = Command::new(program);
            list.args(["-t", "--list-securitytoken-keyfiles", "--token-lib", module]);
            terminal::Pseudoterminal::check_token_pin(list, visible, &uri);
        }
        let volume = work.join("pin-visibility.hc");
        let mut create = Command::new(program);
        create
            .args([
                "-t",
                "--create",
                "--volume-type=normal",
                "--size=1048576",
                "--encryption=AES",
                "--filesystem=none",
                "--pim=485",
                "--hash=SHA-512",
                "--random-source=/dev/urandom",
                "--password=",
                "--keyfiles",
                &uri,
                "--token-lib",
                module,
                "--token-pin=public-incorrect-pin",
            ])
            .arg(&volume);
        terminal::Pseudoterminal::check_token_pin(
            create,
            true,
            "volume has been successfully created",
        );
        assert_eq!(fs::metadata(&volume).unwrap().len(), 1048576);
        crabcrypt::tokens::with_module(
            Path::new(module),
            Default::default(),
            |_, _| Ok(Zeroizing::new(USER_PIN.as_bytes().to_vec())),
            || {
                for backup in [false, true] {
                    let options = crabcrypt::OpenOptions {
                        backup,
                        pim: 485,
                        prf: Some(crabcrypt::Prf::Sha512),
                        keyfiles: vec![PathBuf::from(&uri)],
                        ..Default::default()
                    };
                    assert_eq!(
                        crabcrypt::Volume::open(&volume, b"", &options)?.len(),
                        768 * 1024
                    );
                }
                Ok(())
            },
        )
        .unwrap();
        fs::remove_file(volume).unwrap();
        action(
            "skip token when PIN cancelled",
            "--list-securitytoken-keyfiles",
            &[],
            "",
            false,
        );
        action("cancel URI", get, &unattended, "\n", false);
        action("invalid URI", get, &unattended, "ordinary-file\n", false);
        action(
            "unknown slot",
            get,
            &unattended,
            "token://slot/4294967294/file/missing-key\n",
            false,
        );
        action(
            "missing object",
            get,
            &unattended,
            &format!("token://slot/{slot}/file/missing-key\n"),
            false,
        );
        action(
            "missing PIN",
            get,
            &["--non-interactive"],
            &format!("{uri}\n"),
            false,
        );
        action(
            "wrong PIN without prompt",
            get,
            &["--non-interactive", "--token-pin=incorrect"],
            &format!("{uri}\n"),
            false,
        );
        action("cancel PIN", get, &[], &format!("{uri}\n"), false);
        action(
            "wrong PIN then login",
            get,
            &[],
            &format!("{uri}\nwrong\n{USER_PIN}\n{}\n", target.display()),
            true,
        );
        assert_eq!(fs::read(&target).unwrap(), b"public demo key");
        action(
            "cancel destination",
            get,
            &unattended,
            &format!("{uri}\n\n"),
            false,
        );
        fs::write(&target, b"old exported contents are longer").unwrap();
        action(
            "overwrite export",
            get,
            &unattended,
            &format!("{uri}\n{}\n", target.display()),
            true,
        );
        assert_eq!(fs::read(&target).unwrap(), b"public demo key");
        fs::remove_file(&target).unwrap();
        action("delete cancel", delete, &["--non-interactive"], "\n", false);
        action(
            "delete by explicit prompt",
            delete,
            &["--non-interactive", &supplied, "--keyfiles", "ignored"],
            &format!("{uri}\n\n"),
            true,
        );
        action(
            "deleted object",
            get,
            &unattended,
            &format!("{uri}\n"),
            false,
        );
        action("import by argument", put, &fixed, "\n", true);
        action(
            "delete prompted",
            delete,
            &[],
            &format!("{uri}\n\n{USER_PIN}\n"),
            true,
        );
        let both = format!(
            "{},{}",
            file.display(),
            extra.to_string_lossy().replace(',', ",,")
        );
        action(
            "batch import",
            put,
            &["--non-interactive", &supplied, "--keyfiles", &both],
            "\n",
            true,
        );
        action(
            "batch delete",
            delete,
            &unattended,
            &format!("{uri}\ntoken://slot/{slot}/file/extra,key\n\n"),
            true,
        );
        action(
            "missing after batch",
            get,
            &unattended,
            &format!("token://slot/{slot}/file/extra,key\n"),
            false,
        );
        action(
            "empty listing",
            "--list-securitytoken-keyfiles",
            &unattended,
            "",
            false,
        );
        events
    };
    let expected = suite(&stable);
    let actual = suite(Path::new(env!("CARGO_BIN_EXE_crabcrypt")));
    for ((case, code, stdout, stderr), (_, oracle_code, oracle_stdout, oracle_stderr)) in
        actual.into_iter().zip(expected)
    {
        assert_eq!(code, oracle_code, "{case}");
        assert_eq!(
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(oracle_stdout).unwrap(),
            "{case} stdout"
        );
        let stderr = String::from_utf8(stderr).unwrap();
        let oracle_stderr = String::from_utf8(oracle_stderr).unwrap();
        if case == "missing source" {
            // The signed C++ binary additionally reports its own source location.
            let (message, location) = oracle_stderr
                .rsplit_once("\nVeraCrypt::File::Open:")
                .unwrap();
            assert!(location.trim_end().parse::<u32>().is_ok());
            assert_eq!(stderr, message, "{case} stderr");
        } else {
            assert_eq!(stderr, oracle_stderr, "{case} stderr");
        }
    }
}
