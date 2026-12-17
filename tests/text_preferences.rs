#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const CRAB: &str = env!("CARGO_BIN_EXE_crabcrypt");
const CONFIG: &str = "Configuration.xml";
const KEYS: &str = "Default Keyfiles.xml";
const MISSING_PROVIDER: &str = "/nonexistent/crabcrypt-pref-test-pkcs11.so";

struct Profile(tempfile::TempDir);

impl Profile {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for dir in ["config", "tokens"] {
            fs::create_dir(root.path().join(dir)).unwrap();
        }
        fs::write(
            root.path().join("softhsm.conf"),
            format!(
                "directories.tokendir = {}\n",
                root.path().join("tokens").display()
            ),
        )
        .unwrap();
        Self(root)
    }

    fn dir(&self) -> PathBuf {
        self.0.path().join("config/VeraCrypt")
    }

    fn invoke(&self, program: &Path, args: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new(program)
            .arg("-t")
            .args(args)
            .env("XDG_CONFIG_HOME", self.0.path().join("config"))
            .env("HOME", self.0.path())
            .env("CFFIXED_USER_HOME", self.0.path())
            .env("SOFTHSM2_CONF", self.0.path().join("softhsm.conf"))
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn seed(&self) {
        fs::create_dir_all(self.dir()).unwrap();
        fs::write(self.dir().join(CONFIG), r#"<?xml version="1.0" encoding="utf-8"?>
<VeraCrypt><configuration>
<config key="LastSelectedSlotNumber">4294967296</config><config key="MaxVolumeIdleTime">0030</config>
<config key="CachePasswords">1</config><config key="NoHardwareCrypto">1</config>
<config key="DefaultPRF">Argon2id</config><config key="MountVolumesReadOnly">1</config>
<config key="Language">system</config><config key="FilesystemOptions">noexec,nodev</config>
<config key="BackgroundTaskEnabled">0</config><config key="WipeCacheOnClose">1</config>
<config key="FutureName">first</config><config key="FutureName">ü &amp;amp; &amp; &quot; &apos; &#10;</config>
<config key="FutureEmpty"></config></configuration></VeraCrypt>"#).unwrap();
        fs::write(
            self.dir().join(KEYS),
            r#"<VeraCrypt><defaultkeyfiles>
<keyfile>one &amp; x</keyfile><keyfile>relative ' " ü</keyfile><keyfile>one &amp; x</keyfile>
</defaultkeyfiles></VeraCrypt>"#,
        )
        .unwrap();
        fs::write(
            self.dir().join("Favorite Volumes.xml"),
            "untouched favorite marker",
        )
        .unwrap();
    }

    fn saved(&self) -> [Option<Vec<u8>>; 2] {
        [CONFIG, KEYS].map(|name| match fs::read(self.dir().join(name)) {
            Ok(data) => Some(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            other => panic!("{other:?}"),
        })
    }
}

#[test]
fn save_resets_defaults_or_preserves_loaded_profile_and_keyfile_list() {
    let profile = Profile::new();
    let crab = Path::new(CRAB);
    let result = profile.invoke(crab, &["--save-preferences"], b"");
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(result.stdout.is_empty() && result.stderr.is_empty());
    let baseline = profile.saved();
    assert!(baseline[1].is_none());
    assert_eq!(
        fs::metadata(profile.dir()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(profile.dir().join(CONFIG))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    profile.seed();
    let result = profile.invoke(
        crab,
        &[
            "--load-preferences",
            "--save-preferences",
            "--explore",
            "--keyfiles=ignored",
            "--hash=sha512",
            "--password=synthetic-do-not-save",
            "--token-pin=synthetic-pin-never-saved",
            "-m",
            "ro,ts",
        ],
        b"",
    );
    assert!(result.status.success(), "{:?}", result.stderr);
    let xml = fs::read_to_string(profile.dir().join(CONFIG)).unwrap();
    for field in [
        r#""NoHardwareCrypto">1"#,
        r#""DefaultPRF">Argon2"#,
        r#""CachePasswords">1"#,
        r#""LastSelectedSlotNumber">4294967296"#,
        r#""OpenExplorerWindowAfterMount">1"#,
        r#""FilesystemOptions">noexec,nodev"#,
        r#""FutureName">ü &amp;amp; &amp; &quot; &amp;apos; &amp;#10;"#,
    ] {
        assert!(xml.contains(field), "{field}");
    }
    for absent in [
        "synthetic-do-not-save",
        "synthetic-pin-never-saved",
        "ignored",
        "FutureEmpty",
    ] {
        assert!(!xml.contains(absent));
    }
    let paths = fs::read_to_string(profile.dir().join(KEYS)).unwrap();
    assert_eq!(paths.matches("one &amp; x").count(), 2);
    assert!(paths.contains("relative ' &quot; ü"));
    let before = profile.saved();
    let invalid = [["-m", "unknown"], ["--filesystem", "unknown"]].into_iter();
    #[cfg(target_os = "macos")]
    let invalid = invalid.chain([["-m", ",ro"], ["-m", "ro,,headerbak"]]);
    for args in invalid {
        let result = profile.invoke(crab, &["--save-preferences", args[0], args[1]], b"");
        assert!(!result.status.success());
        assert_eq!(profile.saved(), before);
    }
    let result = profile.invoke(crab, &["--save-preferences", "--keyfiles=ignored"], b"");
    assert!(result.status.success());
    assert_eq!(profile.saved(), baseline);
    assert_eq!(
        fs::read_to_string(profile.dir().join("Favorite Volumes.xml")).unwrap(),
        "untouched favorite marker"
    );
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires the signed VeraCrypt 1.26.31 CLI on PATH"]
fn signed_save_produces_identical_configuration_and_default_keyfiles() {
    let crab = Profile::new();
    let reference = Profile::new();
    let reference_bin = Path::new("veracrypt");
    let version = reference.invoke(reference_bin, &["--version"], b"");
    assert_eq!(version.stdout, b"VeraCrypt 1.26.31\n");
    let compare = |args: &[&str], input: &[u8], success: bool| {
        let left = crab.invoke(Path::new(CRAB), args, input);
        let right = reference.invoke(reference_bin, args, input);
        assert_eq!(
            right.status.success(),
            success,
            "signed release {args:?}: {}",
            String::from_utf8_lossy(&right.stderr)
        );
        assert_eq!(
            left.status.success(),
            success,
            "CrabCrypt {args:?}: {}",
            String::from_utf8_lossy(&left.stderr)
        );
        assert_eq!(left.stdout, right.stdout);
        assert_eq!(left.stderr.is_empty(), right.stderr.is_empty());
        assert_eq!(crab.saved(), reference.saved(), "{args:?}");
    };
    compare(&["--save-preferences"], b"", true);
    crab.seed();
    reference.seed();
    let original = crab.saved();
    for invalid in [
        "--mount-options=bad",
        "--mount-options=,ro",
        "--mount-options=ro,,headerbak",
        "--filesystem=bad",
        "--volume-type=typo",
    ] {
        compare(&["--save-preferences", invalid], b"", false);
        assert_eq!(crab.saved(), original);
    }
    for valid in ["--mount-options=", "--mount-options=ro,"] {
        compare(
            &["--load-preferences", "--save-preferences", valid],
            b"",
            true,
        );
    }
    compare(
        &[
            "--save-preferences",
            "--mount-options=system",
            "--pim=65536",
        ],
        b"",
        false,
    );
    let long = "x".repeat(65);
    for option in ["--token-pin", "--password", "--protection-password"] {
        compare(
            &[
                "--save-preferences",
                "--legacy-password-maxlength",
                option,
                &long,
            ],
            b"",
            false,
        );
    }
    compare(
        &[
            "--load-preferences",
            "--save-preferences",
            "--explore",
            "--keyfiles=ignored",
            "--hash=sha512",
            "-m",
            "ro,ts",
            "--token-pin=synthetic-save-pin",
        ],
        b"",
        true,
    );
    compare(
        &["--save-preferences", "--non-interactive", "--stdin"],
        b"unpersisted\n",
        true,
    );
    compare(
        &[
            "--save-preferences",
            "--allow-screencapture",
            "--background-task",
            "--force",
            "--no-size-check",
            "--random-source=/dev/null",
        ],
        b"",
        true,
    );
    for (input, success) in [
        (vec![], true),
        (vec![0xff], true),
        (vec![b'x'; 129], false),
        (vec![b'x'; 769], true),
    ] {
        compare(
            &["--non-interactive", "--stdin", "--save-preferences"],
            &input,
            success,
        );
    }
    compare(&["--save-preferences", "--cache"], b"", false);
    compare(&["--save-preferences", "--no-hardware-crypto"], b"", false);
    compare(
        &[
            "--save-preferences",
            "--token-lib",
            MISSING_PROVIDER,
            "--non-interactive",
        ],
        b"",
        false,
    );
    compare(
        &["--save-preferences", "--token-lib", MISSING_PROVIDER],
        b"",
        true,
    );
    if let Ok(provider) = std::env::var("CRABCRYPT_TEST_SOFTHSM") {
        compare(
            &[
                "--load-preferences",
                "--save-preferences",
                "--non-interactive",
                "--token-lib",
                &provider,
            ],
            b"",
            true,
        );
    }
}
