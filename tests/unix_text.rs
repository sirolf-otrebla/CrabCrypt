use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const CRAB: &str = env!("CARGO_BIN_EXE_crabcrypt");

#[cfg(target_os = "macos")]
#[allow(dead_code)]
mod support;

fn invoke(exe: &Path, args: &[&str], paths: &[&Path], input: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(exe);
    #[cfg(target_os = "macos")]
    cmd.env("LC_ALL", "en_US.UTF-8");
    if exe != Path::new(CRAB) && args.contains(&"--mount") && paths.len() == 2 {
        cmd.env("CRABCRYPT_INTEROP_MOUNT", paths[1]);
    }
    cmd.args(args)
        .args(paths)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn text_keyfiles_and_native_subcommands_share_the_generator() {
    let temp = tempfile::tempdir().unwrap();
    let key = temp.path().join("disposable.key");
    let message = success(invoke(
        CRAB.as_ref(),
        &["--text", "--non-interactive", "--create-keyfile"],
        &[&key],
        None,
    ));
    assert_eq!(message, "Keyfiles have been successfully created.\n");
    assert_eq!(fs::metadata(&key).unwrap().len(), 128);
    let error = invoke(CRAB.as_ref(), &["create-keyfile"], &[&key], None);
    assert!(!error.status.success());
    assert_eq!(fs::metadata(&key).unwrap().len(), 128);
    let alias = temp.path().join("native.key");
    success(invoke(
        CRAB.as_ref(),
        &[
            "--create-keyfile",
            "--entropy-stdin",
            "--pool-hash=sha256",
            "--size=64",
        ],
        &[&alias],
        Some(&[42; 320]),
    ));
    assert_eq!(fs::metadata(alias).unwrap().len(), 64);
    let prompted = temp.path().join("prompted keyfile");
    let command = ["-t", "--create-keyfile", "--non-interactive"];
    let answer = format!("{}\n", prompted.display());
    let output = invoke(CRAB.as_ref(), &command, &[], Some(answer.as_bytes()));
    assert!(output.stderr.is_empty());
    assert_eq!(success(output), format!("Enter filename: {message}"));
    assert_eq!(fs::metadata(prompted).unwrap().len(), 128);
    for (input, status) in [(&b"\n"[..], 0), (&b""[..], 1)] {
        let output = invoke(CRAB.as_ref(), &command, &[], Some(input));
        assert_eq!(output.status.code(), Some(status));
        assert_eq!(output.stdout, b"Enter filename: ");
        assert!(output.stderr.is_empty());
    }

    let absent = temp.path().join("unreadable-source");
    let destination = temp.path().join("new keyfile");
    let output = invoke(
        CRAB.as_ref(),
        &[
            "-t",
            "--create-keyfile",
            "--non-interactive",
            "--random-source",
        ],
        &[&absent, &destination],
        None,
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("\n{}\n", absent.display())));
    assert!(!destination.exists());
}

#[test]
fn invalid_text_arguments_fail_before_any_action_without_echoing_passwords() {
    let temp = tempfile::tempdir().unwrap();
    let destination = temp.path().join("unused");
    for (flags, diagnostic) in [
        (&["-t", "--create", "--create-keyfile"][..], None),
        (
            &["-t", "--mount", "--stdin"],
            Some("Error: --stdin is supported only in non-interactive mode\n"),
        ),
        (&["-t", "--list", "--password=sentinel-password"], None),
        (
            &["-t", "--create", "--new-password=sentinel-password"],
            None,
        ),
        (
            &[
                "-t",
                "--mount",
                "--non-interactive",
                "--stdin",
                "--password=sentinel-password",
            ],
            Some("Error: --password cannot be used with --stdin\n"),
        ),
        (&["-t", "--create", "--size=9223372036854775808TiB"], None),
        (&["-t", "--unmount", "--mount-options=ro"], None),
    ] {
        let output = invoke(CRAB.as_ref(), flags, &[&destination], None);
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.starts_with("Error: "), "{error}");
        assert!(!error.contains("sentinel-password"));
        assert!(!destination.exists());
        if cfg!(target_os = "macos")
            && let Some(diagnostic) = diagnostic
        {
            assert!(output.stdout.is_empty());
            assert_eq!(error, diagnostic);
        }
    }
}

#[test]
fn invalid_text_token_pin_options_keep_both_output_streams_private() {
    let long_pin = "文".repeat(22);
    let oversized = "文".repeat(43);
    for (extra, pin) in [
        (vec!["--legacy-password-maxlength"], long_pin.as_str()),
        (vec![], oversized.as_str()),
        (vec!["--token-pin-stdin"], "caller-pin"),
        (vec!["--token-pins-stdin"], "caller-pin"),
    ] {
        let mut flags = vec![
            "-t",
            "--non-interactive",
            "--list-securitytoken-keyfiles",
            "--token-lib=/private/nonexistent",
            "--token-pin",
            pin,
        ];
        flags.extend(extra);
        let output = invoke(CRAB.as_ref(), &flags, &[], None);
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(!error.contains(pin));
        assert!(output.stdout.is_empty());
        assert!(error.contains("--token-pin") || error.contains("token PIN"));
    }
}

#[test]
#[cfg(target_os = "macos")]
#[ignore = "queries the live per-user mount registry on macOS"]
fn missing_volume_selection_matches_veracrypt() {
    let temp = tempfile::tempdir().unwrap();
    for command in ["-l", "--volume-properties", "-d", "-u", "--unmount"] {
        let output = invoke(
            CRAB.as_ref(),
            &["-t", command],
            &[&temp.path().join("missing")],
            None,
        );
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stderr, b"Error: No such volume is mounted.\n");
        assert!(output.stdout.is_empty());
    }
}

#[cfg(target_os = "macos")]
struct Mount<'a> {
    tool: &'a Path,
    source: &'a Path,
    mountpoint: &'a Path,
    mounted: bool,
}

#[cfg(target_os = "macos")]
impl<'a> Mount<'a> {
    fn start(
        tool: &'a Path,
        source: &'a Path,
        mountpoint: &'a Path,
        options: &[&str],
        password: &[u8],
    ) -> Self {
        let mut args = vec![
            "-t",
            "--non-interactive",
            "--mount",
            "--stdin",
            "--hash=SHA-512",
            "--protect-hidden=no",
        ];
        args.extend_from_slice(options);
        let mounted = invoke(tool, &args, &[source, mountpoint], Some(password));
        assert!(
            mounted.status.success(),
            "{} mount {options:?}: {}",
            tool.display(),
            String::from_utf8_lossy(&mounted.stderr)
        );
        let mounted = Self {
            tool,
            source,
            mountpoint,
            mounted: true,
        };
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            fs::metadata(mountpoint).unwrap().dev(),
            fs::metadata(mountpoint.parent().unwrap()).unwrap().dev()
        );
        mounted
    }
    fn eject(&mut self) -> String {
        self.eject_selected_volume(None, self.source)
    }

    fn eject_selected_volume(&mut self, slot: Option<&str>, path: &Path) -> String {
        let mut flags = vec!["-t", "--non-interactive", "-v", "--unmount"];
        if let Some(slot) = slot {
            flags.extend(["--slot", slot]);
        }
        let output = invoke(self.tool, &flags, &[path], None);
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let message = success(output);
        self.mounted = false;
        if self.tool != Path::new(CRAB) {
            let cleanup = Command::new("python3")
                .arg("tests/cleanup_veracrypt_fixture.py")
                .arg(self.source)
                .arg(self.mountpoint)
                .status()
                .unwrap();
            assert!(cleanup.success());
        }
        message
    }
}

#[cfg(target_os = "macos")]
impl Drop for Mount<'_> {
    fn drop(&mut self) {
        if self.mounted {
            let _ = invoke(
                self.tool,
                &["-t", "--non-interactive", "--unmount"],
                &[self.source],
                None,
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "mounts disposable fixture copies on macOS with the VeraCrypt 1.26.31 text binary set in VERACRYPT"]
fn stable_text_mount_list_properties_and_write_roundtrip() {
    let _reference = support::veracrypt_mount_lock();
    let oracle: PathBuf = std::env::var_os("VERACRYPT")
        .unwrap_or_else(|| "veracrypt".into())
        .into();
    let version = success(invoke(&oracle, &["-t", "--version"], &[], None));
    assert_eq!(version.trim(), "VeraCrypt 1.26.31");
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("text test's disk.hc");
    let point = temp.path().join("mounted");
    let other_source = temp.path().join("other test disk.hc");
    let other_point = temp.path().join("other-mount");
    fs::copy("tests/fixtures/test.sha512.hc", &source).unwrap();
    fs::copy(&source, &other_source).unwrap();
    fs::create_dir(&point).unwrap();
    fs::create_dir(&other_point).unwrap();
    let point = point.canonicalize().unwrap();
    let source = source.canonicalize().unwrap();
    let other_point = other_point.canonicalize().unwrap();
    let other_source = other_source.canonicalize().unwrap();
    let mount_overrides = [
        "--hash",
        "-x",
        "--hash=sha512",
        "--pim",
        "-1",
        "--pim=0",
        "--keyfiles=missing",
        "-k",
        "",
        "-m",
        "ro,ts",
        "--mount-options=ro",
        "--protect-hidden=bad",
        "--protect-hidden=no",
        "--filesystem=none",
        "--filesystem=fat",
    ];
    let mut reference = Mount::start(
        &oracle,
        &source,
        &point,
        &mount_overrides,
        b"test\nignored second line",
    );
    let mut reference_other = Mount::start(
        &oracle,
        &other_source,
        &other_point,
        &["-m", "ro"],
        b"test\n",
    );
    let properties = |exe: &Path| {
        success(invoke(
            exe,
            &["-t", "--volume-properties"],
            &[&source],
            None,
        ))
    };
    let lines = |s: String| {
        s.lines()
            .filter(|l| {
                ![
                    "Slot:",
                    "Virtual Device:",
                    "Data Read since Mount:",
                    "Data Written since Mount:",
                ]
                .iter()
                .any(|k| l.starts_with(k))
            })
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let expected = lines(properties(&oracle));
    let reference_list = success(invoke(&oracle, &["-t", "--list", "-l"], &[&source], None));
    let reference_slot = reference_list.split_once(':').unwrap().0;
    assert_eq!(
        success(invoke(
            &oracle,
            &["-t", "-l", "--slot", "-1", "--slot", reference_slot],
            &[&other_source],
            None
        )),
        reference_list
    );
    assert_eq!(
        lines(success(invoke(
            &oracle,
            &["-t", "--volume-properties", "--slot", reference_slot],
            &[&other_source],
            None,
        ))),
        expected
    );
    let verbose_eject = reference.eject_selected_volume(Some(reference_slot), &other_source);
    assert_eq!(fs::read(other_point.join("dummy.txt")).unwrap(), b"Dummy");
    reference_other.eject();
    let mut read = Mount::start(
        CRAB.as_ref(),
        &source,
        &point,
        &mount_overrides,
        b"test\nignored second line",
    );
    let mut read_other = Mount::start(
        CRAB.as_ref(),
        &other_source,
        &other_point,
        &["-m", "ro"],
        b"test\n",
    );
    assert_eq!(lines(properties(CRAB.as_ref())), expected);
    let list = success(invoke(
        CRAB.as_ref(),
        &["-t", "--list", "-l"],
        &[&source],
        None,
    ));
    let slot = list.split_once(':').unwrap().0;
    let by_slot = success(invoke(
        CRAB.as_ref(),
        &["-t", "-l", "--slot", "-1", "--slot", slot],
        &[&other_source],
        None,
    ));
    assert_eq!(by_slot, list);
    assert_eq!(
        lines(success(invoke(
            CRAB.as_ref(),
            &["-t", "--volume-properties", "--slot", slot],
            &[&other_source],
            None,
        ))),
        expected
    );
    assert!(list.contains("text test''s disk.hc'"));
    assert!(list.contains(&point.display().to_string()));
    assert_eq!(fs::read(point.join("dummy.txt")).unwrap(), b"Dummy");
    assert!(fs::write(point.join("must-not-write"), b"x").is_err());
    let duplicate = invoke(
        CRAB.as_ref(),
        &[
            "-t",
            "--non-interactive",
            "--stdin",
            "--filesystem=none",
            "-m",
            "ro",
            "-k",
            "",
        ],
        &[&source],
        Some(b"test\n"),
    );
    assert_eq!(duplicate.status.code(), Some(1));
    assert_eq!(
        duplicate.stderr,
        b"Error: The volume you are trying to mount is already mounted.\n"
    );
    assert_eq!(
        read.eject_selected_volume(Some(slot), &other_source),
        verbose_eject
    );
    assert_eq!(fs::read(other_point.join("dummy.txt")).unwrap(), b"Dummy");
    read_other.eject();
    for filesystem in ["FAT", "exFAT", "HFS", "HFS+", "MacOsExt", "APFS", "Btrfs"] {
        for tool in [&oracle, Path::new(CRAB)] {
            let mut mounted = Mount::start(
                tool,
                &source,
                &point,
                &["-m", "ro", "--keyfiles=", "--filesystem", filesystem],
                b"test\n",
            );
            assert_eq!(
                fs::read(point.join("dummy.txt")).unwrap(),
                b"Dummy",
                "{filesystem}"
            );
            assert_eq!(mounted.eject(), verbose_eject);
        }
    }
    let ignored = temp.path().join("unused-mount");
    let folder_answer = format!("{}\n", point.display());
    for tool in [&oracle, Path::new(CRAB)] {
        let mut interactive = Command::new(tool)
            .env("LC_ALL", "en_US.UTF-8")
            .env("CRABCRYPT_INTEROP_MOUNT", &point)
            .args([
                "-t",
                "--mount",
                "--hash=sha512",
                "--protect-hidden=no",
                "-m",
                "ro",
                "--keyfiles=",
                "--pim=0",
                "--password=test",
                "--filesystem=apfs",
            ])
            .arg(&source)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        interactive
            .stdin
            .take()
            .unwrap()
            .write_all(folder_answer.as_bytes())
            .unwrap();
        let output = success(interactive.wait_with_output().unwrap());
        let mut mounted = Mount {
            tool,
            source: &source,
            mountpoint: &point,
            mounted: true,
        };
        assert!(
            output.contains("Enter mount directory [default]: "),
            "{output}"
        );
        assert_eq!(fs::read(point.join("dummy.txt")).unwrap(), b"Dummy");
        assert_eq!(mounted.eject(), verbose_eject);
        success(invoke(
            tool,
            &[
                "-t",
                "--non-interactive",
                "--mount",
                "--stdin",
                "--hash=sha512",
                "--protect-hidden=no",
                "-m",
                "ro",
                "--keyfiles=",
                "--filesystem=none",
            ],
            &[&source, &ignored],
            Some(b"test\n"),
        ));
        let mut mounted = Mount {
            tool,
            source: &source,
            mountpoint: &ignored,
            mounted: true,
        };
        let fields = properties(tool);
        assert!(
            fields.lines().any(|line| line == "Mount Directory: "),
            "{fields}"
        );
        assert!(
            fields
                .lines()
                .any(|line| line.starts_with("Virtual Device: /dev/disk")),
            "{fields}"
        );
        assert!(!ignored.exists());
        assert_eq!(mounted.eject(), verbose_eject);
    }
    let marker = "compat.txt";
    let advisory_lock = fs::File::open(&source).unwrap();
    advisory_lock.try_lock().unwrap();
    let normal = invoke(
        CRAB.as_ref(),
        &[
            "-t",
            "--non-interactive",
            "--mount",
            "--stdin",
            "--filesystem=none",
            "-k",
            "",
        ],
        &[&source],
        Some(b"test\n"),
    );
    assert_eq!(normal.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&normal.stderr).contains("the volume is in use"));
    let mut write = Mount::start(CRAB.as_ref(), &source, &point, &["-f", "-k", ""], b"test");
    drop(advisory_lock);
    fs::write(point.join(marker), b"written in CrabCrypt").unwrap();
    let held = fs::File::options()
        .write(true)
        .open(point.join(marker))
        .unwrap();
    held.sync_all().unwrap();
    let busy = invoke(CRAB.as_ref(), &["-t", "-u"], &[&source], None);
    assert!(!busy.status.success());
    success(invoke(CRAB.as_ref(), &["-t", "-d", "-f"], &[&source], None));
    write.mounted = false;
    drop(held);
    success(invoke(
        CRAB.as_ref(),
        &[
            "-t",
            "-C",
            "--non-interactive",
            "--stdin",
            "--hash=SHA-512",
            "--new-hash=HMAC-SHA-512",
            "--new-password=disposable replacement credentials",
            "--new-keyfiles=",
            "--new-pim=2",
            "--random-source=/dev/urandom",
        ],
        &[&source],
        Some(b"test\n"),
    ));
    let mut check = Mount::start(
        &oracle,
        &source,
        &point,
        &["-m", "ro", "--keyfiles=", "--pim=2"],
        b"disposable replacement credentials",
    );
    assert_eq!(
        fs::read(point.join(marker)).unwrap(),
        b"written in CrabCrypt"
    );
    check.eject();
}

#[cfg(target_os = "macos")]
#[test]
fn text_create_accepts_reference_size_hash_quick_and_escaped_keyfile_syntax() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("created.hc");
    let key = temp.path().join("with,comma,");
    let joined = temp.path().join("joined");
    fs::write(&key, b"disposable keyfile material").unwrap();
    fs::write(&joined, b"second disposable keyfile").unwrap();
    let keyfiles = format!(
        "--keyfiles={},{},ined",
        key.to_str().unwrap().replace(',', ",,"),
        temp.path().join("jo").to_str().unwrap().replace(',', ",,")
    );
    let flags = [
        "-t",
        "-c",
        "--non-interactive",
        "--stdin",
        "--size=640KiB",
        "--filesystem=none",
        "--volume-type=normal",
        "--quick",
        "--hash=HMAC-SHA-256",
        "--encryption=Serpent-Twofish-AES",
        "--pim=1",
        &keyfiles,
    ];
    let quick = invoke(CRAB.as_ref(), &flags, &[&image], Some(b"\nunused"));
    let warning = String::from_utf8_lossy(&quick.stderr);
    assert_eq!(
        warning.matches("Warning: Quick Format is enabled.").count(),
        1
    );
    assert!(warning.contains("hidden volume"));
    assert!(warning.contains("runs out of space"));
    assert_eq!(warning.lines().count(), 1);
    let assert_created = |stdout: &str| {
        assert!(stdout.starts_with("\n\rDone:   0.000%  Speed:            Left:"));
        let (_, final_progress) = stdout.rsplit_once("\rDone: 100.000%  Speed: ").unwrap();
        assert!(final_progress.ends_with(
            "  Left: 0 s         \n\nThe VeraCrypt volume has been successfully created.\n"
        ));
    };
    assert_created(&success(quick));
    let options = crabcrypt::OpenOptions {
        pim: 1,
        prf: Some(crabcrypt::Prf::Sha256),
        keyfiles: vec![key, joined],
        backup: true,
    };
    let volume = crabcrypt::Volume::open(&image, b"", &options).unwrap();
    assert_eq!(volume.len(), 640 * 1024 - 256 * 1024);
    assert_eq!(volume.cipher(), "Serpent-Twofish-AES");
    let before = fs::read(&image).unwrap();
    let overwrite = invoke(CRAB.as_ref(), &flags, &[&image], Some(b"\n"));
    assert!(!overwrite.status.success());
    assert_eq!(fs::read(image).unwrap(), before);

    let entropy_path = temp.path().join("entropy source");
    fs::write(&entropy_path, b"disposable entropy bytes").unwrap();
    let entropy_option = format!("--random-source={}", entropy_path.display());
    let mut full_flags: Vec<_> = flags
        .into_iter()
        .filter(|flag| *flag != "--quick")
        .collect();
    full_flags.push(&entropy_option);
    let full_image = temp.path().join("full.hc");
    let literal = "Disposable password Cafe\u{301} 🦀 ";
    let input = format!("{literal}\n");
    let full = invoke(
        CRAB.as_ref(),
        &full_flags,
        &[&full_image],
        Some(input.as_bytes()),
    );
    assert!(full.stderr.is_empty(), "{:?}", full.stderr);
    assert_created(&success(full));
    assert!(crabcrypt::Volume::open(&full_image, literal.as_bytes(), &options).is_ok());
    assert!(
        crabcrypt::Volume::open(
            &full_image,
            "Disposable password Café 🦀 ".as_bytes(),
            &options
        )
        .is_err()
    );
    let original = fs::read(&full_image).unwrap();
    fs::remove_file(&entropy_path).unwrap();
    full_flags.push("--force");
    let assert_bad_entropy = |reason| {
        let output = invoke(
            CRAB.as_ref(),
            &full_flags,
            &[&full_image],
            Some(input.as_bytes()),
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("Error: {reason}:\n{}\n", entropy_path.display())
        );
        assert_eq!(fs::read(&full_image).unwrap(), original);
    };
    assert_bad_entropy("No such file or directory");
    fs::create_dir(&entropy_path).unwrap();
    assert_bad_entropy("Is a directory");

    let oversized_flags: Vec<_> = flags
        .into_iter()
        .map(|flag| match flag {
            "--size=640KiB" => "--size=3TiB",
            "--filesystem=none" => "--filesystem=fat",
            other => other,
        })
        .chain(["--no-size-check"])
        .collect();
    let oversized = temp.path().join("oversized.hc");
    let rejected = invoke(CRAB.as_ref(), &oversized_flags, &[&oversized], Some(b"\n"));
    assert!(!rejected.status.success());
    let diagnostic = String::from_utf8_lossy(&rejected.stderr);
    assert!(diagnostic.contains("Volume size is outside the FAT sector range."));
    assert!(!diagnostic.contains("Warning: Quick Format is enabled."));
    assert!(!oversized.exists());
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "compares size=max and sparse creation on a private 64 MiB APFS disk image"]
fn file_size_limits_and_rounding_match_the_signed_reference() {
    use std::os::unix::fs::MetadataExt;
    struct MountedImage(PathBuf);
    impl Drop for MountedImage {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/hdiutil")
                .arg("detach")
                .arg(&self.0)
                .output();
        }
    }
    let stable: PathBuf = std::env::var_os("VERACRYPT").unwrap().into();
    assert_eq!(
        success(invoke(&stable, &["-t", "--version"], &[], None)).trim(),
        "VeraCrypt 1.26.31"
    );
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("size-test.dmg");
    let point = temp.path().join("volume");
    fs::create_dir(&point).unwrap();
    success(
        Command::new("/usr/bin/hdiutil")
            .args([
                "create",
                "-size",
                "64m",
                "-fs",
                "APFS",
                "-volname",
                "CrabCrypt Size Test",
            ])
            .arg(&image)
            .output()
            .unwrap(),
    );
    success(
        Command::new("/usr/bin/hdiutil")
            .args(["attach", "-nobrowse", "-mountpoint"])
            .arg(&point)
            .arg(&image)
            .output()
            .unwrap(),
    );
    let _mounted = MountedImage(point.clone());
    assert_ne!(
        fs::metadata(&point).unwrap().dev(),
        fs::metadata(temp.path()).unwrap().dev()
    );
    let file = point.join("test.hc");
    let available = || {
        let stat = rustix::fs::statvfs(&point).unwrap();
        assert!(stat.f_blocks * stat.f_frsize <= 64 * 1024 * 1024);
        stat.f_bavail * stat.f_frsize
    };
    for tool in [&stable, Path::new(CRAB)] {
        let create = |size: &str, skip_check: bool| {
            let mut flags = vec![
                "-t",
                "-c",
                "--non-interactive",
                "--volume-type=normal",
                "--encryption=AES",
                "--hash=SHA-512",
                "--keyfiles=",
                "--pim=1",
                "--password=public size fixture password",
                "--filesystem=none",
                "--quick",
                "--size",
                size,
            ];
            if skip_check {
                flags.push("--no-size-check");
            }
            invoke(tool, &flags, &[&file], None)
        };
        assert!(available() > 1024 * 1024);
        let oversized = 72 * 1024 * 1024;
        let error = create(&oversized.to_string(), false);
        assert!(!error.status.success());
        assert!(!file.exists());
        for (size, override_space, expected) in [
            ("700001".to_owned(), false, 700416_u64),
            (oversized.to_string(), true, oversized),
            ("mAx".to_owned(), false, 0),
            ("MAX".to_owned(), true, 0),
        ] {
            let expected = if expected == 0 { available() } else { expected };
            success(create(&size, override_space));
            assert_eq!(
                fs::metadata(&file).unwrap().len(),
                expected,
                "{} --size={size}",
                tool.display()
            );
            for backup in [false, true] {
                let options = crabcrypt::OpenOptions {
                    pim: 1,
                    prf: Some(crabcrypt::Prf::Sha512),
                    backup,
                    ..Default::default()
                };
                let volume =
                    crabcrypt::Volume::open(&file, b"public size fixture password", &options)
                        .unwrap();
                assert_eq!(volume.len(), expected - 256 * 1024);
            }
            fs::remove_file(&file).unwrap();
        }
    }
    drop(_mounted);
    assert_eq!(
        fs::metadata(&point).unwrap().dev(),
        fs::metadata(temp.path()).unwrap().dev()
    );
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "compares signed VeraCrypt and CrabCrypt overwrite behavior using disposable hard-linked files"]
fn explicit_file_replacement_requires_consent_and_preserves_hardlinks() {
    use std::os::unix::fs::MetadataExt;
    let stable: PathBuf = std::env::var_os("VERACRYPT").unwrap().into();
    assert_eq!(
        success(invoke(&stable, &["-t", "--version"], &[], None)).trim(),
        "VeraCrypt 1.26.31"
    );
    for tool in [&stable, Path::new(CRAB)] {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("selected.hc");
        let alias = dir.path().join("second name");
        let symlink = dir.path().join("selected link");
        fs::write(&file, b"pre-existing fixture data").unwrap();
        fs::hard_link(&file, &alias).unwrap();
        std::os::unix::fs::symlink(&file, &symlink).unwrap();
        let ino = fs::metadata(&file).unwrap().ino();
        let create = |selected: &Path, extra: &[&str], input: &[u8]| {
            let mut flags = vec![
                "-t",
                "--create",
                "--volume-type=normal",
                "--size=640KiB",
                "--encryption=AES",
                "--hash=SHA-512",
                "--pim=485",
                "--filesystem=none",
                "--keyfiles=",
                "--password=public disposable replacement password",
                "--random-source=/dev/urandom",
            ];
            flags.extend(extra);
            invoke(tool, &flags, &[selected], Some(input))
        };
        for (extra, input) in [
            (&["--non-interactive"][..], &b""[..]),
            (&[][..], &b"n\n"[..]),
            (&[][..], &b"\n"[..]),
        ] {
            let refused = create(&file, extra, input);
            assert_eq!(refused.status.code(), Some(1));
            assert_eq!(fs::read(&file).unwrap(), b"pre-existing fixture data");
            assert_eq!(fs::read(&alias).unwrap(), b"pre-existing fixture data");
        }
        for (selected, extra, input) in [
            (&file, &[][..], &b"y\n"[..]),
            (
                &file,
                &["--non-interactive", "--force", "--quick"][..],
                &b""[..],
            ),
            (
                &symlink,
                &["--non-interactive", "--force", "--quick"][..],
                &b""[..],
            ),
        ] {
            let previous = fs::read(&file).unwrap();
            success(create(selected, extra, input));
            assert!(
                fs::read(&file).unwrap() != previous,
                "replacement must write a new volume"
            );
            assert_eq!(fs::metadata(&file).unwrap().ino(), ino);
            assert_eq!(fs::metadata(&alias).unwrap().ino(), ino);
            assert!(symlink.symlink_metadata().unwrap().is_symlink());
            assert_eq!(fs::metadata(&symlink).unwrap().ino(), ino);
            for backup in [false, true] {
                let options = crabcrypt::OpenOptions {
                    pim: 485,
                    prf: Some(crabcrypt::Prf::Sha512),
                    backup,
                    ..Default::default()
                };
                let volume = crabcrypt::Volume::open(
                    &alias,
                    b"public disposable replacement password",
                    &options,
                )
                .unwrap();
                assert_eq!(volume.len(), (640 - 256) * 1024);
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn interactive_change_requires_all_answers_and_authenticates_replacement_keyfiles() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("interactive.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &source).unwrap();
    let original = fs::read(&source).unwrap();
    let key = temp.path().join("additional,key,");
    let second_key = temp.path().join("second key");
    let third_key = temp.path().join("third key");
    fs::write(&key, b"disposable key material").unwrap();
    fs::write(&second_key, b"disposable second key").unwrap();
    fs::write(&third_key, b"disposable third key").unwrap();
    let flags = [
        "-t",
        "-C",
        "--password=test",
        "--keyfiles=",
        "--hash=SHA-512",
        "--new-password=interactive replacement credentials",
        "--new-pim=1",
        "--random-source=/dev/urandom",
    ];
    let aborted = invoke(CRAB.as_ref(), &flags, &[&source], Some(b"0\n"));
    assert!(!aborted.status.success());
    assert_eq!(fs::read(&source).unwrap(), original);
    let answers = format!(
        "0\n{}\n{}\n{}\n\n",
        key.display(),
        second_key.display(),
        third_key.display()
    );
    let transcript = success(invoke(
        CRAB.as_ref(),
        &flags,
        &[&source],
        Some(answers.as_bytes()),
    ));
    assert!(transcript.contains("Enter current PIM"));
    assert!(transcript.contains("Enter new keyfile"));
    let mut options = crabcrypt::OpenOptions {
        pim: 1,
        prf: Some(crabcrypt::Prf::Sha512),
        ..Default::default()
    };
    let replacement = b"interactive replacement credentials";
    assert!(crabcrypt::Volume::open(&source, replacement, &options).is_err());
    options.keyfiles.extend([key, second_key, third_key]);
    assert_eq!(
        crabcrypt::Volume::open(&source, replacement, &options)
            .unwrap()
            .cipher(),
        "AES"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn incomplete_hidden_protection_answer_never_starts_the_mount() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("not-an-encrypted-disk");
    fs::write(&source, b"fixture").unwrap();
    let output = invoke(
        CRAB.as_ref(),
        &["-t", "--mount", "--hash=SHA-512"],
        &[&source, temp.path()],
        Some(b"disposable credential\n0\n\nmaybe\n"),
    );
    assert_eq!(output.status.code(), Some(1));
    let prompts = String::from_utf8(output.stdout).unwrap();
    assert!(prompts.find("Enter password: ").unwrap() < prompts.find("Enter PIM: ").unwrap());
    assert!(prompts.find("Enter PIM: ").unwrap() < prompts.find("Enter keyfile").unwrap());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(!error.contains("disposable credential"));
    assert!(
        error.contains("yes or no")
            || error.contains("end of input")
            || error.contains("End of input"),
        "{error}"
    );
}
