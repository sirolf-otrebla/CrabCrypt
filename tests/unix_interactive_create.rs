#![cfg(target_os = "macos")]

use crabcrypt::{OpenOptions, Prf, Volume};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

#[path = "support/terminal.rs"]
mod terminal;
use terminal::Pseudoterminal;

const CRAB: &str = env!("CARGO_BIN_EXE_crabcrypt");
const PASSWORD: &str = "disposable interactive password";

struct TerminalWizard;

impl TerminalWizard {
    fn start_wizard(terminal: &Pseudoterminal, destination: &Path, visible: bool) -> Child {
        let mut command = Command::new(CRAB);
        command.args([
            "-t",
            "--create",
            "--volume-type=normal",
            "--size=1048576",
            "--hash=SHA-512",
            "--encryption=AES",
            "--filesystem=none",
            "--pim=485",
            "--keyfiles=",
        ]);
        if visible {
            command.arg("--display-password");
        }
        command.arg(destination);
        terminal.spawn_child(command)
    }

    fn check_echo(visible: bool) {
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("created.hc");
        let mut wizard = Pseudoterminal::open_terminal();
        let child = Self::start_wizard(&wizard, &destination, visible);
        let deadline = Instant::now() + Duration::from_secs(10);
        let sample = "fixture-input-".repeat(24);
        for (prompt, input) in [
            ("Enter password: ", PASSWORD),
            ("Re-enter password: ", PASSWORD),
            ("randomly chosen characters and then press Enter:", &sample),
        ] {
            wizard.await_prompt(prompt, deadline);
            assert_eq!(
                wizard.terminal_echo(),
                visible,
                "terminal echo for {prompt}"
            );
            wizard.write_input(&format!("{input}\n"));
        }
        wizard.await_prompt("volume has been successfully created", deadline);
        assert!(Pseudoterminal::await_exit(child, deadline).success());
        assert!(wizard.terminal_echo());
        assert_eq!(wizard.contains_output(PASSWORD), visible);
        assert_eq!(wizard.contains_output(&sample), visible);
        for backup in [false, true] {
            Volume::open(
                &destination,
                PASSWORD.as_bytes(),
                &OpenOptions {
                    pim: 485,
                    prf: Some(Prf::Sha512),
                    backup,
                    ..Default::default()
                },
            )
            .unwrap();
        }
    }

    fn check_interrupted_prompt() {
        use std::os::unix::process::ExitStatusExt;
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("cancelled.hc");
        let mut wizard = Pseudoterminal::open_terminal();
        let child = Self::start_wizard(&wizard, &destination, false);
        let deadline = Instant::now() + Duration::from_secs(10);
        wizard.await_prompt("Enter password: ", deadline);
        assert!(!wizard.terminal_echo());
        wizard.write_input("\x1b\x03");
        assert_eq!(
            Pseudoterminal::await_exit(child, deadline).signal(),
            Some(libc::SIGINT)
        );
        assert!(wizard.terminal_echo());
        assert!(!destination.exists());
    }
}

fn wizard(program: &Path, dir: &Path, flags: &[&str], input: &str) -> Output {
    let mut child = Command::new(program)
        .current_dir(dir)
        .args(["-t", "--create"])
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn finished(output: Output) -> String {
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("volume has been successfully created"),
        "{stdout}"
    );
    stdout
}

fn choices(program: &Path) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let default_input = format!(
        "\nnormal.hc\n1\n\n\n\n{PASSWORD}\n{PASSWORD}\n\n\n{}\n",
        "x".repeat(320)
    );
    let stdout = finished(wizard(program, dir, &[], &default_input));
    let mut rest = stdout.as_str();
    for prompt in [
        "Volume type:",
        "Select [1]:",
        "Enter volume path:",
        "Enter volume size",
        "Encryption Algorithm:",
        " 14) Serpent(Twofish(AES))",
        "Select [1]:",
        "Key derivation function:",
        " 6) Argon2",
        "Select [1]:",
        "Filesystem:",
        " 2) FAT",
        " 3) Mac OS Extended",
        "Select [2]:",
        "Enter password:",
        "Re-enter password:",
        "Enter PIM:",
        "Enter keyfile path [none]:",
        "Please type at least 320 randomly chosen characters",
    ] {
        rest = rest
            .split_once(prompt)
            .unwrap_or_else(|| panic!("Missing {prompt}: {stdout}"))
            .1;
    }
    let volume = Volume::open(
        &dir.join("normal.hc"),
        PASSWORD.as_bytes(),
        &OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(volume.cipher(), "AES");
    assert_eq!(volume.len(), (1024 - 256) * 1024);
    let mut boot = [0; 512];
    assert_eq!(volume.read_at(0, &mut boot).unwrap(), boot.len());
    assert_eq!(&boot[54..62], b"FAT12   ");
    drop(volume);

    let keys: Vec<_> = ["single,key", ",second", "-last"]
        .iter()
        .map(|name| {
            let path = dir.join(name);
            fs::write(&path, format!("disposable {name}")).unwrap();
            path
        })
        .collect();
    let custom_input =
        format!(" 14 \n2\n1\ny\n{PASSWORD}\n{PASSWORD}\n1\ny\nsingle,key\n,second\n-last\n\n");
    let flags = [
        "--volume-type=normal",
        "--size=655359",
        "--quick",
        "--random-source=/dev/urandom",
        "custom.hc",
    ];
    let stdout = finished(wizard(program, dir, &flags, &custom_input));
    assert!(stdout.contains("Are you sure you want to use Quick Format?"));
    assert!(stdout.contains("Do you confirm that you are using a strong password?"));
    assert!(stdout.contains("Enter keyfile path [finish]:"));
    assert!(!stdout.contains("Enter volume size"));
    let volume = Volume::open(
        &dir.join("custom.hc"),
        PASSWORD.as_bytes(),
        &OpenOptions {
            prf: Some(Prf::Sha256),
            pim: 1,
            keyfiles: keys,
            backup: true,
        },
    )
    .unwrap();
    assert_eq!(volume.len(), (640 - 256) * 1024);
    assert_eq!(volume.cipher(), "Serpent-Twofish-AES");
}

#[test]
fn defaults_and_custom_choices_create_the_requested_files() {
    choices(CRAB.as_ref());
    TerminalWizard::check_echo(false);
    TerminalWizard::check_echo(true);
    TerminalWizard::check_interrupted_prompt();
}

fn cancelled(program: &Path) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let flags = [
        "--volume-type=normal",
        "--encryption=AES",
        "--hash=SHA-512",
        "--filesystem=none",
        "--pim=0",
        "--keyfiles=",
        "cancel.hc",
    ];
    for (quick, input, prompt) in [
        (false, "", "Enter volume size"),
        (false, "1K\n640K\n", "Enter password:"),
        (
            true,
            "640K\nn\n",
            "Are you sure you want to use Quick Format?",
        ),
        (
            false,
            "640K\nshort\nn\n",
            "Are you sure you want to use a short password?",
        ),
        (
            false,
            "640K\nvalid password here\ndoes not match\n",
            "Passwords do not match.",
        ),
        (
            false,
            "640K\nvalid password here\nvalid password here\nabc\n",
            "Characters remaining: 317",
        ),
    ] {
        let mut args = flags.to_vec();
        if quick {
            args.push("--quick");
        }
        let output = wizard(program, dir, &args, input);
        assert_eq!(output.status.code(), Some(1));
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains(prompt), "{stdout}");
        assert!(!dir.join("cancel.hc").exists());
    }
    let mut legacy = flags.to_vec();
    legacy.extend([
        "--legacy-password-maxlength",
        "--random-source=/dev/urandom",
    ]);
    let input = format!(
        "640K\n{PASSWORD}\n{}\n{PASSWORD}\n{PASSWORD}\n",
        "x".repeat(65)
    );
    let output = wizard(program, dir, &legacy, &input);
    assert_eq!(output.status.code(), Some(1));
    assert!(!dir.join("cancel.hc").exists());
}

#[test]
fn declined_format_and_incomplete_input_leave_the_destination_absent() {
    cancelled(CRAB.as_ref());
}

fn hidden_file_transcript(program: &Path) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let outer = dir.join("unformatted.hc");
    let common = [
        "--encryption=AES",
        "--hash=SHA-512",
        "--pim=485",
        "--keyfiles=",
        "--random-source=/dev/urandom",
    ];
    let mut normal = common.to_vec();
    normal.extend([
        "--non-interactive",
        "--volume-type=normal",
        "--size=2MiB",
        "--filesystem=none",
        "--password=public unformatted outer password",
        "unformatted.hc",
    ]);
    finished(wizard(program, dir, &normal, ""));
    let original = fs::read(&outer).unwrap();
    let mut flags = common.to_vec();
    flags.push("--password=public hidden fixture password");
    let refused = wizard(program, dir, &flags, "2\nunformatted.hc\nmax\n");
    assert_eq!(refused.status.code(), Some(1));
    assert!(fs::read(&outer).unwrap() == original);

    let output = finished(wizard(program, dir, &flags, "2\nunformatted.hc\n256K\n\n"));
    assert!(output.contains("The hidden VeraCrypt volume has been successfully created"));
    assert!(output.contains("Enter hidden volume size"));
    assert!(output.contains("Filesystem:"));
    assert!(!output.contains("Are you sure you want to use Quick Format?"));
    for backup in [false, true] {
        let options = OpenOptions {
            pim: 485,
            prf: Some(Prf::Sha512),
            backup,
            ..Default::default()
        };
        assert!(
            !Volume::open(&outer, b"public unformatted outer password", &options)
                .unwrap()
                .is_hidden()
        );
        let hidden = Volume::open(&outer, b"public hidden fixture password", &options).unwrap();
        assert!(hidden.is_hidden());
        assert_eq!(hidden.len(), 252 * 1024);
        let mut sector = [0; 512];
        assert_eq!(hidden.read_at(0, &mut sector).unwrap(), sector.len());
        assert_eq!(&sector[510..], &[0x55, 0xaa]);
    }
}

#[test]
fn hidden_creation_uses_an_unformatted_outer_and_an_explicit_extent() {
    hidden_file_transcript(CRAB.as_ref());
}

#[test]
#[ignore = "compares the wizard transcript and both encrypted files with VeraCrypt 1.26.31"]
fn released_veracrypt_accepts_the_same_interactive_transcripts() {
    let oracle = std::env::var_os("VERACRYPT").unwrap();
    let version = Command::new(&oracle)
        .args(["-t", "--version"])
        .output()
        .unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        "VeraCrypt 1.26.31"
    );
    choices(oracle.as_ref());
    cancelled(oracle.as_ref());
    hidden_file_transcript(oracle.as_ref());
}
