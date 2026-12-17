#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

#[path = "text_hidden/device.rs"]
mod device;

use crabcrypt::entropy::Entropy;
use crabcrypt::hidden_create::{TextHost, hidden_data_size};
use crabcrypt::{
    CreationCancelled, CreationControl, CreationOptions, CreationStage, OpenOptions, Prf, Volume,
    VolumeFilesystem, mount,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const SLOT: usize = 65536;
const OUTER: &str = "disposable outer credential (text test)";
const HIDDEN: &str = "disposable hidden credential (text test)";

fn options(filesystem: VolumeFilesystem) -> CreationOptions {
    CreationOptions {
        filesystem,
        pim: 1,
        prf: Prf::Sha256,
        ..Default::default()
    }
}

fn open(prf: Prf, backup: bool) -> OpenOptions {
    OpenOptions {
        prf: Some(prf),
        pim: 1,
        backup,
        ..Default::default()
    }
}

fn create(host: TextHost, size: u64, options: &CreationOptions) -> io::Result<()> {
    let cancelled = AtomicBool::new(false);
    host.create(
        size,
        HIDDEN.as_bytes(),
        options,
        Entropy::default(),
        &mut CreationControl::new(&cancelled, |_| {}),
    )
}

#[test]
fn limits_rounding_identity_self_keyfiles_and_cancellation_preserve_the_selected_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("outer.hc");
    let original = vec![0x7e; 340 << 10];
    fs::write(&file, &original[..original.len() - 512]).unwrap();
    assert!(TextHost::select(&file).is_err());
    fs::write(&file, &original).unwrap();
    let host = TextHost::select(&file).unwrap();
    assert_eq!(host.size_range(), (40 << 10)..=(48 << 10));
    assert_eq!(host.rounded_size((40 << 10) - 1).unwrap(), 40 << 10);
    assert_eq!(host.rounded_size((40 << 10) + 1).unwrap(), (40 << 10) + 512);
    for n in [0, (40 << 10) - 512, (48 << 10) + 1, u64::MAX] {
        assert!(host.rounded_size(n).is_err());
    }
    let entropy = Entropy::default();
    let flag = AtomicBool::new(false);
    let original_id = file.metadata().unwrap().ino();
    let mut prewrite = CreationControl::new(&flag, |event| {
        if event.stage == CreationStage::WritingData {
            flag.store(true, Ordering::Relaxed);
        }
    });
    let error = host
        .create(
            40 << 10,
            HIDDEN.as_bytes(),
            &options(VolumeFilesystem::None),
            entropy,
            &mut prewrite,
        )
        .unwrap_err();
    assert!(
        !error
            .get_ref()
            .unwrap()
            .downcast_ref::<CreationCancelled>()
            .unwrap()
            .disk_changed
    );
    let wrong = CreationOptions {
        keyfiles: vec![file.clone()],
        ..options(VolumeFilesystem::None)
    };
    assert!(
        create(TextHost::select(&file).unwrap(), 40 << 10, &wrong)
            .unwrap_err()
            .to_string()
            .contains("keyfile")
    );
    assert_eq!(fs::read(&file).unwrap(), original);
    let selected = TextHost::select(&file).unwrap();
    let moved = dir.path().join("moved.hc");
    fs::rename(&file, &moved).unwrap();
    fs::write(&file, &original).unwrap();
    assert_ne!(file.metadata().unwrap().ino(), original_id);
    assert!(create(selected, 40 << 10, &options(VolumeFilesystem::None)).is_err());
    assert_eq!(fs::read(&file).unwrap(), original);
    assert_eq!(fs::read(&moved).unwrap(), original);
}

#[test]
fn interrupted_existing_hidden_write_reports_changed_and_skips_final_headers() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("private.hc");
    let initial = fs::read("tests/fixtures/test.sha512.hc").unwrap();
    fs::write(&file, &initial).unwrap();
    create(
        TextHost::select(&file).unwrap(),
        128 << 10,
        &options(VolumeFilesystem::None),
    )
    .unwrap();
    let old = fs::read(&file).unwrap();
    let flag = AtomicBool::new(false);
    let mut control = CreationControl::new(&flag, |event| {
        if event.stage == CreationStage::FlushingData {
            flag.store(true, Ordering::Relaxed);
        }
    });
    let err = TextHost::select(&file)
        .unwrap()
        .create(
            128 << 10,
            HIDDEN.as_bytes(),
            &options(VolumeFilesystem::None),
            Entropy::default(),
            &mut control,
        )
        .unwrap_err();
    assert!(
        err.get_ref()
            .unwrap()
            .downcast_ref::<CreationCancelled>()
            .unwrap()
            .disk_changed
    );
    let bytes = fs::read(&file).unwrap();
    assert_eq!(&bytes[..SLOT], &old[..SLOT]);
    assert_eq!(
        &bytes[SLOT + 512..bytes.len() - SLOT],
        &old[SLOT + 512..bytes.len() - SLOT]
    );
    for backup in [false, true] {
        assert!(Volume::open(&file, HIDDEN.as_bytes(), &open(Prf::Sha256, backup)).is_err());
    }
}

#[test]
fn resizing_during_prewrite_notification_cannot_regrow_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("resized.hc");
    fs::write(&path, vec![0x7e; 340 << 10]).unwrap();
    let flag = AtomicBool::new(false);
    let mut control = CreationControl::new(&flag, |event| {
        if event.stage == CreationStage::WritingData && event.written == 0 {
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(0)
                .unwrap();
        }
    });
    assert!(
        TextHost::select(&path)
            .unwrap()
            .create(
                40 << 10,
                HIDDEN.as_bytes(),
                &options(VolumeFilesystem::None),
                Entropy::default(),
                &mut control
            )
            .is_err()
    );
    assert_eq!(path.metadata().unwrap().len(), 0);
}

#[test]
fn cancellation_after_header_commit_begins_finishes_both_copies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("final.hc");
    fs::write(&path, vec![0x7e; 340 << 10]).unwrap();
    let flag = AtomicBool::new(false);
    let mut finished = false;
    {
        let mut control = CreationControl::new(&flag, |event| {
            if event.stage == CreationStage::WritingHeaders {
                flag.store(true, Ordering::Relaxed);
            }
            finished = event.stage == CreationStage::Finished && event.written == event.total;
        });
        TextHost::select(&path)
            .unwrap()
            .create(
                40 << 10,
                HIDDEN.as_bytes(),
                &options(VolumeFilesystem::None),
                Entropy::default(),
                &mut control,
            )
            .unwrap();
    }
    assert!(finished);
    for backup in [false, true] {
        assert!(
            Volume::open(&path, HIDDEN.as_bytes(), &open(Prf::Sha256, backup))
                .unwrap()
                .is_hidden()
        );
    }
}

const CLI: &str = env!("CARGO_BIN_EXE_crabcrypt");
const REFERENCE: &str = "veracrypt";

fn cli_create(program: &str, path: &Path, kind: &str, fs: &str, size: &str) -> Output {
    creation_command(program, path, kind, fs, size)
        .arg("--non-interactive")
        .output()
        .unwrap()
}

fn creation_command(program: &str, path: &Path, kind: &str, fs: &str, size: &str) -> Command {
    let (password, hash) = if kind == "normal" {
        (OUTER, "sha512")
    } else {
        (HIDDEN, "sha256")
    };
    let mut command = Command::new(program);
    command
        .args(["-t", "--create"])
        .arg(path)
        .args([
            "--encryption=AES",
            "--pim=1",
            "--keyfiles=",
            "--random-source=/dev/urandom",
        ])
        .arg(format!("--volume-type={kind}"))
        .arg(format!("--filesystem={fs}"))
        .arg(format!("--size={size}"))
        .arg(format!("--hash={hash}"))
        .arg(format!("--password={password}"));
    command
}

fn success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "compares both text executables on disposable full-format unformatted outers"]
fn both_text_commands_agree_on_bounds_changed_bytes_and_decrypted_data() {
    let dir = tempfile::tempdir().unwrap();
    for (name, outer_tool, hidden_tool) in [
        ("crab-hidden", REFERENCE, CLI),
        ("reference-hidden", CLI, REFERENCE),
    ] {
        let file = dir.path().join(name);
        success(cli_create(outer_tool, &file, "normal", "none", "2097152"));
        let original = fs::read(&file).unwrap();
        for bad in ["max", "1798145", "40448"] {
            let rejected = cli_create(hidden_tool, &file, "hidden", "none", bad);
            assert!(!rejected.status.success(), "{hidden_tool} accepted {bad}");
            assert_eq!(fs::read(&file).unwrap(), original);
        }
        success(cli_create(hidden_tool, &file, "hidden", "none", "262145"));
        let bytes = fs::read(&file).unwrap();
        assert_eq!(bytes.len(), original.len());
        for pos in (0..bytes.len()).step_by(512) {
            assert_eq!(
                bytes[pos..pos + 512] != original[pos..pos + 512],
                (SLOT..2 * SLOT).contains(&pos) || pos >= bytes.len() - SLOT,
                "{hidden_tool} sector at {pos}"
            );
        }
        let mut check = Command::new("python3");
        check
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg("tests/text_hidden_plaintext.py")
            .arg(&file);
        for (password, prf, expected_len, is_hidden) in [
            (OUTER, Prf::Sha512, (2 << 20) - (4 * SLOT) as u64, false),
            (HIDDEN, Prf::Sha256, hidden_data_size(262656), true),
        ] {
            let mut digests = vec![];
            for backup in [false, true] {
                let volume = Volume::open(&file, password.as_bytes(), &open(prf, backup)).unwrap();
                assert_eq!(volume.is_hidden(), is_hidden);
                assert_eq!(volume.len(), expected_len);
                let mut plaintext = vec![0; expected_len as usize];
                assert_eq!(volume.read_at(0, &mut plaintext).unwrap(), plaintext.len());
                digests.push(format!("{:x}", Sha256::digest(&plaintext)));
            }
            assert_eq!(digests[0], digests[1]);
            check.arg(&digests[0]);
        }
        let _lock = support::veracrypt_mount_lock();
        success(check.output().unwrap());
    }
}

fn format_outer_and_write(file: &Path, device_id: Option<u64>) -> io::Result<()> {
    let outer = Arc::new(Volume::open_writable_protected(
        file,
        OUTER.as_bytes(),
        &open(Prf::Sha512, false),
        device_id,
        HIDDEN.as_bytes(),
        &open(Prf::Sha256, false),
    )?);
    let mut raw = mount::mount_device(outer.clone())
        .map_err(|e| io::Error::other(format!("attach protected device: {e}")))?;
    let format = (|| {
        // Format only FAT metadata on this test's protected virtual device.
        let fd = fs::File::options()
            .read(true)
            .write(true)
            .open(raw.device())?;
        fatfs::format_volume(
            &fd,
            fatfs::FormatVolumeOptions::new()
                .total_sectors((outer.len() / 512).try_into().unwrap())
                .volume_label(*b"PUBLIC     "),
        )
    })();
    raw.detach()
        .map_err(|e| io::Error::other(format!("detach formatted device: {e}")))?;
    drop(raw);
    format.map_err(|e| io::Error::other(format!("format FAT on protected device: {e}")))?;
    if outer.hidden_protection_triggered() {
        return Err(io::Error::other(
            "the outer formatter touched the protected hidden data",
        ));
    }
    let dir = tempfile::tempdir()?;
    let mut mounted = mount::mount(outer.clone(), dir.path())?;
    let wrote = fs::write(mounted.mount_point().join("public.txt"), b"outer contents");
    mounted.detach()?;
    wrote?;
    if outer.hidden_protection_triggered() {
        return Err(io::Error::other(
            "outer file allocation overlapped hidden data",
        ));
    }
    Ok(())
}

#[test]
#[ignore = "formats two disposable protected virtual devices and mounts each filesystem with both VeraCrypt headers"]
fn both_text_commands_create_hidden_filesystems_and_preserve_decoy_files() {
    let dir = tempfile::tempdir().unwrap();
    for (name, outer_tool, hidden_tool) in [
        ("crab-hidden", REFERENCE, CLI),
        ("reference-hidden", CLI, REFERENCE),
    ] {
        let outer = dir.path().join(name);
        success(cli_create(outer_tool, &outer, "normal", "none", "33554432"));
        let before = fs::read(&outer).unwrap();
        let extent = 8 << 20;
        success(cli_create(hidden_tool, &outer, "hidden", "FAT", "8388608"));
        let bytes = fs::read(&outer).unwrap();
        let end = bytes.len() - 2 * SLOT;
        let start = end - extent as usize;
        assert_eq!(&bytes[..SLOT], &before[..SLOT]);
        assert_eq!(&bytes[SLOT * 2..start], &before[SLOT * 2..start]);
        assert_eq!(
            &bytes[start + hidden_data_size(extent) as usize..end + SLOT],
            &before[start + hidden_data_size(extent) as usize..end + SLOT]
        );
        let keys = ["--pim=1", "--keyfiles=", "--hash=sha256"];
        support::with_veracrypt_credentials(&outer, HIDDEN, &keys, None, |at| {
            let mut f = fs::File::create_new(at.join("private.txt"))?;
            f.write_all(b"hidden contents")?;
            f.sync_all()
        });
        format_outer_and_write(&outer, None).unwrap();
        verify_reference_markers(&outer);
    }
}

fn verify_reference_markers(outer: &Path) {
    for (password, hash, name, marker) in [
        (
            OUTER,
            "--hash=sha512",
            "public.txt",
            b"outer contents".as_slice(),
        ),
        (
            HIDDEN,
            "--hash=sha256",
            "private.txt",
            b"hidden contents".as_slice(),
        ),
    ] {
        for header in ["ro", "headerbak,ro"] {
            support::with_veracrypt_credentials(
                outer,
                password,
                &["--pim=1", "--keyfiles=", hash],
                Some(header),
                |at| {
                    if fs::read(at.join(name))? == marker {
                        Ok(())
                    } else {
                        Err(io::Error::other("wrong marker contents"))
                    }
                },
            );
        }
    }
}
