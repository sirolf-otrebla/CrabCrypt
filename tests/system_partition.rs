#![cfg(any(target_os = "macos", target_os = "linux"))]

#[cfg(target_os = "macos")]
#[allow(dead_code)]
mod support;

use crabcrypt::{OpenOptions, Prf, Volume, mount};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};
#[cfg(target_os = "macos")]
use std::{
    io::Write,
    process::{Command, Stdio},
};
#[cfg(target_os = "macos")]
use support::{AttachedImage, with_veracrypt_credentials};

const PASSWORD: &str = "public-inactive-system-fixture";
const START: usize = 128 * 1024;
const DATA_LEN: usize = 256 * 1024;
const BOOT_HEADER: usize = 62 * 512;

fn setup(path: &Path, partial: bool, block_size: usize) -> Vec<u8> {
    let ciphertext = include_bytes!("fixtures/test.sha512.hc");
    let original = path.with_extension("hc");
    fs::write(&original, ciphertext).unwrap();
    let volume = Volume::open(
        &original,
        b"test",
        &OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        },
    )
    .unwrap();
    let mut expected = vec![0; DATA_LEN];
    assert_eq!(volume.read_at(0, &mut expected).unwrap(), DATA_LEN);
    assert_eq!(
        format!("{:x}", Sha256::digest(&expected)),
        "eef460d147e613d70df39a8e6e83b624fc1d258d8ae35875caf6579a05cba95b"
    );
    let mut disk = vec![0; 4 * 1024 * 1024];
    disk[450] = 1;
    disk[454..458].copy_from_slice(&((START / block_size) as u32).to_le_bytes());
    disk[458..462].copy_from_slice(&((DATA_LEN / block_size) as u32).to_le_bytes());
    disk[510..512].copy_from_slice(&[0x55, 0xaa]);
    let header = if partial && block_size == 4096 {
        include_bytes!("fixtures/system-partial-4k.header")
    } else if partial {
        include_bytes!("fixtures/system-partial.header")
    } else {
        include_bytes!("fixtures/system-full.header")
    };
    disk[BOOT_HEADER..BOOT_HEADER + 512].copy_from_slice(header);
    disk[START..START + DATA_LEN].copy_from_slice(&ciphertext[START..START + DATA_LEN]);
    if partial {
        disk[START + DATA_LEN / 2..START + DATA_LEN].copy_from_slice(&expected[DATA_LEN / 2..]);
    }
    fs::write(path, disk).unwrap();
    expected
}

fn open(path: &Path, writable: bool) -> io::Result<Volume> {
    Volume::open_system_partition(
        path,
        PASSWORD.as_bytes(),
        &OpenOptions {
            prf: Some(Prf::Sha256),
            pim: 7,
            ..Default::default()
        },
        None,
        writable,
    )
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "attaches a disposable partitioned disk and compares both full and partial system scopes with VeraCrypt"]
fn stable_reads_crabcrypt_system_partition_and_partial_mount_is_read_only() {
    let root = tempfile::tempdir().unwrap();
    for (partial, block_size) in [(false, 512), (true, 512), (true, 4096)] {
        let image = root
            .path()
            .join(format!("system-{partial}-{block_size}.img"));
        let expected = setup(&image, partial, block_size);
        let attachment = AttachedImage::attach(&image, block_size as u32);
        let part = PathBuf::from(format!("{}s1", attachment.device.display()));
        assert_eq!(
            open(&attachment.device, false).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
        let mut inspect = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
            .arg("inspect")
            .arg(&part)
            .args(["--system-scope", "--password-stdin", "--pim", "7"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        inspect
            .stdin
            .take()
            .unwrap()
            .write_all(PASSWORD.as_bytes())
            .unwrap();
        let result = inspect.wait_with_output().unwrap();
        assert!(result.status.success());
        let metadata: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(metadata["system_scope"], true);
        assert_eq!(metadata["kdf"], "sha256");
        verify_session_record(&part, partial);
        verify_mount(&part, &expected, partial);
        with_veracrypt_credentials(
            &part,
            PASSWORD,
            &["--hash=sha256", "--keyfiles=", "--pim=7"],
            Some("system"),
            |native| {
                assert_eq!(fs::read(native.join("Dummy.txt"))?, b"Dummy");
                if partial {
                    assert_eq!(
                        fs::write(native.join("SECOND.TXT"), b"x")
                            .unwrap_err()
                            .raw_os_error(),
                        Some(libc::EROFS)
                    );
                } else {
                    assert_eq!(fs::read(native.join("SECOND.TXT"))?, b"system mount write");
                }
                Ok(())
            },
        );
    }
}

#[cfg(target_os = "macos")]
fn verify_session_record(part: &Path, partial: bool) {
    use std::io::{BufRead, BufReader};
    let cli = env!("CARGO_BIN_EXE_crabcrypt");
    let mut worker = Command::new(cli)
        .arg("mount")
        .arg(part)
        .args([
            "--system-scope",
            "--no-filesystem",
            "--read-write",
            "--pim",
            "7",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    worker
        .stdin
        .take()
        .unwrap()
        .write_all(PASSWORD.as_bytes())
        .unwrap();
    let mut line = String::new();
    BufReader::new(worker.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let status: serde_json::Value = serde_json::from_str(&line).unwrap();
    let slot = status["slot"].as_u64().unwrap().to_string();
    let list = Command::new(cli)
        .args(["list", "--verbose", "--slot", &slot])
        .output()
        .unwrap();
    let eject = Command::new(cli)
        .arg("dismount")
        .arg(part)
        .output()
        .unwrap();
    assert!(eject.status.success());
    assert!(worker.wait().unwrap().success());
    assert!(list.status.success());
    let records: Vec<serde_json::Value> = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["system_scope"], true);
    assert_eq!(records[0]["read_only"], partial);
    assert!(records[0]["source_device_id"].as_u64().unwrap() > 0);
    assert_eq!(records[0]["mount_point"], "");
}

fn verify_mount(part: &Path, expected: &[u8], partial: bool) {
    let volume = Arc::new(open(part, true).unwrap());
    assert_eq!(volume.can_write(), !partial);
    assert!(volume.system_scope());
    assert_eq!(volume.len(), DATA_LEN as u64);
    assert_eq!(
        volume.properties().unwrap()["backup_header_available"],
        false
    );
    let mut actual = vec![0; DATA_LEN];
    volume.read_at(0, &mut actual).unwrap();
    assert_eq!(expected, actual);
    let mut crossing = [0; 1000];
    let offset = DATA_LEN / 2 - 501;
    volume.read_at(offset as u64, &mut crossing).unwrap();
    assert_eq!(&expected[offset..offset + crossing.len()], crossing);
    if partial {
        assert_eq!(
            volume.write_at(0, b"x").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    let folder = tempfile::tempdir().unwrap();
    let mut mounted = mount::mount(volume, folder.path()).unwrap();
    assert_eq!(fs::read(folder.path().join("Dummy.txt")).unwrap(), b"Dummy");
    if !partial {
        fs::write(folder.path().join("SECOND.TXT"), b"system mount write").unwrap();
    }
    mounted.detach().unwrap();
    drop(mounted);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a disposable Linux guest with partition scanning, loop and FUSE"]
fn linux_sysfs_partition_offset_preserves_full_and_partial_filesystems() {
    use linux_raw_sys::loop_device::{
        LO_FLAGS_AUTOCLEAR, LO_FLAGS_PARTSCAN, LOOP_CONFIGURE, LOOP_CTL_GET_FREE, loop_config,
    };
    use std::{fs::File, os::fd::AsRawFd};

    let root = tempfile::tempdir().unwrap();
    for (partial, block_size) in [(false, 512), (true, 512), (true, 4096)] {
        let image = root
            .path()
            .join(format!("system-{partial}-{block_size}.img"));
        let expected = setup(&image, partial, block_size);
        let backing = File::options().read(true).write(true).open(&image).unwrap();
        let control = File::open("/dev/loop-control").unwrap();
        let index = unsafe { libc::ioctl(control.as_raw_fd(), LOOP_CTL_GET_FREE.into()) };
        assert!(index >= 0, "{}", io::Error::last_os_error());
        let whole = PathBuf::from(format!("/dev/loop{index}"));
        let device = File::options().read(true).write(true).open(&whole).unwrap();
        let mut config: loop_config = unsafe { std::mem::zeroed() };
        config.fd = backing.as_raw_fd() as u32;
        config.block_size = block_size as u32;
        config.info.lo_flags = LO_FLAGS_PARTSCAN as u32 | LO_FLAGS_AUTOCLEAR as u32;
        assert_eq!(
            unsafe { libc::ioctl(device.as_raw_fd(), LOOP_CONFIGURE.into(), &config) },
            0,
            "{}",
            io::Error::last_os_error()
        );
        let part = PathBuf::from(format!("/dev/loop{index}p1"));
        verify_linux_selection(&part, index);
        verify_mount(&part, &expected, partial);
        let folder = tempfile::tempdir().unwrap();
        let mut reopened =
            mount::mount(Arc::new(open(&part, false).unwrap()), folder.path()).unwrap();
        if !partial {
            assert_eq!(
                fs::read(folder.path().join("SECOND.TXT")).unwrap(),
                b"system mount write"
            );
        }
        reopened.detach().unwrap();
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "compares each additional supported boot PRF with VeraCrypt on disposable disk partitions"]
fn release_mounts_system_scope_with_each_additional_supported_prf() {
    use std::os::unix::fs::FileExt;
    let root = tempfile::tempdir().unwrap();
    let headers = include_bytes!("fixtures/system-prfs.headers");
    for (header, prf) in
        headers
            .chunks_exact(512)
            .zip([Prf::Sha512, Prf::Blake2s, Prf::Whirlpool, Prf::Streebog])
    {
        let image = root.path().join(format!("system-{prf}.img"));
        let expected = setup(&image, false, 512);
        fs::File::options()
            .write(true)
            .open(&image)
            .unwrap()
            .write_all_at(header, BOOT_HEADER as u64)
            .unwrap();
        let attachment = AttachedImage::attach(&image, 512);
        let part = PathBuf::from(format!("{}s1", attachment.device.display()));
        let volume = Volume::open_system_partition(
            &part,
            PASSWORD.as_bytes(),
            &OpenOptions {
                prf: Some(prf),
                pim: 7,
                ..Default::default()
            },
            None,
            false,
        )
        .unwrap();
        let mut actual = vec![0; DATA_LEN];
        volume.read_at(0, &mut actual).unwrap();
        assert!(actual == expected, "{prf}");
        drop(volume);
        let hash_option = format!(
            "--hash={}",
            if prf == Prf::Blake2s {
                "blake2s-256"
            } else {
                prf.name()
            }
        );
        with_veracrypt_credentials(
            &part,
            PASSWORD,
            &[&hash_option, "--pim=7", "--keyfiles="],
            Some("system,ro"),
            |native| {
                assert_eq!(fs::read(native.join("Dummy.txt"))?, b"Dummy");
                Ok(())
            },
        );
    }
}

#[cfg(target_os = "linux")]
fn verify_linux_selection(part: &Path, index: i32) {
    use crabcrypt::{HostOptions, LinuxDeviceId, NoMatchingHeader};
    use std::os::unix::fs::MetadataExt;
    let dev = part.metadata().unwrap().rdev();
    let diskseq = fs::read_to_string(format!("/sys/block/loop{index}/diskseq"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let valid = LinuxDeviceId {
        major: libc::major(dev),
        minor: libc::minor(dev),
        diskseq,
    };
    let options = OpenOptions {
        prf: Some(Prf::Sha256),
        pim: 7,
        ..Default::default()
    };
    for id in [
        LinuxDeviceId {
            minor: valid.minor + 1,
            ..valid
        },
        LinuxDeviceId {
            diskseq: valid.diskseq + 1,
            ..valid
        },
        valid,
    ] {
        let host = || HostOptions {
            linux_device_id: Some(id),
            ..Default::default()
        };
        let system = Volume::open_system_for_mount(part, PASSWORD.as_bytes(), &options, host());
        let normal_error =
            Volume::open_for_mount(part, PASSWORD.as_bytes(), &options, host(), None)
                .err()
                .unwrap();
        if id == valid {
            assert!(system.is_ok());
            assert!(normal_error.get_ref().unwrap().is::<NoMatchingHeader>());
        } else {
            assert_eq!(system.err().unwrap().kind(), io::ErrorKind::NotFound);
            assert_eq!(normal_error.kind(), io::ErrorKind::NotFound);
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "attaches a disposable GPT disk with Unix and Windows EFI boot-KDF header variants"]
fn gpt_partition_keeps_reference_files_with_windows_efi_streebog_credentials() {
    use std::os::unix::fs::FileExt;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("gpt.img");
    setup(&path, false, 512);
    let blocks = include_bytes!("fixtures/system.gpt");
    let host = fs::File::options().write(true).open(&path).unwrap();
    let last = host.metadata().unwrap().len() / 512 - 1;
    for (offset, lba) in [(0, 0), (512, 1), (1024, 2), (1024, last - 32), (1536, last)] {
        host.write_all_at(&blocks[offset..offset + 512], lba * 512)
            .unwrap();
    }
    drop(host);
    {
        let disk = AttachedImage::attach(&path, 512);
        let part = PathBuf::from(format!("{}s1", disk.device.display()));
        with_veracrypt_credentials(
            &part,
            PASSWORD,
            &["--hash=sha256", "--pim=7", "--keyfiles="],
            Some("system"),
            |folder| {
                assert_eq!(fs::read(folder.join("Dummy.txt"))?, b"Dummy");
                fs::write(folder.join("GPT.TXT"), b"verified GPT data")
            },
        );
    }
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all_at(
            include_bytes!("fixtures/system-efi-streebog.header"),
            BOOT_HEADER as u64,
        )
        .unwrap();
    let disk = AttachedImage::attach(&path, 512);
    let part = PathBuf::from(format!("{}s1", disk.device.display()));
    let volume = Volume::open_system_partition(
        &part,
        PASSWORD.as_bytes(),
        &OpenOptions {
            prf: Some(Prf::Streebog),
            pim: 7,
            ..Default::default()
        },
        None,
        false,
    )
    .unwrap();
    let folder = tempfile::tempdir().unwrap();
    let mut mounted = mount::mount(Arc::new(volume), folder.path()).unwrap();
    assert_eq!(
        fs::read(folder.path().join("GPT.TXT")).unwrap(),
        b"verified GPT data"
    );
    mounted.detach().unwrap();
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "attaches a 4 KiB-sector test device carrying a 512-byte system header"]
fn mac_mount_rejects_a_device_with_a_mismatched_header_sector_size() {
    use std::os::unix::fs::FileExt;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("different-sectors.img");
    setup(&path, true, 4096);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all_at(
            include_bytes!("fixtures/system-partial.header"),
            BOOT_HEADER as u64,
        )
        .unwrap();
    let attachment = AttachedImage::attach(&path, 4096);
    let part = PathBuf::from(format!("{}s1", attachment.device.display()));
    let volume = Arc::new(open(&part, false).unwrap());
    let folder = tempfile::tempdir().unwrap();
    let error = mount::mount(volume, folder.path()).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("4096-byte sectors"));

    let _reference = support::veracrypt_mount_lock();
    let result = Command::new("veracrypt")
        .args([
            "-t",
            "--non-interactive",
            "--mount",
            "--mount-options=system,ro",
            "--protect-hidden=no",
            "--hash=sha256",
            "--pim=7",
            "--keyfiles=",
        ])
        .arg(format!("--password={PASSWORD}"))
        .arg(&part)
        .arg(folder.path())
        .output()
        .unwrap();
    if result.status.success() {
        let dismount = Command::new("veracrypt")
            .args(["-t", "--non-interactive", "--unmount"])
            .arg(&part)
            .output()
            .unwrap();
        assert!(dismount.status.success());
        panic!("Reference accepted mismatched device and volume sectors");
    }
    assert!(String::from_utf8_lossy(&result.stderr).contains("4096 != 512"));
}
