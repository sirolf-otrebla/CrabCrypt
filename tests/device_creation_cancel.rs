#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::{
    CreationCancelled, CreationControl, CreationOptions, CreationStage, OpenOptions, Prf, Volume,
    VolumeFilesystem, create_file, create_file_with_control, create_volume_with_control,
};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use support::AttachedImage;

const SIZE: u64 = 8 << 20;
const OLD: &[u8] = b"old disposable encryption password";
const NEW: &[u8] = b"new disposable encryption password";

fn options() -> CreationOptions {
    CreationOptions {
        filesystem: VolumeFilesystem::None,
        pim: 1,
        ..Default::default()
    }
}

#[test]
fn cancelling_during_temporary_header_commit_keeps_the_destination_unpublished() {
    let folder = tempfile::tempdir().unwrap();
    let destination = folder.path().join("cancelled.hc");
    let stop = AtomicBool::new(false);
    let error = create_file_with_control(
        &destination,
        SIZE,
        NEW,
        &options(),
        Default::default(),
        &mut CreationControl::new(&stop, |event| {
            if event.stage == CreationStage::WritingHeaders {
                stop.store(true, Ordering::Relaxed);
            }
        }),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(
        !error
            .get_ref()
            .unwrap()
            .downcast_ref::<CreationCancelled>()
            .unwrap()
            .disk_changed
    );
    assert!(folder.path().read_dir().unwrap().next().is_none());
}

#[test]
#[ignore = "interrupts and retries creation only on a disposable 4 KiB-sector DiskImages attachment"]
fn interrupted_raw_disk_invalidates_old_headers_and_finishes_a_late_retry() {
    let folder = tempfile::tempdir().unwrap();
    let backing = folder.path().join("disposable.hc");
    create_file(&backing, SIZE, OLD, &options(), |_, _| {}).unwrap();
    let disk = AttachedImage::attach(&backing, 4096);
    let open_disk = || {
        assert!(disk.matches_backing());
        let raw = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_EXLOCK | libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(
                disk.device
                    .to_str()
                    .unwrap()
                    .replace("/dev/disk", "/dev/rdisk"),
            )
            .unwrap();
        assert!(disk.matches_backing());
        raw
    };
    let header = |pass: &[u8], backup| {
        Volume::open(
            &disk.device,
            pass,
            &OpenOptions {
                pim: 1,
                prf: Some(Prf::Sha512),
                backup,
                ..Default::default()
            },
        )
    };
    for backup in [true, false] {
        assert!(header(OLD, backup).is_ok());
    }
    let stop = AtomicBool::new(false);
    let error = create_volume_with_control(
        &open_disk(),
        SIZE,
        4096,
        NEW,
        &options(),
        &mut CreationControl::new(&stop, |event| {
            if event.stage == CreationStage::WritingData && event.written > 0 {
                stop.store(true, Ordering::Relaxed);
            }
        }),
    )
    .unwrap_err();
    assert!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<CreationCancelled>()
            .unwrap()
            .disk_changed
    );
    for backup in [true, false] {
        assert!(header(OLD, backup).is_err());
        assert!(header(NEW, backup).is_err());
    }
    stop.store(false, Ordering::Relaxed);
    create_volume_with_control(
        &open_disk(),
        SIZE,
        4096,
        NEW,
        &options(),
        &mut CreationControl::new(&stop, |event| {
            if event.stage == CreationStage::WritingHeaders {
                stop.store(true, Ordering::Relaxed);
            }
        }),
    )
    .unwrap();
    assert!(stop.load(Ordering::Relaxed));
    for backup in [true, false] {
        assert_eq!(header(NEW, backup).unwrap().sector_size(), 4096);
    }
    drop(disk);
    assert_eq!(fs::metadata(backing).unwrap().len(), SIZE);
}
