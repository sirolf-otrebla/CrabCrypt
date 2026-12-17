use super::*;
use crabcrypt::TextCreationDevice;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::PathBuf;
use std::process::Stdio;

const MIB: usize = 1 << 20;
const HOST: usize = 32 * MIB;

fn image(path: &Path, partitioned: bool) -> usize {
    let file = fs::File::create_new(path).unwrap();
    if !partitioned {
        file.set_len(HOST as u64).unwrap();
        return 0;
    }
    file.set_len((40 * MIB) as u64).unwrap();
    let mut mbr = [0; 512];
    let start = 63 * 512;
    for (entry, start, size) in [(446, start, HOST), (462, start + HOST, 4 * MIB)] {
        mbr[entry + 4] = 0x07;
        mbr[entry + 8..entry + 12].copy_from_slice(&((start / 512) as u32).to_le_bytes());
        mbr[entry + 12..entry + 16].copy_from_slice(&((size / 512) as u32).to_le_bytes());
    }
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    file.write_all_at(&mbr, 0).unwrap();
    file.write_all_at(b"preserve partition table padding", 8 << 10)
        .unwrap();
    file.write_all_at(&vec![0xa5; 4 * MIB], (start + HOST) as u64)
        .unwrap();
    start
}

fn raw_path(block: &Path) -> PathBuf {
    block.with_file_name(format!("r{}", block.file_name().unwrap().to_str().unwrap()))
}

fn check_fixture(disk: &support::AttachedImage, selected: &TextCreationDevice) {
    assert!(disk.matches_backing());
    assert_eq!(
        TextCreationDevice::select(selected.path())
            .unwrap()
            .unwrap()
            .registry_id(),
        selected.registry_id()
    );
}

fn select_fixture(
    disk: &support::AttachedImage,
    selected: &TextCreationDevice,
    path: &Path,
) -> TextHost {
    let host = TextHost::select(path).unwrap();
    check_fixture(disk, selected);
    host
}

fn create_on_fixture(
    disk: &support::AttachedImage,
    selected: &TextCreationDevice,
    path: &Path,
    kind: &str,
    filesystem: &str,
    size: &str,
) {
    check_fixture(disk, selected);
    let mut child = creation_command(CLI, path, kind, filesystem, size)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The wizard pins the selected registry ID before prompting for low-PIM confirmation.
    let mut prompt = Vec::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_until(b'?', &mut prompt)
        .unwrap();
    assert!(
        prompt.ends_with(b"Do you confirm that you are using a strong password?"),
        "{}",
        String::from_utf8_lossy(&prompt)
    );
    check_fixture(disk, selected);
    child.stdin.take().unwrap().write_all(b"y\n").unwrap();
    success(child.wait_with_output().unwrap());
}

#[test]
#[ignore = "creates hidden volumes on a private 4 KiB whole disk and a 512-byte partition, then cross-reads both volumes through both headers"]
fn hidden_device_creation_preserves_geometry_neighbors_and_files() {
    let dir = tempfile::tempdir().unwrap();
    for (name, sector, partitioned) in [("whole.img", 4096, false), ("partition.img", 512, true)] {
        let path = dir.path().join(name);
        let start = image(&path, partitioned);
        let original = fs::read(&path).unwrap();
        let disk = support::AttachedImage::attach(&path, sector);
        assert!(disk.matches_backing());
        let block = if partitioned {
            assert!(TextHost::select(&disk.device).is_err());
            disk.device.with_file_name(format!(
                "{}s1",
                disk.device.file_name().unwrap().to_str().unwrap()
            ))
        } else {
            disk.device.clone()
        };
        let raw = raw_path(&block);
        let selection = TextCreationDevice::select(&block).unwrap().unwrap();
        assert_eq!(selection.size(), HOST as u64);
        assert_eq!(selection.sector_size(), sector);
        assert!(disk.matches_backing());
        create_on_fixture(&disk, &selection, &block, "normal", "none", "0");
        let outer = fs::read(&path).unwrap();
        assert_eq!(&original[..start], &outer[..start]);
        assert_eq!(&original[start + HOST..], &outer[start + HOST..]);
        let requested = 8 * MIB as u64 + 1;
        let rounded = requested.next_multiple_of(u64::from(sector));
        let host = select_fixture(&disk, &selection, &raw);
        assert_eq!(host.sector_size(), sector);
        assert!(host.is_device());
        assert_eq!(host.rounded_size(requested).unwrap(), rounded);
        assert_eq!(*host.size_range().end(), (HOST - 292 * 1024) as u64);
        assert!(disk.matches_backing());
        for alias in [&raw, &block] {
            let held = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_SHLOCK | libc::O_NONBLOCK)
                .open(alias)
                .unwrap();
            let busy = create(
                select_fixture(&disk, &selection, &raw),
                requested,
                &options(VolumeFilesystem::None),
            )
            .unwrap_err();
            assert_eq!(busy.kind(), io::ErrorKind::ResourceBusy, "{busy}");
            drop(held);
        }
        let parent_raw = raw_path(&disk.device);
        let mut conflicting_keys = vec![&path, &raw, &block];
        if partitioned {
            conflicting_keys.extend([&disk.device, &parent_raw]);
        }
        for keyfile in conflicting_keys {
            let conflict = CreationOptions {
                keyfiles: vec![keyfile.clone()],
                ..options(VolumeFilesystem::None)
            };
            assert!(disk.matches_backing());
            let error = create(
                select_fixture(&disk, &selection, &raw),
                requested,
                &conflict,
            )
            .unwrap_err();
            assert!(error.to_string().contains("keyfile"), "{error}");
        }
        for size in ["max", "1"] {
            assert!(disk.matches_backing());
            assert!(
                !cli_create(CLI, &raw, "hidden", "fat", size)
                    .status
                    .success()
            );
        }
        assert!(
            outer == fs::read(&path).unwrap(),
            "a rejected selection changed the host"
        );
        assert!(disk.matches_backing());
        create_on_fixture(
            &disk,
            &selection,
            &raw,
            "hidden",
            "fat",
            &requested.to_string(),
        );
        let now = fs::read(&path).unwrap();
        let data = start + HOST - 2 * SLOT - rounded as usize;
        assert_eq!(&now[..start + SLOT], &outer[..start + SLOT]);
        assert_eq!(&now[start + 2 * SLOT..data], &outer[start + 2 * SLOT..data]);
        let reserved = data + hidden_data_size(rounded) as usize;
        assert_eq!(
            &now[reserved..start + HOST - SLOT],
            &outer[reserved..start + HOST - SLOT]
        );
        assert_eq!(&now[start + HOST..], &outer[start + HOST..]);
        for backup in [false, true] {
            let volume = Volume::open_read_only_device(
                &block,
                HIDDEN.as_bytes(),
                &open(Prf::Sha256, backup),
                selection.registry_id(),
            )
            .unwrap();
            assert_eq!(volume.len(), hidden_data_size(rounded));
            assert_eq!(volume.sector_size(), sector);
        }
        assert!(disk.matches_backing());
        let hidden = Volume::open_writable_device(
            &block,
            HIDDEN.as_bytes(),
            &open(Prf::Sha256, false),
            selection.registry_id(),
        )
        .unwrap();
        let mountpoint = tempfile::tempdir().unwrap();
        let mut mounted = mount::mount(Arc::new(hidden), mountpoint.path()).unwrap();
        fs::write(
            mounted.mount_point().join("private.txt"),
            b"hidden contents",
        )
        .unwrap();
        mounted.detach().unwrap();
        drop(mounted);
        assert!(disk.matches_backing());
        format_outer_and_write(&block, Some(selection.registry_id())).unwrap();
        assert!(disk.matches_backing());
        verify_reference_markers(&block);
        let stale = select_fixture(&disk, &selection, &raw);
        drop(disk);
        let after = fs::read(&path).unwrap();
        assert_eq!(&original[..start], &after[..start]);
        assert_eq!(&original[start + HOST..], &after[start + HOST..]);
        let replacement = support::AttachedImage::attach(&path, sector);
        assert!(replacement.matches_backing());
        assert_eq!(
            create(stale, requested, &options(VolumeFilesystem::None))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        drop(replacement);
        assert!(
            after == fs::read(&path).unwrap(),
            "stale selection changed the reattached image"
        );
    }
}
