#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::{headers::Target, media_uuid};
use std::{fs::File, os::unix::fs::FileExt, path::PathBuf};
use support::AttachedImage;

#[test]
#[ignore = "attaches a private GPT image twice, read-only"]
fn media_uuid_survives_reattachment_but_an_old_registry_id_does_not() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("persistent-id.img");
    let headers = include_bytes!("fixtures/system.gpt");
    let last_lba = u64::from_le_bytes(headers[544..552].try_into().unwrap());
    let image = File::create_new(&path).unwrap();
    image.set_len((last_lba + 1) * 512).unwrap();
    for (index, lba) in [(0, 0), (1, 1), (2, 2), (2, last_lba - 32), (3, last_lba)] {
        image
            .write_all_at(&headers[index * 512..(index + 1) * 512], lba * 512)
            .unwrap();
    }
    drop(image);

    let mut prior_id = None;
    for _ in 0..2 {
        let disk = AttachedImage::attach_read_only(&path, 512);
        let partition = PathBuf::from(format!("{}s1", disk.device.display()));
        let Target::Device(_, id) = Target::select(&partition).unwrap() else {
            panic!("the test partition has no IOMedia registry ID");
        };
        let name = partition.file_name().unwrap().to_str().unwrap();
        let raw = partition.with_file_name(format!("r{name}"));
        assert_eq!(media_uuid(&raw, id), media_uuid(&partition, id));
        assert_eq!(media_uuid(&temp.path().join(name), id), None);
        // Unique partition GUID encoded in little-endian GPT fields in system.gpt.
        assert_eq!(
            media_uuid(&partition, id).as_deref(),
            Some("8D8C511E-B94D-4E5C-9055-6E5946B0114F")
        );
        if let Some(stale) = prior_id {
            assert_ne!(id, stale);
            assert_eq!(media_uuid(&partition, stale), None);
        }
        prior_id = Some(id);
    }
}
