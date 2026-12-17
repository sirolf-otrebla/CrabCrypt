use super::*;
use serde_json::json;

#[test]
fn xml_preserves_filenames_folders_and_per_entry_options() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join(" Å archive\t&amp; <2>\r\n ");
    fs::write(&file, []).unwrap();
    let escaped = file
        .display()
        .to_string()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let xml = format!(
        "<VeraCrypt><favorites><volume mountpoint=\"/ü\t\r\n&#10;folder &amp;amp;\" slotnumber=\"17\" readonly=\"2\" system=\"1\">{escaped}</volume><volume>{escaped}</volume></favorites></VeraCrypt>"
    );
    let mut entries = super::xml::read(&xml).unwrap().into_iter();
    let entry = entries.next().unwrap();
    assert!(entry.matches_mount_point(Path::new("/ü\t\r\n\nfolder &amp;")));
    assert!(!entry.matches_mount_point(Path::new("")));
    let first = entry.resolve().unwrap();
    assert_eq!(
        first.path.canonicalize().unwrap(),
        file.canonicalize().unwrap()
    );
    assert_eq!(
        first.mount_point.as_deref(),
        Some(Path::new("/ü\t\r\n\nfolder &amp;"))
    );
    assert_eq!(
        (first.slot, first.read_only, first.system_scope),
        (Some(17), true, Some(true))
    );
    let entry = entries.next().unwrap();
    assert!(entry.matches_mount_point(Path::new("")));
    assert!(!entry.matches_mount_point(directory.path()));
    let second = entry.resolve().unwrap();
    assert_eq!(second.mount_point.as_deref(), Some(Path::new("")));
    assert_eq!(
        (second.slot, second.read_only, second.system_scope),
        (None, false, Some(false))
    );
    assert!(entries.next().is_none());
}

#[test]
fn native_profile_precedes_xml_including_after_removing_all_favorites() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let xdg = home.join("config");
    let xml = xdg.join("VeraCrypt/Favorite Volumes.xml");
    fs::create_dir_all(xml.parent().unwrap()).unwrap();
    fs::write(
        &xml,
        "<VeraCrypt><favorites><volume>/reference</volume></favorites></VeraCrypt>",
    )
    .unwrap();
    assert_eq!(
        load_profile(home, Some(&xdg)).unwrap()[0].path(),
        Some(Path::new("/reference"))
    );

    #[cfg(target_os = "macos")]
    let native = home.join("Library/Application Support/CrabCrypt/Favorites.json");
    #[cfg(target_os = "linux")]
    let native = xdg.join("CrabCrypt/Favorites.json");
    fs::create_dir_all(native.parent().unwrap()).unwrap();
    let volume = home.join("blå space%2F.hc");
    fs::write(&volume, []).unwrap();
    let json = json!([{"source":{"file":{"_0": format!("file://{}/bl%C3%A5%20space%252F.hc", home.display())}},
        "readOnly": false, "slot":4, "systemScope":true,"mountPoint":"file:///Volumes/veracrypt%20custom",
        "originalPath":"/unused-export-source","lastDevicePath":"/dev/disk1","password":"ignored","pim":444}]);
    fs::write(&native, json.to_string()).unwrap();
    let entry = load_profile(home, Some(&xdg))
        .unwrap()
        .pop()
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(entry.path, volume.canonicalize().unwrap());
    assert_eq!(entry.mount_point, Some("/Volumes/veracrypt custom".into()));
    assert_eq!(entry.slot, Some(4));
    assert!(!entry.read_only);
    assert_eq!(entry.system_scope, Some(true));
    assert_eq!(entry.device_id, None);
    fs::write(&native, "[]").unwrap();
    assert!(load_profile(home, Some(&xdg)).unwrap().is_empty());
    fs::write(&native, "{").unwrap();
    assert!(load_profile(home, Some(&xdg)).is_err());
}

#[test]
fn native_unverified_disk_requires_selection_even_with_a_last_device_path() {
    let entry: Favorite =
        serde_json::from_value(json!({"source":{"unverifiedDisk":{"_0":"/dev/disk123"}},
        "lastDevicePath":"/dev/disk2", "readOnly":true}))
        .unwrap();
    assert!(entry.path().is_none());
    assert!(
        entry
            .resolve()
            .err()
            .unwrap()
            .to_string()
            .contains("verify")
    );
}

#[test]
fn invalid_slot_on_later_entry_leaves_preceding_favorites_available() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let entries = xml::read(&format!(
        "<VeraCrypt><favorites><volume>{}</volume><volume slotnumber=\"65\">later</volume></favorites></VeraCrypt>",
        file.path().display()
    )).unwrap();
    let mut entries = entries.into_iter();
    assert!(entries.next().unwrap().resolve().is_ok());
    assert!(
        entries
            .next()
            .unwrap()
            .resolve()
            .err()
            .unwrap()
            .to_string()
            .contains("slot")
    );
}

#[cfg(target_os = "macos")]
#[test]
fn reference_default_maps_to_slot_and_bare_bsd_paths_require_selection() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let text = format!(
        "<VeraCrypt><favorites><volume mountpoint=\"/Volumes/veracrypt7\">{}</volume><volume>/dev/rdisk234s1</volume></favorites></VeraCrypt>",
        file.path().display()
    );
    let mut entries = xml::read(&text).unwrap().into_iter();
    let automatic = entries.next().unwrap().resolve().unwrap();
    assert_eq!((automatic.slot, automatic.mount_point), (Some(7), None));
    assert!(
        entries
            .next()
            .unwrap()
            .resolve()
            .err()
            .unwrap()
            .to_string()
            .contains("verify")
    );

    let entry: Favorite = serde_json::from_value(json!({"source":{"file":{"_0":format!("file://{}", file.path().display())}},
        "readOnly":true,"originalFolder":"/Volumes/veracrypt8","mountPoint":"file:///Volumes/veracrypt8","slot":6})).unwrap();
    assert!(entry.matches_mount_point(Path::new("/Volumes/actual folder")));
    assert!(!entry.matches_mount_point(Path::new("")));
    let automatic = entry.resolve().unwrap();
    assert_eq!((automatic.slot, automatic.mount_point), (Some(6), None));
}
