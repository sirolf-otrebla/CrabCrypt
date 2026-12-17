use crabcrypt::{OpenOptions, Prf, Volume};
use std::{fs, path::Path};

#[cfg(target_os = "macos")]
#[allow(dead_code)]
mod support;

fn options(prf: Prf, pim: u32, backup: bool) -> OpenOptions {
    OpenOptions {
        prf: Some(prf),
        pim,
        backup,
        ..Default::default()
    }
}

#[test]
fn inspect_reports_cascade_key_sizes_and_backup_selection() {
    let volume = Volume::open(
        Path::new("tests/fixtures/cascade-argon2.hc"),
        b"crabcrypt-cascade-test-password",
        &options(Prf::Argon2id, 1, true),
    )
    .unwrap();
    let state = volume.properties().unwrap();
    assert_eq!(state["volume_type"], "normal");
    assert_eq!(state["hidden_protection"], "disabled");
    assert_eq!(state["read_only"], true);
    assert_eq!(state["bytes"], 48 * 1024);
    assert_eq!(state["sector_size"], 512);
    assert_eq!(state["cipher"], "Kuznyechik-Serpent-Camellia");
    assert_eq!(state["kdf"], "argon2id");
    assert_eq!(state["dynamic_pim"], true);
    assert_eq!(state["mode"], "XTS");
    assert_eq!(state["key_size_bits"], 768);
    assert_eq!(state["secondary_key_size_bits"], 768);
    assert_eq!(state["block_size_bits"], 128);
    assert_eq!(state["format_version"], 2);
    assert_eq!(state["backup_header_available"], true);
    assert_eq!(state["header_used"], "backup");
    assert_eq!(state["bytes_read"], 0);
    assert_eq!(state["bytes_written"], 0);
}

#[test]
fn counters_report_successful_plaintext_io_and_the_hidden_latch() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("outer-hidden.hc");
    fs::copy("tests/fixtures/outer-hidden.hc", &image).unwrap();
    let hidden = options(Prf::Sha256, 2, false);
    let hidden_password = b"crabcrypt-hidden-test-password";
    let volume = Volume::open_writable_protected(
        &image,
        b"crabcrypt-outer-test-password",
        &options(Prf::Sha512, 1, false),
        None,
        hidden_password,
        &hidden,
    )
    .unwrap();
    let state = volume.properties().unwrap();
    assert_eq!(state["volume_type"], "outer");
    assert_eq!(state["hidden_protection"], "enabled");
    assert_eq!(state["header_used"], "primary");
    assert_eq!(state["read_only"], false);
    assert_eq!(volume.read_at(volume.len() - 3, &mut [0; 512]).unwrap(), 3);
    assert_eq!(volume.read_at(volume.len(), &mut [0; 2]).unwrap(), 0);
    assert_eq!(volume.write_at(1, b"abcde").unwrap(), 5);
    assert!(volume.write_at(volume.len(), b"x").is_err());
    assert!(volume.write_at(128 * 1024, b"x").is_err());
    assert!(volume.write_at(1, b"x").is_err());
    let state = volume.properties().unwrap();
    assert_eq!(state["hidden_protection"], "triggered");
    assert_eq!(state["volume_type"], "outer");
    assert_eq!(state["bytes_read"], 3);
    assert_eq!(state["bytes_written"], 5);
    drop(volume);
    let hidden_volume = Volume::open(&image, hidden_password, &hidden).unwrap();
    let state = hidden_volume.properties().unwrap();
    assert_eq!(state["volume_type"], "hidden");
    assert_eq!(state["hidden_protection"], "not_applicable");
    assert_eq!(state["bytes_read"], 0);
    assert_eq!(state["bytes_written"], 0);
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "compares properties with the installed VeraCrypt on temporary fixture copies"]
fn properties_match_veracrypt_mounted_volumes() {
    use std::{collections::HashMap, io, process::Command};
    let directory = tempfile::tempdir().unwrap();
    for (name, password, prf, pim, backup) in [
        ("test.sha512.hc", "test", Prf::Sha512, 0, false),
        (
            "outer-hidden.hc",
            "crabcrypt-hidden-test-password",
            Prf::Sha256,
            2,
            false,
        ),
        (
            "cascade-argon2.hc",
            "crabcrypt-cascade-test-password",
            Prf::Argon2id,
            1,
            true,
        ),
    ] {
        let path = directory.path().join(name);
        fs::copy(Path::new("tests/fixtures").join(name), &path).unwrap();
        let volume = Volume::open(&path, password.as_bytes(), &options(prf, pim, backup)).unwrap();
        let state = volume.properties().unwrap();
        drop(volume);
        support::with_veracrypt_credentials(
            &path,
            password,
            &[
                &format!("--hash={prf}"),
                &format!("--pim={pim}"),
                "--keyfiles=",
            ],
            Some(if backup { "ro,headerbak" } else { "ro" }),
            |_mount| {
                let output = Command::new("veracrypt")
                    .args(["-t", "--non-interactive", "--volume-properties"])
                    .arg(&path)
                    .output()?;
                if !output.status.success() {
                    return Err(io::Error::other(
                        String::from_utf8_lossy(&output.stderr).into_owned(),
                    ));
                }
                let stdout = String::from_utf8_lossy(&output.stdout);
                let fields: HashMap<_, _> =
                    stdout.lines().filter_map(|s| s.split_once(": ")).collect();
                let yes_no = |field: &str| if state[field] == true { "Yes" } else { "No" };
                for (name, value) in [
                    ("Type", state["volume_type"].as_str().unwrap().to_owned()),
                    ("KDF", state["kdf_name"].as_str().unwrap().to_owned()),
                    (
                        "Encryption Algorithm",
                        state["cipher"].as_str().unwrap().to_owned(),
                    ),
                    (
                        "Primary Key Size",
                        format!("{} bits", state["key_size_bits"]),
                    ),
                    (
                        "Secondary Key Size (XTS Mode)",
                        format!("{} bits", state["secondary_key_size_bits"]),
                    ),
                    ("Block Size", format!("{} bits", state["block_size_bits"])),
                    (
                        "Mode of Operation",
                        state["mode"].as_str().unwrap().to_owned(),
                    ),
                    ("Volume Format Version", state["format_version"].to_string()),
                    ("Read-Only", yes_no("read_only").to_owned()),
                    (
                        "Embedded Backup Header",
                        yes_no("backup_header_available").to_owned(),
                    ),
                    (
                        "Hidden Volume Protected",
                        if state["hidden_protection"] == "not_applicable" {
                            "N/A"
                        } else {
                            "No"
                        }
                        .to_owned(),
                    ),
                ] {
                    if fields.get(name).map(|s| s.to_ascii_lowercase())
                        != Some(value.to_ascii_lowercase())
                    {
                        return Err(io::Error::other(format!(
                            "{name}: expected {value}, VeraCrypt reported {stdout}"
                        )));
                    }
                }
                Ok(())
            },
        );
    }
}
