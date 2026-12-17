#![cfg(target_os = "macos")]

use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

struct Profile {
    home: tempfile::TempDir,
    sources: [PathBuf; 2],
}

impl Profile {
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
        command
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join("config"));
        command
    }

    fn mount(&self, password: &[u8], options: &[&str]) -> String {
        let mut child = self
            .command()
            .args([
                "-t",
                "--auto-mount=favorites",
                "--non-interactive",
                "--stdin",
                "--hash=SHA-512",
            ])
            .args(options)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(password).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn status(&self, source: &Path) -> Value {
        let output = self
            .command()
            .args(["list", "--verbose"])
            .arg(source)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut records: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(records.len(), 1);
        records.pop().unwrap()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        for source in &self.sources {
            let _ = self.command().arg("dismount").arg(source).output();
        }
    }
}

#[test]
#[ignore = "mounts two disposable VeraCrypt favorites through macOS DiskImages"]
fn text_cache_requires_opt_in_and_expires_at_the_end_of_the_favorites_batch() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().canonicalize().unwrap();
    let sources = [root.join("one.hc"), root.join("two.hc")];
    let config = root.join("config/VeraCrypt");
    fs::create_dir_all(&config).unwrap();
    let keyfile = root.join("test.key");
    fs::copy("tests/fixtures/example.key", &keyfile).unwrap();
    let effective =
        crabcrypt::effective_unix_password(b"", std::slice::from_ref(&keyfile)).unwrap();
    let mut favorites = String::from("<VeraCrypt><favorites>");
    for source in &sources {
        fs::copy("tests/fixtures/keyfile.hc", source).unwrap();
        let point = source.with_extension("mount");
        fs::create_dir(&point).unwrap();
        favorites += &format!(
            "<volume mountpoint=\"{}\">{}</volume>",
            point.display(),
            source.display()
        );
    }
    favorites += "</favorites></VeraCrypt>";
    fs::write(config.join("Favorite Volumes.xml"), favorites).unwrap();
    let profile = Profile { home, sources };
    for enabled in [false, true] {
        fs::write(config.join("Configuration.xml"), format!(
            "<VeraCrypt><configuration><config key=\"CachePasswords\">{}</config><config key=\"MountVolumesReadOnly\">1</config><config key=\"FilesystemOptions\">noexec,nodev</config></configuration></VeraCrypt>", u8::from(enabled)
        )).unwrap();
        let mut batch = profile
            .command()
            .args([
                "-t",
                "--load-preferences",
                "--auto-mount=favorites",
                "--hash=sha512",
                "--pim=1",
                "--protect-hidden=no",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        write!(batch.stdin.take().unwrap(), "\n{}\n\n", keyfile.display()).unwrap();
        let result = batch.wait_with_output().unwrap();
        assert_eq!(
            result.status.success(),
            enabled,
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&result.stdout)
                .matches("Enter password:")
                .count(),
            if enabled { 1 } else { 2 }
        );
        for output in [&result.stdout, &result.stderr] {
            assert!(
                !output
                    .windows(effective.len())
                    .any(|bytes| bytes == effective.as_slice())
            );
        }
        assert_eq!(profile.status(&profile.sources[0])["read_only"], true);
        if enabled {
            assert_eq!(profile.status(&profile.sources[1])["read_only"], true);
            assert!(
                profile
                    .command()
                    .arg("dismount")
                    .arg(&profile.sources[1])
                    .status()
                    .unwrap()
                    .success()
            );
            let fresh = profile
                .command()
                .args([
                    "-t",
                    "--load-preferences",
                    "--non-interactive",
                    "--mount",
                    "--pim=1",
                    "--hash=sha512",
                    "--keyfiles=",
                ])
                .arg(&profile.sources[1])
                .output()
                .unwrap();
            assert!(!fresh.status.success());
            assert!(
                String::from_utf8_lossy(&fresh.stderr)
                    .to_lowercase()
                    .contains("password")
            );
            let fresh_batch = profile
                .command()
                .args([
                    "-t",
                    "--load-preferences",
                    "--non-interactive",
                    "--auto-mount=favorites",
                    "--pim=1",
                    "--hash=sha512",
                    "--keyfiles=",
                ])
                .output()
                .unwrap();
            assert!(!fresh_batch.status.success());
            assert!(
                String::from_utf8_lossy(&fresh_batch.stderr)
                    .to_lowercase()
                    .contains("password")
            );
        }
        assert!(
            !profile
                .command()
                .arg("list")
                .arg(&profile.sources[1])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            profile
                .command()
                .arg("dismount")
                .arg(&profile.sources[0])
                .status()
                .unwrap()
                .success()
        );
    }
}

#[test]
#[ignore = "mounts disposable hidden-volume favorites through macOS DiskImages"]
fn hidden_kdf_is_used_only_for_favorites_that_request_protection() {
    use std::os::unix::fs::MetadataExt;

    for (hidden_credentials, writable_protection) in [
        (&[][..], "disabled"),
        (
            &[
                "--protection-password=crabcrypt-hidden-test-password",
                "--protection-pim=2",
            ][..],
            "enabled",
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().canonicalize().unwrap();
        let sources = [root.join("read-only.hc"), root.join("writable.hc")];
        let mount_point = root.join("read-only");
        fs::create_dir(&mount_point).unwrap();
        let config = root.join("config/VeraCrypt");
        fs::create_dir_all(&config).unwrap();
        for source in &sources {
            fs::copy("tests/fixtures/outer-hidden.hc", source).unwrap();
        }
        fs::write(
            config.join("Favorite Volumes.xml"),
            format!(
                r#"<VeraCrypt><favorites><volume readonly="1" mountpoint="{}">{}</volume><volume mountpoint="">{}</volume></favorites></VeraCrypt>"#,
                mount_point.display(),
                sources[0].display(),
                sources[1].display(),
            ),
        )
        .unwrap();
        let profile = Profile { home, sources };
        let mut options = vec!["--pim=1", "--protection-hash=sha256"];
        options.extend_from_slice(hidden_credentials);
        profile.mount(b"crabcrypt-outer-test-password\n", &options);
        let read_only = profile.status(&profile.sources[0]);
        let writable = profile.status(&profile.sources[1]);
        assert_eq!(read_only["read_only"], true);
        assert_eq!(read_only["hidden_protection"], "disabled");
        assert_eq!(read_only["mount_point"], mount_point.to_str().unwrap());
        assert_ne!(
            fs::metadata(&mount_point).unwrap().dev(),
            fs::metadata(&root).unwrap().dev()
        );
        fs::read_dir(&mount_point).unwrap();
        assert_eq!(writable["read_only"], false);
        assert_eq!(writable["hidden_protection"], writable_protection);
        assert_eq!(writable["mount_point"], "");
        for source in &profile.sources {
            let eject = profile
                .command()
                .arg("dismount")
                .arg(source)
                .output()
                .unwrap();
            assert!(
                eject.status.success(),
                "{}",
                String::from_utf8_lossy(&eject.stderr)
            );
        }
    }
}

#[test]
#[ignore = "attaches disposable filesystem and raw fixture images using macOS DiskImages"]
fn xml_and_native_favorites_mount_and_skip_live_sources() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().canonicalize().unwrap();
    let sources = [root.join("räven & archive.hc"), root.join("raw copy.hc")];
    for source in &sources {
        fs::copy("tests/fixtures/test.sha512.hc", source).unwrap();
    }
    let point = root.join("custom folder");
    fs::create_dir(&point).unwrap();
    let profile = Profile { home, sources };
    let [file, raw] = &profile.sources;
    let xml = root.join("config/VeraCrypt/Favorite Volumes.xml");
    fs::create_dir_all(xml.parent().unwrap()).unwrap();
    let xml_entries = format!(
        "<VeraCrypt><favorites><volume mountpoint=\"{}\" readonly=\"1\">{}</volume><volume mountpoint=\"\">{}</volume></favorites></VeraCrypt>",
        point.display(),
        file.display().to_string().replace('&', "&amp;"),
        raw.display()
    );
    fs::write(&xml, &xml_entries).unwrap();
    profile.mount(b"test\n", &[]);
    let regular = profile.status(file);
    let attached = profile.status(raw);
    assert_eq!(regular["mount_point"], point.to_str().unwrap());
    assert_eq!(regular["read_only"], true);
    assert_eq!(fs::read(point.join("DUMMY.TXT")).unwrap(), b"Dummy");
    assert_eq!(attached["mount_point"], "");
    assert_eq!(attached["read_only"], false);
    assert_ne!(regular["slot"], attached["slot"]);
    assert!(
        profile
            .mount(b"wrong password for already mounted favorites\n", &[])
            .is_empty()
    );
    fs::write(
        &xml,
        xml_entries.replace(point.to_str().unwrap(), "/unused-folder"),
    )
    .unwrap();
    let notice = profile.mount(b"wrong password\n", &[]);
    assert!(notice.contains(file.to_str().unwrap()) && notice.contains("already mounted"));
    assert_eq!(profile.status(file)["session_id"], regular["session_id"]);
    assert_eq!(profile.status(raw)["session_id"], attached["session_id"]);

    let output = profile.command().arg("dismount").arg(raw).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let native = root.join("Library/Application Support/CrabCrypt/Favorites.json");
    fs::create_dir_all(native.parent().unwrap()).unwrap();
    fs::write(
        &native,
        json!([{"source":{"file":{"_0":format!("file://{}/raw%20copy.hc", root.display())}},
        "mountPoint":"file:///unused-folder","slot":attached["slot"],"readOnly":false}])
        .to_string(),
    )
    .unwrap();
    fs::write(&xml, "<VeraCrypt><favorites><volume>missing").unwrap();
    profile.mount(b"test\n", &["--filesystem=none", "-m", "ro"]);
    let selected = profile.status(raw);
    assert_eq!(selected["slot"], attached["slot"]);
    assert_eq!(selected["mount_point"], "");
    assert_eq!(selected["read_only"], true);
}
