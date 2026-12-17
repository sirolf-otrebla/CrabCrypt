#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct Profile {
    root: PathBuf,
    sources: [PathBuf; 2],
    mounts: [PathBuf; 2],
}

impl Profile {
    fn reference(&self) -> Command {
        let mut command = Command::new("veracrypt");
        command
            .arg("-t")
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("CRABCRYPT_INTEROP_MOUNT", &self.mounts[0])
            .env("LC_ALL", "C");
        command
    }

    fn mounted(&self, index: usize) -> io::Result<bool> {
        Ok(fs::metadata(&self.mounts[index])?.dev() != fs::metadata(&self.root)?.dev())
    }

    fn unmount(&self, index: usize) -> io::Result<()> {
        let result = self
            .reference()
            .args(["--non-interactive", "--unmount"])
            .arg(&self.sources[index])
            .output()?;
        if !result.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&result.stderr).into_owned(),
            ));
        }
        Ok(())
    }

    fn cleanup(&self) -> io::Result<()> {
        let mut outcome = Ok(());
        for index in 0..self.mounts.len() {
            let release = self
                .mounted(index)
                .and_then(|mounted| if mounted { self.unmount(index) } else { Ok(()) });
            outcome = outcome.and(release);
        }
        for source in &self.sources {
            let release = Command::new("python3")
                .arg("tests/cleanup_veracrypt_fixture.py")
                .arg(source)
                .arg(&self.mounts[0])
                .env("XDG_CONFIG_HOME", self.root.join("config"))
                .status()
                .and_then(|status| {
                    if status.success() {
                        Ok(())
                    } else {
                        Err(io::Error::other(
                            "Could not release the cache test fixture.",
                        ))
                    }
                });
            outcome = outcome.and(release);
        }
        outcome
    }

    fn exercise(&self, cache: bool, keyfile: &Path) -> io::Result<()> {
        let preferences = format!(
            "<VeraCrypt><configuration><config key=\"CachePasswords\">{}</config></configuration></VeraCrypt>",
            u8::from(cache)
        );
        fs::write(
            self.root.join("config/VeraCrypt/Configuration.xml"),
            preferences,
        )?;
        let batch = with_input(
            self.reference().args([
                "--load-preferences",
                "--auto-mount=favorites",
                "--hash=sha512",
                "--pim=1",
                "--protect-hidden=no",
            ]),
            format!("\n{}\n\n", keyfile.display()).as_bytes(),
        )?;
        let prompts = String::from_utf8_lossy(&batch.stdout)
            .matches("Enter password for ")
            .count();
        if !self.mounted(0)? || self.mounted(1)? != cache || prompts != if cache { 1 } else { 2 } {
            return Err(io::Error::other(format!(
                "CachePasswords={cache}: {} prompts. {} {}",
                prompts,
                String::from_utf8_lossy(&batch.stdout),
                String::from_utf8_lossy(&batch.stderr)
            )));
        }
        if cache {
            if !batch.status.success() {
                return Err(io::Error::other(
                    String::from_utf8_lossy(&batch.stderr).into_owned(),
                ));
            }
            self.unmount(1)?;
            let next = with_input(
                self.reference()
                    .args([
                        "--load-preferences",
                        "--non-interactive",
                        "--mount",
                        "--stdin",
                        "--hash=sha512",
                        "--pim=1",
                        "--keyfiles=",
                        "--mount-options=ro",
                        "--protect-hidden=no",
                    ])
                    .arg(&self.sources[1])
                    .arg(&self.mounts[1]),
                b"\n",
            )?;
            if next.status.success()
                || !String::from_utf8_lossy(&next.stderr)
                    .contains("No password or keyfile specified")
                || !self.mounted(0)?
                || self.mounted(1)?
            {
                return Err(io::Error::other(format!(
                    "Unexpected result from separate VeraCrypt process: {}",
                    String::from_utf8_lossy(&next.stderr)
                )));
            }
        }
        Ok(())
    }
}

fn with_input(command: &mut Command, input: &[u8]) -> io::Result<Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(input)?;
    child.wait_with_output()
}

#[test]
#[ignore = "requires VeraCrypt 1.26.31 on PATH to mount disposable favorites"]
fn unix_cache_reuses_keyfile_only_credentials_within_an_opted_in_favorites_batch() -> io::Result<()>
{
    let _transaction = support::veracrypt_mount_lock();
    let directory = tempfile::tempdir_in("/private/tmp")?;
    let root = directory.path().canonicalize()?;
    let profile = Profile {
        sources: [root.join("first.hc"), root.join("second.hc")],
        mounts: [root.join("first"), root.join("second")],
        root,
    };
    let config = profile.root.join("config/VeraCrypt");
    fs::create_dir_all(&config)?;
    let keyfile = profile.root.join("synthetic.key");
    fs::copy("tests/fixtures/example.key", &keyfile)?;
    let mut favorites = String::from("<VeraCrypt><favorites>");
    for (source, mount) in profile.sources.iter().zip(&profile.mounts) {
        fs::copy("tests/fixtures/keyfile.hc", source)?;
        fs::create_dir(mount)?;
        favorites.push_str(&format!(
            "<volume mountpoint=\"{}\" readonly=\"1\">{}</volume>",
            mount.display(),
            source.display()
        ));
    }
    favorites.push_str("</favorites></VeraCrypt>");
    fs::write(config.join("Favorite Volumes.xml"), favorites)?;
    for cache in [false, true] {
        let result = profile.exercise(cache, &keyfile);
        if let Err(error) = profile.cleanup() {
            return Err(io::Error::other(format!(
                "{}: {error}",
                directory.keep().display()
            )));
        }
        result?;
    }
    Ok(())
}
