#![cfg(target_os = "macos")]

#[allow(dead_code)]
mod support;

use crabcrypt::{OpenOptions, Prf, Volume, mount};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const WORKER_TIMEOUT: Duration = Duration::from_secs(30);
struct Worker(Child);

impl Worker {
    fn signal(&self, signal: i32) -> io::Result<()> {
        if unsafe { libc::kill(self.0.id() as i32, signal) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + WORKER_TIMEOUT;
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "worker did not stop",
                ));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn events(&mut self) -> impl Fn() -> Value + use<> {
        let stdout = self.0.stdout.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            for event in BufReader::new(stdout).lines() {
                if sender.send(event).is_err() {
                    break;
                }
            }
        });
        move || {
            let line = receiver
                .recv_timeout(WORKER_TIMEOUT)
                .expect("worker event")
                .unwrap();
            serde_json::from_str(&line).unwrap()
        }
    }

    fn verify_eject_after_source_disconnect(read_write: bool, device_only: bool) -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let host_path = temp.path().join("host");
        let host_image = temp.path().join("host.dmg");
        fs::create_dir(&host_path)?;
        assert!(
            Command::new("/usr/bin/hdiutil")
                .args([
                    "create",
                    "-size",
                    "16m",
                    "-fs",
                    "HFS+",
                    "-volname",
                    "Disposable Host",
                ])
                .arg(&host_image)
                .output()?
                .status
                .success()
        );
        let host = support::AttachedImage::attach_image_at(&host_image, &host_path);
        let fixture = Path::new("tests/fixtures/test.sha512.hc");
        let container = host_path.join("encrypted.hc");
        fs::copy(fixture, &container)?;
        File::options().write(true).open(&container)?.sync_all()?;
        let mut worker = Worker(
            Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
                .arg("mount")
                .arg(&container)
                .args(device_only.then_some("--no-filesystem"))
                .args([
                    if read_write {
                        "--read-write"
                    } else {
                        "--read-only"
                    },
                    "--app-events",
                    "--app-eject-events",
                    "--password-stdin",
                    "--prf",
                    "sha512",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        worker.0.stdin.take().unwrap().write_all(b"test")?;
        let next = worker.events();
        assert_eq!(next()["event"], "unlocking");
        assert_eq!(next()["event"], "attaching");
        let mounted = next();
        assert_eq!(mounted["event"], "mounted", "{mounted}");
        let device = Path::new(mounted["device"].as_str().unwrap());
        let point = Path::new(mounted["mount_point"].as_str().unwrap());
        let client = if device_only {
            File::open(device.with_file_name(format!(
                "r{}",
                device.file_name().unwrap().to_string_lossy()
            )))?
        } else {
            File::open(point.join("Dummy.txt"))?
        };
        let bridge = (!device_only && read_write).then(|| {
            backing_for(point)
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .to_owned()
        });
        assert!(host.matches_backing());
        assert!(
            Command::new("/usr/bin/hdiutil")
                .args(["detach", "-force"])
                .arg(&host.device)
                .status()?
                .success()
        );
        assert_eq!(next()["event"], "source_disconnected");
        let slot = mounted["slot"].to_string();
        let list = || {
            Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
                .args(["list", "--slot", &slot])
                .output()
        };
        if device_only {
            let busy = next();
            assert_eq!(busy["kind"], "busy", "{busy}");
            let status: Vec<Value> = serde_json::from_slice(&list()?.stdout)?;
            assert_eq!(status[0]["session_id"], mounted["session_id"]);
            assert_eq!(status[0]["source_disconnected"], true);
            drop(client);
        }
        let detached = next();
        assert_eq!(detached["event"], "public_disk_detached", "{detached}");
        let report = next();
        assert_eq!(report["kind"], "ejected_with_error", "{report}");
        let detail = report["detail"].as_str().unwrap();
        assert!(
            detail.contains(
                "The encrypted container is no longer accessible from its host filesystem."
            ),
            "{report}"
        );
        assert_eq!(
            detail.contains("Final write to the encrypted volume failed"),
            read_write
        );
        assert!(
            !worker.wait()?.success(),
            "lost the source disconnection diagnostic"
        );
        assert!(!list()?.status.success(), "lost source still listed");
        if let Some(bridge) = bridge {
            assert!(!bridge.exists(), "private mount survived disconnect");
        }
        if !device_only {
            assert!(!point.exists(), "public mount survived disconnect");
        }
        drop(host);

        let _host = support::AttachedImage::attach_image_at(&host_image, &host_path);
        if device_only || !read_write {
            assert_eq!(fs::read(container)?, fs::read(fixture)?);
        } else {
            let volume = Volume::open(
                &container,
                b"test",
                &OpenOptions {
                    prf: Some(Prf::Sha512),
                    ..Default::default()
                },
            )?;
            let reader = tempfile::tempdir()?;
            let mut reopened = mount::mount(Arc::new(volume), reader.path())?;
            let saved = fs::read(reopened.mount_point().join("Dummy.txt"));
            reopened.detach()?;
            assert_eq!(saved?, b"Dummy");
        }
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.signal(libc::SIGTERM);
            if self.wait().is_err() && self.0.kill().is_ok() {
                let _ = self.wait();
            }
        }
    }
}

fn attached_images() -> Vec<plist::Value> {
    let command = Command::new("/usr/bin/hdiutil")
        .args(["info", "-plist"])
        .output()
        .unwrap();
    assert!(command.status.success());
    let info = plist::Value::from_reader(io::Cursor::new(command.stdout)).unwrap();
    info.into_dictionary()
        .unwrap()
        .remove("images")
        .unwrap()
        .into_array()
        .unwrap()
}

fn backing_for(point: &Path) -> PathBuf {
    for image in attached_images() {
        let image = image.as_dictionary().unwrap();
        let mounted_here = image["system-entities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entity| {
                entity
                    .as_dictionary()
                    .and_then(|record| record.get("mount-point"))
                    .and_then(plist::Value::as_string)
                    .map(Path::new)
                    == Some(point)
            });
        if mounted_here {
            return PathBuf::from(image["image-path"].as_string().unwrap());
        }
    }
    panic!("No disk image backs the test mount at {}", point.display());
}

#[test]
#[ignore = "exercises normal and forced eject with disposable macOS disk images"]
fn preserves_busy_writes_across_eject_paths() {
    enum Eject {
        DiskImages,
        Interrupt,
        Interactive(&'static [u8]),
    }
    let tmp = tempfile::tempdir().unwrap();
    let container = tmp.path().join("copy.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &container).unwrap();
    for (eject, filename) in [
        (Eject::DiskImages, "FINDER.TXT"),
        (Eject::Interrupt, "QUIT.TXT"),
        (Eject::Interactive(b"Y\n"), "YES.TXT"),
        (Eject::Interactive(b"\n"), "DEFAULT.TXT"),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_crabcrypt"));
        if matches!(eject, Eject::Interrupt) {
            command.arg("--no-hardware-crypto");
        }
        let mut worker = Worker(
            command
                .arg("mount")
                .arg(&container)
                .args([
                    "--read-write",
                    "--app-events",
                    "--password-stdin",
                    "--prf",
                    "sha512",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        worker.0.stdin.take().unwrap().write_all(b"test").unwrap();
        let next = worker.events();
        assert_eq!(next()["event"], "unlocking");
        assert_eq!(next()["event"], "attaching");
        let mounted = next();
        assert_eq!(mounted["event"], "mounted", "{mounted}");
        let point = Path::new(mounted["mount_point"].as_str().unwrap());
        assert_eq!(
            fs::metadata(point.parent().unwrap()).unwrap().mode() & 0o077,
            0
        );
        let backing = backing_for(point);
        let image_mount = backing.parent().unwrap();
        let private_root = image_mount.parent().unwrap();
        assert_eq!(fs::metadata(private_root).unwrap().mode() & 0o077, 0);
        assert_eq!(fs::metadata(private_root).unwrap().uid(), unsafe {
            libc::getuid()
        });
        assert_eq!(fs::metadata(image_mount).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&backing).unwrap().mode() & 0o777, 0o600);
        let sockets: Vec<_> = fs::read_dir(private_root)
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| entry.file_type().unwrap().is_socket())
            .collect();
        assert_eq!(sockets.len(), 1);
        assert_eq!(
            fs::metadata(sockets[0].path()).unwrap().mode() & 0o777,
            0o600
        );

        let mut open = File::create_new(point.join(filename)).unwrap();
        open.write_all(b"before busy eject; ").unwrap();
        let refused = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
            .args(["-t", "--non-interactive", "--dismount"])
            .arg(&container)
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(
            refused.stderr,
            b"Error: The volume is in use. Close files and applications using it, then retry unmounting.\n"
        );
        worker.signal(libc::SIGTERM).unwrap();
        let error = next();
        assert_eq!(error["kind"], "busy", "{error}");
        assert!(backing.exists());
        open.write_all(b"after busy eject").unwrap();
        match eject {
            Eject::DiskImages => {
                drop(open);
                assert!(
                    Command::new("/usr/bin/hdiutil")
                        .arg("detach")
                        .arg(point)
                        .status()
                        .unwrap()
                        .success()
                );
            }
            Eject::Interrupt => {
                drop(open);
                worker.signal(libc::SIGINT).unwrap();
            }
            Eject::Interactive(confirmation) => {
                let interactive_eject = |answer: &[u8]| {
                    let mut child = Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
                        .args(["-t", "--dismount"])
                        .arg(&container)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .unwrap();
                    child.stdin.take().unwrap().write_all(answer).unwrap();
                    let output = child.wait_with_output().unwrap();
                    assert_eq!(
                        output.stdout,
                        b"Volume contains files or folders being used by applications or system.\n\nForce unmount? (y=Yes/n=No) [Yes]: "
                    );
                    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
                    output.status.code()
                };
                for answer in [&b"n\n"[..], &b""[..]] {
                    assert_eq!(interactive_eject(answer), Some(1));
                    assert!(backing.exists());
                }
                open.sync_all().unwrap();
                assert_eq!(interactive_eject(confirmation), Some(0));
                drop(open);
            }
        }
        assert!(worker.wait().unwrap().success());
        assert!(!point.exists());
        assert!(!private_root.exists(), "the private bridge survived eject");

        let volume = Volume::open(
            &container,
            b"test",
            &OpenOptions {
                prf: Some(Prf::Sha512),
                ..Default::default()
            },
        )
        .unwrap();
        let reader = tempfile::tempdir().unwrap();
        let mut reopened = mount::mount(Arc::new(volume), reader.path()).unwrap();
        let saved = fs::read(reopened.mount_point().join(filename));
        reopened.detach().unwrap();
        assert_eq!(saved.unwrap(), b"before busy eject; after busy eject");
    }
}

#[test]
#[ignore = "disconnects a disposable host image while clients hold a decrypted device or file"]
fn ejects_disconnected_sources_with_open_clients() {
    for read_write in [false, true] {
        Worker::verify_eject_after_source_disconnect(read_write, true).unwrap();
        Worker::verify_eject_after_source_disconnect(read_write, false).unwrap();
    }
}

#[test]
#[ignore = "keeps a private backing file open across native eject on a disposable encrypted image"]
fn helper_finishes_private_writes_after_the_public_disk_ejects() -> io::Result<()> {
    private_client_after_eject(false)
}

#[test]
#[ignore = "asks an active worker to force dismount a private fixture after its public disk has already ejected"]
fn pending_private_eject_accepts_a_later_force_request() -> io::Result<()> {
    private_client_after_eject(true)
}

fn private_client_after_eject(force: bool) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let tmp = tempfile::tempdir()?;
    let container = tmp.path().join("copy.hc");
    fs::copy("tests/fixtures/test.sha512.hc", &container)?;
    let mut worker = Worker(
        Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
            .arg("mount")
            .arg(&container)
            .args([
                "--read-write",
                "--app-events",
                "--app-eject-events",
                "--password-stdin",
                "--prf",
                "sha512",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    worker.0.stdin.take().unwrap().write_all(b"test")?;
    let next = worker.events();
    assert_eq!(next()["event"], "unlocking");
    assert_eq!(next()["event"], "attaching");
    let mounted = next();
    assert_eq!(mounted["event"], "mounted", "{mounted}");
    let point = Path::new(mounted["mount_point"].as_str().unwrap());
    let image = backing_for(point);
    let private = image.parent().unwrap().parent().unwrap();
    let private_dir = File::open(image.parent().unwrap())?;
    let marker = b"saved by the last private client";
    assert!(
        Command::new("/usr/sbin/diskutil")
            .arg("unmount")
            .arg(point)
            .status()?
            .success()
    );
    worker.signal(libc::SIGTERM)?;
    assert_eq!(next()["event"], "public_disk_detached");
    let deadline = Instant::now() + WORKER_TIMEOUT;
    while attached_images().iter().any(|entry| {
        entry
            .as_dictionary()
            .unwrap()
            .get("image-path")
            .and_then(plist::Value::as_string)
            .map(Path::new)
            == Some(&image)
    }) {
        assert!(
            worker.0.try_wait()?.is_none(),
            "worker exited before releasing the public disk"
        );
        assert!(Instant::now() < deadline, "public disk was never released");
        thread::sleep(Duration::from_millis(50));
    }
    // Keep the private filesystem busy through the worker's next eject poll.
    thread::sleep(Duration::from_millis(500));
    assert!(
        worker.0.try_wait()?.is_none(),
        "helper exited while the private image was in use"
    );
    let held = File::options().read(true).write(true).open(&image)?;
    drop(private_dir);
    let offset = held.metadata()?.len() - marker.len() as u64;
    held.write_all_at(marker, offset)?;
    held.sync_all()?;
    if force {
        let mut client = Worker(
            Command::new(env!("CARGO_BIN_EXE_crabcrypt"))
                .arg("dismount")
                .arg(&container)
                .arg("--force")
                .spawn()?,
        );
        assert!(client.wait()?.success());
    }
    drop(held);
    assert!(worker.wait()?.success());
    assert!(!private.exists());
    let volume = Volume::open(
        &container,
        b"test",
        &OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        },
    )?;
    let mut saved = vec![0; marker.len()];
    assert_eq!(volume.read_at(offset, &mut saved)?, marker.len());
    assert_eq!(saved, marker);
    Ok(())
}
