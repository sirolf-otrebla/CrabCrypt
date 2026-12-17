use super::*;
use crate::{Cli, Command, MountOutput};
use clap::Parser;
use crabcrypt::{OpenOptions, Prf, Volume};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn dismount(dir: &Path, slot: Option<u8>, args: &[&str]) -> io::Result<()> {
    let parsed = Cli::try_parse_from(
        ["crabcrypt", "dismount"]
            .into_iter()
            .chain(args.iter().copied()),
    )
    .unwrap();
    let Command::Dismount(action) = parsed.command else {
        unreachable!()
    };
    action.eject(
        Connection::in_directory(dir, slot)?,
        io::sink(),
        crate::session_command::EjectPresentation::Native,
    )
}

struct StopWorkers(Vec<Arc<AtomicBool>>);
impl Drop for StopWorkers {
    fn drop(&mut self) {
        for flag in &self.0 {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

#[test]
#[ignore = "exercises normal, selected force and force-all dismount on three disposable images in an isolated registry"]
fn explicit_force_ejects_only_selected_workers_with_open_files() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let registry = temp.path().join("sessions");
    std::thread::scope(|scope| -> io::Result<()> {
        let mut stops = StopWorkers(Vec::new());
        let mut holders = Vec::new();
        for slot in 1..=3 {
            let source = temp.path().join(format!("{slot}.hc"));
            let target = temp.path().join(format!("mount{slot}"));
            fs::copy("tests/fixtures/test.sha512.hc", &source)?;
            fs::create_dir(&target)?;
            let options = OpenOptions {
                prf: Some(Prf::Sha512),
                ..Default::default()
            };
            let volume = Arc::new(Volume::open_writable(&source, b"test", &options)?);
            let reservation = Reservation::acquire_in(&registry, Some(slot))?;
            let stop = Arc::new(AtomicBool::new(false));
            stops.0.push(stop.clone());
            let folder = target.canonicalize()?;
            scope.spawn(move || {
                let info = MountInfo {
                    source: &source,
                    source_device_id: None,
                    custom_mount_point: true,
                    read_only: false,
                };
                let mut output = MountOutput::start(false).unwrap();
                crate::serve(
                    volume,
                    info,
                    reservation,
                    Some(&folder),
                    &stop,
                    None,
                    &mut output,
                )
                .unwrap();
            });
            let deadline = Instant::now() + Duration::from_secs(30);
            while !target.join("Dummy.txt").exists()
                || !registry.join(format!("{slot}.sock")).exists()
            {
                assert!(
                    Instant::now() < deadline,
                    "worker did not mount the fixture"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            let mut held = fs::File::create_new(target.join("FORCE.TXT"))?;
            held.write_all(b"saved before force eject")?;
            holders.push(held);
        }
        assert!(dismount(&registry, Some(1), &["--slot", "1"]).is_err());
        assert!(
            dismount(
                &registry,
                Some(1),
                &["--slot", "1", "--session-id", "stale", "--force"]
            )
            .is_err()
        );
        assert!(temp.path().join("mount1/Dummy.txt").exists());
        dismount(&registry, Some(1), &["--slot", "1", "--force"])?;
        assert!(!temp.path().join("mount1/Dummy.txt").exists());
        assert!(temp.path().join("mount2/Dummy.txt").exists());
        assert!(temp.path().join("mount3/Dummy.txt").exists());
        dismount(&registry, None, &["--all", "--force"])?;
        assert!(Connection::in_directory(&registry, None)?.is_empty());
        assert!(holders.iter_mut().all(|file| file.write_all(b"x").is_err()));
        Ok(())
    })?;
    for slot in 1..=3 {
        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Volume::open(&temp.path().join(format!("{slot}.hc")), b"test", &options)?;
        let folder = tempfile::tempdir()?;
        let mut mounted = crabcrypt::mount::mount(Arc::new(volume), folder.path())?;
        assert_eq!(
            fs::read(mounted.mount_point().join("FORCE.TXT"))?,
            b"saved before force eject"
        );
        mounted.detach()?;
    }
    Ok(())
}
