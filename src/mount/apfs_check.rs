use super::{MountedVolume, attach_volume, find_image};
use crate::Volume;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::process::Command;
use std::sync::Arc;

pub(crate) fn verify_apfs(volume: Arc<Volume>, checkpoint: u64) -> io::Result<()> {
    // Apple's checker needs random access to the decrypted view. DiskImages
    // provides a read-only device without materializing a plaintext copy.
    let mut mounted = attach_volume(volume, None, false)?;
    let checked = check_apfs(&mounted, checkpoint);
    let detached = mounted.detach();
    checked.and(detached)
}

fn check_apfs(mounted: &MountedVolume, checkpoint: u64) -> io::Result<()> {
    let detached = || {
        io::Error::new(
            ErrorKind::NotFound,
            "the APFS verification device was ejected",
        )
    };
    let source = mounted.source.as_ref().ok_or_else(detached)?;
    let name = mounted
        .device()
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| name.starts_with("disk"))
        .ok_or_else(detached)?;
    let raw = mounted.device().with_file_name(format!("r{name}"));
    let device = File::open(&raw)?;
    let pinned = device.metadata()?;
    if !pinned.file_type().is_char_device()
        || !find_image(source.image())?
            .is_some_and(|image| image.mountpoint.is_none() && image.device == mounted.device())
        || pinned.rdev() != raw.metadata()?.rdev()
    {
        return Err(detached());
    }
    let output = Command::new("/sbin/fsck_apfs")
        .args(["-n", "-W", "-F", "/dev/fd/0"])
        .env("LC_ALL", "C")
        .stdin(device)
        .output()?;
    // Verify that fsck checked the same transaction, rather than recovering
    // an older checkpoint after independently detecting newer damage.
    let verified = format!("Checking the checkpoint with transaction ID {checkpoint}.");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut transactions = stdout
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("Checking the checkpoint with transaction ID "));
    if output.status.success()
        && transactions.next() == Some(verified.as_str())
        && transactions.next().is_none()
    {
        return Ok(());
    }

    Err(io::Error::new(
        ErrorKind::InvalidData,
        format!(
            "macOS could not verify the current APFS checkpoint.\n{}",
            stdout.trim()
        ),
    ))
}
