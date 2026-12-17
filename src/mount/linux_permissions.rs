use std::fs::{File, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn requester() -> (u32, u32) {
    let real = unsafe { (libc::getuid(), libc::getgid()) };
    let effective_uid = unsafe { libc::geteuid() };
    requester_ids(real, effective_uid, |key| std::env::var(key).ok())
}

fn requester_ids(
    real: (u32, u32),
    effective_uid: u32,
    env: impl Fn(&str) -> Option<String>,
) -> (u32, u32) {
    if effective_uid != 0 || real.0 != 0 {
        return real;
    }
    let sudo_id = |key| env(key)?.parse::<u32>().ok();
    (
        sudo_id("SUDO_UID").unwrap_or(real.0),
        sudo_id("SUDO_GID").unwrap_or(real.1),
    )
}

pub(super) fn filesystem_options(device: &Path) -> io::Result<String> {
    let result = Command::new("/sbin/blkid")
        .args(["--probe", "--match-tag", "TYPE", "--output", "value"])
        .arg(device)
        .output()
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                io::Error::new(
                    error.kind(),
                    "Linux filesystem mounts require /sbin/blkid from util-linux.",
                )
            } else {
                error
            }
        })?;
    if !result.status.success() || result.stdout.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Could not identify the filesystem on the unlocked disk.",
        ));
    }
    Ok(options_for(result.stdout.trim_ascii_end(), requester()))
}

fn options_for(filesystem: &[u8], (uid, gid): (u32, u32)) -> String {
    if matches!(filesystem, b"vfat" | b"exfat" | b"ntfs") {
        format!("nodev,nosuid,uid={uid},gid={gid},umask=077")
    } else {
        "nodev,nosuid".to_owned()
    }
}

/// Creates a private parent for the CLI's default filesystem mount point.
pub fn default_mount_parent() -> io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder
        .prefix("CrabCrypt-")
        .permissions(Permissions::from_mode(0o700));
    let uid = requester().0;
    if uid == unsafe { libc::geteuid() } {
        return builder.tempdir();
    }
    // The elevated worker must own the parent so the requester cannot replace its mount point.
    let create = |path: &str| -> io::Result<tempfile::TempDir> {
        let parent = builder.tempdir_in(path)?;
        grant_traversal(&File::open(parent.path())?, uid)?;
        Ok(parent)
    };
    match create("/tmp") {
        // Some Linux tmpfs configurations omit ACL support. /var/tmp can be on a disk filesystem.
        Err(error) if error.raw_os_error() == Some(libc::EOPNOTSUPP) => create("/var/tmp"),
        result => result,
    }
}

fn grant_traversal(directory: &File, requester_uid: u32) -> io::Result<()> {
    // Linux UAPI posix_acl_xattr.h and posix_acl.h define the little-endian ACL wire format.
    const VERSION: u32 = 2;
    const OWNER: u16 = 0x01;
    const USER: u16 = 0x02;
    const GROUP: u16 = 0x04;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;
    let mut acl = Vec::from(VERSION.to_le_bytes());
    for (tag, perm, id) in [
        (OWNER, 0o7u16, u32::MAX),
        (USER, 0o1, requester_uid),
        (GROUP, 0, u32::MAX),
        (MASK, 0o1, u32::MAX),
        (OTHER, 0, u32::MAX),
    ] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&perm.to_le_bytes());
        acl.extend_from_slice(&id.to_le_bytes());
    }
    let result = unsafe {
        libc::fsetxattr(
            directory.as_raw_fd(),
            c"system.posix_acl_access".as_ptr(),
            acl.as_ptr().cast(),
            acl.len(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_mounts_use_sudo_ids_only_when_elevated() {
        let sudo = |key: &str| match key {
            "SUDO_UID" => Some("1001".into()),
            "SUDO_GID" => Some("1002".into()),
            _ => None,
        };
        assert_eq!(requester_ids((0, 0), 0, sudo), (1001, 1002));
        assert_eq!(requester_ids((1003, 20), 1003, sudo), (1003, 20));
        assert_eq!(requester_ids((1003, 20), 0, sudo), (1003, 20));
        let ambient_doas = |key: &str| (key == "DOAS_USER").then(|| "nobody".into());
        assert_eq!(requester_ids((0, 0), 0, ambient_doas), (0, 0));
    }

    #[test]
    fn non_posix_filesystems_assign_private_access_to_the_requester() {
        for filesystem in [b"vfat".as_slice(), b"exfat", b"ntfs"] {
            assert_eq!(
                options_for(filesystem, (1001, 1002)),
                "nodev,nosuid,uid=1001,gid=1002,umask=077"
            );
        }
        assert_eq!(options_for(b"ext4", (1001, 1002)), "nodev,nosuid");
    }
}
