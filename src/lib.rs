#[cfg(target_os = "macos")]
mod apple_media;
#[cfg(target_os = "macos")]
mod create;
mod crypto;
#[cfg(target_os = "macos")]
pub mod emv;
pub mod entropy;
#[cfg(target_os = "macos")]
pub mod hidden_create;
pub mod keyfile_generator;
mod keyfiles;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[cfg_attr(target_os = "linux", path = "mount/linux.rs")]
pub mod mount;
mod properties;
#[cfg_attr(windows, path = "source/windows.rs")]
mod source;
mod system_partition;
pub mod tokens;

#[cfg(target_os = "macos")]
pub use apple_media::media_uuid;
#[cfg(target_os = "macos")]
pub use create::{
    ContainerReplacement, CreationCancelled, CreationControl, CreationOptions, CreationProgress,
    CreationStage, MIN_NORMAL_CONTAINER_BYTES, VolumeFilesystem, create_disk_with_control,
    create_disk_with_entropy, create_disk_with_options, create_file, create_file_with_control,
    create_file_with_entropy, create_volume, create_volume_with_control,
    create_volume_with_options,
};
use crypto::VolumeKey;
pub use crypto::{CipherSuite, headers};
pub use crypto::{EmptyPassword, MAX_PIM, Prf, diagnostics};
pub use crypto::{aes_hardware_enabled, set_hardware_acceleration};
#[cfg(target_os = "linux")]
pub use source::LinuxDeviceId;
#[cfg(target_os = "macos")]
pub use source::TextCreationDevice;
use source::{Access, Source};
#[cfg(target_os = "macos")]
pub use source::{DiskAccessError, HostDisk, disk_attachment, host_device_candidates, host_disks};
use std::fmt;
use std::io::{self, Error, ErrorKind};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use zeroize::Zeroizing;

const UNIT_SIZE: usize = 512;
const HEADER_SLOT: u64 = 65_536;

#[cfg(target_os = "macos")]
pub fn create_disk(
    path: &Path,
    expected_registry_id: u64,
    password: &[u8],
    progress: impl FnMut(u64, u64),
) -> io::Result<()> {
    create_disk_with_options(
        path,
        expected_registry_id,
        password,
        &CreationOptions::default(),
        progress,
    )
}

/// The public disk was ejected before its encrypted backing finished closing.
#[derive(Debug)]
pub struct DetachedError(io::Error);

impl DetachedError {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn after_eject(error: io::Error) -> io::Error {
        io::Error::new(error.kind(), Self(error))
    }
}

impl fmt::Display for DetachedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "The disk was ejected with an error. {}", self.0)
    }
}

impl std::error::Error for DetachedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

#[derive(Debug)]
pub struct NoMatchingHeader;

impl fmt::Display for NoMatchingHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no matching VeraCrypt header for these credentials and mount options")
    }
}

impl std::error::Error for NoMatchingHeader {}

#[derive(Debug)]
pub struct HiddenCredentialsError;

impl fmt::Display for HiddenCredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("could not unlock the hidden volume for protection with its password, PIM, and keyfiles")
    }
}

impl std::error::Error for HiddenCredentialsError {}

#[derive(Debug)]
struct HiddenWriteBlocked;

impl fmt::Display for HiddenWriteBlocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a write would overwrite the hidden volume; further writes are blocked until the volume is ejected")
    }
}

impl std::error::Error for HiddenWriteBlocked {}

#[derive(Default)]
pub struct OpenOptions {
    pub pim: u32,
    pub backup: bool,
    pub prf: Option<Prf>,
    pub keyfiles: Vec<PathBuf>,
}

/// Selects which primary-header errors may trigger one embedded-backup attempt.
#[derive(Clone, Copy)]
pub enum HeaderRecovery {
    Outer,
    Hidden,
    Both,
}

fn unlock_with_recovery<T>(
    recovery: Option<HeaderRecovery>,
    mut attempt: impl FnMut(bool) -> io::Result<T>,
) -> io::Result<(T, bool)> {
    let primary = match attempt(false) {
        Ok(volume) => return Ok((volume, false)),
        Err(error) => error,
    };
    let is_outer = |error: &io::Error| error.get_ref().is_some_and(|e| e.is::<NoMatchingHeader>());
    let is_hidden = |error: &io::Error| {
        error
            .get_ref()
            .is_some_and(|e| e.is::<HiddenCredentialsError>())
    };
    let hidden_failure = is_hidden(&primary);
    let eligible = (matches!(recovery, Some(HeaderRecovery::Outer | HeaderRecovery::Both))
        && is_outer(&primary))
        || (matches!(
            recovery,
            Some(HeaderRecovery::Hidden | HeaderRecovery::Both)
        ) && hidden_failure);
    if !eligible {
        return Err(primary);
    }
    match attempt(true) {
        Ok(volume) => Ok((volume, true)),
        Err(error)
            if is_outer(&error)
                || (hidden_failure && (is_hidden(&error) || backup_io_failed(&error))) =>
        {
            Err(primary)
        }
        Err(error) => Err(error),
    }
}

fn backup_io_failed(error: &io::Error) -> bool {
    #[cfg(unix)]
    return error.raw_os_error() == Some(libc::EIO);
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

#[cfg(test)]
mod header_recovery_tests {
    use super::*;

    #[test]
    fn backup_recovery_matches_the_primary_failure_and_reports_the_successful_copy() {
        for (recovery, hidden, retries) in [
            (None, false, false),
            (Some(HeaderRecovery::Outer), false, true),
            (Some(HeaderRecovery::Outer), true, false),
            (Some(HeaderRecovery::Hidden), false, false),
            (Some(HeaderRecovery::Hidden), true, true),
            (Some(HeaderRecovery::Both), true, true),
        ] {
            let mut tried_backup = false;
            let result = unlock_with_recovery(recovery, |backup| {
                if backup {
                    tried_backup = true;
                    Ok(())
                } else if hidden {
                    Err(Error::new(ErrorKind::InvalidData, HiddenCredentialsError))
                } else {
                    Err(Error::new(ErrorKind::InvalidData, NoMatchingHeader))
                }
            });
            assert_eq!(tried_backup, retries);
            assert_eq!(result.ok(), retries.then_some(((), true)));
        }
        let opened = unlock_with_recovery(Some(HeaderRecovery::Both), |backup| {
            assert!(!backup);
            Ok(())
        });
        assert_eq!(opened.unwrap(), ((), false));
    }

    #[test]
    fn backup_recovery_keeps_primary_protection_errors_and_skips_host_failures() {
        let denied = unlock_with_recovery(Some(HeaderRecovery::Both), |backup| {
            assert!(!backup);
            Err::<(), _>(Error::from(ErrorKind::PermissionDenied))
        });
        assert_eq!(denied.unwrap_err().kind(), ErrorKind::PermissionDenied);
        let hidden = unlock_with_recovery(Some(HeaderRecovery::Hidden), |backup| {
            if backup {
                Err::<(), _>(Error::new(ErrorKind::InvalidData, NoMatchingHeader))
            } else {
                Err(Error::new(ErrorKind::InvalidData, HiddenCredentialsError))
            }
        });
        assert!(
            hidden
                .unwrap_err()
                .get_ref()
                .unwrap()
                .is::<HiddenCredentialsError>()
        );
        #[cfg(unix)]
        {
            let unreadable = unlock_with_recovery(Some(HeaderRecovery::Hidden), |backup| {
                if backup {
                    Err::<(), _>(Error::from_raw_os_error(libc::EIO))
                } else {
                    Err(Error::new(ErrorKind::InvalidData, HiddenCredentialsError))
                }
            });
            assert!(
                unreadable
                    .unwrap_err()
                    .get_ref()
                    .unwrap()
                    .is::<HiddenCredentialsError>()
            );
        }
    }

    #[test]
    fn recovered_mount_properties_identify_the_backup_header() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("damaged.hc");
        let mut bytes = include_bytes!("../tests/fixtures/test.sha512.hc").to_vec();
        bytes[..512].fill(0);
        std::fs::write(&path, bytes).unwrap();
        let (volume, recovered) = Volume::open_for_mount_recovering(
            &path,
            b"test",
            &OpenOptions {
                prf: Some(Prf::Sha512),
                ..Default::default()
            },
            HostOptions::default(),
            None,
            Some(HeaderRecovery::Outer),
        )
        .unwrap();
        assert!(recovered);
        assert_eq!(volume.properties().unwrap()["header_used"], "backup");
    }
}

/// Resolves Unix keyfiles into the effective credential used by VeraCrypt's application cache.
#[cfg(unix)]
pub fn effective_unix_password(
    password: &[u8],
    keyfiles: &[PathBuf],
) -> io::Result<Zeroizing<Vec<u8>>> {
    keyfiles::apply(password, keyfiles)
}

/// Access to the file or device containing an encrypted volume.
#[derive(Clone, Copy, Default)]
pub struct HostOptions {
    pub read_write: bool,
    /// Permit read-only access if opening the writable Unix host was denied.
    #[cfg(unix)]
    pub allow_read_only_fallback: bool,
    /// Permit a regular container to be opened when its advisory host lock is held.
    #[cfg(target_os = "macos")]
    pub allow_shared_container: bool,
    /// IOMedia identity recorded when selecting a macOS disk or partition.
    pub device_id: Option<u64>,
    /// Linux block-device major/minor and whole-disk sequence at selection.
    #[cfg(target_os = "linux")]
    pub linux_device_id: Option<LinuxDeviceId>,
    /// Leave ordinary filesystem access and modification timestamps in effect.
    pub update_timestamps: bool,
}

impl HostOptions {
    fn open_source(&self, path: &Path, access: Access) -> io::Result<Source> {
        if let Some(id) = self.device_id {
            #[cfg(target_os = "macos")]
            return Source::open_selected_mount_device(
                path,
                access,
                id,
                self.allow_read_only_fallback,
            );
            #[cfg(not(target_os = "macos"))]
            {
                let _ = id;
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    "IOMedia identities require macOS",
                ));
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(id) = self.linux_device_id {
            return Source::open_linux_mount_device(
                path,
                access,
                id,
                self.allow_read_only_fallback,
            );
        }
        #[cfg(unix)]
        {
            Source::with_timestamps(path, !self.update_timestamps, || {
                Source::open_mount_host(
                    path,
                    access,
                    self.allow_read_only_fallback,
                    #[cfg(target_os = "macos")]
                    self.allow_shared_container,
                )
            })
        }
        #[cfg(windows)]
        {
            Source::open_with_timestamps(path, access, !self.update_timestamps)
        }
    }
}

pub struct Volume {
    source: Source,
    access: RwLock<WriteAccess>,
    key: VolumeKey,
    system: Option<system_partition::SystemPartition>,
    prf: Prf,
    telemetry: properties::Telemetry,
}

enum WriteAccess {
    ReadOnly,
    ReadWrite,
    ProtectHidden(Range<u64>),
    ProtectionTriggered,
}

impl WriteAccess {
    fn check(&mut self, range: Range<u64>) -> io::Result<()> {
        if let Self::ProtectHidden(hidden) = self
            && !range.is_empty()
            && range.start < hidden.end
            && hidden.start < range.end
        {
            *self = Self::ProtectionTriggered;
        }
        match self {
            Self::ReadOnly => Err(Error::new(
                ErrorKind::PermissionDenied,
                "volume is open read-only",
            )),
            Self::ProtectionTriggered => Err(Error::new(
                ErrorKind::ReadOnlyFilesystem,
                HiddenWriteBlocked,
            )),
            _ => Ok(()),
        }
    }
}

impl Volume {
    pub fn open(path: &Path, password: &[u8], options: &OpenOptions) -> io::Result<Self> {
        Self::open_for_mount(path, password, options, HostOptions::default(), None)
    }

    #[cfg(target_os = "macos")]
    pub fn open_read_only_device(
        path: &Path,
        password: &[u8],
        options: &OpenOptions,
        expected_registry_id: u64,
    ) -> io::Result<Self> {
        let host = HostOptions {
            device_id: Some(expected_registry_id),
            ..Default::default()
        };
        Self::open_for_mount(path, password, options, host, None)
    }

    /// IOMedia identity verified against the open source descriptor during selection.
    #[cfg(target_os = "macos")]
    pub fn source_device_id(&self) -> Option<u64> {
        self.source.device_id()
    }

    /// Records the loss of the source disk or a mounted volume's open container file.
    #[cfg(target_os = "macos")]
    pub fn observe_source_removal(&self) -> bool {
        self.source.observe_host_removal()
    }

    /// Metadata for the opened container descriptor when the host is a regular file.
    #[cfg(target_os = "macos")]
    pub fn container_metadata(&self) -> io::Result<Option<std::fs::Metadata>> {
        self.source.container_metadata()
    }

    /// Holds the host claim for as long as any image client can access the volume.
    #[cfg(target_os = "macos")]
    pub fn keep_mount_claim(&mut self, claim: std::fs::File) {
        self.source.keep_mount_claim(claim);
    }

    /// Opens an existing volume for in-place encrypted writes under an exclusive lock.
    pub fn open_writable(path: &Path, password: &[u8], options: &OpenOptions) -> io::Result<Self> {
        let host = HostOptions {
            read_write: true,
            ..Default::default()
        };
        Self::open_for_mount(path, password, options, host, None)
    }

    #[cfg(target_os = "macos")]
    pub fn open_writable_device(
        path: &Path,
        password: &[u8],
        options: &OpenOptions,
        expected_registry_id: u64,
    ) -> io::Result<Self> {
        let host = HostOptions {
            read_write: true,
            device_id: Some(expected_registry_id),
            ..Default::default()
        };
        Self::open_for_mount(path, password, options, host, None)
    }

    /// Mounts an outer volume only after independently unlocking the hidden header. A write
    /// overlapping hidden data makes this mount read-only until eject. Both headers use the
    /// outer volume's primary/backup selection.
    pub fn open_writable_protected(
        path: &Path,
        password: &[u8],
        options: &OpenOptions,
        expected_registry_id: Option<u64>,
        hidden_password: &[u8],
        hidden_options: &OpenOptions,
    ) -> io::Result<Self> {
        let host = HostOptions {
            read_write: true,
            device_id: expected_registry_id,
            ..Default::default()
        };
        Self::open_for_mount(
            path,
            password,
            options,
            host,
            Some((hidden_password, hidden_options)),
        )
    }

    /// Opens an existing volume with the selected host access and optional hidden-volume protection.
    pub fn open_for_mount(
        path: &Path,
        password: &[u8],
        options: &OpenOptions,
        host: HostOptions,
        hidden_protection: Option<(&[u8], &OpenOptions)>,
    ) -> io::Result<Self> {
        Self::open_for_mount_recovering(path, password, options, host, hidden_protection, None)
            .map(|(volume, _)| volume)
    }

    /// Tries the requested headers and, when eligible, the embedded backup on the same host.
    pub fn open_for_mount_recovering(
        path: &Path,
        password: &[u8],
        options: &OpenOptions,
        host: HostOptions,
        hidden_protection: Option<(&[u8], &OpenOptions)>,
        recovery: Option<HeaderRecovery>,
    ) -> io::Result<(Self, bool)> {
        let access = if host.read_write {
            Access::ReadWrite
        } else {
            Access::ReadOnly
        };
        if hidden_protection.is_some() && access == Access::ReadOnly {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "hidden-volume protection requires write access",
            ));
        }
        let source = host.open_source(path, access)?;
        #[cfg(unix)]
        let (access, hidden_protection) = if source.read_only_fallback {
            (Access::ReadOnly, None)
        } else {
            (access, hidden_protection)
        };
        Self::unlock_mount_source(
            source,
            password,
            options,
            access,
            hidden_protection,
            recovery,
        )
    }

    #[cfg(target_os = "macos")]
    fn unlock(
        source: Source,
        password: &[u8],
        options: &OpenOptions,
        access: Access,
    ) -> io::Result<Self> {
        Self::unlock_mount_source(source, password, options, access, None, None)
            .map(|(volume, _)| volume)
    }

    fn unlock_mount_source(
        source: Source,
        password: &[u8],
        options: &OpenOptions,
        access: Access,
        hidden_protection: Option<(&[u8], &OpenOptions)>,
        recovery: Option<HeaderRecovery>,
    ) -> io::Result<(Self, bool)> {
        let ((key, prf, mode), recovered) =
            unlock_with_recovery(recovery.filter(|_| !options.backup), |try_backup| {
                let backup = options.backup || try_backup;
                match hidden_protection {
                    Some((hidden_password, hidden_options)) => Self::protected_mount_keys(
                        &source,
                        password,
                        options,
                        hidden_password,
                        hidden_options,
                        backup,
                    ),
                    None => {
                        let (key, prf) =
                            find_key(&source, password, options, backup, &[false, true], access)?;
                        let mode = match access {
                            Access::ReadOnly => WriteAccess::ReadOnly,
                            Access::ReadWrite => WriteAccess::ReadWrite,
                        };
                        Ok((key, prf, mode))
                    }
                }
            })?;
        Ok((
            Self {
                source,
                system: None,
                key,
                prf,
                access: RwLock::new(mode),
                telemetry: properties::Telemetry::new(options.pim, options.backup || recovered),
            },
            recovered,
        ))
    }

    fn protected_mount_keys(
        source: &Source,
        password: &[u8],
        options: &OpenOptions,
        hidden_password: &[u8],
        hidden_options: &OpenOptions,
        backup: bool,
    ) -> io::Result<(VolumeKey, Prf, WriteAccess)> {
        let (key, prf) = find_key(
            source,
            password,
            options,
            backup,
            &[false],
            Access::ReadWrite,
        )?;
        let (hidden, _) = find_key(
            source,
            hidden_password,
            hidden_options,
            backup,
            &[true],
            Access::ReadWrite,
        )
        .map_err(|error| {
            if error
                .get_ref()
                .is_some_and(|cause| cause.is::<NoMatchingHeader>() || cause.is::<EmptyPassword>())
            {
                Error::new(ErrorKind::InvalidData, HiddenCredentialsError)
            } else {
                error
            }
        })?;
        let range = hidden.data_offset..hidden.data_offset + hidden.data_len;
        if range.start < key.data_offset || range.end > key.data_offset + key.data_len {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "hidden data lies outside the outer volume",
            ));
        }
        Ok((key, prf, WriteAccess::ProtectHidden(range)))
    }

    pub fn len(&self) -> u64 {
        self.key.data_len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn sector_size(&self) -> u32 {
        self.key.sector_size
    }

    pub fn is_hidden(&self) -> bool {
        self.key.hidden
    }

    pub fn cipher(&self) -> &'static str {
        self.key.cipher_name()
    }

    pub fn prf(&self) -> Prf {
        self.prf
    }

    #[cfg(unix)]
    pub fn read_only_fallback(&self) -> bool {
        self.source.read_only_fallback
    }

    pub fn can_write(&self) -> bool {
        self.access.read().is_ok_and(|mode| {
            matches!(
                *mode,
                WriteAccess::ReadWrite | WriteAccess::ProtectHidden(_)
            )
        })
    }

    pub fn hidden_protection_triggered(&self) -> bool {
        self.access
            .read()
            .is_ok_and(|mode| matches!(*mode, WriteAccess::ProtectionTriggered))
    }

    pub fn hidden_protected(&self) -> bool {
        self.access.read().is_ok_and(|mode| {
            matches!(
                *mode,
                WriteAccess::ProtectHidden(_) | WriteAccess::ProtectionTriggered
            )
        })
    }

    /// Reads plaintext relative to the mounted image, returning zero at EOF.
    pub fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let count = self.len().saturating_sub(offset).min(out.len() as u64) as usize;
        if count == 0 {
            return Ok(0);
        }
        let _access = self
            .access
            .read()
            .map_err(|_| Error::other("volume I/O lock poisoned"))?;
        let absolute = self.key.data_offset + offset;
        let alignment = self.io_alignment();
        let prefix = (absolute % alignment as u64) as usize;
        if prefix == 0 && count.is_multiple_of(alignment) {
            self.source.read_exact_at(&mut out[..count], absolute)?;
            self.decrypt_at(absolute, &mut out[..count])?;
        } else {
            let end = prefix + count;
            let mut units = Zeroizing::new(vec![0; end.next_multiple_of(alignment)]);
            let start = absolute - prefix as u64;
            self.source.read_exact_at(&mut units, start)?;
            self.decrypt_at(start, &mut units)?;
            out[..count].copy_from_slice(&units[prefix..end]);
        }
        self.telemetry
            .bytes_read
            .fetch_add(count as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(count)
    }

    /// Encrypts the supplied plaintext in place on the host. An out-of-range request writes nothing.
    pub fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        if offset > self.len() || data.len() as u64 > self.len() - offset {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "write crosses the end of the volume",
            ));
        }
        let absolute = self.key.data_offset + offset;
        // Keep the hidden-range check and both read-modify-write operations under the same lock.
        let mut access = self
            .access
            .write()
            .map_err(|_| Error::other("volume I/O lock poisoned"))?;
        access.check(absolute..absolute + data.len() as u64)?;
        if data.is_empty() {
            return Ok(0);
        }
        let alignment = self.io_alignment();
        let prefix = (absolute % alignment as u64) as usize;
        let end = prefix + data.len();
        let start = absolute - prefix as u64;
        let mut units = Zeroizing::new(vec![0; end.next_multiple_of(alignment)]);
        if prefix != 0 || end != units.len() {
            self.source.read_exact_at(&mut units, start)?;
            self.decrypt_at(start, &mut units)?;
        }
        units[prefix..end].copy_from_slice(data);
        self.key.encrypt_units(self.xts_unit(start), &mut units)?;
        self.source.write_all_at(&units, start)?;
        self.telemetry
            .bytes_written
            .fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(data.len())
    }

    /// Flushes completed writes through the backing file or device cache.
    pub fn sync(&self) -> io::Result<()> {
        let access = self
            .access
            .read()
            .map_err(|_| Error::other("volume I/O lock poisoned"))?;
        if matches!(*access, WriteAccess::ReadOnly) {
            return Ok(());
        }
        self.source.sync()
    }
}

fn find_key(
    source: &Source,
    password: &[u8],
    options: &OpenOptions,
    backup: bool,
    hidden_slots: &[bool],
    access: Access,
) -> io::Result<(VolumeKey, Prf)> {
    if source.len() < UNIT_SIZE as u64 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "source is too small for a VeraCrypt header",
        ));
    }
    let v2_fits = source.len() >= 4 * HEADER_SLOT;
    if backup && source.len() < 2 * HEADER_SLOT {
        return Err(Error::new(ErrorKind::InvalidData, NoMatchingHeader));
    }
    #[cfg(unix)]
    let password = keyfiles::apply(password, &options.keyfiles)?;
    #[cfg(windows)]
    let password = keyfiles::apply_to_container(password, &options.keyfiles, source)?;
    let start = if backup {
        source.len() - 2 * HEADER_SLOT
    } else {
        0
    };
    let mut header = [0; UNIT_SIZE];
    for &hidden in hidden_slots {
        if hidden && !v2_fits {
            continue;
        }
        source.read_exact_at(&mut header, start + u64::from(hidden) * HEADER_SLOT)?;
        let accept = |key: &VolumeKey| {
            key.hidden == hidden && (key.has_backup_header() || (start == 0 && !hidden))
        };
        let match_in_slot = match options.prf {
            Some(prf) => crypto::unlock_header(&header, &password, options.pim, prf)?
                .filter(accept)
                .map(|key| (key, prf)),
            None => crypto::unlock_automatic_header(&header, &password, options.pim, accept)?,
        };
        if let Some((mut key, prf)) = match_in_slot {
            resolve_geometry(&mut key, source.len(), access)?;
            return Ok((key, prf));
        }
    }
    Err(Error::new(ErrorKind::InvalidData, NoMatchingHeader))
}

fn resolve_geometry(key: &mut VolumeKey, source_len: u64, access: Access) -> io::Result<()> {
    if !key.has_backup_header() {
        // A V1 normal volume dedicates its first 512 bytes to the header and the rest to data.
        key.data_offset = UNIT_SIZE as u64;
        key.data_len = source_len.saturating_sub(key.data_offset);
    }
    check_geometry(key, source_len, access)
}

fn check_geometry(key: &VolumeKey, source_len: u64, access: Access) -> io::Result<()> {
    let sector = u64::from(key.sector_size);
    let reserved = if key.has_backup_header() && access == Access::ReadWrite {
        2 * HEADER_SLOT
    } else {
        0
    };
    if (key.has_backup_header() && source_len < 4 * HEADER_SLOT)
        || key.data_len == 0
        || key.data_offset < reserved
        || !key.data_offset.is_multiple_of(sector)
        || !key.data_len.is_multiple_of(sector)
        || key
            .data_offset
            .checked_add(key.data_len)
            .is_none_or(|end| end > source_len - reserved)
    {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid VeraCrypt data range",
        ));
    }
    Ok(())
}
