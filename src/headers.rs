//! Management of VeraCrypt V1 normal and V2 normal/hidden volume headers.

#[path = "headers/backup_destination.rs"]
mod backup_destination;
#[path = "headers/expand.rs"]
pub mod expand;
pub use backup_destination::BackupDestination;

use super::{HEADER_LEN, HeaderMaterial, Prf, create::encrypt_header_slot, unlock_header_material};
use crate::entropy::Entropy;
use crate::source::{Access, Source};
use crate::{HEADER_SLOT, NoMatchingHeader, keyfiles, resolve_geometry};
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const GROUP: u64 = HEADER_SLOT * 2;

/// A missing PRF auto-detects the current one or preserves it when changing credentials.
#[derive(Default)]
pub struct Credentials<'a> {
    pub password: &'a [u8],
    pub pim: u32,
    pub prf: Option<Prf>,
    pub keyfiles: &'a [PathBuf],
}

impl Credentials<'_> {
    fn keeps_password_and_pim(&self, current: &Self) -> bool {
        self.password == current.password && self.pim == current.pim
    }

    fn validate_change(&self, current: &Self, current_prf: Prf) -> io::Result<Prf> {
        let prf = self.prf.unwrap_or(current_prf);
        if !self.keeps_password_and_pim(current) || prf != current_prf {
            super::validate_new_pim(self.password, self.pim, prf)?;
        }
        Ok(prf)
    }
}

struct UserKey {
    password: Zeroizing<Vec<u8>>,
    pim: u32,
    prf: Option<Prf>,
}

impl UserKey {
    fn from(credentials: &Credentials<'_>, excluded: Option<(u64, u64)>) -> io::Result<Self> {
        let password =
            keyfiles::apply_excluding(credentials.password, credentials.keyfiles, excluded)?;
        super::validate_password(&password)?;
        Ok(Self {
            password,
            pim: credentials.pim,
            prf: credentials.prf,
        })
    }

    fn unlock(
        &self,
        bytes: &[u8; HEADER_LEN],
        host_len: u64,
        hidden: bool,
    ) -> io::Result<Option<Header>> {
        let candidates = match self.prf.as_ref() {
            Some(prf) => std::slice::from_ref(prf),
            None => Prf::automatic(),
        };
        for &prf in candidates {
            if let Some(mut material) =
                unlock_header_material(bytes, &self.password, self.pim, prf)?
            {
                if material.key.hidden != hidden || (hidden && !material.key.has_backup_header()) {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "header is in the wrong volume slot",
                    ));
                }
                resolve_geometry(&mut material.key, host_len, Access::ReadWrite)?;
                return Ok(Some(Header { material, prf }));
            }
        }
        Ok(None)
    }
}

struct Header {
    material: HeaderMaterial,
    prf: Prf,
}

impl Header {
    fn has_identical_xts_keys(&self) -> bool {
        let size = self.material.key.cipher.key_len();
        let keys = &self.material.body[192..192 + 2 * size];
        keys[..size] == keys[size..]
    }

    fn slot(&self) -> u64 {
        if self.material.key.hidden {
            HEADER_SLOT
        } else {
            0
        }
    }

    fn reencrypt(&self, user: &UserKey, entropy: &mut Entropy) -> io::Result<Vec<u8>> {
        let slot_size = if self.material.key.has_backup_header() {
            HEADER_SLOT as usize
        } else {
            HEADER_LEN
        };
        let mut bytes = vec![0; slot_size];
        let prf = user.prf.unwrap_or(self.prf);
        entropy.set_hash(prf.into());
        encrypt_header_slot(
            &mut bytes,
            &self.material.body,
            &user.password,
            self.material.key.cipher,
            prf,
            user.pim,
            entropy,
        )?;
        Ok(bytes)
    }

    fn same_volume(&self, other: &Header) -> bool {
        let left = &self.material;
        let right = &other.material;
        left.key.cipher_name() == right.key.cipher_name()
            && left.key.data_offset == right.key.data_offset
            && left.key.data_len == right.key.data_len
            && left.key.sector_size == right.key.sector_size
            && left.body[192..192 + left.key.cipher.key_len() * 2]
                == right.body[192..192 + right.key.cipher.key_len() * 2]
    }
}

#[derive(Clone, Copy)]
pub enum Target<'a> {
    Path(&'a Path),
    File(&'a Path, u64, u64),
    #[cfg(target_os = "macos")]
    Device(&'a Path, u64),
    #[cfg(target_os = "linux")]
    LinuxDevice(&'a Path, crate::LinuxDeviceId),
}

#[cfg(unix)]
impl<'a> Target<'a> {
    /// Pins the file or disk identity across interactive prompts.
    pub fn select(path: &'a Path) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let meta = path.metadata()?;
        if meta.is_file() {
            return Ok(Self::File(path, meta.dev(), meta.ino()));
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_block_device() {
                let source = open_host(Self::Path(path), Access::ReadOnly, true)?;
                return Ok(Self::LinuxDevice(path, source.linux_device_id()?));
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(id) = open_host(Self::Path(path), Access::ReadOnly, true)?.device_id() {
            return Ok(Self::Device(path, id));
        }
        Ok(Self::Path(path))
    }
}

pub(crate) fn open_host(
    target: Target<'_>,
    access: Access,
    preserve_timestamps: bool,
) -> io::Result<Source> {
    target.open_source(access, |path, access| {
        Source::open_with_timestamps(path, access, preserve_timestamps)
    })
}

impl Target<'_> {
    fn open_backup_source(self) -> io::Result<Source> {
        #[cfg(target_os = "macos")]
        return self.open_source(Access::ReadOnly, |path, _| {
            Source::open_host_for_header_backup(path)
        });
        #[cfg(not(target_os = "macos"))]
        open_host(self, Access::ReadOnly, true)
    }

    fn open_source(
        self,
        access: Access,
        open_path: impl FnOnce(&Path, Access) -> io::Result<Source>,
    ) -> io::Result<Source> {
        let source = match self {
            Self::Path(path) => open_path(path, access)?,
            Self::File(path, dev, ino) => {
                let source = open_path(path, access)?;
                if source.file_identity()? != (dev, ino) {
                    return Err(io::Error::new(
                        ErrorKind::NotFound,
                        "selected file was replaced; choose it again",
                    ));
                }
                source
            }
            #[cfg(target_os = "macos")]
            Self::Device(path, id) => Source::open_selected_device(path, access, id)?,
            #[cfg(target_os = "linux")]
            Self::LinuxDevice(path, id) => Source::open_linux_device(path, access, id)?,
        };
        if source.len() < HEADER_LEN as u64 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "source is too small for a VeraCrypt header",
            ));
        }
        Ok(source)
    }
}

fn on_host<T>(
    target: Target<'_>,
    access: Access,
    run: impl FnOnce(&Source) -> io::Result<T>,
) -> io::Result<T> {
    let source = open_host(target, access, true)?;
    #[cfg(target_os = "macos")]
    if access == Access::ReadWrite {
        source.check_file_holders()?;
    }
    run(&source)
}

fn probe(source: &Source, base: u64, hidden: bool, user: &UserKey) -> io::Result<Option<Header>> {
    if hidden && embedded_group(source).is_none() {
        return Ok(None);
    }
    let mut bytes = [0; HEADER_LEN];
    source.read_exact_at(&mut bytes, base + if hidden { HEADER_SLOT } else { 0 })?;
    Ok(user
        .unlock(&bytes, source.len(), hidden)?
        .filter(|header| base == 0 || header.material.key.has_backup_header()))
}

fn embedded_group(source: &Source) -> Option<u64> {
    (source.len() >= GROUP * 2).then(|| source.len() - GROUP)
}

fn not_found() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, NoMatchingHeader)
}

fn from_group(source: &Source, base: u64, user: &UserKey) -> io::Result<Header> {
    for hidden in [false, true] {
        if let Some(header) = probe(source, base, hidden, user)? {
            return Ok(header);
        }
    }
    Err(not_found())
}

fn backup_header(source: &Source, hidden: bool, user: &UserKey) -> io::Result<(Header, bool)> {
    for base in std::iter::once(0).chain(embedded_group(source)) {
        if let Some(header) = probe(source, base, hidden, user)? {
            return Ok((header, base != 0));
        }
    }
    Err(not_found())
}

pub struct HeaderStatus {
    pub used_embedded: bool,
    pub identical_xts_keys: bool,
}

/// Verifies credentials and reports properties of the selected backup slot.
pub fn check_backup_credentials(
    target: Target<'_>,
    hidden: bool,
    credentials: &Credentials<'_>,
) -> io::Result<HeaderStatus> {
    let source = target.open_backup_source()?;
    let user = UserKey::from(credentials, None)?;
    backup_header(&source, hidden, &user).map(|(header, used_embedded)| HeaderStatus {
        used_embedded,
        identical_xts_keys: header.has_identical_xts_keys(),
    })
}

/// Writes a freshly salted 128 KiB V2 or 1 KiB V1 backup. V2 can include a
/// hidden header; otherwise the second slot is random data.
pub fn backup(
    target: Target<'_>,
    destination: &Path,
    normal: &Credentials<'_>,
    hidden: Option<&Credentials<'_>>,
) -> io::Result<()> {
    backup_with_entropy(target, destination, normal, hidden, Entropy::default())
}

pub fn backup_with_entropy(
    target: Target<'_>,
    destination: &Path,
    normal: &Credentials<'_>,
    hidden: Option<&Credentials<'_>>,
    entropy: Entropy,
) -> io::Result<()> {
    backup_to(
        target,
        BackupDestination::new(destination),
        normal,
        hidden,
        entropy,
    )
}

pub fn backup_to(
    target: Target<'_>,
    destination: BackupDestination<'_>,
    normal: &Credentials<'_>,
    hidden: Option<&Credentials<'_>>,
    entropy: Entropy,
) -> io::Result<()> {
    BackupReport::save_headers(target, destination, normal, hidden, entropy).map(|_| ())
}

#[derive(Default)]
pub struct BackupReport {
    pub used_embedded: bool,
}

impl BackupReport {
    fn encrypt_slot(
        &mut self,
        source: &Source,
        hidden: bool,
        credentials: &Credentials<'_>,
        excluded: Option<(u64, u64)>,
        entropy: &mut Entropy,
    ) -> io::Result<Vec<u8>> {
        let user = UserKey::from(credentials, excluded)?;
        let (header, embedded) = backup_header(source, hidden, &user)?;
        self.used_embedded |= embedded;
        header.reencrypt(&user, entropy)
    }

    pub fn save_headers(
        target: Target<'_>,
        destination: BackupDestination<'_>,
        normal: &Credentials<'_>,
        hidden: Option<&Credentials<'_>>,
        mut entropy: Entropy,
    ) -> io::Result<Self> {
        keyfiles::check_destination(destination.path, normal.keyfiles)?;
        if let Some(hidden) = hidden {
            keyfiles::check_destination(destination.path, hidden.keyfiles)?;
        }
        let source = target.open_backup_source()?;
        let excluded = destination.identity()?;
        if excluded.is_some() && source.container_identity()? == excluded {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "the header backup cannot replace its source volume",
            ));
        }
        let mut report = Self::default();
        let normal_slot = report.encrypt_slot(&source, false, normal, excluded, &mut entropy)?;
        let hidden_slot = match hidden {
            Some(_) if normal_slot.len() == HEADER_LEN => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "a VeraCrypt V1 normal volume has no hidden header slot",
                ));
            }
            Some(credentials) => {
                report.encrypt_slot(&source, true, credentials, excluded, &mut entropy)?
            }
            None => {
                let mut bytes = vec![0; normal_slot.len()];
                entropy.fill(&mut bytes)?;
                bytes
            }
        };
        destination.write_backup(|mut file| {
            file.write_all(&normal_slot)?;
            file.write_all(&hidden_slot)?;
            file.sync_all()
        })?;
        Ok(report)
    }
}

fn external_size(file: &File) -> io::Result<usize> {
    let size = file.metadata()?.len();
    if size != GROUP && size != 2 * HEADER_LEN as u64 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "expected a 128 KiB V2 or 1 KiB V1 VeraCrypt header backup",
        ));
    }
    Ok(size as usize)
}

/// Encrypted header slots from the selected backup, held across credential prompts.
pub struct ExternalBackup(Vec<u8>);

impl ExternalBackup {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::read_backup(File::open(path)?)
    }

    #[cfg(target_os = "macos")]
    pub fn open_selected_file(path: &Path, device: u64, inode: u64) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if (metadata.dev(), metadata.ino()) != (device, inode) {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                "selected header backup was replaced; choose it again",
            ));
        }
        Self::read_backup(file)
    }

    fn read_backup(mut file: File) -> io::Result<Self> {
        let mut bytes = vec![0; external_size(&file)?];
        file.read_exact(&mut bytes)?;
        Ok(Self(bytes))
    }
}

fn read_external(backup: &ExternalBackup, host_len: u64, user: &UserKey) -> io::Result<Header> {
    let group = &backup.0;
    let v2 = group.len() == GROUP as usize;
    for hidden in [false, true].into_iter().take(if v2 { 2 } else { 1 }) {
        let at = if hidden { HEADER_SLOT as usize } else { 0 };
        let bytes = group[at..at + HEADER_LEN].try_into().unwrap();
        if let Some(header) = user.unlock(bytes, host_len, hidden)? {
            if header.material.key.has_backup_header() != v2 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "backup size and VeraCrypt header layout do not match",
                ));
            }
            return Ok(header);
        }
    }
    Err(not_found())
}

fn write_slot(source: &Source, offset: u64, header: &[u8]) -> io::Result<()> {
    source.write_all_at(header, offset)?;
    source.sync()
}

fn matches_slot(source: &Source, base: u64, user: &UserKey, expected: &Header) -> io::Result<bool> {
    let Some(existing) = probe(source, base, expected.material.key.hidden, user)? else {
        return Ok(false);
    };
    if !expected.same_volume(&existing) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "backup belongs to a different volume",
        ));
    }
    Ok(true)
}

/// Restores the slot selected by the password. An embedded restore rewrites
/// only its primary header. An external restore also refreshes any embedded copy.
pub fn restore(
    target: Target<'_>,
    external: Option<&Path>,
    credentials: &Credentials<'_>,
) -> io::Result<()> {
    restore_with_entropy(target, external, credentials, Entropy::default())
}

pub fn restore_with_entropy(
    target: Target<'_>,
    external: Option<&Path>,
    credentials: &Credentials<'_>,
    entropy: Entropy,
) -> io::Result<()> {
    let selected = external.map(ExternalBackup::open).transpose()?;
    restore_collecting_entropy(target, selected.as_ref(), credentials, || Ok(entropy)).map(|_| ())
}

/// Requests entropy after verification and reports whether the restored XTS keys are identical.
pub fn restore_collecting_entropy(
    target: Target<'_>,
    external: Option<&ExternalBackup>,
    credentials: &Credentials<'_>,
    collect: impl FnOnce() -> io::Result<Entropy>,
) -> io::Result<bool> {
    on_host(target, Access::ReadWrite, |source| {
        let user = UserKey::from(credentials, source.container_identity()?)?;
        let Some(external) = external else {
            let backup_base = embedded_group(source).ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "no embedded backup header in a volume this small",
                )
            })?;
            let header = from_group(source, backup_base, &user)?;
            matches_slot(source, 0, &user, &header)?;
            write_slot(
                source,
                header.slot(),
                &header.reencrypt(&user, &mut collect()?)?,
            )?;
            return Ok(header.has_identical_xts_keys());
        };
        let header = read_external(external, source.len(), &user)?;
        let primary_matches = matches_slot(source, 0, &user, &header)?;
        if !header.material.key.has_backup_header() {
            write_slot(source, 0, &header.reencrypt(&user, &mut collect()?)?)?;
            return Ok(header.has_identical_xts_keys());
        }
        let backup_base = source.len() - GROUP;
        matches_slot(source, backup_base, &user, &header)?;
        let mut entropy = collect()?;
        let primary = header.reencrypt(&user, &mut entropy)?;
        let backup = header.reencrypt(&user, &mut entropy)?;
        let slot = header.slot();
        if primary_matches {
            write_slot(source, backup_base + slot, &backup)?;
            write_slot(source, slot, &primary)?;
        } else {
            write_slot(source, slot, &primary)?;
            write_slot(source, backup_base + slot, &backup)?;
        }
        Ok(header.has_identical_xts_keys())
    })
}

/// Checks a proposed custom PIM and returns the KDF whose default applies.
pub fn review_change_pim(
    target: Target<'_>,
    old: &Credentials<'_>,
    new: &Credentials<'_>,
) -> io::Result<Prf> {
    let current_prf = match (old.prf, new.prf) {
        (Some(prf), _) => prf,
        (None, Some(prf)) if !new.keeps_password_and_pim(old) => {
            super::validate_new_pim(new.password, new.pim, prf)?;
            return Ok(prf);
        }
        _ => on_host(target, Access::ReadOnly, |source| {
            let user = UserKey::from(old, None)?;
            Ok(from_group(source, 0, &user)?.prf)
        })?,
    };
    new.validate_change(old, current_prf)
}

/// Changes only the unlocked volume's header credentials. Each pass uses a
/// fresh salt. On V2, the old primary remains available until the new backup is durable.
pub fn change(
    target: Target<'_>,
    old: &Credentials<'_>,
    new: &Credentials<'_>,
    passes: NonZeroU32,
) -> io::Result<()> {
    change_with_entropy(target, old, new, passes, Entropy::default())
}

pub fn change_with_entropy(
    target: Target<'_>,
    old: &Credentials<'_>,
    new: &Credentials<'_>,
    passes: NonZeroU32,
    mut entropy: Entropy,
) -> io::Result<()> {
    on_host(target, Access::ReadWrite, |source| {
        let current_key = UserKey::from(old, None)?;
        let header = from_group(source, 0, &current_key)?;
        new.validate_change(old, header.prf)?;
        let new = UserKey::from(new, source.container_identity()?)?;
        let slot = header.slot();
        let embedded = header
            .material
            .key
            .has_backup_header()
            .then(|| source.len() - GROUP);
        if let Some(base) = embedded {
            matches_slot(source, base, &current_key, &header)?;
        }
        for offset in embedded
            .map(|base| base + slot)
            .into_iter()
            .chain(std::iter::once(slot))
        {
            for _ in 0..passes.get() {
                write_slot(source, offset, &header.reencrypt(&new, &mut entropy)?)?;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn keyfile_change_can_keep_an_existing_short_password_and_low_pim() -> io::Result<()> {
        let folder = tempfile::tempdir()?;
        let path = folder.path().join("short-pim.hc");
        fs::copy("tests/fixtures/test.sha512.hc", &path)?;
        let target = Target::Path(&path);
        let fixture = Credentials {
            password: b"test",
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let current = Credentials { pim: 1, ..fixture };
        on_host(target, Access::ReadWrite, |source| {
            let header = from_group(source, 0, &UserKey::from(&fixture, None)?)?;
            let user = UserKey::from(&current, None)?;
            let mut entropy = Entropy::default();
            for offset in [0, source.len() - GROUP] {
                write_slot(source, offset, &header.reencrypt(&user, &mut entropy)?)?;
            }
            Ok(())
        })?;

        let keyfile = folder.path().join("added keyfile");
        fs::write(&keyfile, b"disposable keyfile")?;
        let added = Credentials {
            prf: None,
            keyfiles: &[keyfile],
            ..current
        };
        assert_eq!(review_change_pim(target, &current, &added)?, Prf::Sha512);
        let auto = Credentials {
            prf: None,
            ..current
        };
        for prf in [None, Some(Prf::Sha512)] {
            let replacement = Credentials { prf, ..added };
            assert_eq!(review_change_pim(target, &auto, &replacement)?, Prf::Sha512);
        }
        change(target, &current, &added, NonZeroU32::MIN)?;
        for backup in [false, true] {
            let options = crate::OpenOptions {
                prf: fixture.prf,
                pim: added.pim,
                keyfiles: added.keyfiles.to_vec(),
                backup,
            };
            crate::Volume::open(&path, added.password, &options)?;
        }

        let before = fs::read(&path)?;
        for changed in [
            Credentials { pim: 2, ..added },
            Credentials {
                password: b"new",
                ..added
            },
            Credentials {
                prf: Some(Prf::Sha256),
                ..added
            },
        ] {
            let review = review_change_pim(target, &added, &changed).unwrap_err();
            assert_eq!(review.kind(), ErrorKind::InvalidInput);
            let rejected = change(target, &added, &changed, NonZeroU32::MIN).unwrap_err();
            assert_eq!(rejected.kind(), ErrorKind::InvalidInput);
            assert_eq!(fs::read(&path)?, before);
        }
        Ok(())
    }

    #[test]
    fn master_key_warning_compares_the_complete_xts_halves() {
        for (file, password, prf) in [
            (
                "legacy-v1-aes.hc",
                "crabcrypt-legacy-layout-password",
                Prf::Sha512,
            ),
            (
                "cascade-argon2.hc",
                "crabcrypt-cascade-test-password",
                Prf::Argon2id,
            ),
        ] {
            let mut encrypted = [0; HEADER_LEN];
            File::open(Path::new("tests/fixtures").join(file))
                .unwrap()
                .read_exact(&mut encrypted)
                .unwrap();
            let material = unlock_header_material(&encrypted, password.as_bytes(), 1, prf)
                .unwrap()
                .unwrap();
            let mut header = Header { material, prf };
            assert!(!header.has_identical_xts_keys());
            let size = header.material.key.cipher.key_len();
            let keys = &mut header.material.body[192..];
            keys.copy_within(..size, size);
            assert!(header.has_identical_xts_keys());
            header.material.body[192 + 2 * size - 1] ^= 1;
            assert!(!header.has_identical_xts_keys());
        }
    }
}
