use crate::{UNIT_SIZE, Volume};
use std::io;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) const BOOT_HEADER_OFFSET: u64 = 62 * UNIT_SIZE as u64;

pub(crate) struct SystemPartition {
    start: u64,
    encrypted_len: u64,
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
impl SystemPartition {
    fn locate(
        key: &crate::VolumeKey,
        start: u64,
        partition_len: u64,
        encrypted: u64,
    ) -> io::Result<Self> {
        use std::io::ErrorKind;
        let sector = u64::from(key.sector_size);
        let extent = key.data_offset.checked_add(encrypted);
        let Some(remaining) = extent
            .and_then(|end| end.checked_sub(start))
            .filter(|remaining| *remaining != 0 && start >= key.data_offset)
        else {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "The selected partition is outside the system encryption key scope.",
            ));
        };
        if encrypted > key.data_len
            || !start.is_multiple_of(sector)
            || !remaining.is_multiple_of(sector)
            || !partition_len.is_multiple_of(sector)
            || start.checked_add(partition_len).is_none()
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Invalid system encryption range.",
            ));
        }
        Ok(Self {
            start,
            encrypted_len: if encrypted == key.data_len {
                partition_len
            } else {
                remaining.min(partition_len)
            },
        })
    }
}

impl Volume {
    pub fn system_scope(&self) -> bool {
        self.system.is_some()
    }

    pub(crate) fn io_alignment(&self) -> usize {
        if self.system_scope() {
            self.sector_size() as usize
        } else {
            UNIT_SIZE
        }
    }

    pub(crate) fn xts_unit(&self, offset: u64) -> u64 {
        (self.system.as_ref().map_or(0, |system| system.start) + offset) / UNIT_SIZE as u64
    }

    pub(crate) fn decrypt_at(&self, offset: u64, data: &mut [u8]) -> io::Result<()> {
        let Some(system) = &self.system else {
            return self.key.decrypt_units(offset / UNIT_SIZE as u64, data);
        };
        let end = system
            .encrypted_len
            .saturating_sub(offset)
            .min(data.len() as u64) as usize;
        // Windows repair can leave the first logical NTFS sector in plaintext.
        let skip = if offset == 0 && data.starts_with(b"\xeb\x52\x90NTFS ") {
            self.sector_size() as usize
        } else {
            0
        };
        if skip < end {
            self.key
                .decrypt_units(self.xts_unit(offset + skip as u64), &mut data[skip..end])?;
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn open_system_partition(
        path: &std::path::Path,
        password: &[u8],
        options: &crate::OpenOptions,
        selected_id: Option<u64>,
        writable: bool,
    ) -> io::Result<Self> {
        Self::open_system_for_mount(
            path,
            password,
            options,
            crate::HostOptions {
                read_write: writable,
                device_id: selected_id,
                ..Default::default()
            },
        )
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn open_system_for_mount(
        path: &std::path::Path,
        password: &[u8],
        options: &crate::OpenOptions,
        host: crate::HostOptions,
    ) -> io::Result<Self> {
        let writable = host.read_write;
        use crate::{
            Access, NoMatchingHeader, Prf, Source, WriteAccess, crypto, keyfiles, properties,
        };
        use std::{io::ErrorKind, sync::RwLock};

        if options.backup {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "A system partition uses the header on its whole disk.",
            ));
        }
        #[cfg(target_os = "macos")]
        let initial_access = Access::ReadOnly;
        #[cfg(target_os = "linux")]
        let initial_access = if writable {
            Access::ReadWrite
        } else {
            Access::ReadOnly
        };
        let (source, start, header) = Source::system_partition(path, &host, initial_access)?;
        let password = keyfiles::apply(password, &options.keyfiles)?;
        let candidates = options.prf.as_ref().map_or(
            &[
                Prf::Sha256,
                Prf::Sha512,
                Prf::Blake2s,
                Prf::Whirlpool,
                Prf::Streebog,
            ][..],
            std::slice::from_ref,
        );
        for &prf in candidates {
            let Some((mut key, encrypted)) =
                crypto::unlock_system_header(&header, &password, options.pim, prf)?
            else {
                continue;
            };
            let complete = encrypted == key.data_len;
            let scope = SystemPartition::locate(&key, start, source.len(), encrypted)?;
            let mode = if writable && complete {
                WriteAccess::ReadWrite
            } else {
                WriteAccess::ReadOnly
            };
            #[cfg(target_os = "macos")]
            let source = if matches!(mode, WriteAccess::ReadWrite) {
                let id = source.device_id().expect("opened a selected partition");
                drop(source);
                Source::open_selected_mount_device(
                    path,
                    Access::ReadWrite,
                    id,
                    host.allow_read_only_fallback,
                )?
            } else {
                source
            };
            let mode = if source.read_only_fallback {
                WriteAccess::ReadOnly
            } else {
                mode
            };
            key.data_offset = 0;
            key.data_len = source.len();
            key.hidden = false;
            return Ok(Self {
                source,
                key,
                prf,
                system: Some(scope),
                access: RwLock::new(mode),
                telemetry: properties::Telemetry::new(options.pim, options.backup),
            });
        }
        Err(io::Error::new(ErrorKind::InvalidData, NoMatchingHeader))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Access, Prf, Source, WriteAccess, crypto, properties};
    use std::sync::RwLock;

    const PASSWORD: &[u8] = b"public-inactive-system-fixture";
    const HEADER: &[u8; 512] = include_bytes!("../tests/fixtures/system-partial.header");

    #[test]
    fn system_scope_rejects_outside_or_overflowing_partitions() {
        let (key, encrypted) = crypto::unlock_system_header(HEADER, PASSWORD, 7, Prf::Sha256)
            .unwrap()
            .unwrap();
        for start in [
            0,
            key.data_offset - 512,
            key.data_offset + encrypted,
            u64::MAX,
        ] {
            assert!(SystemPartition::locate(&key, start, 512, encrypted).is_err());
        }
        assert!(SystemPartition::locate(&key, key.data_offset, 512, u64::MAX).is_err());
        assert!(
            crypto::unlock_system_header(HEADER, PASSWORD, 8, Prf::Sha256)
                .unwrap()
                .is_none()
        );
        assert!(crypto::unlock_system_header(HEADER, PASSWORD, 7, Prf::Argon2id).is_err());
    }

    #[test]
    fn windows_efi_boot_streebog_header_recovers_upstream_fat_volume() {
        let header = include_bytes!("../tests/fixtures/system-efi-streebog.header");
        let (key, encrypted) = crypto::unlock_system_header(header, PASSWORD, 7, Prf::Streebog)
            .unwrap()
            .unwrap();
        assert_eq!(encrypted, key.data_len);
        let ciphertext = include_bytes!("../tests/fixtures/test.sha512.hc");
        let mut fat = ciphertext[131072..131072 + 262144].to_vec();
        key.decrypt_units(256, &mut fat).unwrap();
        use sha2::{Digest, Sha256};
        assert_eq!(
            format!("{:x}", Sha256::digest(&fat)),
            "eef460d147e613d70df39a8e6e83b624fc1d258d8ae35875caf6579a05cba95b"
        );
    }

    #[test]
    fn unaligned_reads_preserve_clear_ntfs_boot_sector_and_partial_tail() {
        let (mut key, _) = crypto::unlock_system_header(HEADER, PASSWORD, 7, Prf::Sha256)
            .unwrap()
            .unwrap();
        let start = 128 * 1024;
        let sector = 4096;
        let mut plaintext: Vec<u8> = (0..3 * sector).map(|i| (i % 251) as u8).collect();
        plaintext[..8].copy_from_slice(b"\xeb\x52\x90NTFS ");
        let mut bytes = plaintext.clone();
        key.encrypt_units(
            (start + sector as u64) / 512,
            &mut bytes[sector..2 * sector],
        )
        .unwrap();
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("partition");
        std::fs::write(&path, &bytes).unwrap();
        key.data_offset = 0;
        key.data_len = bytes.len() as u64;
        key.sector_size = sector as u32;
        let volume = Volume {
            source: Source::open(&path, Access::ReadOnly).unwrap(),
            key,
            prf: Prf::Sha256,
            system: Some(SystemPartition {
                start,
                encrypted_len: 2 * sector as u64,
            }),
            access: RwLock::new(WriteAccess::ReadOnly),
            telemetry: properties::Telemetry::new(0, false),
        };
        for (offset, count) in [(0, bytes.len()), (8, sector), (sector / 2, 2 * sector)] {
            let mut actual = vec![0; count];
            volume.read_at(offset as u64, &mut actual).unwrap();
            assert!(actual == plaintext[offset..offset + count]);
        }
    }
}
