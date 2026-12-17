use crate::{Volume, WriteAccess};
use serde_json::{Value, json};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct Telemetry {
    pub(crate) bytes_read: AtomicU64,
    pub(crate) bytes_written: AtomicU64,
    dynamic_pim: bool,
    backup: bool,
}

impl Telemetry {
    pub(crate) fn new(pim: u32, backup: bool) -> Self {
        Self {
            bytes_read: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            dynamic_pim: pim != 0,
            backup,
        }
    }
}

impl Volume {
    /// Reports metadata from the unlocked header and completed plaintext I/O since opening.
    pub fn properties(&self) -> io::Result<Value> {
        let access = self
            .access
            .read()
            .map_err(|_| io::Error::other("volume I/O lock poisoned"))?;
        let (volume_type, protection) = match (&*access, self.is_hidden()) {
            (_, true) => ("hidden", "not_applicable"),
            (WriteAccess::ProtectHidden(_), false) => ("outer", "enabled"),
            (WriteAccess::ProtectionTriggered, false) => ("outer", "triggered"),
            (_, false) => ("normal", "disabled"),
        };
        let key_bits = self.key.data_key_bits();
        let version_two = self.key.has_backup_header();
        let backup_available = version_two && !self.system_scope();
        Ok(json!({
            "bytes": self.len(), "sector_size": self.sector_size(),
            "cipher": self.cipher(), "kdf": self.prf().name(), "kdf_name": self.prf().display_name(),
            "hidden": self.is_hidden(), "system_scope": self.system_scope(),
            "volume_type": volume_type, "read_only": matches!(*access, WriteAccess::ReadOnly),
            "hidden_protection": protection,
            "key_size_bits": key_bits, "secondary_key_size_bits": key_bits,
            "block_size_bits": 128, "mode": "XTS", "dynamic_pim": self.telemetry.dynamic_pim,
            "format_version": if version_two { 2 } else { 1 },
            "backup_header_available": backup_available,
            "header_used": if self.telemetry.backup { "backup" } else { "primary" },
            "bytes_read": self.telemetry.bytes_read.load(Ordering::Relaxed),
            "bytes_written": self.telemetry.bytes_written.load(Ordering::Relaxed),
        }))
    }
}
