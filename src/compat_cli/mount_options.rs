use super::invalid;
use std::io;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MountFilesystem {
    Automatic,
    DeviceOnly,
}

impl MountFilesystem {
    pub(super) fn parse_choice(value: &str) -> io::Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::DeviceOnly),
            // VeraCrypt accepts these names on Mac and lets DiskImages detect the filesystem.
            #[cfg(target_os = "macos")]
            "fat" | "exfat" | "hfs" | "hfs+" | "macosext" | "apfs" | "btrfs" => Ok(Self::Automatic),
            #[cfg(target_os = "macos")]
            _ => Err(invalid("Unsupported --filesystem value. See -t --help.")),
            #[cfg(target_os = "linux")]
            _ => Err(invalid(
                "Selecting a filesystem driver when mounting is unsupported in text mode.",
            )),
        }
    }
}

#[derive(Default)]
pub(super) struct MountOptions {
    pub(super) read_only: bool,
    pub(super) backup_header: bool,
    pub(super) system_scope: bool,
    pub(super) update_timestamps: bool,
}

impl MountOptions {
    #[cfg(target_os = "macos")]
    pub(super) fn split_options(options: &str) -> impl Iterator<Item = &str> {
        options.split_terminator(',')
    }

    pub(super) fn parse(options: &str) -> io::Result<Self> {
        let mut flags = Self::default();
        #[cfg(target_os = "macos")]
        let options = Self::split_options(options);
        #[cfg(target_os = "linux")]
        let options = options.split(',');
        for option in options {
            match option {
                "ro" | "readonly" => flags.read_only = true,
                "headerbak" => flags.backup_header = true,
                "system" => flags.system_scope = true,
                "timestamp" | "ts" => flags.update_timestamps = true,
                "nokernelcrypto" => {}
                _ => return Err(invalid("Unsupported --mount-options value. See -t --help.")),
            }
        }
        Ok(flags)
    }
}
