mod control;
mod destination;
mod filesystem;
mod overwrite;
pub use control::{CreationCancelled, CreationControl, CreationProgress, CreationStage};
pub(crate) use destination::{remove_reserved_file, write_new_file};
pub use filesystem::VolumeFilesystem;
pub(crate) use filesystem::{PreparedFilesystem, prepare_filesystem};
pub use overwrite::ContainerReplacement;

use crate::crypto::{
    CipherSuite, HEADER_GROUP_SIZE, NewVolumeKeys, Prf, VolumeLayout, validate_new_pim,
    validate_password,
};
use crate::entropy::Entropy;
use crate::keyfiles::Container;
use crate::source::sync_target;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileExt, FileTypeExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const GROUP_BYTES: u64 = HEADER_GROUP_SIZE as u64;
/// The minimum file container fits two header groups and VeraCrypt's minimum FAT data area.
pub const MIN_NORMAL_CONTAINER_BYTES: u64 = 2 * GROUP_BYTES + 9 * 4096;
const MAX_HOST_BYTES: u64 = 1 << 50; // VeraCrypt's XTS limit for 128-bit block ciphers.
const IMAGE_SECTOR_SIZE: u32 = 512; // Logical sectors used by VeraCrypt's macOS virtual disk.

#[derive(Clone, Debug)]
pub struct CreationOptions {
    pub filesystem: VolumeFilesystem,
    pub volume_name: Option<String>,
    pub cluster_size: Option<u32>,
    pub quick: bool,
    pub cipher: CipherSuite,
    pub prf: Prf,
    pub pim: u32,
    pub keyfiles: Vec<PathBuf>,
}

impl Default for CreationOptions {
    fn default() -> Self {
        Self {
            filesystem: VolumeFilesystem::Exfat,
            volume_name: None,
            cluster_size: None,
            quick: false,
            cipher: CipherSuite::default(),
            prf: Prf::Sha512,
            pim: 0,
            keyfiles: Vec::new(),
        }
    }
}

impl CreationOptions {
    pub(crate) fn effective_password(
        &self,
        password: &[u8],
        excluded: Option<(u64, u64)>,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        self.password_for_target(
            password,
            excluded.map_or(Container::None, Container::Modifying),
        )
    }

    pub(crate) fn password_for_target(
        &self,
        password: &[u8],
        target: Container,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        validate_new_pim(password, self.pim, self.prf)?;
        let effective = crate::keyfiles::mix_keyfiles(password, &self.keyfiles, target)?;
        validate_password(&effective)?;
        Ok(effective)
    }
}

/// Creates a normal encrypted file container without overwriting an existing path.
/// Filesystems without exclusive rename or hard links reserve the final name during formatting.
pub fn create_file(
    path: &Path,
    size: u64,
    password: &[u8],
    options: &CreationOptions,
    progress: impl FnMut(u64, u64),
) -> io::Result<()> {
    create_file_with_entropy(path, size, password, options, Entropy::default(), progress)
}

pub fn create_file_with_entropy(
    path: &Path,
    size: u64,
    password: &[u8],
    options: &CreationOptions,
    entropy: Entropy,
    progress: impl FnMut(u64, u64),
) -> io::Result<()> {
    control::with_progress(progress, |control| {
        create_file_with_control(path, size, password, options, entropy, control)
    })
}

pub fn create_file_with_control(
    path: &Path,
    size: u64,
    password: &[u8],
    options: &CreationOptions,
    entropy: Entropy,
    control: &mut CreationControl<'_>,
) -> io::Result<()> {
    control.report(CreationStage::Preparing, 0, size);
    control.check(false)?;
    let password = options.effective_password(password, None)?;
    validate_geometry(size, IMAGE_SECTOR_SIZE)?;
    match fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!("Destination already exists: {}", path.display()),
            ));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    crate::keyfiles::check_destination(path, &options.keyfiles)?;
    control.check(false)?;
    write_new_file(path, parent, |image| {
        image.set_len(size)?;
        format_volume(
            image,
            size,
            IMAGE_SECTOR_SIZE,
            &password,
            options,
            entropy,
            control,
            FormatTarget::New,
        )?;
        control.check(false)?;
        Ok(())
    })?;
    control.report(CreationStage::Finished, size, size);
    Ok(())
}

pub fn create_disk_with_options(
    path: &Path,
    expected_registry_id: u64,
    password: &[u8],
    options: &CreationOptions,
    progress: impl FnMut(u64, u64),
) -> io::Result<()> {
    create_disk_with_entropy(
        path,
        expected_registry_id,
        password,
        options,
        Entropy::default(),
        progress,
    )
}

pub fn create_disk_with_entropy(
    path: &Path,
    expected_registry_id: u64,
    password: &[u8],
    options: &CreationOptions,
    entropy: Entropy,
    progress: impl FnMut(u64, u64),
) -> io::Result<()> {
    control::with_progress(progress, |control| {
        create_disk_with_control(
            path,
            expected_registry_id,
            password,
            options,
            entropy,
            control,
        )
    })
}

pub fn create_disk_with_control(
    path: &Path,
    expected_registry_id: u64,
    password: &[u8],
    options: &CreationOptions,
    entropy: Entropy,
    control: &mut CreationControl<'_>,
) -> io::Result<()> {
    control.check(false)?;
    let device = crate::source::NativeCreationDevice::select_device(path, expected_registry_id)?;
    let target = if options.keyfiles.is_empty() {
        Container::None
    } else {
        device.keyfile_target()?
    };
    format_selected_device(target, password, options, entropy, control, || {
        device.open_device()
    })
}

impl crate::TextCreationDevice {
    /// Format the previously selected disk after rechecking its identity and geometry.
    pub fn create_with_control(
        &self,
        password: &[u8],
        options: &CreationOptions,
        entropy: Entropy,
        control: &mut CreationControl<'_>,
    ) -> io::Result<()> {
        control.check(false)?;
        let target = if options.keyfiles.is_empty() {
            Container::None
        } else {
            self.keyfile_target()?
        };
        format_selected_device(target, password, options, entropy, control, || self.open())
    }
}

fn format_selected_device(
    target: Container,
    password: &[u8],
    options: &CreationOptions,
    entropy: Entropy,
    control: &mut CreationControl<'_>,
    open: impl FnOnce() -> io::Result<(File, u64, u32)>,
) -> io::Result<()> {
    control.report(CreationStage::Preparing, 0, 0);
    control.check(false)?;
    let password = options.password_for_target(password, target)?;
    control.check(false)?;
    let device = open();
    control.check(false)?;
    let (device, size, sector_size) = device?;
    format_volume(
        &device,
        size,
        sector_size,
        &password,
        options,
        entropy,
        control,
        FormatTarget::Existing,
    )?;
    control.report(CreationStage::Finished, size, size);
    Ok(())
}

/// Erases all existing data on the target and creates a normal VeraCrypt volume.
/// The caller must own the writable file exclusively or hold an exclusive, unmounted disk.
pub fn create_volume(
    file: &File,
    len: u64,
    sector_size: u32,
    password: &[u8],
    progress: impl FnMut(u64, u64),
) -> io::Result<()> {
    create_volume_with_options(
        file,
        len,
        sector_size,
        password,
        &CreationOptions::default(),
        progress,
    )
}

/// Erases an exclusively opened target using the selected cipher, KDF and credentials.
pub fn create_volume_with_options(
    file: &File,
    len: u64,
    sector_size: u32,
    password: &[u8],
    options: &CreationOptions,
    progress: impl FnMut(u64, u64),
) -> io::Result<()> {
    control::with_progress(progress, |control| {
        create_volume_with_control(file, len, sector_size, password, options, control)
    })
}

pub fn create_volume_with_control(
    file: &File,
    len: u64,
    sector_size: u32,
    password: &[u8],
    options: &CreationOptions,
    control: &mut CreationControl<'_>,
) -> io::Result<()> {
    control.report(CreationStage::Preparing, 0, len);
    control.check(false)?;
    let target = if options.keyfiles.is_empty() {
        Container::None
    } else {
        Container::descriptor(file)?
    };
    let password = options.password_for_target(password, target)?;
    format_volume(
        file,
        len,
        sector_size,
        &password,
        options,
        Entropy::default(),
        control,
        FormatTarget::Existing,
    )?;
    control.report(CreationStage::Finished, len, len);
    Ok(())
}

fn validate_geometry(len: u64, sector_size: u32) -> io::Result<u64> {
    let sector = u64::from(sector_size);
    if !(512..=4096).contains(&sector_size)
        || !sector_size.is_power_of_two()
        || !len.is_multiple_of(sector)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "unsupported disk sector geometry",
        ));
    }
    if !(MIN_NORMAL_CONTAINER_BYTES..=MAX_HOST_BYTES).contains(&len) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "A VeraCrypt volume needs at least 36 KiB of usable space and can be at most 1 PiB",
        ));
    }
    Ok(len - 2 * GROUP_BYTES)
}

enum FormatTarget<'a> {
    New,
    Existing,
    Replacing(&'a ContainerReplacement),
}

fn format_volume(
    file: &File,
    len: u64,
    sector_size: u32,
    password: &[u8],
    options: &CreationOptions,
    mut entropy: Entropy,
    control: &mut CreationControl<'_>,
    mode: FormatTarget<'_>,
) -> io::Result<()> {
    control.check(false)?;
    let existing_target = !matches!(mode, FormatTarget::New);
    let data_len = validate_geometry(len, sector_size)?;
    let target = file.metadata()?;
    let kind = target.file_type();
    let geometry = if kind.is_file() {
        (target.len(), sector_size as usize)
    } else if kind.is_block_device() || kind.is_char_device() {
        crate::source::disk_geometry(file)?
    } else {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "expected a volume file or disk device",
        ));
    };
    if !matches!(mode, FormatTarget::Replacing(_)) && geometry != (len, sector_size as usize) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "target size or logical sector size does not match the requested volume",
        ));
    }
    let keys = NewVolumeKeys::generate(
        password,
        VolumeLayout {
            data_len,
            sector_size,
            hidden_offset: None,
        },
        options.cipher,
        options.prf,
        options.pim,
        &mut entropy,
    )?;
    control.check(false)?;
    let template = prepare_filesystem(data_len, options);
    control.check(false)?;
    let template = template?;
    let mut scratch = vec![0; 1024 * 1024];
    // Invalidate both old header groups before changing any of their data sectors.
    keys.initialize_free_units(0, &mut scratch[..HEADER_GROUP_SIZE])?;
    let backup_unit = (len - GROUP_BYTES) / crate::UNIT_SIZE as u64;
    keys.initialize_free_units(
        backup_unit,
        &mut scratch[HEADER_GROUP_SIZE..2 * HEADER_GROUP_SIZE],
    )?;
    control.report(CreationStage::WritingData, 0, len);
    if let FormatTarget::Replacing(selected) = mode {
        selected.resize(len, options.quick, control)?;
    } else {
        control.check(false)?;
    }
    file.write_all_at(&scratch[..HEADER_GROUP_SIZE], 0)?;
    file.write_all_at(
        &scratch[HEADER_GROUP_SIZE..2 * HEADER_GROUP_SIZE],
        len - GROUP_BYTES,
    )?;
    control.check_flush(existing_target, sync_target(file, target.is_file()))?;

    let mut metadata = template.regions().iter().peekable();
    let sector = u64::from(sector_size);
    let mut offset = 0;
    while offset < data_len {
        if let Err(cancelled) = control.check(existing_target) {
            return Err(cancelled.after_flush(sync_target(file, target.is_file())));
        }
        if options.quick {
            let Some(next) = metadata.peek() else { break };
            offset = offset.max(next.start / sector * sector);
        }
        let mut count = (data_len - offset).min(scratch.len() as u64) as usize;
        if options.quick {
            let region_end = metadata.peek().unwrap().end.next_multiple_of(sector);
            count = count.min((region_end - offset) as usize);
        }
        let end = offset + count as u64;
        let buf = &mut scratch[..count];
        if options.quick {
            // A metadata extent can occupy only part of a physical sector.
            file.read_exact_at(buf, GROUP_BYTES + offset)?;
        } else {
            keys.initialize_free_units((GROUP_BYTES + offset) / crate::UNIT_SIZE as u64, buf)?;
        }
        // Overlay the live filesystem sectors, then issue one device-aligned write.
        while let Some(region) = metadata.peek().filter(|r| r.start < end) {
            let start = region.start.max(offset);
            let bytes =
                &mut buf[(start - offset) as usize..(region.end.min(end) - offset) as usize];
            template.read_exact_at(bytes, start)?;
            keys.encrypt_units((GROUP_BYTES + start) / crate::UNIT_SIZE as u64, bytes)?;
            if region.end > end {
                break;
            }
            metadata.next();
        }
        file.write_all_at(buf, GROUP_BYTES + offset)?;
        offset = end;
        control.report(CreationStage::WritingData, offset, len);
    }
    control.report(CreationStage::FlushingData, offset, len);
    control.check_flush(existing_target, sync_target(file, target.is_file()))?;
    // Complete both headers once the device commit starts. New files still have a publication checkpoint.
    control.report(CreationStage::WritingHeaders, offset, len);
    file.write_all_at(keys.backup_header_group(), len - GROUP_BYTES)?;
    file.write_all_at(keys.primary_header_group(), 0)?;
    match sync_target(file, target.is_file()) {
        Ok(()) => Ok(()),
        Err(error) => control.check_flush(existing_target, Err(error)),
    }
}
