use super::{MIN_EXTENT, MIN_HOST, PreparedHidden};
use crate::create::{CreationControl, CreationOptions, CreationStage};
use crate::entropy::Entropy;
use crate::headers::{Target, open_host};
use crate::keyfiles::Container;
use crate::{Access, MIN_NORMAL_CONTAINER_BYTES, Source, TextCreationDevice, UNIT_SIZE};
use std::io::{self, ErrorKind};
use std::ops::RangeInclusive;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Existing container selected across the Unix text interface's hidden-volume prompts.
///
/// VeraCrypt's text procedure uses a fully initialized outer container before
/// creating its outer filesystem. The caller selects the extent and keeps the
/// host dismounted for the entire operation.
pub struct TextHost(Selected);

enum Selected {
    File { path: PathBuf, source: Source },
    Device(TextCreationDevice),
}

impl TextHost {
    pub fn select(path: &Path) -> io::Result<Self> {
        let selected = if let Some(device) = TextCreationDevice::select(path)? {
            Selected::Device(device)
        } else {
            let path = std::path::absolute(path)?;
            let metadata = path.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "select an existing regular file or a disk for text-mode hidden creation",
                ));
            }
            let source = open_host(
                Target::File(&path, metadata.dev(), metadata.ino()),
                Access::ReadWrite,
                false,
            )?;
            source.check_file_holders()?;
            Selected::File { path, source }
        };
        let host = Self(selected);
        if host.len() < MIN_HOST || !host.len().is_multiple_of(u64::from(host.sector_size())) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "the outer host must be at least {MIN_HOST} bytes and aligned to a {}-byte sector",
                    host.sector_size()
                ),
            ));
        }
        host.check_selected()?;
        Ok(host)
    }

    fn len(&self) -> u64 {
        match &self.0 {
            Selected::File { source, .. } => source.len(),
            Selected::Device(device) => device.size(),
        }
    }

    pub fn sector_size(&self) -> u32 {
        match &self.0 {
            Selected::File { .. } => UNIT_SIZE as u32,
            Selected::Device(device) => device.sector_size(),
        }
    }

    pub fn is_device(&self) -> bool {
        matches!(self.0, Selected::Device(_))
    }

    pub fn size_range(&self) -> RangeInclusive<u64> {
        MIN_EXTENT..=self.len() - MIN_NORMAL_CONTAINER_BYTES
    }

    pub fn rounded_size(&self, requested: u64) -> io::Result<u64> {
        requested
            .checked_next_multiple_of(u64::from(self.sector_size()))
            .filter(|size| self.size_range().contains(size))
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "Incorrect volume size"))
    }

    fn check_selected(&self) -> io::Result<()> {
        match &self.0 {
            Selected::Device(device) => device.check_identity(),
            Selected::File { path, source } => {
                let metadata = path.metadata()?;
                if metadata.is_file()
                    && (metadata.dev(), metadata.ino()) == source.file_identity()?
                    && metadata.len() == source.len()
                {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "the selected outer container changed; select it again",
                    ))
                }
            }
        }
    }

    /// Writes the hidden header slots and the new filesystem's metadata into
    /// the explicitly selected extent. This workflow has no outer credentials.
    pub fn create(
        self,
        requested: u64,
        password: &[u8],
        options: &CreationOptions,
        mut entropy: Entropy,
        control: &mut CreationControl<'_>,
    ) -> io::Result<()> {
        let size = self.rounded_size(requested)?;
        control.report(CreationStage::Preparing, 0, 0);
        control.check(false)?;
        self.check_selected()?;
        let target = match &self.0 {
            _ if options.keyfiles.is_empty() => Container::None,
            Selected::File { source, .. } => Container::Modifying(source.file_identity()?),
            Selected::Device(device) => device.keyfile_target()?,
        };
        let secret = options.password_for_target(password, target)?;
        let prepared = PreparedHidden::new(
            self.len(),
            size,
            self.sector_size(),
            &secret,
            options,
            &mut entropy,
        )?;
        control.check(false)?;
        let opened;
        let source = match &self.0 {
            Selected::File { source, .. } => source,
            Selected::Device(device) => {
                opened = device.open_hidden_source()?;
                &opened
            }
        };
        prepared.write(source, &mut entropy, control, || self.check_selected())
    }
}
