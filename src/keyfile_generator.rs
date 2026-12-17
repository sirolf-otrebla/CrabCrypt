use crate::entropy::Entropy;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "macos"))]
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub const MIN_SIZE: u32 = 64;
pub const MAX_SIZE: u32 = 1 << 20;
pub const MAX_COUNT: u32 = 9_999_999;

#[derive(Clone, Copy, Debug)]
pub enum KeyfileSize {
    Fixed(u32),
    Random,
}

pub struct KeyfileDestination<'a> {
    path: &'a Path,
}

impl<'a> KeyfileDestination<'a> {
    pub fn new(path: &'a Path) -> Self {
        Self { path }
    }

    /// Writes a keyfile without replacing an occupied destination.
    pub fn write_keyfile(&self, write: impl FnOnce(&File) -> io::Result<()>) -> io::Result<()> {
        let directory = self
            .path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        #[cfg(target_os = "macos")]
        return crate::create::write_new_file(self.path, directory, write);
        #[cfg(not(target_os = "macos"))]
        {
            let stage = NamedTempFile::new_in(directory)?;
            write(stage.as_file())?;
            stage
                .persist_noclobber(self.path)
                .map_err(|error| error.error)?;
            Ok(())
        }
    }
}

/// Creates complete keyfiles at new paths. A batch stops at the first failure and retains
/// completed files. The first keyfile uses the supplied path; subsequent files are numbered.
pub fn generate(path: &Path, count: u32, size: KeyfileSize) -> io::Result<()> {
    generate_until_cancelled(path, count, size, || false)
}

/// Stops generation when the caller cancels and preserves completed keyfiles.
pub fn generate_until_cancelled(
    path: &Path,
    count: u32,
    size: KeyfileSize,
    cancelled: impl Fn() -> bool,
) -> io::Result<()> {
    generate_with_entropy(path, count, size, Entropy::default(), cancelled)
}

pub fn generate_with_entropy(
    path: &Path,
    count: u32,
    size: KeyfileSize,
    mut entropy: Entropy,
    cancelled: impl Fn() -> bool,
) -> io::Result<()> {
    if !(1..=MAX_COUNT).contains(&count) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("Choose between 1 and {MAX_COUNT} keyfiles."),
        ));
    }
    if let KeyfileSize::Fixed(bytes) = size
        && !(MIN_SIZE..=MAX_SIZE).contains(&bytes)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("Choose a keyfile size between {MIN_SIZE} and {MAX_SIZE} bytes."),
        ));
    }
    let filename = path.file_name().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "Choose a filename for the keyfiles.",
        )
    })?;
    let directory = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    for index in 0..count {
        let destination = directory.join(numbered_name(Path::new(filename), index));
        if let Err(error) = generate_one(&destination, size, &mut entropy, &cancelled) {
            let summary = match error.kind() {
                ErrorKind::Interrupted if error.get_ref().is_none() => {
                    "Keyfile generation stopped.".to_string()
                }
                ErrorKind::Interrupted => format!("Keyfile generation stopped. {error}"),
                ErrorKind::AlreadyExists => format!(
                    "{} already exists. Choose another name.",
                    destination.display()
                ),
                _ => format!("Could not create {}: {error}", destination.display()),
            };
            return Err(io::Error::new(
                error.kind(),
                format!("{summary} Created {index} of {count} keyfiles."),
            ));
        }
    }
    Ok(())
}

fn numbered_name(name: &Path, index: u32) -> PathBuf {
    if index == 0 {
        return name.to_owned();
    }
    let mut numbered = OsString::from(name.file_stem().unwrap());
    numbered.push(format!("_{index}"));
    if let Some(ext) = name.extension() {
        numbered.push(".");
        numbered.push(ext);
    }
    numbered.into()
}

fn generate_one(
    destination: &Path,
    size: KeyfileSize,
    entropy: &mut Entropy,
    cancelled: &impl Fn() -> bool,
) -> io::Result<()> {
    if cancelled() {
        return Err(ErrorKind::Interrupted.into());
    }
    let length = match size {
        KeyfileSize::Fixed(bytes) => bytes,
        KeyfileSize::Random => loop {
            let mut random = [0; 4];
            entropy.fill(&mut random)?;
            let value = u32::from_ne_bytes(random) & (MAX_SIZE - 1);
            if value <= MAX_SIZE - MIN_SIZE {
                break MIN_SIZE + value;
            }
        },
    };
    let mut bytes = Zeroizing::new(vec![0; length as usize]);
    entropy.fill(&mut bytes)?;
    KeyfileDestination::new(destination).write_keyfile(|mut file| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        if cancelled() {
            return Err(ErrorKind::Interrupted.into());
        }
        Ok(())
    })
}
