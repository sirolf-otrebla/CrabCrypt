use std::fs::{self, File};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const LEGACY_PASSWORD_BYTES: usize = 64;
const MAX_PASSWORD_BYTES: usize = 128;
pub(crate) const MAX_KEYFILE_BYTES: u64 = 1024 * 1024;

enum VirtualKeyfile {
    Token(crate::tokens::TokenPath),
    #[cfg(target_os = "macos")]
    Card(crate::emv::CardPath),
}

impl VirtualKeyfile {
    fn from_path(path: &Path) -> io::Result<Option<Self>> {
        #[cfg(target_os = "macos")]
        if let Some(card) = crate::emv::CardPath::from_keyfile(path)? {
            return Ok(Some(Self::Card(card)));
        }
        crate::tokens::TokenPath::from_keyfile(path).map(|key| key.map(Self::Token))
    }

    fn read(self) -> io::Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Token(path) => crate::tokens::read(&path),
            #[cfg(target_os = "macos")]
            Self::Card(path) => crate::emv::read(path),
        }
    }
}

pub(crate) fn check_destination(path: &Path, keyfiles: &[PathBuf]) -> io::Result<()> {
    if keyfiles.is_empty() {
        return Ok(());
    }
    let Some(name) = path.file_name() else {
        return Ok(());
    };
    let folder = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let conflict = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Choose a location outside the keyfile directory and its visible symlink targets. Adding a file there would change the volume credentials.",
        )
    };
    let mut probe = None;
    for keyfile in keyfiles {
        if VirtualKeyfile::from_path(keyfile)?.is_some() || !keyfile.is_dir() {
            continue;
        }
        if !(cfg!(unix) && name.as_encoded_bytes().starts_with(b"."))
            && keyfile.canonicalize()? == folder
        {
            return Err(conflict());
        }
        for entry in fs::read_dir(keyfile)? {
            let entry = entry?;
            if !entry.file_type()?.is_symlink() {
                continue;
            }
            #[cfg(unix)]
            if entry.file_name().as_encoded_bytes().starts_with(b".") {
                continue;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN;
                if entry.metadata()?.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0 {
                    continue;
                }
            }
            let mut target = entry.path();
            if !matches!(fs::metadata(&target), Err(e) if e.kind() == io::ErrorKind::NotFound) {
                continue;
            }
            while let Ok(next) = fs::read_link(&target) {
                target.pop();
                target.push(next);
            }
            let Some(target_name) = target.file_name() else {
                continue;
            };
            let Some(target_dir) = target.parent() else {
                continue;
            };
            if !target
                .as_os_str()
                .as_encoded_bytes()
                .ends_with(target_name.as_encoded_bytes())
                || target_dir.canonicalize().ok().as_deref() != Some(&folder)
            {
                continue;
            }
            if target_name == name {
                return Err(conflict());
            }
            // Let the destination filesystem compare case and Unicode normalization.
            if probe.is_none() {
                let directory = tempfile::tempdir_in(&folder)?;
                File::create_new(directory.path().join(name))?;
                probe = Some(directory);
            }
            if probe.as_ref().unwrap().path().join(target_name).is_file() {
                return Err(conflict());
            }
        }
    }
    Ok(())
}

pub(crate) enum Container {
    None,
    Modifying((u64, u64)),
    #[cfg(target_os = "macos")]
    ModifyingDisk {
        selected: (u64, u64),
        whole: (u64, u64),
        backing: Option<DiskImageBacking>,
    },
    #[cfg(windows)]
    Opening((u64, u64)),
}

#[cfg(target_os = "macos")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DiskImageBacking {
    identity: (u64, u64),
    bundle: Option<PathBuf>,
}

#[cfg(target_os = "macos")]
impl DiskImageBacking {
    pub(crate) fn from_backing_path(
        path: &Path,
        metadata: &fs::Metadata,
        is_sparsebundle: bool,
    ) -> Option<Self> {
        let bundle = if is_sparsebundle {
            Some(metadata.is_dir().then(|| path.to_owned())?)
        } else if metadata.is_file() {
            None
        } else {
            return None;
        };
        Some(Self {
            identity: (metadata.dev(), metadata.ino()),
            bundle,
        })
    }

    fn contains_keyfile(&self, path: &Path, metadata: &fs::Metadata) -> io::Result<bool> {
        let identity = (metadata.dev(), metadata.ino());
        if self.identity == identity {
            return Ok(true);
        }
        let Some(bundle) = &self.bundle else {
            return Ok(false);
        };
        let resolved = path.canonicalize()?;
        let current = resolved.metadata()?;
        if identity != (current.dev(), current.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "The selected keyfile changed.",
            ));
        }
        for ancestor in resolved.ancestors().skip(1) {
            let directory = ancestor.metadata()?;
            if self.identity == (directory.dev(), directory.ino()) {
                return Ok(true);
            }
        }
        if metadata.is_file() && metadata.dev() == self.identity.0 && metadata.nlink() > 1 {
            for entry in fs::read_dir(bundle)?.chain(fs::read_dir(bundle.join("bands"))?) {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let linked = entry.metadata()?;
                    if identity == (linked.dev(), linked.ino()) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
}

#[cfg(target_os = "macos")]
impl Container {
    pub(crate) fn disk_with_backing(
        path: &Path,
        backing: Option<DiskImageBacking>,
    ) -> io::Result<Self> {
        let name = crate::source::bsd_disk_name(path).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Expected a BSD disk device.")
        })?;
        let nodes = |bsd: &str| -> io::Result<(u64, u64)> {
            Ok((
                fs::metadata(Path::new("/dev").join(bsd))?.rdev(),
                fs::metadata(Path::new("/dev").join(format!("r{bsd}")))?.rdev(),
            ))
        };
        let selected = nodes(name)?;
        let whole = match name[4..].find('s') {
            Some(index) => nodes(&name[..4 + index])?,
            None => selected,
        };
        Ok(Self::ModifyingDisk {
            selected,
            whole,
            backing,
        })
    }

    pub(crate) fn descriptor(file: &File) -> io::Result<Self> {
        use std::ffi::{CStr, OsStr};
        use std::os::fd::AsRawFd;
        use std::os::unix::{ffi::OsStrExt, fs::FileTypeExt};

        let meta = file.metadata()?;
        if !meta.file_type().is_block_device() && !meta.file_type().is_char_device() {
            return Ok(Self::Modifying((meta.dev(), meta.ino())));
        }
        let mut path = [0 as libc::c_char; libc::PATH_MAX as usize];
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let name = unsafe { CStr::from_ptr(path.as_ptr()) };
        let path = Path::new(OsStr::from_bytes(name.to_bytes()));
        let disk = crate::source::NativeCreationDevice::keyfile_target_for_device(path)?;
        if !disk.is_disk_or_backing(path, &meta)? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "The selected disk changed.",
            ));
        }
        Ok(disk)
    }

    fn is_disk_or_backing(&self, path: &Path, meta: &fs::Metadata) -> io::Result<bool> {
        use std::os::unix::fs::FileTypeExt;
        let Self::ModifyingDisk {
            selected,
            whole,
            backing,
        } = self
        else {
            return Ok(false);
        };
        if meta.file_type().is_block_device() {
            return Ok([selected.0, whole.0].contains(&meta.rdev()));
        }
        if meta.file_type().is_char_device() {
            return Ok([selected.1, whole.1].contains(&meta.rdev()));
        }
        match backing {
            Some(backing) => backing.contains_keyfile(path, meta),
            None => Ok(false),
        }
    }
}

#[cfg(any(unix, test))]
pub(crate) fn apply(password: &[u8], paths: &[PathBuf]) -> io::Result<Zeroizing<Vec<u8>>> {
    mix_keyfiles(password, paths, Container::None)
}

pub(crate) fn apply_excluding(
    password: &[u8],
    paths: &[PathBuf],
    excluded_file: Option<(u64, u64)>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    mix_keyfiles(
        password,
        paths,
        excluded_file.map_or(Container::None, Container::Modifying),
    )
}

#[cfg(windows)]
pub(crate) fn apply_to_container(
    password: &[u8],
    paths: &[PathBuf],
    source: &crate::source::Source,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let container = if paths.iter().any(|path| path.is_dir()) {
        Container::Opening(source.file_identity()?)
    } else {
        Container::None
    };
    mix_keyfiles(password, paths, container)
}

pub(crate) fn mix_keyfiles(
    password: &[u8],
    paths: &[PathBuf],
    container: Container,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VeraCrypt passwords may contain at most 128 bytes",
        ));
    }
    if paths.is_empty() {
        return Ok(Zeroizing::new(password.to_vec()));
    }
    #[cfg(target_os = "macos")]
    if matches!(container, Container::ModifyingDisk { .. }) {
        for path in paths {
            if VirtualKeyfile::from_path(path)?.is_none()
                && container.is_disk_or_backing(path, &fs::metadata(path)?)?
            {
                return Err(own_keyfile());
            }
        }
    }

    let pool_size = if password.len() <= LEGACY_PASSWORD_BYTES {
        LEGACY_PASSWORD_BYTES
    } else {
        MAX_PASSWORD_BYTES
    };
    let mut pool = Zeroizing::new(vec![0; pool_size]);
    pool[..password.len()].copy_from_slice(password);
    for path in paths {
        if let Some(keyfile) = VirtualKeyfile::from_path(path)? {
            let bytes = keyfile.read()?;
            mix(&mut pool, bytes.as_slice(), path)?;
        } else if path.is_dir() {
            mix_directory(&mut pool, path, &container)?;
        } else {
            mix_file(&mut pool, path, &container)?;
        }
    }
    Ok(pool)
}

fn mix_directory(pool: &mut [u8], directory: &Path, container: &Container) -> io::Result<()> {
    let mut found_file = false;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        #[cfg(unix)]
        let hidden = entry.file_name().as_encoded_bytes().starts_with(b".");
        #[cfg(windows)]
        let hidden = {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN;
            entry.metadata()?.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0
        };
        if hidden || !entry.path().is_file() {
            continue;
        }
        #[cfg(windows)]
        if let Container::Opening(id) = container
            && crate::source::path_identity(&entry.path())? == *id
        {
            continue;
        }
        mix_file(pool, &entry.path(), container)?;
        found_file = true;
    }
    if !found_file {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no visible keyfiles in {}", directory.display()),
        ));
    }
    Ok(())
}

fn mix_file(pool: &mut [u8], path: &Path, container: &Container) -> io::Result<()> {
    let file = File::open(path);
    #[cfg(windows)]
    if let (Err(error), Container::Modifying(id)) = (&file, container)
        && error.raw_os_error()
            == Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32)
        && crate::source::path_identity(path)? == *id
    {
        return Err(own_keyfile());
    }
    let file = file?;
    #[cfg(target_os = "macos")]
    if matches!(container, Container::ModifyingDisk { .. })
        && container.is_disk_or_backing(path, &file.metadata()?)?
    {
        return Err(own_keyfile());
    }
    if let Container::Modifying(id) = container {
        #[cfg(unix)]
        let identity = file.metadata().map(|meta| (meta.dev(), meta.ino()))?;
        #[cfg(windows)]
        let identity = crate::source::file_identity(&file)?;
        if identity == *id {
            return Err(own_keyfile());
        }
    }
    mix(pool, file, path)
}

fn own_keyfile() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "The volume being modified cannot also serve as its own keyfile.",
    )
}

fn mix(pool: &mut [u8], input: impl Read, path: &Path) -> io::Result<()> {
    let mut file = input.take(MAX_KEYFILE_BYTES);
    let mut buffer = Zeroizing::new([0; 8192]);
    let mut cursor = 0;
    let mut crc = u32::MAX;
    loop {
        let count = file.read(&mut buffer[..])?;
        if count == 0 {
            break;
        }
        for byte in &buffer[..count] {
            crc = CRC32_TABLE[((crc as u8) ^ byte) as usize] ^ (crc >> 8);
            for (dest, addend) in pool[cursor..cursor + 4].iter_mut().zip(crc.to_be_bytes()) {
                *dest = dest.wrapping_add(addend);
            }
            cursor = (cursor + 4) % pool.len();
        }
    }
    if file.limit() == MAX_KEYFILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("empty keyfile: {}", path.display()),
        ));
    }
    Ok(())
}

// The keyfile format mixes the uncomplemented IEEE CRC-32 after each input byte.
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < table.len() {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ if crc & 1 == 1 { 0xedb8_8320 } else { 0 };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn raw_crc_state_is_added_big_endian_to_the_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, b"abc").unwrap();
        let keyfiles = [path];
        let pool = apply(b"p", &keyfiles).unwrap();
        assert_eq!(pool.len(), 64);
        assert_eq!(
            &pool[..12],
            &[
                0x87, 0x48, 0x41, 0xbc, 0x61, 0x7c, 0xb7, 0x92, 0xca, 0xdb, 0xbe, 0x3d
            ]
        );
        assert!(pool[12..].iter().all(|&b| b == 0));
        assert_eq!(apply(&[1; 64], &keyfiles).unwrap().len(), 64);
        assert_eq!(apply(&[1; 65], &keyfiles).unwrap().len(), 128);
        assert_eq!(apply(&[1; 128], &keyfiles).unwrap().len(), 128);
        assert!(apply(&[1; 129], &keyfiles).is_err());
        assert_eq!(&apply(b"p", &[]).unwrap()[..], b"p");
    }

    #[test]
    #[cfg(unix)]
    fn directories_include_symlinks_to_regular_files_and_skip_dotfiles_and_subdirectories() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("first");
        let b = dir.path().join("second");
        let hidden = dir.path().join(".key");
        let nested = dir.path().join("nested");
        fs::write(&hidden, b"hidden").unwrap();
        fs::create_dir(&nested).unwrap();
        fs::write(nested.join("ignored"), b"nested").unwrap();
        let directory = [dir.path().to_owned()];
        assert!(apply(b"", &directory).is_err());

        fs::write(&a, b"aaa").unwrap();
        symlink(&hidden, &b).unwrap();
        assert_eq!(
            apply(b"", &directory).unwrap(),
            apply(b"", &[b, a]).unwrap()
        );
        assert_eq!(apply(b"", &[hidden]).unwrap().len(), 64);
    }

    #[test]
    fn empty_keyfile_fails_and_only_the_first_mebibyte_counts() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("key");
        let mut file = File::create(&path).unwrap();
        let paths = [path];
        assert!(apply(b"", &paths).is_err());
        file.write_all(&vec![67; MAX_KEYFILE_BYTES as usize])
            .unwrap();
        let expected = apply(b"", &paths).unwrap();
        file.write_all(b"ignored").unwrap();
        assert_eq!(apply(b"", &paths).unwrap(), expected);
    }
}
