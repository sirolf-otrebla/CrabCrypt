//! Grow a dismounted standard VeraCrypt file container. The filesystem inside
//! the container retains its original size until a filesystem-specific tool grows it.

use super::{
    Credentials, GROUP, Header, Target, UserKey, matches_slot, not_found, open_host, probe,
    write_slot,
};
use crate::{
    HEADER_SLOT,
    source::{Access, Source},
};
use std::io::{self, ErrorKind};

const MIN_GROWTH: u64 = 64 * 1024;
const MAX_HOST: u64 = 1 << 50;
const CHUNK: usize = 1024 * 1024;

pub struct Options {
    /// The operator has explicitly confirmed the outer host contains no hidden volume.
    pub no_hidden_volume: bool,
    /// Total desired file size, including the VeraCrypt header areas.
    pub size: u64,
    /// Fill new space with OS random bytes before publishing the expanded geometry.
    pub initialize: bool,
    /// Permit replacing trailing bytes outside the authenticated volume.
    pub use_trailing_space: bool,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message)
}

fn random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|error| io::Error::other(error.to_string()))
}

fn random_range(
    source: &Source,
    mut start: u64,
    end: u64,
    progress: &mut impl FnMut(u64),
) -> io::Result<()> {
    let mut buffer = vec![0; CHUNK];
    while start < end {
        let count = (end - start).min(buffer.len() as u64) as usize;
        random(&mut buffer[..count])?;
        source.write_all_at(&buffer[..count], start)?;
        start += count as u64;
        progress(start);
    }
    Ok(())
}

fn grow_legacy(
    source: &mut Source,
    options: &Options,
    progress: &mut impl FnMut(u64),
) -> io::Result<u64> {
    #[cfg(target_os = "macos")]
    source.check_file_holders()?;
    if options.initialize {
        // Reserve aligned chunks before writing so a short write cannot leave a V1
        // container with a partial last sector; its length determines its data size.
        let mut buffer = vec![0; CHUNK];
        while source.len() < options.size {
            let remaining = options.size - source.len();
            let count = if remaining <= CHUNK as u64 {
                remaining
            } else {
                (remaining - MIN_GROWTH).min(CHUNK as u64)
            } as usize;
            random(&mut buffer[..count])?;
            let start = source.len();
            source.set_container_len(start + count as u64)?;
            if let Err(error) = source.write_all_at(&buffer[..count], start) {
                source.set_container_len(start)?;
                return Err(error);
            }
            progress(source.len());
        }
    } else {
        source.set_container_len(options.size)?;
    }
    source.sync()?;
    Ok(options.size - super::HEADER_LEN as u64)
}

fn wipe_former_backup(source: &Source, start: u64, end: u64) -> io::Result<()> {
    let mut bytes = vec![0; (end - start) as usize];
    for pass in 1..=35 {
        fill_wipe_pass(pass, &mut bytes)?;
        write_slot(source, start, &bytes)?;
    }
    Ok(())
}

fn fill_wipe_pass(pass: u8, bytes: &mut [u8]) -> io::Result<()> {
    match pass {
        5 => bytes.fill(0x55),
        6 => bytes.fill(0xaa),
        10..=25 => bytes.fill((pass - 10) * 0x11),
        7..=9 | 26..=31 => {
            let phase = if pass < 10 { pass - 7 } else { (pass - 26) % 3 };
            let pattern = if pass < 29 {
                [0x92, 0x49, 0x24]
            } else {
                [0x6d, 0xb6, 0xdb]
            };
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = pattern[(i + usize::from(phase)) % 3];
            }
        }
        _ => random(bytes)?,
    }
    Ok(())
}

fn grow_v2(
    source: &mut Source,
    mut header: Header,
    user: &UserKey,
    options: &Options,
    progress: &mut impl FnMut(u64),
) -> io::Result<u64> {
    let key = &header.material.key;
    if key.data_offset != GROUP {
        return Err(invalid("expansion requires a standard normal volume"));
    }
    let old_backup = GROUP + key.data_len;
    let old_host = old_backup + GROUP;
    let new_backup = options.size - GROUP;
    let data_len = new_backup - GROUP;
    matches_slot(source, old_backup, user, &header)?;

    let mut entropy = crate::entropy::Entropy::default();
    let mut staging = header.reencrypt(user, &mut entropy)?;
    staging.resize(GROUP as usize, 0);
    random(&mut staging[HEADER_SLOT as usize..])?;

    header.material.body[36..44].copy_from_slice(&data_len.to_be_bytes());
    header.material.body[52..60].copy_from_slice(&data_len.to_be_bytes());
    let crc = crc32fast::hash(&header.material.body[..188]);
    header.material.body[188..192].copy_from_slice(&crc.to_be_bytes());
    header.material.key.data_len = data_len;

    let primary = header.reencrypt(user, &mut entropy)?;
    if source.len() > old_host {
        if source.len() == options.size
            && let Some(tail) = probe(source, new_backup, false, user)?
            && header.same_volume(&tail)
        {
            // The expanded backup is durable only after initialization and erasure
            // have finished. Publish its geometry without touching exposed data.
            write_slot(source, 0, &primary)?;
            return Ok(data_len);
        }
        if !options.use_trailing_space {
            return Err(invalid(
                "the file contains trailing data outside the volume; confirm its replacement with --use-trailing-space to continue",
            ));
        }
    }
    let backup = header.reencrypt(user, &mut entropy)?;
    #[cfg(target_os = "macos")]
    source.check_file_holders()?;
    source.set_container_len(options.size)?;
    // Keep the original readable geometry at the new EOF until every data write is durable.
    write_slot(source, new_backup, &staging)?;
    if options.initialize && old_host < new_backup {
        random_range(source, old_host, new_backup, progress)?;
    }
    // At minimum growth, the old and new header groups overlap by one hidden slot.
    wipe_former_backup(source, old_backup, old_host.min(new_backup))?;
    write_slot(source, new_backup, &backup)?;
    write_slot(source, 0, &primary)?;
    Ok(data_len)
}

/// The caller must confirm the container holds no hidden volume. Its absence
/// cannot be inferred by opening the normal header. Returns the new encrypted
/// data capacity, including space outside the existing filesystem.
pub fn file(
    target: Target<'_>,
    credentials: &Credentials<'_>,
    options: &Options,
    mut progress: impl FnMut(u64),
) -> io::Result<u64> {
    if !options.no_hidden_volume {
        return Err(invalid(
            "confirm there is no hidden volume before expanding this container",
        ));
    }
    let path = match target {
        Target::Path(path) | Target::File(path, ..) => path,
        #[cfg(target_os = "macos")]
        Target::Device(..) => return Err(invalid("choose a regular file container to expand")),
        #[cfg(target_os = "linux")]
        Target::LinuxDevice(..) => {
            return Err(invalid("choose a regular file container to expand"));
        }
    };
    if !path.metadata()?.is_file() {
        return Err(invalid("choose a regular file container to expand"));
    }
    let mut source = open_host(target, Access::ReadWrite, true)?;
    let identity = source.file_identity()?;
    #[cfg(target_os = "macos")]
    source.check_file_holders()?;
    let user = UserKey::from(credentials, Some(identity))?;
    let header = probe(&source, 0, false, &user)?.ok_or_else(not_found)?;
    let key = &header.material.key;
    let v2 = key.has_backup_header();
    let old_size = if v2 {
        key.data_offset + key.data_len + GROUP
    } else {
        source.len()
    };
    if options.size < source.len()
        || options.size > MAX_HOST
        || !options.size.is_multiple_of(u64::from(key.sector_size))
    {
        return Err(invalid(
            "new size must be sector-aligned, at least the file size, and at most 1 PiB",
        ));
    }
    let file_growth = options.size - source.len();
    if options.size < old_size + MIN_GROWTH || (file_growth > 0 && file_growth < MIN_GROWTH) {
        return Err(invalid(
            "new size must grow the volume and any extended file by at least 64 KiB",
        ));
    }
    if file_growth > 0 && file_growth > source.available_container_space(path)? {
        return Err(io::Error::new(
            ErrorKind::StorageFull,
            "insufficient free space on the container's filesystem",
        ));
    }
    let capacity = if v2 {
        grow_v2(&mut source, header, &user, options, &mut progress)?
    } else {
        grow_legacy(&mut source, options, &mut progress)?
    };
    progress(options.size);
    Ok(capacity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn former_backup_overwrite_uses_the_gutmann_pass_sequence() {
        for (pass, pattern) in [
            (5, [0x55; 3]),
            (6, [0xaa; 3]),
            (7, [0x92, 0x49, 0x24]),
            (8, [0x49, 0x24, 0x92]),
            (9, [0x24, 0x92, 0x49]),
            (10, [0; 3]),
            (17, [0x77; 3]),
            (25, [0xff; 3]),
            (26, [0x92, 0x49, 0x24]),
            (29, [0x6d, 0xb6, 0xdb]),
            (31, [0xdb, 0x6d, 0xb6]),
        ] {
            let mut bytes = [0; 7];
            fill_wipe_pass(pass, &mut bytes).unwrap();
            assert_eq!(
                bytes,
                [
                    pattern[0], pattern[1], pattern[2], pattern[0], pattern[1], pattern[2],
                    pattern[0]
                ]
            );
        }
    }
}
