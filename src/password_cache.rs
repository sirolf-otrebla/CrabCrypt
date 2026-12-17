mod locked;
use crate::Unlocked;
use crabcrypt::{NoMatchingHeader, OpenOptions, Volume};
pub(crate) use locked::{CAPACITY, LockedSlots, MAXIMUM_PASSWORD_BYTES};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use zeroize::Zeroizing;

/// An anonymous socketpair on stdin gives the launching app a private return channel.
pub(super) struct CacheRequest {
    socket: UnixStream,
    entries: LockedSlots,
    lengths: Vec<usize>,
}

pub(super) struct CacheReply {
    socket: UnixStream,
    entry: Option<(LockedSlots, usize)>,
}

impl CacheRequest {
    pub(super) fn receive() -> io::Result<Self> {
        let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
        if !socket.local_addr()?.is_unnamed() || !socket.peer_addr()?.is_unnamed() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "The app password cache requires a private socket pair.",
            ));
        }
        let mut entries = LockedSlots::new()?;
        let lengths = read_candidates(&mut socket, &mut entries)?;
        Ok(Self {
            socket,
            entries,
            lengths,
        })
    }

    pub(super) fn unlock(
        self,
        password: Zeroizing<Vec<u8>>,
        open: impl Fn(&[u8], bool) -> io::Result<(Volume, bool)>,
    ) -> io::Result<Unlocked> {
        let Self {
            socket,
            mut entries,
            lengths,
        } = self;
        let ((volume, recovered_backup_header), entry) = if lengths.is_empty() {
            let len = password.len();
            let slot = entries[CAPACITY].get_mut(..len).ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "VeraCrypt passwords may contain at most 128 bytes",
                )
            })?;
            slot.copy_from_slice(&password);
            drop(password);
            (open(slot, false)?, Some((entries, len)))
        } else {
            if !password.is_empty() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "Choose explicit credentials or the app password cache.",
                ));
            }
            (
                try_candidates(&entries, &lengths, |candidate| open(candidate, true))?,
                None,
            )
        };
        Ok(Unlocked {
            volume,
            recovered_backup_header,
            cache: Some(CacheReply { socket, entry }),
        })
    }
}

pub(super) fn resolve(
    password: Zeroizing<Vec<u8>>,
    mut options: OpenOptions,
) -> io::Result<(Zeroizing<Vec<u8>>, OpenOptions)> {
    if options.keyfiles.is_empty() {
        return Ok((password, options));
    }
    let effective = crabcrypt::effective_unix_password(&password, &options.keyfiles)?;
    options.keyfiles.clear();
    Ok((effective, options))
}

fn read_candidates(input: &mut impl Read, entries: &mut LockedSlots) -> io::Result<Vec<usize>> {
    let mut byte = [0u8];
    input.read_exact(&mut byte)?;
    // VeraCrypt keeps the four most recently stored effective passwords.
    let count = usize::from(byte[0]);
    if count > CAPACITY {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Invalid app password cache entry count.",
        ));
    }
    let mut lengths = Vec::with_capacity(count);
    for slot in &mut entries[..count] {
        input.read_exact(&mut byte)?;
        let length = usize::from(byte[0]);
        if !(1..=MAXIMUM_PASSWORD_BYTES).contains(&length) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Invalid app password cache entry length.",
            ));
        }
        input.read_exact(&mut slot[..length])?;
        lengths.push(length);
    }
    Ok(lengths)
}

fn try_candidates<T>(
    entries: &LockedSlots,
    lengths: &[usize],
    open: impl Fn(&[u8]) -> io::Result<T>,
) -> io::Result<T> {
    for (slot, &length) in entries.iter().zip(lengths) {
        match open(&slot[..length]) {
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<NoMatchingHeader>()) => {}
            result => return result,
        }
    }
    Err(io::Error::new(ErrorKind::InvalidData, NoMatchingHeader))
}

impl CacheReply {
    pub(super) fn send(mut self) -> io::Result<()> {
        let Some((entry, length)) = self.entry else {
            return self.socket.write_all(&[0]);
        };
        self.socket.write_all(&[length as u8])?;
        self.socket.write_all(&entry[CAPACITY][..length])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn candidates_are_binary_and_leave_the_mount_credentials_in_the_stream() {
        let mut input = &[2u8, 3, 0, 10, 255, 1, 4, 8, 9][..];
        let mut values = LockedSlots::new().unwrap();
        let lengths = read_candidates(&mut input, &mut values).unwrap();
        assert_eq!(lengths, [3, 1]);
        assert_eq!(&values[0][..3], &[0, 10, 255]);
        assert_eq!(&values[1][..1], &[4]);
        assert_eq!(input, &[8, 9]);
        for bad in [&[5][..], &[1, 0], &[1, 129], &[1, 3, 4]] {
            assert!(read_candidates(&mut &bad[..], &mut values).is_err());
        }
    }

    #[test]
    fn candidates_retry_only_outer_password_errors() {
        let mut values = LockedSlots::new().unwrap();
        let lengths = read_candidates(&mut &[2, 1, 1, 1, 2][..], &mut values).unwrap();
        let calls = Cell::new(0);
        let result = try_candidates(&values, &lengths, |value| {
            calls.set(calls.get() + 1);
            if value == [2] {
                Ok(2)
            } else {
                Err(io::Error::new(ErrorKind::InvalidData, NoMatchingHeader))
            }
        })
        .unwrap();
        assert_eq!((result, calls.get()), (2, 2));
        calls.set(0);
        let failure = try_candidates::<()>(&values, &lengths, |_| {
            calls.set(calls.get() + 1);
            Err(io::Error::new(
                ErrorKind::InvalidData,
                crabcrypt::HiddenCredentialsError,
            ))
        })
        .unwrap_err();
        assert!(
            failure
                .get_ref()
                .unwrap()
                .is::<crabcrypt::HiddenCredentialsError>()
        );
        assert_eq!(calls.get(), 1);
    }
}
