//! Read-only EMV virtual keyfiles on macOS.
use std::{ffi::CString, fmt, io, path::Path, str::FromStr};
use zeroize::Zeroizing;

mod card;
mod pcsc;

const SCHEME: &str = "emv://";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CardPath(usize);

impl CardPath {
    pub(crate) fn from_keyfile(path: &Path) -> io::Result<Option<Self>> {
        if !path
            .as_os_str()
            .as_encoded_bytes()
            .starts_with(SCHEME.as_bytes())
        {
            return Ok(None);
        }
        path.to_str().ok_or_else(invalid_path)?.parse().map(Some)
    }
}

fn invalid_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Use an EMV keyfile path of the form emv://slot/NUMBER",
    )
}

impl FromStr for CardPath {
    type Err = io::Error;

    fn from_str(uri: &str) -> io::Result<Self> {
        let slot = uri.strip_prefix("emv://slot/").ok_or_else(invalid_path)?;
        if !slot.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_path());
        }
        slot.parse().map(Self).map_err(|_| invalid_path())
    }
}

impl fmt::Display for CardPath {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "emv://slot/{}", self.0)
    }
}

pub fn list() -> io::Result<Vec<(CardPath, String)>> {
    let service = pcsc::Service::new()?;
    let readers = service.readers()?;
    Ok(readers
        .iter()
        .enumerate()
        .filter_map(|(slot, reader)| {
            let mut card = service.connect(reader).ok()?;
            Some((CardPath(slot), card::card_label(&mut card).ok()?))
        })
        .collect())
}

pub fn read(path: CardPath) -> io::Result<Zeroizing<Vec<u8>>> {
    read_keyfile(path).map_err(|error| io::Error::new(error.kind(), KeyfileError(error)))
}

#[derive(Debug)]
pub struct KeyfileError(io::Error);

impl fmt::Display for KeyfileError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(out)
    }
}

impl std::error::Error for KeyfileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn read_keyfile(path: CardPath) -> io::Result<Zeroizing<Vec<u8>>> {
    let service = pcsc::Service::new()?;
    let readers: Vec<CString> = service.readers()?;
    let reader = readers.get(path.0).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "The EMV card reader is no longer available.",
        )
    })?;
    card::keyfile(&mut service.connect(reader)?)
}
