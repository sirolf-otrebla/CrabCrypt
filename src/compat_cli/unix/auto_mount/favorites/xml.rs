use super::{Favorite, FileUrl, Source};
use quick_xml::{
    Reader,
    escape::unescape,
    events::{BytesStart, Event},
};
use std::{io, path::PathBuf};

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

pub(super) fn read(xml: &str) -> io::Result<Vec<Favorite>> {
    let mut reader = Reader::from_str(xml);
    let mut favorites = Vec::new();
    loop {
        match reader.read_event().map_err(invalid)? {
            Event::Start(tag) if tag.name().0 == "volume" => {
                let text = reader.read_text(tag.name()).map_err(invalid)?;
                favorites.push(entry(
                    tag,
                    PathBuf::from(unescape(&text).map_err(invalid)?.as_ref()),
                )?);
            }
            Event::Empty(tag) if tag.name().0 == "volume" => {
                favorites.push(entry(tag, PathBuf::new())?)
            }
            Event::Eof => return Ok(favorites),
            _ => (),
        }
    }
}

fn entry(tag: BytesStart<'_>, path: PathBuf) -> io::Result<Favorite> {
    let mut folder = String::new();
    let mut slot = None;
    let mut read_only = false;
    let mut system_scope = false;
    for attr in tag.attributes() {
        let attr = attr.map_err(invalid)?;
        // VeraCrypt writes literal whitespace in both attribute and filename text.
        let value = unescape(&attr.value).map_err(invalid)?;
        let number = || -> io::Result<u32> {
            if value.is_empty() {
                return Ok(0);
            }
            value
                .trim()
                .parse()
                .map_err(|_| invalid(format!("Invalid {} in VeraCrypt favorites.", attr.key.0)))
        };
        match attr.key.0 {
            "mountpoint" => folder = value.into_owned(),
            "slotnumber" => slot = Some(number()?).filter(|&n| n != 0),
            "readonly" => read_only = number()? != 0,
            "system" => system_scope = number()? != 0,
            _ => (),
        }
    }
    let slot = slot
        .or_else(|| super::super::slot_from_point(std::path::Path::new(&folder)).map(u32::from));
    Ok(Favorite {
        source: Source::VeraCrypt(path),
        slot,
        read_only,
        system_scope,
        no_filesystem: folder.is_empty(),
        mount_point: (!folder.is_empty()).then(|| FileUrl(PathBuf::from(&folder))),
        #[cfg(target_os = "macos")]
        original_folder: Some(folder),
    })
}
