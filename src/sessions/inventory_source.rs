use serde::{Deserialize, Serialize};
use std::fs::{File, Metadata};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct FileIdentity {
    device: u64,
    inode: u64,
}

impl From<&Metadata> for FileIdentity {
    fn from(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub(super) enum SourceIdentity {
    Container(FileIdentity),
    Device(u64),
}

#[derive(Clone, Copy)]
pub(super) enum MountLookup {
    Source(SourceIdentity),
    Filesystem(u64),
    Device { number: u64, source_id: Option<u64> },
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct PublicMount {
    filesystem: Option<u64>,
    device_number: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct SourceRecord {
    socket: FileIdentity,
    source: SourceIdentity,
    public: Option<PublicMount>,
}

impl PublicMount {
    pub(super) fn new(device: &Path, filesystem: Option<u64>) -> Self {
        Self {
            filesystem,
            device_number: device.metadata().ok().map(|metadata| metadata.rdev()),
        }
    }
}

impl SourceIdentity {
    pub(super) fn from_container(metadata: &Metadata) -> Self {
        Self::Container(FileIdentity::from(metadata))
    }

    fn index_path(socket: &Path) -> PathBuf {
        socket.with_extension("source-id")
    }

    pub(super) fn remove_record(socket: &Path) -> io::Result<()> {
        match std::fs::remove_file(Self::index_path(socket)) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    pub(super) fn publish_record(
        self,
        socket: &Path,
        public: Option<PublicMount>,
    ) -> io::Result<()> {
        let metadata = socket.symlink_metadata()?;
        let record = SourceRecord {
            socket: FileIdentity::from(&metadata),
            source: self,
            public,
        };
        let staged = tempfile::NamedTempFile::new_in(socket.parent().unwrap())?;
        serde_json::to_writer(staged.as_file(), &record)?;
        staged.persist(Self::index_path(socket))?;
        Ok(())
    }
}

impl MountLookup {
    pub(super) fn from_source(path: Option<&Path>, device_id: Option<u64>) -> Option<Self> {
        let source = if let Some(id) = device_id {
            SourceIdentity::Device(id)
        } else {
            SourceIdentity::from_container(&path?.metadata().ok()?)
        };
        Some(Self::Source(source))
    }

    pub(super) fn from_explore_target(path: &Path) -> Option<Self> {
        let metadata = path.metadata().ok()?;
        let kind = metadata.file_type();
        if kind.is_file() {
            Some(Self::Source(SourceIdentity::from_container(&metadata)))
        } else if kind.is_dir() {
            Some(Self::Filesystem(metadata.dev()))
        } else if kind.is_block_device() || kind.is_char_device() {
            Some(Self::Device {
                number: metadata.rdev(),
                source_id: crabcrypt::disk_attachment(path).map(|(_, id)| id),
            })
        } else {
            None
        }
    }

    pub(super) fn may_match_socket(self, socket: &Path, metadata: &Metadata) -> io::Result<bool> {
        let file = match File::open(SourceIdentity::index_path(socket)) {
            Ok(file) => file,
            // Workers already running during an upgrade can lack a source record.
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error),
        };
        let record: SourceRecord = serde_json::from_reader(file)?;
        Ok(record.socket != FileIdentity::from(metadata) || self.matches_record(&record))
    }

    fn matches_record(self, record: &SourceRecord) -> bool {
        match self {
            Self::Source(source) => record.source == source,
            Self::Filesystem(filesystem) => record
                .public
                .as_ref()
                .is_none_or(|public| public.filesystem == Some(filesystem)),
            Self::Device { number, source_id } => {
                source_id.is_some_and(|id| record.source == SourceIdentity::Device(id))
                    || record
                        .public
                        .as_ref()
                        .is_none_or(|public| public.device_number == Some(number))
            }
        }
    }
}
