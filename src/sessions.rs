use serde_json::{Value, json};
use std::cell::Cell;
#[cfg(target_os = "macos")]
use std::ffi::OsStr;
use std::fs::{self, File, TryLockError};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
mod inventory_source;
#[cfg(target_os = "macos")]
use inventory_source::{MountLookup, PublicMount, SourceIdentity};

pub(super) const LAST_SLOT: u8 = 64;

#[cfg(target_os = "macos")]
pub(super) fn registry() -> io::Result<PathBuf> {
    // Finder and interactive shells may supply different TMPDIR values.
    let mut buffer = vec![0; libc::PATH_MAX as usize];
    let size = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    if size == 0 || size > buffer.len() {
        return Err(io::Error::other(
            "macOS could not locate the user's temporary directory",
        ));
    }
    Ok(Path::new(OsStr::from_bytes(&buffer[..size - 1])).join("CrabCrypt-sessions"))
}

#[cfg(not(target_os = "macos"))]
fn registry() -> io::Result<PathBuf> {
    Ok(std::env::temp_dir().join(format!("CrabCrypt-sessions-{}", unsafe { libc::geteuid() })))
}

pub(super) fn private_directory(dir: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            if meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0
            {
                Ok(())
            } else {
                Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "The mount registry must be a private directory owned by this account.",
                ))
            }
        }
        Err(e) => Err(e),
    }
}

#[derive(clap::Args)]
pub(super) struct MountSlots {
    /// Mount slot (1 through 64). By default the first free slot is used.
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=LAST_SLOT as i64))]
    slot: Option<u8>,
    /// Reserve the first available slot starting here for a batch mount.
    #[arg(long, hide = true, conflicts_with = "slot", value_parser = clap::value_parser!(u8).range(1..=LAST_SLOT as i64))]
    slot_at_least: Option<u8>,
}

pub(super) fn mountpoint_available(slot: u8) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        use std::{
            ffi::{CStr, CString},
            mem::MaybeUninit,
        };
        let path = CString::new(format!("/Volumes/veracrypt{slot}")).unwrap();
        let mut stat = MaybeUninit::uninit();
        if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::NotFound {
                Ok(true)
            } else {
                Err(error)
            };
        }
        let stat = unsafe { stat.assume_init() };
        Ok(unsafe { CStr::from_ptr(stat.f_mntonname.as_ptr()) } != path.as_c_str())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = slot;
        Ok(true)
    }
}

pub(super) struct Reservation {
    slot: u8,
    socket: PathBuf,
    _lock: File,
    #[cfg(target_os = "macos")]
    container_source: Option<SourceIdentity>,
}

#[derive(Debug)]
pub(super) struct SlotUnavailable(Option<u8>);

impl std::fmt::Display for SlotUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(slot) => write!(f, "Mount slot {slot} is in use."),
            None => f.write_str("All mount slots are in use."),
        }
    }
}

impl std::error::Error for SlotUnavailable {}

impl Reservation {
    pub(super) fn acquire(slots: MountSlots) -> io::Result<Self> {
        let eligible =
            slots.slot.or(slots.slot_at_least).unwrap_or(1)..=slots.slot.unwrap_or(LAST_SLOT);
        Self::acquire_range(&registry()?, eligible, |n| {
            if slots.slot_at_least.is_some() {
                mountpoint_available(n)
            } else {
                Ok(true)
            }
        })
    }

    #[cfg(test)]
    fn acquire_in(dir: &Path, slot: Option<u8>) -> io::Result<Self> {
        Self::acquire_range(dir, slot.unwrap_or(1)..=slot.unwrap_or(LAST_SLOT), |_| {
            Ok(true)
        })
    }

    fn acquire_range(
        dir: &Path,
        slots: std::ops::RangeInclusive<u8>,
        available: impl Fn(u8) -> io::Result<bool>,
    ) -> io::Result<Self> {
        private_directory(dir)?;
        if slots.is_empty() || *slots.start() == 0 || *slots.end() > LAST_SLOT {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Slot must be between 1 and 64.",
            ));
        }
        for number in slots.clone() {
            if !available(number)? {
                continue;
            }
            // Stable lock files preserve flock identity across crashes and slot reuse.
            let lock = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(dir.join(format!("{number}.lock")))?;
            match lock.try_lock() {
                Ok(()) => {
                    let socket = dir.join(format!("{number}.sock"));
                    #[cfg(target_os = "macos")]
                    SourceIdentity::remove_record(&socket)?;
                    match fs::remove_file(&socket) {
                        Ok(()) => {}
                        Err(e) if e.kind() == ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                    return Ok(Self {
                        slot: number,
                        socket,
                        _lock: lock,
                        #[cfg(target_os = "macos")]
                        container_source: None,
                    });
                }
                Err(TryLockError::WouldBlock) => continue,
                Err(TryLockError::Error(e)) => return Err(e),
            }
        }
        Err(io::Error::new(
            ErrorKind::ResourceBusy,
            SlotUnavailable((slots.start() == slots.end()).then_some(*slots.start())),
        ))
    }

    #[cfg(target_os = "macos")]
    pub(super) fn claim_container(
        &mut self,
        volume: &mut crabcrypt::Volume,
        single_mount: bool,
    ) -> io::Result<()> {
        let Some(metadata) = volume.container_metadata()? else {
            return Ok(());
        };
        // A forced mount can bypass an external advisory lock. Keep local writers exclusive.
        let lock = Self::open_container_lock(
            &self
                .socket
                .with_file_name(Self::container_lock_name(&metadata)),
            true,
        )?;
        let claimed = if single_mount || volume.can_write() {
            lock.try_lock()
        } else {
            lock.try_lock_shared()
        };
        match claimed {
            Ok(()) => {
                volume.keep_mount_claim(lock);
                self.container_source = Some(SourceIdentity::from_container(&metadata));
                Ok(())
            }
            Err(TryLockError::WouldBlock) => Err(Self::duplicate_container()),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn check_container_available(source: &Path) -> io::Result<()> {
        Self::check_container_in(&registry()?, source)
    }

    #[cfg(target_os = "macos")]
    fn check_container_in(dir: &Path, source: &Path) -> io::Result<()> {
        let Ok(metadata) = fs::metadata(source) else {
            return Ok(());
        };
        if !metadata.is_file() {
            return Ok(());
        }
        private_directory(dir)?;
        let lock =
            match Self::open_container_lock(&dir.join(Self::container_lock_name(&metadata)), false)
            {
                Ok(lock) => lock,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
        match lock.try_lock() {
            Ok(()) => Ok(()),
            Err(TryLockError::WouldBlock) => Err(Self::duplicate_container()),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    #[cfg(target_os = "macos")]
    fn container_lock_name(metadata: &fs::Metadata) -> String {
        format!("host-{}-{}.lock", metadata.dev(), metadata.ino())
    }

    #[cfg(target_os = "macos")]
    fn open_container_lock(path: &Path, create: bool) -> io::Result<File> {
        File::options()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }

    #[cfg(target_os = "macos")]
    fn duplicate_container() -> io::Error {
        io::Error::new(
            ErrorKind::ResourceBusy,
            "The volume you are trying to mount is already mounted.",
        )
    }

    pub(super) fn publish(
        self,
        info: &MountInfo<'_>,
        device: &Path,
        mountpoint: &Path,
        filesystem_id: Option<u64>,
    ) -> io::Result<Session> {
        let source = info.source.canonicalize()?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| io::Error::other(e.to_string()))?;
        let session_id = u128::from_be_bytes(id);
        let greeting = json!({
            "slot": self.slot, "session_id": format!("{session_id:032x}"), "source": source.to_string_lossy(),
            "mount_order": Self::mount_order()?,
            "source_bytes": source.as_os_str().as_bytes(), "device": device.to_string_lossy(),
            "mount_point": mountpoint.to_string_lossy(), "read_only": info.read_only,
            "custom_mount_point": info.custom_mount_point.then(|| mountpoint.to_string_lossy()),
            "source_device_id": info.source_device_id, "filesystem_id": filesystem_id,
        });
        #[cfg(target_os = "macos")]
        let greeting = {
            let mut greeting = greeting;
            greeting["container_claimed"] = self.container_source.is_some().into();
            greeting
        };
        let listener = UnixListener::bind(&self.socket)?;
        listener.set_nonblocking(true)?;
        #[cfg(target_os = "macos")]
        self.publish_source_record(
            info.source_device_id,
            PublicMount::new(device, filesystem_id),
        )?;
        Ok(Session {
            reservation: self,
            listener,
            greeting,
            source,
            clients: Vec::new(),
            requests: Vec::new(),
        })
    }

    #[cfg(target_os = "macos")]
    fn publish_source_record(
        &self,
        source_device_id: Option<u64>,
        public: PublicMount,
    ) -> io::Result<()> {
        if let Some(identity) = source_device_id
            .map(SourceIdentity::Device)
            .or(self.container_source)
        {
            identity.publish_record(&self.socket, Some(public))?;
        }
        Ok(())
    }

    fn mount_order() -> io::Result<u64> {
        // The monotonic clock orders mounts across worker processes.
        let mut time = std::mem::MaybeUninit::uninit();
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, time.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let time = unsafe { time.assume_init() };
        Ok(time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64)
    }
}

pub(super) struct MountInfo<'a> {
    pub source: &'a Path,
    pub source_device_id: Option<u64>,
    pub custom_mount_point: bool,
    pub read_only: bool,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
        #[cfg(target_os = "macos")]
        let _ = SourceIdentity::remove_record(&self.socket);
    }
}

pub(super) struct Session {
    reservation: Reservation,
    listener: UnixListener,
    greeting: Value,
    source: PathBuf,
    clients: Vec<UnixStream>,
    requests: Vec<Request>,
}

enum Request {
    Eject { client: UnixStream, force: bool },
    Filesystem { client: UnixStream, repair: bool },
}

impl Session {
    pub(super) fn slot(&self) -> u8 {
        self.reservation.slot
    }

    pub(super) fn id(&self) -> &str {
        self.greeting["session_id"].as_str().unwrap()
    }

    pub(super) fn source(&self) -> &Path {
        &self.source
    }

    #[cfg(target_os = "macos")]
    pub(super) fn record_filesystem_access(&mut self, read_only: bool) {
        self.greeting["filesystem_read_only"] = read_only.into();
    }

    #[cfg(target_os = "macos")]
    pub(super) fn mark_source_disconnected(&mut self) {
        self.greeting["source_disconnected"] = true.into();
    }

    fn mark_public_disk_detached(&mut self) {
        self.greeting["public_detached"] = true.into();
        self.greeting["device"] = "".into();
        self.greeting["mount_point"] = "".into();
        self.greeting["filesystem_id"] = Value::Null;
        #[cfg(target_os = "macos")]
        {
            self.greeting["filesystem_read_only"] = Value::Null;
            let _ = self.reservation.publish_source_record(
                self.greeting["source_device_id"].as_u64(),
                PublicMount::default(),
            );
        }
    }

    fn mark_hidden_protection_triggered(&mut self) {
        self.greeting["hidden_protection"] = "triggered".into();
        #[cfg(target_os = "macos")]
        {
            unsafe extern "C" {
                fn notify_post(name: *const libc::c_char) -> u32;
            }
            let user = unsafe { libc::geteuid() };
            let name = std::ffi::CString::new(format!(
                "user.uid.{user}.local.crabcrypt.hidden-protection"
            ))
            .unwrap();
            unsafe { notify_post(name.as_ptr()) };
        }
    }

    pub(super) fn next_eject_or_maintain(
        &mut self,
        properties: impl Fn() -> io::Result<Value> + Sync,
        protection_triggered: impl Fn() -> bool + Sync,
        mut filesystem: impl FnMut(bool) -> io::Result<String>,
    ) -> io::Result<Option<EjectRequest>> {
        self.receive_requests(&properties, &protection_triggered)?;
        let mut eject = Vec::new();
        let mut force = false;
        for request in std::mem::take(&mut self.requests) {
            match request {
                Request::Eject {
                    client,
                    force: requested,
                } => {
                    eject.push(client);
                    force |= requested;
                }
                Request::Filesystem { mut client, repair } => {
                    let (result, registry) =
                        self.while_serving(&properties, &protection_triggered, |_| {
                            filesystem(repair)
                        });
                    registry?;
                    let response = match result {
                        Ok(report) => json!({"report": report}),
                        Err(error) => json!({"error": error.to_string()}),
                    };
                    // fsck reports can exceed a socket buffer. A slow reader must not hold up eject.
                    if client.set_nonblocking(false).is_ok() {
                        std::thread::spawn(move || {
                            let _ = writeln!(client, "{response}");
                        });
                    }
                }
            }
        }
        Ok((!eject.is_empty()).then_some(EjectRequest {
            clients: eject,
            force,
        }))
    }

    pub(super) fn take_queued_ejects(&mut self) -> Option<EjectRequest> {
        let clients = std::mem::take(&mut self.requests)
            .into_iter()
            .filter_map(|request| match request {
                Request::Eject { client, .. } => Some(client),
                Request::Filesystem { .. } => None,
            })
            .collect::<Vec<_>>();
        (!clients.is_empty()).then_some(EjectRequest {
            clients,
            force: false,
        })
    }

    pub(super) fn update_eject_status(&mut self, ejecting: bool) {
        self.greeting["ejecting"] = ejecting.into();
    }

    pub(super) fn while_serving<T>(
        &mut self,
        properties: &(impl Fn() -> io::Result<Value> + Sync),
        protection_triggered: &(impl Fn() -> bool + Sync),
        operation: impl FnOnce(&dyn Fn()) -> T,
    ) -> (T, io::Result<()>) {
        let unpublished_detach = Cell::new(false);
        let result = std::thread::scope(|scope| {
            let session = &mut *self;
            let (detach, notices) = std::sync::mpsc::channel::<std::sync::mpsc::Sender<()>>();
            // A kernel unmount can wait after the public disk has disappeared.
            let registry = scope.spawn(move || -> io::Result<()> {
                loop {
                    session.receive_requests(properties, protection_triggered)?;
                    match notices.recv_timeout(std::time::Duration::from_millis(250)) {
                        Ok(published) => {
                            session.mark_public_disk_detached();
                            let _ = published.send(());
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            return session.receive_requests(properties, protection_triggered);
                        }
                    }
                }
            });
            // The app reads the registry in response to the public-detach event.
            let result = operation(&|| {
                let (published, confirmed) = std::sync::mpsc::channel();
                if detach.send(published).is_err() || confirmed.recv().is_err() {
                    unpublished_detach.set(true);
                }
            });
            drop(detach);
            (result, registry.join().unwrap())
        });
        if unpublished_detach.get() {
            self.mark_public_disk_detached();
        }
        result
    }

    fn receive_requests(
        &mut self,
        properties: &impl Fn() -> io::Result<Value>,
        protection_triggered: &impl Fn() -> bool,
    ) -> io::Result<()> {
        if self.greeting["hidden_protection"] != "triggered" && protection_triggered() {
            self.mark_hidden_protection_triggered();
        }
        loop {
            let mut stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            stream.set_nonblocking(true)?;
            let mut greeting = serde_json::to_vec(&self.greeting)?;
            greeting.push(b'\n');
            if stream.write_all(&greeting).is_ok() {
                self.clients.push(stream);
            }
        }

        let mut i = 0;
        while i < self.clients.len() {
            let mut command = [0];
            match self.clients[i].read(&mut command) {
                Ok(1) if matches!(command[0], b'D' | b'F') => {
                    self.requests.push(Request::Eject {
                        client: self.clients.swap_remove(i),
                        force: command[0] == b'F',
                    });
                }
                Ok(1) if matches!(command[0], b'C' | b'R') => {
                    self.requests.push(Request::Filesystem {
                        client: self.clients.swap_remove(i),
                        repair: command[0] == b'R',
                    });
                }
                Ok(1) if command[0] == b'V' => {
                    let mut client = self.clients.swap_remove(i);
                    let response = match properties() {
                        Ok(value) => json!({"properties": value}),
                        Err(error) => json!({"error": error.to_string()}),
                    };
                    let _ = writeln!(client, "{response}");
                }
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted =>
                {
                    i += 1
                }
                _ => {
                    self.clients.swap_remove(i);
                }
            }
        }
        Ok(())
    }
}

pub(super) struct EjectRequest {
    clients: Vec<UnixStream>,
    pub(super) force: bool,
}

impl EjectRequest {
    pub(super) fn reply(self, result: &io::Result<()>, protection_triggered: bool) -> bool {
        let mut response = match result {
            Ok(()) => json!({"ok": true}),
            Err(e) => {
                let detached = e
                    .get_ref()
                    .is_some_and(|cause| cause.is::<crabcrypt::DetachedError>());
                json!({"error": e.to_string(), "busy": e.kind() == ErrorKind::ResourceBusy && !detached,
                    "detached_with_error": detached})
            }
        };
        if protection_triggered {
            response["hidden_protection_triggered"] = true.into();
        }
        let mut delivered = false;
        for mut stream in self.clients {
            delivered |= writeln!(stream, "{response}").is_ok();
        }
        delivered
    }
}

pub(super) struct Connection {
    stream: UnixStream,
    pub(super) status: Value,
    source: Vec<u8>,
    mount_order: Option<u64>,
    #[cfg(target_os = "macos")]
    container_claimed: bool,
}

pub(super) struct EjectOutcome {
    pub(super) protection_triggered: bool,
    pub(super) error: Option<String>,
    pub(super) busy: bool,
    pub(super) detached_with_error: bool,
}

impl Connection {
    pub(super) fn current(slot: Option<u8>) -> io::Result<Vec<Self>> {
        Self::in_directory(&registry()?, slot)
    }

    pub(super) fn reconnect_to_session(&self) -> io::Result<Self> {
        let changed = || {
            io::Error::new(
                ErrorKind::NotFound,
                "The selected mount changed. Refresh the mounted volumes list.",
            )
        };
        let session_id = self.status["session_id"].as_str().ok_or_else(changed)?;
        let slot: u8 = serde_json::from_value(self.status["slot"].clone())?;
        Self::current(Some(slot))?
            .into_iter()
            .find(|current| current.status["session_id"].as_str() == Some(session_id))
            .ok_or_else(changed)
    }

    fn in_directory(dir: &Path, slot: Option<u8>) -> io::Result<Vec<Self>> {
        private_directory(dir)?;
        Self::connect_sockets(
            (slot.unwrap_or(1)..=slot.unwrap_or(LAST_SLOT))
                .map(|number| dir.join(format!("{number}.sock"))),
        )
    }

    #[cfg(target_os = "macos")]
    pub(super) fn current_for_explore(path: &Path) -> io::Result<Vec<Self>> {
        let dir = registry()?;
        let slots = Self::inventory_slots(&dir, MountLookup::from_explore_target(path))?;
        Self::connect_sockets(slots.into_iter().map(|(_, socket)| socket))
    }

    fn connect_sockets(paths: impl IntoIterator<Item = PathBuf>) -> io::Result<Vec<Self>> {
        let mut streams = Vec::new();
        for path in paths {
            match UnixStream::connect(path) {
                Ok(stream) => streams.push(stream),
                Err(e)
                    if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        let mut result = Vec::new();
        for stream in streams {
            if let Some(connection) = Self::read_greeting(stream)? {
                result.push(connection);
            }
        }
        Ok(result)
    }

    fn read_greeting(stream: UnixStream) -> io::Result<Option<Self>> {
        // Keep this connection for eject: a reused slot can never redirect the request.
        let mut line = Vec::new();
        if BufReader::new(&stream).read_until(b'\n', &mut line)? == 0 {
            return Ok(None);
        }
        let mut status: Value = serde_json::from_slice(&line)?;
        let source = serde_json::from_value(status["source_bytes"].take())?;
        #[cfg(target_os = "macos")]
        let container_claimed = status
            .as_object_mut()
            .and_then(|fields| fields.remove("container_claimed"))
            .is_some_and(|claimed| claimed == true);
        let mut mount_order = None;
        if let Some(fields) = status.as_object_mut() {
            fields.remove("source_bytes");
            mount_order = fields
                .remove("mount_order")
                .and_then(|value| value.as_u64());
        }
        Ok(Some(Self {
            stream,
            status,
            source,
            mount_order,
            #[cfg(target_os = "macos")]
            container_claimed,
        }))
    }

    fn inventory_slots(
        dir: &Path,
        #[cfg(target_os = "macos")] lookup: Option<MountLookup>,
    ) -> io::Result<Vec<(u8, PathBuf)>> {
        private_directory(dir)?;
        let mut pending = Vec::new();
        for slot in 1..=LAST_SLOT {
            let path = dir.join(format!("{slot}.sock"));
            match fs::symlink_metadata(&path) {
                Ok(_metadata) => {
                    #[cfg(target_os = "macos")]
                    if let Some(lookup) = lookup
                        && !lookup.may_match_socket(&path, &_metadata)?
                    {
                        continue;
                    }
                    pending.push((slot, path));
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(pending)
    }

    pub(super) fn stream_inventory(
        verbose: bool,
        #[cfg(target_os = "macos")] source: Option<&Path>,
        #[cfg(target_os = "macos")] source_device_id: Option<u64>,
        mut out: impl Write,
    ) -> io::Result<()> {
        let pending = Self::inventory_slots(
            &registry()?,
            #[cfg(target_os = "macos")]
            MountLookup::from_source(source, source_device_id),
        )?;
        let slots: Vec<_> = pending.iter().map(|(slot, _)| *slot).collect();
        writeln!(out, "{}", json!({"slots": slots}))?;
        out.flush()?;
        let (sender, receiver) = std::sync::mpsc::channel();
        let client = sender.clone();
        std::thread::Builder::new().spawn(move || {
            // The app holds stdin open for the life of this request.
            let _ = io::stdin().read(&mut [0]);
            let _ = client.send(None);
        })?;
        for (slot, path) in pending {
            let sender = sender.clone();
            std::thread::Builder::new().spawn(move || {
                let result = Self::read_slot_record(&path, verbose);
                let _ = sender.send(Some((slot, result)));
            })?;
        }
        drop(sender);
        for _ in slots {
            let Ok(Some((slot, result))) = receiver.recv() else {
                break;
            };
            let event = match result {
                Ok(record) => json!({"slot": slot, "record": record}),
                Err(error) => json!({"slot": slot, "error": error.to_string()}),
            };
            writeln!(out, "{event}")?;
            out.flush()?;
        }
        Ok(())
    }

    fn read_slot_record(path: &Path, verbose: bool) -> io::Result<Option<Value>> {
        let stream = match UnixStream::connect(path) {
            Ok(stream) => stream,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::NotFound
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let Some(mut connection) = Self::read_greeting(stream)? else {
            return Ok(None);
        };
        if verbose {
            connection.request_properties()?;
            connection.detailed_status().map(Some)
        } else {
            Ok(Some(connection.status))
        }
    }

    pub(super) fn source_path(&self) -> &Path {
        Path::new(std::ffi::OsStr::from_bytes(&self.source))
    }

    #[cfg(target_os = "macos")]
    pub(super) fn check_shared_container(source: &Path) -> io::Result<()> {
        Reservation::check_container_available(source)?;
        // Older workers publish a pathname but do not claim the open container's inode.
        if Self::container_open_in_worker(source)?
            || Self::current(None)?
                .iter()
                .any(|mount| !mount.container_claimed && !mount.status["source_device_id"].is_u64())
        {
            return Err(io::Error::new(
                ErrorKind::ResourceBusy,
                "Wait for CrabCrypt to finish mounting, or eject its file volumes, before overriding a container lock.",
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn container_open_in_worker(source: &Path) -> io::Result<bool> {
        unsafe extern "C" {
            fn proc_listpidspath(
                kind: u32,
                owner: u32,
                path: *const libc::c_char,
                flags: u32,
                buffer: *mut libc::c_void,
                bytes: libc::c_int,
            ) -> libc::c_int;
        }
        const PROC_UID_ONLY: u32 = 4;
        const EXCLUDE_EVENT_ONLY: u32 = 2;
        let source = std::ffi::CString::new(source.as_os_str().as_bytes())?;
        // A worker can hold the encrypted file open before it publishes a session.
        let list_holders = |buffer, bytes| match unsafe {
            proc_listpidspath(
                PROC_UID_ONLY,
                libc::geteuid(),
                source.as_ptr(),
                EXCLUDE_EVENT_ONLY,
                buffer,
                bytes,
            )
        } {
            result if result < 0 => Err(io::Error::last_os_error()),
            result => Ok(result),
        };
        let size = list_holders(std::ptr::null_mut(), 0)?;
        if size == 0 {
            return Ok(false);
        }
        let pid_size = std::mem::size_of::<libc::pid_t>();
        let mut pids = vec![0 as libc::pid_t; size as usize / pid_size];
        let bytes = list_holders(pids.as_mut_ptr().cast(), size)? as usize;
        // The process name survives replacement of the old app bundle on disk.
        let mut name = [0u8; 2 * libc::MAXCOMLEN];
        for &pid in &pids[..bytes / pid_size] {
            if pid == std::process::id() as libc::pid_t {
                continue;
            }
            let length =
                unsafe { libc::proc_name(pid, name.as_mut_ptr().cast(), name.len() as u32) };
            if length > 0 && name[..length as usize] == *env!("CARGO_PKG_NAME").as_bytes() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn hosts_volume(&self, volume: &Self) -> bool {
        self.status["mount_point"]
            .as_str()
            .filter(|point| !point.is_empty())
            .is_some_and(|point| {
                let host = Path::new(point);
                volume.source_path().starts_with(host)
                    || volume.status["mount_point"]
                        .as_str()
                        .map(Path::new)
                        .is_some_and(|child| child != host && child.starts_with(host))
            })
    }

    pub(super) fn mount_order(&self) -> Option<u64> {
        self.mount_order
    }

    pub(super) fn matches(&self, path: &Path) -> bool {
        path.as_os_str().as_bytes() == self.source.as_slice()
            || ["mount_point", "device"].iter().any(|key| {
                self.status[key]
                    .as_str()
                    .is_some_and(|p| Path::new(p) == path)
            })
    }

    pub(super) fn matches_explore_target(&self, path: &Path) -> bool {
        if self.matches(path) {
            return true;
        }
        #[cfg(target_os = "macos")]
        {
            use unicode_normalization::UnicodeNormalization;

            let equivalent = path
                .to_str()
                .zip(self.status["mount_point"].as_str())
                .is_some_and(|(path, point)| path.nfc().eq(point.nfc()));
            equivalent
                && self.status["filesystem_id"]
                    .as_u64()
                    .is_some_and(|id| path.metadata().is_ok_and(|metadata| metadata.dev() == id))
        }
        #[cfg(not(target_os = "macos"))]
        false
    }

    pub(super) fn request_properties(&mut self) -> io::Result<()> {
        self.stream.write_all(b"V")
    }

    pub(super) fn check_filesystem(&mut self, repair: bool) -> io::Result<String> {
        self.stream.write_all(if repair { b"R" } else { b"C" })?;
        let reply = self.read_reply()?;
        match reply["report"].as_str() {
            Some(report) => Ok(report.to_owned()),
            None => Err(io::Error::other(
                reply["error"]
                    .as_str()
                    .unwrap_or("Mount worker did not return a filesystem check result.")
                    .to_owned(),
            )),
        }
    }

    pub(super) fn detailed_status(mut self) -> io::Result<Value> {
        let reply = self.read_reply()?;
        let fields = reply["properties"].as_object().ok_or_else(|| {
            io::Error::other(
                reply["error"]
                    .as_str()
                    .unwrap_or("Mount worker did not return volume properties.")
                    .to_owned(),
            )
        })?;
        let record = self
            .status
            .as_object_mut()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "Invalid mount record"))?;
        record.extend(fields.clone());
        Ok(self.status)
    }

    fn read_reply(&mut self) -> io::Result<Value> {
        let mut line = Vec::new();
        BufReader::new(&self.stream).read_until(b'\n', &mut line)?;
        Ok(serde_json::from_slice(&line)?)
    }

    pub(super) fn request_eject(&mut self, force: bool) -> io::Result<()> {
        self.stream.write_all(if force { b"F" } else { b"D" })
    }

    pub(super) fn eject_result(&mut self) -> io::Result<EjectOutcome> {
        let reply = self.read_reply()?;
        Ok(EjectOutcome {
            protection_triggered: reply["hidden_protection_triggered"] == true,
            busy: reply["busy"] == true,
            detached_with_error: reply["detached_with_error"] == true,
            error: (reply["ok"] != true).then(|| {
                reply["error"]
                    .as_str()
                    .unwrap_or("Mount worker could not confirm ejection.")
                    .to_owned()
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn terminal_eject_reply_reports_delivery_to_a_connected_caller() {
        let (socket, caller) = UnixStream::pair().unwrap();
        let (disconnected, gone) = UnixStream::pair().unwrap();
        drop(gone);
        let failure = Err(io::Error::other("final write failed"));
        let request = EjectRequest {
            clients: vec![disconnected],
            force: false,
        };
        assert!(!request.reply(&failure, false));
        let request = EjectRequest {
            clients: vec![socket],
            force: false,
        };
        assert!(request.reply(&failure, true));
        let reply: Value = serde_json::from_reader(caller).unwrap();
        assert_eq!(reply["error"], "final write failed");
        assert_eq!(reply["hidden_protection_triggered"], true);
    }

    #[test]
    fn batch_eject_reports_protection_independently_of_each_slot_error() {
        use crate::{Cli, Command};
        use clap::Parser;

        let app_event_args = ["crabcrypt", "dismount", "--all", "--app-events"];
        let parsed = Cli::try_parse_from(app_event_args).unwrap();
        let Command::Dismount(dismount) = parsed.command else {
            unreachable!()
        };
        let Command::Dismount(empty_batch) = Cli::try_parse_from(app_event_args).unwrap().command
        else {
            unreachable!()
        };
        let mut output = Vec::new();
        empty_batch
            .eject(
                Vec::new(),
                &mut output,
                crate::session_command::EjectPresentation::Native,
            )
            .unwrap();
        let empty_report: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(empty_report["empty_selection"], true);

        let examples = [
            (1, "protected \"one\"\n.hc", Ok(()), true),
            (
                2,
                "protected two.hc",
                Err(io::Error::other("Final write failed")),
                true,
            ),
            (
                3,
                "busy.hc",
                Err(io::Error::new(ErrorKind::ResourceBusy, "Resource busy")),
                false,
            ),
            (4, "newest.hc", Ok(()), false),
        ];
        let fixtures = || {
            let mut volumes = Vec::new();
            let mut workers = Vec::new();
            for (slot, source, result, protected) in &examples {
                let (stream, worker) = UnixStream::pair().unwrap();
                let request = EjectRequest {
                    clients: vec![worker.try_clone().unwrap()],
                    force: false,
                };
                if *slot == 2 {
                    writeln!(
                        &worker,
                        "{}",
                        json!({
                            "error": result.as_ref().unwrap_err().to_string(),
                            "detached_with_error": true,
                            "hidden_protection_triggered": protected,
                        })
                    )
                    .unwrap();
                } else {
                    assert!(request.reply(result, *protected));
                }
                volumes.push(Connection {
                    stream,
                    status: json!({
                        "slot": slot,
                        "source": source,
                        "session_id": format!("id-{slot}"),
                        "mount_point": "/mount",
                    }),
                    source: source.as_bytes().to_vec(),
                    mount_order: Some(*slot as u64),
                    #[cfg(target_os = "macos")]
                    container_claimed: false,
                });
                workers.push(worker);
            }
            (volumes, workers)
        };

        let (volumes, workers) = fixtures();
        let mut output = Vec::new();
        dismount
            .eject(
                volumes,
                &mut output,
                crate::session_command::EjectPresentation::Native,
            )
            .unwrap();
        let report: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            report,
            json!({
                "protected_sources": ["protected \"one\"\n.hc", "protected two.hc"],
                "errors": ["Slot 2: Final write failed", "Slot 3: Resource busy"],
                "detached_with_error": true,
                "empty_selection": false,
                "busy_mounts": [{"slot": 3, "session_id": "id-3", "error": "Slot 3: Resource busy"}]
            })
        );
        for mut worker in workers {
            let mut command = [0];
            worker.read_exact(&mut command).unwrap();
            assert_eq!(command, [b'D']);
        }

        let Command::Dismount(dismount) =
            Cli::try_parse_from(["crabcrypt", "dismount", "--verbose"])
                .unwrap()
                .command
        else {
            unreachable!()
        };
        let (volumes, workers) = fixtures();
        let mut output = Vec::new();
        let error = dismount
            .eject(
                volumes,
                &mut output,
                crate::session_command::EjectPresentation::VeraCryptInteractive(|multiple| {
                    assert!(multiple);
                    Err(crate::compat_cli::TextCancellation::error())
                }),
            )
            .unwrap_err();
        assert_eq!(error.to_string(), "Slot 2: Final write failed");
        assert!(output.is_empty());
        for mut worker in workers {
            let mut commands = Vec::new();
            worker.read_to_end(&mut commands).unwrap();
            assert_eq!(commands, b"D");
        }

        let Command::Dismount(dismount) =
            Cli::try_parse_from(["crabcrypt", "dismount", "--verbose"])
                .unwrap()
                .command
        else {
            unreachable!()
        };
        let (mut volumes, _workers) = fixtures();
        volumes.retain(|volume| matches!(volume.status["slot"].as_u64(), Some(1 | 4)));
        let mut output = Vec::new();
        dismount
            .eject(
                volumes,
                &mut output,
                crate::session_command::EjectPresentation::VeraCryptText,
            )
            .unwrap();
        assert_eq!(output, b"Volume newest.hc has been unmounted.\nVolume protected \"one\"\n.hc has been unmounted.\n");
        #[cfg(target_os = "macos")]
        NestedForceBatchCheck::verify_eject_order();
    }

    #[cfg(target_os = "macos")]
    struct NestedForceBatchCheck;

    #[cfg(target_os = "macos")]
    impl NestedForceBatchCheck {
        fn verify_eject_order() {
            use crate::{Cli, Command, session_command::EjectPresentation};
            use clap::Parser;
            use std::time::Duration;

            for (child_source, child_mount, child_reply) in [
                (
                    "/mounted/outer/inner.hc",
                    "/mounted/inner",
                    json!({"ok": true}),
                ),
                (
                    "/encrypted/inner.hc",
                    "/mounted/outer/inner",
                    json!({"ok": true}),
                ),
                (
                    "/mounted/outer/inner.hc",
                    "/mounted/inner",
                    json!({"error": "Resource busy", "busy": true}),
                ),
            ] {
                let Command::Dismount(dismount) = Cli::try_parse_from([
                    "crabcrypt",
                    "dismount",
                    "--all",
                    "--force",
                    "--app-events",
                ])
                .unwrap()
                .command
                else {
                    unreachable!()
                };
                let mut connections = Vec::new();
                let mut peers = Vec::new();
                for (slot, source, root) in [
                    (1, "/encrypted/outer.hc", "/mounted/outer"),
                    (2, child_source, child_mount),
                    (3, "/encrypted/other.hc", "/mounted/other"),
                ] {
                    let (stream, peer) = UnixStream::pair().unwrap();
                    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    connections.push(Connection {
                        stream,
                        status: json!({"slot": slot, "source": source, "mount_point": root}),
                        source: source.as_bytes().to_vec(),
                        mount_order: Some(slot),
                        container_claimed: false,
                    });
                    peers.push(peer);
                }
                let [mut host, mut child, mut independent] = peers.try_into().unwrap();
                let finished = std::thread::spawn(move || {
                    let mut output = Vec::new();
                    dismount
                        .eject(connections, &mut output, EjectPresentation::Native)
                        .unwrap();
                    serde_json::from_slice::<Value>(&output).unwrap()
                });
                let mut request = [0];
                child.read_exact(&mut request).unwrap();
                assert_eq!(request, [b'F']);
                independent.read_exact(&mut request).unwrap();
                assert_eq!(request, [b'F']);
                host.set_nonblocking(true).unwrap();
                assert_eq!(
                    host.read(&mut request).unwrap_err().kind(),
                    ErrorKind::WouldBlock
                );
                host.set_nonblocking(false).unwrap();
                writeln!(independent, r#"{{"ok":true}}"#).unwrap();
                writeln!(child, "{child_reply}").unwrap();
                if child_reply["ok"] == true {
                    host.read_exact(&mut request).unwrap();
                    assert_eq!(request, [b'F']);
                    writeln!(host, r#"{{"ok":true}}"#).unwrap();
                } else {
                    assert_eq!(host.read(&mut request).unwrap(), 0);
                }
                let report = finished.join().unwrap();
                let expected = if child_reply["ok"] == true {
                    json!([])
                } else {
                    json!([
                        "Slot 2: Resource busy",
                        "Slot 1: A nested volume is still mounted."
                    ])
                };
                assert_eq!(report["errors"], expected);
            }
        }
    }

    #[test]
    fn concurrent_reservations_cannot_reuse_a_slot() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sessions");
        let first = Reservation::acquire_in(&path, None).unwrap();
        let second = Reservation::acquire_in(&path, None).unwrap();
        assert_eq!((first.slot, second.slot), (1, 2));
        let batch = Reservation::acquire_range(&path, 2..=LAST_SLOT, |n| Ok(n != 3)).unwrap();
        assert_eq!(batch.slot, 4);
        assert!(
            matches!(Reservation::acquire_in(&path, Some(1)), Err(e) if e.kind() == ErrorKind::ResourceBusy)
        );
        drop(first);
        assert_eq!(Reservation::acquire_in(&path, None).unwrap().slot, 1);

        #[cfg(target_os = "macos")]
        {
            let source = directory.path().join("container.hc");
            fs::copy("tests/fixtures/test.sha512.hc", &source).unwrap();
            let alias = directory.path().join("alias.hc");
            fs::hard_link(&source, &alias).unwrap();
            let options = crabcrypt::OpenOptions {
                prf: Some(crabcrypt::Prf::Sha512),
                ..Default::default()
            };
            let mut first_volume = crabcrypt::Volume::open(&source, b"test", &options).unwrap();
            let mut second_volume = crabcrypt::Volume::open(&alias, b"test", &options).unwrap();
            let mut first = Reservation::acquire_in(&path, Some(1)).unwrap();
            let mut second = second;
            Reservation::check_container_in(&path, &alias).unwrap();
            first.claim_container(&mut first_volume, false).unwrap();
            drop(first);
            assert_eq!(
                Reservation::check_container_in(&path, &alias)
                    .unwrap_err()
                    .kind(),
                ErrorKind::ResourceBusy
            );
            assert_eq!(
                second
                    .claim_container(&mut second_volume, true)
                    .unwrap_err()
                    .kind(),
                ErrorKind::ResourceBusy
            );
            drop(first_volume);
            Reservation::check_container_in(&path, &alias).unwrap();
            second.claim_container(&mut second_volume, true).unwrap();
            assert_eq!(
                Reservation::check_container_in(&path, &source)
                    .unwrap_err()
                    .kind(),
                ErrorKind::ResourceBusy
            );
        }
    }

    #[test]
    fn refuses_shared_registry_directory() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sessions");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(Reservation::acquire_in(&path, None), Err(e) if e.kind() == ErrorKind::PermissionDenied)
        );
    }

    #[test]
    #[ignore = "uses a private Unix-domain socket to simulate a stalled eject"]
    fn stalled_eject_serves_discovery_and_waits_to_report_the_result() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("sessions");
        let reservation = Reservation::acquire_in(&directory, Some(1)).unwrap();
        let info = MountInfo {
            source: root.path(),
            source_device_id: cfg!(target_os = "macos").then_some(123),
            custom_mount_point: false,
            read_only: false,
        };
        let mut session = reservation
            .publish(&info, Path::new("/dev/test"), root.path(), Some(42))
            .unwrap();
        let (detach, attached) = mpsc::channel();
        let (published, confirmed) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            session.update_eject_status(true);
            let (result, registry) = session.while_serving(
                &|| Ok(json!({"bytes_read": 1})),
                &|| false,
                |disk_detached| {
                    attached.recv().unwrap();
                    disk_detached();
                    published.send(()).unwrap();
                    paused.recv().unwrap();
                    Err(io::Error::other("Final write failed"))
                },
            );
            registry.unwrap();
            let queued = session.take_queued_ejects().unwrap();
            drop(session);
            assert!(queued.reply(&result, false));
        });

        let timeout = std::time::Duration::from_secs(5);
        let connect = || {
            let stream = UnixStream::connect(directory.join("1.sock")).unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            let mut connection = Connection {
                stream,
                status: Value::Null,
                source: Vec::new(),
                mount_order: None,
                #[cfg(target_os = "macos")]
                container_claimed: false,
            };
            connection.status = connection.read_reply().unwrap();
            assert_eq!(connection.status["slot"], 1);
            connection
        };
        let mut client = connect();
        assert_eq!(client.status["device"], "/dev/test");
        assert_eq!(client.status["filesystem_id"], 42);
        assert_eq!(client.status["ejecting"], true);
        #[cfg(target_os = "macos")]
        let public_lookup = {
            let socket = directory.join("1.sock");
            let metadata = socket.symlink_metadata().unwrap();
            let lookup = MountLookup::Filesystem(42);
            assert!(lookup.may_match_socket(&socket, &metadata).unwrap());
            (lookup, socket, metadata)
        };
        client.request_eject(true).unwrap();
        detach.send(()).unwrap();
        confirmed.recv_timeout(timeout).unwrap();
        let status = connect().status;
        #[cfg(target_os = "macos")]
        assert!(
            !public_lookup
                .0
                .may_match_socket(&public_lookup.1, &public_lookup.2)
                .unwrap()
        );
        assert_eq!(status["public_detached"], true);
        assert_eq!(status["session_id"], client.status["session_id"]);
        assert_eq!(status["ejecting"], true);
        assert_eq!(status["device"], "");
        assert_eq!(status["mount_point"], "");
        assert_eq!(status["filesystem_id"], Value::Null);
        let mut live = connect();
        live.request_properties().unwrap();
        assert_eq!(live.detailed_status().unwrap()["bytes_read"], 1);
        client.stream.set_nonblocking(true).unwrap();
        let reply = client.stream.read(&mut [0]);
        client.stream.set_nonblocking(false).unwrap();
        client.stream.set_read_timeout(Some(timeout)).unwrap();
        resume.send(()).unwrap();
        assert_eq!(reply.unwrap_err().kind(), ErrorKind::WouldBlock);
        assert_eq!(
            client.eject_result().unwrap().error.unwrap(),
            "Final write failed"
        );
        worker.join().unwrap();
        assert!(
            Connection::in_directory(&directory, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    #[ignore = "uses private Unix-domain sockets to simulate two mount workers"]
    fn worker_connections_are_isolated_and_reused_slots_have_new_identities() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("sessions");
        let mount =
            |slot, busy, mut pause_check: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>| {
                let reservation = Reservation::acquire_in(&directory, Some(slot)).unwrap();
                let info = MountInfo {
                    source: root.path(),
                    source_device_id: None,
                    custom_mount_point: false,
                    read_only: true,
                };
                let mut session = reservation
                    .publish(&info, Path::new("/dev/test"), root.path(), None)
                    .unwrap();
                let (quit, receiver) = mpsc::channel::<()>();
                let thread = std::thread::spawn(move || {
                    while receiver.try_recv().is_err() {
                        if let Some(request) = session
                            .next_eject_or_maintain(
                                || Ok(json!({"bytes_read": slot})),
                                || false,
                                |repair| {
                                    if let Some((started, resume)) = pause_check.take() {
                                        started.send(()).unwrap();
                                        resume.recv().unwrap();
                                    }
                                    Ok(if repair {
                                        "r".repeat(256 * 1024)
                                    } else {
                                        "checked".into()
                                    })
                                },
                            )
                            .unwrap()
                        {
                            let result = if busy {
                                Err(io::Error::new(ErrorKind::ResourceBusy, "volume is busy"))
                            } else {
                                Ok(())
                            };
                            request.reply(&result, false);
                            if result.is_ok() {
                                break;
                            }
                        }
                        std::thread::yield_now();
                    }
                });
                (quit, thread)
            };
        let (started, in_check) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let (_quit1, first) = mount(1, false, Some((started, paused)));
        let (quit2, second) = mount(2, true, None);
        #[cfg(target_os = "macos")]
        {
            let socket = directory.join("1.sock");
            let metadata = socket.symlink_metadata().unwrap();
            let source = SourceIdentity::from_container(&root.path().metadata().unwrap());
            let file = MountLookup::Source(source);
            let device = SourceIdentity::Device(42);
            let unrelated = MountLookup::Source(device);
            let folder = MountLookup::Filesystem(123);
            source.publish_record(&socket, None).unwrap();
            assert!(file.may_match_socket(&socket, &metadata).unwrap());
            assert!(!unrelated.may_match_socket(&socket, &metadata).unwrap());
            assert!(folder.may_match_socket(&socket, &metadata).unwrap());

            let replaced = directory.join("2.sock").symlink_metadata().unwrap();
            assert!(unrelated.may_match_socket(&socket, &replaced).unwrap());
            SourceIdentity::remove_record(&socket).unwrap();
            assert!(unrelated.may_match_socket(&socket, &metadata).unwrap());
            let public_node = Path::new("/dev/null");
            device
                .publish_record(&socket, Some(PublicMount::new(public_node, Some(123))))
                .unwrap();
            assert!(unrelated.may_match_socket(&socket, &metadata).unwrap());
            assert!(!file.may_match_socket(&socket, &metadata).unwrap());
            assert!(folder.may_match_socket(&socket, &metadata).unwrap());
            assert!(
                !MountLookup::Filesystem(124)
                    .may_match_socket(&socket, &metadata)
                    .unwrap()
            );
            let disk = MountLookup::from_explore_target(public_node).unwrap();
            assert!(disk.may_match_socket(&socket, &metadata).unwrap());
        }
        let mut list = Connection::in_directory(&directory, None).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].matches(&root.path().canonicalize().unwrap()));
        #[cfg(target_os = "macos")]
        {
            let folder = root.path().join("Été");
            fs::create_dir(&folder).unwrap();
            let id = folder.metadata().unwrap().dev();
            let original = std::mem::replace(
                &mut list[0].status,
                json!({
                    "mount_point": folder,
                    "filesystem_id": id,
                }),
            );
            let spelling = root.path().join("E\u{301}te\u{301}");
            assert!(!list[0].matches(&spelling));
            assert!(list[0].matches_explore_target(&spelling));
            list[0].status["filesystem_id"] = (id + 1).into();
            assert!(!list[0].matches_explore_target(&spelling));
            list[0].status = original;
        }
        assert!(list[0].status.get("source_bytes").is_none());
        assert!(list[0].mount_order().is_some());
        assert!(list[1].mount_order() > list[0].mount_order());
        assert!(list[0].status.get("mount_order").is_none());
        let mut detail = Connection::in_directory(&directory, Some(1))
            .unwrap()
            .pop()
            .unwrap();
        detail.request_properties().unwrap();
        assert_eq!(detail.detailed_status().unwrap()["bytes_read"], 1);
        let mut check = Connection::in_directory(&directory, Some(1))
            .unwrap()
            .pop()
            .unwrap();
        let checking = std::thread::spawn(move || check.check_filesystem(true).unwrap());
        in_check.recv().unwrap();
        let first_id = list[0].status["session_id"].clone();
        let mut blocked = list.pop().unwrap();
        let mut writable = list.pop().unwrap();
        writable.request_eject(false).unwrap();
        std::thread::scope(|scope| {
            let (done, outcome) = mpsc::channel();
            let directory = &directory;
            scope.spawn(move || {
                let mut both = Connection::in_directory(directory, None).unwrap();
                assert_eq!(both.len(), 2);
                for volume in &mut both {
                    volume.request_properties().unwrap();
                }
                for volume in both {
                    let status = volume.detailed_status().unwrap();
                    assert_eq!(status["bytes_read"], status["slot"]);
                }
                let mut second = Connection::in_directory(directory, Some(2))
                    .unwrap()
                    .pop()
                    .unwrap();
                done.send(second.check_filesystem(false).unwrap()).unwrap();
            });
            let response = outcome.recv_timeout(std::time::Duration::from_secs(5));
            writable.stream.set_nonblocking(true).unwrap();
            let eject_reply = writable.stream.read(&mut [0]);
            writable.stream.set_nonblocking(false).unwrap();
            resume.send(()).unwrap();
            assert_eq!(
                response.expect("registry stalled during a filesystem check"),
                "checked"
            );
            assert_eq!(eject_reply.unwrap_err().kind(), ErrorKind::WouldBlock);
        });
        assert_eq!(checking.join().unwrap().len(), 256 * 1024);
        blocked.request_eject(false).unwrap();
        assert!(
            blocked
                .eject_result()
                .unwrap()
                .error
                .unwrap()
                .contains("busy")
        );
        assert!(writable.eject_result().unwrap().error.is_none());
        first.join().unwrap();
        let (quit3, replacement) = mount(1, false, None);
        let live = Connection::in_directory(&directory, Some(1)).unwrap();
        assert_ne!(first_id, live[0].status["session_id"]);
        quit3.send(()).unwrap();
        quit2.send(()).unwrap();
        replacement.join().unwrap();
        second.join().unwrap();
        assert!(
            Connection::in_directory(&directory, None)
                .unwrap()
                .is_empty()
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "sessions/force_tests.rs"]
mod force_tests;
