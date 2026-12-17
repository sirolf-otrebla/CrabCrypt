//! PKCS#11 data objects used as VeraCrypt keyfiles.
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Function, Pkcs11},
    error::{Error as P11Error, Rv, RvError},
    object::{Attribute, AttributeInfo, AttributeType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    slot::Slot,
    types::RawAuthPin,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    fmt, io,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Arc, Mutex},
};
use zeroize::{Zeroize, Zeroizing};

const PREFIX: &str = "token://";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenPath {
    pub slot: u64,
    label: String,
}

impl TokenPath {
    pub fn new(slot: u64, label: String) -> io::Result<Self> {
        if label.is_empty() || label.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "A token keyfile needs a nonempty label without NUL characters",
            ));
        }
        Ok(Self { slot, label })
    }

    pub(crate) fn from_keyfile(path: &Path) -> io::Result<Option<Self>> {
        if !path
            .as_os_str()
            .as_encoded_bytes()
            .starts_with(PREFIX.as_bytes())
        {
            return Ok(None);
        }
        path.to_str().ok_or_else(invalid_path)?.parse().map(Some)
    }
}

fn invalid_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Use a token keyfile path of the form token://slot/NUMBER/file/LABEL",
    )
}

impl FromStr for TokenPath {
    type Err = io::Error;

    fn from_str(uri: &str) -> io::Result<Self> {
        let (slot, label) = uri
            .strip_prefix("token://slot/")
            .and_then(|s| s.split_once("/file/"))
            .ok_or_else(invalid_path)?;
        if !slot.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid_path());
        }
        Self::new(slot.parse().map_err(|_| invalid_path())?, label.into())
    }
}

impl fmt::Display for TokenPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token://slot/{}/file/{}", self.slot, self.label)
    }
}

type PinRequest = Box<dyn FnMut(u64, &str, Option<io::Error>) -> io::Result<Zeroizing<Vec<u8>>>>;

pub struct Provider {
    path: PathBuf,
    pin: PinRequest,
    selection: TokenSelection,
    module: Option<Pkcs11>,
    raw: Option<Arc<libloading::Library>>,
    sessions: HashMap<(u64, bool), (String, Session)>,
}

fn provider_library(path: &Path) -> io::Result<Arc<libloading::Library>> {
    // macOS can unload a PKCS#11 bundle and its pthread TLS destructors even
    // with RTLD_NODELETE. Retain its code through thread exit. Sessions and
    // C_Initialize state are still released at the end of each operation.
    static LIBRARIES: Mutex<Vec<(PathBuf, Arc<libloading::Library>)>> = Mutex::new(Vec::new());
    let mut libraries = LIBRARIES
        .lock()
        .map_err(|_| io::Error::other("Token module registry lock poisoned"))?;
    if let Some((_, library)) = libraries.iter().find(|(p, _)| p == path) {
        return Ok(Arc::clone(library));
    }
    // SAFETY: loading executable code is restricted to the absolute module
    // path selected by the caller. The library remains mapped for process life.
    let library = Arc::new(unsafe { libloading::Library::new(path) }.map_err(io::Error::other)?);
    libraries.push((path.to_owned(), Arc::clone(&library)));
    Ok(library)
}

impl Provider {
    /// Initialize the provider for the current operation without enumerating slots.
    pub fn initialize_selected_module() -> io::Result<()> {
        with_provider(|provider| provider.module().map(|_| ()))
    }

    fn module(&mut self) -> io::Result<&Pkcs11> {
        if self.module.is_none() {
            let library = provider_library(&self.path)?;
            let module = Pkcs11::new(&self.path).map_err(io::Error::other)?;
            module
                .initialize(CInitializeArgs::new(CInitializeFlags::empty()))
                .map_err(io::Error::other)?;
            self.raw = Some(library);
            self.module = Some(module);
        }
        Ok(self.module.as_ref().unwrap())
    }

    fn session(&mut self, number: u64, writable: bool) -> io::Result<&Session> {
        self.session_for_token(number, writable, None)
    }

    fn session_for_token(
        &mut self,
        number: u64,
        writable: bool,
        selected_serial: Option<&str>,
    ) -> io::Result<&Session> {
        let key = (number, writable);
        let changed = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "The selected token has changed. Select the token again.",
            )
        };
        if !self.sessions.contains_key(&key) {
            let slot = Slot::try_from(number).map_err(io::Error::other)?;
            let module = self.module()?;
            let session = if writable {
                module.open_rw_session(slot)
            } else {
                module.open_ro_session(slot)
            }
            .map_err(|err| match err {
                P11Error::Pkcs11(RvError::SlotIdInvalid | RvError::TokenNotPresent, _) => {
                    io::Error::new(io::ErrorKind::NotFound, err)
                }
                _ => io::Error::other(err),
            })?;
            let info = module.get_token_info(slot).map_err(io::Error::other)?;
            if !self.selection.matches(number, info.serial_number())
                || selected_serial.is_some_and(|s| s != info.serial_number())
            {
                return Err(changed());
            }
            if info.login_required() && !self.sessions.contains_key(&(number, !writable)) {
                let login = if info.protected_authentication_path() {
                    session.login(UserType::User, None)
                } else {
                    let mut rejected = None;
                    loop {
                        let mut bytes = (self.pin)(number, info.label(), rejected.take())?;
                        let pin = RawAuthPin::new(Box::new(std::mem::take(&mut *bytes)));
                        match session.login_with_raw(UserType::User, &pin) {
                            Err(err @ P11Error::Pkcs11(RvError::PinIncorrect, _)) => {
                                rejected = Some(io::Error::other(err))
                            }
                            login => break login,
                        }
                    }
                };
                match login {
                    Ok(()) | Err(P11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => (),
                    Err(err) => return Err(io::Error::other(err)),
                }
            }
            self.sessions
                .insert(key, (info.serial_number().to_owned(), session));
        }
        let (serial, session) = &self.sessions[&key];
        if selected_serial.is_some_and(|expected| expected != serial) {
            return Err(changed());
        }
        Ok(session)
    }

    fn read_keyfile(
        &mut self,
        path: &TokenPath,
        serial: Option<&str>,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let session = self.session_for_token(path.slot, false, serial)?;
        // VeraCrypt resolves a keyfile URI to the first matching private object.
        let handle = matching(session, path)?
            .first()
            .copied()
            .ok_or_else(|| missing(path))?;
        let info = session
            .get_attribute_info(handle, &[AttributeType::Value])
            .map_err(io::Error::other)?;
        let Some(AttributeInfo::Available(size)) = info.first() else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "The token did not return this keyfile's value",
            ));
        };
        if *size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "The token keyfile is empty",
            ));
        }
        let session_handle = session.handle();
        read_value(self.raw.as_ref().unwrap(), session_handle, handle, *size)
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.sessions.clear();
        if let Some(module) = self.module.take() {
            let _ = module.finalize();
        }
    }
}

#[cfg(target_os = "macos")]
type RemoteKeyfile = Box<dyn FnMut(&TokenPath) -> io::Result<Zeroizing<Vec<u8>>>>;

enum TokenContext {
    Local(Provider),
    #[cfg(target_os = "macos")]
    Remote(RemoteKeyfile),
}

impl TokenContext {
    fn run_operation<T>(self, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        struct Restore(Option<TokenContext>);
        impl Drop for Restore {
            fn drop(&mut self) {
                CURRENT.replace(self.0.take());
            }
        }
        let _restore = Restore(CURRENT.replace(Some(self)));
        operation()
    }

    fn access_context<T>(operation: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        CURRENT
            .with_borrow_mut(|ctx| {
                operation(ctx.as_mut().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Select the token provider with --token-lib /absolute/path/to/module",
                    )
                })?)
            })
            .map_err(|err| io::Error::new(err.kind(), TokenError(err)))
    }
}

thread_local! {
    static CURRENT: RefCell<Option<TokenContext>> = const { RefCell::new(None) };
}

#[cfg(target_os = "macos")]
pub struct TokenKeyfileChannel;

#[cfg(target_os = "macos")]
impl TokenKeyfileChannel {
    pub fn read_mount_keyfile(path: &TokenPath) -> io::Result<Zeroizing<Vec<u8>>> {
        read(path).map(Self::limit_mount_keyfile)
    }

    pub fn read_selected_mount_keyfile(
        path: &TokenPath,
        serial: Option<&str>,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        with_provider(|provider| provider.read_keyfile(path, serial)).map(Self::limit_mount_keyfile)
    }

    fn limit_mount_keyfile(mut bytes: Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>> {
        bytes.truncate(crate::keyfiles::MAX_KEYFILE_BYTES as usize);
        bytes
    }

    pub fn read_keyfiles_through<T>(
        read: impl FnMut(&TokenPath) -> io::Result<Zeroizing<Vec<u8>>> + 'static,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        TokenContext::Remote(Box::new(read)).run_operation(operation)
    }

    pub fn close_provider_sessions() {
        CURRENT.with_borrow_mut(|context| {
            if let Some(TokenContext::Local(provider)) = context {
                provider.sessions.clear();
            }
        });
    }
}

#[derive(Default)]
pub struct TokenSelection {
    pub serial: Option<String>,
    pub slot_serials: HashMap<u64, String>,
}

impl TokenSelection {
    fn matches(&self, slot: u64, serial: &str) -> bool {
        self.serial.as_deref().is_none_or(|s| s == serial)
            && self.slot_serials.get(&slot).is_none_or(|s| s == serial)
    }
}

/// Resolve token paths on the calling thread during an operation. The selected
/// module is first loaded when a token operation actually needs it.
pub fn with_module<T>(
    path: &Path,
    selection: TokenSelection,
    mut pin: impl FnMut(u64, &str) -> io::Result<Zeroizing<Vec<u8>>> + 'static,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    with_pin_handler(
        path,
        selection,
        move |slot, label, rejected| match rejected {
            Some(error) => Err(error),
            None => pin(slot, label),
        },
        operation,
    )
}

/// The handler receives the provider's rejection before another PIN can be
/// requested. Returning an error ends authentication without another attempt.
pub fn with_pin_handler<T>(
    path: &Path,
    selection: TokenSelection,
    pin: impl FnMut(u64, &str, Option<io::Error>) -> io::Result<Zeroizing<Vec<u8>>> + 'static,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Select an absolute path to the PKCS#11 module",
        ));
    }
    let provider = Provider {
        path: path.to_owned(),
        pin: Box::new(pin),
        selection,
        module: None,
        raw: None,
        sessions: HashMap::new(),
    };
    TokenContext::Local(provider).run_operation(operation)
}

/// Release authenticated token sessions once a long-running mount has unlocked.
pub fn close_sessions() {
    CURRENT.take();
}

/// Check the configured PKCS#11 library without enumerating tokens or logging in.
pub fn initialize_module(path: &Path) -> io::Result<()> {
    with_module(
        path,
        TokenSelection::default(),
        |_, _| unreachable!("module initialization does not open a token session"),
        Provider::initialize_selected_module,
    )
}

#[derive(Debug)]
struct TokenError(io::Error);

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for TokenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Identify token failures before retrying a mount on another candidate disk.
pub fn is_token_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<TokenError>())
}

pub fn is_unrecognized_token(error: &io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<TokenError>())
            .and_then(|e| e.0.get_ref())
            .and_then(|e| e.downcast_ref::<P11Error>()),
        Some(P11Error::Pkcs11(RvError::TokenNotRecognized, _))
    )
}

fn with_provider<T>(op: impl FnOnce(&mut Provider) -> io::Result<T>) -> io::Result<T> {
    TokenContext::access_context(|context| match context {
        TokenContext::Local(provider) => op(provider),
        #[cfg(target_os = "macos")]
        TokenContext::Remote(_) => Err(io::Error::other(
            "The mount worker can only read token keyfiles.",
        )),
    })
}

pub struct TokenSlot {
    pub slot: u64,
    pub label: String,
    pub serial: String,
    pub login_required: bool,
    pub protected_authentication_path: bool,
}

/// Return initialized tokens in the selected module without authenticating.
pub fn slots() -> io::Result<Vec<TokenSlot>> {
    enumerate_slots(false)
}

/// VeraCrypt's text commands also enumerate the provider's blank token slots.
pub fn slots_for_text() -> io::Result<Vec<TokenSlot>> {
    enumerate_slots(true)
}

fn enumerate_slots(include_uninitialized: bool) -> io::Result<Vec<TokenSlot>> {
    with_provider(|p| {
        let module = p.module()?;
        let mut slots = Vec::new();
        let mut unrecognized = None;
        for slot in module.get_slots_with_token().map_err(io::Error::other)? {
            match module.get_token_info(slot) {
                Ok(info) if include_uninitialized || info.token_initialized() => {
                    slots.push(TokenSlot {
                        slot: slot.id(),
                        label: info.label().to_owned(),
                        serial: info.serial_number().to_owned(),
                        login_required: info.login_required(),
                        protected_authentication_path: info.protected_authentication_path(),
                    })
                }
                Ok(_) => (),
                Err(err @ P11Error::Pkcs11(RvError::TokenNotRecognized, _)) => {
                    unrecognized = Some(err)
                }
                Err(err) => return Err(io::Error::other(err)),
            }
        }
        if slots.is_empty()
            && let Some(err) = unrecognized
        {
            return Err(io::Error::other(err));
        }
        Ok(slots)
    })
}

fn objects(session: &Session) -> io::Result<Vec<(String, ObjectHandle)>> {
    let template = [
        Attribute::Class(ObjectClass::DATA),
        Attribute::Private(true),
    ];
    let mut result = Vec::new();
    for handle in session.find_objects(&template).map_err(io::Error::other)? {
        let label = session
            .get_attributes(handle, &[AttributeType::Label])
            .map_err(io::Error::other)?
            .pop();
        if let Some(Attribute::Label(bytes)) = label {
            let label = bytes.split(|&b| b == 0).next().unwrap();
            if !label.is_empty() {
                let label = std::str::from_utf8(label).map_err(io::Error::other)?;
                result.push((label.to_owned(), handle));
            }
        }
    }
    Ok(result)
}

fn matching(session: &Session, path: &TokenPath) -> io::Result<Vec<ObjectHandle>> {
    Ok(objects(session)?
        .into_iter()
        .filter_map(|(label, handle)| (label == path.label).then_some(handle))
        .collect())
}

fn missing(path: &TokenPath) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("Token keyfile not found: {path}"),
    )
}

pub fn list(slot: u64) -> io::Result<Vec<TokenPath>> {
    with_provider(|p| {
        Ok(objects(p.session(slot, false)?)?
            .into_iter()
            .map(|(label, _)| TokenPath { slot, label })
            .collect())
    })
}

pub fn read(path: &TokenPath) -> io::Result<Zeroizing<Vec<u8>>> {
    TokenContext::access_context(|context| match context {
        TokenContext::Local(provider) => provider.read_keyfile(path, None),
        #[cfg(target_os = "macos")]
        TokenContext::Remote(reader) => reader(path),
    })
}

// The high-level get_attributes API copies CKA_VALUE through an unwiped temporary.
// Fetch into the caller's zeroizing buffer using the same provider and session.
fn read_value(
    library: &libloading::Library,
    session: cryptoki_sys::CK_SESSION_HANDLE,
    handle: ObjectHandle,
    size: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    use cryptoki_sys as sys;
    let mut value = Zeroizing::new(vec![0u8; size]);
    let mut attr = sys::CK_ATTRIBUTE {
        type_: sys::CKA_VALUE,
        pValue: value.as_mut_ptr().cast(),
        ulValueLen: size.try_into().map_err(io::Error::other)?,
    };
    // SAFETY: The configured provider is already initialized and its session is
    // open. Keep the dynamic library, function table and writable buffer alive
    // until the single attribute call has returned.
    unsafe {
        let get_value = function_table(library)?
            .C_GetAttributeValue
            .ok_or_else(|| {
                io::Error::other("Token provider has no C_GetAttributeValue function")
            })?;
        let rv = get_value(session, handle.handle(), &mut attr, 1);
        Rv::from(rv)
            .into_result(Function::GetAttributeValue)
            .map_err(io::Error::other)?;
    }
    if usize::try_from(attr.ulValueLen).ok() != Some(size) {
        return Err(io::Error::other(
            "The token keyfile size changed during the read",
        ));
    }
    Ok(value)
}

// Match cryptoki's session interface: v3 providers can keep the default
// interface separate from the legacy v2 function table.
fn function_table(library: &libloading::Library) -> io::Result<&cryptoki_sys::CK_FUNCTION_LIST> {
    use cryptoki_sys as sys;
    // SAFETY: the selected PKCS#11 library owns the immutable function table.
    // Its v3 table has the v2 function list as a common prefix, including
    // C_GetAttributeValue. Returned references are bound to the library.
    unsafe {
        if let Ok(symbol) = library.get::<sys::CK_C_GetInterface>(b"C_GetInterface\0")
            && let Some(get_interface) = *symbol
        {
            let mut interface = std::ptr::null_mut();
            Rv::from(get_interface(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut interface,
                0,
            ))
            .into_result(Function::GetInterface)
            .map_err(io::Error::other)?;
            if let Some(interface) = interface.as_ref()
                && let Some(table) = interface
                    .pFunctionList
                    .cast::<sys::CK_FUNCTION_LIST>()
                    .as_ref()
                && table.version.major >= 3
            {
                return Ok(table);
            }
        }
        let get_list = library
            .get::<sys::CK_C_GetFunctionList>(b"C_GetFunctionList\0")
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("Token provider has no C_GetFunctionList function"))?;
        let mut table = std::ptr::null_mut();
        Rv::from(get_list(&mut table))
            .into_result(Function::GetFunctionList)
            .map_err(io::Error::other)?;
        table
            .as_ref()
            .ok_or_else(|| io::Error::other("Token provider returned no function table"))
    }
}

pub fn import(path: &TokenPath, contents: Zeroizing<Vec<u8>>) -> io::Result<()> {
    import_selected(path, contents, None)
}

/// An import picker can bind the write to the token seen before the user selected files.
pub fn import_selected(
    path: &TokenPath,
    mut contents: Zeroizing<Vec<u8>>,
    serial: Option<&str>,
) -> io::Result<()> {
    if contents.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "An empty file cannot be a token keyfile",
        ));
    }
    with_provider(|p| {
        let session = p.session_for_token(path.slot, true, serial)?;
        if !matching(session, path)?.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("Token keyfile already exists: {path}"),
            ));
        }
        let size = contents.len();
        let mut attrs = [
            Attribute::Class(ObjectClass::DATA),
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Label(path.label.as_bytes().to_vec()),
            Attribute::Value(std::mem::take(&mut *contents)),
        ];
        let created = session.create_object(&attrs);
        if let Attribute::Value(bytes) = &mut attrs[4] {
            bytes.zeroize();
        }
        let handle = created.map_err(io::Error::other)?;
        // Some tokens return success after truncating a data object to their available space.
        let checked = session
            .get_attribute_info(handle, &[AttributeType::Value])
            .map_err(io::Error::other)
            .and_then(|v| {
                if matches!(v.as_slice(), [AttributeInfo::Available(stored)] if *stored == size) {
                    Ok(())
                } else {
                    Err(io::Error::other(
                        "The token did not store the complete keyfile",
                    ))
                }
            });
        if let Err(error) = checked {
            session.destroy_object(handle).map_err(io::Error::other)?;
            return Err(error);
        }
        Ok(())
    })
}

pub fn delete(path: &TokenPath) -> io::Result<()> {
    with_provider(|p| {
        let session = p.session(path.slot, true)?;
        match matching(session, path)?.as_slice() {
            [object] => session.destroy_object(*object).map_err(io::Error::other),
            [] => Err(missing(path)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Several token objects have this label. Select a unique keyfile before deleting.",
            )),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatible_paths_preserve_the_literal_label() {
        for label in ["my key", "café/one/file/two", "%20"] {
            let uri = format!("token://slot/4294967296/file/{label}");
            let path: TokenPath = uri.parse().unwrap();
            assert_eq!(path.label, label);
            assert_eq!(path.to_string(), uri);
            assert_eq!(
                TokenPath::from_keyfile(Path::new(&uri)).unwrap(),
                Some(path)
            );
        }
        assert_eq!(
            TokenPath::from_keyfile(Path::new("token.key")).unwrap(),
            None
        );
        for invalid in [
            "token://slot/-1/file/x",
            "token://slot/+1/file/x",
            "token://slot/4/x",
            "token://slot/4/file/",
            "token://slot//file/x",
            "token://slot/4/file/x\0y",
        ] {
            assert!(invalid.parse::<TokenPath>().is_err());
        }
    }

    #[test]
    fn selection_is_explicit_scoped_and_lazy() {
        let uri = "token://slot/1/file/example".parse().unwrap();
        assert_eq!(read(&uri).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let pin = |_: u64, _: &str| panic!("unused PIN callback");
        let directory = tempfile::tempdir().unwrap();
        with_module(
            &directory.path().join("absent-provider"),
            Default::default(),
            pin,
            || Ok(()),
        )
        .unwrap();
        assert!(with_module(Path::new("relative.so"), Default::default(), pin, || Ok(())).is_err());
        assert_eq!(read(&uri).unwrap_err().kind(), io::ErrorKind::InvalidInput);

        #[cfg(target_os = "macos")]
        {
            let limit = crate::keyfiles::MAX_KEYFILE_BYTES as usize;
            TokenKeyfileChannel::read_keyfiles_through(
                move |_| Ok(Zeroizing::new(vec![b'k'; limit + 1])),
                || {
                    assert_eq!(read(&uri)?.len(), limit + 1);
                    assert_eq!(TokenKeyfileChannel::read_mount_keyfile(&uri)?.len(), limit);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(read(&uri).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }
}
