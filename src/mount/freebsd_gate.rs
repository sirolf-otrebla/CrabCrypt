use crate::Volume;
use std::ffi::{CString, c_char, c_void};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use zeroize::Zeroizing;

#[repr(C)]
#[derive(Default)]
struct Request {
    sequence: usize,
    offset: i64,
    length: i64,
    command: u32,
}

unsafe extern "C" {
    fn crabcrypt_gate_create(fd: i32, name: *const c_char, size: i64, sector: u32, writable: i32) -> i32;
    fn crabcrypt_gate_destroy(fd: i32, name: *const c_char) -> i32;
    fn crabcrypt_gate_start(fd: i32, unit: i32, data: *mut c_void, capacity: usize, request: *mut Request) -> i32;
    fn crabcrypt_gate_done(fd: i32, unit: i32, request: *const Request, data: *mut c_void, error: i32) -> i32;
}

pub(super) struct Gate {
    control: File,
    name: CString,
    pub(super) device: PathBuf,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Gate {
    pub(super) fn create(volume: Arc<Volume>, sector: u32) -> io::Result<Self> {
        let control = File::options().read(true).write(true).open("/dev/ggctl").map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                io::Error::new(error.kind(), "Load the FreeBSD geom_gate module to attach a volume.")
            } else { error }
        })?;
        let fd = control.try_clone()?;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
        let name = format!("crabcrypt-{:032x}", u128::from_le_bytes(random));
        let device = PathBuf::from("/dev").join(&name);
        let name = CString::new(name)?;
        let size = i64::try_from(volume.len()).map_err(io::Error::other)?;
        let unit = unsafe { crabcrypt_gate_create(control.as_raw_fd(), name.as_ptr(), size, sector, volume.can_write().into()) };
        if unit < 0 { return Err(io::Error::last_os_error()); }
        let worker = thread::Builder::new().name("FreeBSD GEOM Gate".into()).spawn(move || serve(fd, unit, volume));
        match worker {
            Ok(worker) => Ok(Self { control, name, device, worker: Some(worker) }),
            Err(error) => {
                unsafe { crabcrypt_gate_destroy(control.as_raw_fd(), name.as_ptr()); }
                Err(error)
            }
        }
    }

    pub(super) fn close(&mut self) -> io::Result<()> {
        if self.worker.is_none() { return Ok(()); }
        if unsafe { crabcrypt_gate_destroy(self.control.as_raw_fd(), self.name.as_ptr()) } == -1 {
            let error = io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::ENXIO | libc::ENOENT)) {
                return Err(error);
            }
        }
        self.worker.take().unwrap().join().map_err(|_| io::Error::other("GEOM worker stopped unexpectedly"))?
    }
}

fn serve(fd: File, unit: i32, volume: Arc<Volume>) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    let mut data = Zeroizing::new(Vec::<u8>::new());
    loop {
        let mut request = Request::default();
        let started = unsafe { crabcrypt_gate_start(fd, unit, data.as_mut_ptr().cast(), data.len(), &mut request) };
        if started < 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ECANCELED | libc::ENXIO) => return Ok(()),
                Some(libc::EINTR) => continue,
                Some(libc::ENOMEM) if request.length > data.len() as i64 => {
                    data.resize(request.length as usize, 0);
                    continue;
                }
                _ => return Err(error),
            }
        }
        let length = usize::try_from(request.length).map_err(io::Error::other)?;
        let result = match request.command {
            1 => {
                if length > data.len() { data.resize(length, 0); }
                volume.read_at(request.offset as u64, &mut data[..length])
            }
            2 => volume.write_at(request.offset as u64, &data[..length]),
            3 => volume.sync(),
            _ => Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP)),
        };
        let errno = result.err().map(|error| {
            if volume.hidden_protection_triggered() { libc::EPERM } else { error.raw_os_error().unwrap_or(libc::EIO) }
        }).unwrap_or(0);
        if unsafe { crabcrypt_gate_done(fd, unit, &request, data.as_mut_ptr().cast(), errno) } < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) { return Ok(()); }
            return Err(error);
        }
    }
}
