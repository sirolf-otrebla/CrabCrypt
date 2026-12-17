use super::card::Transport;
use std::{
    ffi::{CStr, CString, c_char, c_void},
    io, ptr,
};
use zeroize::Zeroizing;

const SYSTEM_SCOPE: u32 = 2;
const SHARED: u32 = 2;
const T0_OR_T1: u32 = 3;
const LEAVE_CARD: u32 = 0;
const RESET_CARD: u32 = 1;
const NO_READERS: i32 = 0x8010_002E_u32 as i32;

#[repr(C)]
struct Protocol {
    identifier: u32,
    length: u32,
}

#[link(name = "PCSC", kind = "framework")]
unsafe extern "C" {
    fn SCardEstablishContext(
        scope: u32,
        reserved1: *const c_void,
        reserved2: *const c_void,
        context: *mut i32,
    ) -> i32;
    fn SCardReleaseContext(context: i32) -> i32;
    fn SCardListReaders(
        context: i32,
        groups: *const c_char,
        readers: *mut c_char,
        length: *mut u32,
    ) -> i32;
    fn SCardConnect(
        context: i32,
        reader: *const c_char,
        share: u32,
        preferred: u32,
        card: *mut i32,
        protocol: *mut u32,
    ) -> i32;
    fn SCardDisconnect(card: i32, disposition: u32) -> i32;
    fn SCardReconnect(
        card: i32,
        share: u32,
        preferred: u32,
        disposition: u32,
        protocol: *mut u32,
    ) -> i32;
    fn SCardBeginTransaction(card: i32) -> i32;
    fn SCardEndTransaction(card: i32, disposition: u32) -> i32;
    fn SCardTransmit(
        card: i32,
        send_protocol: *const Protocol,
        send: *const u8,
        send_length: u32,
        receive_protocol: *mut Protocol,
        receive: *mut u8,
        receive_length: *mut u32,
    ) -> i32;
}

fn check(status: i32, operation: &str) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{operation} (PC/SC error 0x{:08X}).",
            status as u32
        )))
    }
}

pub(super) struct Service(i32);

impl Service {
    pub(super) fn new() -> io::Result<Self> {
        let mut context = 0;
        check(
            unsafe { SCardEstablishContext(SYSTEM_SCOPE, ptr::null(), ptr::null(), &mut context) },
            "Could not open the macOS smart card service",
        )
        .map_err(|error| io::Error::new(io::ErrorKind::NotConnected, error))?;
        Ok(Self(context))
    }

    pub(super) fn readers(&self) -> io::Result<Vec<CString>> {
        let mut length = 0;
        let status = unsafe { SCardListReaders(self.0, ptr::null(), ptr::null_mut(), &mut length) };
        if status == NO_READERS || (status == 0 && length == 0) {
            return Ok(Vec::new());
        }
        check(status, "Could not list smart card readers")?;
        let mut names = vec![0u8; length as usize];
        let status = unsafe {
            SCardListReaders(self.0, ptr::null(), names.as_mut_ptr().cast(), &mut length)
        };
        if status == NO_READERS {
            return Ok(Vec::new());
        }
        check(status, "Could not list smart card readers")?;
        names
            .split_inclusive(|&byte| byte == 0)
            .take_while(|name| *name != [0])
            .map(|name| {
                CStr::from_bytes_with_nul(name)
                    .map(CStr::to_owned)
                    .map_err(|_| io::Error::other("Incomplete PC/SC reader name"))
            })
            .collect()
    }

    pub(super) fn connect(&self, reader: &CStr) -> io::Result<Card<'_>> {
        let mut handle = 0;
        let mut protocol = 0;
        check(
            unsafe {
                SCardConnect(
                    self.0,
                    reader.as_ptr(),
                    SHARED,
                    T0_OR_T1,
                    &mut handle,
                    &mut protocol,
                )
            },
            "Could not connect to the EMV card",
        )?;
        Ok(Card {
            _service: self,
            handle,
            protocol,
            transaction: false,
        })
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        unsafe { SCardReleaseContext(self.0) };
    }
}

pub(super) struct Card<'a> {
    _service: &'a Service,
    handle: i32,
    protocol: u32,
    transaction: bool,
}

impl Transport for Card<'_> {
    fn reset(&mut self) -> io::Result<()> {
        if self.transaction {
            check(
                unsafe { SCardEndTransaction(self.handle, LEAVE_CARD) },
                "Could not end the EMV card transaction",
            )?;
            self.transaction = false;
        }
        check(
            unsafe {
                SCardReconnect(
                    self.handle,
                    SHARED,
                    self.protocol,
                    RESET_CARD,
                    &mut self.protocol,
                )
            },
            "Could not reset the EMV card",
        )?;
        check(
            unsafe { SCardBeginTransaction(self.handle) },
            "Could not begin the EMV card transaction",
        )?;
        self.transaction = true;
        Ok(())
    }

    fn transmit(&mut self, command: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let protocol = Protocol {
            identifier: self.protocol,
            length: size_of::<Protocol>() as u32,
        };
        let mut bytes = Zeroizing::new(vec![0u8; 256 + 2]);
        let mut length = bytes.len() as u32;
        check(
            unsafe {
                SCardTransmit(
                    self.handle,
                    &protocol,
                    command.as_ptr(),
                    command.len() as u32,
                    ptr::null_mut(),
                    bytes.as_mut_ptr(),
                    &mut length,
                )
            },
            "Could not read the EMV card",
        )?;
        bytes.truncate(length as usize);
        Ok(bytes)
    }
}

impl Drop for Card<'_> {
    fn drop(&mut self) {
        if self.transaction {
            unsafe { SCardEndTransaction(self.handle, LEAVE_CARD) };
        }
        unsafe { SCardDisconnect(self.handle, LEAVE_CARD) };
    }
}
