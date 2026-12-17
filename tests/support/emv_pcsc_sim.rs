use std::{
    ffi::{CStr, c_char, c_void},
    ptr, slice,
};

#[repr(C)]
struct Pci {
    protocol: u32,
    length: u32,
}

#[link(name = "PCSC", kind = "framework")]
unsafe extern "C" {
    fn SCardEstablishContext(
        scope: u32,
        a: *const c_void,
        b: *const c_void,
        context: *mut i32,
    ) -> i32;
    fn SCardReleaseContext(context: i32) -> i32;
    fn SCardListReaders(
        context: i32,
        groups: *const c_char,
        names: *mut c_char,
        length: *mut u32,
    ) -> i32;
    fn SCardConnect(
        context: i32,
        name: *const c_char,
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
        send_proto: *const Pci,
        send: *const u8,
        send_len: u32,
        recv_proto: *mut Pci,
        recv: *mut u8,
        recv_len: *mut u32,
    ) -> i32;
}

const NO_READERS: i32 = 0x8010_002E_u32 as i32;
const NO_CARD: i32 = 0x8010_000C_u32 as i32;
const NO_SERVICE: i32 = 0x8010_001D_u32 as i32;
const INVALID: i32 = 0x8010_0004_u32 as i32;
const LIST: &[u8] = b"Empty reader\0Simulated reader\0\0";
fn mode() -> String {
    std::env::var("CRABCRYPT_EMV_SIM").unwrap_or_default()
}

unsafe extern "C" fn establish(
    scope: u32,
    _: *const c_void,
    _: *const c_void,
    result: *mut i32,
) -> i32 {
    if scope != 2 {
        return INVALID;
    }
    if mode() == "service-off" {
        return NO_SERVICE;
    }
    unsafe {
        *result = 41;
    }
    0
}
unsafe extern "C" fn release(_: i32) -> i32 {
    0
}
unsafe extern "C" fn readers(
    _: i32,
    _: *const c_char,
    names: *mut c_char,
    length: *mut u32,
) -> i32 {
    if mode() == "no-readers" {
        return NO_READERS;
    }
    unsafe {
        if !names.is_null() {
            if *length < LIST.len() as u32 {
                return INVALID;
            }
            ptr::copy_nonoverlapping(LIST.as_ptr(), names.cast(), LIST.len());
        }
        *length = LIST.len() as u32;
    }
    0
}
unsafe extern "C" fn connect(
    _: i32,
    name: *const c_char,
    share: u32,
    preferred: u32,
    card: *mut i32,
    protocol: *mut u32,
) -> i32 {
    if share != 2 || preferred != 3 {
        return INVALID;
    }
    if unsafe { CStr::from_ptr(name) }.to_bytes() != b"Simulated reader" || mode() == "removed" {
        return NO_CARD;
    }
    unsafe {
        *card = 9;
        *protocol = 1;
    }
    0
}
unsafe extern "C" fn disconnect(_: i32, _: u32) -> i32 {
    0
}
unsafe extern "C" fn reconnect(
    card: i32,
    share: u32,
    preferred: u32,
    disp: u32,
    protocol: *mut u32,
) -> i32 {
    if (card, share, preferred, disp) != (9, 2, 1, 1) {
        return INVALID;
    }
    unsafe {
        *protocol = 1;
    }
    0
}
unsafe extern "C" fn begin(_: i32) -> i32 {
    0
}
unsafe extern "C" fn end(_: i32, _: u32) -> i32 {
    0
}
unsafe extern "C" fn transmit(
    card: i32,
    proto: *const Pci,
    send: *const u8,
    len: u32,
    _: *mut Pci,
    recv: *mut u8,
    capacity: *mut u32,
) -> i32 {
    if card != 9 || unsafe { ((*proto).protocol, (*proto).length) } != (1, 8) {
        return INVALID;
    }
    let reply: &[u8] = match unsafe { slice::from_raw_parts(send, len as usize) } {
        [0, 0xA4, 4, 0, 7, 0xA0, 0, 0, 0, 0, 0x25, 0x10, 0] => &[0x90, 0],
        [0x80, 0xCA, 0x9F, 0x7F, 0] if mode() == "pan-only" => &[0x6A, 0x88],
        [0x80, 0xCA, 0x9F, 0x7F, 0] => &[0x9F, 0x7F, 2, 0xE0, 0xE1, 0x90, 0],
        [0, 0xB2, 1, 12, 0] => &[
            0x70, 19, 0x90, 2, 0xB1, 0xB2, 0x9F, 0x46, 1, 0xA1, 0x5A, 9, 0x10, 0x10, 0x10, 0x10,
            0x10, 0x10, 0x10, 0x12, 0x34, 0x90, 0,
        ],
        _ => &[0x6A, 0x83],
    };
    unsafe {
        if (*capacity as usize) < reply.len() {
            return INVALID;
        }
        ptr::copy_nonoverlapping(reply.as_ptr(), recv, reply.len());
        *capacity = reply.len() as u32;
    }
    0
}

#[repr(C)]
struct Pair(*const (), *const ());
unsafe impl Sync for Pair {}
macro_rules! intercept {
    ($name:ident, $replacement:ident, $original:ident) => {
        #[used]
        #[unsafe(link_section = "__DATA,__interpose")]
        static $name: Pair = Pair($replacement as *const (), $original as *const ());
    };
}
intercept!(ESTABLISH, establish, SCardEstablishContext);
intercept!(RELEASE, release, SCardReleaseContext);
intercept!(READERS, readers, SCardListReaders);
intercept!(CONNECT, connect, SCardConnect);
intercept!(DISCONNECT, disconnect, SCardDisconnect);
intercept!(RECONNECT, reconnect, SCardReconnect);
intercept!(BEGIN, begin, SCardBeginTransaction);
intercept!(END, end, SCardEndTransaction);
intercept!(TRANSMIT, transmit, SCardTransmit);
