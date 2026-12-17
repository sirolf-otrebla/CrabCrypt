//! Decode the reference text interface's stdin bytes in the caller's LC_CTYPE.
use super::invalid;
use std::{
    ffi::{CStr, c_char, c_void},
    io, ptr,
};
use zeroize::Zeroizing;

// The Darwin C headers expose nl_langinfo_l; the Rust libc crate exports only the global variant.
unsafe extern "C" {
    fn nl_langinfo_l(item: libc::nl_item, locale: libc::locale_t) -> *mut c_char;
}

#[link(name = "iconv")]
unsafe extern "C" {
    fn iconv_open(to: *const c_char, from: *const c_char) -> *mut c_void;
    fn iconv_close(handle: *mut c_void) -> libc::c_int;
    fn iconv(
        handle: *mut c_void,
        input: *mut *mut c_char,
        input_left: *mut usize,
        output: *mut *mut c_char,
        output_left: *mut usize,
    ) -> usize;
}

pub(super) fn decode(input: &mut [u8], locale_name: &CStr) -> io::Result<Zeroizing<Vec<u8>>> {
    let locale =
        unsafe { libc::newlocale(libc::LC_CTYPE_MASK, locale_name.as_ptr(), ptr::null_mut()) };
    if locale.is_null() {
        return Err(invalid("Unable to select the current character encoding."));
    }
    let handle = unsafe { iconv_open(c"UTF-8".as_ptr(), nl_langinfo_l(libc::CODESET, locale)) };
    unsafe { libc::freelocale(locale) };
    if handle as isize == -1 {
        return Err(invalid("Unable to decode the current character encoding."));
    }

    let mut utf8 = Zeroizing::new(vec![0u8; input.len() * 4]);
    let mut from = input.as_mut_ptr().cast();
    let mut to = utf8.as_mut_ptr().cast();
    let mut input_left = input.len();
    let mut output_left = utf8.len();
    let result = unsafe {
        iconv(
            handle,
            &mut from,
            &mut input_left,
            &mut to,
            &mut output_left,
        )
    };
    let error = io::Error::last_os_error();
    unsafe { iconv_close(handle) };
    if result == usize::MAX && error.raw_os_error() == Some(libc::E2BIG) {
        return Err(error);
    }
    if result != 0 || input_left != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The password from standard input is not valid in the current character encoding.",
        ));
    }
    let length = utf8.len() - output_left;
    if length > 128 {
        return Err(invalid("The password from standard input is too long."));
    }
    utf8.truncate(length);
    Ok(utf8)
}

#[test]
fn input_charset_follows_lc_ctype() {
    assert_eq!(
        decode(&mut [b'c', b'a', b'f', 0xe9], c"en_US.ISO8859-1")
            .unwrap()
            .as_slice(),
        "café".as_bytes()
    );
    assert!(decode(&mut [0xc3, 0x28], c"en_US.UTF-8").is_err());
    assert!(decode(&mut [b'a'; 129], c"C").is_err());
    assert!(decode(&mut [0xe9], c"C").is_err());
}
