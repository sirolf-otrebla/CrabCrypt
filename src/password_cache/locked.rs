use std::{
    io,
    mem::size_of,
    ops::{Deref, DerefMut},
    ptr::NonNull,
};
use zeroize::Zeroize;

pub(crate) const CAPACITY: usize = 4;
pub(crate) const MAXIMUM_PASSWORD_BYTES: usize = 128;
type Slots = [[u8; MAXIMUM_PASSWORD_BYTES]; CAPACITY + 1];

/// The last slot is scratch space for receiving or returning an effective password.
pub(crate) struct LockedSlots(NonNull<Slots>);

impl LockedSlots {
    pub(crate) fn new() -> io::Result<Self> {
        let len = size_of::<Slots>();
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if mapping == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::mlock(mapping, len) } != 0 {
            let error = io::Error::last_os_error();
            unsafe { libc::munmap(mapping, len) };
            return Err(io::Error::new(
                error.kind(),
                format!("Cannot lock memory for the password cache: {error}"),
            ));
        }
        // Anonymous mmap initializes every byte of this fixed-size array.
        Ok(Self(NonNull::new(mapping.cast()).unwrap()))
    }
}

impl Deref for LockedSlots {
    type Target = Slots;
    fn deref(&self) -> &Slots {
        unsafe { self.0.as_ref() }
    }
}

impl DerefMut for LockedSlots {
    fn deref_mut(&mut self) -> &mut Slots {
        unsafe { self.0.as_mut() }
    }
}

impl Drop for LockedSlots {
    fn drop(&mut self) {
        self.deref_mut().zeroize();
        let len = size_of::<Slots>();
        unsafe {
            libc::munlock(self.0.as_ptr().cast(), len);
            libc::munmap(self.0.as_ptr().cast(), len);
        }
    }
}
