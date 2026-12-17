use super::Source;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;

#[link(name = "proc")]
unsafe extern "C" {
    fn proc_listpidspath(
        kind: u32,
        info: u32,
        path: *const libc::c_char,
        flags: u32,
        buffer: *mut libc::c_void,
        bytes: libc::c_int,
    ) -> libc::c_int;
}

impl Source {
    pub(crate) fn check_file_holders(&self) -> io::Result<()> {
        let metadata = self.file.metadata()?;
        if !metadata.is_file() {
            return Ok(());
        }
        if metadata.len() != self.len() {
            return Err(io::Error::new(
                ErrorKind::ResourceBusy,
                "the selected container changed size; select it again",
            ));
        }
        check_file_holders(&self.file)
    }
}

/// VeraCrypt's Unix writer does not take an advisory lock on its container file.
pub(crate) fn check_file_holders(file: &File) -> io::Result<()> {
    let mut path = [0 as libc::c_char; libc::PATH_MAX as usize];
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Two matches suffice: our descriptor plus any other process using the file.
    let mut holders = [0 as libc::pid_t; 2];
    const PROC_ALL_PIDS: u32 = 1;
    const EXCLUDE_EVENT_ONLY: u32 = 2;
    let bytes = unsafe {
        proc_listpidspath(
            PROC_ALL_PIDS,
            0,
            path.as_ptr(),
            EXCLUDE_EVENT_ONLY,
            holders.as_mut_ptr().cast(),
            std::mem::size_of_val(&holders) as libc::c_int,
        )
    };
    if bytes < 0 {
        return Err(io::Error::last_os_error());
    }
    if bytes as usize == size_of::<libc::pid_t>() && holders[0] == std::process::id() as libc::pid_t
    {
        return Ok(());
    }
    Err(io::Error::new(
        ErrorKind::ResourceBusy,
        "cannot obtain sole access to this container file; eject its other mounts and close applications using it",
    ))
}
