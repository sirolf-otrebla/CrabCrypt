use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::{null, null_mut};

pub(super) struct UnmountWatch(OwnedFd);

impl UnmountWatch {
    pub(super) fn watch_file(file: &File) -> io::Result<Self> {
        let queue = unsafe { libc::kqueue() };
        if queue < 0 {
            return Err(io::Error::last_os_error());
        }
        let queue = unsafe { OwnedFd::from_raw_fd(queue) };
        let registration = libc::kevent {
            ident: file.as_raw_fd() as _,
            filter: libc::EVFILT_VNODE,
            flags: libc::EV_ADD,
            fflags: libc::NOTE_REVOKE,
            data: 0,
            udata: null_mut(),
        };
        if unsafe { libc::kevent(queue.as_raw_fd(), &registration, 1, null_mut(), 0, null()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(queue))
    }

    pub(super) fn file_was_revoked(&self) -> bool {
        let mut queue = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Keep the revoke event queued so every observer sees it.
        let ready = unsafe { libc::poll(&mut queue, 1, 0) };
        ready == 1 && queue.revents & libc::POLLIN != 0
    }
}
