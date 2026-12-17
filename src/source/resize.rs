use super::Source;
use std::io;

impl Source {
    pub(crate) fn set_container_len(&mut self, size: u64) -> io::Result<()> {
        self.file_identity()?;
        self.file.set_len(size)?;
        self.len = size;
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn available_container_space(&self, _path: &std::path::Path) -> io::Result<u64> {
        use std::os::fd::AsRawFd;
        let mut stat = std::mem::MaybeUninit::uninit();
        if unsafe { libc::fstatvfs(self.file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    }

    #[cfg(windows)]
    pub(crate) fn available_container_space(&self, path: &std::path::Path) -> io::Result<u64> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        let directory = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."))
            .canonicalize()?;
        let directory: Vec<u16> = directory
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut available = 0;
        if unsafe {
            GetDiskFreeSpaceExW(
                directory.as_ptr(),
                &mut available,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(available)
    }
}
