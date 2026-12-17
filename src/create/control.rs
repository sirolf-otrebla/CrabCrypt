use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum CreationStage {
    Preparing,
    WritingData,
    FlushingData,
    WritingHeaders,
    Finished,
}

impl CreationStage {
    pub fn name(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::WritingData => "writing_data",
            Self::FlushingData => "flushing_data",
            Self::WritingHeaders => "writing_headers",
            Self::Finished => "finished",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CreationProgress {
    pub stage: CreationStage,
    pub written: u64,
    pub total: u64,
}

#[derive(Debug)]
pub struct CreationCancelled {
    pub disk_changed: bool,
    pub flush_error: Option<io::Error>,
    pub cleanup_error: Option<io::Error>,
}

impl fmt::Display for CreationCancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.disk_changed {
            f.write_str("Creation cancelled after writing to the selected volume. Its previous contents may be lost. Start creation again to finish formatting it.")
        } else {
            f.write_str("Volume creation cancelled.")
        }?;
        if let Some(error) = &self.flush_error {
            write!(f, " Flushing pending writes failed ({error}).")?;
        }
        if let Some(error) = &self.cleanup_error {
            write!(f, " Container cleanup failed ({error}).")?;
        }
        Ok(())
    }
}

impl std::error::Error for CreationCancelled {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.flush_error
            .as_ref()
            .or(self.cleanup_error.as_ref())
            .map(|error| error as _)
    }
}

impl From<CreationCancelled> for io::Error {
    fn from(cancelled: CreationCancelled) -> Self {
        Self::new(io::ErrorKind::Interrupted, cancelled)
    }
}

impl CreationCancelled {
    pub(crate) fn after_flush(mut self, result: io::Result<()>) -> io::Error {
        self.flush_error = result.err();
        self.into()
    }
}

pub struct CreationControl<'a> {
    cancelled: &'a AtomicBool,
    report: Box<dyn FnMut(CreationProgress) + 'a>,
}

impl<'a> CreationControl<'a> {
    pub fn new(cancelled: &'a AtomicBool, report: impl FnMut(CreationProgress) + 'a) -> Self {
        Self {
            cancelled,
            report: Box::new(report),
        }
    }

    pub(crate) fn report(&mut self, stage: CreationStage, written: u64, total: u64) {
        (self.report)(CreationProgress {
            stage,
            written,
            total,
        });
    }

    pub(crate) fn check(&self, disk_changed: bool) -> Result<(), CreationCancelled> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(CreationCancelled {
                disk_changed,
                flush_error: None,
                cleanup_error: None,
            });
        }
        Ok(())
    }

    pub(crate) fn check_flush(&self, disk_changed: bool, result: io::Result<()>) -> io::Result<()> {
        match self.check(disk_changed) {
            Ok(()) => result,
            Err(cancelled) => Err(cancelled.after_flush(result)),
        }
    }
}

pub(super) fn with_progress(
    mut progress: impl FnMut(u64, u64),
    run: impl FnOnce(&mut CreationControl<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let flag = AtomicBool::new(false);
    let mut control = CreationControl::new(&flag, |event| {
        if matches!(
            event.stage,
            CreationStage::WritingData | CreationStage::Finished
        ) {
            progress(event.written, event.total);
        }
    });
    run(&mut control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn failed_flush_preserves_the_cancellation_and_its_io_error() {
        let flag = AtomicBool::new(true);
        let control = CreationControl::new(&flag, |_| {});
        let failed_flush = || Err(io::Error::from_raw_os_error(libc::EIO));
        let error = control.check_flush(true, failed_flush()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        let cancelled = error
            .get_ref()
            .unwrap()
            .downcast_ref::<CreationCancelled>()
            .unwrap();
        assert!(cancelled.disk_changed);
        let cause = cancelled
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap();
        assert_eq!(cause.raw_os_error(), Some(libc::EIO));
        assert!(error.to_string().contains(&cause.to_string()));
        flag.store(false, Ordering::Relaxed);
        assert_eq!(
            control
                .check_flush(true, failed_flush())
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EIO)
        );
    }
}
