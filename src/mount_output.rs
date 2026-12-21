#[cfg(target_os = "macos")]
mod parent_control;

use crabcrypt::NoMatchingHeader;
use serde_json::{Value, json};
use std::io::{self, ErrorKind, Write};

pub(super) struct MountOutput {
    app_events: bool,
    #[cfg(target_os = "macos")]
    eject_events: bool,
    stage: Stage,
    #[cfg(target_os = "macos")]
    parent: parent_control::ParentControl,
    pub(super) cache: Option<crate::password_cache::CacheReply>,
    pub(super) recovered_backup_header: bool,
    pub(super) dismount_reply_delivered: bool,
}

enum Stage {
    Unlocking,
    Attaching,
    Mounted,
}

impl MountOutput {
    pub(super) fn has_parent_control(&self) -> bool {
        #[cfg(target_os = "macos")]
        if self.app_events {
            return rustix::net::sockopt::socket_type(io::stdout())
                == Ok(rustix::net::SocketType::STREAM);
        }
        false
    }

    pub(super) fn start(app_events: bool) -> io::Result<Self> {
        let output = Self {
            app_events,
            #[cfg(target_os = "macos")]
            eject_events: false,
            stage: Stage::Unlocking,
            #[cfg(target_os = "macos")]
            parent: Default::default(),
            cache: None,
            recovered_backup_header: false,
            dismount_reply_delivered: false,
        };
        if app_events {
            write_json(json!({ "event": "unlocking" }))?;
        }
        Ok(output)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn enable_eject_events(&mut self, enabled: bool) {
        self.eject_events = enabled;
    }

    #[cfg(target_os = "macos")]
    pub(super) fn source_disconnected(&self) {
        if self.eject_events {
            let _ = write_json(json!({ "event": "source_disconnected" }));
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn public_disk_detached(&self) {
        if self.eject_events {
            let _ = write_json(json!({ "event": "public_disk_detached" }));
        }
    }

    pub(super) fn attaching(&mut self) -> io::Result<()> {
        self.stage = Stage::Attaching;
        if self.app_events {
            write_json(json!({ "event": "attaching" }))?;
        }
        Ok(())
    }

    pub(super) fn mounted(
        &mut self,
        mounted: &crabcrypt::mount::MountedVolume,
        volume: &crabcrypt::Volume,
        session: &crate::sessions::Session,
        can_release_parent: bool,
    ) -> io::Result<()> {
        if let Some(reply) = self.cache.take() {
            reply.send()?;
        }
        self.stage = Stage::Mounted;
        let mut state = json!({ "device": mounted.device(), "mount_point": mounted.mount_point(),
            "filesystem_id": mounted.filesystem_id(), "read_only": !volume.can_write(),
            "hidden_protected": volume.hidden_protected(), "slot": session.slot() });
        #[cfg(target_os = "macos")]
        if let Some(read_only) = mounted.filesystem_read_only() {
            state["filesystem_read_only"] = read_only.into();
        }
        if volume.read_only_fallback() {
            state["read_only_fallback"] = true.into();
            if !self.app_events {
                writeln!(
                    io::stderr().lock(),
                    "Mounted read-only because the source could not be opened for writing."
                )?;
            }
        }
        if self.app_events {
            state["event"] = "mounted".into();
            state["source"] = session.source().to_string_lossy().as_ref().into();
            state["session_id"] = session.id().into();
            state["can_release_parent"] = can_release_parent.into();
            if self.recovered_backup_header {
                state["recovered_backup_header"] = true.into();
            }
        }
        write_json(state)
    }

    pub(super) fn prepare_parent_release(&mut self) {
        #[cfg(target_os = "macos")]
        self.parent.prepare(&mut io::stdout().lock());
    }

    pub(super) fn parent_release_committed(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.parent.committed()
        }
        #[cfg(not(target_os = "macos"))]
        false
    }

    pub(super) fn hidden_protection_triggered(&self) {
        if self.app_events {
            let _ = write_json(json!({"event":"hidden_protection_triggered"}));
        } else {
            let _ = writeln!(
                io::stderr().lock(),
                "Hidden volume protected. Further writes are blocked until you eject the outer volume."
            );
        }
    }

    pub(super) fn failed(&self, error: &io::Error) {
        if self.app_events {
            let kind = match self.stage {
                Stage::Unlocking => unlock_error_kind(error),
                Stage::Attaching => "filesystem",
                Stage::Mounted
                    if error
                        .get_ref()
                        .is_some_and(|cause| cause.is::<crabcrypt::DetachedError>()) =>
                {
                    "ejected_with_error"
                }
                Stage::Mounted => "other",
            };
            self.error_event(kind, error, false);
        }
    }

    pub(super) fn eject_failed(&self, error: &io::Error, public_detached: bool) {
        if self.app_events {
            let kind = if error.kind() == ErrorKind::ResourceBusy {
                "busy"
            } else {
                "eject_failed"
            };
            self.error_event(kind, error, public_detached);
        } else {
            let _ = writeln!(io::stderr().lock(), "{error}");
        }
    }

    fn error_event(&self, kind: &str, error: &io::Error, public_detached: bool) {
        let mut event = json!({ "event": "error", "kind": kind, "detail": error.to_string() });
        if public_detached {
            event["public_detached"] = true.into();
        }
        if kind == "ejected_with_error" && self.dismount_reply_delivered {
            event["dismount_reply_delivered"] = true.into();
        }
        let _ = write_json(event);
    }
}

fn unlock_error_kind(error: &io::Error) -> &'static str {
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<crate::sessions::SlotUnavailable>())
    {
        return "slot_unavailable";
    }
    if crabcrypt::tokens::is_token_error(error) {
        return "token";
    }
    #[cfg(target_os = "macos")]
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<crabcrypt::emv::KeyfileError>())
    {
        return "emv_card";
    }
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<crabcrypt::HiddenCredentialsError>())
    {
        return "hidden_credentials";
    }
    #[cfg(target_os = "macos")]
    if let Some(cause) = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<crabcrypt::DiskAccessError>())
    {
        return match cause {
            crabcrypt::DiskAccessError::Authorization(..) => "disk_authorization",
            crabcrypt::DiskAccessError::Restricted(..) => "disk_restricted",
        };
    }
    if error.get_ref().is_some_and(|cause| {
        cause.is::<NoMatchingHeader>() || cause.is::<crabcrypt::EmptyPassword>()
    }) {
        return "credentials";
    }
    match error.kind() {
        ErrorKind::NotFound => "not_found",
        ErrorKind::PermissionDenied => "permission",
        ErrorKind::ResourceBusy => "busy",
        ErrorKind::InvalidInput => "input",
        ErrorKind::InvalidData | ErrorKind::Unsupported | ErrorKind::UnexpectedEof => "volume",
        _ if error.raw_os_error().is_some() => "host_io",
        _ => "other",
    }
}

fn write_json(value: Value) -> io::Result<()> {
    write_json_to(io::stdout().lock(), value)
}

fn write_json_to(mut out: impl Write, value: Value) -> io::Result<()> {
    writeln!(out, "{value}")?;
    out.flush()
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crabcrypt::DiskAccessError;
    use security_framework::base::Error as SecurityError;
    use std::path::Path;

    #[test]
    fn disk_errors_are_distinct_from_file_and_keyfile_permissions() {
        const AUTHORIZATION_CANCELLED: i32 = -60006;
        let device = Path::new("/dev/disk4s2");
        let authorization = DiskAccessError::Authorization(
            device.to_owned(),
            SecurityError::from_code(AUTHORIZATION_CANCELLED),
        );
        let privacy = DiskAccessError::Restricted(device.to_owned());
        for (cause, expected) in [
            (authorization, "disk_authorization"),
            (privacy, "disk_restricted"),
        ] {
            assert_eq!(
                unlock_error_kind(&io::Error::new(ErrorKind::PermissionDenied, cause)),
                expected
            );
        }
        assert_eq!(
            unlock_error_kind(&io::Error::from_raw_os_error(libc::EACCES)),
            "permission"
        );
    }
}
