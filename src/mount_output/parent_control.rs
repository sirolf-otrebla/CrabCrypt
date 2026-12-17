use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recv, recvmsg};
use serde_json::json;
use std::io::{IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};

#[derive(Default)]
pub(super) struct ParentControl(Option<OwnedFd>);

impl ParentControl {
    pub(super) fn prepare(&mut self, events: &mut (impl AsFd + Write)) {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut rights = RecvAncillaryBuffer::new(&mut space);
        let mut command = [0_u8];
        let Ok(message) = recvmsg(
            &*events,
            &mut [IoSliceMut::new(&mut command)],
            &mut rights,
            RecvFlags::DONTWAIT,
        ) else {
            return;
        };
        if message.bytes != 1 || command != *b"L" {
            return;
        }
        self.0 = rights
            .drain()
            .find_map(|message| match message {
                RecvAncillaryMessage::ScmRights(mut handles) => handles.next(),
                _ => None,
            })
            .filter(|fd| fcntl_setfd(fd, FdFlags::CLOEXEC).is_ok());
        let _ = super::write_json_to(
            events,
            json!({"event": "parent_release_prepared", "ready": self.0.is_some()}),
        );
    }

    pub(super) fn committed(&self) -> bool {
        self.0.as_ref().is_some_and(|decision| {
            let mut byte = [0_u8];
            // All workers hold this socket endpoint. Peeking preserves the decision for the others.
            matches!(
                rustix::io::retry_on_intr(|| recv(
                    decision,
                    &mut byte,
                    RecvFlags::PEEK | RecvFlags::DONTWAIT
                )),
                Ok((_, 1))
            ) && byte == *b"Q"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::io::{BufRead, BufReader, IoSlice};
    use std::os::unix::net::UnixStream;

    #[test]
    fn all_workers_require_the_same_explicit_quit_after_they_acknowledge() {
        for commit in [false, true] {
            let (mut app, decision) = UnixStream::pair().unwrap();
            let mut workers = [ParentControl::default(), ParentControl::default()];
            for worker in &mut workers {
                let (client, mut events) = UnixStream::pair().unwrap();
                let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
                let mut rights = SendAncillaryBuffer::new(&mut storage);
                let fds = [decision.as_fd()];
                assert!(rights.push(SendAncillaryMessage::ScmRights(&fds)));
                sendmsg(
                    &client,
                    &[IoSlice::new(b"L")],
                    &mut rights,
                    SendFlags::empty(),
                )
                .unwrap();
                worker.prepare(&mut events);
                let mut ack = String::new();
                BufReader::new(client).read_line(&mut ack).unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&ack).unwrap(),
                    json!({"event": "parent_release_prepared", "ready": true})
                );
                assert!(!worker.committed());
            }
            if commit {
                app.write_all(b"Q").unwrap();
            }
            drop(app);
            for worker in workers {
                assert_eq!(worker.committed(), commit);
            }
        }
    }
}
