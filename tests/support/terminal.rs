use std::fs::File;
use std::io::{Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

pub struct Pseudoterminal {
    master: File,
    slave: File,
    transcript: String,
}

impl Pseudoterminal {
    pub fn open_terminal() -> Self {
        let (mut master, mut slave) = (-1, -1);
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let terminal = Self {
            master: unsafe { File::from_raw_fd(master) },
            slave: unsafe { File::from_raw_fd(slave) },
            transcript: String::new(),
        };
        for descriptor in [master, slave] {
            assert_ne!(
                unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) },
                -1
            );
        }
        terminal
    }

    pub fn spawn_child(&self, mut command: Command) -> Child {
        command
            .stdin(self.slave.try_clone().unwrap())
            .stdout(self.slave.try_clone().unwrap())
            .stderr(self.slave.try_clone().unwrap());
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn().unwrap()
    }

    pub fn await_prompt(&mut self, prompt: &str, deadline: Instant) {
        while !self.transcript.contains(prompt) {
            let mut ready = libc::pollfd {
                fd: self.master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as i32;
            assert_eq!(
                unsafe { libc::poll(&mut ready, 1, remaining) },
                1,
                "waiting for {prompt}: {}",
                self.transcript
            );
            let mut buffer = [0; 1024];
            let n = self.master.read(&mut buffer).unwrap();
            assert!(n > 0);
            self.transcript
                .push_str(&String::from_utf8_lossy(&buffer[..n]));
        }
    }

    pub fn terminal_echo(&self) -> bool {
        let mut term = MaybeUninit::<libc::termios>::uninit();
        assert_eq!(
            unsafe { libc::tcgetattr(self.slave.as_raw_fd(), term.as_mut_ptr()) },
            0
        );
        unsafe { term.assume_init() }.c_lflag & libc::ECHO != 0
    }

    pub fn await_exit(mut child: Child, deadline: Instant) -> ExitStatus {
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        panic!("terminal subprocess did not exit");
    }

    pub fn write_input(&mut self, input: &str) {
        self.master.write_all(input.as_bytes()).unwrap();
    }

    pub fn contains_output(&self, text: &str) -> bool {
        self.transcript.contains(text)
    }
}
