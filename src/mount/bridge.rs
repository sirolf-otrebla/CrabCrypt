use crate::Volume;
use std::io::{self, Read};
use std::net::{Ipv4Addr, TcpListener};
use std::ops::Range;
use std::sync::{Arc, Weak};
use std::thread;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

mod peer;

struct MountedSource(Arc<Volume>);

pub(super) struct Bridge {
    pub(super) url: String,
    server: Arc<Server>,
    source: Option<Arc<MountedSource>>,
}

impl Bridge {
    pub(super) fn start(volume: Arc<Volume>) -> io::Result<Self> {
        let uid = unsafe { libc::geteuid() };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let mut secret = [0; 32];
        getrandom::fill(&mut secret).map_err(|e| io::Error::other(e.to_string()))?;
        let token: String = secret.iter().map(|b| format!("{b:02x}")).collect();
        let path = format!("/{token}/volume.img");
        let host = address.to_string();
        let url = format!("http://{host}{path}");
        let server = Arc::new(Server::from_listener(listener, None).map_err(io::Error::other)?);
        let size = volume.len();
        let source = Arc::new(MountedSource(volume));
        let access = Arc::downgrade(&source);
        let requests = Arc::downgrade(&server);
        thread::Builder::new()
            .name("disk-reads".into())
            .spawn(move || {
                while let Some(request) = requests.upgrade().and_then(|s| s.recv().ok()) {
                    let owner = request.remote_addr().is_some_and(|peer| {
                        peer.ip() == Ipv4Addr::LOCALHOST
                            && peer::has_uid(address.port(), peer.port(), uid)
                    });
                    if !authorized(
                        owner,
                        request.url(),
                        header(&request, "Host"),
                        header(&request, "Origin"),
                        &path,
                        &host,
                    ) {
                        let _ = request.respond(Response::empty(403));
                        continue;
                    }
                    let _ = respond(request, size, &access);
                }
            })?;
        Ok(Self {
            url,
            server,
            source: Some(source),
        })
    }

    pub(super) fn volume(&self) -> Option<&Volume> {
        self.source.as_ref().map(|source| source.0.as_ref())
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        // A stalled socket may still own its response body after eject.
        self.source.take();
        self.server.unblock();
    }
}

fn header<'a>(request: &'a Request, key: &'static str) -> Option<&'a str> {
    request
        .headers()
        .iter()
        .find(|h| h.field.equiv(key))
        .map(|h| h.value.as_str())
}

fn authorized(
    owner: bool,
    url: &str,
    host: Option<&str>,
    origin: Option<&str>,
    path: &str,
    authority: &str,
) -> bool {
    owner && url == path && host == Some(authority) && origin.is_none()
}

fn byte_range(value: &str, size: u64) -> Option<Range<u64>> {
    let (first, last) = value.strip_prefix("bytes=")?.split_once('-')?;
    if first.is_empty() {
        let count = last.parse::<u64>().ok()?.min(size);
        return (count != 0).then_some(size - count..size);
    }
    let first = first.parse().ok()?;
    let end = if last.is_empty() {
        size
    } else {
        last.parse::<u64>().ok()?.saturating_add(1).min(size)
    };
    (first < end).then_some(first..end)
}

struct ImageRange<'a> {
    source: &'a Weak<MountedSource>,
    range: Range<u64>,
}

impl Read for ImageRange<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = buffer
            .len()
            .min((self.range.end - self.range.start) as usize);
        if count == 0 {
            return Ok(0);
        }
        let source = self.source.upgrade().ok_or(io::ErrorKind::NotConnected)?;
        let n = source.0.read_at(self.range.start, &mut buffer[..count])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.range.start += n as u64;
        Ok(n)
    }
}

fn respond(request: Request, size: u64, source: &Weak<MountedSource>) -> io::Result<()> {
    let mut headers = vec![
        Header::from_bytes("Accept-Ranges", "bytes").unwrap(),
        Header::from_bytes("Cache-Control", "no-store").unwrap(),
        Header::from_bytes("Content-Type", "application/octet-stream").unwrap(),
    ];
    let (status, range) = match request.method() {
        Method::Head => (200, 0..size),
        Method::Get => match header(&request, "Range").and_then(|v| byte_range(v, size)) {
            Some(range) => {
                let content_range = format!("bytes {}-{}/{size}", range.start, range.end - 1);
                headers.push(Header::from_bytes("Content-Range", content_range).unwrap());
                (206, range)
            }
            None => {
                return request.respond(Response::empty(416).with_header(
                    Header::from_bytes("Content-Range", format!("bytes */{size}")).unwrap(),
                ));
            }
        },
        _ => {
            return request.respond(
                Response::empty(405).with_header(Header::from_bytes("Allow", "HEAD, GET").unwrap()),
            );
        }
    };
    let length = (range.end - range.start) as usize;
    let body = ImageRange { source, range };
    let response = Response::new(StatusCode(status), headers, body, Some(length), None)
        .with_chunked_threshold(usize::MAX);
    request.respond(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_response_loses_access_on_eject_even_if_the_caller_keeps_the_volume() {
        use crate::{OpenOptions, Prf};
        use std::path::Path;

        let options = OpenOptions {
            prf: Some(Prf::Sha512),
            ..Default::default()
        };
        let volume = Arc::new(
            Volume::open(
                Path::new("tests/fixtures/test.sha512.hc"),
                b"test",
                &options,
            )
            .unwrap(),
        );
        let source = Arc::new(MountedSource(Arc::clone(&volume)));
        let access = Arc::downgrade(&source);
        let mut response = ImageRange {
            source: &access,
            range: 0..volume.len(),
        };
        let mut buffer = [0; 512];
        assert_eq!(response.read(&mut buffer).unwrap(), buffer.len());
        drop(source);
        assert_eq!(Arc::strong_count(&volume), 1);
        assert_eq!(
            response.read(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    }

    #[test]
    #[ignore = "opens a loopback connection and checks Darwin socket credentials"]
    fn kernel_identity_accepts_only_the_owner_of_the_peer_socket() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let local = listener.local_addr().unwrap();
        let _client = std::net::TcpStream::connect(local).unwrap();
        let (_server, peer) = listener.accept().unwrap();
        let uid = unsafe { libc::geteuid() };
        assert!(peer::has_uid(local.port(), peer.port(), uid));
        assert!(!peer::has_uid(
            local.port(),
            peer.port(),
            uid.wrapping_add(1)
        ));
    }

    #[test]
    fn ranges_cover_diskimages_reads_and_eof() {
        assert_eq!(byte_range("bytes=0-4095", 8192), Some(0..4096));
        assert_eq!(byte_range("bytes=8100-", 8192), Some(8100..8192));
        assert_eq!(byte_range("bytes=8100-9999", 8192), Some(8100..8192));
        assert_eq!(byte_range("bytes=-512", 8192), Some(7680..8192));
        for bad in ["bytes=8192-", "bytes=3-2", "bytes=-0", "bytes=0-1,3-4", ""] {
            assert!(byte_range(bad, 8192).is_none());
        }
    }

    #[test]
    fn image_requests_require_owner_token_and_native_host() {
        let authority = "127.0.0.1:42";
        let host = Some(authority);
        let test = |owner, url, supplied_host, origin| {
            authorized(owner, url, supplied_host, origin, "/token", authority)
        };
        assert!(test(true, "/token", host, None));
        assert!(!test(false, "/token", host, None));
        assert!(!test(true, "/wrong", host, None));
        assert!(!test(true, "/token", Some("another.host"), None));
        assert!(!test(true, "/token", host, Some("https://another.host")));
    }
}
