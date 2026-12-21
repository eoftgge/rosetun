use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const ENDPOINT_ENV: &str = "ROSETUN_HELPER_ENDPOINT";

#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_ENDPOINT: &str = "/run/rosetun/helper.sock";

#[cfg(target_os = "macos")]
const UNIX_ENDPOINT: &str = "/private/var/run/rosetun/helper.sock";

// Generic write includes FILE_CREATE_PIPE_INSTANCE (0x4). Authenticated
// clients may exchange frames, but only SYSTEM, Administrators and the pipe
// owner may create instances. Owner rights also allow an unprivileged console
// helper to accept successive connections without granting this right to AU.
#[cfg(any(windows, test))]
const SECURITY_DESCRIPTOR_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00000004;;;OW)(A;;0x0012019B;;;AU)";

#[cfg(any(windows, test))]
fn server_trusted(
    service_pid: Option<u32>,
    server_pid: u32,
    token_check: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    match service_pid {
        Some(pid) if pid == server_pid && pid != 0 => Ok(()),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the helper pipe server does not match the Rosetun service process",
        )),
        None => token_check(),
    }
}

pub fn default_endpoint() -> PathBuf {
    #[cfg(windows)]
    if let Some(custom) = std::env::var_os(ENDPOINT_ENV) {
        return PathBuf::from(custom);
    }
    #[cfg(unix)]
    {
        PathBuf::from(UNIX_ENDPOINT)
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"\\.\pipe\rosetun-helper")
    }
}

pub struct Connection {
    reader: BufReader<Box<dyn Read + Send>>,
    writer: Box<dyn Write + Send>,
    #[cfg(windows)]
    peer_pipe: Option<std::fs::File>,
    #[cfg(windows)]
    read_watch: Option<platform::ReadWatch>,
    #[cfg(unix)]
    read_socket: Option<std::os::unix::net::UnixStream>,
}

/// An account authenticated by the operating system, never by protocol data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountIdentity {
    WindowsSid(Vec<u8>),
    LinuxUid(u32),
    MacOsUid(u32),
}

pub struct PeerIdentity {
    account: AccountIdentity,
    administrator: bool,
}

impl std::fmt::Debug for PeerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerIdentity")
            .field("administrator", &self.administrator)
            .finish_non_exhaustive()
    }
}

impl PeerIdentity {
    pub fn account(&self) -> &AccountIdentity {
        &self.account
    }

    pub fn is_administrator(&self) -> bool {
        self.administrator
    }
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connection")
    }
}

impl Connection {
    pub fn new(reader: Box<dyn Read + Send>, writer: Box<dyn Write + Send>) -> Self {
        Self {
            reader: BufReader::new(reader),
            writer,
            #[cfg(windows)]
            peer_pipe: None,
            #[cfg(windows)]
            read_watch: None,
            #[cfg(unix)]
            read_socket: None,
        }
    }

    pub fn identify_peer(&self) -> io::Result<PeerIdentity> {
        #[cfg(windows)]
        {
            let pipe = self
                .peer_pipe
                .as_ref()
                .ok_or_else(|| io::Error::other("not a server pipe connection"))?;
            platform::identify_peer(pipe)
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let stream = self.read_socket.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "no authenticated socket")
            })?;
            platform::identify_peer(stream)
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported peer authentication",
            ))
        }
    }

    /// Wrap a real connected Unix stream; credentials remain bound to this socket.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn from_unix_stream(stream: std::os::unix::net::UnixStream) -> io::Result<Self> {
        let writer = stream.try_clone()?;
        let read_socket = stream.try_clone()?;
        let mut connection = Self::new(Box::new(stream), Box::new(writer));
        connection.read_socket = Some(read_socket);
        Ok(connection)
    }

    pub fn read(&mut self) -> Result<Option<crate::Frame>, crate::CodecError> {
        crate::read_frame(&mut self.reader)
    }

    pub fn read_bounded(
        &mut self,
        first_byte_deadline: Instant,
        frame_timeout: Duration,
        hard_deadline: Option<Instant>,
    ) -> Result<Option<crate::Frame>, crate::CodecError> {
        let mut line = Vec::new();
        let mut first_byte = None;
        loop {
            let deadline =
                first_byte.map_or(first_byte_deadline, |start: Instant| start + frame_timeout);
            let deadline = hard_deadline.map_or(deadline, |hard| deadline.min(hard));
            if Instant::now() >= deadline {
                return Err(read_timed_out().into());
            }

            #[cfg(unix)]
            self.read_socket
                .as_ref()
                .ok_or_else(|| io::Error::other("not a server socket connection"))?
                .set_read_timeout(Some(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(1)),
                ))?;
            #[cfg(windows)]
            {
                if self.peer_pipe.is_none() {
                    return Err(io::Error::other("not a server pipe connection").into());
                }
                if self.read_watch.is_none() {
                    self.read_watch = Some(platform::ReadWatch::new()?);
                }
                self.read_watch
                    .as_ref()
                    .expect("read watch initialized above")
                    .arm(deadline);
            }

            let chunk = self.reader.fill_buf();
            #[cfg(windows)]
            let expired = self
                .read_watch
                .as_ref()
                .expect("read watch initialized above")
                .disarm();
            #[cfg(unix)]
            let expired = false;
            if expired || Instant::now() >= deadline {
                return Err(read_timed_out().into());
            }
            let chunk = chunk.map_err(|error| {
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) {
                    read_timed_out()
                } else {
                    error
                }
            })?;
            if chunk.is_empty() {
                if line.is_empty() {
                    return Ok(None);
                }
                let text = String::from_utf8(line)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                return if text.trim().is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(serde_json::from_str(text.trim())?))
                };
            }
            first_byte.get_or_insert_with(Instant::now);

            let count = chunk
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(chunk.len(), |i| i + 1);
            if line.len() + count > crate::MAX_FRAME_BYTES as usize {
                return Err(crate::CodecError::TooLarge);
            }
            line.extend_from_slice(&chunk[..count]);
            self.reader.consume(count);
            if line.last() == Some(&b'\n') {
                let text = String::from_utf8(std::mem::take(&mut line))
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    return Ok(Some(serde_json::from_str(trimmed)?));
                }
            }
        }
    }

    pub fn write(&mut self, frame: &crate::Frame) -> Result<(), crate::CodecError> {
        crate::write_frame(&mut self.writer, frame)
    }
}

fn read_timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "helper pipe read deadline elapsed")
}

#[cfg(target_os = "linux")]
#[path = "transport/linux.rs"]
mod platform;

#[cfg(target_os = "macos")]
#[path = "transport/macos.rs"]
mod platform;

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
mod platform {
    use super::*;

    #[derive(Debug)]
    pub struct Listener;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "unsupported IPC platform")
    }

    pub fn connect(_: &Path) -> io::Result<Connection> {
        Err(unsupported())
    }

    impl Listener {
        pub fn bind(_: &Path) -> io::Result<Self> {
            Err(unsupported())
        }
        pub fn accept(&self) -> io::Result<Connection> {
            Err(unsupported())
        }
        pub fn interrupt_accept(&self, _: &std::thread::JoinHandle<()>) -> io::Result<()> {
            Err(unsupported())
        }
        pub fn path(&self) -> &Path {
            Path::new("")
        }
    }
}

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "Win32 FFI; every unsafe block carries a SAFETY comment"
)]
#[path = "transport/windows.rs"]
mod platform;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use platform::prepare_service_directories;
pub use platform::{Listener, connect};

#[cfg(test)]
mod security_descriptor_tests {
    use std::io;

    use super::{SECURITY_DESCRIPTOR_SDDL, server_trusted};

    #[test]
    fn matching_service_pid_trusts_server_without_opening_its_token() {
        server_trusted(Some(4242), 4242, || panic!("token access is not needed"))
            .expect("service process owns the pipe");
    }

    #[test]
    fn different_service_pid_rejects_server_without_token_fallback() {
        let error = server_trusted(Some(4242), 7331, || panic!("do not trust another instance"))
            .expect_err("server belongs to another process");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("does not match"));
        assert_eq!(
            server_trusted(Some(0), 0, || panic!("a zero PID is not trusted"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn missing_or_stopped_service_uses_token_fallback() {
        server_trusted(None, 4242, || Ok(())).expect("elevated console helper is trusted");
        let error = server_trusted(None, 4242, || {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "console helper token is not trusted",
            ))
        })
        .expect_err("untrusted console helper is rejected");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn authenticated_users_cannot_create_pipe_instances() {
        let ace = SECURITY_DESCRIPTOR_SDDL
            .split('(')
            .filter_map(|entry| entry.strip_suffix(')'))
            .find(|entry| entry.ends_with(";;;AU"))
            .expect("authenticated users ACE exists");
        let rights = ace.split(';').nth(2).expect("ACE has a rights field");
        assert!(!rights.contains("GW"));
        assert!(!rights.contains("GA"));
        let mask = u32::from_str_radix(rights.strip_prefix("0x").expect("explicit mask"), 16)
            .expect("valid hexadecimal mask");
        assert_eq!(mask, 0x0012_019B);
        assert_eq!(mask & 0x4, 0);
        let owner = SECURITY_DESCRIPTOR_SDDL
            .split('(')
            .filter_map(|entry| entry.strip_suffix(')'))
            .find(|entry| entry.ends_with(";;;OW"))
            .expect("pipe owner ACE exists");
        assert_eq!(owner.split(';').nth(2), Some("0x00000004"));
    }
}

#[cfg(all(test, windows))]
#[expect(
    unsafe_code,
    reason = "the tests read the pipe security descriptor through Win32"
)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;

    use windows_sys::Win32::Security::{
        CreateWellKnownSid, SECURITY_MAX_SID_SIZE, WinBuiltinAdministratorsSid, WinBuiltinUsersSid,
        WinLocalSystemSid, WinWorldSid,
    };

    use super::platform::{open, trusted_owner, trusted_server};
    use crate::{Connection, Frame, Listener, Request, Response};

    static NEXT_ENDPOINT_ID: AtomicU64 = AtomicU64::new(0);

    fn test_endpoint() -> PathBuf {
        let id = NEXT_ENDPOINT_ID.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(
            r"\\.\pipe\rosetun-ipc-test-{}-{id}",
            std::process::id()
        ))
    }

    #[test]
    fn only_system_and_administrators_own_trusted_pipes() {
        for (sid_type, trusted) in [
            (WinLocalSystemSid, true),
            (WinBuiltinAdministratorsSid, true),
            (WinBuiltinUsersSid, false),
            (WinWorldSid, false),
        ] {
            let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
            let mut size = sid.len() as u32;
            // SAFETY: The SID output is backed by a buffer of the advertised size.
            let result = unsafe {
                CreateWellKnownSid(
                    sid_type,
                    std::ptr::null_mut(),
                    sid.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            assert_ne!(
                result,
                0,
                "SID creation failed: {}",
                std::io::Error::last_os_error()
            );
            assert_eq!(trusted_owner(sid.as_mut_ptr().cast()), trusted);
        }
    }

    #[test]
    fn server_token_must_be_system_or_elevated_administrator() {
        for is_system in [false, true] {
            for elevated in [false, true] {
                for administrator in [false, true] {
                    assert_eq!(
                        trusted_server(is_system, elevated, administrator),
                        is_system || (elevated && administrator),
                    );
                }
            }
        }
    }

    fn roundtrip(connection: &mut Connection, id: u64) {
        let request = Frame::Request {
            id,
            body: Request::Hello {
                client: "rosetun-ipc-test".to_owned(),
                protocol_version: crate::PROTOCOL_VERSION,
            },
        };
        connection.write(&request).expect("request is written");

        assert_eq!(
            connection.read().expect("response is read"),
            Some(Frame::Response {
                id,
                body: Response::Hello {
                    helper_version: "test".to_owned(),
                    protocol_version: crate::PROTOCOL_VERSION,
                    sing_box_version: None,
                    xray_version: None,
                    protection: Default::default(),
                },
            })
        );
    }

    #[test]
    fn listener_accepts_sequential_clients_without_mixing_frames() {
        let endpoint = test_endpoint();
        let listener = Listener::bind(&endpoint).expect("listener is bound");

        let server = std::thread::spawn(move || {
            for id in 1..=32 {
                let mut connection = listener.accept().expect("client is accepted");

                assert_eq!(
                    connection.read().expect("request is read"),
                    Some(Frame::Request {
                        id,
                        body: Request::Hello {
                            client: "rosetun-ipc-test".to_owned(),
                            protocol_version: crate::PROTOCOL_VERSION,
                        },
                    })
                );

                connection
                    .write(&Frame::Response {
                        id,
                        body: Response::Hello {
                            helper_version: "test".to_owned(),
                            protocol_version: crate::PROTOCOL_VERSION,
                            sing_box_version: None,
                            xray_version: None,
                            protection: Default::default(),
                        },
                    })
                    .expect("response is written");
            }
        });

        for id in 1..=32 {
            let mut connection = open(&endpoint, false).expect("client connects");
            roundtrip(&mut connection, id);
        }

        server.join().expect("server thread completes");
    }

    #[test]
    fn disconnected_client_does_not_stop_the_listener() {
        let endpoint = test_endpoint();
        let listener = Listener::bind(&endpoint).expect("listener is bound");
        let (first_accept_failed, first_accept_failed_rx) = mpsc::channel();

        // Close the client before starting the server so ConnectNamedPipe sees a closed pipe.
        drop(open(&endpoint, false).expect("first client connects"));

        let server = std::thread::spawn(move || {
            let error = listener
                .accept()
                .expect_err("closed client causes the first accept to fail");
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            first_accept_failed
                .send(())
                .expect("test observes the failed accept");

            let mut second = listener.accept().expect("second client is accepted");
            assert_eq!(
                second.read().expect("second request is read"),
                Some(Frame::Request {
                    id: 2,
                    body: Request::Hello {
                        client: "rosetun-ipc-test".to_owned(),
                        protocol_version: crate::PROTOCOL_VERSION,
                    },
                })
            );
            second
                .write(&Frame::Response {
                    id: 2,
                    body: Response::Hello {
                        helper_version: "test".to_owned(),
                        protocol_version: crate::PROTOCOL_VERSION,
                        sing_box_version: None,
                        xray_version: None,
                        protection: Default::default(),
                    },
                })
                .expect("second response is written");
        });

        first_accept_failed_rx
            .recv()
            .expect("server observed the failed first accept");

        let mut second = open(&endpoint, false).expect("second client connects");
        roundtrip(&mut second, 2);
        drop(second);

        server.join().expect("server thread completes");
    }
}
