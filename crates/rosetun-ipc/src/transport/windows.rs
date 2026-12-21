use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED, ERROR_NOT_FOUND, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, ERROR_SERVICE_DOES_NOT_EXIST, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetLengthSid, GetTokenInformation, IsValidSid,
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID, RevertToSelf, SECURITY_ATTRIBUTES,
    SECURITY_MAX_SID_SIZE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_WRITE_DATA, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    SERVICE_STOPPED,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::*;

const BUFFER_SIZE: u32 = 64 * 1024;
const CONNECT_ATTEMPTS: u32 = 3;
const CONNECT_WAIT_MS: u32 = 2_000;

struct WatchState {
    deadline: Option<Instant>,
    timed_out: bool,
    stopped: bool,
}

pub(super) struct ReadWatch {
    state: Arc<(Mutex<WatchState>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl ReadWatch {
    pub(super) fn new() -> io::Result<Self> {
        let process = unsafe { GetCurrentProcess() };
        let mut thread_handle = std::ptr::null_mut();
        // SAFETY: GetCurrentThread is a pseudo-handle for this handler thread;
        // DuplicateHandle creates a real handle owned by the watchdog thread.
        if unsafe {
            DuplicateHandle(
                process,
                GetCurrentThread(),
                process,
                &mut thread_handle,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(last_error());
        }
        // SAFETY: DuplicateHandle returned an owned thread handle, transferred once.
        let thread_handle = unsafe { OwnedHandle::from_raw_handle(thread_handle as RawHandle) };
        let state = Arc::new((
            Mutex::new(WatchState {
                deadline: None,
                timed_out: false,
                stopped: false,
            }),
            Condvar::new(),
        ));
        let watcher_state = Arc::clone(&state);
        let thread = thread::Builder::new()
            .name("rosetun-ipc-read-watch".to_owned())
            .spawn(move || {
                let (lock, wake) = &*watcher_state;
                let mut state = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while !state.stopped {
                    if let Some(deadline) = state.deadline {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            state.timed_out = true;
                            // The read may not have entered the kernel yet; retry until
                            // disarmed so cancellation cannot miss a late-starting read.
                            // SAFETY: The owned handle names the handler thread. Holding
                            // the lock prevents arming another read until cancellation ends.
                            unsafe { CancelSynchronousIo(thread_handle.as_raw_handle() as HANDLE) };
                            state = wake
                                .wait_timeout(state, Duration::from_millis(1))
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .0;
                        } else {
                            state = wake
                                .wait_timeout(state, remaining)
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .0;
                        }
                    } else {
                        state = wake
                            .wait(state)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                }
            })?;
        Ok(Self {
            state,
            thread: Some(thread),
        })
    }

    pub(super) fn arm(&self, deadline: Instant) {
        let (lock, wake) = &*self.state;
        let mut state = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.deadline = Some(deadline);
        state.timed_out = false;
        wake.notify_one();
    }

    pub(super) fn disarm(&self) -> bool {
        let (lock, wake) = &*self.state;
        let mut state = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.deadline = None;
        wake.notify_one();
        state.timed_out
    }
}

impl Drop for ReadWatch {
    fn drop(&mut self) {
        let (lock, wake) = &*self.state;
        let mut state = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.stopped = true;
        wake.notify_one();
        drop(state);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ConnectNamedPipe(named_pipe: HANDLE, overlapped: *mut c_void) -> i32;
    fn CancelSynchronousIo(thread: HANDLE) -> i32;
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn wide_string(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> io::Error {
    // SAFETY: GetLastError has no pointer or ownership requirements.
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

struct SecurityDescriptor(*mut c_void);

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: The descriptor was allocated by Windows and is freed exactly once.
        unsafe { LocalFree(self.0) };
    }
}

struct ServiceHandle(SC_HANDLE);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: The SCM or service handle is live and owned by this guard.
        unsafe { CloseServiceHandle(self.0) };
    }
}

pub(super) fn trusted_owner(owner: PSID) -> bool {
    if owner.is_null() {
        return false;
    }
    // The helper runs as SYSTEM or elevated in development. A pipe owned by
    // another account may have been created first to steal node credentials.
    // SAFETY: The SID comes from a live security descriptor and remains valid
    // for both calls.
    unsafe {
        IsWellKnownSid(owner, WinLocalSystemSid) != 0
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
    }
}

fn verify_owner(handle: &OwnedHandle) -> io::Result<()> {
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: The handle is live; the owner and descriptor outputs are valid
    // for this call, and the descriptor is subsequently owned by LocalFree.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle() as HANDLE,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    let _descriptor = SecurityDescriptor(descriptor);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if !trusted_owner(owner) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the helper pipe is not owned by SYSTEM or Administrators",
        ));
    }
    Ok(())
}

pub(super) fn trusted_server(is_system: bool, elevated: bool, administrator: bool) -> bool {
    is_system || (elevated && administrator)
}

fn service_process_id() -> io::Result<Option<u32>> {
    // SAFETY: Null names select the local machine and active services database.
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let name = wide_string(crate::SERVICE_NAME);
    // SAFETY: The manager is live and the NUL-terminated service name stays
    // valid throughout the call; the returned handle is owned by ServiceHandle.
    let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        let error = last_error();
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(None);
        }
        return Err(error);
    }
    let service = ServiceHandle(service);
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut returned = 0;
    // SAFETY: The service handle is live; the writable status buffer has
    // exactly the advertised C-ABI size and remains live for the call.
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(last_error());
    }
    if (returned as usize) < size_of::<SERVICE_STATUS_PROCESS>() {
        return Err(io::Error::other("incomplete Rosetun service status"));
    }
    if status.dwCurrentState == SERVICE_STOPPED {
        Ok(None)
    } else {
        Ok(Some(status.dwProcessId))
    }
}

fn verify_server_process(handle: &OwnedHandle) -> io::Result<()> {
    let mut pid = 0;
    // SAFETY: The connected pipe handle stays live and pid is writable for the call.
    if unsafe { GetNamedPipeServerProcessId(handle.as_raw_handle() as HANDLE, &mut pid) } == 0 {
        return Err(last_error());
    }
    server_trusted(service_process_id()?, pid, || verify_server_token(pid))
}

fn verify_server_token(pid: u32) -> io::Result<()> {
    // SAFETY: OpenProcess receives a process ID returned by the connected pipe.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(last_error());
    }
    // SAFETY: OpenProcess returned a live handle whose ownership moves here.
    let process = unsafe { OwnedHandle::from_raw_handle(process as RawHandle) };
    let mut token = std::ptr::null_mut();
    // SAFETY: The process handle is live and the token output is writable.
    if unsafe { OpenProcessToken(process.as_raw_handle() as HANDLE, TOKEN_QUERY, &mut token) } == 0
    {
        return Err(last_error());
    }
    // SAFETY: OpenProcessToken returned a live handle whose ownership moves here.
    let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
    let (_, administrator) = token_identity(&token)?;
    if !administrator {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the helper pipe server is not SYSTEM or an elevated Administrator",
        ));
    }
    Ok(())
}

struct Impersonation;

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: This guard exists only after successful pipe impersonation on
        // this thread. Continuing under a client's token would compromise the helper.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

pub(super) fn identify_peer(pipe: &std::fs::File) -> io::Result<PeerIdentity> {
    // SAFETY: The server pipe remains live throughout this call, after its first
    // Hello frame was read on the same thread. The client permits identification.
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle() as HANDLE) } == 0 {
        return Err(last_error());
    }
    let impersonation = Impersonation;
    let mut token = std::ptr::null_mut();
    // SAFETY: The current thread is impersonating at identification level;
    // OpenAsSelf allows the helper to open that token for queries only.
    let result = if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0
    {
        Err(last_error())
    } else {
        // SAFETY: OpenThreadToken returned a live handle now owned by OwnedHandle.
        Ok(unsafe { OwnedHandle::from_raw_handle(token as RawHandle) })
    };
    drop(impersonation);
    let (user_sid, administrator) = token_identity(&result?)?;
    Ok(PeerIdentity {
        account: AccountIdentity::WindowsSid(user_sid),
        administrator,
    })
}

fn token_identity(token: &OwnedHandle) -> io::Result<(Vec<u8>, bool)> {
    let mut length = 0;
    // SAFETY: A null buffer and zero length request the required TokenUser buffer size.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut length,
        )
    };
    if (length as usize) < size_of::<TOKEN_USER>() {
        return Err(io::Error::other("invalid token user"));
    }
    // usize provides pointer alignment for TOKEN_USER and its borrowed SID.
    let mut user = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
    // SAFETY: The aligned buffer has at least length bytes; TOKEN_USER and its
    // SID remain live while the buffer is in scope.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenUser,
            user.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(last_error());
    }
    // SAFETY: GetTokenInformation wrote TOKEN_USER into the aligned buffer.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: The SID is borrowed from the live token information buffer.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(io::Error::other("invalid token SID"));
    }
    let administrator = token_administrator(token, sid)?;
    // SAFETY: The valid SID belongs to the live token buffer and GetLengthSid
    // bounds the borrowed bytes, which are copied before the buffer is dropped.
    let sid_length = unsafe { GetLengthSid(sid) } as usize;
    if !(8..=SECURITY_MAX_SID_SIZE as usize).contains(&sid_length) {
        return Err(io::Error::other("invalid token SID length"));
    }
    // SAFETY: IsValidSid validated the SID, and sid_length is its actual size.
    let user_sid = unsafe { std::slice::from_raw_parts(sid.cast(), sid_length) }.to_vec();
    Ok((user_sid, administrator))
}

fn token_administrator(token: &OwnedHandle, sid: PSID) -> io::Result<bool> {
    // SAFETY: The SID points into the live token information buffer.
    let is_system = unsafe { IsWellKnownSid(sid, WinLocalSystemSid) != 0 };
    if is_system {
        return Ok(true);
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut length = 0;
    // SAFETY: The token is live and the output is sized for TOKEN_ELEVATION.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    } == 0
    {
        return Err(last_error());
    }
    let mut administrators = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_length = administrators.len() as u32;
    // SAFETY: The output buffer remains live while CheckTokenMembership reads it.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            administrators.as_mut_ptr().cast(),
            &mut sid_length,
        )
    } == 0
    {
        return Err(last_error());
    }
    let mut member = 0;
    // SAFETY: The impersonation token and administrator SID are live; the
    // membership output is writable and no pointer is retained.
    if unsafe {
        CheckTokenMembership(
            token.as_raw_handle() as HANDLE,
            administrators.as_mut_ptr().cast(),
            &mut member,
        )
    } == 0
    {
        return Err(last_error());
    }
    Ok(trusted_server(
        is_system,
        elevation.TokenIsElevated != 0,
        member != 0,
    ))
}

fn security_descriptor() -> io::Result<SecurityDescriptor> {
    let sddl = wide_string(SECURITY_DESCRIPTOR_SDDL);
    let mut descriptor = std::ptr::null_mut();

    // SAFETY: The SDDL string and output pointer are valid for the call.
    let result = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if result == 0 {
        return Err(last_error());
    }

    Ok(SecurityDescriptor(descriptor))
}

fn create_instance(name: &[u16], first: bool) -> io::Result<OwnedHandle> {
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    let descriptor = if first {
        Some(security_descriptor()?)
    } else {
        None
    };
    let attributes = descriptor.as_ref().map(|descriptor| SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    });
    let attributes = attributes.as_ref().map_or(std::ptr::null(), |value| value);

    // SAFETY: The name and optional security attributes remain live for the call.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER_SIZE,
            BUFFER_SIZE,
            0,
            attributes,
        )
    };

    if handle == INVALID_HANDLE_VALUE {
        let error = last_error();
        if first && error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "a named pipe with this endpoint already exists",
            ));
        }
        return Err(error);
    }

    // SAFETY: CreateNamedPipeW returned a live handle now owned by OwnedHandle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) })
}

fn wait_for_connection(handle: &OwnedHandle) -> io::Result<()> {
    let handle = handle.as_raw_handle() as HANDLE;
    // SAFETY: The pipe handle stays live during the synchronous connection.
    let result = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
    if result != 0 {
        return Ok(());
    }

    let error = last_error();
    if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
        Ok(())
    } else {
        Err(error)
    }
}

fn connection_from_handle(handle: OwnedHandle, server: bool) -> io::Result<Connection> {
    let reader = std::fs::File::from(handle);
    let writer = reader.try_clone()?;
    let peer_pipe = server.then(|| reader.try_clone()).transpose()?;
    let mut connection = Connection::new(Box::new(reader), Box::new(writer));
    connection.peer_pipe = peer_pipe;
    Ok(connection)
}

pub(super) fn open(endpoint: &Path, check_owner: bool) -> io::Result<Connection> {
    let name = wide_path(endpoint);

    for attempt in 0..CONNECT_ATTEMPTS {
        // SAFETY: The pipe name is NUL-terminated and remains live for the call.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_GENERIC_READ | FILE_WRITE_DATA,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };

        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: CreateFileW returned a live handle now owned by OwnedHandle.
            let handle = unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) };
            if check_owner {
                verify_owner(&handle)?;
                verify_server_process(&handle).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("cannot verify helper pipe server identity: {error}"),
                    )
                })?;
            }
            return connection_from_handle(handle, false);
        }

        let error = last_error();
        if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) || attempt + 1 == CONNECT_ATTEMPTS {
            return Err(error);
        }

        // SAFETY: The pipe name is NUL-terminated and remains live for the call.
        let available = unsafe { WaitNamedPipeW(name.as_ptr(), CONNECT_WAIT_MS) };
        if available == 0 {
            return Err(last_error());
        }
    }

    unreachable!("connection attempts always return or succeed")
}

pub fn connect(endpoint: &Path) -> io::Result<Connection> {
    open(endpoint, true)
}

#[derive(Debug)]
pub struct Listener {
    name: Vec<u16>,
    path: PathBuf,
    pending: Mutex<Option<OwnedHandle>>,
}

impl Listener {
    pub fn bind(endpoint: &Path) -> io::Result<Self> {
        let name = wide_path(endpoint);
        let pending = create_instance(&name, true)?;

        Ok(Self {
            name,
            path: endpoint.to_path_buf(),
            pending: Mutex::new(Some(pending)),
        })
    }

    pub fn accept(&self) -> io::Result<Connection> {
        let pending = {
            let mut slot = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            match slot.take() {
                Some(pending) => pending,
                None => create_instance(&self.name, false)?,
            }
        };

        if let Err(error) = wait_for_connection(&pending) {
            let replacement = create_instance(&self.name, false);
            let mut slot = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            match replacement {
                Ok(replacement) => *slot = Some(replacement),
                Err(replacement_error) => {
                    tracing::warn!(
                        %replacement_error,
                        "failed to restore the pending named pipe instance"
                    );
                }
            }

            return Err(error);
        }

        let replacement = create_instance(&self.name, false);
        let mut slot = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        match replacement {
            Ok(replacement) => *slot = Some(replacement),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "failed to create the next named pipe instance"
                );
            }
        }
        drop(slot);

        connection_from_handle(pending, true)
    }

    /// Cancel synchronous accept until the stopped worker has exited.
    /// Repetition covers shutdown racing entry into ConnectNamedPipe.
    pub fn interrupt_accept(&self, thread: &JoinHandle<()>) -> io::Result<()> {
        // A std thread handle remains owned by JoinHandle until join. This
        // listener does not close it or transfer it to another owner.
        while !thread.is_finished() {
            // SAFETY: The borrowed handle refers to the accept thread created
            // by std. Only its synchronous I/O is cancelled; no thread is killed.
            if unsafe { CancelSynchronousIo(thread.as_raw_handle() as HANDLE) } == 0 {
                let error = last_error();
                if error.raw_os_error() != Some(ERROR_NOT_FOUND as i32) {
                    return Err(error);
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}
