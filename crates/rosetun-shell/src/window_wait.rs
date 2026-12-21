use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::WAIT_FAILED;
use windows_sys::Win32::System::Memory::{
    GetProcessHeap, HeapOptimizeResources, HeapSetInformation,
};
use windows_sys::Win32::System::SystemServices::{
    HEAP_OPTIMIZE_RESOURCES_CURRENT_VERSION, HEAP_OPTIMIZE_RESOURCES_INFORMATION,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, MSG, MWMO_INPUTAVAILABLE, MsgWaitForMultipleObjectsEx, PM_REMOVE,
    PeekMessageW, QS_ALLINPUT, TranslateMessage, WM_QUIT,
};

/// Workers signal this event while the tray thread has no winit loop to wake.
#[derive(Debug)]
pub struct TrayWake(OwnedHandle);

impl TrayWake {
    /// Ask the default process heap to release unused pages after a window closes.
    pub fn optimize_heap() -> io::Result<()> {
        let options = HEAP_OPTIMIZE_RESOURCES_INFORMATION {
            Version: HEAP_OPTIMIZE_RESOURCES_CURRENT_VERSION,
            Flags: 0,
        };
        // SAFETY: the process owns this heap for its lifetime. The versioned
        // structure is borrowed only for the synchronous call.
        let result = unsafe {
            HeapSetInformation(
                GetProcessHeap(),
                HeapOptimizeResources,
                (&raw const options).cast(),
                size_of_val(&options),
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Initialize before the tray creates the process's first HWND.
    pub fn initialize() -> io::Result<Self> {
        // winit normally sets this before creating any window, but now starts after
        // the tray. An already established process DPI policy takes precedence.
        // SAFETY: the predefined awareness context requires no owned resources.
        unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
        // SAFETY: unnamed auto-reset event with default security and no inherited handle.
        let raw = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful CreateEventW transferred one owned handle to us.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }

    pub fn signal(&self) {
        // SAFETY: the event stays open for the duration of this borrow.
        unsafe { SetEvent(self.0.as_raw_handle()) };
    }

    /// Call on the thread owning the tray between runs of winit. False means WM_QUIT.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        let handle = self.0.as_raw_handle();
        let millis = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        // SAFETY: a single valid event handle, borrowed for this synchronous wait.
        let result = unsafe {
            MsgWaitForMultipleObjectsEx(1, &handle, millis, QS_ALLINPUT, MWMO_INPUTAVAILABLE)
        };
        if result == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        // Bound each batch so a busy message queue cannot starve worker replies.
        for _ in 0..64 {
            let mut msg = MSG::default();
            // SAFETY: PeekMessageW fills our local MSG from the calling thread's queue.
            if unsafe { PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) } == 0 {
                break;
            }
            if msg.message == WM_QUIT {
                return Ok(false);
            }
            // SAFETY: this thread removed the message and dispatches it exactly once.
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        Ok(true)
    }
}
