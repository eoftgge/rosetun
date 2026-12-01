//! Scheduling priority boost for latency-sensitive dataplane threads.

/// Raises the current thread's scheduling priority on Windows so game/UI CPU
/// bursts do not delay TUN packet pumping or UDP forwarding.
#[cfg(windows)]
pub(crate) fn boost_dataplane_thread() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
    };
    // SAFETY: `GetCurrentThread` returns a valid pseudo-handle for the calling
    // thread and `SetThreadPriority` only adjusts its scheduling priority.
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
}

#[cfg(not(windows))]
pub(crate) fn boost_dataplane_thread() {}
