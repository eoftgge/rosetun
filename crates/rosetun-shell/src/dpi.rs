use std::io;

use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};

/// Lets this process draw at each monitor's own scale. The window library does it for the
/// main process; one that only shows a system dialog has to ask before its first window.
pub fn enable_per_monitor_dpi() -> io::Result<()> {
    // SAFETY: the argument is a predefined context constant; the call only changes a setting
    // of this process and holds no memory of ours.
    if unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
