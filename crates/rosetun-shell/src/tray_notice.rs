use std::io;
use std::ptr::null;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_INFO, NIIF_LARGE_ICON, NIIF_NOSOUND, NIIF_USER, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, HICON, IMAGE_ICON, LR_DEFAULTCOLOR, LoadImageW, SM_CXICON,
};

/// The icon group every Rosetun executable is built with.
const APP_ICON_GROUP: usize = 1;

/// Shows a silent notification from an existing notification-area icon, with
/// the icon of the application. Windows 10 and 11 show it as an ordinary
/// notification without registering the application.
///
/// `window` and `icon_id` name the icon as it was added with `NIM_ADD`.
/// Text longer than the fixed buffers is cut.
pub fn tray_notice(window: HWND, icon_id: u32, title: &str, text: &str) -> io::Result<()> {
    let mut data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: icon_id,
        uFlags: NIF_INFO,
        dwInfoFlags: NIIF_USER | NIIF_NOSOUND,
        ..Default::default()
    };
    fill(&mut data.szInfoTitle, title);
    fill(&mut data.szInfo, text);
    if let Some(icon) = app_icon() {
        let with_icon = NOTIFYICONDATAW {
            dwInfoFlags: data.dwInfoFlags | NIIF_LARGE_ICON,
            hBalloonIcon: icon,
            ..data
        };
        if send(&with_icon) {
            return Ok(());
        }
    }
    // Windows then takes the small tray icon, grey while disconnected.
    if send(&data) {
        Ok(())
    } else {
        Err(io::Error::other("the tray icon took no notification"))
    }
}

fn send(data: &NOTIFYICONDATAW) -> bool {
    // SAFETY: `data` is sized for this ABI and only read during the call;
    // its strings are NUL-terminated inside their fixed buffers, and its icon
    // is null or lives as long as the process. NIM_MODIFY changes nothing but
    // the notification of an icon this process added, and fails without
    // effect when the window and the ID name no icon.
    unsafe { Shell_NotifyIconW(NIM_MODIFY, data) != 0 }
}

/// The icon of this executable at the size a notification shows it. Loaded
/// once and kept: the shell may read it after the call.
fn app_icon() -> Option<HICON> {
    static ICON: OnceLock<usize> = OnceLock::new();
    let icon = *ICON.get_or_init(|| {
        // SAFETY: Both calls only read; a null name means this executable, and
        // the group is passed as an integer resource, not as a string.
        unsafe {
            // A notification shows 48 units where a large icon has 32.
            let size = GetSystemMetrics(SM_CXICON) * 3 / 2;
            LoadImageW(
                GetModuleHandleW(null()),
                APP_ICON_GROUP as *const u16,
                IMAGE_ICON,
                size,
                size,
                LR_DEFAULTCOLOR,
            ) as usize
        }
    });
    (icon != 0).then_some(icon as HICON)
}

/// Copies `text` as UTF-16, cut at a whole character so the last unit stays NUL.
fn fill(buffer: &mut [u16], text: &str) {
    let mut used = 0;
    for character in text.chars() {
        let mut units = [0; 2];
        let encoded = character.encode_utf16(&mut units);
        if used + encoded.len() >= buffer.len() {
            break;
        }
        buffer[used..used + encoded.len()].copy_from_slice(encoded);
        used += encoded.len();
    }
}

#[cfg(test)]
mod tests {
    use super::fill;

    #[test]
    fn text_is_cut_at_a_whole_character_and_stays_terminated() {
        let mut buffer = [0u16; 4];
        fill(&mut buffer, "ab😀");
        assert_eq!(buffer, [u16::from(b'a'), u16::from(b'b'), 0, 0]);
        let mut buffer = [0u16; 4];
        fill(&mut buffer, "abc");
        assert_eq!(buffer[3], 0);
        assert_eq!(String::from_utf16(&buffer[..3]).unwrap(), "abc");
    }
}
