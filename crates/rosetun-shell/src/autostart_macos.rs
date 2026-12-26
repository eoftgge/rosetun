use std::io;
use std::path::Path;
use std::ptr;

use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2::{msg_send, sel};

use crate::AutostartState;

#[link(name = "ServiceManagement", kind = "framework")]
unsafe extern "C" {}

const NOT_REGISTERED: isize = 0;
const ENABLED: isize = 1;
const REQUIRES_APPROVAL: isize = 2;
const NOT_FOUND: isize = 3;

fn app_class() -> io::Result<&'static AnyClass> {
    AnyClass::get(c"SMAppService")
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "SMAppService is unavailable"))
}

fn login_item_class() -> io::Result<&'static AnyClass> {
    let class = app_class()?;
    if class.class_method(sel!(mainAppService)).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the macOS main app login item is unavailable",
        ));
    }
    Ok(class)
}

fn login_item() -> io::Result<Retained<AnyObject>> {
    let class = login_item_class()?;
    // SAFETY: The class implements +mainAppService, which returns an autoreleased SMAppService.
    // objc2 retains the result.
    let service: Option<Retained<AnyObject>> = unsafe { msg_send![class, mainAppService] };
    service.ok_or_else(|| io::Error::other("could not obtain the macOS login item"))
}

fn status(service: &AnyObject) -> isize {
    // SAFETY: The receiver is an SMAppService and status returns an NSInteger enum.
    unsafe { msg_send![service, status] }
}

fn check_app(exe: &Path) -> io::Result<()> {
    let contents = exe.parent().and_then(Path::parent);
    if contents.is_some_and(|contents| {
        contents.file_name().is_some_and(|name| name == "Contents")
            && contents.join("Info.plist").is_file()
    }) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "login items require the macOS app bundle",
        ))
    }
}

/// The login item belongs to the app, not to a path, so another copy is never told apart.
pub fn autostart_state(exe: &Path) -> io::Result<AutostartState> {
    check_app(exe)?;
    autoreleasepool(|_| {
        let service = login_item()?;
        match status(&service) {
            ENABLED => Ok(AutostartState::On),
            NOT_REGISTERED | REQUIRES_APPROVAL | NOT_FOUND => Ok(AutostartState::Off),
            _ => Err(io::Error::other("unknown macOS login item status")),
        }
    })
}

pub fn enable_autostart(exe: &Path) -> io::Result<()> {
    check_app(exe)?;
    change_registration(true)
}

pub fn disable_autostart() -> io::Result<()> {
    change_registration(false)
}

fn change_registration(enabled: bool) -> io::Result<()> {
    autoreleasepool(|_| {
        let service = login_item()?;
        match (enabled, status(&service)) {
            (true, ENABLED) | (false, NOT_REGISTERED | NOT_FOUND) => return Ok(()),
            (true, REQUIRES_APPROVAL) => return open_login_items(),
            _ => {}
        }
        let mut error: *mut AnyObject = ptr::null_mut();
        // SAFETY: Both methods return BOOL and accept an NSError ** out parameter. The
        // autorelease pool keeps any returned NSError alive until it is read below.
        let changed: Bool = unsafe {
            if enabled {
                msg_send![&*service, registerAndReturnError: &raw mut error]
            } else {
                msg_send![&*service, unregisterAndReturnError: &raw mut error]
            }
        };
        if enabled && status(&service) == REQUIRES_APPROVAL {
            return open_login_items();
        }
        if changed.as_bool() {
            return Ok(());
        }
        // SAFETY: A non-null out value is an NSError in this pool; code returns NSInteger.
        let code: Option<isize> = unsafe { error.as_ref().map(|error| msg_send![error, code]) };
        let message = code.map_or_else(
            || "could not change the macOS login item".to_owned(),
            |code| format!("could not change the macOS login item (error {code})"),
        );
        Err(io::Error::other(message))
    })
}

fn open_login_items() -> io::Result<()> {
    let class = app_class()?;
    // SAFETY: This SMAppService class method takes no arguments and returns void.
    let () = unsafe { msg_send![class, openSystemSettingsLoginItems] };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::login_item_class;

    #[test]
    fn macos_exports_the_login_item_constructor_for_the_main_app() {
        assert!(login_item_class().is_ok());
    }
}
