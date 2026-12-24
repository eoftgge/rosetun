use std::ffi::c_void;
use std::io;
use std::ptr::{null_mut, slice_from_raw_parts_mut};

use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateDIBSection, DIB_RGB_COLORS, DeleteObject, HBITMAP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetSubMenu, HMENU, MENUITEMINFOW, MIIM_BITMAP, SetMenuItemInfoW,
};

/// A picture beside a menu item's text. The menu keeps only its handle, so it has to
/// live as long as the item shows it; after that the item has no picture.
#[derive(Debug)]
pub struct MenuImage(HBITMAP);

impl MenuImage {
    /// `rgba` holds `width * height` pixels, four bytes each, not premultiplied.
    pub fn from_rgba(rgba: &[u8], width: u32, height: u32) -> io::Result<Self> {
        let wrong_size = || io::Error::new(io::ErrorKind::InvalidInput, "wrong menu image size");
        let bytes = usize::try_from(u64::from(width) * u64::from(height) * 4)
            .ok()
            .filter(|&bytes| bytes > 0 && bytes == rgba.len())
            .ok_or_else(wrong_size)?;
        let (columns, rows) = i32::try_from(width)
            .ok()
            .zip(i32::try_from(height).ok())
            .ok_or_else(wrong_size)?;
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: columns,
                // Negative: the first row is the top one.
                biHeight: -rows,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut c_void = null_mut();
        // SAFETY: `info` describes an uncompressed 32-bit image and is only read; without a
        // file mapping Windows allocates the pixels itself and writes their address to `bits`.
        let bitmap = unsafe {
            CreateDIBSection(
                null_mut(),
                &raw const info,
                DIB_RGB_COLORS,
                &raw mut bits,
                null_mut(),
                0,
            )
        };
        if bitmap.is_null() || bits.is_null() {
            return Err(io::Error::other("could not create a menu image"));
        }
        let image = Self(bitmap);
        // SAFETY: the bitmap was just made with 32 bits a pixel, so its rows have no padding
        // and `bits` points at `bytes` writable bytes, which nothing else uses yet.
        let pixels = unsafe { &mut *slice_from_raw_parts_mut(bits.cast::<u8>(), bytes) };
        for (to, from) in pixels
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(rgba.as_chunks::<4>().0)
        {
            let [red, green, blue, alpha] = *from;
            let premultiplied =
                |value: u8| ((u16::from(value) * u16::from(alpha) + 127) / 255) as u8;
            *to = [
                premultiplied(blue),
                premultiplied(green),
                premultiplied(red),
                alpha,
            ];
        }
        Ok(image)
    }
}

impl Drop for MenuImage {
    fn drop(&mut self) {
        // SAFETY: this value owns the bitmap, and it was never selected into a device context.
        unsafe { DeleteObject(self.0) };
    }
}

/// Shows `image` beside the item at `place` of `menu` (an `HMENU`), or nothing.
pub fn set_menu_item_image(menu: isize, place: u32, image: Option<&MenuImage>) -> io::Result<()> {
    let info = MENUITEMINFOW {
        cbSize: size_of::<MENUITEMINFOW>() as u32,
        fMask: MIIM_BITMAP,
        hbmpItem: image.map_or(null_mut(), |image| image.0),
        ..Default::default()
    };
    // SAFETY: `info` is sized for this ABI and only read. Windows checks the menu handle and
    // the place, and fails without effect when they name no item.
    if unsafe { SetMenuItemInfoW(menu as HMENU, place, 1, &raw const info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The menu that the item at `place` of `menu` opens.
pub fn submenu_at(menu: isize, place: u32) -> Option<isize> {
    let place = i32::try_from(place).ok()?;
    // SAFETY: Windows checks the handle and the place and returns null for a wrong one.
    let submenu = unsafe { GetSubMenu(menu as HMENU, place) };
    (!submenu.is_null()).then_some(submenu as isize)
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Graphics::Gdi::{BITMAP, GetObjectW};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, GetMenuItemInfoW, MF_POPUP, MF_STRING,
    };

    use super::*;

    /// The picture of a menu item, as Windows holds it.
    fn shown(menu: isize, place: u32) -> HBITMAP {
        let mut info = MENUITEMINFOW {
            cbSize: size_of::<MENUITEMINFOW>() as u32,
            fMask: MIIM_BITMAP,
            ..Default::default()
        };
        // SAFETY: `info` is sized for this ABI and writable.
        assert_ne!(
            unsafe { GetMenuItemInfoW(menu as HMENU, place, 1, &raw mut info) },
            0
        );
        info.hbmpItem
    }

    #[test]
    fn pixels_are_stored_top_down_as_premultiplied_bgra() {
        let image = MenuImage::from_rgba(&[200, 100, 50, 255, 255, 0, 255, 51], 1, 2).unwrap();
        let mut bitmap = BITMAP::default();
        // SAFETY: `bitmap` has the size passed; the pixels live as long as `image`.
        let pixels = unsafe {
            GetObjectW(
                image.0,
                size_of::<BITMAP>() as i32,
                (&raw mut bitmap).cast(),
            );
            std::slice::from_raw_parts(bitmap.bmBits.cast::<u8>(), 8)
        };
        assert_eq!((bitmap.bmWidth, bitmap.bmHeight), (1, 2));
        assert_eq!(pixels, [50, 100, 200, 255, 51, 0, 51, 51]);
    }

    #[test]
    fn a_wrong_size_is_refused() {
        assert!(MenuImage::from_rgba(&[0; 8], 1, 1).is_err());
        assert!(MenuImage::from_rgba(&[], 0, 0).is_err());
    }

    #[test]
    fn an_item_and_a_nested_item_take_and_drop_an_image() {
        let text = [u16::from(b'a'), 0];
        // SAFETY: plain menu calls with NUL-terminated text; the parent owns the submenu.
        let menu = unsafe {
            let menu = CreatePopupMenu();
            let submenu = CreatePopupMenu();
            AppendMenuW(submenu, MF_STRING, 1, text.as_ptr());
            AppendMenuW(menu, MF_STRING, 2, text.as_ptr());
            AppendMenuW(menu, MF_POPUP, submenu as usize, text.as_ptr());
            menu as isize
        };
        let image = MenuImage::from_rgba(&[255; 4], 1, 1).unwrap();
        let submenu = submenu_at(menu, 1).unwrap();
        assert!(submenu_at(menu, 0).is_none(), "a plain item opens nothing");
        for menu in [menu, submenu] {
            set_menu_item_image(menu, 0, Some(&image)).unwrap();
            assert_eq!(shown(menu, 0), image.0);
            set_menu_item_image(menu, 0, None).unwrap();
            assert!(shown(menu, 0).is_null());
        }
        assert!(set_menu_item_image(menu, 9, Some(&image)).is_err());
        // SAFETY: the menu was made above and is not shown.
        unsafe { DestroyMenu(menu as HMENU) };
    }
}
