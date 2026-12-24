#[cfg(windows)]
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use crate::repaint::Repaint;
use rosetun_config::Selection;
#[cfg(windows)]
use rosetun_shell::MenuImage;
#[cfg(windows)]
use tray_icon::menu::ContextMenu;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIconBuilder};
#[cfg(windows)]
use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};

use super::{IconSlot, TrayView};
use crate::app::ShellEvent;
#[cfg(windows)]
use crate::i18n;
#[cfg(windows)]
use crate::notices::Notice;
use crate::rose_icon::{self, RoseIcon, TrayState};
#[cfg(windows)]
use crate::widgets;
use crate::{constants, theme};

const STATUS_ID: &str = "rosetun.tray.status";
const WINDOW_ID: &str = "rosetun.tray.window";
const PRIMARY_ID: &str = "rosetun.tray.primary";
const RECONNECT_ID: &str = "rosetun.tray.reconnect";
/// The reconnect item's place in the menu: right after the primary item.
const RECONNECT_PLACE: usize = 3;
#[cfg(windows)]
const STATUS_PLACE: u32 = 0;
#[cfg(windows)]
const PRIMARY_PLACE: u32 = 2;
/// The servers item's place while the reconnect item is not in the menu.
#[cfg(windows)]
const SERVERS_PLACE: u32 = 3;
const SERVERS_ID: &str = "rosetun.tray.servers";
/// Followed by the server's place in `Tray::choices`.
const SERVER_ID_PREFIX: &str = "rosetun.tray.server.";
const ALL_SERVERS_ID: &str = "rosetun.tray.all-servers";
const UPDATE_ID: &str = "rosetun.tray.update";
/// The `uID` the icon was added with. tray-icon hides it: its `COUNTER` (0.26)
/// starts at 1, `TrayIconBuilder::new` takes the first number for its own string
/// id and the icon gets the next, and Rosetun makes one icon. Were it wrong, a
/// notice fails with a warning only. Windows keys "always show" on this number,
/// so building the icon in a way that changes it would lose the user's choice.
#[cfg(windows)]
const TRAY_ICON_ID: u32 = 2;
const QUIT_ID: &str = "rosetun.tray.quit";

#[cfg(any(windows, test))]
fn icon_size(metric: i32) -> u32 {
    if metric <= 0 {
        return 32;
    }
    metric.clamp(16, 64) as u32
}

/// The taskbar's own icon size: Windows scales any other size with a plain
/// filter, which blurs the petals.
#[cfg(windows)]
fn desktop_icon_size() -> u32 {
    icon_size(rosetun_shell::taskbar_small_icon_size())
}

#[cfg(target_os = "macos")]
fn desktop_icon_size() -> u32 {
    36
}

fn rose(state: TrayState, size: u32) -> Result<Icon, tray_icon::BadIcon> {
    Icon::from_rgba(
        rose_icon::rose_icon_rgba(size, RoseIcon::Tray(state), theme::palette()),
        size,
        size,
    )
}

/// Flags beside the menu items that name a server. The menu holds only handles, so every flag
/// drawn so far stays here.
#[cfg(windows)]
#[derive(Default)]
struct MenuFlags {
    /// The flags' width in the menu now; the taskbar's scale sets it.
    width: u32,
    /// By country code and width; `None` when the flag could not be drawn.
    images: HashMap<(String, u32), Option<MenuImage>>,
}

#[cfg(windows)]
impl MenuFlags {
    /// Wider than the taskbar's square icon, so the 4:3 flag is about as tall as the text.
    fn width_for(icon_size: u32) -> u32 {
        icon_size * 5 / 4
    }

    fn show(&mut self, menu: &Menu, view: &TrayView, width: u32) -> std::io::Result<()> {
        self.width = width;
        self.draw_missing(view);
        let image = |flag: &Option<String>| {
            let flag = flag.as_ref()?;
            self.images.get(&(flag.clone(), width))?.as_ref()
        };
        let menu = menu.hpopupmenu();
        rosetun_shell::set_menu_item_image(menu, STATUS_PLACE, image(&view.status_flag))?;
        rosetun_shell::set_menu_item_image(menu, PRIMARY_PLACE, image(&view.primary_flag))?;
        // `Submenu::hpopupmenu` is another menu, for showing the servers on their own.
        let place = SERVERS_PLACE + u32::from(view.reconnect_label.is_some());
        let servers = rosetun_shell::submenu_at(menu, place)
            .ok_or_else(|| std::io::Error::other("the servers menu is not in its place"))?;
        for (place, server) in (0..).zip(&view.servers) {
            rosetun_shell::set_menu_item_image(servers, place, image(&server.flag))?;
        }
        Ok(())
    }

    fn draw_missing(&mut self, view: &TrayView) {
        let mut missing: Vec<&str> = [&view.status_flag, &view.primary_flag]
            .into_iter()
            .chain(view.servers.iter().map(|server| &server.flag))
            .flatten()
            .filter(|code| !self.images.contains_key(&((*code).clone(), self.width)))
            .map(String::as_str)
            .collect();
        missing.sort_unstable();
        missing.dedup();
        if missing.is_empty() {
            return;
        }
        for (code, flag) in missing
            .iter()
            .zip(widgets::flag_images(&missing, self.width))
        {
            let image = flag.and_then(|flag| {
                MenuImage::from_rgba(flag.as_raw(), flag.width(), flag.height())
                    .inspect_err(|error| tracing::warn!(%error, "could not draw a menu flag"))
                    .ok()
            });
            self.images.insert(((*code).to_owned(), self.width), image);
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum TrayError {
    #[error(transparent)]
    Icon(#[from] tray_icon::Error),
    #[error(transparent)]
    BadIcon(#[from] tray_icon::BadIcon),
    #[error(transparent)]
    Menu(#[from] tray_icon::menu::Error),
}

pub(crate) struct Tray {
    icon: tray_icon::TrayIcon,
    status: MenuItem,
    primary: MenuItem,
    /// In the menu only while `TrayView::reconnect_label` is set.
    reconnect: MenuItem,
    window: MenuItem,
    /// Read by the menu handler, so the window item does what its text said.
    window_shown: Arc<AtomicBool>,
    servers: Submenu,
    /// The servers listed in `servers`, by place; read by the menu handler.
    choices: Arc<Mutex<Vec<Selection>>>,
    /// Windows flips a check item's mark on a click, so the list is rebuilt
    /// after one even when the choice did not change.
    server_clicked: Arc<AtomicBool>,
    menu: Menu,
    /// In the menu only while `TrayView::update_label` is set.
    update: MenuItem,
    quit: MenuItem,
    shown: Option<TrayView>,
    slot: IconSlot<Icon>,
    #[cfg(windows)]
    flags: MenuFlags,
}

impl Tray {
    pub(crate) fn new(events: Sender<ShellEvent>, repaint: Repaint) -> Result<Self, TrayError> {
        let status = MenuItem::with_id(STATUS_ID, constants::TITLE, false, None);
        let window = MenuItem::with_id(WINDOW_ID, tr!("tray-open"), true, None);
        let primary = MenuItem::with_id(PRIMARY_ID, tr!("connect"), false, None);
        let reconnect = MenuItem::with_id(RECONNECT_ID, tr!("reconnect"), false, None);
        let servers = Submenu::with_id(SERVERS_ID, tr!("tray-servers"), true);
        let update = MenuItem::with_id(UPDATE_ID, "", true, None);
        let quit = MenuItem::with_id(QUIT_ID, tr!("tray-quit"), true, None);
        // The connection under its state, the window and the app at the bottom;
        // the reconnect item goes in after primary (`RECONNECT_PLACE`), the update item before
        // quit.
        let menu = Menu::with_items(&[
            &status,
            &PredefinedMenuItem::separator(),
            &primary,
            &servers,
            &PredefinedMenuItem::separator(),
            &window,
            &quit,
        ])?;
        let now = Instant::now();
        let mut slot = IconSlot::new(desktop_icon_size(), now);
        let initial_icon = slot
            .update(TrayState::Disconnected, now, || 32, rose)?
            .expect("a new slot shows nothing yet");
        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu.clone()))
            .with_menu_on_left_click(cfg!(target_os = "macos"))
            .with_tooltip(constants::TITLE)
            .with_icon(initial_icon)
            .build()?;

        #[cfg(windows)]
        let click_events = events.clone();
        #[cfg(windows)]
        let click_repaint = repaint.clone();
        #[cfg(windows)]
        TrayIconEvent::set_event_handler(Some(move |event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                let _ = click_events.send(ShellEvent::Show);
                click_repaint.request();
            }
        }));
        let window_shown = Arc::new(AtomicBool::new(false));
        let menu_window_shown = Arc::clone(&window_shown);
        let choices = Arc::new(Mutex::new(Vec::new()));
        let menu_choices = Arc::clone(&choices);
        let server_clicked = Arc::new(AtomicBool::new(false));
        let menu_server_clicked = Arc::clone(&server_clicked);
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let shell_event = match event.id.as_ref() {
                WINDOW_ID if menu_window_shown.load(Ordering::Relaxed) => Some(ShellEvent::Hide),
                WINDOW_ID => Some(ShellEvent::Show),
                PRIMARY_ID => Some(ShellEvent::Primary),
                RECONNECT_ID => Some(ShellEvent::Reconnect),
                ALL_SERVERS_ID => Some(ShellEvent::ShowServers),
                UPDATE_ID => Some(ShellEvent::OpenUpdate),
                QUIT_ID => Some(ShellEvent::Quit),
                id => id
                    .strip_prefix(SERVER_ID_PREFIX)
                    .and_then(|place| place.parse::<usize>().ok())
                    .and_then(|place| {
                        menu_server_clicked.store(true, Ordering::Relaxed);
                        menu_choices
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get(place)
                            .cloned()
                    })
                    .map(ShellEvent::SelectServer),
            };
            if let Some(shell_event) = shell_event {
                let _ = events.send(shell_event);
                repaint.request();
            }
        }));
        Ok(Self {
            icon,
            status,
            primary,
            reconnect,
            window,
            window_shown,
            servers,
            choices,
            server_clicked,
            menu,
            update,
            quit,
            shown: None,
            slot,
            #[cfg(windows)]
            flags: MenuFlags::default(),
        })
    }

    /// The accent preset changed: the shown icon is drawn again on the next `sync`.
    pub(crate) fn forget_icons(&mut self) {
        self.slot.forget();
    }

    pub(crate) fn sync(&mut self, view: &TrayView) {
        match self
            .slot
            .update(view.icon, Instant::now(), desktop_icon_size, rose)
        {
            Ok(Some(icon)) => {
                if let Err(error) = self.icon.set_icon(Some(icon)) {
                    tracing::warn!(%error, "could not update tray icon");
                }
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "could not create tray icon"),
        }
        let server_clicked = self.server_clicked.swap(false, Ordering::Relaxed);
        #[cfg(windows)]
        let flags_resized = self.flags.width != MenuFlags::width_for(self.slot.size);
        #[cfg(not(windows))]
        let flags_resized = false;
        if self.shown.as_ref() == Some(view) && !server_clicked && !flags_resized {
            return;
        }
        let servers_changed = self.shown.as_ref().is_none_or(|shown| {
            shown.servers != view.servers || shown.all_servers_label != view.all_servers_label
        });
        if (server_clicked || servers_changed)
            && let Err(error) = self.fill_servers(view)
        {
            tracing::warn!(%error, "could not update tray servers");
        }
        if self
            .shown
            .as_ref()
            .is_none_or(|shown| shown.servers_label != view.servers_label)
        {
            self.servers.set_text(view.servers_label.as_str());
        }
        if self
            .shown
            .as_ref()
            .is_none_or(|shown| shown.tooltip != view.tooltip)
            && let Err(error) = self.icon.set_tooltip(Some(&view.tooltip))
        {
            tracing::warn!(%error, "could not update tray tooltip");
        }
        if self
            .shown
            .as_ref()
            .is_none_or(|shown| shown.primary_label != view.primary_label)
        {
            self.primary.set_text(view.primary_label.as_str());
        }
        if self
            .shown
            .as_ref()
            .is_none_or(|shown| shown.primary_enabled != view.primary_enabled)
        {
            self.primary.set_enabled(view.primary_enabled);
        }
        let shown_reconnect = self
            .shown
            .as_ref()
            .and_then(|shown| shown.reconnect_label.as_deref());
        if shown_reconnect != view.reconnect_label.as_deref()
            && let Err(error) = self.show_reconnect(shown_reconnect.is_some(), view)
        {
            tracing::warn!(%error, "could not update the tray reconnect item");
        }
        if self
            .shown
            .as_ref()
            .is_none_or(|shown| shown.reconnect_enabled != view.reconnect_enabled)
        {
            self.reconnect.set_enabled(view.reconnect_enabled);
        }
        if self
            .shown
            .as_ref()
            .is_none_or(|shown| shown.status_label != view.status_label)
        {
            self.status.set_text(view.status_label.as_str());
        }
        self.window_shown
            .store(view.window_shown, Ordering::Relaxed);
        if self
            .shown
            .as_ref()
            .is_none_or(|shown| shown.window_label != view.window_label)
        {
            self.window.set_text(view.window_label.as_str());
        }
        let shown_update = self
            .shown
            .as_ref()
            .and_then(|shown| shown.update_label.as_deref());
        if shown_update != view.update_label.as_deref()
            && let Err(error) = self.show_update(shown_update.is_some(), view)
        {
            tracing::warn!(%error, "could not update the tray update item");
        }
        if self
            .shown
            .as_ref()
            .is_none_or(|shown| shown.quit_label != view.quit_label)
        {
            self.quit.set_text(view.quit_label.as_str());
        }
        // Last: the items above have to be in their places.
        #[cfg(windows)]
        {
            let width = MenuFlags::width_for(self.slot.size);
            if let Err(error) = self.flags.show(&self.menu, view, width) {
                tracing::warn!(%error, "could not show flags in the tray menu");
            }
        }
        self.shown = Some(view.clone());
    }

    #[cfg(windows)]
    pub(crate) fn notify(&self, notice: Notice) {
        if let Err(error) = rosetun_shell::tray_notice(
            self.icon.window_handle(),
            TRAY_ICON_ID,
            constants::TITLE,
            &notice.text(),
        ) {
            tracing::warn!(%error, ?notice, "could not show tray notification");
        }
    }

    #[cfg(windows)]
    pub(crate) fn notify_update(&self, version: &str) {
        if let Err(error) = rosetun_shell::tray_notice(
            self.icon.window_handle(),
            TRAY_ICON_ID,
            &i18n::update_offer(version),
            &tr!("notice-update-body"),
        ) {
            tracing::warn!(%error, "could not show the update notification");
        }
    }

    fn show_reconnect(&self, in_menu: bool, view: &TrayView) -> Result<(), tray_icon::menu::Error> {
        match (&view.reconnect_label, in_menu) {
            (Some(label), in_menu) => {
                self.reconnect.set_text(label.as_str());
                if !in_menu {
                    self.menu.insert(&self.reconnect, RECONNECT_PLACE)?;
                }
            }
            (None, true) => self.menu.remove(&self.reconnect)?,
            (None, false) => {}
        }
        Ok(())
    }

    fn show_update(&self, in_menu: bool, view: &TrayView) -> Result<(), tray_icon::menu::Error> {
        match (&view.update_label, in_menu) {
            (Some(label), in_menu) => {
                self.update.set_text(label.as_str());
                if !in_menu {
                    // Right before quit, wherever the reconnect item left that.
                    let place = self.menu.items().len().saturating_sub(1);
                    self.menu.insert(&self.update, place)?;
                }
            }
            (None, true) => self.menu.remove(&self.update)?,
            (None, false) => {}
        }
        Ok(())
    }

    fn fill_servers(&self, view: &TrayView) -> Result<(), tray_icon::menu::Error> {
        while self.servers.remove_at(0).is_some() {}
        *self.choices.lock().unwrap_or_else(PoisonError::into_inner) = view
            .servers
            .iter()
            .map(|server| server.selection.clone())
            .collect();
        for (place, server) in view.servers.iter().enumerate() {
            self.servers.append(&CheckMenuItem::with_id(
                format!("{SERVER_ID_PREFIX}{place}"),
                server.label.as_str(),
                true,
                server.current,
                None,
            ))?;
        }
        if !view.servers.is_empty() {
            self.servers.append(&PredefinedMenuItem::separator())?;
        }
        self.servers.append(&MenuItem::with_id(
            ALL_SERVERS_ID,
            view.all_servers_label.as_str(),
            true,
            None,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{icon_size, rose};
    use crate::rose_icon::TrayState;

    #[test]
    fn icon_size_stays_within_16_to_64() {
        for (metric, size) in [(16, 16), (20, 20), (24, 24), (8, 16), (200, 64)] {
            assert_eq!(icon_size(metric), size, "{metric}");
        }
        assert_eq!(icon_size(0), 32, "a failed lookup");
        assert_eq!(icon_size(-1), 32);
    }

    #[cfg(windows)]
    #[test]
    fn flags_find_their_items_with_and_without_the_reconnect_item() {
        use tray_icon::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};

        use super::{MenuFlags, RECONNECT_PLACE};
        use crate::state::State;
        use crate::tray::{TrayServer, tray_view};

        let item = || MenuItem::new("item", true, None);
        let servers = Submenu::new("servers", true);
        let menu = Menu::with_items(&[
            &item(),
            &PredefinedMenuItem::separator(),
            &item(),
            &servers,
            &item(),
        ])
        .unwrap();
        let mut view = tray_view(&State::default(), true);
        view.status_flag = Some("JP".to_owned());
        view.primary_flag = Some("DE".to_owned());
        let selection = rosetun_config::Selection {
            subscription: rosetun_config::SubscriptionId::new("provider"),
            node: rosetun_config::NodeId::new("server"),
        };
        for flag in [Some("NL".to_owned()), None] {
            servers
                .append(&CheckMenuItem::new("server", true, true, None))
                .unwrap();
            view.servers.push(TrayServer {
                selection: selection.clone(),
                label: "server".to_owned(),
                flag,
                current: true,
            });
        }
        let mut flags = MenuFlags::default();
        flags.show(&menu, &view, 20).unwrap();
        assert_eq!(flags.images.len(), 3);
        assert!(flags.images.values().all(Option::is_some));

        menu.insert(&item(), RECONNECT_PLACE).unwrap();
        assert!(flags.show(&menu, &view, 20).is_err(), "the servers moved");
        view.reconnect_label = Some("Reconnect".to_owned());
        flags.show(&menu, &view, 25).unwrap();
        assert_eq!(flags.images.len(), 6, "drawn again for the new size");
    }

    #[test]
    fn rose_is_drawn_at_the_requested_size() {
        for size in [16, 20, 24] {
            assert!(rose(TrayState::Connected, size).is_ok(), "{size} px");
        }
    }
}
