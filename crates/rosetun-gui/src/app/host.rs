//! The application outlives its windows. Linux closes immediately because Wayland
//! cannot hide a window. Windows keeps a hidden window briefly for quick restores.

use std::cell::RefCell;
use std::rc::Rc;
#[cfg(target_os = "linux")]
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use eframe::egui;
#[cfg(target_os = "linux")]
use rosetun_shell::{Activation, InstanceMessage};

use super::App;
#[cfg(target_os = "linux")]
use super::{Leave, ShellEvent};
use crate::repaint::Repaint;
#[cfg(target_os = "linux")]
use crate::state::OpenedLink;
use crate::{display, renderer};
#[cfg(target_os = "linux")]
use crate::{relaunch, tray};

#[cfg(windows)]
const RELEASE_DELAY: Duration = Duration::from_secs(15);
// The graphics driver releases allocations for several seconds after teardown.
#[cfg(windows)]
const HEAP_IDLE_DELAY: Duration = Duration::from_secs(8);

#[cfg(target_os = "linux")]
/// How long a start from autostart waits for the panel before it shows the
/// window after all: at sign-in the panel can come up after this program.
const HOST_WAIT: Duration = Duration::from_secs(10);
/// Without a window nothing is drawn; this only bounds a missed wake.
const IDLE_WAKE: Duration = Duration::from_secs(30);
const DEADLINE_WAKE: Duration = Duration::from_millis(100);

#[cfg(target_os = "linux")]
/// The window to bring back: its size in logical pixels, whether it was maximized and,
/// on X11 only, where it was (Wayland leaves the place to the compositor). `scale` is the
/// pixels per point it was seen at, to tell later which monitor the place is on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct WindowShape {
    pub(crate) size: Option<egui::Vec2>,
    pub(crate) maximized: bool,
    pub(crate) position: Option<egui::Pos2>,
    pub(crate) scale: f32,
}

pub(super) struct WindowLife {
    pub(super) repaint: Repaint,
    pub(super) has_window: bool,
    #[cfg(windows)]
    release_at: Option<Instant>,
    #[cfg(windows)]
    optimize_at: Option<Instant>,
    /// The window's next close request is ours, not the user's.
    leaving: bool,
    /// Open a new window once this one is gone.
    reopen: bool,
    /// Without a window: open one.
    wanted: bool,
    /// The program ends with the window.
    exit: bool,
    #[cfg(target_os = "linux")]
    shape: WindowShape,
    #[cfg(target_os = "linux")]
    host_wait_until: Option<Instant>,
    /// Waiting for a window that can open it.
    pending_web_link: Option<String>,
    #[cfg(target_os = "linux")]
    logged_no_tray: bool,
}

impl WindowLife {
    pub(super) fn new(repaint: Repaint) -> Self {
        Self {
            repaint,
            has_window: false,
            #[cfg(windows)]
            release_at: None,
            #[cfg(windows)]
            optimize_at: None,
            leaving: false,
            reopen: false,
            wanted: false,
            exit: false,
            #[cfg(target_os = "linux")]
            shape: WindowShape {
                size: None,
                maximized: false,
                position: None,
                scale: 1.0,
            },
            #[cfg(target_os = "linux")]
            host_wait_until: None,
            pending_web_link: None,
            #[cfg(target_os = "linux")]
            logged_no_tray: false,
        }
    }

    #[cfg(windows)]
    pub(super) fn schedule_release(&mut self, ctx: &egui::Context, now: Instant) {
        if self.has_window && !self.leaving {
            let deadline = self.release_at.get_or_insert(now + RELEASE_DELAY);
            ctx.request_repaint_after(deadline.saturating_duration_since(now));
        }
    }

    #[cfg(windows)]
    pub(super) fn begin_exit(&mut self) {
        self.exit = true;
        self.release_at = None;
        self.leaving = self.has_window;
    }

    #[cfg(windows)]
    pub(super) fn release_due(&mut self, ctx: &egui::Context, now: Instant) -> bool {
        let Some(deadline) = self.release_at else {
            return false;
        };
        if now < deadline {
            ctx.request_repaint_after(deadline - now);
            return false;
        }
        self.release_at = None;
        self.leaving = true;
        true
    }

    #[cfg(windows)]
    fn take_heap_optimization(&mut self, now: Instant) -> bool {
        self.optimize_at.take_if(|due| *due <= now).is_some()
    }

    pub(super) fn request_show(&mut self) -> bool {
        #[cfg(windows)]
        {
            self.release_at = None;
            self.optimize_at = None;
        }
        if self.leaving {
            self.reopen = true;
        } else if !self.has_window {
            self.wanted = true;
        } else {
            return false;
        }
        true
    }

    /// The close request is one this program asked for.
    pub(super) fn leaving(&self) -> bool {
        self.leaving
    }
}

#[cfg(target_os = "linux")]
/// What to do when the window should come to the front. A focused window is
/// there already; only Wayland needs a new window for it.
fn raise_needs_new_window(wayland: bool, focused: bool) -> bool {
    wayland && !focused
}

pub(crate) fn run(app: App) -> eframe::Result {
    let home = Rc::new(RefCell::new(Some(app)));
    loop {
        let viewport = {
            let mut slot = home.borrow_mut();
            let Some(app) = slot.as_mut() else {
                return Ok(());
            };
            if app.window_hidden && !app.run_windowless() {
                return Ok(());
            }
            #[cfg(target_os = "linux")]
            {
                crate::window_viewport(app.life.shape)
            }
            #[cfg(windows)]
            {
                crate::base_viewport()
            }
        };
        let creator_home = Rc::clone(&home);
        renderer::run(
            viewport,
            Box::new(move |cc| {
                let mut app = creator_home
                    .borrow_mut()
                    .take()
                    .expect("the app is home between windows");
                app.attach(cc);
                Ok(Box::new(Hosted {
                    app: Some(app),
                    home: creator_home,
                }))
            }),
        )?;
        let mut slot = home.borrow_mut();
        let Some(app) = slot.as_mut() else {
            return Ok(());
        };
        app.window_closed();
        if app.life.exit {
            return Ok(());
        }
    }
}

/// Lends the `App` to one window and takes it back when eframe ends.
struct Hosted {
    app: Option<App>,
    home: Rc<RefCell<Option<App>>>,
}

impl eframe::App for Hosted {
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        self.app
            .as_ref()
            .map_or([0.0; 4], |app| eframe::App::clear_color(app, visuals))
    }

    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if let Some(app) = &mut self.app {
            #[cfg(target_os = "linux")]
            app.observe_shape(ctx);
            eframe::App::logic(app, ctx, frame);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        if let Some(app) = &mut self.app {
            eframe::App::ui(app, ui, frame);
        }
    }

    fn on_exit(&mut self) {
        *self.home.borrow_mut() = self.app.take();
    }
}

#[cfg(target_os = "linux")]
impl App {
    /// Serves later runs of the GUI and puts up the tray. `open_link` is what
    /// this run was started for.
    pub(crate) fn with_shell(
        mut self,
        activation: Option<Activation>,
        open_link: Option<String>,
        start_hidden: bool,
    ) -> Self {
        let (sender, events) = mpsc::channel();
        self.shell_events = Some(events);
        self.tray = Some(tray::Tray::new(sender.clone(), self.life.repaint.clone()));
        self.window_hidden = start_hidden;
        self.life.host_wait_until = start_hidden.then(|| Instant::now() + HOST_WAIT);
        if let Some(link) = open_link {
            let _ = sender.send(ShellEvent::OpenLink(OpenedLink(link)));
            let _ = sender.send(ShellEvent::Show);
        }
        if let Some(activation) = activation {
            serve_later_runs(activation, sender, self.life.repaint.clone());
        }
        self
    }

    pub(crate) fn after_relaunch(mut self, relaunched: bool) -> Self {
        if relaunched {
            self.state.start_relaunched();
        }
        self
    }

    /// The service answered or an in-app package upgrade finished: if the
    /// installed program was replaced by now, the new one takes over.
    pub(super) fn relaunch_if_replaced(&mut self) {
        let trigger = self.state.take_helper_answered() || self.state.take_update_installed();
        if trigger && relaunch::binary_replaced() {
            let error = relaunch::exec(!self.life.has_window);
            tracing::warn!(%error, "could not start the upgraded GUI");
        }
    }
}

impl App {
    /// A new window: eframe made a new context, so everything kept in the
    /// old one is set again.
    fn attach(&mut self, cc: &eframe::CreationContext<'_>) {
        Self::prepare_context(&cc.egui_ctx);
        if let Some(percent) = self.applied_scale {
            cc.egui_ctx.set_zoom_factor(f32::from(percent) / 100.0);
        }
        self.life.repaint.attach(cc.egui_ctx.clone());
        self.life.has_window = true;
        self.window_hidden = false;
        self.window_minimized = false;
        #[cfg(windows)]
        self.attach_window(cc);
    }

    fn window_closed(&mut self) {
        #[cfg(windows)]
        {
            self.window = None;
            self.maximize_in = None;
            self.cloaked_frame = None;
            self.frame_stats = crate::frame_stats::FrameStats::default();
            self.life.release_at = None;
        }
        self.life.repaint.detach();
        self.life.has_window = false;
        if !std::mem::take(&mut self.life.leaving) {
            // The user closed it and nothing kept the program running.
            self.life.exit = true;
        }
        self.window_hidden = !std::mem::take(&mut self.life.reopen);
        #[cfg(windows)]
        if self.window_hidden && !self.life.exit {
            self.life.optimize_at = Some(Instant::now() + HEAP_IDLE_DELAY);
        }
    }

    /// Runs `tick` until a window is wanted (`true`) or the program ends.
    fn run_windowless(&mut self) -> bool {
        // Never painted: `tick` only asks it about a window it does not
        // have, and what it is told to do goes nowhere.
        let ctx = egui::Context::default();
        loop {
            self.tick(&ctx);
            if self.life.exit {
                return false;
            }
            if std::mem::take(&mut self.life.wanted) {
                self.window_hidden = false;
                return true;
            }
            #[cfg(target_os = "linux")]
            self.life.repaint.wait(self.windowless_wait());
            #[cfg(windows)]
            if !self.quitting
                && self.life.take_heap_optimization(Instant::now())
                && let Err(error) = rosetun_shell::TrayWake::optimize_heap()
            {
                tracing::debug!(%error, "could not optimize the process heap");
            }
            #[cfg(windows)]
            match self.life.repaint.wait(self.windowless_wait()) {
                Ok(true) => {}
                Ok(false) => return false,
                Err(error) => {
                    tracing::warn!(%error, "tray wait failed, reopening the window");
                    self.window_hidden = false;
                    return true;
                }
            }
        }
    }

    fn windowless_wait(&self) -> Duration {
        let waiting = self.quit_apply_deadline.is_some();
        #[cfg(target_os = "linux")]
        let waiting = waiting || self.life.host_wait_until.is_some();
        let deadline = waiting.then_some(DEADLINE_WAKE);
        [
            deadline,
            #[cfg(windows)]
            self.life
                .optimize_at
                .filter(|_| !self.quitting)
                .map(|due| due.saturating_duration_since(Instant::now())),
            self.state.next_wake(display::now_unix()),
            self.state.settings_busy_wake(),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(IDLE_WAKE)
    }
}

#[cfg(target_os = "linux")]
impl App {
    /// A start from autostart stays out of sight only if the tray can bring it back.
    pub(super) fn wait_for_host(&mut self, ctx: &egui::Context) {
        let Some(until) = self.life.host_wait_until else {
            return;
        };
        if self.tray.as_ref().is_some_and(tray::Tray::available) {
            self.life.host_wait_until = None;
        } else if Instant::now() >= until {
            self.life.host_wait_until = None;
            self.log_no_tray();
            self.show_window(ctx);
        }
    }

    pub(super) fn show_window(&mut self, ctx: &egui::Context) {
        self.life.host_wait_until = None;
        self.window_hidden = false;
        if self.life.request_show() {
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        let focused = ctx.input(|input| input.viewport().focused.unwrap_or(false));
        if raise_needs_new_window(std::env::var_os("WAYLAND_DISPLAY").is_some(), focused) {
            self.remember_shape(ctx);
            self.life.reopen = true;
            self.leave_window(ctx, Leave::Hide);
        }
    }

    /// The window is closed for good or until the tray brings it back.
    pub(super) fn leave_window(&mut self, ctx: &egui::Context, how: Leave) {
        if how == Leave::Close {
            self.life.exit = true;
        }
        if self.life.has_window {
            self.life.leaving = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            ctx.request_repaint();
        }
    }

    fn observe_shape(&mut self, ctx: &egui::Context) {
        self.life.shape = crate::window_shape::capture(
            self.life.shape,
            ctx,
            std::env::var_os("WAYLAND_DISPLAY").is_some(),
        );
    }

    pub(super) fn remember_shape(&mut self, ctx: &egui::Context) {
        if !self.life.has_window {
            return;
        }
        self.observe_shape(ctx);
        if let Some(file) = &self.window_file {
            crate::window_shape::save(file, &self.life.shape);
        }
    }

    /// The window of the last run is the first of this one.
    pub(crate) fn remembering_window(
        mut self,
        file: std::path::PathBuf,
        saved: Option<WindowShape>,
    ) -> Self {
        self.window_file = Some(file);
        if let Some(shape) = saved {
            self.life.shape = shape;
        }
        self
    }

    /// Whether closing the window leaves the program in the tray. Says once
    /// why it does not when the tray is what is missing.
    pub(super) fn hides_on_close(&mut self) -> bool {
        if self.quitting || !self.state.close_hides_window() {
            return false;
        }
        let available = self.tray.as_ref().is_some_and(tray::Tray::available);
        if !available {
            self.log_no_tray();
        }
        available
    }

    fn log_no_tray(&mut self) {
        if std::mem::replace(&mut self.life.logged_no_tray, true) {
            return;
        }
        let reason = self
            .tray
            .as_ref()
            .and_then(tray::Tray::absent_reason)
            .unwrap_or_else(|| "the tray has not answered yet".to_owned());
        tracing::warn!(reason, "no tray: closing the window closes the program");
    }
}

impl App {
    /// The release page opens through the window's context, so it may have to wait for one.
    pub(super) fn open_web_link(&mut self, ctx: &egui::Context, url: String) {
        if self.life.has_window {
            display::open_web_link(ctx, &url);
        } else {
            self.life.pending_web_link = Some(url);
            self.show_window(ctx);
        }
    }

    pub(super) fn open_pending_web_link(&mut self, ctx: &egui::Context) {
        if self.life.has_window
            && let Some(url) = self.life.pending_web_link.take()
        {
            display::open_web_link(ctx, &url);
        }
    }
}

#[cfg(target_os = "linux")]
fn serve_later_runs(activation: Activation, sender: Sender<ShellEvent>, repaint: Repaint) {
    std::thread::spawn(move || {
        let served = activation.serve(|message| {
            for event in instance_events(message) {
                let _ = sender.send(event);
            }
            repaint.request();
        });
        if let Err(error) = served {
            tracing::warn!(%error, "the instance socket stopped");
        }
    });
}

#[cfg(target_os = "linux")]
fn instance_events(message: InstanceMessage) -> Vec<ShellEvent> {
    match message {
        InstanceMessage::Show => vec![ShellEvent::Show],
        InstanceMessage::AfterUpgrade => vec![ShellEvent::AfterUpgrade],
        InstanceMessage::OpenLink(link) => {
            vec![ShellEvent::OpenLink(OpenedLink(link)), ShellEvent::Show]
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn heap_optimization_is_once_per_release_and_cancelled_on_show() {
        let mut life = WindowLife::new(Repaint::default());
        let now = Instant::now();
        assert!(!life.take_heap_optimization(now));
        let deadline = now + HEAP_IDLE_DELAY;
        life.optimize_at = Some(deadline);
        assert!(!life.take_heap_optimization(now));
        assert!(life.take_heap_optimization(deadline));
        assert!(!life.take_heap_optimization(deadline));

        life.optimize_at = Some(deadline);
        assert!(life.request_show());
        assert!(!life.take_heap_optimization(deadline));
    }

    #[test]
    fn quick_restore_cancels_release_and_later_hide_gets_a_full_delay() {
        let ctx = egui::Context::default();
        let mut life = WindowLife::new(Repaint::default());
        life.has_window = true;
        let start = Instant::now();
        life.schedule_release(&ctx, start);
        assert!(!life.request_show());
        assert!(!life.release_due(&ctx, start + RELEASE_DELAY));
        let hidden = start + RELEASE_DELAY;
        life.schedule_release(&ctx, hidden);
        assert!(!life.release_due(&ctx, hidden + RELEASE_DELAY - Duration::from_millis(1)));
        assert!(life.release_due(&ctx, hidden + RELEASE_DELAY));
        assert!(!life.release_due(&ctx, hidden + RELEASE_DELAY));
        assert!(life.leaving());
        assert!(!life.exit);
        assert!(life.request_show());
        assert!(life.reopen);
    }

    #[test]
    fn hidden_start_and_quit_need_no_viewport() {
        let mut life = WindowLife::new(Repaint::default());
        assert!(life.request_show());
        assert!(life.wanted);
        life.begin_exit();
        assert!(life.exit);
        assert!(!life.leaving());
    }

    #[test]
    fn explicit_quit_supersedes_a_pending_release() {
        let mut life = WindowLife::new(Repaint::default());
        life.has_window = true;
        let ctx = egui::Context::default();
        let now = Instant::now();
        life.schedule_release(&ctx, now);
        life.begin_exit();
        assert!(life.exit && life.leaving());
        assert!(!life.release_due(&ctx, now + RELEASE_DELAY));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use rosetun_core::Store;

    /// An app with its workers on an empty settings file, no window and
    /// a way to send it what the tray and later runs send.
    fn windowless(test: &str) -> (App, Sender<ShellEvent>) {
        let path =
            std::env::temp_dir().join(format!("rosetun-window-life-{test}-{}", std::process::id()));
        let mut app = App::without_window(Store::at(path), Repaint::default());
        let (sender, events) = mpsc::channel();
        app.shell_events = Some(events);
        app.window_hidden = true;
        (app, sender)
    }

    #[test]
    fn showing_a_hidden_app_asks_for_a_window() {
        let (mut app, sender) = windowless("show");
        sender.send(ShellEvent::Show).unwrap();
        assert!(app.run_windowless());
        assert!(!app.window_hidden);
    }

    #[test]
    fn quitting_without_a_window_ends_the_program() {
        let (mut app, sender) = windowless("quit");
        sender.send(ShellEvent::Quit).unwrap();
        assert!(!app.run_windowless());
    }

    #[test]
    fn a_hidden_start_without_a_host_opens_the_window_after_all() {
        let (mut app, _sender) = windowless("no-host");
        app.life.host_wait_until = Some(Instant::now());
        assert!(app.run_windowless());
        assert_eq!(app.life.host_wait_until, None);
        assert!(app.life.logged_no_tray);
    }

    #[test]
    fn a_link_for_the_browser_waits_for_a_window() {
        let (mut app, _sender) = windowless("web-link");
        app.open_web_link(&egui::Context::default(), "https://example.com/".to_owned());
        assert!(app.life.wanted);
        assert!(app.life.pending_web_link.is_some());
        let ctx = egui::Context::default();
        app.open_pending_web_link(&ctx);
        assert!(app.life.pending_web_link.is_some(), "still no window");
        app.life.has_window = true;
        app.open_pending_web_link(&ctx);
        assert_eq!(app.life.pending_web_link, None);
    }

    #[test]
    fn what_follows_a_closed_window_depends_on_who_closed_it() {
        let (mut app, _sender) = windowless("closed");
        app.life.has_window = true;
        app.life.leaving = true;
        app.window_closed();
        assert!(app.window_hidden, "to the tray");
        assert!(!app.life.exit);
        assert!(!app.life.leaving, "the next close is the user's again");

        app.life.has_window = true;
        app.life.leaving = true;
        app.life.reopen = true;
        app.window_closed();
        assert!(!app.window_hidden, "to come forward");
        assert!(!app.life.exit);

        app.life.has_window = true;
        app.window_closed();
        assert!(app.life.exit, "the user's close that nothing kept alive");
    }

    #[test]
    fn a_show_during_the_close_opens_the_window_again() {
        let (mut app, _sender) = windowless("show-while-closing");
        app.life.has_window = true;
        app.window_hidden = false;
        let ctx = egui::Context::default();
        app.leave_window(&ctx, Leave::Hide);
        assert!(app.life.leaving);
        app.show_window(&ctx);
        assert!(app.life.reopen);
        app.window_closed();
        assert!(!app.window_hidden);
    }

    #[test]
    fn without_a_tray_closing_the_window_closes_the_program() {
        let (mut app, _sender) = windowless("close-without-tray");
        app.state.config_ready = true;
        app.state.config.interface.close_to_tray = true;
        assert!(!app.hides_on_close());
        assert!(app.life.logged_no_tray);
    }

    #[test]
    fn only_an_unfocused_window_on_wayland_opens_anew_to_come_forward() {
        assert!(raise_needs_new_window(true, false));
        assert!(!raise_needs_new_window(true, true));
        assert!(!raise_needs_new_window(false, false));
        assert!(!raise_needs_new_window(false, true));
    }

    #[test]
    fn a_later_run_is_shown_a_window_except_for_the_upgrade_start() {
        let debug = |message| format!("{:?}", instance_events(message));
        assert_eq!(debug(InstanceMessage::Show), "[Show]");
        assert_eq!(debug(InstanceMessage::AfterUpgrade), "[AfterUpgrade]");
        let opened = debug(InstanceMessage::OpenLink(
            "rosetun://add/https://example.com/private-token".into(),
        ));
        assert!(opened.ends_with(", Show]"), "{opened}");
        assert!(!opened.contains("private-token"));
    }
}
