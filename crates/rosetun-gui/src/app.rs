#[cfg(target_os = "linux")]
pub(crate) mod host;

use std::sync::mpsc::{self, Receiver};
use std::time::Duration;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use std::time::Instant;

use eframe::egui;
use rosetun_core::Store;

#[cfg(any(windows, target_os = "linux"))]
use crate::notices::{Notice, Notices};
use crate::repaint::Repaint;
use crate::repaint_trace::RepaintTrace;
#[cfg(any(windows, target_os = "linux"))]
use crate::state::OpenedLink;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use crate::state::{Action, QuitDecision};
use crate::state::{Job, State};
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use crate::tray;
#[cfg(windows)]
use crate::window_memory::WindowMemory;
use crate::worker::{self, WorkerDispatcher, WorkerEvent};
use crate::{brand, display, i18n, motion, system_fonts, theme, view};

#[cfg(windows)]
/// Far outside every monitor: the first frame of a hidden start is drawn here.
pub(crate) const OFFSCREEN: egui::Pos2 = egui::pos2(-32000.0, -32000.0);

/// How the window goes away.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leave {
    /// Out of sight, still running (the tray, or a quit waiting for the service).
    Hide,
    Close,
}

/// Cloaks the window with `cloak`, then asks for it to be hidden or closed.
#[cfg(any(windows, target_os = "macos"))]
fn send_leaving(ctx: &egui::Context, how: Leave, cloak: impl FnOnce()) {
    cloak();
    ctx.send_viewport_cmd(match how {
        Leave::Hide => egui::ViewportCommand::Visible(false),
        Leave::Close => egui::ViewportCommand::Close,
    });
}

#[cfg(windows)]
fn centered_position(monitor: Option<egui::Vec2>, window: egui::Vec2) -> egui::Pos2 {
    monitor.map_or(egui::pos2(80.0, 80.0), |monitor| {
        egui::pos2(
            ((monitor.x - window.x) / 2.0).max(0.0),
            ((monitor.y - window.y) / 2.0).max(0.0),
        )
    })
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[derive(Debug)]
pub(crate) enum ShellEvent {
    Show,
    #[cfg(any(windows, target_os = "linux"))]
    OpenLink(OpenedLink),
    Hide,
    Primary,
    Reconnect,
    SelectServer(rosetun_config::Selection),
    ShowServers,
    /// The tray's update item: the release page in the browser.
    OpenUpdate,
    Quit,
    /// A later run was started by the package upgrade.
    #[cfg(target_os = "linux")]
    AfterUpgrade,
}

pub(crate) struct App {
    state: State,
    events: Receiver<WorkerEvent>,
    workers: WorkerDispatcher,
    applied_scale: Option<u16>,
    system_language: Option<i18n::Language>,
    /// Set only with `ROSETUN_REPAINT_TRACE`.
    repaint_trace: Option<RepaintTrace>,
    #[cfg(target_os = "linux")]
    life: host::WindowLife,
    #[cfg(windows)]
    frame_stats: crate::frame_stats::FrameStats,
    /// Frames reach the screen through DirectComposition, above the window's own surface.
    #[cfg(windows)]
    composited: bool,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    shell_events: Option<Receiver<ShellEvent>>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    tray: Option<tray::Tray>,
    #[cfg(any(windows, target_os = "linux"))]
    notices: Notices,
    #[cfg(windows)]
    hide_on_start: bool,
    #[cfg(windows)]
    place_on_show: bool,
    #[cfg(windows)]
    window: Option<WindowMemory>,
    /// The size of the last frame painted while the window was cloaked to appear.
    #[cfg(windows)]
    cloaked_frame: Option<egui::Vec2>,
    #[cfg(windows)]
    maximize_in: Option<u8>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    window_minimized: bool,
    #[cfg(target_os = "macos")]
    window_focused: bool,
    /// eframe on Windows cannot tell a window hidden in the tray from a shown one.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    window_hidden: bool,
    /// Where the window's shape is kept between runs.
    #[cfg(target_os = "linux")]
    window_file: Option<std::path::PathBuf>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    quitting: bool,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    quit_apply_deadline: Option<Instant>,
    /// The quit waits for the tunnel to go down, not only for the service's answer.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    quit_disconnecting: bool,
}

impl App {
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn new(cc: &eframe::CreationContext<'_>, store: Store) -> Self {
        Self::prepare_context(&cc.egui_ctx);
        let app = Self::without_window(store, Repaint::of(cc.egui_ctx.clone()));
        if let Some(percent) = app.applied_scale {
            cc.egui_ctx.set_zoom_factor(f32::from(percent) / 100.0);
        }
        #[cfg(windows)]
        let app = Self {
            composited: cc.wgpu_render_state.is_some(),
            ..app
        };
        app
    }

    fn prepare_context(ctx: &egui::Context) {
        theme::apply(ctx);
        ctx.add_font_provider(std::sync::Arc::new(system_fonts::SystemFonts::new()));
    }

    /// Everything but the window: the workers run from here on.
    pub(crate) fn without_window(store: Store, repaint: Repaint) -> Self {
        let system_language = system_language();
        let setting = store
            .load()
            .map_or(rosetun_config::LanguageSetting::System, |config| {
                config.interface.language
            });
        i18n::set_language(i18n::resolve_language(setting, system_language));
        let applied_scale = initial_scale(&store);
        let (tx, events) = mpsc::channel();
        let mut state = State::default();
        match crate::favorites::load(store.path()) {
            Ok(items) => state.subscriptions.favorites = items,
            Err(_) => {
                state.subscriptions.favorites_unavailable = true;
                state.operation_error = Some(tr!("favorites-error"));
            }
        }
        state.settings.screen.config_folder = store.path().parent().map(ToOwned::to_owned);
        state.settings.screen.licenses_folder = std::env::current_exe()
            .ok()
            .and_then(|exe| find_licenses_folder(&exe));
        let workers = worker::start(store, tx, repaint.clone());
        #[cfg(windows)]
        workers.move_autostart_to_task();
        let repaint_trace = RepaintTrace::from_env();
        if repaint_trace.is_some() {
            tracing::info!("repaint trace on");
        }
        Self {
            state,
            events,
            workers,
            applied_scale: Some(applied_scale),
            system_language,
            repaint_trace,
            #[cfg(target_os = "linux")]
            life: host::WindowLife::new(repaint),
            #[cfg(target_os = "linux")]
            window_file: None,
            #[cfg(windows)]
            frame_stats: crate::frame_stats::FrameStats::default(),
            #[cfg(windows)]
            composited: false,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            shell_events: None,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            tray: None,
            #[cfg(any(windows, target_os = "linux"))]
            notices: Notices::default(),
            #[cfg(windows)]
            hide_on_start: false,
            #[cfg(windows)]
            place_on_show: false,
            #[cfg(windows)]
            window: None,
            #[cfg(windows)]
            cloaked_frame: None,
            #[cfg(windows)]
            maximize_in: None,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            window_minimized: false,
            #[cfg(target_os = "macos")]
            window_focused: false,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            window_hidden: false,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            quitting: false,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            quit_apply_deadline: None,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            quit_disconnecting: false,
        }
    }

    /// Linux: the GUI could not start in the scope Lockdown permits.
    #[cfg(target_os = "linux")]
    pub(crate) fn outside_scope(mut self, outside: bool) -> Self {
        self.state.outside_scope = outside;
        self
    }

    /// Started by the installer after an upgrade that held the network.
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn after_upgrade(mut self, after_upgrade: bool) -> Self {
        if after_upgrade {
            self.state.start_after_upgrade();
        }
        self
    }

    #[cfg(windows)]
    pub(crate) fn with_shell(
        mut self,
        ctx: &egui::Context,
        activation: Option<rosetun_shell::Activation>,
        links: Option<rosetun_shell::LinkListener>,
        open_link: Option<String>,
        start_hidden: bool,
        window: Option<WindowMemory>,
    ) -> Self {
        let (sender, events) = mpsc::channel();
        self.shell_events = Some(events);
        self.tray = match tray::Tray::new(sender.clone(), ctx.clone()) {
            Ok(tray) => Some(tray),
            Err(error) => {
                tracing::warn!(%error, "could not create tray icon");
                None
            }
        };
        self.hide_on_start = start_hidden && self.tray.is_some();
        self.place_on_show = start_hidden;
        if let Some(window) = &window
            && let Err(error) = rosetun_shell::cloak_on_show(window.hwnd())
        {
            tracing::warn!(%error, "could not cloak the main window while it appears");
        }
        if let Some(window) = &window
            && let Err(error) = rosetun_shell::quiet_moves(window.hwnd())
        {
            tracing::warn!(%error, "could not keep window drags from repainting");
        }
        // eframe exists by now, so winit registered raw input already and will not again.
        if let Err(error) = rosetun_shell::stop_raw_mouse_input() {
            tracing::warn!(%error, "could not stop raw mouse input");
        }
        self.window = window;
        self.paint_window_surface();
        if !start_hidden
            && let Some(window) = &mut self.window
            && window.place()
        {
            self.maximize_in = Some(1);
        }
        if start_hidden && self.tray.is_none() {
            let _ = sender.send(ShellEvent::Show);
        }
        if let Some(link) = open_link {
            let _ = sender.send(ShellEvent::OpenLink(OpenedLink(link)));
        }
        if let Some(links) = links {
            let sender = sender.clone();
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let served = links.serve(|link| {
                    let _ = sender.send(ShellEvent::OpenLink(OpenedLink(link)));
                    let _ = sender.send(ShellEvent::Show);
                    ctx.request_repaint();
                });
                if let Err(error) = served {
                    tracing::warn!(%error, "link pipe stopped");
                }
            });
        }
        if let Some(activation) = activation {
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                loop {
                    if let Err(error) = activation.wait() {
                        tracing::warn!(%error, "could not wait for GUI activation");
                        break;
                    }
                    if sender.send(ShellEvent::Show).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            });
        }
        self
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn with_menu_bar(mut self, ctx: &egui::Context) -> Self {
        let (sender, events) = mpsc::channel();
        match tray::Tray::new(sender, ctx.clone()) {
            Ok(tray) => {
                self.tray = Some(tray);
                self.shell_events = Some(events);
            }
            Err(error) => tracing::warn!(%error, "could not create menu bar item"),
        }
        self
    }

    #[cfg(target_os = "macos")]
    fn refresh_autostart_on_focus(&mut self, focused: bool) {
        let was_focused = std::mem::replace(&mut self.window_focused, focused);
        if focused
            && !was_focused
            && self.state.screen == crate::state::Screen::Settings
            && self.state.operations.settings.is_none()
            && self.state.can_edit_settings()
            && self.state.settings.screen.autostart.take().is_some()
        {
            self.workers.load_autostart();
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn show_window(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        if std::mem::take(&mut self.place_on_show) {
            if let Some(window) = &mut self.window {
                if window.place() {
                    self.maximize_in = Some(1);
                }
            } else {
                let (monitor, size) = ctx.input(|input| {
                    let viewport = input.viewport();
                    (
                        viewport.monitor_size,
                        viewport
                            .outer_rect
                            .map_or(egui::vec2(1200.0, 780.0), |rect| rect.size()),
                    )
                });
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(centered_position(
                    monitor, size,
                )));
            }
        }
        self.window_hidden = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn hide_window(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        if let Some(window) = &self.window {
            window.save();
        }
        #[cfg(target_os = "linux")]
        self.remember_shape(ctx);
        let _ = self
            .state
            .act(Action::Quit(crate::state::QuitUiAction::Cancel));
        self.window_hidden = true;
        self.leave_window(ctx, Leave::Hide);
    }

    /// The one place the window is hidden or closed from: under a DWM cloak, so that the
    /// empty surface behind the composited picture never shows while it goes. Minimizing is
    /// left alone: the cloak would take its animation away.
    #[cfg(windows)]
    fn leave_window(&self, ctx: &egui::Context, how: Leave) {
        send_leaving(ctx, how, || self.cloak_before_leaving());
    }

    #[cfg(target_os = "macos")]
    fn leave_window(&self, ctx: &egui::Context, how: Leave) {
        send_leaving(ctx, how, || {});
    }

    #[cfg(windows)]
    fn closing_for_good(&self) {
        if let Some(window) = &self.window {
            window.save();
        }
        self.cloak_before_leaving();
    }

    /// For a window that is closing without a command of ours: eframe closes it once the
    /// close request goes unanswered.
    #[cfg(windows)]
    fn cloak_before_leaving(&self) {
        if let Some(window) = &self.window {
            rosetun_shell::cloak_window(window.hwnd());
        }
    }

    /// Hides the window and closes it once the service has the last request,
    /// at most 10 s later. Without one it closes at once.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn quit(&mut self, ctx: &egui::Context, disconnect: bool) {
        self.quitting = true;
        #[cfg(any(windows, target_os = "linux"))]
        self.workers.restore_system_proxy();
        // A disconnect leaves no session for pending edits to go to.
        let job = disconnect.then(|| self.state.quit_disconnect()).flatten();
        let waits = job.is_some() || self.state.saves_settings();
        if let Some(job) = job {
            self.dispatch(job);
        }
        #[cfg(target_os = "linux")]
        self.remember_shape(ctx);
        if waits {
            #[cfg(windows)]
            if let Some(window) = &self.window {
                window.save();
            }
            self.leave_window(ctx, Leave::Hide);
            self.quit_disconnecting = disconnect;
            self.quit_apply_deadline = Some(Instant::now() + Duration::from_secs(10));
            ctx.request_repaint_after(Duration::from_millis(100));
        } else {
            self.leave_window(ctx, Leave::Close);
        }
    }

    #[cfg(windows)]
    fn paint_window_surface(&self) {
        let Some(window) = self.window.as_ref().filter(|_| self.composited) else {
            return;
        };
        let color = theme::surface_color(theme::palette());
        if let Err(error) = rosetun_shell::paint_window_surface(window.hwnd(), color) {
            tracing::warn!(%error, "could not paint the window's surface");
        }
    }

    /// Lifts the cloak once a frame painted while the window is visible has reached the
    /// screen: the previous frame, if it had the current size.
    #[cfg(windows)]
    fn uncloak_when_painted(&mut self, ctx: &egui::Context) {
        let Some(hwnd) = self.window.as_ref().map(WindowMemory::hwnd) else {
            return;
        };
        if !rosetun_shell::window_cloaked() {
            self.cloaked_frame = None;
            return;
        }
        let size = ctx.content_rect().size();
        if self.cloaked_frame == Some(size) {
            rosetun_shell::uncloak_window(hwnd);
            self.cloaked_frame = None;
        } else {
            self.cloaked_frame = Some(size);
            ctx.request_repaint();
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn hides_on_close(&self) -> bool {
        self.tray.is_some() && !self.quitting && self.state.close_hides_window()
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    fn hides_on_close(&self) -> bool {
        false
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn window_hidden(&self) -> bool {
        self.window_hidden
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    fn window_hidden(&self) -> bool {
        false
    }

    fn dispatch(&self, job: Job) {
        match job {
            Job::Connection(crate::state::ConnectionJob::Connect(inputs)) => {
                self.workers.connect(inputs);
            }
            Job::CheckSystem {
                request,
                own_alias,
                guarded,
            } => self.workers.check_system(request, own_alias, guarded),
            Job::Connection(crate::state::ConnectionJob::CheckFailureInterference {
                request,
                own_alias,
            }) => {
                self.workers.check_failure_interference(request, own_alias);
            }
            Job::Session(crate::state::SessionJob::Apply(request)) => self.workers.apply(request),
            Job::Session(crate::state::SessionJob::RestoreApplied(snapshot)) => {
                self.workers.restore_applied(snapshot);
            }
            Job::Session(crate::state::SessionJob::RestoreEdits(snapshot)) => {
                self.workers.restore_edits(snapshot);
            }
            Job::Session(crate::state::SessionJob::LoadTemporaryRules(request)) => {
                self.workers.load_temporary_rules(request);
            }
            Job::Connection(crate::state::ConnectionJob::Disconnect) => self.workers.disconnect(),
            Job::Connection(crate::state::ConnectionJob::Reconnect(request)) => {
                self.workers.reconnect(request);
            }
            Job::Connection(crate::state::ConnectionJob::OpenNetwork) => {
                self.workers.open_network();
            }
            Job::Connection(crate::state::ConnectionJob::SyncSystemProxy(wish)) => {
                self.workers.sync_system_proxy(wish);
            }
            Job::Connection(crate::state::ConnectionJob::ReadLanAddress) => {
                self.workers.read_lan_address();
            }
            Job::Connection(crate::state::ConnectionJob::JoinServiceGroup) => {
                self.workers.join_service_group();
            }
            Job::Settings(crate::state::SettingsJob::SetInterfaceScale(percent)) => {
                self.workers.set_interface_scale(percent);
            }
            Job::Settings(crate::state::SettingsJob::SetLanguage(language)) => {
                self.workers.set_language(language);
            }
            Job::Settings(crate::state::SettingsJob::SetAccent(accent)) => {
                self.workers.set_accent(accent);
            }
            Job::Settings(crate::state::SettingsJob::Setting(change)) => {
                self.workers.change_setting(change);
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            Job::Settings(crate::state::SettingsJob::LoadAutostart) => {
                self.workers.load_autostart();
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            Job::Settings(crate::state::SettingsJob::SetAutostart(enabled)) => {
                self.workers.set_autostart(enabled);
            }
            Job::Updates(crate::state::UpdatesJob::SkipVersion(version)) => {
                self.workers.skip_version(version);
            }
            #[cfg(any(windows, target_os = "linux", test))]
            Job::Updates(crate::state::UpdatesJob::Announce(version)) => {
                self.workers.announce_update(version);
            }
            Job::Updates(crate::state::UpdatesJob::Check) => self.workers.check_updates(),
            Job::Updates(crate::state::UpdatesJob::Download {
                version,
                via_vpn,
                cancel,
            }) => self.workers.download_update(version, via_vpn, cancel),
            Job::Updates(crate::state::UpdatesJob::Install(update)) => {
                self.workers.install_update(update);
            }
            Job::Settings(crate::state::SettingsJob::SetDns(dns)) => self.workers.set_dns(dns),
            Job::Settings(crate::state::SettingsJob::ResetSettings) => {
                self.workers.reset_settings();
            }
            Job::Settings(crate::state::SettingsJob::SetVerboseLog(on)) => {
                self.workers.set_verbose_log(on);
            }
            #[cfg(any(windows, target_os = "linux"))]
            Job::Settings(crate::state::SettingsJob::SaveReport {
                snapshot,
                own_alias,
            }) => self.workers.save_report(snapshot, own_alias),
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            Job::Settings(crate::state::SettingsJob::OpenFolder(folder)) => {
                self.workers.open_folder(folder);
            }
            Job::Connection(crate::state::ConnectionJob::SelectNode(subscription, node)) => {
                self.workers.select_node(subscription, node);
            }
            Job::Connection(crate::state::ConnectionJob::SelectRuleSet(id)) => {
                self.workers.select_rule_set(id);
            }
            Job::Rules(crate::state::RulesJob::CreateRuleSet(name)) => {
                self.workers.create_rule_set(name);
            }
            Job::Rules(crate::state::RulesJob::RenameRuleSet(id, name)) => {
                self.workers.rename_rule_set(id, name);
            }
            Job::Rules(crate::state::RulesJob::DeleteRuleSet(id)) => {
                self.workers.delete_rule_set(id);
            }
            Job::Rules(crate::state::RulesJob::SetDefaultTarget(id, target)) => {
                self.workers.set_default_target(id, target);
            }
            Job::Rules(crate::state::RulesJob::LoadProcesses(request)) => {
                self.workers.load_processes(request);
            }
            #[cfg(windows)]
            Job::Rules(crate::state::RulesJob::BrowseExecutable) => {
                self.workers.browse_executable();
            }
            Job::Rules(crate::state::RulesJob::WriteRules(text, file)) => {
                self.workers.write_rules(text, file);
            }
            Job::Rules(crate::state::RulesJob::ReadRules(file)) => self.workers.read_rules(file),
            Job::Rules(crate::state::RulesJob::ImportRules(
                set,
                preview,
                replace,
                default_target,
            )) => {
                self.workers
                    .import_rules(set, preview, replace, default_target);
            }
            Job::Rules(crate::state::RulesJob::AddRule(set, matcher, target, priority)) => {
                self.workers.add_rule(set, matcher, target, priority);
            }
            Job::Rules(crate::state::RulesJob::AddRules(set, matchers, target, priority)) => {
                self.workers.add_rules(set, matchers, target, priority);
            }
            Job::Rules(crate::state::RulesJob::UpdateRule(
                set,
                rule,
                matcher,
                target,
                priority,
            )) => {
                self.workers
                    .update_rule(set, rule, matcher, target, priority);
            }
            Job::Rules(crate::state::RulesJob::SetRuleTarget(set, rule, target)) => {
                self.workers.set_rule_target(set, rule, target);
            }
            Job::Exits(crate::state::ExitsJob::Create(exit)) => self.workers.create_exit(exit),
            Job::Exits(crate::state::ExitsJob::Save {
                id,
                name,
                target,
                via,
            }) => self.workers.save_exit(id, name, target, via),
            Job::Exits(crate::state::ExitsJob::Rename(id, name)) => {
                self.workers.rename_exit(id, name);
            }
            Job::Exits(crate::state::ExitsJob::Delete(id)) => self.workers.delete_exit(id),
            Job::Rules(crate::state::RulesJob::SetRuleEnabled(set, rule, enabled)) => {
                self.workers.set_rule_enabled(set, rule, enabled);
            }
            Job::Rules(crate::state::RulesJob::MoveRule(set, rule, to_index)) => {
                self.workers.move_rule(set, rule, to_index);
            }
            Job::Rules(crate::state::RulesJob::MoveRules(set, rules, to_index)) => {
                self.workers.move_rules(set, rules, to_index);
            }
            Job::Rules(crate::state::RulesJob::RemoveRule(set, rule)) => {
                self.workers.remove_rule(set, rule);
            }
            Job::Rules(crate::state::RulesJob::RemoveRules(set, rules)) => {
                self.workers.remove_rules(set, rules);
            }
            Job::Rules(crate::state::RulesJob::GroupRules(set, rules, name, target)) => {
                self.workers.group_rules(set, rules, name, target);
            }
            Job::Rules(crate::state::RulesJob::AddRulesToGroup(set, rules, target_group)) => {
                self.workers.add_rules_to_group(set, rules, target_group);
            }
            Job::Rules(crate::state::RulesJob::UngroupRule(set, rule)) => {
                self.workers.ungroup_rule(set, rule);
            }
            Job::Rules(crate::state::RulesJob::RemoveGroupItem(set, rule, index)) => {
                self.workers.remove_group_item(set, rule, index);
            }
            Job::Rules(crate::state::RulesJob::RestoreRuleSets(snapshot)) => {
                self.workers.restore_rule_sets(snapshot);
            }
            Job::Connection(crate::state::ConnectionJob::SetKillSwitch(enabled)) => {
                self.workers.set_kill_switch(enabled);
            }
            #[cfg(windows)]
            Job::Connection(crate::state::ConnectionJob::SetVirtualNetworks(enabled)) => {
                self.workers.set_virtual_networks(enabled);
            }
            #[cfg(windows)]
            Job::Connection(crate::state::ConnectionJob::SetServerPorts(ports)) => {
                self.workers.set_server_ports(ports);
            }
            Job::Connection(crate::state::ConnectionJob::SetLockdown(enabled)) => {
                self.workers.set_lockdown(enabled);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::SaveFavorites(items)) => {
                self.workers.save_favorites(items);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::Add { input, options }) => {
                self.workers.add(input, options);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::SaveProxy(id, node, via)) => {
                self.workers.save_proxy(id, *node, via);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::ImportConfig {
                body,
                name,
                default_name,
            }) => self.workers.import_config(body, name, default_name),
            Job::Subscriptions(crate::state::SubscriptionsJob::PickConfigFile) => {
                self.workers.pick_config_file();
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::ReadQr { request, source }) => {
                self.workers.read_qr(request, source);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::PollScreenClip {
                request,
                sequence,
            }) => {
                self.workers.poll_screen_clip(request, sequence);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::Update(id)) => {
                self.workers.update(id);
            }
            Job::Lists(crate::state::ListsJob::UpdateList(id)) => self.workers.update_list(id),
            Job::Lists(crate::state::ListsJob::UpdateListManual(id)) => {
                self.workers.update_list_manual(id);
            }
            Job::Lists(crate::state::ListsJob::UpdateListFile(id)) => {
                self.workers.update_list_file(id);
            }
            Job::Lists(crate::state::ListsJob::AddListUrl(url, name)) => {
                self.workers.add_list_url(url, name);
            }
            Job::Lists(crate::state::ListsJob::AddListFile(path, name)) => {
                self.workers.add_list_file(path, name);
            }
            Job::Lists(crate::state::ListsJob::BrowseListFile) => self.workers.browse_list_file(),
            Job::Lists(crate::state::ListsJob::InspectListCategories {
                revision,
                temporary,
            }) => self.workers.inspect_list_categories(revision, temporary),
            Job::Lists(crate::state::ListsJob::RenameList(id, name, auto_update)) => {
                self.workers.rename_list(id, name, auto_update);
            }
            Job::Lists(crate::state::ListsJob::RemoveList(id)) => self.workers.remove_list(id),
            Job::Lists(crate::state::ListsJob::ImportHappRouting {
                routing,
                fallback_name,
                activate,
            }) => self
                .workers
                .import_happ_routing(*routing, fallback_name, activate),
            Job::Subscriptions(crate::state::SubscriptionsJob::Ping(id)) => {
                self.workers.ping(id, None);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::PingNode(id, node)) => {
                self.workers.ping(id, Some(node));
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::FullCheck(id)) => {
                self.workers.full_check(id, None);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::FullCheckNode(id, node)) => {
                self.workers.full_check(id, Some(node));
            }
            Job::Connection(crate::state::ConnectionJob::TunnelDelay(mode)) => {
                self.workers
                    .tunnel_delay(mode, self.state.config.interface.delay_url.clone());
            }
            Job::Traffic(crate::state::TrafficJob::Connections) => self.workers.connections(),
            Job::Traffic(crate::state::TrafficJob::ProgramNames(paths)) => {
                self.workers.program_names(paths);
            }
            Job::Traffic(crate::state::TrafficJob::SessionLists { request, session }) => {
                self.workers.session_lists(request, *session);
            }
            Job::Traffic(crate::state::TrafficJob::CheckLists { request, session }) => {
                self.workers.check_lists(request, *session);
            }
            Job::Traffic(crate::state::TrafficJob::CloseConnection(id)) => {
                self.workers.close_connection(id);
            }
            Job::Connection(crate::state::ConnectionJob::LookupExit { generation, route }) => {
                self.workers.lookup_exit(generation, route);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::UpdateAll) => {
                self.workers.update_all();
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::Remove(id)) => {
                self.workers.remove(id);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::RenameSubscription(
                id,
                name,
                user_agent,
            )) => {
                self.workers.rename_subscription(id, name, user_agent);
            }
            Job::Subscriptions(crate::state::SubscriptionsJob::MoveSubscription(id, to_index)) => {
                self.workers.move_subscription(id, to_index);
            }
        }
    }
}

/// A Windows session that is ending closes every window at once. On Linux
/// the session manager ends programs with a signal, so nothing here waits on it.
#[cfg(windows)]
fn session_ending() -> bool {
    rosetun_shell::session_ending()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn session_ending() -> bool {
    false
}

#[cfg(all(any(windows, target_os = "linux", target_os = "macos"), not(test)))]
fn system_language() -> Option<i18n::Language> {
    rosetun_shell::user_language().and_then(|locale| rosetun_i18n::language_of_locale(&locale))
}

#[cfg(all(not(any(windows, target_os = "linux", target_os = "macos")), not(test)))]
fn system_language() -> Option<i18n::Language> {
    None
}

/// The language is one setting for the whole process, and tests run side by side.
#[cfg(test)]
fn system_language() -> Option<i18n::Language> {
    None
}

pub(crate) fn initial_accent(store: &Store) -> rosetun_config::AccentPreset {
    store
        .load()
        .map_or_else(|_| Default::default(), |config| config.interface.accent)
}

fn initial_scale(store: &Store) -> u16 {
    store.load().map_or_else(
        |_| rosetun_config::InterfaceSettings::default().scale_percent,
        |config| supported_scale(config.interface.scale_percent),
    )
}

fn supported_scale(configured: u16) -> u16 {
    // The file can be edited by hand; an unknown scale must not make the window unusable.
    if rosetun_core::INTERFACE_SCALES.contains(&configured) {
        configured
    } else {
        rosetun_config::InterfaceSettings::default().scale_percent
    }
}

fn next_scale(applied: Option<u16>, configured: u16) -> Option<u16> {
    let percent = supported_scale(configured);
    (applied != Some(percent)).then_some(percent)
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if let Some(trace) = &mut self.repaint_trace {
            trace.observe(ui.ctx());
        }
        #[cfg(windows)]
        self.frame_stats
            .observe(rosetun_shell::take_window_activity());
        #[cfg(windows)]
        self.uncloak_when_painted(ui.ctx());
        // The root `Ui` copies the style before `logic` runs, so a new accent applied there
        // would otherwise paint one frame of old widget colours around the new palette.
        ui.set_style(ui.ctx().global_style());
        if self.state.config_ready
            && let Some(percent) = next_scale(
                self.applied_scale,
                self.state.config.interface.scale_percent,
            )
        {
            ui.ctx().set_zoom_factor(f32::from(percent) / 100.0);
            self.applied_scale = Some(percent);
        }
        let actions = view::show(ui, &mut self.state);
        if !actions.is_empty() {
            ui.ctx().request_repaint();
        }
        for action in actions {
            #[cfg(windows)]
            if matches!(
                action,
                Action::Session(crate::state::SessionAction::WindowMinimized)
            ) {
                self.window_minimized = true;
            }
            if let Some(job) = self.state.act(action) {
                self.dispatch(job);
            }
        }
        if let Some(delay) = repaint_delay(
            !self.window_hidden() && view::shows_clock(&self.state),
            self.state.next_wake(display::now_unix()),
        ) {
            ui.ctx().request_repaint_after(delay);
        }
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        theme::palette().bg.to_normalized_gamma_f32()
    }
}

impl App {
    /// One pass of everything that runs with or without a window on screen.
    fn tick(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        if let Some(frames) = self.maximize_in.as_mut() {
            if *frames == 0 {
                // Maximizing before the first onscreen frame can make Windows show it early.
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(true));
                self.maximize_in = None;
            } else {
                *frames -= 1;
                ctx.request_repaint();
            }
        }
        self.state.set_frame_time(display::monotonic_ms());
        while let Ok(event) = self.events.try_recv() {
            self.state.reduce(event);
        }
        #[cfg(target_os = "linux")]
        self.relaunch_if_replaced();
        #[cfg(target_os = "macos")]
        if self.state.take_update_installed() {
            match rosetun_shell::relaunch_installed_app() {
                Ok(()) => {
                    self.quitting = true;
                    self.leave_window(ctx, Leave::Close);
                }
                Err(error) => tracing::warn!(%error, "could not start the upgraded macOS app"),
            }
        }
        while let Some(job) = self.state.take_queued_setting() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_restore() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_auto_connect() {
            self.dispatch(job);
        }
        #[cfg(any(windows, target_os = "linux"))]
        if self.state.take_upgrade_attention() {
            if self.window_hidden
                && self.state.config.interface.notifications
                && let Some(tray) = &self.tray
            {
                tray.notify(Notice::HeldAfterUpgrade);
            }
            self.show_window(ctx);
        }
        if let Some(job) = self.state.take_choice_connect() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_xray_connect() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_temporary_load(display::now_unix()) {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_list_inspection() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_rule_resubmit() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_keep_apply() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_favorites_save() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_auto_update(display::now_unix()) {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_update_check(display::now_unix()) {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_apply() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_exit_lookup() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_failure_interference() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_system_check() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_tunnel_delay(display::now_unix()) {
            self.dispatch(job);
        }
        self.state.set_window_hidden(self.window_hidden());
        if let Some(job) = self.state.take_connections(display::now_unix()) {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_program_names() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_session_lists() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_check_lists() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_system_proxy() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_local_proxy_apply() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_lan_address() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_lockdown_lan() {
            self.dispatch(job);
        }
        if let Some(job) = self.state.take_screen_clip_poll(display::now_unix()) {
            self.dispatch(job);
        }
        // A hidden window runs `logic` only, so the schedule must be requested here, not in `ui`.
        if let Some(delay) = repaint_delay(false, self.state.next_wake(display::now_unix())) {
            ctx.request_repaint_after(delay);
        }
        if let Some(delay) = self.state.settings_busy_wake() {
            ctx.request_repaint_after(delay);
        }
        let language =
            i18n::resolve_language(self.state.config.interface.language, self.system_language);
        if self.state.config_ready && language != i18n::language() {
            i18n::set_language(language);
            ctx.request_repaint();
        }
        motion::set_reduced(self.state.config.interface.reduce_motion);
        if self.state.config_ready && theme::set_accent(self.state.config.interface.accent) {
            theme::apply_style(ctx);
            ctx.send_viewport_cmd(egui::ViewportCommand::Icon(Some(std::sync::Arc::new(
                brand::window_icon(theme::palette()),
            ))));
            #[cfg(windows)]
            self.paint_window_surface();
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            if let Some(tray) = &mut self.tray {
                tray.forget_icons();
            }
            ctx.request_repaint();
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            #[cfg(windows)]
            if std::mem::take(&mut self.hide_on_start) && !self.quitting {
                self.hide_window(ctx);
            }
            #[cfg(target_os = "linux")]
            self.wait_for_host(ctx);
            #[cfg(target_os = "linux")]
            self.open_pending_web_link(ctx);
            while let Some(event) = self
                .shell_events
                .as_ref()
                .and_then(|events| events.try_recv().ok())
            {
                if self.quitting {
                    continue;
                }
                // The event may make a `take_*` due on the next pass.
                ctx.request_repaint();
                match event {
                    ShellEvent::Show => self.show_window(ctx),
                    #[cfg(any(windows, target_os = "linux"))]
                    ShellEvent::OpenLink(link) => {
                        if let Some(job) = self.state.act(Action::Subscriptions(
                            crate::state::SubscriptionsAction::OpenLink(link),
                        )) {
                            self.dispatch(job);
                        }
                    }
                    ShellEvent::Hide => self.hide_window(ctx),
                    ShellEvent::Primary => {
                        if let Some(job) = self
                            .state
                            .act(Action::Connection(crate::state::ConnectionAction::Primary))
                        {
                            self.dispatch(job);
                        }
                    }
                    ShellEvent::Reconnect => {
                        if let Some(job) = self.state.act(Action::Connection(
                            crate::state::ConnectionAction::Reconnect,
                        )) {
                            self.dispatch(job);
                        }
                    }
                    ShellEvent::SelectServer(selection) => {
                        let action =
                            Action::Connection(crate::state::ConnectionAction::SelectNodeFromTray(
                                selection.subscription,
                                selection.node,
                            ));
                        if let Some(job) = self.state.act(action) {
                            self.dispatch(job);
                        }
                    }
                    ShellEvent::ShowServers => {
                        if let Some(job) = self.state.act(Action::Connection(
                            crate::state::ConnectionAction::ShowConnection,
                        )) {
                            self.dispatch(job);
                        }
                        self.show_window(ctx);
                    }
                    ShellEvent::OpenUpdate => {
                        #[cfg(target_os = "macos")]
                        self.show_window(ctx);
                        if let Some(release) = self.state.available_update() {
                            #[cfg(any(windows, target_os = "macos"))]
                            display::open_web_link(ctx, &release.url);
                            #[cfg(target_os = "linux")]
                            {
                                let url = release.url.clone();
                                self.open_web_link(ctx, url);
                            }
                        }
                    }
                    #[cfg(target_os = "linux")]
                    ShellEvent::AfterUpgrade => self.state.start_after_upgrade(),
                    ShellEvent::Quit => match self.state.quit_decision(session_ending()) {
                        QuitDecision::Ask => {
                            self.show_window(ctx);
                            self.state.open_quit_dialog();
                        }
                        QuitDecision::Disconnect => self.quit(ctx, true),
                        QuitDecision::Leave => self.quit(ctx, false),
                    },
                }
            }
            if let Some(disconnect) = self.state.take_quit()
                && !self.quitting
            {
                self.quit(ctx, disconnect);
            }
            if let Some(deadline) = self.quit_apply_deadline {
                if self.state.quit_settled(self.quit_disconnecting) || Instant::now() >= deadline {
                    self.quit_apply_deadline = None;
                    self.leave_window(ctx, Leave::Close);
                } else {
                    ctx.request_repaint_after(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(100)),
                    );
                }
            }
            let (minimized, focused) = ctx.input(|input| {
                let viewport = input.viewport();
                (
                    viewport.minimized.unwrap_or(false),
                    viewport.focused.unwrap_or(false),
                )
            });
            let window_shown = !self.window_hidden && !minimized;
            if let Some(tray) = &mut self.tray {
                tray.sync(&tray::tray_view(&self.state, window_shown));
            }
            #[cfg(any(windows, target_os = "linux"))]
            {
                let notice = self.notices.observe(
                    self.state.visible_status().map(|status| &status.state),
                    self.state.operations.helper,
                    window_shown && focused,
                    Instant::now(),
                );
                if let Some(notice) = notice
                    && self.state.config.interface.notifications
                    && let Some(tray) = &self.tray
                {
                    tray.notify(notice);
                }
                let interface = &self.state.config.interface;
                let bypass_notice = self.notices.observe_bypass(
                    self.state
                        .visible_status()
                        .is_some_and(|status| status.bypass_detected),
                    window_shown && focused,
                );
                if let Some(notice) = bypass_notice
                    && interface.notifications
                    && let Some(tray) = &self.tray
                {
                    tray.notify(notice);
                }
                let announce = self.notices.observe_update(
                    self.state
                        .available_update()
                        .map(|release| release.version.as_str()),
                    interface.announced_update.as_deref(),
                    interface.skipped_version.as_deref(),
                    interface.notifications && self.tray.is_some(),
                    window_shown && focused,
                );
                if let Some(version) = announce {
                    if let Some(tray) = &self.tray {
                        tray.notify_update(&version);
                    }
                    if let Some(job) =
                        self.state
                            .act(Action::Updates(crate::state::UpdatesAction::Announce(
                                version,
                            )))
                    {
                        self.dispatch(job);
                    }
                }
            }
            #[cfg(target_os = "macos")]
            self.refresh_autostart_on_focus(focused);
            self.window_minimized = minimized;
        }
        if ctx.input(|input| input.viewport().close_requested()) {
            #[cfg(target_os = "linux")]
            if self.life.leaving() {
                return;
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            if self.quit_apply_deadline.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                return;
            }
            if self.hides_on_close() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                self.hide_window(ctx);
            } else {
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                {
                    let decision = if self.quitting {
                        QuitDecision::Leave
                    } else {
                        self.state.quit_decision(session_ending())
                    };
                    match decision {
                        QuitDecision::Ask => {
                            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                            self.state.open_quit_dialog();
                        }
                        QuitDecision::Disconnect => {
                            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                            self.quit(ctx, true);
                        }
                        QuitDecision::Leave => {
                            #[cfg(any(windows, target_os = "linux"))]
                            if !self.quitting {
                                self.workers.restore_system_proxy();
                            }
                            #[cfg(windows)]
                            self.closing_for_good();
                            #[cfg(target_os = "linux")]
                            self.remember_shape(ctx);
                        }
                    }
                }
            }
        }
    }
}

fn repaint_delay(clock_shown: bool, next_wake: Option<Duration>) -> Option<Duration> {
    let clock = clock_shown.then_some(Duration::from_secs(1));
    match (clock, next_wake) {
        (Some(clock), Some(wake)) => Some(clock.min(wake)),
        (clock, wake) => clock.or(wake),
    }
}

fn find_licenses_folder(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    if cfg!(target_os = "macos")
        && let Some(dir) = macos_bundle_licenses_folder(exe)
    {
        return Some(dir);
    }
    exe.parent()
        .map(|dir| dir.join("licenses"))
        .filter(|dir| dir.is_dir())
}

fn macos_bundle_licenses_folder(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name() != Some(std::ffi::OsStr::new("MacOS")) {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name() != Some(std::ffi::OsStr::new("Contents")) {
        return None;
    }
    let dir = contents_dir.join("Resources").join("licenses");
    dir.is_dir().then_some(dir)
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::centered_position;
    use super::{
        find_licenses_folder, initial_accent, initial_scale, macos_bundle_licenses_folder,
        next_scale,
    };
    #[cfg(windows)]
    use eframe::egui;
    use rosetun_core::Store;
    use std::fs;
    use std::time::Duration;

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn an_opened_link_is_not_in_shell_event_debug() {
        let event = super::ShellEvent::OpenLink(crate::state::OpenedLink(
            "rosetun://add/https://example.com/private-token".into(),
        ));

        let debug = format!("{event:?}");
        assert!(!debug.contains("private-token"));
        assert!(!debug.contains("example.com"));
    }

    #[cfg(windows)]
    #[test]
    fn leaving_cloaks_the_window_before_it_asks_to_hide_or_close_it() {
        for (how, expected) in [
            (super::Leave::Hide, egui::ViewportCommand::Visible(false)),
            (super::Leave::Close, egui::ViewportCommand::Close),
        ] {
            let ctx = egui::Context::default();
            let mut cloaked = Vec::new();
            let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
                super::send_leaving(ctx, how, || cloaked.push(how));
            });
            output.textures_delta.clear();
            assert_eq!(cloaked, [how]);
            let commands = &output.viewport_output[&egui::ViewportId::ROOT].commands;
            assert_eq!(
                commands
                    .iter()
                    .filter(|command| **command == expected)
                    .count(),
                1,
                "{commands:?}"
            );
        }
    }

    /// The window is hidden and closed in `leave_window` only, so no way out skips the cloak.
    #[cfg(windows)]
    #[test]
    fn the_window_is_hidden_and_closed_in_one_place() {
        let source = include_str!("app.rs");
        let source = &source[..source
            .find(
                "#[cfg(test)]
mod tests",
            )
            .unwrap_or(source.len())];
        assert_eq!(source.matches("ViewportCommand::Visible(false)").count(), 1);
        assert_eq!(source.matches("ViewportCommand::Close,").count(), 1);
        assert_eq!(source.matches("ViewportCommand::Close)").count(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn window_is_centered_on_monitor() {
        assert_eq!(
            centered_position(Some(egui::vec2(1920.0, 1080.0)), egui::vec2(1200.0, 780.0)),
            egui::pos2(360.0, 150.0),
        );
    }

    #[cfg(windows)]
    #[test]
    fn window_does_not_start_above_or_left_of_a_small_monitor() {
        assert_eq!(
            centered_position(Some(egui::vec2(800.0, 600.0)), egui::vec2(1200.0, 780.0)),
            egui::pos2(0.0, 0.0),
        );
    }

    #[cfg(windows)]
    #[test]
    fn window_uses_fallback_position_without_monitor_size() {
        assert_eq!(
            centered_position(None, egui::vec2(1200.0, 780.0)),
            egui::pos2(80.0, 80.0),
        );
    }

    #[test]
    fn scale_applies_on_first_config_and_on_change_only() {
        assert_eq!(next_scale(None, 100), Some(100));
        assert_eq!(next_scale(Some(100), 100), None);
        assert_eq!(next_scale(Some(100), 125), Some(125));
        assert_eq!(next_scale(Some(125), 125), None);
    }

    #[test]
    fn unsupported_scale_falls_back_to_default() {
        assert_eq!(next_scale(None, 1000), Some(100));
        assert_eq!(next_scale(Some(100), 0), None);
        assert_eq!(next_scale(Some(125), 95), Some(100));
    }

    #[test]
    fn initial_scale_uses_saved_value_before_config_event() {
        let path =
            std::env::temp_dir().join(format!("rosetun-gui-initial-scale-{}", std::process::id()));
        let store = Store::at(&path);
        assert_eq!(initial_scale(&store), 100);

        fs::write(&path, r#"{"interface":{"scale_percent":125}}"#).unwrap();
        let applied = initial_scale(&store);
        assert_eq!(applied, 125);
        assert_eq!(next_scale(Some(applied), 125), None);
        assert_eq!(next_scale(Some(applied), 100), Some(100));

        fs::write(&path, r#"{"interface":{"scale_percent":1000}}"#).unwrap();
        assert_eq!(initial_scale(&store), 100);
        fs::write(&path, "{invalid").unwrap();
        assert_eq!(initial_scale(&store), 100);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn initial_accent_uses_saved_preset_and_rose_without_one() {
        use rosetun_config::AccentPreset;

        let path =
            std::env::temp_dir().join(format!("rosetun-gui-initial-accent-{}", std::process::id()));
        let store = Store::at(&path);
        assert_eq!(initial_accent(&store), AccentPreset::Rose);

        fs::write(&path, r#"{"interface":{"accent":"tokyo_night"}}"#).unwrap();
        assert_eq!(initial_accent(&store), AccentPreset::TokyoNight);
        fs::write(&path, r#"{"interface":{"scale_percent":125}}"#).unwrap();
        assert_eq!(initial_accent(&store), AccentPreset::Rose);
        fs::write(&path, r#"{"interface":{"accent":"violet"}}"#).unwrap();
        assert_eq!(initial_accent(&store), AccentPreset::Rose);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn hidden_window_without_deadlines_asks_for_no_frame() {
        let state = crate::state::State::default();
        assert_eq!(super::repaint_delay(false, state.next_wake(1_000)), None);
    }

    #[test]
    fn visible_window_ticks_only_with_a_clock_on_screen() {
        use rosetun_config::{ConnectionState, Status};

        let mut state = crate::state::State::default();
        state.reduce(crate::worker::WorkerEvent::Connection(
            crate::worker::ConnectionEvent::HelperAvailable {
                version: "0.9.0".into(),
                protection: crate::worker::FULL_PROTECTION,
            },
        ));
        state.reduce(crate::worker::WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(Status {
                state: ConnectionState::Connected,
                since_unix: Some(1_000),
                ..Status::default()
            }),
        ));
        assert!(state.take_temporary_load(1_000).is_some());
        assert!(state.take_tunnel_delay(1_003).is_some());
        state.screen = crate::state::Screen::Rules;
        let rules = super::repaint_delay(crate::view::shows_clock(&state), state.next_wake(1_003));
        assert_eq!(rules, None);
        state.screen = crate::state::Screen::Connection;
        let session =
            super::repaint_delay(crate::view::shows_clock(&state), state.next_wake(1_003));
        assert_eq!(session, Some(Duration::from_secs(1)));
    }

    #[test]
    fn earlier_deadline_beats_the_clock() {
        assert_eq!(
            super::repaint_delay(true, Some(Duration::ZERO)),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn licenses_folder_finds_sibling_and_macos_bundle_resources() {
        let root = std::env::temp_dir().join(format!(
            "rosetun-gui-licenses-folder-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let sibling_exe = root.join("flat").join("rosetun-gui");
        let sibling_licenses = root.join("flat").join("licenses");
        fs::create_dir_all(&sibling_licenses).unwrap();
        assert_eq!(find_licenses_folder(&sibling_exe), Some(sibling_licenses));
        assert_eq!(macos_bundle_licenses_folder(&sibling_exe), None);

        let bundle_exe = root
            .join("Rosetun.app")
            .join("Contents")
            .join("MacOS")
            .join("rosetun-gui");
        let bundle_licenses = root
            .join("Rosetun.app")
            .join("Contents")
            .join("Resources")
            .join("licenses");
        fs::create_dir_all(bundle_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(&bundle_licenses).unwrap();
        assert_eq!(
            macos_bundle_licenses_folder(&bundle_exe),
            Some(bundle_licenses.clone())
        );
        if cfg!(target_os = "macos") {
            assert_eq!(find_licenses_folder(&bundle_exe), Some(bundle_licenses));
        }

        fs::remove_dir_all(&root).unwrap();
    }
}
