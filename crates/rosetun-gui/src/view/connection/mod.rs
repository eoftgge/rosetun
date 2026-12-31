use eframe::egui::{self, Color32, RichText};
use rosetun_config::{
    ConnectionState, FailureKind, Outbound, RuleMatcher, Subscription, TlsMode, XrayUse,
};
use rosetun_ipc::ProbeOutcome;

use crate::actions::{PrimaryAction, ProtectionAction, protection_action};
use crate::errors;
use crate::icons::{self, Icon};
use crate::state::{
    Action, ExitLookup, ExitRoute, ServiceGroup, SessionPart, ShownServer, State, TunnelDelay,
    primary_label,
};
use crate::{display, i18n, motion, theme, widgets};

use super::rose_button::{self, RosePhase};
use super::rules::{rule_label, target_color};

mod controls;
mod exits;
mod hero;

use controls::control_cards;
pub(crate) use exits::exit_status;
use exits::exits_card;
use hero::hero_card;

#[derive(Debug, Clone, Copy)]
enum LockdownText {
    VirtualMachines,
    WayOut,
}

pub(crate) fn show(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    if !state.config_ready {
        ui.colored_label(theme::palette().text_dim, tr!("loading"));
    }
    if state.service_socket_denied() {
        group_access_banner(ui, state, actions);
        ui.add_space(theme::SECTION_GAP);
    } else if !state.helper_available {
        service_banner(ui, state);
        ui.add_space(theme::SECTION_GAP);
    }
    // Above the hero rather than inside it: the hero's height and the rose
    // button stay where they are, and the offer is the first thing read.
    if state.upgrade_hold_shown() {
        upgrade_hold_strip(ui, state, actions);
        ui.add_space(theme::SECTION_GAP);
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    startup_reminder(ui, state, actions);
    if let Some(code) = state.missing_protection() {
        protection_strip(ui, i18n::missing_protection(code));
        ui.add_space(theme::SECTION_GAP);
    }
    if state.protection_unverified() {
        protection_strip(ui, tr!("protection-unverified"));
        ui.add_space(theme::SECTION_GAP);
    }
    if state.visible_status().is_some_and(|status| {
        status.state == ConnectionState::Connected && status.tunnel_dns_unregistered
    }) {
        widgets::card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.colored_label(theme::warning(), tr!("tunnel-dns-warning"));
        });
        ui.add_space(theme::SECTION_GAP);
    }
    if state
        .visible_status()
        .is_some_and(|status| status.bypass_detected)
    {
        widgets::card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(theme::warning(), tr!("vpn-bypass-warning"));
                if state.config.settings.kill_switch {
                    ui.colored_label(theme::palette().text_dim, tr!("next-connect-note"));
                } else if widgets::outline_button(
                    ui,
                    tr!("enable-kill-switch"),
                    !state.operations.kill_switch
                        && !state.operations.helper
                        && !state.kill_switch_unavailable(),
                )
                .on_hover_text(tr!("next-connect-note"))
                .on_disabled_hover_text(tr!("kill-switch-unavailable"))
                .clicked()
                {
                    actions.push(Action::Connection(
                        crate::state::ConnectionAction::SetKillSwitch(true),
                    ));
                }
            });
        });
        ui.add_space(theme::SECTION_GAP);
    }
    if state.available_update().is_some() {
        update_strip(ui, state, actions);
        ui.add_space(theme::SECTION_GAP);
    }
    if cfg!(target_os = "macos") {
        experimental_macos_strip(ui, state);
        ui.add_space(theme::SECTION_GAP);
    } else if state.kill_switch_unavailable() && state.lockdown_unavailable() {
        protection_strip(ui, tr!("protection-unavailable-direct-traffic"));
        ui.add_space(theme::SECTION_GAP);
    }
    hero_card(ui, state, actions);
    ui.add_space(theme::SECTION_GAP);
    // Protection right under the hero, so a 960 px window shows it without
    // scrolling; when session exits exist, they tuck under Protection in the
    // left column so ping values stay close to their server names.
    control_cards(ui, state, actions);
    controls::routing_pending_notice(ui.ctx(), state, actions);
}

/// A control card's title with an "Open" link on the right. A title without enough room is
/// cut, because it would otherwise run under the link. Returns whether the link was clicked.
fn card_header(ui: &mut egui::Ui, title: String) -> bool {
    egui::Sides::new()
        .shrink_left()
        .truncate()
        .show(
            ui,
            |ui| {
                ui.colored_label(theme::palette().text_dim, title);
            },
            |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("open-link")).color(theme::palette().accent_light),
                    )
                    .sense(egui::Sense::click()),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            },
        )
        .1
}

fn group_access_banner(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let join = state.service_group;
    let body = match join {
        ServiceGroup::Offered | ServiceGroup::Joining => tr!("group-access-body"),
        ServiceGroup::Failed => tr!("group-access-failed"),
        ServiceGroup::Joined => tr!("group-access-joined"),
    };
    widgets::card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        egui::Sides::new().shrink_left().wrap().spacing(16.0).show(
            ui,
            |ui| {
                banner_text(ui, tr!("group-access-title"), body);
            },
            |ui| {
                if join != ServiceGroup::Joined
                    && widgets::outline_button(
                        ui,
                        tr!("group-access-add"),
                        join != ServiceGroup::Joining,
                    )
                    .clicked()
                {
                    actions.push(Action::Connection(
                        crate::state::ConnectionAction::JoinServiceGroup,
                    ));
                }
            },
        );
    });
}

fn banner_text(ui: &mut egui::Ui, title: String, body: String) {
    ui.vertical(|ui| {
        ui.label(RichText::new(title).strong().color(theme::palette().text));
        ui.add(
            egui::Label::new(RichText::new(body).small().color(theme::palette().text_dim)).wrap(),
        );
    });
}

fn service_banner(ui: &mut egui::Ui, state: &State) {
    let id = egui::Id::unique("service_down_details");
    let expanded = ui.data(|data| data.get_temp::<bool>(id)).unwrap_or(false);
    widgets::card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        egui::Sides::new().shrink_left().wrap().spacing(16.0).show(
            ui,
            |ui| {
                const ICON_SIZE: f32 = 28.0;
                ui.horizontal_top(|ui| {
                    ui.set_min_height(ICON_SIZE);
                    let origin = ui.cursor().left_top();
                    let gap = ui.spacing().item_spacing.x;
                    ui.add_space(ICON_SIZE + gap);
                    // Center the badge on the text block once its wrapped height is known.
                    let text = ui
                        .vertical(|ui| {
                            ui.label(
                                RichText::new(tr!("service-down-title"))
                                    .strong()
                                    .color(theme::palette().text),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(tr!("service-down-body"))
                                        .small()
                                        .color(theme::palette().text_dim),
                                )
                                .wrap(),
                            );
                        })
                        .response
                        .rect;
                    let center = egui::pos2(
                        origin.x + ICON_SIZE / 2.0,
                        text.center().y.max(origin.y + ICON_SIZE / 2.0),
                    );
                    paint_warning_badge(ui.painter(), center);
                });
            },
            |ui| {
                if widgets::outline_button(
                    ui,
                    if expanded {
                        tr!("hide-details")
                    } else {
                        tr!("details")
                    },
                    true,
                )
                .clicked()
                {
                    ui.data_mut(|data| data.insert_temp(id, !expanded));
                }
            },
        );
        let open = widgets::reveal_progress(
            ui.ctx(),
            id.with("open"),
            expanded,
            state.config.interface.reduce_motion,
        );
        if let Some(error) = &state.helper_error {
            widgets::reveal(ui, id.with("body"), open, |ui| {
                ui.add_space(theme::space::S);
                ui.add(
                    egui::Label::new(
                        RichText::new(state.text(&errors::client(i18n::language(), error)))
                            .small()
                            .color(theme::palette().text_dim),
                    )
                    .wrap(),
                );
            });
        }
    });
}

fn paint_warning_badge(painter: &egui::Painter, center: egui::Pos2) {
    let stroke = egui::Stroke::new(theme::stroke::GLYPH, theme::error());
    painter.circle_stroke(center, 13.0, stroke);
    painter.line_segment(
        [
            center + egui::vec2(0.0, -5.75),
            center + egui::vec2(0.0, 1.25),
        ],
        stroke,
    );
    painter.circle_filled(center + egui::vec2(0.0, 4.75), 1.1, theme::error());
}

/// The service reports one hold: on Windows an upgrade left it, on Unix
/// the service's table outlived a crash.
fn hold_banner() -> String {
    if cfg!(windows) {
        tr!("upgrade-hold-banner")
    } else {
        tr!("crash-hold-banner")
    }
}

/// The protection is not what it should be. The connection works, so this
/// informs rather than alarms: no error colour and nothing to press.
fn protection_strip(ui: &mut egui::Ui, text: String) {
    notice_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.add(egui::Label::new(RichText::new(text).color(theme::palette().text)).wrap());
    });
}

/// Lockdown is on, but nothing will connect after a restart. It opens and closes in place, so the
/// hero below does not jump.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn startup_reminder(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let id = egui::Id::unique("startup_reminder");
    let shown = state.startup_reminder_shown();
    let progress = widgets::reveal_progress(
        ui.ctx(),
        id.with("open"),
        shown,
        state.config.interface.reduce_motion,
    );
    widgets::reveal_full(ui, id, progress, |ui| {
        widgets::appear(ui, progress, |ui| {
            let answer = startup_strip(ui, state.can_edit_settings());
            // Closing, it is already answered.
            if shown && let Some(answer) = answer {
                actions.push(Action::Settings(answer));
            }
        });
        // The section adds the spacing between items below itself.
        ui.add_space(theme::SECTION_GAP - ui.spacing().item_spacing.y);
    });
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn startup_strip(ui: &mut egui::Ui, editable: bool) -> Option<crate::state::SettingsAction> {
    let mut answer = None;
    widgets::card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        // As tall as the two lines of text, so the buttons sit on their middle.
        let height = ui.text_style_height(&egui::TextStyle::Body)
            + ui.spacing().item_spacing.y
            + ui.text_style_height(&egui::TextStyle::Small);
        let sides = egui::Sides::new().height(height).shrink_left().wrap();
        sides.spacing(16.0).show(
            ui,
            |ui| {
                banner_text(
                    ui,
                    tr!("lockdown-startup-reminder"),
                    tr!("lockdown-startup-reminder-detail"),
                );
            },
            |ui| {
                // The right side is laid out from the right edge.
                if widgets::outline_button(ui, tr!("dismiss"), editable).clicked() {
                    answer = Some(crate::state::SettingsAction::HideStartupReminder);
                }
                if widgets::outline_button(ui, tr!("connect-at-sign-in"), editable).clicked() {
                    answer = Some(crate::state::SettingsAction::ConnectAtSignIn);
                }
            },
        );
    });
    answer
}

fn notice_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(theme::palette().input)
        .stroke(egui::Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().text_dim,
        ))
        .corner_radius(theme::RADIUS)
        .inner_margin(theme::margin::symmetric(theme::space::L, theme::space::S))
}

/// Experimental macOS notice: identifies the build and warns if Kill switch
/// and Lockdown are unavailable so traffic may go direct if the tunnel drops.
fn experimental_macos_strip(ui: &mut egui::Ui, state: &State) {
    egui::Frame::new()
        .fill(theme::palette().input)
        .stroke(egui::Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().text_dim,
        ))
        .corner_radius(theme::RADIUS)
        .inner_margin(theme::margin::symmetric(theme::space::L, theme::space::S))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("macos-experimental-build"))
                            .strong()
                            .color(theme::palette().text),
                    )
                    .wrap(),
                );
                if state.kill_switch_unavailable() && state.lockdown_unavailable() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(tr!("protection-unavailable-direct-traffic"))
                                .small()
                                .color(theme::palette().text_dim),
                        )
                        .wrap(),
                    );
                }
            });
        });
}

/// After an upgrade that held the network closed, until a connect or the
/// user opens it.
fn upgrade_hold_strip(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    egui::Frame::new()
        .fill(theme::palette().input)
        .stroke(egui::Stroke::new(theme::stroke::HAIRLINE, theme::error()))
        .corner_radius(theme::RADIUS)
        .inner_margin(theme::margin::symmetric(theme::space::L, theme::space::S))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::Sides::new().shrink_left().wrap().spacing(16.0).show(
                ui,
                |ui| {
                    // As tall as the buttons, so the text sits on their middle.
                    let button_height = (ui.text_style_height(&egui::TextStyle::Button)
                        + 2.0 * ui.spacing().button_padding.y)
                        .max(ui.spacing().interact_size.y);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), button_height),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_height(button_height);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(hold_banner())
                                        .strong()
                                        .color(theme::palette().text),
                                )
                                .wrap(),
                            );
                        },
                    );
                },
                |ui| {
                    if widgets::outline_button(
                        ui,
                        tr!("upgrade-hold-open"),
                        state.can_open_network(),
                    )
                    .clicked()
                    {
                        actions.push(Action::Connection(
                            crate::state::ConnectionAction::OpenNetwork,
                        ));
                    }
                    let can_connect = !state.operations.helper
                        && matches!(
                            state.primary_action(),
                            PrimaryAction::Connect | PrimaryAction::Retry
                        );
                    if widgets::button_fill(ui, tr!("upgrade-hold-connect"), can_connect).clicked()
                    {
                        actions.push(Action::Connection(crate::state::ConnectionAction::Primary));
                    }
                },
            );
        });
}

fn update_strip(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let Some(release) = state.available_update() else {
        return;
    };
    egui::Frame::new()
        .fill(theme::palette().input)
        .stroke(egui::Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().accent_base,
        ))
        .corner_radius(theme::RADIUS)
        .inner_margin(theme::margin::symmetric(theme::space::L, theme::space::S))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::Sides::new().shrink_left().wrap().spacing(16.0).show(
                ui,
                |ui| {
                    // As tall as the buttons, so the text sits on their middle.
                    let button_height = (ui.text_style_height(&egui::TextStyle::Button)
                        + 2.0 * ui.spacing().button_padding.y)
                        .max(ui.spacing().interact_size.y);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), button_height),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_height(button_height);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(i18n::update_offer(&release.version))
                                        .strong()
                                        .color(theme::palette().accent_light),
                                )
                                .wrap(),
                            );
                            if let Some((status, color)) = super::update_offer::offer_status(state)
                            {
                                ui.label(
                                    RichText::new(tr!("apply-separator"))
                                        .color(theme::palette().text_dim),
                                );
                                ui.add(egui::Label::new(RichText::new(status).color(color)).wrap());
                            }
                        },
                    );
                },
                |ui| {
                    // The right side is laid out from the right edge.
                    let buttons = super::update_offer::offer_buttons(state);
                    for (index, button) in buttons.iter().enumerate().rev() {
                        super::update_offer::offer_button(
                            ui,
                            state,
                            release,
                            *button,
                            index == 0,
                            true,
                            actions,
                        );
                    }
                },
            );
        });
}

pub(crate) fn state_style(state: &ConnectionState) -> (String, Color32) {
    match state {
        ConnectionState::Disconnected => (tr!("disconnected"), theme::disconnected()),
        ConnectionState::Connecting => (tr!("connecting"), theme::palette().accent_bright),
        ConnectionState::Connected => (tr!("connected"), theme::connected()),
        ConnectionState::Reconnecting => (tr!("reconnecting"), theme::palette().accent_bright),
        ConnectionState::Failed { .. } => (tr!("failed"), theme::error()),
        ConnectionState::FailedProtected { .. } => (tr!("failed-protected"), theme::error()),
    }
}

pub(crate) fn proxy_kill_switch_dialog(
    ctx: &egui::Context,
    state: &State,
    actions: &mut Vec<Action>,
) {
    let choice = widgets::confirm_modal(
        ctx,
        widgets::ConfirmModal {
            id: "proxy_kill_switch",
            title: tr!("kill-switch-proxy-confirm-title"),
            cancel: tr!("cancel"),
            confirm: tr!("kill-switch-proxy-confirm"),
            busy: state.operations.kill_switch,
            confirm_enabled: !state.operations.kill_switch,
            width: widgets::DialogWidth::Standard,
        },
        |ui| {
            ui.add_space(theme::space::M);
            ui.add(egui::Label::new(tr!("kill-switch-proxy-warning")).wrap());
        },
    );
    match choice {
        widgets::ModalChoice::Cancel => actions.push(Action::Connection(
            crate::state::ConnectionAction::CancelProxyKillSwitch,
        )),
        widgets::ModalChoice::Confirm => actions.push(Action::Connection(
            crate::state::ConnectionAction::ConfirmProxyKillSwitch,
        )),
        widgets::ModalChoice::None => {}
    }
}

pub(crate) fn protection_dialog(ctx: &egui::Context, state: &State, actions: &mut Vec<Action>) {
    let choice = widgets::confirm_modal(
        ctx,
        widgets::ConfirmModal {
            id: "turn_off_protection",
            title: tr!("turn-off-protection"),
            cancel: tr!("keep-blocked"),
            confirm: tr!("turn-off-protection"),
            busy: state.operations.helper,
            confirm_enabled: state.helper_available && !state.operations.helper,
            width: widgets::DialogWidth::Standard,
        },
        |ui| {
            ui.add_space(theme::space::M);
            ui.add(
                egui::Label::new(RichText::new(tr!("protection-warning")).color(theme::error()))
                    .wrap(),
            );
            if let Some(error) = &state.operation_error {
                ui.add(egui::Label::new(state.text(error)).wrap());
            }
        },
    );
    match choice {
        widgets::ModalChoice::Cancel => actions.push(Action::Connection(
            crate::state::ConnectionAction::KeepBlocked,
        )),
        widgets::ModalChoice::Confirm => actions.push(Action::Connection(
            crate::state::ConnectionAction::ConfirmProtectionOff,
        )),
        widgets::ModalChoice::None => {}
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn quit_dialog(ctx: &egui::Context, state: &State, actions: &mut Vec<Action>) {
    let choice = widgets::three_way_modal(
        ctx,
        widgets::ThreeWayModal {
            id: "quit",
            title: tr!("quit-question"),
            cancel: tr!("cancel"),
            other: tr!("quit-keep-connected"),
            confirm: tr!("quit-disconnect"),
        },
        |ui| {
            ui.add_space(theme::space::M);
            ui.add(egui::Label::new(tr!("quit-connected")).wrap());
            if state.lockdown_active() {
                ui.add_space(theme::space::S);
                ui.add(egui::Label::new(tr!("quit-lockdown")).wrap());
            }
            ui.add_space(theme::space::M);
            let mut remember = state.quit.remember;
            if widgets::checkbox(ui, &mut remember, tr!("quit-remember"), true).changed() {
                actions.push(Action::Quit(crate::state::QuitUiAction::SetRemember(
                    remember,
                )));
            }
        },
    );
    match choice {
        widgets::ThreeWayChoice::Cancel => {
            actions.push(Action::Quit(crate::state::QuitUiAction::Cancel));
        }
        widgets::ThreeWayChoice::Other => {
            actions.push(Action::Quit(crate::state::QuitUiAction::Confirm {
                disconnect: false,
            }));
        }
        widgets::ThreeWayChoice::Confirm => {
            actions.push(Action::Quit(crate::state::QuitUiAction::Confirm {
                disconnect: true,
            }));
        }
        widgets::ThreeWayChoice::None => {}
    }
}

pub(crate) fn lockdown_dialog(ctx: &egui::Context, state: &State, actions: &mut Vec<Action>) {
    let enabling = state.lockdown_confirmation == Some(true);
    let (title, confirm, body) = if enabling {
        (
            tr!("lockdown-on-question"),
            tr!("lockdown-turn-on"),
            tr!("lockdown-on-body"),
        )
    } else {
        (
            tr!("lockdown-off-question"),
            tr!("lockdown-turn-off"),
            tr!("lockdown-off-body"),
        )
    };
    let choice = widgets::confirm_modal(
        ctx,
        widgets::ConfirmModal {
            id: "lockdown",
            title,
            cancel: tr!("cancel"),
            confirm,
            busy: state.operations.lockdown,
            confirm_enabled: state.can_change_lockdown(),
            width: widgets::DialogWidth::Standard,
        },
        |ui| {
            ui.add_space(theme::space::M);
            ui.add(egui::Label::new(body).wrap());
            if enabling {
                ui.add_space(theme::space::S);
                ui.add(egui::Label::new(lockdown_text(LockdownText::VirtualMachines)).wrap());
                ui.add_space(theme::space::S);
                ui.add(
                    egui::Label::new(
                        RichText::new(lockdown_text(LockdownText::WayOut))
                            .small()
                            .color(theme::palette().text_dim),
                    )
                    .wrap(),
                );
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            if state.startup_offered() {
                ui.add_space(theme::space::M);
                let mut wanted = state.startup.wanted;
                let label = if cfg!(windows) {
                    tr!("lockdown-start-with-windows")
                } else {
                    tr!("lockdown-start-at-sign-in")
                };
                if widgets::checkbox(ui, &mut wanted, label, !state.operations.lockdown).changed() {
                    actions.push(Action::Settings(
                        crate::state::SettingsAction::WantConnectAtSignIn(wanted),
                    ));
                }
            }
            if let Some(error) = &state.operation_error {
                ui.add(
                    egui::Label::new(RichText::new(state.text(error)).color(theme::error())).wrap(),
                );
            }
        },
    );
    match choice {
        widgets::ModalChoice::Cancel => actions.push(Action::Connection(
            crate::state::ConnectionAction::CancelLockdown,
        )),
        widgets::ModalChoice::Confirm => actions.push(Action::Connection(
            crate::state::ConnectionAction::ConfirmLockdown,
        )),
        widgets::ModalChoice::None => {}
    }
}

fn conflict_names(state: &State, names: &[String]) -> String {
    let mut visible = names
        .iter()
        .take(2)
        .map(|name| {
            let safe = display::safe_text(&state.text(name));
            let short: String = safe.chars().take(48).collect();
            if safe.chars().count() > 48 {
                format!("{short}…")
            } else {
                short
            }
        })
        .collect::<Vec<_>>();
    if names.len() > 2 {
        visible.push("…".to_owned());
    }
    visible.join(", ")
}

/// The confirmation's platform-specific lines: what loses the network,
/// and the way out, which on Unix is `sudo`.
fn lockdown_text(text: LockdownText) -> String {
    #[cfg(windows)]
    {
        match text {
            LockdownText::VirtualMachines => tr!("lockdown-virtual-machines"),
            LockdownText::WayOut => tr!("lockdown-way-out"),
        }
    }
    #[cfg(target_os = "linux")]
    {
        match text {
            LockdownText::VirtualMachines => tr!("lockdown-virtual-machines-linux"),
            LockdownText::WayOut => tr!("lockdown-way-out-linux"),
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = text;
        tr!("lockdown-unavailable")
    }
}

#[cfg(test)]
mod conflict_names_tests {
    use super::*;

    #[test]
    fn a_bypass_warning_does_not_claim_a_saved_kill_switch_is_already_installed() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let mut state = State::default();
                state.config_ready = true;
                state.helper_available = true;
                state.protection = Some(crate::worker::FULL_PROTECTION);
                state.status.state = ConnectionState::Connected;
                state.status.bypass_detected = true;
                for saved in [false, true] {
                    state.config.settings.kill_switch = saved;
                    let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                    let texts = screen.settle(|ui| show(ui, &state, &mut Vec::new()));
                    assert!(
                        texts
                            .iter()
                            .any(|(text, _)| *text == tr!("vpn-bypass-warning"))
                    );
                    assert_eq!(
                        texts
                            .iter()
                            .any(|(text, _)| *text == tr!("enable-kill-switch")),
                        !saved
                    );
                    if saved {
                        assert!(
                            texts
                                .iter()
                                .any(|(text, _)| text.contains(&tr!("next-connect-note")))
                        );
                    }
                }
            });
        }
    }

    #[test]
    fn the_startup_reminder_fits_and_its_buttons_work() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let mut state = State::default();
                state.config_ready = true;
                state.helper_available = true;
                state.protection = Some(crate::worker::FULL_PROTECTION);
                state.status.lockdown = true;
                state.settings.screen.autostart = Some(rosetun_shell::AutostartState::Off);
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(640.0, 640.0));
                let texts = screen.settle(|ui| show(ui, &state, &mut Vec::new()));
                for wanted in [
                    tr!("lockdown-startup-reminder"),
                    tr!("lockdown-startup-reminder-detail"),
                    tr!("connect-at-sign-in"),
                    tr!("dismiss"),
                ] {
                    let (_, rect) = texts.iter().find(|(text, _)| *text == wanted).unwrap();
                    assert!(
                        rect.left() >= 0.0 && rect.right() <= 640.0,
                        "{language:?}: {wanted} {rect:?}"
                    );
                }
                let mut actions = Vec::new();
                screen.click_text(&tr!("connect-at-sign-in"), |ui| {
                    show(ui, &state, &mut actions);
                });
                screen.click_text(&tr!("dismiss"), |ui| show(ui, &state, &mut actions));
                assert!(matches!(
                    actions.as_slice(),
                    [
                        Action::Settings(crate::state::SettingsAction::ConnectAtSignIn),
                        Action::Settings(crate::state::SettingsAction::HideStartupReminder)
                    ]
                ));
            });
        }
    }

    #[test]
    fn the_startup_reminder_opens_and_closes_without_a_jump() {
        for reduce_motion in [false, true] {
            i18n::in_language(i18n::Language::English, || {
                let mut state = State::default();
                state.config_ready = true;
                state.helper_available = true;
                state.protection = Some(crate::worker::FULL_PROTECTION);
                state.config.interface.reduce_motion = reduce_motion;
                state.settings.screen.autostart = Some(rosetun_shell::AutostartState::Off);
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                let hero = |texts: &crate::test_ui::Texts| {
                    let label = tr!("disconnected");
                    let (_, rect) = texts.iter().find(|(text, _)| *text == label).unwrap();
                    rect.top()
                };
                let closed = hero(&screen.settle(|ui| show(ui, &state, &mut Vec::new())));
                state.status.lockdown = true;
                let mut opening = Vec::new();
                for _ in 0..8 {
                    opening.push(hero(
                        &screen.run(Vec::new(), |ui| show(ui, &state, &mut Vec::new())),
                    ));
                }
                let open = opening[7];
                assert!(open > closed + 40.0, "{closed} {opening:?}");
                assert!(opening.is_sorted(), "{opening:?}");
                let between = |top: &f32| *top > closed + 1.0 && *top < open - 1.0;
                assert_eq!(opening.iter().any(between), !reduce_motion, "{opening:?}");

                state.config.interface.startup_reminder_hidden = true;
                let mut closing = Vec::new();
                for _ in 0..8 {
                    closing.push(hero(
                        &screen.run(Vec::new(), |ui| show(ui, &state, &mut Vec::new())),
                    ));
                }
                assert!(closing.iter().rev().is_sorted(), "{closing:?}");
                assert_eq!(closing.iter().any(between), !reduce_motion, "{closing:?}");
                assert!((closing[7] - closed).abs() < 0.5, "{closed} {closing:?}");
            });
        }
    }

    #[test]
    fn the_lockdown_dialog_offers_startup_only_where_it_is_missing() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let label = if cfg!(windows) {
                    tr!("lockdown-start-with-windows")
                } else {
                    tr!("lockdown-start-at-sign-in")
                };
                let mut state = State::default();
                state.config_ready = true;
                state.helper_available = true;
                state.lockdown_confirmation = Some(true);
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                for (autostart, offered) in [
                    (None, false),
                    (Some(rosetun_shell::AutostartState::Off), true),
                ] {
                    state.settings.screen.autostart = autostart;
                    let texts =
                        screen.settle(|ui| lockdown_dialog(ui.ctx(), &state, &mut Vec::new()));
                    assert_eq!(texts.iter().any(|(text, _)| *text == label), offered);
                }
                let mut actions = Vec::new();
                screen.click_text(&label, |ui| {
                    lockdown_dialog(ui.ctx(), &state, &mut actions);
                });
                assert!(matches!(
                    actions.as_slice(),
                    [Action::Settings(
                        crate::state::SettingsAction::WantConnectAtSignIn(false)
                    )]
                ));
            });
        }
    }

    #[test]
    fn limits_conflict_names_and_individual_name_lengths() {
        let state = State::default();
        assert_eq!(
            conflict_names(
                &state,
                &[
                    "Example VPN".into(),
                    "Example tunnel".into(),
                    "Third".into()
                ]
            ),
            "Example VPN, Example tunnel, …"
        );
        let long = "A".repeat(80);
        let clipped = conflict_names(&state, &[long]);
        assert_eq!(clipped.chars().count(), 49);
        assert!(clipped.ends_with('…'));
    }
}

#[cfg(test)]
mod update_strip_tests {
    use super::*;
    use crate::state::UpdateDownload;
    use crate::view::update_offer::{OfferButton, offer_buttons};

    fn offering(download: UpdateDownload) -> State {
        let mut state = State::default();
        state.config_ready = true;
        state.updates.newest_release = Some(rosetun_core::Release {
            version: "999.0.0-beta.10".into(),
            url: "https://example.com/release".into(),
            prerelease: true,
        });
        state.updates.download = download;
        state
    }

    fn ready() -> UpdateDownload {
        UpdateDownload::Ready(rosetun_core::DownloadedUpdate::for_tests(
            "999.0.0-beta.10",
            std::path::PathBuf::from("rosetun-setup.exe"),
        ))
    }

    #[test]
    fn the_offer_puts_the_next_step_first_and_github_always_in_reach() {
        let downloading = UpdateDownload::Downloading {
            version: "999.0.0-beta.10".into(),
            received: 1,
            total: None,
        };
        let windows = State::can_install_updates();
        for (download, expected) in [
            (
                UpdateDownload::Idle,
                if windows {
                    vec![
                        OfferButton::Download,
                        OfferButton::OpenPage,
                        OfferButton::Skip,
                    ]
                } else {
                    vec![OfferButton::OpenPage, OfferButton::Skip]
                },
            ),
            (
                downloading,
                if windows {
                    vec![OfferButton::Cancel, OfferButton::OpenPage]
                } else {
                    vec![OfferButton::OpenPage]
                },
            ),
            (
                ready(),
                if windows {
                    vec![
                        OfferButton::Install,
                        OfferButton::OpenPage,
                        OfferButton::Skip,
                    ]
                } else {
                    vec![OfferButton::OpenPage, OfferButton::Skip]
                },
            ),
        ] {
            assert_eq!(
                offer_buttons(&offering(download.clone())),
                expected,
                "{download:?}"
            );
        }
    }

    #[test]
    fn the_longest_offer_fits_the_smallest_window_in_both_languages() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let state = offering(ready());
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                let texts = screen.settle(|ui| update_strip(ui, &state, &mut Vec::new()));
                let mut labels = vec![tr!("update-open-page"), tr!("update-offer-skip")];
                if State::can_install_updates() {
                    labels.push(tr!("update-install"));
                    labels.push(tr!("update-ready"));
                }
                for label in labels {
                    let (_, rect) = texts
                        .iter()
                        .find(|(text, _)| *text == label)
                        .unwrap_or_else(|| panic!("{label:?} not drawn in {language:?}"));
                    assert!(
                        rect.left() >= 0.0 && rect.right() <= 960.0,
                        "{label:?} {rect:?} {language:?}"
                    );
                }
            });
        }
    }

    #[test]
    fn all_offer_notification_states_fit_the_window_in_both_languages() {
        let downloading = UpdateDownload::Downloading {
            version: "999.0.0-beta.10".into(),
            received: 45,
            total: Some(100),
        };
        let failed = UpdateDownload::Failed {
            version: "999.0.0-beta.10".into(),
            failure: crate::state::UpdateFailure::Download(
                rosetun_core::UpdateDownloadError::Mismatch,
            ),
        };
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                for (download, required_labels) in [
                    (
                        UpdateDownload::Idle,
                        if State::can_install_updates() {
                            vec![
                                tr!("update-download"),
                                tr!("update-open-page"),
                                tr!("update-offer-skip"),
                            ]
                        } else {
                            vec![tr!("update-open-page"), tr!("update-offer-skip")]
                        },
                    ),
                    (
                        downloading.clone(),
                        if State::can_install_updates() {
                            vec![
                                tr!("update-downloading-percent", percent = "45".to_string()),
                                tr!("cancel"),
                                tr!("update-open-page"),
                            ]
                        } else {
                            vec![tr!("update-open-page")]
                        },
                    ),
                    (
                        ready(),
                        if State::can_install_updates() {
                            vec![
                                tr!("update-ready"),
                                tr!("update-install"),
                                tr!("update-open-page"),
                                tr!("update-offer-skip"),
                            ]
                        } else {
                            vec![tr!("update-open-page"), tr!("update-offer-skip")]
                        },
                    ),
                    (
                        failed.clone(),
                        if State::can_install_updates() {
                            vec![
                                tr!("update-error-check"),
                                tr!("update-download"),
                                tr!("update-open-page"),
                                tr!("update-offer-skip"),
                            ]
                        } else {
                            vec![tr!("update-open-page"), tr!("update-offer-skip")]
                        },
                    ),
                ] {
                    for reduce_motion in [false, true] {
                        let mut state = offering(download.clone());
                        state.config.interface.reduce_motion = reduce_motion;
                        let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                        let texts = screen.settle(|ui| update_strip(ui, &state, &mut Vec::new()));
                        for label in &required_labels {
                            let (_, rect) = texts
                                .iter()
                                .find(|(text, _)| *text == *label)
                                .unwrap_or_else(|| {
                                    panic!("{label:?} not drawn in {language:?} for {download:?}")
                                });
                            assert!(
                                rect.left() >= 0.0 && rect.right() <= 960.0,
                                "{label:?} {rect:?} {language:?}"
                            );
                        }
                    }
                }
            });
        }
    }

    #[test]
    fn install_confirmation_dialog_fits_both_languages() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let mut actions = Vec::new();
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                let texts = screen.settle(|ui| {
                    crate::view::update_offer::install_dialog(ui.ctx(), &mut actions);
                });
                for label in [
                    tr!("update-install-confirm-title"),
                    tr!("update-install-confirm-body"),
                    tr!("cancel"),
                    tr!("update-install"),
                ] {
                    let (_, rect) = texts
                        .iter()
                        .find(|(text, _)| *text == label)
                        .unwrap_or_else(|| panic!("{label:?} not found in {language:?}"));
                    assert!(
                        rect.left() >= 0.0 && rect.right() <= 960.0,
                        "{label:?} {rect:?} {language:?}"
                    );
                }
            });
        }
    }

    #[test]
    fn connection_screen_warns_when_kill_switch_and_lockdown_are_unavailable() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let mut state = State::default();
                state.config_ready = true;
                state.helper_available = true;
                state.protection = Some(rosetun_config::ProtectionCapabilities::default());
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                let texts = screen.settle(|ui| show(ui, &state, &mut Vec::new()));
                assert!(
                    texts
                        .iter()
                        .any(|(text, _)| *text == tr!("protection-unavailable-direct-traffic")),
                    "{language:?}"
                );
                assert_eq!(
                    texts
                        .iter()
                        .any(|(text, _)| *text == tr!("macos-experimental-build")),
                    cfg!(target_os = "macos"),
                    "{language:?}"
                );

                state.protection = Some(crate::worker::FULL_PROTECTION);
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                let texts = screen.settle(|ui| show(ui, &state, &mut Vec::new()));
                assert!(
                    !texts
                        .iter()
                        .any(|(text, _)| *text == tr!("protection-unavailable-direct-traffic")),
                    "{language:?}"
                );
            });
        }
    }

    #[test]
    fn service_banner_warning_badge_is_centred_on_text() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let state = State::default();
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                let (texts, circles) = screen.settle_with_circles(|ui| {
                    service_banner(ui, &state);
                });
                let rect_of = |wanted: &str| {
                    texts
                        .iter()
                        .find(|(text, _)| text == wanted)
                        .unwrap_or_else(|| panic!("no text {wanted:?} in {language:?}"))
                        .1
                };
                let title = rect_of(&tr!("service-down-title"));
                let body = rect_of(&tr!("service-down-body"));
                let (ring, _) = circles
                    .iter()
                    .find(|(_, radius)| (*radius - 13.0).abs() < 0.01)
                    .expect("warning ring is painted");
                assert!(ring.x < title.left(), "ring stands left of the text");
                let offset = (ring.y - title.union(body).center().y).abs();
                assert!(offset <= 1.0, "{language:?}: ring offset {offset}");
            });
        }
    }
}
