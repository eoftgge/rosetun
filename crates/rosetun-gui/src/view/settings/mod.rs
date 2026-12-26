mod about;
mod advanced;
mod connection;
#[cfg(test)]
mod tests;

use eframe::egui::{self, RichText};
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use rosetun_config::QuitAction;
use rosetun_config::{
    AccentPreset, ConnectionMode, ConnectionState, DelayMode, LanguageSetting, LocalProxySettings,
    TlsMode, XrayUse,
};
use rosetun_core::{CheckKind, CheckStatus, DnsPreset};

use crate::brand;
use crate::errors;
use crate::icons::{self, Icon};
use crate::state::{AboutFolder, Action, SettingsSection, State, now_unix};
use crate::{constants, i18n, theme, widgets};

use about::about;
#[cfg(test)]
use about::update_status;
#[cfg(test)]
use advanced::xray;
use advanced::{advanced, service};
pub(crate) use advanced::{dns_hint, reset_dialog};
pub(crate) use connection::delay_mode_hint;
#[cfg(test)]
pub(crate) use connection::delay_mode_label;
use connection::{connection, connection_mode, delay_mode, dns};
#[cfg(test)]
use connection::{local_proxy_note, parse_local_proxy_port};

/// The narrowest drop-down of a settings row; longer choices widen it.
const MIN_CHOICE_WIDTH: f32 = 200.0;

pub(crate) fn show(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    if !state.config_ready {
        ui.colored_label(theme::palette().text_dim, tr!("loading"));
        return;
    }
    let shown = widgets::appear_progress(
        ui.ctx(),
        egui::Id::unique("settings_section_appear"),
        state.settings.screen.section,
        state.config.interface.reduce_motion,
    );
    widgets::appear(ui, shown, |ui| match state.settings.screen.section {
        SettingsSection::General => general(ui, state, actions),
        SettingsSection::Connection => {
            connection_mode(ui, state, actions);
            ui.add_space(theme::space::M);
            connection(ui, state, actions);
        }
        SettingsSection::Network => {
            dns(ui, state, actions);
            ui.add_space(theme::space::M);
            delay_mode(ui, state, actions);
        }
        SettingsSection::Advanced => advanced(ui, state, actions),
        SettingsSection::Service => service(ui, state, actions),
        SettingsSection::About => about(ui, state, actions),
    });
    settings_pending_notice(ui.ctx(), state, actions);
}

fn settings_pending_notice(ctx: &egui::Context, state: &State, actions: &mut Vec<Action>) {
    let reduce_motion = state.config.interface.reduce_motion;
    if state.settings_have_live_apply() {
        let text = tr!("changes-not-applied");
        let apply_now = tr!("apply-now");
        let apply_hint = tr!("apply-hint-live");
        if widgets::pending_notice(
            ctx,
            Some(widgets::PendingNotice {
                text: &text,
                apply: Some(widgets::NoticeAction {
                    label: &apply_now,
                    hint: Some(&apply_hint),
                    enabled: true,
                }),
                secondary: None,
            }),
            reduce_motion,
        ) == Some(widgets::PendingNoticeClick::Apply)
        {
            actions.push(Action::Session(crate::state::SessionAction::Apply));
        }
        return;
    }
    if state.settings_need_reconnect() {
        let can_reconnect = state.can_reconnect();
        let text = if can_reconnect {
            tr!("reconnect-needed")
        } else {
            tr!("next-connect")
        };
        let reconnect_label = tr!("reconnect");
        let reconnect_hint = tr!("reconnect-hint");
        if widgets::pending_notice(
            ctx,
            Some(widgets::PendingNotice {
                text: &text,
                apply: can_reconnect.then_some(widgets::NoticeAction {
                    label: &reconnect_label,
                    hint: Some(&reconnect_hint),
                    enabled: true,
                }),
                secondary: None,
            }),
            reduce_motion,
        ) == Some(widgets::PendingNoticeClick::Apply)
        {
            actions.push(Action::Connection(
                crate::state::ConnectionAction::Reconnect,
            ));
        }
        return;
    }
    widgets::pending_notice(ctx, None, reduce_motion);
}

fn general(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    widgets::settings_card(ui, |card| {
        let zoom_hint = if cfg!(target_os = "macos") {
            tr!("zoom-hint-macos")
        } else {
            tr!("zoom-hint")
        };
        card.row(tr!("scale"), Some(&zoom_hint), |ui| {
            let scales: Vec<_> = rosetun_core::INTERFACE_SCALES
                .into_iter()
                .map(|percent| (percent, i18n::scale(percent)))
                .collect();
            let options: Vec<_> = scales
                .iter()
                .map(|(percent, label)| (*percent, label.as_str()))
                .collect();
            if let Some(percent) = widgets::segmented(
                ui,
                "interface_scale",
                state.config.interface.scale_percent,
                &options,
                false,
                state.can_edit_settings(),
            ) {
                actions.push(Action::Settings(
                    crate::state::SettingsAction::SetInterfaceScale(percent),
                ));
            }
        });
        card.row(tr!("language-title"), None, |ui| {
            let saved = state.config.interface.language;
            let mut selected = saved;
            let languages: Vec<_> = std::iter::once(LanguageSetting::System)
                .chain(
                    i18n::LANGUAGES
                        .iter()
                        .map(|info| LanguageSetting::from_language(info.language)),
                )
                .collect();
            let labels = languages.iter().map(|language| language_label(*language));
            let width = widgets::drop_down_width(ui, labels, MIN_CHOICE_WIDTH);
            ui.add_enabled_ui(state.can_edit_settings(), |ui| {
                widgets::drop_down(
                    ui,
                    "interface_language",
                    Some(width),
                    language_label(selected),
                    |ui| {
                        for language in languages {
                            ui.selectable_value(&mut selected, language, language_label(language));
                        }
                    },
                );
            });
            if selected != saved && state.can_edit_settings() {
                actions.push(Action::Settings(crate::state::SettingsAction::SetLanguage(
                    selected,
                )));
            }
        });
        card.row(tr!("accent-title"), None, |ui| {
            let options: Vec<_> = AccentPreset::ALL
                .into_iter()
                .map(|accent| {
                    let palette = theme::palette_of(accent);
                    widgets::Swatch {
                        value: accent,
                        label: accent_label(accent),
                        fill: palette.accent_base,
                        ring: palette.card,
                    }
                })
                .collect();
            ui.horizontal(|ui| {
                if let Some(accent) = widgets::swatches(
                    ui,
                    "interface_accent",
                    state.config.interface.accent,
                    &options,
                    state.can_edit_settings(),
                ) {
                    actions.push(Action::Settings(crate::state::SettingsAction::SetAccent(
                        accent,
                    )));
                }
                // Rose and Graphite rose share the accent; the name tells them apart.
                ui.label(
                    RichText::new(accent_label(state.config.interface.accent))
                        .color(theme::palette().text_muted),
                );
            });
        });
        card.row(tr!("country-markers"), None, |ui| {
            if let Some(show) = widgets::segmented(
                ui,
                "country_markers",
                state.config.interface.show_country_flags,
                &[(true, tr!("country-flags")), (false, tr!("country-codes"))],
                false,
                state.can_edit_settings(),
            ) {
                actions.push(Action::Settings(
                    crate::state::SettingsAction::SetShowCountryFlags(show),
                ));
            }
        });
        let mut reduce_motion = state.config.interface.reduce_motion;
        if card
            .toggle(
                tr!("reduce-motion"),
                None,
                tr!("reduce-motion-detail"),
                &mut reduce_motion,
                state.can_edit_settings(),
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetReduceMotion(reduce_motion),
            ));
        }
    });
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        ui.add_space(theme::space::L);
        desktop(ui, state, actions);
    }
}

fn language_label(setting: LanguageSetting) -> String {
    setting.language().map_or_else(
        || tr!("language-system"),
        |language| language.info().native_name.to_owned(),
    )
}

fn accent_label(accent: AccentPreset) -> String {
    match accent {
        AccentPreset::Rose => tr!("accent-rose"),
        AccentPreset::RoseGarden => tr!("accent-rose-garden"),
        AccentPreset::RosePine => tr!("accent-rose-pine"),
        AccentPreset::RosePineDawn => tr!("accent-rose-pine-dawn"),
        AccentPreset::CatppuccinMocha => tr!("accent-catppuccin-mocha"),
        AccentPreset::TokyoNight => tr!("accent-tokyo-night"),
        AccentPreset::Kanagawa => tr!("accent-kanagawa"),
        AccentPreset::Everforest => tr!("accent-everforest"),
        AccentPreset::PureBlack => tr!("accent-pure-black"),
        AccentPreset::OneLight => tr!("accent-one-light"),
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn quit_action_label(action: QuitAction) -> String {
    match action {
        QuitAction::Ask => tr!("quit-action-ask"),
        QuitAction::Disconnect => tr!("quit-action-disconnect"),
        QuitAction::KeepConnected => tr!("quit-action-keep"),
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn desktop(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    widgets::settings_card(ui, |card| {
        let editable = state.can_edit_settings();
        let started = state.settings.screen.autostart;
        let mut autostart = started == Some(rosetun_shell::AutostartState::On);
        if card
            .toggle(
                if cfg!(windows) {
                    tr!("start-with-windows")
                } else {
                    tr!("start-at-sign-in")
                },
                None,
                if started == Some(rosetun_shell::AutostartState::OtherCopy) {
                    tr!("start-other-copy-detail")
                } else if cfg!(target_os = "macos") {
                    tr!("start-at-sign-in-macos-detail")
                } else {
                    tr!("start-with-windows-detail")
                },
                &mut autostart,
                editable && started.is_some(),
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetAutostart(autostart),
            ));
        }
        let mut close_to_tray = state.config.interface.close_to_tray;
        if card
            .toggle(
                if cfg!(target_os = "macos") {
                    tr!("keep-in-menu-bar")
                } else {
                    tr!("keep-in-tray")
                },
                None,
                if cfg!(target_os = "macos") {
                    tr!("keep-in-menu-bar-detail")
                } else {
                    tr!("keep-in-tray-detail")
                },
                &mut close_to_tray,
                editable,
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetCloseToTray(close_to_tray),
            ));
        }
        card.row(tr!("quit-action"), None, |ui| {
            let saved = state.config.interface.quit_action;
            let mut selected = saved;
            let choices = [
                QuitAction::Ask,
                QuitAction::Disconnect,
                QuitAction::KeepConnected,
            ];
            let labels = choices.map(quit_action_label);
            let width = widgets::drop_down_width(ui, labels, MIN_CHOICE_WIDTH);
            ui.add_enabled_ui(editable, |ui| {
                widgets::drop_down(
                    ui,
                    "quit_action",
                    Some(width),
                    quit_action_label(selected),
                    |ui| {
                        for action in choices {
                            ui.selectable_value(&mut selected, action, quit_action_label(action));
                        }
                    },
                );
            });
            if selected != saved && editable {
                actions.push(Action::Settings(crate::state::SettingsAction::SetOnQuit(
                    selected,
                )));
            }
        });
        #[cfg(any(windows, target_os = "linux"))]
        let mut notifications = state.config.interface.notifications;
        #[cfg(any(windows, target_os = "linux"))]
        if card
            .toggle(
                tr!("notifications"),
                None,
                tr!("notifications-detail"),
                &mut notifications,
                editable,
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetNotifications(notifications),
            ));
        }
    });
}

/// Wide enough for five digits.
const LOCAL_PROXY_PORT_WIDTH: f32 = 96.0;
