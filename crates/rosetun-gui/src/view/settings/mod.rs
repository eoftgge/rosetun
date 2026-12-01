mod about;
mod advanced;
mod connection;
#[cfg(test)]
mod tests;

use eframe::egui::{self, RichText};
#[cfg(any(windows, target_os = "linux"))]
use rosetun_config::QuitAction;
use rosetun_config::{
    AccentPreset, ConnectionMode, ConnectionState, DelayMode, LanguageSetting, LocalProxySettings,
    TlsMode, XrayUse,
};
use rosetun_core::{CheckKind, CheckStatus, DnsPreset};

use crate::brand;
use crate::errors;
use crate::icons::{self, Icon};
use crate::state::{AboutFolder, Action, SessionPart, SettingsSection, State, now_unix};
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
            ui.add_space(theme::space::M);
            delay_mode(ui, state, actions);
        }
        SettingsSection::Network => dns(ui, state, actions),
        SettingsSection::Advanced => advanced(ui, state, actions),
        SettingsSection::Service => service(ui, state, actions),
        SettingsSection::About => about(ui, state, actions),
    });
    settings_reconnect_notice(ui.ctx(), state);
}

fn settings_reconnect_notice(ctx: &egui::Context, state: &State) {
    if !state.settings_need_reconnect() {
        return;
    }
    let text = tr!("next-connect");
    widgets::action_notice(ctx, "settings_reconnect_notice", &text, &[]);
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
                actions.push(Action::SetInterfaceScale(percent));
            }
        });
        card.row(tr!("language-title"), None, |ui| {
            let saved = state.config.interface.language;
            let mut selected = saved;
            ui.add_enabled_ui(state.can_edit_settings(), |ui| {
                widgets::drop_down(
                    ui,
                    "interface_language",
                    Some(200.0),
                    language_label(selected),
                    |ui| {
                        let languages = i18n::LANGUAGES
                            .iter()
                            .map(|info| LanguageSetting::from_language(info.language));
                        for language in std::iter::once(LanguageSetting::System).chain(languages) {
                            ui.selectable_value(&mut selected, language, language_label(language));
                        }
                    },
                );
            });
            if selected != saved && state.can_edit_settings() {
                actions.push(Action::SetLanguage(selected));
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
                    actions.push(Action::SetAccent(accent));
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
                actions.push(Action::SetShowCountryFlags(show));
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
            actions.push(Action::SetReduceMotion(reduce_motion));
        }
    });
    #[cfg(any(windows, target_os = "linux"))]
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

#[cfg(any(windows, target_os = "linux"))]
fn quit_action_label(action: QuitAction) -> String {
    match action {
        QuitAction::Ask => tr!("quit-action-ask"),
        QuitAction::Disconnect => tr!("quit-action-disconnect"),
        QuitAction::KeepConnected => tr!("quit-action-keep"),
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn desktop(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    widgets::settings_card(ui, |card| {
        let editable = state.can_edit_settings();
        let mut autostart = state.settings.screen.autostart.unwrap_or(false);
        if card
            .toggle(
                if cfg!(windows) {
                    tr!("start-with-windows")
                } else {
                    tr!("start-at-sign-in")
                },
                None,
                tr!("start-with-windows-detail"),
                &mut autostart,
                editable && state.settings.screen.autostart.is_some(),
            )
            .changed()
        {
            actions.push(Action::SetAutostart(autostart));
        }
        let mut close_to_tray = state.config.interface.close_to_tray;
        if card
            .toggle(
                tr!("keep-in-tray"),
                None,
                tr!("keep-in-tray-detail"),
                &mut close_to_tray,
                editable,
            )
            .changed()
        {
            actions.push(Action::SetCloseToTray(close_to_tray));
        }
        card.row(tr!("quit-action"), None, |ui| {
            let saved = state.config.interface.quit_action;
            let mut selected = saved;
            ui.add_enabled_ui(editable, |ui| {
                widgets::drop_down(
                    ui,
                    "quit_action",
                    Some(240.0),
                    quit_action_label(selected),
                    |ui| {
                        for action in [
                            QuitAction::Ask,
                            QuitAction::Disconnect,
                            QuitAction::KeepConnected,
                        ] {
                            ui.selectable_value(&mut selected, action, quit_action_label(action));
                        }
                    },
                );
            });
            if selected != saved && editable {
                actions.push(Action::SetOnQuit(selected));
            }
        });
        let mut notifications = state.config.interface.notifications;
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
            actions.push(Action::SetNotifications(notifications));
        }
    });
}

/// Wide enough for five digits.
const LOCAL_PROXY_PORT_WIDTH: f32 = 96.0;

/// TUN or the system proxy, and in the proxy mode its port and who may use it.
/// The proxy's rows open and close as other sections do, and the caption fades
/// "Not applied · Apply" under a setting that a running session can pick up right away.
fn apply_note(ui: &mut egui::Ui, state: &State, part: SessionPart, actions: &mut Vec<Action>) {
    if !state.session_up() || !state.pending_reconnect(part) || !state.can_apply() {
        return;
    }
    let muted = theme::palette().text_muted;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.label(RichText::new(tr!("apply-on-leave")).small().color(muted));
        ui.label(RichText::new(tr!("apply-separator")).small().color(muted));
        let hint = tr!("apply-hint-live");
        if widgets::link(ui, &tr!("apply-now"), true)
            .on_hover_text(hint)
            .clicked()
        {
            actions.push(Action::Apply);
        }
    });
}
