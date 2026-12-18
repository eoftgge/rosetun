use super::*;

const DELAY_URL_WIDTH: f32 = 260.0;

pub(super) fn connection_mode(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    let editable = state.can_edit_settings();
    let mode = state.config.settings.connection_mode;
    let proxy = mode == ConnectionMode::SystemProxy;
    let reduce_motion = state.config.interface.reduce_motion;
    let id = egui::Id::unique("connection_mode");
    let rows_id = id.with("proxy_rows");
    let rows_open = widgets::reveal_progress(ui.ctx(), rows_id, proxy, reduce_motion);
    let saved = state.config.settings.local_proxy;
    let detail = state.connection_mode_detail();
    let detail_shown =
        widgets::appear_progress(ui.ctx(), id.with("detail"), &detail, reduce_motion);
    let note_id = id.with("note");
    let note = local_proxy_note(state, saved);
    let note_open = widgets::reveal_progress(ui.ctx(), note_id, note.is_some(), reduce_motion);
    // A note that is no longer true closes showing its last words.
    let note = match note {
        Some(note) => {
            ui.data_mut(|data| data.insert_temp(note_id, note.clone()));
            note
        }
        None => ui
            .data(|data| data.get_temp::<String>(note_id))
            .unwrap_or_default(),
    };
    widgets::settings_card(ui, |card| {
        card.row_with_title(
            |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = theme::space::XXS;
                    ui.label(RichText::new(tr!("connection-mode")).color(theme::palette().text));
                    widgets::appear(ui, detail_shown, |ui| {
                        widgets::row_detail(ui, &detail, false);
                    });
                });
            },
            None,
            |ui| {
                let tun_label = tr!("connection-mode-tun");
                let proxy_label = tr!("connection-mode-proxy");
                let proxy_blocked = state.system_proxy_blocked_by_rules();
                let proxy_hint = tr!("connection-mode-proxy-rules-hint");
                let options = [
                    widgets::SegmentOption {
                        value: ConnectionMode::Tun,
                        label: &tun_label,
                        enabled: true,
                        hint: None,
                    },
                    widgets::SegmentOption {
                        value: ConnectionMode::SystemProxy,
                        label: &proxy_label,
                        enabled: !proxy_blocked,
                        hint: proxy_blocked.then_some(proxy_hint.as_str()),
                    },
                ];
                if let Some(chosen) = widgets::segmented_options(
                    ui,
                    "connection_mode",
                    mode,
                    &options,
                    false,
                    editable,
                ) {
                    actions.push(Action::Settings(
                        crate::state::SettingsAction::SetConnectionMode(chosen),
                    ));
                }
            },
        );
        // Closing rows stay on screen for a moment, and take no more input.
        let editable = editable && proxy;
        let form = &mut state.settings.screen;
        card.reveal(rows_id, rows_open, |card| {
            if !form.local_proxy_port_dirty {
                form.local_proxy_port = saved.port.to_string();
            }
            let parsed = parse_local_proxy_port(&form.local_proxy_port);
            let invalid = parsed.is_none().then(|| tr!("local-proxy-port-invalid"));
            card.field_row(tr!("local-proxy-port"), invalid.as_deref(), |ui| {
                let response = ui.add(
                    widgets::TextField::new(&mut form.local_proxy_port)
                        .width(LOCAL_PROXY_PORT_WIDTH)
                        .enabled(editable)
                        .invalid(parsed.is_none()),
                );
                if response.changed() {
                    form.local_proxy_port_dirty = true;
                }
                if response.lost_focus()
                    && let Some(port) = parsed
                {
                    form.local_proxy_port_dirty = false;
                    actions.push(Action::Settings(
                        crate::state::SettingsAction::SetLocalProxyPort(port),
                    ));
                }
            });
            let mut share = saved.share_on_lan;
            if card
                .toggle(
                    tr!("share-on-lan"),
                    None,
                    tr!("share-on-lan-detail"),
                    &mut share,
                    editable,
                )
                .changed()
            {
                actions.push(Action::Settings(
                    crate::state::SettingsAction::SetShareOnLan(share),
                ));
            }
            card.reveal(note_id, note_open, |card| {
                card.body(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(note.as_str())
                                .small()
                                .color(theme::palette().text_dim),
                        )
                        .wrap(),
                    );
                });
            });
        });
    });
}

/// How the delay on the connection screen is measured. A choice is saved at
/// once and a running session measures again.
pub(super) fn delay_mode(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    let mode = state.config.interface.delay_mode;
    let editable = state.can_edit_settings();
    let saved_url = state.config.interface.delay_url.clone();
    widgets::settings_card(ui, |card| {
        card.row_with_title(
            |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = theme::space::XXS;
                    ui.label(RichText::new(tr!("delay")).color(theme::palette().text));
                    widgets::row_detail(ui, &delay_mode_hint(mode), false);
                });
            },
            None,
            |ui| {
                let options = DelayMode::ALL.map(|choice| (choice, delay_mode_label(choice)));
                if let Some(chosen) =
                    widgets::segmented(ui, "delay_mode", mode, &options, false, editable)
                {
                    actions.push(Action::Settings(
                        crate::state::SettingsAction::SetDelayMode(chosen),
                    ));
                }
            },
        );
        let form = &mut state.settings.screen;
        if !form.delay_url_dirty {
            form.delay_url = saved_url.clone().unwrap_or_default();
        }
        let parsed = rosetun_config::validate_delay_url(&form.delay_url);
        let detail = match &parsed {
            Ok(_) => tr!("delay-url-hint"),
            Err(_) => tr!("delay-url-invalid"),
        };
        let invalid = parsed.is_err();
        card.row_with_title(
            |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = theme::space::XXS;
                    ui.label(RichText::new(tr!("delay-url")).color(theme::palette().text));
                    if invalid {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&detail)
                                    .small()
                                    .color(theme::palette().warning()),
                            )
                            .wrap(),
                        );
                    } else {
                        widgets::row_detail(ui, &detail, false);
                    }
                });
            },
            None,
            |ui| {
                let response = ui.add(
                    widgets::TextField::new(&mut form.delay_url)
                        .hint("https://cp.cloudflare.com/generate_204")
                        .width(DELAY_URL_WIDTH)
                        .enabled(editable)
                        .invalid(invalid),
                );
                if response.changed() {
                    form.delay_url_dirty = true;
                }
                let committed = response.lost_focus()
                    || (response.has_focus()
                        && ui.input(|input| input.key_pressed(egui::Key::Enter)));
                if committed && let Ok(valid_url) = parsed {
                    form.delay_url_dirty = false;
                    if valid_url != saved_url {
                        actions.push(Action::Settings(crate::state::SettingsAction::SetDelayUrl(
                            valid_url,
                        )));
                    }
                }
            },
        );
    });
}

/// The name of a way to measure the delay.
pub(crate) fn delay_mode_label(mode: DelayMode) -> String {
    match mode {
        DelayMode::Full => tr!("delay-mode-full"),
        DelayMode::Repeated => tr!("delay-mode-repeated"),
    }
}

/// What a way of measuring the delay means, in one thought: the detail of the
/// setting and the hover hint of the delay on the connection screen.
pub(crate) fn delay_mode_hint(mode: DelayMode) -> String {
    match mode {
        DelayMode::Full => tr!("delay-mode-full-hint"),
        DelayMode::Repeated => tr!("delay-mode-repeated-hint"),
    }
}

/// `None` for what the port field holds and cannot be saved.
pub(super) fn parse_local_proxy_port(text: &str) -> Option<u16> {
    rosetun_core::parse_local_proxy_port(text)
}

/// What the user has to know or do about the proxy right now: where other devices
/// find it, or that the desktop's settings are theirs to set.
pub(super) fn local_proxy_note(state: &State, saved: LocalProxySettings) -> Option<String> {
    let local = format!("127.0.0.1:{}", saved.port);
    if state.system_proxy.failed {
        return Some(tr!("system-proxy-failed", address = local));
    }
    if state.system_proxy.manual {
        return Some(tr!("system-proxy-manual", address = local));
    }
    if !saved.share_on_lan {
        return None;
    }
    if state.lockdown_active() && !state.lockdown_lan_open() {
        return Some(tr!("share-on-lan-lockdown"));
    }
    Some(match state.system_proxy.lan_address {
        Some(address) => tr!(
            "share-on-lan-address",
            address = std::net::SocketAddr::new(address, saved.port).to_string()
        ),
        None => tr!("share-on-lan-no-address"),
    })
}

pub(super) fn connection(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    widgets::settings_card(ui, |card| {
        let editable = state.can_edit_settings();
        let mut connect_on_start = state.config.interface.connect_on_start;
        if card
            .toggle(
                tr!("connect-on-start"),
                None,
                tr!("connect-on-start-detail"),
                &mut connect_on_start,
                editable,
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetConnectOnStart(connect_on_start),
            ));
        }
        let lockdown = state.lockdown_active();
        let kill_switch_unavailable = state.kill_switch_unavailable();
        let mut kill_switch =
            !kill_switch_unavailable && (state.config.settings.kill_switch || lockdown);
        if card
            .toggle_with(
                tr!("kill-switch"),
                None,
                if kill_switch_unavailable {
                    tr!("kill-switch-unavailable")
                } else if lockdown {
                    tr!("kill-switch-lockdown")
                } else {
                    state.kill_switch_detail()
                },
                widgets::RowOptions::default(),
                &mut kill_switch,
                state.config_ready
                    && !kill_switch_unavailable
                    && !state.operations.kill_switch
                    && !state.operations.helper
                    && !lockdown,
            )
            .changed()
        {
            actions.push(Action::Connection(
                crate::state::ConnectionAction::SetKillSwitch(kill_switch),
            ));
        }
        let mut lockdown_on = lockdown;
        if card
            .toggle_with(
                tr!("lockdown"),
                None,
                if lockdown && state.lockdown_unavailable() {
                    tr!("lockdown-boot-unavailable")
                } else if state.lockdown_unavailable() {
                    tr!("lockdown-unavailable")
                } else {
                    tr!("lockdown-detail")
                },
                widgets::RowOptions {
                    nested: true,
                    ..widgets::RowOptions::default()
                },
                &mut lockdown_on,
                state.can_change_lockdown(),
            )
            .changed()
        {
            actions.push(Action::Connection(
                crate::state::ConnectionAction::RequestLockdown(lockdown_on),
            ));
        }
        let mut allow_lan = state.config.settings.allow_lan;
        if card
            .toggle(
                tr!("allow-lan"),
                None,
                tr!("allow-lan-detail"),
                &mut allow_lan,
                editable,
            )
            .on_hover_text(tr!("allow-lan-hint"))
            .changed()
        {
            actions.push(Action::Settings(crate::state::SettingsAction::SetAllowLan(
                allow_lan,
            )));
        }
        let lan_on = state.config.settings.allow_lan;
        let mut private_networks = state.config.settings.private_networks;
        if card
            .toggle_with(
                tr!("private-networks"),
                None,
                if lan_on {
                    tr!("private-networks-detail")
                } else {
                    tr!("private-networks-needs-lan")
                },
                widgets::RowOptions {
                    nested: true,
                    ..widgets::RowOptions::default()
                },
                &mut private_networks,
                editable && lan_on,
            )
            .on_hover_text(if lan_on {
                tr!("private-networks-hint")
            } else {
                tr!("private-networks-needs-lan")
            })
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetPrivateNetworks(private_networks),
            ));
        }
        if state.outside_scope && state.lockdown_active() {
            card.body(|ui| {
                ui.label(
                    RichText::new(tr!("lockdown-outside-scope"))
                        .small()
                        .color(theme::palette().accent_light),
                );
            });
        }
        if state.lockdown_lan_kept && state.lockdown_active() {
            card.body(|ui| {
                ui.label(
                    RichText::new(tr!("lockdown-lan-kept"))
                        .small()
                        .color(theme::palette().accent_light),
                );
            });
        }
        let mut auto_reconnect = state.config.settings.auto_reconnect;
        if card
            .toggle(
                tr!("auto-reconnect"),
                None,
                tr!("auto-reconnect-detail"),
                &mut auto_reconnect,
                editable,
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetAutoReconnect(auto_reconnect),
            ));
        }
        let mut auto_update_subscriptions = state.config.interface.auto_update_subscriptions;
        let mut auto_update_lists = state.config.interface.auto_update_lists;
        let mut subscriptions_via_vpn = state.config.interface.subscriptions_via_vpn;
        if card
            .toggle(
                tr!("subscriptions-via-vpn"),
                None,
                tr!("subscriptions-via-vpn-detail"),
                &mut subscriptions_via_vpn,
                editable,
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetSubscriptionsViaVpn(subscriptions_via_vpn),
            ));
        }
        if card
            .toggle(
                tr!("auto-update-subscriptions"),
                None,
                tr!("auto-update-subscriptions-detail"),
                &mut auto_update_subscriptions,
                editable,
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetAutoUpdateSubscriptions(auto_update_subscriptions),
            ));
        }
        if card
            .toggle(
                tr!("auto-update-lists"),
                None,
                tr!("auto-update-lists-detail"),
                &mut auto_update_lists,
                editable,
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetAutoUpdateLists(auto_update_lists),
            ));
        }
        let interval_hours = state.config.interface.list_auto_update_hours;
        let interval_enabled = editable && auto_update_lists;
        let interval_hint = if auto_update_lists {
            tr!("list-auto-update-interval-detail")
        } else {
            tr!("list-auto-update-interval-disabled")
        };
        card.nested_field_row(
            tr!("list-auto-update-interval"),
            &interval_hint,
            interval_enabled,
            |ui| {
                if let Some(hours) = widgets::segmented(
                    ui,
                    "list_auto_update_hours",
                    interval_hours,
                    &[
                        (6, tr!("list-interval-6h")),
                        (12, tr!("list-interval-12h")),
                        (24, tr!("list-interval-24h")),
                        (48, tr!("list-interval-48h")),
                        (168, tr!("list-interval-7d")),
                    ],
                    false,
                    interval_enabled,
                ) {
                    actions.push(Action::Settings(
                        crate::state::SettingsAction::SetListAutoUpdateHours(hours),
                    ));
                }
            },
        );
    });
}

pub(super) fn dns(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    widgets::settings_card(ui, |card| {
        card.row(
            tr!("dns-through-tunnel"),
            Some(&tr!("dns-explanation")),
            |_| {},
        );
        card.body(|ui| {
            let editable = state.can_edit_settings();
            let selected = state.settings.screen.parsed_dns().map_or_else(
                |_| DnsPreset::matching(&state.config.settings.dns),
                |dns| DnsPreset::matching(&dns),
            );
            let custom = state.settings.screen.custom_dns;
            let custom_title = tr!("dns-custom");
            let custom_detail = tr!("dns-custom-detail");
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = theme::space::S;
                let width = (ui.available_width() - 3.0 * theme::space::S) / 4.0;
                let inner_width = (width - 2.0 * theme::space::M).max(0.0);
                let row_height = constants::DNS_PRESETS
                    .into_iter()
                    .chain(std::iter::once((
                        custom_title.as_str(),
                        custom_detail.as_str(),
                    )))
                    .map(|(title, detail)| dns_choice_height(ui, inner_width, title, detail))
                    .fold(0.0_f32, f32::max);
                let size = egui::vec2(width, row_height);
                for (index, (preset, (name, address))) in DnsPreset::ALL
                    .into_iter()
                    .zip(constants::DNS_PRESETS)
                    .enumerate()
                {
                    if dns_choice(
                        ui,
                        index,
                        size,
                        selected == Some(preset) && !custom,
                        editable,
                        name,
                        address,
                    )
                    .clicked()
                    {
                        actions.push(Action::Settings(
                            crate::state::SettingsAction::SetDnsPreset(preset),
                        ));
                    }
                }
                if dns_choice(
                    ui,
                    "custom",
                    size,
                    custom,
                    editable,
                    &custom_title,
                    &custom_detail,
                )
                .clicked()
                {
                    actions.push(Action::Settings(
                        crate::state::SettingsAction::SelectCustomDns,
                    ));
                }
            });
            let form_id = ui.scope_id().with("custom_dns_form");
            let progress = widgets::reveal_progress(
                ui.ctx(),
                form_id.with("open"),
                custom,
                state.config.interface.reduce_motion,
            );
            widgets::reveal_full(ui, form_id, progress, |ui| {
                widgets::appear(ui, progress, |ui| {
                    ui.add_enabled_ui(custom, |ui| {
                        ui.add_space(theme::space::L);
                        dns_form(ui, state, actions);
                    });
                });
            });
            ui.add_space(theme::space::M);
            ui.label(
                RichText::new(tr!("dns-reachable"))
                    .small()
                    .color(theme::palette().text_dim),
            );
        });
    });
}

pub(super) fn dns_choice_height(ui: &egui::Ui, inner_width: f32, title: &str, detail: &str) -> f32 {
    let title_height = ui
        .painter()
        .layout(
            title.to_owned(),
            theme::font::semibold(theme::font::CAPTION),
            theme::palette().text,
            inner_width,
        )
        .size()
        .y;
    let detail_height = ui
        .painter()
        .layout(
            detail.to_owned(),
            egui::TextStyle::Small.resolve(ui.style()),
            theme::palette().text_dim,
            inner_width,
        )
        .size()
        .y;
    title_height + ui.spacing().item_spacing.y + detail_height
}

fn dns_choice(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash,
    size: egui::Vec2,
    selected: bool,
    enabled: bool,
    title: &str,
    detail: &str,
) -> egui::Response {
    widgets::choice_card(ui, id, size.x, selected, enabled, title, |ui| {
        let content_height = dns_choice_height(ui, ui.available_width(), title, detail);
        let top_pad = ((size.y - content_height) / 2.0).max(0.0);
        ui.set_min_height(size.y);
        ui.vertical_centered(|ui| {
            if top_pad > 0.0 {
                ui.add_space(top_pad);
            }
            ui.label(
                RichText::new(title)
                    .font(theme::font::semibold(theme::font::CAPTION))
                    .color(theme::palette().text),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(detail)
                        .small()
                        .color(theme::palette().text_dim),
                )
                .wrap(),
            );
        });
    })
}

fn dns_form(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    let editable = state.can_edit_settings();
    let form = &mut state.settings.screen;
    let label_width = [
        tr!("resolver-ip"),
        tr!("tls-name"),
        tr!("port"),
        tr!("dns-path"),
    ]
    .into_iter()
    .map(|label| {
        ui.painter()
            .layout_no_wrap(
                label,
                egui::TextStyle::Body.resolve(ui.style()),
                theme::palette().text,
            )
            .size()
            .x
    })
    .fold(0.0, f32::max);
    let input_width = (ui.available_width() - label_width - 16.0).clamp(120.0, 300.0);
    let parsed = form.parsed_dns();
    egui::Grid::new("dns_settings_fields")
        .num_columns(2)
        .spacing([16.0, 10.0])
        .show(ui, |ui| {
            for (label, value, hint, failure) in [
                (
                    tr!("resolver-ip"),
                    &mut form.server,
                    "",
                    rosetun_core::DnsInputError::InvalidServer,
                ),
                (
                    tr!("tls-name"),
                    &mut form.server_name,
                    "",
                    rosetun_core::DnsInputError::InvalidServerName,
                ),
                (
                    tr!("port"),
                    &mut form.port,
                    constants::PORT_PLACEHOLDER,
                    rosetun_core::DnsInputError::InvalidPort,
                ),
                (
                    tr!("dns-path"),
                    &mut form.path,
                    constants::DNS_PATH_PLACEHOLDER,
                    rosetun_core::DnsInputError::InvalidPath,
                ),
            ] {
                ui.label(label);
                let field = widgets::TextField::new(value)
                    .hint(hint)
                    .width(input_width)
                    .enabled(editable)
                    .invalid(parsed.as_ref().err() == Some(&failure));
                if ui.add(field).changed() {
                    form.dirty = true;
                }
                ui.end_row();
            }
        });
    if let Err(error) = &parsed {
        ui.colored_label(theme::error(), errors::dns_input(i18n::language(), error));
    }
    ui.add_space(theme::space::S);
    if widgets::button_fill(
        ui,
        tr!("save"),
        editable && parsed.is_ok_and(|dns| dns != state.config.settings.dns),
    )
    .clicked()
    {
        actions.push(Action::Settings(crate::state::SettingsAction::SaveDns));
    }
}
