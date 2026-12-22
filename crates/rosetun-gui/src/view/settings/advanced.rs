use super::*;

pub(super) fn advanced(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    xray(ui, state, actions);
    ui.add_space(theme::space::M);
    fragment(ui, state, actions);
    #[cfg(windows)]
    {
        ui.add_space(theme::space::M);
        server_access(ui, state, actions);
        ui.add_space(theme::space::M);
        widgets::settings_card(ui, |card| {
            let active = state.virtual_networks();
            let mut enabled = active.unwrap_or(false);
            if card
                .toggle(
                    tr!("virtual-networks"),
                    Some(&tr!("lockdown")),
                    tr!("virtual-networks-detail"),
                    &mut enabled,
                    active.is_some() && state.can_change_lockdown(),
                )
                .changed()
            {
                actions.push(Action::Connection(
                    crate::state::ConnectionAction::SetVirtualNetworks(enabled),
                ));
            }
        });
    }
}

#[cfg(windows)]
fn server_access(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    use crate::state::ConnectionAction;

    widgets::settings_card(ui, |card| {
        let Some(active) = state.server_ports() else {
            card.toggle(
                tr!("server-access"),
                Some(&tr!("lockdown")),
                tr!("server-access-unavailable"),
                &mut false,
                false,
            );
            return;
        };
        let open = !active.is_empty();
        let editable = state.can_change_lockdown();
        let mut value = if open {
            active
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            state
                .settings
                .screen
                .server_ports
                .clone()
                .unwrap_or_else(|| "25565".to_owned())
        };
        let parsed = rosetun_ipc::parse_server_ports(&value);
        let valid = parsed.is_some();
        let mut enabled = open;
        if card
            .toggle(
                tr!("server-access"),
                Some(&tr!("lockdown")),
                tr!("server-access-detail"),
                &mut enabled,
                editable && (open || valid),
            )
            .changed()
        {
            let ports = if enabled { parsed } else { Some(Vec::new()) };
            if let Some(ports) = ports {
                actions.push(Action::Connection(ConnectionAction::SetServerPorts(ports)));
            }
        }
        let hint = if open {
            tr!("server-ports-locked")
        } else if valid {
            tr!("server-ports-hint")
        } else {
            tr!("server-ports-invalid")
        };
        card.nested_field_row(tr!("server-ports"), &hint, editable && !open, |ui| {
            if ui
                .add(
                    widgets::TextField::new(&mut value)
                        .width(200.0)
                        .enabled(editable && !open)
                        .invalid(!valid),
                )
                .changed()
            {
                actions.push(Action::Connection(ConnectionAction::EditServerPorts(value)));
            }
        });
    });
}

pub(super) fn fragment(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    let xray_off = state.config.settings.xray == XrayUse::Off;
    let editable = state.can_edit_settings() && !xray_off;
    let enabled = state.config.settings.tls_fragment.enabled;
    widgets::settings_card(ui, |card| {
        let mut on = enabled;
        let detail = if xray_off {
            tr!("fragment-needs-xray")
        } else {
            tr!("fragment-detail")
        };
        if card
            .toggle(
                tr!("fragment-title"),
                Some(&tr!("xray-engine-direct")),
                detail,
                &mut on,
                editable,
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetTlsFragment(on),
            ));
        }
        if enabled {
            card.body(|ui| {
                fragment_form(ui, state, editable, actions);
            });
        }
    });
}

fn fragment_form(ui: &mut egui::Ui, state: &mut State, editable: bool, actions: &mut Vec<Action>) {
    let saved = state.config.settings.tls_fragment;
    let form = &mut state.settings.screen;
    let parsed = form.parsed_fragment(saved.enabled);
    let labels = [
        tr!("fragment-packets"),
        tr!("fragment-length"),
        tr!("fragment-interval"),
    ];
    let label_width = labels
        .iter()
        .map(|label| {
            ui.painter()
                .layout_no_wrap(
                    label.to_string(),
                    egui::TextStyle::Body.resolve(ui.style()),
                    theme::palette().text,
                )
                .size()
                .x
        })
        .fold(0.0, f32::max);
    let input_width = (ui.available_width() - label_width - 16.0).clamp(120.0, 300.0);
    egui::Grid::new("fragment_settings_fields")
        .num_columns(2)
        .spacing([16.0, 10.0])
        .show(ui, |ui| {
            for (label, value, hint, tooltip, failure) in [
                (
                    &labels[0],
                    &mut form.fragment_packets,
                    constants::FRAGMENT_PACKETS_PLACEHOLDER,
                    tr!("fragment-packets-hint"),
                    rosetun_core::FragmentInputError::InvalidPackets,
                ),
                (
                    &labels[1],
                    &mut form.fragment_length,
                    constants::FRAGMENT_LENGTH_PLACEHOLDER,
                    tr!("fragment-length-hint"),
                    rosetun_core::FragmentInputError::InvalidLength,
                ),
                (
                    &labels[2],
                    &mut form.fragment_interval,
                    constants::FRAGMENT_INTERVAL_PLACEHOLDER,
                    tr!("fragment-interval-hint"),
                    rosetun_core::FragmentInputError::InvalidInterval,
                ),
            ] {
                ui.label(label.as_str());
                let field = widgets::TextField::new(value)
                    .hint(hint)
                    .width(input_width)
                    .enabled(editable)
                    .invalid(parsed.as_ref().err() == Some(&failure));
                if ui.add(field).on_hover_text(tooltip).changed() {
                    form.fragment_dirty = true;
                }
                ui.end_row();
            }
        });
    if let Err(error) = &parsed {
        ui.colored_label(
            theme::error(),
            errors::fragment_input(i18n::language(), error),
        );
    }
    ui.add_space(theme::space::S);
    if widgets::button_fill(
        ui,
        tr!("save"),
        editable && parsed.is_ok_and(|fragment| fragment != saved),
    )
    .clicked()
    {
        actions.push(Action::Settings(
            crate::state::SettingsAction::SaveTlsFragment,
        ));
    }
    ui.add_space(theme::space::S);
}

pub(super) fn xray(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    widgets::settings_card(ui, |card| {
        card.row(tr!("xray-title"), Some(&tr!("xray-detail")), |_| {});
        card.body(|ui| {
            let selected = state.config.settings.xray;
            for (index, setting, title, detail) in [
                (0, XrayUse::Auto, tr!("xray-auto"), tr!("xray-auto-detail")),
                (1, XrayUse::Off, tr!("xray-off"), tr!("xray-off-detail")),
                (
                    2,
                    XrayUse::Always,
                    tr!("xray-always"),
                    tr!("xray-always-detail"),
                ),
            ] {
                let width = ui.available_width();
                let response = widgets::radio_card(
                    ui,
                    ("xray-setting", index),
                    width,
                    selected == setting,
                    state.can_edit_settings(),
                    &title,
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&title).strong());
                            if setting == XrayUse::Auto {
                                ui.colored_label(
                                    theme::palette().accent_light,
                                    tr!("xray-recommended"),
                                );
                            }
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(&detail)
                                    .small()
                                    .color(theme::palette().text_dim),
                            )
                            .wrap(),
                        );
                    },
                );
                if response.clicked() && selected != setting {
                    actions.push(Action::Settings(crate::state::SettingsAction::SetXray(
                        setting,
                    )));
                }
                ui.add_space(theme::space::S);
            }
            if selected == XrayUse::Off {
                let count = state.xray_reality_count();
                if count > 0 {
                    ui.add(
                        egui::Label::new(
                            RichText::new(i18n::xray_off_warning(count))
                                .small()
                                .color(theme::error()),
                        )
                        .wrap(),
                    );
                    ui.add_space(theme::space::S);
                }
            }
            if let Some(status) = state.visible_status().filter(|status| {
                matches!(
                    status.state,
                    ConnectionState::Connected | ConnectionState::Reconnecting
                )
            }) {
                let node = state.running_node();
                // No server name here: providers often name nodes by their address,
                // and this screen ends up in screenshots.
                let current = if status.xray {
                    match node {
                        Some(node)
                            if matches!(
                                &node.stream.transport,
                                rosetun_config::Transport::Xhttp { .. }
                            ) =>
                        {
                            tr!("xray-current-xhttp-direct")
                        }
                        Some(node) if matches!(&node.stream.tls, TlsMode::Reality(_)) => {
                            tr!("xray-current-reality-direct")
                        }
                        _ => {
                            tr!("xray-current-direct")
                        }
                    }
                } else {
                    tr!("xray-current-singbox")
                };
                ui.add(
                    egui::Label::new(
                        RichText::new(current)
                            .small()
                            .color(theme::palette().text_dim),
                    )
                    .wrap(),
                );
            }
        });
    });
}

pub(super) fn service(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let running = state.helper_available;
    let color = if running {
        theme::connected()
    } else {
        theme::error()
    };
    let mut detail = tr!("service-detail").to_owned();
    if running && let Some(version) = &state.helper_version {
        detail.push('\n');
        detail.push_str(&i18n::helper_version(&state.text(version)));
    }
    widgets::settings_card(ui, |card| {
        card.row_with_title(
            |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = theme::space::XS;
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                    let label = ui.colored_label(color, tr!("service-label"));
                    ui.colored_label(
                        color,
                        if running {
                            tr!("service-running")
                        } else {
                            tr!("service-stopped")
                        },
                    );
                    ui.painter().circle_filled(
                        egui::pos2(dot.center().x, label.rect.center().y),
                        5.0,
                        color,
                    );
                });
            },
            Some(&detail),
            |_| {},
        );
    });
    ui.add_space(theme::space::L);
    widgets::settings_card(ui, |card| {
        let checked = state.system_checks.checked_at.map_or_else(
            || tr!("system-check-never"),
            |at| {
                tr!(
                    "system-check-last",
                    when = i18n::updated_ago(at, now_unix())
                )
            },
        );
        card.row(tr!("system-check-title"), Some(&checked), |ui| {
            if widgets::outline_button(
                ui,
                if state.system_checks.checking {
                    tr!("system-check-running")
                } else {
                    tr!("system-check-run")
                },
                !state.system_checks.checking,
            )
            .clicked()
            {
                actions.push(Action::CheckSystem);
            }
        });
        if let Some(results) = &state.system_checks.results {
            for result in results {
                let title = match result.kind {
                    CheckKind::Clock => tr!("system-check-clock"),
                    CheckKind::Proxy => tr!("system-check-proxy"),
                    CheckKind::PacketInterceptor => tr!("system-check-packet-linux"),
                    CheckKind::OtherVpn => tr!("system-check-vpn"),
                    CheckKind::DnsSubstitution => tr!("system-check-dns"),
                };
                let (icon, color) = match result.status {
                    CheckStatus::Ok => (Icon::Check, theme::connected()),
                    CheckStatus::Warning => (Icon::Warning, theme::warning()),
                    CheckStatus::Unavailable | CheckStatus::Skipped => {
                        (Icon::Unknown, theme::palette().text_dim)
                    }
                };
                let detail = i18n::check_detail(result);
                let rect = card.row_with_title(
                    |ui| {
                        ui.horizontal(|ui| {
                            let size = ui.text_style_height(&egui::TextStyle::Body);
                            let (rect, _) = ui
                                .allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
                            if ui.is_rect_visible(rect) {
                                icons::paint(ui.painter(), rect.center(), icon, color);
                            }
                            ui.label(title);
                        });
                    },
                    Some(&detail),
                    |_| {},
                );
                if let Some(hint) = i18n::check_hint(result) {
                    card.hover_hint(rect, &hint);
                }
            }
        } else {
            card.row(tr!("system-check-intro"), None, |_| {});
        }
    });
    ui.add_space(theme::space::L);
    widgets::settings_card(ui, |card| {
        card.row(tr!("log-title"), Some(&tr!("log-detail")), |ui| {
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            ui.horizontal(|ui| {
                #[cfg(any(windows, target_os = "linux"))]
                if widgets::outline_button(
                    ui,
                    if state.settings.screen.report_running {
                        tr!("report-collecting")
                    } else {
                        tr!("report-save")
                    },
                    state.can_save_report(),
                )
                .clicked()
                {
                    actions.push(Action::Settings(crate::state::SettingsAction::SaveReport));
                }
                if widgets::outline_button(ui, tr!("open-folder"), state.can_edit_settings())
                    .clicked()
                {
                    actions.push(Action::Settings(crate::state::SettingsAction::OpenFolder(
                        AboutFolder::Config,
                    )));
                }
            });
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            let _ = ui;
        });
        #[cfg(any(windows, target_os = "linux"))]
        if state.settings.screen.report_saved.is_some() {
            card.row(tr!("report-saved"), None, |ui| {
                if widgets::outline_button(ui, tr!("report-show-in-folder"), true).clicked() {
                    actions.push(Action::Settings(
                        crate::state::SettingsAction::ShowReportFolder,
                    ));
                }
            });
        }
        let settings = &state.config.settings;
        let now = now_unix();
        let mut on = settings.verbose_log_active(now);
        let detail = if on {
            let hours = settings
                .verbose_log_until
                .unwrap_or(now)
                .saturating_sub(now)
                .div_ceil(3600);
            i18n::verbose_log_on_detail(hours)
        } else {
            tr!("verbose-log-off-detail").to_owned()
        };
        if card
            .toggle(
                tr!("verbose-log"),
                None,
                &detail,
                &mut on,
                state.can_edit_settings(),
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetVerboseLog(on),
            ));
        }
    });
    ui.add_space(theme::space::L);
    widgets::settings_card(ui, |card| {
        card.row(
            tr!("reset-settings"),
            Some(&tr!("reset-settings-detail")),
            |ui| {
                let allowed = state.can_reset_settings();
                let response = widgets::outline_button(
                    ui,
                    RichText::new(tr!("reset-to-default")).color(theme::error()),
                    allowed,
                );
                if response.clicked() {
                    actions.push(Action::Settings(
                        crate::state::SettingsAction::RequestResetSettings,
                    ));
                }
                if !allowed {
                    response.on_disabled_hover_text(tr!("reset-disconnect-first"));
                }
            },
        );
    });
}

/// One line under a failed lookup that points to the DNS check.
pub(crate) fn dns_hint(ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    ui.horizontal_wrapped(|ui| {
        ui.colored_label(theme::warning(), tr!("system-check-dns-hint"));
        if ui.link(tr!("system-check-more")).clicked() {
            actions.push(Action::ShowSystemChecks);
        }
    });
}

pub(crate) fn reset_dialog(ctx: &egui::Context, state: &State, actions: &mut Vec<Action>) {
    let choice = widgets::confirm_modal(
        ctx,
        widgets::ConfirmModal {
            id: "reset_settings",
            title: tr!("reset-settings-question"),
            cancel: tr!("cancel"),
            confirm: tr!("reset-to-default"),
            busy: state.settings_busy_shown(state.frame_time()),
            confirm_enabled: state.can_reset_settings(),
            width: widgets::DialogWidth::Standard,
        },
        |ui| {
            ui.add_space(theme::space::M);
            ui.add(egui::Label::new(tr!("reset-settings-body")).wrap());
        },
    );
    match choice {
        widgets::ModalChoice::Cancel => actions.push(Action::Settings(
            crate::state::SettingsAction::CancelResetSettings,
        )),
        widgets::ModalChoice::Confirm => actions.push(Action::Settings(
            crate::state::SettingsAction::ConfirmResetSettings,
        )),
        widgets::ModalChoice::None => {}
    }
}
