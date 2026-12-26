use super::*;

pub(super) fn about(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    widgets::settings_card(ui, |card| {
        card.body(|ui| {
            ui.horizontal(|ui| {
                let (emblem, _) =
                    ui.allocate_exact_size(egui::vec2(56.0, 56.0), egui::Sense::hover());
                brand::paint_emblem(ui.painter(), emblem);
                ui.add_space(theme::space::L);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(constants::BRAND)
                            .font(egui::FontId::new(
                                theme::font::BRAND_ABOUT,
                                egui::FontFamily::Name(theme::BRAND_FONT.into()),
                            ))
                            .color(theme::palette().text),
                    );
                    let version = i18n::about_version(
                        env!("CARGO_PKG_VERSION"),
                        state
                            .helper_available
                            .then_some(state.helper_version.as_deref())
                            .flatten(),
                    );
                    ui.label(
                        RichText::new(version)
                            .small()
                            .color(theme::palette().text_muted),
                    );
                    if cfg!(target_os = "macos") {
                        ui.label(
                            RichText::new(tr!("macos-experimental-build"))
                                .small()
                                .color(theme::palette().text_dim),
                        );
                    }
                });
            });
        });
    });
    ui.add_space(theme::SECTION_GAP);
    widgets::settings_card(ui, |card| {
        card.header(|ui| {
            ui.label(
                RichText::new(tr!("updates-title"))
                    .font(theme::font::title())
                    .color(theme::palette().text),
            );
            if let Some(release) = state.available_update() {
                ui.add_space(theme::space::L);
                let width = ui.available_width();
                egui::Frame::new()
                    .fill(theme::palette().input)
                    .stroke(egui::Stroke::new(
                        theme::stroke::HAIRLINE,
                        theme::palette().accent_dark,
                    ))
                    .corner_radius(theme::RADIUS)
                    .inner_margin(theme::margin::same(theme::space::L))
                    .show(ui, |ui| {
                        ui.set_min_width((width - 32.0).max(0.0));
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = theme::space::M;
                            let (icon, _) = ui
                                .allocate_exact_size(egui::vec2(32.0, 32.0), egui::Sense::hover());
                            let center = icon.center();
                            let painter = ui.painter();
                            painter.circle_stroke(
                                center,
                                15.5,
                                egui::Stroke::new(
                                    theme::stroke::HAIRLINE,
                                    theme::palette().accent_base,
                                ),
                            );
                            for (start, end) in [
                                (
                                    egui::pos2(center.x, center.y + 7.0),
                                    egui::pos2(center.x, center.y - 7.0),
                                ),
                                (
                                    egui::pos2(center.x - 5.0, center.y - 2.0),
                                    egui::pos2(center.x, center.y - 7.0),
                                ),
                                (
                                    egui::pos2(center.x + 5.0, center.y - 2.0),
                                    egui::pos2(center.x, center.y - 7.0),
                                ),
                            ] {
                                painter.line_segment(
                                    [start, end],
                                    egui::Stroke::new(
                                        theme::stroke::GLYPH,
                                        theme::palette().accent_light,
                                    ),
                                );
                            }
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(i18n::update_available(&release.version))
                                        .font(theme::font::title())
                                        .color(theme::palette().text),
                                );
                                let detail = format!(
                                    "{}{}",
                                    if release.prerelease {
                                        tr!("update-prerelease")
                                    } else {
                                        String::new()
                                    },
                                    if State::can_install_updates() {
                                        tr!("update-installer-checked")
                                    } else {
                                        tr!("update-installer-detail")
                                    },
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(detail)
                                            .small()
                                            .color(theme::palette().text_muted),
                                    )
                                    .wrap(),
                                );
                                if let Some((status, color)) =
                                    crate::view::update_offer::offer_status(state)
                                {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(status).small().color(color),
                                        )
                                        .wrap(),
                                    );
                                }
                                ui.add_space(theme::space::S);
                                ui.horizontal_wrapped(|ui| {
                                    let buttons = crate::view::update_offer::offer_buttons(state);
                                    for (index, button) in buttons.iter().enumerate() {
                                        crate::view::update_offer::offer_button(
                                            ui,
                                            state,
                                            release,
                                            *button,
                                            index == 0,
                                            false,
                                            actions,
                                        );
                                    }
                                });
                            });
                        });
                    });
            }
        });
        let (status, detail) = update_status(state, now_unix(), i18n::language());
        card.row(&status, Some(&detail), |ui| {
            let response =
                widgets::outline_button(ui, tr!("check-updates-now"), state.can_check_updates());
            if response.clicked() {
                actions.push(Action::Updates(crate::state::UpdatesAction::CheckNow));
            }
            if state.update_check_blocked_by_connection() {
                response.on_disabled_hover_text(tr!("check-updates-unavailable"));
            }
        });
        let mut check_updates = state.config.interface.check_updates;
        if card
            .toggle(
                tr!("check-updates"),
                None,
                tr!("check-updates-detail"),
                &mut check_updates,
                state.can_edit_settings(),
            )
            .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetCheckUpdates(check_updates),
            ));
        }
    });
    ui.add_space(theme::SECTION_GAP);
    sponsors(ui, state, actions);
    widgets::settings_card(ui, |card| {
        if let Some(folder) = &state.settings.screen.config_folder {
            about_path(
                card,
                state,
                &tr!("configuration-folder"),
                folder.to_string_lossy().as_ref(),
                AboutFolder::Config,
                actions,
            );
            let log = folder.join(constants::LOG_FILE_NAME);
            about_path(
                card,
                state,
                &tr!("log-file"),
                log.to_string_lossy().as_ref(),
                AboutFolder::Config,
                actions,
            );
        }
        if let Some(folder) = &state.settings.screen.licenses_folder {
            about_path(
                card,
                state,
                &tr!("licenses-folder"),
                folder.to_string_lossy().as_ref(),
                AboutFolder::Licenses,
                actions,
            );
        }
    });
    ui.add_space(theme::SECTION_GAP);
    ui.add(
        egui::Label::new(
            RichText::new(tr!("license-notice"))
                .small()
                .color(theme::palette().text_dim),
        )
        .wrap(),
    );
}

/// Nothing at all until there is a sponsor to show.
fn sponsors(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    if state.can_load_sponsors() {
        actions.push(Action::Updates(crate::state::UpdatesAction::LoadSponsors));
    }
    let current: Vec<_> = state.sponsors(now_unix()).collect();
    let id = egui::Id::unique("sponsors");
    let progress = widgets::reveal_progress(
        ui.ctx(),
        id.with("open"),
        !current.is_empty(),
        state.config.interface.reduce_motion,
    );
    if current.is_empty() {
        return;
    }
    widgets::reveal_full(ui, id, progress, |ui| {
        widgets::settings_card(ui, |card| {
            card.header(|ui| {
                ui.label(
                    RichText::new(tr!("sponsors-title"))
                        .font(theme::font::title())
                        .color(theme::palette().text),
                );
                ui.label(
                    RichText::new(tr!("sponsors-detail"))
                        .small()
                        .color(theme::palette().text_muted),
                );
            });
            for sponsor in current {
                let text = sponsor.text(i18n::language().code());
                card.row(&sponsor.name, Some(text), |ui| {
                    let label = tr!("open-link");
                    let response = widgets::link(ui, &label, true).on_hover_text(&sponsor.url);
                    let spoken = format!("{label} {}", sponsor.name);
                    response
                        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Link, true, &spoken));
                    if response.clicked() {
                        crate::display::open_web_link(ui.ctx(), &sponsor.url);
                    }
                });
            }
        });
        // The section adds the spacing between items below itself.
        ui.add_space(theme::SECTION_GAP - ui.spacing().item_spacing.y);
    });
}

fn status_argument<'a>(name: &'static str, value: &'a str) -> fluent_bundle::FluentArgs<'a> {
    let mut args = fluent_bundle::FluentArgs::new();
    args.set(name, value);
    args
}

pub(super) fn update_status(state: &State, now: u64, language: i18n::Language) -> (String, String) {
    use crate::i18n::tr_in;
    let empty = fluent_bundle::FluentArgs::new();
    let age = state
        .config
        .interface
        .last_update_check
        .map(|timestamp| i18n::updated_ago_in(language, timestamp, now));
    if state.updates.update_check_pending {
        return (
            tr_in(language, "update-checking", &empty),
            tr_in(language, "update-checking-detail", &empty),
        );
    }
    if state.updates.update_check_failed {
        let detail = if state.config.interface.check_updates {
            tr_in(language, "update-failed-detail", &empty)
        } else {
            tr_in(language, "update-check-manually", &empty)
        };
        return (tr_in(language, "update-failed", &empty), detail);
    }
    if !state.config.interface.check_updates {
        let detail = age.as_ref().map_or_else(
            || tr_in(language, "update-check-manually", &empty),
            |age| {
                tr_in(
                    language,
                    "update-last-checked",
                    &status_argument("age", age),
                )
            },
        );
        return (tr_in(language, "update-checks-off", &empty), detail);
    }
    if let Some(release) = &state.updates.newest_release {
        if state.available_update().is_none() {
            let detail = age.as_ref().map_or_else(
                || tr_in(language, "update-skipped-next", &empty),
                |age| {
                    tr_in(
                        language,
                        "update-skipped-detail",
                        &status_argument("age", age),
                    )
                },
            );
            return (
                tr_in(
                    language,
                    "update-skipped",
                    &status_argument("version", &release.version),
                ),
                detail,
            );
        }
        let detail = age.as_ref().map_or_else(
            || tr_in(language, "update-not-checked-detail", &empty),
            |age| tr_in(language, "update-checked", &status_argument("age", age)),
        );
        return (tr_in(language, "update-found", &empty), detail);
    }
    match age {
        Some(age) => (
            tr_in(language, "update-up-to-date", &empty),
            tr_in(language, "update-checked", &status_argument("age", &age)),
        ),
        None => (
            tr_in(language, "update-not-checked", &empty),
            tr_in(language, "update-not-checked-detail", &empty),
        ),
    }
}

fn about_path(
    card: &mut widgets::SettingsCard<'_>,
    state: &State,
    label: &str,
    path: &str,
    folder: AboutFolder,
    actions: &mut Vec<Action>,
) {
    let path = state.text(path);
    card.row_with_title(
        |ui| {
            ui.label(RichText::new(label).color(theme::palette().text));
            ui.add(
                egui::Label::new(
                    RichText::new(&path)
                        .small()
                        .color(theme::palette().text_dim),
                )
                .truncate(),
            )
            .on_hover_text(&path);
        },
        None,
        |ui| {
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            if widgets::outline_button(ui, tr!("open-folder"), state.can_open_folders()).clicked() {
                actions.push(Action::Settings(crate::state::SettingsAction::OpenFolder(
                    folder,
                )));
            }
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            let _ = (ui, actions, folder);
        },
    );
}
