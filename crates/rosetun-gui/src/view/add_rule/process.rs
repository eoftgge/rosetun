use super::*;

/// A process row's tile: the program's icon, else a letter on a colour.
struct ProcessTile<'a> {
    letter: &'a str,
    fill: Color32,
    icon: Option<&'a Path>,
}

pub(super) fn process_input(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    actions: &mut Vec<Action>,
) -> bool {
    let width = ui.available_width();
    let input = ui
        .add_enabled_ui(!dialog.busy, |ui| {
            widgets::search_field(ui, &mut dialog.process_filter, &tr!("find-app"), width)
        })
        .inner;
    if dialog.focus_input {
        input.request_focus();
        dialog.focus_input = false;
    }
    if cfg!(target_os = "linux") {
        destination_note(ui, tr!("rule-app-linux-rights"));
    } else if cfg!(target_os = "macos") {
        destination_note(ui, tr!("rule-app-macos-helpers"));
    }
    let folder_id = egui::Id::unique("rule_folder_choice");
    let folder_shown = widgets::reveal_progress(
        ui.ctx(),
        folder_id,
        !dialog.chosen.is_empty(),
        motion::reduced(),
    );
    widgets::reveal(ui, folder_id, folder_shown, |ui| {
        widgets::appear(ui, folder_shown, |ui| match_mode_choice(ui, dialog));
    });
    chosen_header(ui, dialog);
    process_list(ui, dialog, actions);
    dialog.process_rules().is_some()
}

/// Above the list, at the right: how many programs are ticked and a link that unticks them.
fn chosen_header(ui: &mut egui::Ui, dialog: &mut AddRuleDialog) {
    let count = dialog.chosen.len();
    egui::Sides::new().show(
        ui,
        |_| {},
        |ui| {
            if count == 0 {
                ui.label(
                    RichText::new(tr!("rule-list-none-selected"))
                        .small()
                        .color(theme::palette().text_dim),
                );
                return;
            }
            if widgets::link(ui, &tr!("rule-list-clear"), !dialog.busy).clicked() {
                dialog.clear_chosen();
            }
            ui.label(
                RichText::new(tr!("rule-list-selected", n = count.to_string()))
                    .small()
                    .color(theme::palette().accent_light),
            );
        },
    );
}

/// "Any folder" or "Only this folder", one for every ticked program. A file chosen by its
/// path is always for that folder, so the choice shows "Only this folder" and is unavailable
/// while only files are ticked.
fn match_mode_choice(ui: &mut egui::Ui, dialog: &mut AddRuleDialog) {
    let applies = dialog.folder_setting_applies();
    let available = applies && dialog.full_path_available();
    let shown = if applies {
        dialog.match_mode
    } else {
        ProcessMatchMode::Path
    };
    let choice = ui.scope(|ui| {
        widgets::segmented(
            ui,
            "process_match_mode",
            shown,
            &[
                (ProcessMatchMode::Name, tr!("match-any-folder")),
                (ProcessMatchMode::Path, tr!("match-this-folder")),
            ],
            true,
            available && !dialog.busy,
        )
    });
    choice.response.on_hover_text(if !applies {
        tr!("match-file-detail")
    } else if available {
        tr!("full-path-detail")
    } else {
        tr!("path-unavailable")
    });
    if let Some(mode) = choice.inner {
        dialog.set_process_match_mode(mode);
    }
}

/// The ticked programs the list does not show, then the running programs with windows, then
/// the other processes, both narrowed by the search, and "Other program…" last.
fn process_list(ui: &mut egui::Ui, dialog: &mut AddRuleDialog, actions: &mut Vec<Action>) {
    let filter = dialog.process_filter.trim().to_owned();
    let shown: Vec<usize> = dialog
        .processes
        .iter()
        .enumerate()
        .filter(|(_, group)| filter.is_empty() || process_matches_filter(group, &filter))
        .map(|(index, _)| index)
        .collect();
    let (running, other): (Vec<usize>, Vec<usize>) = shown
        .iter()
        .partition(|index| dialog.processes[**index].windowed);
    let mut name_counts = HashMap::new();
    for group in &dialog.processes {
        *name_counts
            .entry(group.name.to_ascii_lowercase())
            .or_insert(0_usize) += 1;
    }
    let typed_key = match rosetun_core::parse_process_input(&filter) {
        Ok(ProcessMatch::Name(name)) if !filter.is_empty() => Some(ProgramKey::of_name(&name)),
        Ok(ProcessMatch::Path(path)) if !filter.is_empty() => Some(ProgramKey::of_path(&path)),
        _ => None,
    };
    let manual = typed_key.as_ref().is_some_and(|key| !dialog.is_chosen(key))
        && !dialog
            .processes
            .iter()
            .any(|group| group.name.eq_ignore_ascii_case(&filter));
    let extras: Vec<&ChosenProgram> = dialog
        .chosen
        .iter()
        .filter(|program| {
            !dialog
                .processes
                .iter()
                .any(|group| group.key() == program.key)
        })
        .collect();
    let mut listed = None;
    let mut extra = None;
    let mut typed = false;
    #[cfg(windows)]
    let mut browse = false;
    egui::ScrollArea::vertical()
        .id_salt("running_processes")
        .max_height(ui.available_height())
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = PROCESS_ROW_GAP;
            if let Some(error) = &dialog.processes_error {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(error).small().color(theme::error()));
                    if widgets::link(ui, &tr!("retry"), !dialog.busy).clicked() {
                        actions.push(Action::Rules(crate::state::RulesAction::RefreshProcesses));
                    }
                });
            }
            if dialog.load_request.is_some() {
                ui.label(
                    RichText::new(tr!("loading-processes"))
                        .small()
                        .color(theme::palette().text_dim),
                );
            }
            for program in &extras {
                if extra_row(ui, program, !dialog.busy).changed() {
                    extra = Some(program.key.clone());
                }
            }
            if manual {
                let response = process_row(
                    ui,
                    ProcessRow {
                        name: &display::safe_text(&filter),
                        detail: Some(&tr!("typed-process")),
                        hover: None,
                        tile: ProcessTile {
                            letter: constants::EXPAND,
                            fill: theme::palette().border_strong,
                            icon: None,
                        },
                        checked: Some(false),
                    },
                    !dialog.busy,
                );
                typed = response.changed() && !dialog.busy;
            }
            for (title, indices) in [
                (tr!("processes-running"), &running),
                (tr!("processes-other", n = other.len().to_string()), &other),
            ] {
                if indices.is_empty() {
                    continue;
                }
                ui.add_space(theme::space::XS);
                ui.label(
                    RichText::new(title)
                        .small()
                        .color(theme::palette().text_dim),
                );
                for &index in indices {
                    let group = &dialog.processes[index];
                    let same_name = name_counts[&group.name.to_ascii_lowercase()] > 1;
                    if group_row(ui, dialog, group, same_name).changed() && !dialog.busy {
                        listed = Some(index);
                    }
                }
            }
            if shown.is_empty() && !manual && extras.is_empty() && dialog.processes_loaded {
                ui.label(
                    RichText::new(if filter.is_empty() {
                        tr!("no-running-processes")
                    } else {
                        tr!("no-processes-match")
                    })
                    .color(theme::palette().text_dim),
                );
            }
            #[cfg(windows)]
            {
                ui.add_space(theme::space::XS);
                let enabled = !dialog.busy && !dialog.browsing;
                browse = process_row(
                    ui,
                    ProcessRow {
                        name: &tr!("other-program"),
                        detail: None,
                        hover: None,
                        tile: ProcessTile {
                            letter: constants::EXPAND,
                            fill: theme::palette().border,
                            icon: None,
                        },
                        checked: None,
                    },
                    enabled,
                )
                .clicked()
                    && enabled;
            }
        });
    if let Some(index) = listed {
        dialog.toggle_listed(index);
    }
    if let Some(key) = extra
        && let Some(program) = dialog.chosen.iter().find(|program| program.key == key)
    {
        let program = program.clone();
        dialog.toggle_program(program);
    }
    if typed {
        dialog.toggle_typed();
    }
    #[cfg(windows)]
    if browse {
        actions.push(Action::Rules(crate::state::RulesAction::BrowseExecutable));
    }
}

/// A ticked program the list does not show: a file, a name typed in, or a program that has
/// closed since. A file shows its full path under the name, which says the rule is for
/// that file only.
fn extra_row(ui: &mut egui::Ui, program: &ChosenProgram, enabled: bool) -> egui::Response {
    let path = program
        .path
        .as_ref()
        .map(|path| display::safe_text(&path.to_string_lossy()));
    let detail = path.clone().unwrap_or_else(|| tr!("typed-process"));
    let name = display::safe_text(&program.name);
    let letter = display::safe_text(&tile_letter(&program.name));
    process_row(
        ui,
        ProcessRow {
            name: &name,
            detail: Some(&detail),
            hover: path.as_deref(),
            tile: ProcessTile {
                letter: &letter,
                fill: tile_color(&program.name),
                icon: program.path.as_deref(),
            },
            checked: Some(true),
        },
        enabled,
    )
}

/// One listed program: its name with the number of copies, and its path on hover. The path
/// is a second line only when another listed program has the same name.
fn group_row(
    ui: &mut egui::Ui,
    dialog: &AddRuleDialog,
    group: &ProcessGroup,
    same_name: bool,
) -> egui::Response {
    let path = group.path.as_ref().map_or_else(
        || tr!("path-unavailable"),
        |path| display::safe_text(&path.to_string_lossy()),
    );
    let name = if group.count > 1 {
        i18n::process_copies(&display::safe_text(&group.name), group.count)
    } else {
        display::safe_text(&group.name)
    };
    let letter = display::safe_text(&tile_letter(&group.name));
    let checked = dialog.is_chosen(&group.key());
    // Only this folder cannot take a program whose path is unknown.
    let allowed = group.path.is_some() || dialog.match_mode == ProcessMatchMode::Name || checked;
    process_row(
        ui,
        ProcessRow {
            name: &name,
            detail: (same_name || !allowed).then_some(path.as_str()),
            hover: Some(&path),
            tile: ProcessTile {
                letter: &letter,
                fill: tile_color(&group.name),
                icon: group.path.as_deref(),
            },
            checked: Some(checked),
        },
        !dialog.busy && allowed,
    )
}

/// What a row of the program list shows.
struct ProcessRow<'a> {
    name: &'a str,
    /// A second line under the name.
    detail: Option<&'a str>,
    hover: Option<&'a str>,
    tile: ProcessTile<'a>,
    /// A tick box at the row's left edge and the row lit as chosen; `None` for a row that
    /// is an action.
    checked: Option<bool>,
}

/// One row of the list. A click anywhere on a row with a tick box, or on the box, ticks it
/// or unticks it: the response then reports a change.
fn process_row(ui: &mut egui::Ui, row: ProcessRow<'_>, enabled: bool) -> egui::Response {
    let selected = row.checked == Some(true);
    let height = if row.detail.is_some() {
        PROCESS_ROW_HEIGHT_TWO_LINES
    } else {
        PROCESS_ROW_HEIGHT
    };
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), height),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let fill = if selected {
        theme::palette().input
    } else if response.hovered() && enabled {
        theme::palette().border
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect(
        rect,
        egui::CornerRadius::same(theme::RADIUS),
        fill,
        Stroke::new(
            theme::stroke::HAIRLINE,
            if selected {
                theme::palette().accent_dark
            } else {
                theme::palette().border
            },
        ),
        egui::StrokeKind::Inside,
    );
    let mut tile_left = rect.left() + PROCESS_ROW_INSET;
    let mut ticked = false;
    if let Some(mut checked) = row.checked {
        let tick_rect = egui::Rect::from_center_size(
            egui::pos2(tile_left + PROCESS_TICK_SIDE / 2.0, rect.center().y),
            egui::Vec2::splat(PROCESS_TICK_SIDE),
        );
        ticked = ui
            .scope_builder(egui::UiBuilder::new().max_rect(tick_rect), |ui| {
                ui.spacing_mut().interact_size = egui::Vec2::splat(PROCESS_TICK_SIDE);
                widgets::checkbox(ui, &mut checked, "", enabled).changed()
            })
            .inner;
        // The scope moved the cursor back to the bottom of the box, inside the row.
        ui.advance_cursor_after_rect(rect);
        tile_left += PROCESS_TICK_SIDE + PROCESS_ROW_INSET;
    }
    let tile_rect = egui::Rect::from_min_size(
        egui::pos2(tile_left, rect.center().y - PROCESS_TILE_SIDE / 2.0),
        egui::Vec2::splat(PROCESS_TILE_SIDE),
    );
    if !row
        .tile
        .icon
        .is_some_and(|path| crate::program_icons::paint(ui, tile_rect, PROCESS_TILE_SIDE, path))
    {
        ui.painter().rect_filled(
            tile_rect,
            egui::CornerRadius::same(theme::RADIUS),
            row.tile.fill,
        );
        ui.painter().text(
            tile_rect.center(),
            egui::Align2::CENTER_CENTER,
            row.tile.letter,
            theme::font::semibold(theme::font::CAPTION),
            Color32::WHITE,
        );
    }
    let text_left = tile_rect.right() + PROCESS_ROW_INSET;
    let text_painter = ui.painter().with_clip_rect(egui::Rect::from_min_max(
        egui::pos2(text_left, rect.top()),
        egui::pos2(rect.right() - PROCESS_ROW_INSET, rect.bottom()),
    ));
    let name_color = if !enabled {
        theme::disabled()
    } else if selected {
        theme::palette().accent_light
    } else {
        theme::palette().text
    };
    match row.detail {
        Some(detail) => {
            // The two lines are centred as one block: the name above the centre and the
            // detail below it left the pair a few points high.
            let name = text_painter.layout_no_wrap(
                row.name.to_owned(),
                theme::font::semibold(theme::font::CAPTION),
                name_color,
            );
            let detail = text_painter.layout_no_wrap(
                detail.to_owned(),
                egui::TextStyle::Small.resolve(ui.style()),
                theme::palette().text_dim,
            );
            let gap = theme::space::XXS;
            let top = rect.center().y - (name.size().y + gap + detail.size().y) / 2.0;
            let detail_top = top + name.size().y + gap;
            text_painter.galley(egui::pos2(text_left, top), name, name_color);
            text_painter.galley(
                egui::pos2(text_left, detail_top),
                detail,
                theme::palette().text_dim,
            );
        }
        None => {
            text_painter.text(
                egui::pos2(text_left, rect.center().y),
                egui::Align2::LEFT_CENTER,
                row.name,
                theme::font::semibold(theme::font::CAPTION),
                name_color,
            );
        }
    }
    let mut response = match row.hover {
        Some(hover) => response.on_hover_text(hover),
        None => response,
    };
    if row.checked.is_some() && enabled && (ticked || response.clicked()) {
        response.mark_changed();
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

pub(super) fn tile_letter(name: &str) -> String {
    name.chars()
        .next()
        .unwrap_or('?')
        .to_uppercase()
        .to_string()
}

/// A muted tile colour picked from the name, so a process keeps its colour.
pub(super) fn tile_color(name: &str) -> Color32 {
    let palette = theme::PROGRAM_TILES;
    let index = name
        .chars()
        .flat_map(char::to_lowercase)
        .fold(0_usize, |sum, ch| (sum + ch as usize) % palette.len());
    palette[index]
}
