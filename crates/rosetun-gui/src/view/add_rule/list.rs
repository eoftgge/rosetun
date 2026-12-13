use super::*;

pub(in crate::view) fn category_matches<'a>(
    categories: &'a [String],
    query: &'a str,
) -> Vec<&'a str> {
    let query = query.trim();
    let custom = query.contains('@');
    let base = query.split_once('@').map_or(query, |(base, _)| base);
    let filter = base.to_ascii_lowercase();
    std::iter::once(query)
        .filter(|_| custom)
        .chain(categories.iter().filter_map(|category| {
            (category.to_ascii_lowercase().contains(&filter)
                && (!custom || !category.eq_ignore_ascii_case(query)))
            .then_some(category.as_str())
        }))
        .collect()
}

fn list_picker(
    ui: &mut egui::Ui,
    selected: &List,
    lists: &[List],
    choice: &mut Option<ListId>,
    enabled: bool,
) {
    let name = display::safe_text(&selected.name);
    let format = crate::view::lists::format_name(selected.format);
    let detail = if selected.format.has_categories() {
        tr!(
            "list-added-categories",
            format = &format,
            count = selected.categories.len(),
            n = selected.categories.len().to_string()
        )
    } else {
        format
    };
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), 38.0),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::ComboBox, enabled, &name));
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect(
            rect,
            theme::RADIUS,
            theme::palette().input,
            Stroke::new(
                theme::stroke::HAIRLINE,
                if response.hovered() && enabled {
                    theme::palette().border_strong
                } else {
                    theme::palette().border
                },
            ),
            egui::StrokeKind::Inside,
        );
        let detail_font = egui::TextStyle::Small.resolve(ui.style());
        let detail_galley = egui::WidgetText::from(
            RichText::new(&detail)
                .font(detail_font)
                .color(theme::palette().text_dim),
        )
        .into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            (rect.width() * 0.45).max(40.0),
            egui::TextStyle::Small,
        );
        let detail_right = rect.right() - 34.0;
        let detail_width = detail_galley.size().x;
        painter.galley(
            egui::pos2(
                detail_right - detail_width,
                rect.center().y - detail_galley.size().y / 2.0,
            ),
            detail_galley,
            theme::palette().text_dim,
        );
        let name_width = (rect.width() - 58.0 - detail_width).max(40.0);
        let name_galley = egui::WidgetText::from(RichText::new(name).strong()).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            name_width,
            egui::TextStyle::Body,
        );
        painter.galley(
            egui::pos2(
                rect.left() + 12.0,
                rect.center().y - name_galley.size().y / 2.0,
            ),
            name_galley,
            theme::palette().text,
        );
        icons::paint(
            painter,
            egui::pos2(rect.right() - 16.0, rect.center().y),
            Icon::Chevron { open: 1.0 },
            theme::palette().text_dim,
        );
    }
    let response = if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    };
    widgets::menu_popup(&response).show(|ui| {
        ui.set_min_width(rect.width());
        egui::ScrollArea::vertical()
            .max_height(240.0)
            .show(ui, |ui| {
                // `menu_item` takes its width from the ui's current extent; inside
                // the scroll area that starts empty, so the first row (the
                // selected list) was squeezed to nothing.
                ui.set_min_width(ui.available_width());
                for list in lists {
                    let note = crate::view::lists::format_name(list.format);
                    if widgets::menu_item(
                        ui,
                        widgets::MenuItem {
                            label: &display::safe_text(&list.name),
                            enabled,
                            selected: selected.id == list.id,
                            danger: false,
                            note: Some(&note),
                        },
                    )
                    .clicked()
                    {
                        *choice = Some(list.id.clone());
                        ui.close();
                    }
                }
            });
    });
}

pub(in crate::view) fn category_checkbox(
    ui: &mut egui::Ui,
    checked: &mut bool,
    label: &str,
    enabled: bool,
) -> egui::Response {
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = CATEGORY_ROW_HEIGHT;
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
        widgets::checkbox(ui, checked, label, enabled)
    })
    .inner
}

pub(super) fn category_row(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    category: &str,
    attribute: bool,
) {
    let selected = dialog
        .selected_categories
        .iter()
        .any(|item| item == category);
    let mut checked = selected;
    let response = egui::Frame::new()
        .fill(if selected {
            theme::palette().input
        } else {
            theme::palette().card
        })
        .corner_radius(theme::RADIUS_INNER)
        .inner_margin(theme::margin::symmetric(theme::space::XS, 0.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(CATEGORY_ROW_HEIGHT);
            ui.horizontal(|ui| {
                let response = category_checkbox(
                    ui,
                    &mut checked,
                    &display::safe_text(category),
                    !dialog.busy,
                );
                if attribute {
                    ui.label(
                        RichText::new(tr!("rule-list-attribute"))
                            .small()
                            .color(theme::palette().text_dim),
                    );
                }
                response
            })
            .inner
        })
        .inner;
    if response.changed() {
        dialog.toggle_category(category);
    }
}

pub(super) fn category_view(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    matches: &[&str],
    custom: bool,
) -> egui::Response {
    egui::Frame::new()
        .fill(theme::palette().card)
        .stroke(Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().border,
        ))
        .corner_radius(theme::RADIUS)
        .inner_margin(theme::margin::same(theme::space::XS))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            egui::ScrollArea::vertical()
                .id_salt("rule_list_categories")
                .max_height(CATEGORY_VIEW_HEIGHT - 10.0)
                .auto_shrink([false, false])
                .show_rows(ui, CATEGORY_ROW_HEIGHT, matches.len(), |ui, rows| {
                    for index in rows {
                        category_row(ui, dialog, matches[index], custom && index == 0);
                    }
                });
        })
        .response
}

pub(super) fn list_input(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    lists: &[List],
    actions: &mut Vec<Action>,
) -> bool {
    if lists.is_empty() {
        ui.add(egui::Label::new(tr!("rule-list-empty")).wrap());
        if widgets::outline_button(ui, tr!("add-list"), !dialog.busy).clicked() {
            actions.push(Action::Rules(crate::state::RulesAction::CancelAddRule));
            actions.push(Action::Lists(crate::state::ListsAction::ShowLists));
            actions.push(Action::Lists(crate::state::ListsAction::OpenAddList));
        }
        return false;
    }
    if dialog
        .list
        .as_ref()
        .is_none_or(|id| !lists.iter().any(|list| &list.id == id))
    {
        dialog.select_list(lists[0].id.clone());
    }
    let mut choice = dialog.list.clone();
    let selected = lists
        .iter()
        .find(|list| Some(&list.id) == dialog.list.as_ref())
        .unwrap_or(&lists[0]);
    ui.label(
        RichText::new(tr!("rule-list-select"))
            .small()
            .color(theme::palette().text_dim),
    );
    list_picker(ui, selected, lists, &mut choice, !dialog.busy);
    if let Some(choice) = choice {
        dialog.select_list(choice);
    }
    let selected = lists
        .iter()
        .find(|list| Some(&list.id) == dialog.list.as_ref())
        .unwrap_or(&lists[0]);
    if selected.format.has_categories() {
        ui.add_space(theme::space::S);
        let selected_count = dialog.selected_categories.len();
        egui::Sides::new().show(
            ui,
            |ui| {
                ui.label(
                    RichText::new(tr!("rule-list-categories"))
                        .small()
                        .color(theme::palette().text_dim),
                );
            },
            |ui| {
                if selected_count == 0 {
                    ui.label(
                        RichText::new(tr!("rule-list-none-selected"))
                            .small()
                            .color(theme::palette().text_dim),
                    );
                } else {
                    ui.horizontal(|ui| {
                        if widgets::link(ui, &tr!("rule-list-clear"), !dialog.busy).clicked() {
                            dialog.selected_categories.clear();
                            dialog.error = None;
                        }
                        ui.label(
                            RichText::new(tr!(
                                "rule-list-selected",
                                n = selected_count.to_string()
                            ))
                            .small()
                            .color(theme::palette().accent_light),
                        );
                    });
                }
            },
        );
        let input = dialog.category_filter.trim().to_owned();
        let custom = input.contains('@');
        let matches = category_matches(&selected.categories, &input);
        let count = tr!(
            "rule-list-match-count",
            shown = matches.len() - usize::from(custom),
            total = selected.categories.len()
        );
        ui.add_enabled_ui(!dialog.busy, |ui| {
            let width = ui.available_width();
            widgets::search_field_with_suffix(
                ui,
                &mut dialog.category_filter,
                &tr!("rule-list-category-search-hint"),
                width,
                &count,
            )
        });
        category_view(ui, dialog, &matches, custom);
        ui.label(
            RichText::new(tr!("rule-list-per-category"))
                .small()
                .color(theme::palette().text_dim),
        );
        ui.add_space(theme::space::S);
    } else {
        dialog.selected_categories.clear();
    }
    !selected.format.has_categories() || !dialog.selected_categories.is_empty()
}
