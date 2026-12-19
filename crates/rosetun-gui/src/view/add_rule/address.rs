use super::*;

pub(super) fn address_input(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    recent: &[RecentSite],
    actions: &mut Vec<Action>,
) -> bool {
    let subdomains = dialog.subdomains;
    let shown: Vec<(String, Icon, Option<String>)> = dialog
        .addresses
        .iter()
        .map(|chip| match &chip.parsed {
            Ok(address) => (
                display::safe_text(&address.label(subdomains)),
                address_icon(address.is_domain()),
                None,
            ),
            Err(error) => (
                display::safe_text(&chip.text),
                address_icon(matches!(error, AddressError::Domain(_))),
                Some(sentence(address_error_text(error))),
            ),
        })
        .collect();
    let chips: Vec<_> = shown
        .iter()
        .map(|(label, icon, error)| widgets::Chip {
            label,
            icon: *icon,
            error: error.as_deref(),
        })
        .collect();
    let hint = tr!("address-hint");
    let has_domain = dialog.has_domain();
    let accepts_input = dialog.editing.is_none() || dialog.addresses.is_empty();
    let busy = dialog.busy;
    let width = ui.available_width();
    let pattern = dialog.address_input.trim_start().starts_with("regex:");
    let output = widgets::ChipsField::new("rule_addresses", &chips, &mut dialog.address_input)
        .keep_pattern(pattern)
        .hint(&hint)
        .enabled(!busy)
        .accepts_input(accepts_input)
        .min_rows(ADDRESS_MIN_ROWS)
        .max_rows(ADDRESS_ROWS)
        .width(width)
        .show(ui);
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), widgets::field_height(ui)),
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            let response = widgets::checkbox(
                ui,
                &mut dialog.subdomains,
                tr!("include-subdomains"),
                has_domain && !busy,
            );
            if has_domain {
                response.on_hover_text(tr!("include-subdomains-detail"));
            } else {
                response.on_disabled_hover_text(tr!("include-subdomains-detail"));
            }
        },
    );
    if dialog.focus_input {
        if let Some(input) = &output.input {
            input.request_focus();
        }
        dialog.focus_input = false;
    }
    for event in output.events {
        match event {
            widgets::ChipsEvent::Add(text) => dialog.add_addresses(&text),
            widgets::ChipsEvent::Remove(index) => dialog.remove_address(index),
            widgets::ChipsEvent::RemoveLast => dialog.remove_last_address(),
        }
    }
    if dialog.too_many_addresses() {
        ui.label(
            RichText::new(tr!("address-limit", n = MAX_ADDRESSES.to_string()))
                .small()
                .color(theme::error()),
        );
    }
    if dialog
        .address_errors()
        .iter()
        .any(|(_, error)| matches!(error, AddressError::Ip(IpCidrError::HostBits { .. })))
        && widgets::link(ui, &tr!("ip-fix"), !dialog.busy).clicked()
    {
        actions.push(Action::Rules(crate::state::RulesAction::CorrectRuleIps));
    }
    if dialog.local_ip_warning() {
        ui.add(
            egui::Label::new(
                RichText::new(tr!("ip-local-warning"))
                    .small()
                    .color(theme::palette().accent_light),
            )
            .wrap(),
        );
        if widgets::link(ui, &tr!("allow-lan"), !dialog.busy).clicked() {
            actions.push(Action::Settings(
                crate::state::SettingsAction::OpenLanSettings,
            ));
        }
    }
    let recent_shown = widgets::appear_progress(
        ui.ctx(),
        egui::Id::unique("rule_recent_sites"),
        recent.is_empty(),
        motion::reduced(),
    );
    if !recent.is_empty() {
        widgets::appear(ui, recent_shown, |ui| recent_sites(ui, dialog, recent));
    }
    dialog.address_rules().is_some()
}

/// The sites the tunnel carried lately, as buttons under the field: a click puts the site in
/// the field, another click takes it out. A site the set has a rule for is dimmed.
fn recent_sites(ui: &mut egui::Ui, dialog: &mut AddRuleDialog, sites: &[RecentSite]) {
    ui.add_space(theme::space::S);
    ui.label(
        RichText::new(tr!("recent-sites"))
            .small()
            .color(theme::palette().text_dim),
    );
    let enabled = !dialog.busy;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::Vec2::splat(theme::space::XS);
        for site in sites {
            let added = dialog.has_address(&site.address);
            let label = display::safe_text(&site.address);
            if recent_site_button(ui, &label, added, site.has_rule, enabled).clicked() {
                dialog.toggle_address(&site.address);
            }
        }
    });
}

fn recent_site_button(
    ui: &mut egui::Ui,
    label: &str,
    added: bool,
    has_rule: bool,
    enabled: bool,
) -> egui::Response {
    let palette = theme::palette();
    let color = if !enabled {
        theme::disabled()
    } else if added {
        palette.accent_light
    } else if has_rule {
        palette.text_dim
    } else {
        palette.text
    };
    let response = widgets::text_chip(
        ui,
        label,
        color,
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
        added,
    );
    let response = if has_rule {
        response.on_hover_text(tr!("recent-site-has-rule"))
    } else {
        response
    };
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// A domain's chip shows a globe, an address's the icon of IP rules.
fn address_icon(domain: bool) -> Icon {
    if domain { Icon::Globe } else { Icon::Stack }
}
