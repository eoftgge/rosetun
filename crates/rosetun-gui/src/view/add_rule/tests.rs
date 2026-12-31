use rosetun_config::{List, ListFormat, ListSource, RuleId, RuleSetId};

use super::*;
use crate::i18n::Language;
use crate::rules::ProcessGroup;

const COMPACT: egui::Vec2 = egui::vec2(960.0, 640.0);
const REGULAR: egui::Vec2 = egui::vec2(1200.0, 780.0);

/// The dialog after a few frames in a window of `size`: its area and every text it painted,
/// with whether the text was cut short.
fn shown(
    dialog: &mut AddRuleDialog,
    config: &AppConfig,
    can_temporary: bool,
    size: egui::Vec2,
) -> (egui::Rect, Vec<(String, bool)>) {
    let ctx = egui::Context::default();
    theme::apply(&ctx);
    let mut shapes = Vec::new();
    for frame in 0..4 {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                time: Some(f64::from(frame) * 0.5),
                ..egui::RawInput::default()
            },
            |ctx| show(ctx, dialog, config, can_temporary, 0, &[], &mut Vec::new()),
        );
        output.textures_delta.clear();
        shapes = output.shapes;
    }
    let area = ctx
        .memory(|memory| memory.area_rect(egui::Id::unique("add_rule")))
        .expect("the dialog is shown");
    let mut texts = Vec::new();
    for clipped in &shapes {
        collect_texts(&clipped.shape, &mut texts);
    }
    (area, texts)
}

fn collect_texts(shape: &egui::Shape, out: &mut Vec<(String, bool)>) {
    match shape {
        egui::Shape::Vec(shapes) => shapes.iter().for_each(|shape| collect_texts(shape, out)),
        egui::Shape::Text(text) => {
            out.push((text.galley.text().to_owned(), text.galley.elided));
        }
        _ => {}
    }
}

fn list(categories: usize) -> List {
    List {
        id: ListId::new("1"),
        name: "Example".into(),
        source: ListSource::File {
            original_name: "geosite.dat".into(),
        },
        format: ListFormat::GeoSite,
        auto_update: true,
        updated_at: None,
        size: None,
        sha256: None,
        categories: (0..categories)
            .map(|index| format!("category{index}"))
            .collect(),
    }
}

fn processes(count: usize) -> Vec<ProcessGroup> {
    (0..count)
        .map(|index| ProcessGroup {
            name: format!("Program{index}.exe"),
            path: Some(format!(r"C:\Apps\Program{index}.exe").into()),
            count: 1 + index % 3,
            windowed: index % 2 == 0,
        })
        .collect()
}

/// Every kind in the states that used to change the dialog's height.
fn variants() -> Vec<(&'static str, AddRuleDialog, AppConfig)> {
    let config = AppConfig {
        lists: vec![list(1_000)],
        ..AppConfig::default()
    };
    let new = || AddRuleDialog::new(RuleSetId::new("set"));
    let mut variants = Vec::new();
    variants.push(("program", new(), config.clone()));
    let mut dialog = new();
    dialog.processes = processes(30);
    dialog.processes_loaded = true;
    dialog.toggle_listed(2);
    dialog.match_mode = ProcessMatchMode::Path;
    dialog.error = Some("This rule is already in the set.".into());
    variants.push(("program chosen with an error", dialog, config.clone()));
    let mut dialog = new();
    dialog.processes_error = Some("The process list could not be read.".into());
    dialog.load_request = Some(1);
    dialog.process_filter = "Tool.exe".into();
    variants.push(("program list failed", dialog, config.clone()));
    let mut dialog = new();
    dialog.processes = processes(4);
    dialog.processes.push(ProcessGroup {
        name: "Program1.exe".into(),
        path: Some(r"C:\Other\Program1.exe".into()),
        count: 1,
        windowed: true,
    });
    dialog.processes_loaded = true;
    dialog.toggle_listed(1);
    variants.push(("program by name with a namesake", dialog, config.clone()));
    let mut dialog = new();
    dialog.kind = RuleInputKind::Address;
    variants.push(("address", dialog, config.clone()));
    let mut dialog = new();
    dialog.kind = RuleInputKind::Address;
    dialog.add_addresses(
        "youtube.com 192.168.1.5/24 ru bad..domain 198.51.100.0/33 example. 2001:db8::1/32",
    );
    dialog.address_input = "a..b".into();
    dialog.target = RuleDestination::NewExit(NewExit::Country {
        code: rosetun_config::CountryCode::parse("DE").unwrap(),
        name: "Germany".into(),
    });
    variants.push(("address with errors", dialog, config.clone()));
    let mut dialog = new();
    dialog.kind = RuleInputKind::Address;
    dialog.add_addresses(
        &(0..=MAX_ADDRESSES)
            .map(|index| format!("site{index}.example"))
            .collect::<Vec<_>>()
            .join(" "),
    );
    assert!(dialog.too_many_addresses());
    variants.push(("too many addresses", dialog, config.clone()));
    let mut dialog = new();
    dialog.kind = RuleInputKind::List;
    variants.push(("list", dialog, config.clone()));
    let mut dialog = new();
    dialog.kind = RuleInputKind::List;
    dialog.list = Some(ListId::new("1"));
    dialog.selected_categories = ["category1", "category2", "category3"]
        .map(str::to_owned)
        .to_vec();
    dialog.category_filter = "category@cn".into();
    dialog.error = Some("This rule is already in the set.".into());
    variants.push(("list with categories and an error", dialog, config.clone()));
    let mut dialog = new();
    dialog.kind = RuleInputKind::List;
    variants.push(("no lists", dialog, AppConfig::default()));
    let mut dialog = new();
    dialog.kind = RuleInputKind::Address;
    dialog.editing = Some(RuleId::new("1"));
    dialog.add_addresses("example.com example.org");
    assert_eq!(dialog.addresses.len(), 1, "an edit holds one item");
    variants.push(("editing an address", dialog, config));
    variants
}

#[test]
fn the_dialog_keeps_one_height_for_every_kind_and_state_and_fits_the_window() {
    for size in [COMPACT, REGULAR] {
        for can_temporary in [false, true] {
            let mut heights = Vec::new();
            for (name, mut dialog, config) in variants() {
                dialog.temporary_only = true;
                let (area, _) = shown(&mut dialog, &config, can_temporary, size);
                assert_eq!(dialog.temporary_only, can_temporary, "{name}");
                assert!(
                    area.top() >= 0.0 && area.bottom() <= size.y,
                    "{name}: {area:?} in {size:?}"
                );
                heights.push((name, area.height()));
            }
            let first = heights[0].1;
            for (name, height) in &heights {
                assert!(
                    (height - first).abs() < 0.5,
                    "{name} is {height} high, the program kind {first} in {size:?}"
                );
            }
        }
    }
}

#[test]
fn no_text_of_the_dialog_is_cut_short_in_a_compact_window_in_both_languages() {
    for language in [Language::English, Language::Russian] {
        i18n::in_language(language, || {
            for (name, mut dialog, config) in variants() {
                let (_, texts) = shown(&mut dialog, &config, true, COMPACT);
                let cut: Vec<_> = texts
                    .iter()
                    .filter(|(text, elided)| *elided && !text.starts_with("category"))
                    .collect();
                assert!(cut.is_empty(), "{name} {language:?}: {cut:?}");
            }
        });
    }
}

#[test]
fn the_title_stands_alone_and_the_destination_says_only_through_vpn() {
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    let (_, texts) = shown(&mut dialog, &AppConfig::default(), true, REGULAR);
    let texts: Vec<_> = texts.into_iter().map(|(text, _)| text).collect();
    for expected in [
        tr!("new-rule"),
        tr!("rule-kind-app"),
        tr!("rule-kind-address"),
        tr!("rule-kind-list"),
        tr!("where-to-route"),
        target_label(RuleTarget::Proxy),
        tr!("section-advanced"),
        tr!("add"),
        tr!("cancel"),
    ] {
        assert!(texts.contains(&expected), "{expected} in {texts:?}");
    }
    assert!(
        !texts
            .iter()
            .any(|text| text.contains(&tr!("where-proxy-hint"))),
        "{texts:?}"
    );
    dialog.editing = Some(RuleId::new("1"));
    dialog.kind = RuleInputKind::Address;
    let (_, texts) = shown(&mut dialog, &AppConfig::default(), true, REGULAR);
    let texts: Vec<_> = texts.into_iter().map(|(text, _)| text).collect();
    assert!(texts.contains(&tr!("edit-rule")));
    assert!(texts.contains(&tr!("save")));
    assert!(texts.contains(&tr!("section-advanced")));
    assert!(!texts.contains(&tr!("temporary-only")));
    dialog.target = RuleDestination::Block;
    let (_, texts) = shown(&mut dialog, &AppConfig::default(), true, REGULAR);
    let texts: Vec<_> = texts.into_iter().map(|(text, _)| text).collect();
    assert!(!texts.contains(&tr!("section-advanced")));
}

#[test]
fn the_add_button_counts_the_rules_it_makes() {
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    assert_eq!(submit_label(&dialog), tr!("add"));
    dialog.kind = RuleInputKind::Address;
    dialog.set_addresses("youtube.com www.youtube.com 192.0.2.1 bad..domain");
    assert_eq!(submit_label(&dialog), i18n::add_rules(2));
    dialog.subdomains = false;
    assert_eq!(submit_label(&dialog), i18n::add_rules(3));
    dialog.kind = RuleInputKind::List;
    dialog.selected_categories = vec!["a".into(), "b".into()];
    assert_eq!(submit_label(&dialog), i18n::add_rules(2));
    dialog.editing = Some(RuleId::new("1"));
    assert_eq!(submit_label(&dialog), tr!("save"));
}

#[test]
fn the_add_button_counts_the_ticked_programs() {
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    dialog.tick_program("Tool.exe");
    assert_eq!(submit_label(&dialog), tr!("add"));
    dialog.tick_program("Other.exe");
    dialog.tick_program("Curl.exe");
    assert_eq!(submit_label(&dialog), i18n::add_rules(3));
}

#[test]
fn a_click_on_a_program_row_ticks_it_and_clear_selection_unticks_all() {
    use crate::test_ui::TestScreen;

    i18n::in_language(Language::English, || {
        let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
        dialog.processes = processes(4);
        dialog.processes_loaded = true;
        let config = AppConfig::default();
        let mut screen = TestScreen::new(COMPACT);
        macro_rules! frame {
            () => {
                |ui: &mut egui::Ui| {
                    show(
                        ui.ctx(),
                        &mut dialog,
                        &config,
                        true,
                        0,
                        &[],
                        &mut Vec::new(),
                    )
                }
            };
        }
        let none = tr!("rule-list-none-selected");
        let texts = screen.settle(frame!());
        assert!(texts.iter().any(|(text, _)| *text == none));
        assert!(
            !texts
                .iter()
                .any(|(text, _)| *text == tr!("match-any-folder"))
        );
        let texts = screen.click_text("Program0.exe", frame!());
        assert_eq!(dialog.chosen.len(), 1);
        assert!(
            !texts
                .iter()
                .any(|(text, _)| *text == tr!("match-any-folder")),
            "folder matching belongs in Advanced"
        );
        assert!(
            texts
                .iter()
                .any(|(text, _)| *text == tr!("rule-list-selected", n = "1"))
        );
        let texts = screen.click_text(&tr!("section-advanced"), frame!());
        assert!(
            texts
                .iter()
                .any(|(text, _)| *text == tr!("match-this-folder"))
        );
        assert!(texts.iter().any(|(text, _)| *text == tr!("temporary-only")));
        screen.click_text(&tr!("match-this-folder"), frame!());
        assert_eq!(dialog.match_mode, ProcessMatchMode::Path);
        screen.click_text(&tr!("temporary-only"), frame!());
        assert!(dialog.temporary_only);
        screen.click_text(&tr!("section-advanced"), frame!());
        let second = i18n::process_copies("Program2.exe", 3);
        screen.click_text(&second, frame!());
        assert_eq!(dialog.chosen.len(), 2);
        screen.click_text("Program0.exe", frame!());
        assert_eq!(dialog.chosen.len(), 1);
        screen.click_text(&tr!("rule-list-clear"), frame!());
        assert!(dialog.chosen.is_empty());
    });
}

#[test]
fn a_paste_into_the_address_field_makes_one_chip_per_item_of_its_kind() {
    let ctx = egui::Context::default();
    theme::apply(&ctx);
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    dialog.kind = RuleInputKind::Address;
    let run = |dialog: &mut AddRuleDialog, events: Vec<egui::Event>| {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, REGULAR)),
                events,
                ..egui::RawInput::default()
            },
            |ctx| {
                show(
                    ctx,
                    dialog,
                    &AppConfig::default(),
                    true,
                    0,
                    &[],
                    &mut Vec::new(),
                );
            },
        );
        output.textures_delta.clear();
    };
    run(&mut dialog, Vec::new());
    assert!(ctx.memory(|memory| memory.has_focus(widgets::chips_input_id("rule_addresses"))));
    run(
        &mut dialog,
        vec![egui::Event::Paste(
            "youtube.com, 192.0.2.1\n198.51.100.0/24; 2001:db8::1 https://www.example.com/path"
                .into(),
        )],
    );
    let chips: Vec<_> = dialog
        .addresses
        .iter()
        .map(|chip| {
            let address = chip.parsed.as_ref().expect("every item is good");
            (address.is_domain(), address.label(dialog.subdomains))
        })
        .collect();
    assert_eq!(
        chips,
        [
            (true, "youtube.com".to_owned()),
            (false, "192.0.2.1".to_owned()),
            (false, "198.51.100.0/24".to_owned()),
            (false, "2001:db8::1".to_owned()),
            (true, "example.com".to_owned()),
        ]
    );
    assert!(dialog.address_input.is_empty());
    assert_eq!(submit_label(&dialog), i18n::add_rules(5));

    dialog.address_input = " regex:^api[0-9]{2".into();
    run(&mut dialog, vec![egui::Event::Text(",4}".into())]);
    assert_eq!(dialog.addresses.len(), 5);
    assert!(dialog.address_input.contains(",4}"));
}

#[test]
fn a_bad_item_is_a_red_chip_and_keeps_add_disabled_with_its_reason() {
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    dialog.kind = RuleInputKind::Address;
    dialog.add_addresses("youtube.com bad..domain youtube.com https://youtube.com/");
    assert_eq!(dialog.addresses.len(), 2, "the repeats are not added");
    assert!(dialog.addresses[1].parsed.is_err());
    assert!(dialog.address_rules().is_none());
    let reason = address_reason(&dialog);
    assert!(reason.starts_with("bad..domain: "), "{reason}");
    let (_, texts) = shown(&mut dialog, &AppConfig::default(), true, REGULAR);
    assert!(texts.iter().any(|(text, _)| text == "bad..domain"));
    dialog.remove_last_address();
    assert_eq!(dialog.addresses.len(), 1);
    assert!(dialog.address_rules().is_some());
    assert_eq!(submit_label(&dialog), tr!("add"));
}

#[test]
fn subdomains_apply_only_when_the_field_has_a_domain() {
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    dialog.kind = RuleInputKind::Address;
    dialog.add_addresses("192.0.2.1 198.51.100.0/24");
    assert!(!dialog.has_domain());
    dialog.add_addresses("example.com");
    assert!(dialog.has_domain());
}

#[cfg(windows)]
#[test]
fn other_program_stands_beside_the_search_whatever_the_list_holds() {
    for language in [Language::English, Language::Russian] {
        i18n::in_language(language, || {
            let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
            dialog.processes = processes(40);
            dialog.processes_loaded = true;
            let config = AppConfig::default();
            let mut actions = Vec::new();
            let mut screen = crate::test_ui::TestScreen::new(COMPACT);
            let mut frame = |ui: &mut egui::Ui| {
                show(ui.ctx(), &mut dialog, &config, true, 0, &[], &mut actions);
            };
            let texts = screen.settle(&mut frame);
            let rect = |label: String| texts.iter().find(|(text, _)| *text == label).unwrap().1;
            let (search, browse) = (rect(tr!("find-app")), rect(tr!("other-program")));
            assert!(
                (search.center().y - browse.center().y).abs() < 2.0,
                "{language:?}"
            );
            assert!(search.right() < browse.left(), "{language:?}");
            screen.click_text(&tr!("other-program"), &mut frame);
            let browses = actions
                .iter()
                .filter(|action| {
                    matches!(
                        action,
                        Action::Rules(crate::state::RulesAction::BrowseExecutable)
                    )
                })
                .count();
            assert_eq!(browses, 1, "{language:?}");
        });
    }
}

#[test]
fn one_program_list_shows_running_programs_first_and_a_path_only_for_namesakes() {
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    dialog.processes = processes(4);
    dialog.processes.push(ProcessGroup {
        name: "Program1.exe".into(),
        path: Some(r"C:\Other\Program1.exe".into()),
        count: 1,
        windowed: true,
    });
    dialog.processes_loaded = true;
    let (_, texts) = shown(&mut dialog, &AppConfig::default(), true, REGULAR);
    let texts: Vec<_> = texts.into_iter().map(|(text, _)| text).collect();
    let position = |text: &str| {
        texts
            .iter()
            .position(|painted| painted == text)
            .unwrap_or_else(|| panic!("{text} in {texts:?}"))
    };
    let running = position(&tr!("processes-running"));
    let other = position(&tr!("processes-other", n = "2"));
    assert!(running < position("Program0.exe") && position("Program0.exe") < other);
    assert!(other < position("Program3.exe"));
    assert!(texts.contains(&r"C:\Other\Program1.exe".to_owned()));
    assert!(texts.contains(&r"C:\Apps\Program1.exe".to_owned()));
    assert!(!texts.contains(&r"C:\Apps\Program0.exe".to_owned()));
    assert!(
        !texts.contains(&tr!("match-any-folder")),
        "no program is chosen"
    );

    dialog.toggle_listed(0);
    let (_, texts) = shown(&mut dialog, &AppConfig::default(), true, REGULAR);
    let texts: Vec<_> = texts.into_iter().map(|(text, _)| text).collect();
    assert!(texts.contains(&tr!("section-advanced")));
    assert!(!texts.contains(&tr!("match-any-folder")));
    assert!(!texts.contains(&tr!("match-this-folder")));
    assert_eq!(
        texts.iter().filter(|text| *text == "Program0.exe").count(),
        1,
        "no plaque above the list: the ticked program is its row"
    );
    assert!(texts.contains(&tr!("rule-list-selected", n = "1")));
    assert!(texts.contains(&tr!("rule-list-clear")));
}

#[test]
fn the_content_area_shrinks_only_in_a_short_window() {
    assert_eq!(content_height(COMPACT.y), CONTENT_HEIGHT);
    assert_eq!(content_height(REGULAR.y), CONTENT_HEIGHT);
    assert_eq!(content_height(0.0), MIN_CONTENT_HEIGHT);
}

#[test]
fn modal_fits_compact_window_with_open_destination_list() {
    use super::*;
    use crate::destinations::tests::{config, exit};
    use rosetun_config::{CountryCode, RuleSetId};

    let names: Vec<(String, String)> = ["NL", "DE", "JP", "US", "GB", "FR", "SE", "FI"]
        .iter()
        .flat_map(|code| {
            (0..4).map(move |index| (format!("{code}{index}"), format!("{code} {index}")))
        })
        .collect();
    let nodes: Vec<(&str, &str)> = names
        .iter()
        .map(|(id, name)| (id.as_str(), name.as_str()))
        .collect();
    let exits = (0..6)
        .map(|index| {
            exit(
                &index.to_string(),
                ExitTarget::Country(CountryCode::parse("NL").unwrap()),
            )
        })
        .collect();
    let config = config(&nodes, exits);
    for (width, height) in [(960.0, 640.0), (1200.0, 780.0)] {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
        dialog.kind = RuleInputKind::Address;
        dialog.target = RuleDestination::NewExit(NewExit::Country {
            code: CountryCode::parse("DE").unwrap(),
            name: "Germany".into(),
        });
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, height),
            )),
            ..egui::RawInput::default()
        };
        let run = |dialog: &mut AddRuleDialog| {
            let mut output = ctx.run_ui(input(), |ctx| {
                show(ctx, dialog, &config, false, 0, &[], &mut Vec::new());
            });
            output.textures_delta.clear();
        };
        run(&mut dialog);
        egui::Popup::open_id(&ctx, destination_popup_id());
        for _ in 0..3 {
            run(&mut dialog);
        }
        let modal = ctx
            .memory(|memory| memory.area_rect(egui::Id::unique("add_rule")))
            .unwrap();
        let popup = ctx
            .memory(|memory| memory.area_rect(destination_popup_id()))
            .expect("the destination list is open");
        for rect in [modal, popup] {
            assert!(rect.top() >= 0.0, "{rect:?} in {width}×{height}");
            assert!(rect.bottom() <= height, "{rect:?} in {width}×{height}");
        }
        assert!(egui::Popup::is_id_open(&ctx, destination_popup_id()));
    }
}

#[test]
fn destination_items_span_the_open_menu() {
    use super::*;
    use crate::destinations::tests::{config, exit};
    use rosetun_config::{CountryCode, RuleSetId};

    let nodes = [("nl", "NL One"), ("de", "DE Two"), ("plain", "Plain")];
    let exits = vec![exit(
        "1",
        ExitTarget::Country(CountryCode::parse("NL").unwrap()),
    )];
    let config = config(&nodes, exits);
    let ctx = egui::Context::default();
    theme::apply(&ctx);
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    dialog.kind = RuleInputKind::Address;
    let frame = |dialog: &mut AddRuleDialog, events| {
        let input = egui::RawInput {
            events,
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 900.0),
            )),
            ..egui::RawInput::default()
        };
        let mut output = ctx.run_ui(input, |ctx| {
            show(ctx, dialog, &config, false, 0, &[], &mut Vec::new());
        });
        output.textures_delta.clear();
        output.shapes
    };
    let run = |dialog: &mut AddRuleDialog| frame(dialog, Vec::new());
    run(&mut dialog);
    egui::Popup::open_id(&ctx, destination_popup_id());
    let mut shapes = Vec::new();
    for _ in 0..3 {
        shapes = run(&mut dialog);
    }
    let menu = ctx
        .memory(|memory| memory.area_rect(destination_popup_id()))
        .expect("the destination list is open");
    // The frame takes a 4-point margin and a 1-point stroke on each side.
    let content = menu.shrink(5.0);
    let mut selected = Vec::new();
    let mut texts = Vec::new();
    for shape in &shapes {
        match &shape.shape {
            // Only the selected item fills its rect while nothing is hovered.
            egui::Shape::Rect(rect)
                if rect.rect.height() == 30.0 && menu.contains_rect(rect.rect) =>
            {
                selected.push(rect.rect);
            }
            egui::Shape::Text(text) if menu.contains(text.pos) => {
                texts.push(text.galley.text().to_owned());
            }
            _ => {}
        }
    }
    // The selected item paints its whole rect; a zero-width item painted nothing visible.
    assert_eq!(selected.len(), 1, "{selected:?}");
    assert_eq!(selected[0].x_range(), content.x_range(), "{menu:?}");
    assert!(!texts.iter().any(|text| text.contains('…')), "{texts:?}");
    for label in [
        target_label(RuleTarget::Proxy),
        target_label(RuleTarget::Direct),
        target_label(RuleTarget::Block),
        "Example exit".to_owned(),
        tr!("new-exit-button"),
    ] {
        assert!(texts.contains(&label), "{label} in {texts:?}");
    }

    let original_height = menu.height();
    // Switching to the "New exit" step shows countries and specific servers.
    dialog.picking_new_exit = true;
    for _ in 0..3 {
        shapes = run(&mut dialog);
    }
    let menu = ctx
        .memory(|memory| memory.area_rect(destination_popup_id()))
        .expect("the destination list stays open");
    let new_exit_texts: Vec<String> = shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if menu.contains(text.pos) => {
                Some(text.galley.text().to_owned())
            }
            _ => None,
        })
        .collect();
    for label in [
        tr!("where-exit-back"),
        i18n::country_name(&CountryCode::parse("DE").unwrap()),
        "NL One".to_owned(),
    ] {
        assert!(
            new_exit_texts.contains(&label),
            "{label} in {new_exit_texts:?}"
        );
    }

    let pos = menu.center_top() + egui::vec2(0.0, 20.0);
    for pressed in [true, false] {
        frame(
            &mut dialog,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
    }
    assert!(!dialog.picking_new_exit);
    for _ in 0..3 {
        run(&mut dialog);
    }
    let restored = ctx
        .memory(|memory| memory.area_rect(destination_popup_id()))
        .unwrap();
    assert_eq!(restored.height(), original_height);
}

#[test]
fn modal_fits_width_at_minimum_window_scales() {
    use super::*;
    use rosetun_config::RuleSetId;

    for scale in [1.0, 1.25, 1.5] {
        let width = 960.0 / scale;
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
        dialog.kind = RuleInputKind::Address;
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 640.0 / scale),
                )),
                ..egui::RawInput::default()
            },
            |ctx| {
                show(
                    ctx,
                    &mut dialog,
                    &AppConfig::default(),
                    false,
                    0,
                    &[],
                    &mut Vec::new(),
                );
            },
        );
        output.textures_delta.clear();
        let rect = ctx
            .memory(|memory| memory.area_rect(egui::Id::unique("add_rule")))
            .unwrap();
        assert!(
            rect.left() >= 0.0 && rect.right() <= width,
            "{scale}: {rect:?}"
        );
    }
}

#[test]
fn category_view_has_fixed_framed_height() {
    use super::*;
    use rosetun_config::RuleSetId;

    let ctx = egui::Context::default();
    theme::apply(&ctx);
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    let categories: Vec<_> = (0..1_000).map(|index| format!("category{index}")).collect();
    let matches: Vec<_> = categories.iter().map(String::as_str).collect();
    let mut height = 0.0;
    let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.set_width(widgets::DialogWidth::Wide.points());
            height = category_view(ui, &mut dialog, &matches, false)
                .rect
                .height();
        });
    });
    output.textures_delta.clear();
    assert_eq!(height, CATEGORY_VIEW_HEIGHT);
}

#[test]
fn category_checkboxes_have_rounded_corners_and_distinct_selection_colours() {
    use super::*;

    let ctx = egui::Context::default();
    theme::apply(&ctx);
    let mut unchecked = false;
    let mut checked = true;
    let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            category_checkbox(ui, &mut unchecked, "alpha", true);
            category_checkbox(ui, &mut checked, "beta", true);
        });
    });
    let rectangles: Vec<_> = output
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect) => Some(rect),
            _ => None,
        })
        .collect();
    let unchecked_box = rectangles.iter().any(|rect| {
        rect.corner_radius == egui::CornerRadius::same(theme::RADIUS_CHECKBOX)
            && rect.fill == theme::palette().input
            && rect.stroke.color == theme::palette().border_strong
    });
    let checked_box = rectangles.iter().any(|rect| {
        rect.corner_radius == egui::CornerRadius::same(theme::RADIUS_CHECKBOX)
            && rect.fill == theme::palette().accent_base
    });
    let tick = output.shapes.iter().any(|shape| {
        matches!(
            &shape.shape,
            egui::Shape::Path(path) if path.stroke.color == epaint::ColorMode::Solid(Color32::WHITE)
        )
    });
    output.textures_delta.clear();
    assert!(unchecked_box);
    assert!(checked_box);
    assert!(tick);
}

#[test]
fn selected_category_row_has_input_background() {
    use super::*;

    let ctx = egui::Context::default();
    theme::apply(&ctx);
    let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.set_width(widgets::DialogWidth::Wide.points());
            let mut checked = true;
            category_cell(ui, &mut checked, "alpha", false, true);
        });
    });
    assert!(output.shapes.iter().any(|shape| matches!(
        &shape.shape,
        egui::Shape::Rect(rect) if rect.fill == theme::palette().input && rect.rect.width() > 100.0
    )));
    output.textures_delta.clear();
}

#[test]
fn category_search_keeps_all_matches_and_places_attribute_first() {
    use super::category_matches;

    let mut entry = list(0);
    entry.categories = (0..1_500).map(|index| format!("google{index}")).collect();
    entry.categories.push("google".into());
    assert_eq!(category_matches(&entry, "").0.len(), 1_501);
    let (matches, custom) = category_matches(&entry, "google@cn");
    assert!(custom);
    assert_eq!(matches[0], "google@cn");
    assert_eq!(matches.len(), 1_502);
    assert_eq!(
        matches.iter().filter(|item| **item == "google@cn").count(),
        1
    );
}

#[test]
fn category_search_never_offers_unknown_categories_or_invalid_filters() {
    let mut entry = list(2);
    for query in [
        "missing",
        "missing@cn",
        "category@cn",
        "category0@",
        "category0@!",
    ] {
        assert_eq!(category_matches(&entry, query), (vec![], false), "{query}");
    }
    assert_eq!(
        category_matches(&entry, "gory1"),
        (vec!["category1"], false)
    );
    assert!(category_matches(&entry, "category0@!cn").1);
    entry.format = ListFormat::GeoIp;
    assert_eq!(category_matches(&entry, "category0@cn"), (vec![], false));
}

#[test]
fn tile_colours_are_stable_and_case_insensitive() {
    assert_eq!(tile_color("Telegram.exe"), tile_color("Telegram.exe"));
    assert_eq!(tile_color("Telegram.exe"), tile_color("TELEGRAM.EXE"));
}

#[test]
fn ticking_a_process_preserves_the_search_and_raw_matcher() {
    use crate::rules::ProcessGroup;
    use rosetun_config::{ProcessMatch, RuleSetId};

    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    dialog.process_filter = "tele".into();
    dialog.processes.push(ProcessGroup {
        name: "Tele\u{202e}gram.exe".into(),
        path: None,
        count: 1,
        windowed: true,
    });
    dialog.toggle_listed(0);
    assert_eq!(dialog.process_filter, "tele");
    assert_eq!(
        dialog.process_rules(),
        Some(vec![rosetun_config::RuleMatcher::Process(
            ProcessMatch::Name("Tele\u{202e}gram.exe".into())
        )])
    );
}

/// The opacity of the first painted text equal to `text`, 0 to 255.
fn text_alpha(shapes: &[epaint::ClippedShape], text: &str) -> Option<u8> {
    fn find(shape: &egui::Shape, text: &str) -> Option<u8> {
        match shape {
            egui::Shape::Vec(shapes) => shapes.iter().find_map(|shape| find(shape, text)),
            egui::Shape::Text(shape) if shape.galley.text() == text => shape
                .galley
                .rows
                .first()
                .and_then(|row| row.row.visuals.mesh.vertices.first())
                .map(|vertex| vertex.color.a()),
            _ => None,
        }
    }
    shapes.iter().find_map(|clipped| find(&clipped.shape, text))
}

/// Runs the dialog at `time` seconds and returns the opacity of `text`.
fn alpha_at(ctx: &egui::Context, dialog: &mut AddRuleDialog, time: f64, text: &str) -> Option<u8> {
    let mut output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, COMPACT)),
            time: Some(time),
            ..egui::RawInput::default()
        },
        |ctx| {
            show(
                ctx,
                dialog,
                &AppConfig::default(),
                false,
                0,
                &[],
                &mut Vec::new(),
            );
        },
    );
    output.textures_delta.clear();
    text_alpha(&output.shapes, text)
}

#[test]
fn the_content_fades_in_when_another_kind_is_chosen() {
    i18n::in_language(Language::English, || {
        let hint = tr!("address-hint");
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
        for step in 0..6 {
            alpha_at(&ctx, &mut dialog, f64::from(step) * 0.1, &hint);
        }
        dialog.kind = RuleInputKind::Address;
        // Nothing is painted at zero opacity.
        let first = alpha_at(&ctx, &mut dialog, 1.0, &hint).unwrap_or(0);
        let midway = alpha_at(&ctx, &mut dialog, 1.05, &hint).expect("the hint is painted");
        let later = alpha_at(
            &ctx,
            &mut dialog,
            1.0 + f64::from(motion::FAST) + 0.01,
            &hint,
        )
        .expect("the hint is painted");
        let settled = alpha_at(&ctx, &mut dialog, 2.0, &hint).expect("the hint is painted");
        assert!(
            first < midway && midway < settled,
            "{first} {midway} {settled}"
        );
        assert_eq!(later, settled, "whole after FAST");
    });
}

#[test]
fn reduced_motion_shows_the_chosen_kind_at_once() {
    let ctx = egui::Context::default();
    let progress = |time: f64, kind: RuleInputKind, reduce: bool| {
        let mut value = 0.0;
        let input = egui::RawInput {
            time: Some(time),
            ..egui::RawInput::default()
        };
        let mut output = ctx.run_ui(input, |ui| value = kind_progress(ui.ctx(), kind, reduce));
        output.textures_delta.clear();
        value
    };
    progress(0.0, RuleInputKind::Process, true);
    assert_eq!(progress(0.1, RuleInputKind::Address, true), 1.0);
    progress(0.2, RuleInputKind::Process, false);
    assert_eq!(progress(0.3, RuleInputKind::List, false), 0.0);
    assert_eq!(
        progress(0.3 + f64::from(motion::FAST), RuleInputKind::List, false),
        1.0
    );
}

fn recent_sites_of(addresses: &[(&str, bool)]) -> Vec<RecentSite> {
    addresses
        .iter()
        .map(|(address, has_rule)| RecentSite {
            address: (*address).to_owned(),
            has_rule: *has_rule,
        })
        .collect()
}

/// The colour of the last painted text equal to `text`: a recent site stands below the
/// chip of the same name.
fn text_color(shapes: &[epaint::ClippedShape], text: &str) -> Option<Color32> {
    fn find(shape: &egui::Shape, text: &str) -> Option<Color32> {
        match shape {
            egui::Shape::Vec(shapes) => shapes.iter().rev().find_map(|shape| find(shape, text)),
            egui::Shape::Text(shape) if shape.galley.text() == text => shape
                .galley
                .rows
                .first()
                .and_then(|row| row.row.visuals.mesh.vertices.first())
                .map(|vertex| vertex.color),
            _ => None,
        }
    }
    shapes
        .iter()
        .rev()
        .find_map(|clipped| find(&clipped.shape, text))
}

fn painted_names(shape: &egui::Shape, out: &mut Vec<String>) {
    match shape {
        egui::Shape::Vec(shapes) => shapes.iter().for_each(|shape| painted_names(shape, out)),
        egui::Shape::Text(text) => out.push(text.galley.text().to_owned()),
        _ => {}
    }
}

/// The address kind after a few frames, with `recent` offered: its area, its texts and
/// the shapes it painted.
fn address_shown(
    dialog: &mut AddRuleDialog,
    recent: &[RecentSite],
) -> (egui::Rect, Vec<String>, Vec<epaint::ClippedShape>) {
    let ctx = egui::Context::default();
    theme::apply(&ctx);
    let mut shapes = Vec::new();
    for frame in 0..4 {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, COMPACT)),
                time: Some(f64::from(frame) * 0.5),
                ..egui::RawInput::default()
            },
            |ctx| {
                show(
                    ctx,
                    dialog,
                    &AppConfig::default(),
                    false,
                    0,
                    recent,
                    &mut Vec::new(),
                );
            },
        );
        output.textures_delta.clear();
        shapes = output.shapes;
    }
    let area = ctx
        .memory(|memory| memory.area_rect(egui::Id::unique("add_rule")))
        .expect("the dialog is shown");
    let mut texts = Vec::new();
    for clipped in &shapes {
        painted_names(&clipped.shape, &mut texts);
    }
    (area, texts, shapes)
}

#[test]
fn the_hint_shows_only_in_an_empty_field_and_the_field_keeps_its_height() {
    i18n::in_language(Language::English, || {
        let hint = tr!("address-hint");
        assert_eq!(hint.lines().count(), 2, "the hint takes two lines");
        let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
        dialog.kind = RuleInputKind::Address;
        let (area, texts, _) = address_shown(&mut dialog, &[]);
        assert!(texts.contains(&hint));
        dialog.add_addresses("example.com");
        let (filled_area, texts, _) = address_shown(&mut dialog, &[]);
        assert!(!texts.contains(&hint), "a chip is in the field");
        assert_eq!(filled_area.height(), area.height());

        dialog.addresses.clear();
        dialog.address_input = "typing".into();
        let (_, texts, _) = address_shown(&mut dialog, &[]);
        assert!(!texts.contains(&hint), "text is being typed");
    });
}

#[test]
fn recent_sites_show_under_the_field_only_when_there_are_some() {
    i18n::in_language(Language::English, || {
        let title = tr!("recent-sites");
        let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
        dialog.kind = RuleInputKind::Address;
        let (without, texts, _) = address_shown(&mut dialog, &[]);
        assert!(!texts.contains(&title), "no placeholder without sites");
        let sites = recent_sites_of(&[
            ("example.com", false),
            ("example.org", true),
            ("192.0.2.7", false),
        ]);
        let (with, texts, shapes) = address_shown(&mut dialog, &sites);
        assert!(texts.contains(&title));
        for site in &sites {
            assert!(texts.contains(&site.address), "{}", site.address);
        }
        assert_eq!(
            with.height(),
            without.height(),
            "the dialog keeps its height"
        );
        assert_ne!(
            text_color(&shapes, "example.com"),
            text_color(&shapes, "example.org"),
            "a site with a rule is dimmed"
        );
        dialog.toggle_address("example.com");
        let (_, _, shapes) = address_shown(&mut dialog, &sites);
        assert_ne!(
            text_color(&shapes, "example.com"),
            text_color(&shapes, "192.0.2.7"),
            "an added site is lit"
        );
    });
}

#[test]
fn twelve_recent_sites_fit_the_compact_dialog() {
    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    dialog.kind = RuleInputKind::Address;
    let (without, _, _) = address_shown(&mut dialog, &[]);
    let many: Vec<_> = (0..12)
        .map(|index| (format!("subdomain{index}.example.com"), index % 2 == 0))
        .collect();
    let many: Vec<_> = many.iter().map(|(a, r)| (a.as_str(), *r)).collect();
    let (with, _, _) = address_shown(&mut dialog, &recent_sites_of(&many));
    assert_eq!(with.height(), without.height());
    assert!(with.bottom() <= COMPACT.y);
}

#[test]
fn a_click_on_a_recent_site_adds_its_chip_and_another_removes_it() {
    use crate::test_ui::TestScreen;

    i18n::in_language(Language::English, || {
        let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
        dialog.kind = RuleInputKind::Address;
        let sites = recent_sites_of(&[("example.com", false), ("example.org", true)]);
        let config = AppConfig::default();
        let mut screen = TestScreen::new(COMPACT);
        macro_rules! frame {
            () => {
                |ui: &mut egui::Ui| {
                    show(
                        ui.ctx(),
                        &mut dialog,
                        &config,
                        false,
                        0,
                        &sites,
                        &mut Vec::new(),
                    )
                }
            };
        }
        // A recent site stands below the chip of the same name.
        macro_rules! click_last {
            ($label:expr) => {{
                let label: &str = $label;
                let shown = screen.settle(frame!());
                let (_, rect) = shown
                    .iter()
                    .rev()
                    .find(|(text, _)| text == label)
                    .unwrap_or_else(|| panic!("no text {label:?} on the screen"));
                let pos = rect.center();
                let button = |pressed| egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                screen.run(vec![egui::Event::PointerMoved(pos), button(true)], frame!());
                screen.run(vec![button(false)], frame!());
            }};
        }
        click_last!("example.org");
        assert!(
            dialog.has_address("example.org"),
            "a dimmed site can be added"
        );
        click_last!("example.com");
        assert_eq!(dialog.addresses.len(), 2);
        click_last!("example.org");
        assert_eq!(dialog.addresses.len(), 1);
        assert!(dialog.has_address("example.com"));
    });
}

#[test]
fn under_the_address_field_stand_subdomains_then_the_recent_sites_without_overlap() {
    use crate::test_ui::TestScreen;

    for language in [Language::English, Language::Russian] {
        i18n::in_language(language, || {
            let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
            dialog.kind = RuleInputKind::Address;
            let sites = recent_sites_of(&[("example.com", false)]);
            let config = AppConfig::default();
            let mut screen = TestScreen::new(COMPACT);
            let texts = screen.settle(|ui| {
                show(
                    ui.ctx(),
                    &mut dialog,
                    &config,
                    false,
                    0,
                    &sites,
                    &mut Vec::new(),
                );
            });
            let rect = |text: &str| {
                texts
                    .iter()
                    .find(|(painted, _)| painted == text)
                    .unwrap_or_else(|| panic!("no text {text:?}"))
                    .1
            };
            let hint = rect(&tr!("address-hint"));
            let subdomains = rect(&tr!("include-subdomains"));
            let title = rect(&tr!("recent-sites"));
            let site = rect("example.com");
            // The field is three rows tall, so what follows starts below all of them.
            assert!(
                subdomains.top() >= hint.top() + 3.0 * 24.0,
                "{subdomains:?}"
            );
            assert!(
                title.top() >= subdomains.bottom(),
                "{title:?} {subdomains:?}"
            );
            assert!(site.top() >= title.bottom(), "{site:?} {title:?}");
        });
    }
}

#[test]
fn program_rows_follow_one_another_without_overlap() {
    use crate::test_ui::TestScreen;

    let mut dialog = AddRuleDialog::new(RuleSetId::new("set"));
    dialog.processes = (0..4)
        .map(|index| ProcessGroup {
            name: format!("Program{index}.exe"),
            path: Some(format!(r"C:\Apps\Program{index}.exe").into()),
            count: 1,
            windowed: true,
        })
        .collect();
    dialog.processes_loaded = true;
    let config = AppConfig::default();
    let mut screen = TestScreen::new(COMPACT);
    let texts = screen.settle(|ui| {
        show(
            ui.ctx(),
            &mut dialog,
            &config,
            false,
            0,
            &[],
            &mut Vec::new(),
        );
    });
    let top = |name: &str| {
        texts
            .iter()
            .find(|(text, _)| text == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .1
            .top()
    };
    for index in 0..3 {
        let step = top(&format!("Program{}.exe", index + 1)) - top(&format!("Program{index}.exe"));
        assert!(
            (step - (PROCESS_ROW_HEIGHT + PROCESS_ROW_GAP)).abs() < 0.5,
            "row {index} is {step} above the next"
        );
    }
}
