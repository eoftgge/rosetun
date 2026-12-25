use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use rosetun_config::{FlowPriority, RuleTemplate};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        loop {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("rosetun-rules-{}-{sequence}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create test directory: {error}"),
            }
        }
    }

    fn config_path(&self) -> PathBuf {
        self.0.join("config.json")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn save_config(path: &Path, config: AppConfig) {
    Store::at(path)
        .modify(|current| {
            *current = config;
            Ok::<_, StoreError>(())
        })
        .unwrap();
}

fn domain(value: &str) -> RuleMatcher {
    RuleMatcher::Domain(DomainMatch::Exact(value.to_owned()))
}

fn rule(id: &str, value: &str) -> Rule {
    Rule {
        id: RuleId::new(id),
        enabled: true,
        matcher: domain(value),
        target: RuleTarget::Proxy,
        exit: None,
        priority: FlowPriority::Normal,
    }
}

macro_rules! assert_no_write {
    ($store:expr, $operation:expr, $pattern:pat) => {{
        let before = fs::read($store.path()).unwrap();
        assert!(matches!($operation, Err($pattern)));
        assert_eq!(fs::read($store.path()).unwrap(), before);
    }};
}

#[test]
fn restoring_applied_rules_and_dns_keeps_other_configuration_changes() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut config = AppConfig::default();
    let mut applied = RuleSet::new(RuleSetId::new("1"), "Applied", RuleTarget::Proxy);
    applied.rules.push(rule("1", "example.com"));
    applied.rules.push(Rule {
        matcher: RuleTemplate::Youtube.to_group("YouTube"),
        ..rule("2", "youtube.invalid")
    });
    config.rule_sets = vec![
        applied.clone(),
        RuleSet::new(RuleSetId::new("2"), "Other", RuleTarget::Direct),
    ];
    config.active_rule_set = Some(applied.id.clone());
    save_config(store.path(), config.clone());
    let snapshot = AppliedSnapshot::from_config(&config);

    let mut failed = snapshot.clone();
    failed.rule_set.as_mut().unwrap().rules[0].target = RuleTarget::Block;
    failed.dns.server_name = "dns.invalid".into();
    restore_rules_and_dns(&store, &failed).unwrap();
    store
        .modify(|config| {
            config.interface.reduce_motion = true;
            config.rule_sets[1].name = "Changed while applying".into();
            Ok::<_, StoreError>(())
        })
        .unwrap();

    assert_eq!(restore_rules_and_dns(&store, &snapshot).unwrap(), failed);
    let restored = store.load().unwrap();
    assert_eq!(AppliedSnapshot::from_config(&restored), snapshot);
    assert!(restored.interface.reduce_motion);
    assert_eq!(restored.rule_sets[1].name, "Changed while applying");
    assert_eq!(
        restored.active_rules().unwrap().rules[1].matcher,
        RuleTemplate::Youtube.to_group("YouTube")
    );
}

#[test]
fn restoring_removed_active_set_reinserts_it_and_restores_dns() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut config = AppConfig::default();
    let applied = RuleSet::new(RuleSetId::new("1"), "Applied", RuleTarget::Direct);
    config.rule_sets.push(applied.clone());
    config.active_rule_set = Some(applied.id.clone());
    save_config(store.path(), config.clone());
    let snapshot = AppliedSnapshot::from_config(&config);

    store
        .modify(|config| {
            config.rule_sets.clear();
            config.active_rule_set = None;
            config.settings.dns.server_name = "dns.invalid".into();
            Ok::<_, StoreError>(())
        })
        .unwrap();
    let failed = restore_rules_and_dns(&store, &snapshot).unwrap();
    assert_eq!(failed.missing_rule_set, Some(applied.id.clone()));
    assert_eq!(store.load().unwrap().active_rules(), Some(&applied));
    assert_eq!(store.load().unwrap().settings.dns, snapshot.dns);

    restore_rules_and_dns(&store, &failed).unwrap();
    let restored_edits = store.load().unwrap();
    assert!(restored_edits.rule_sets.is_empty());
    assert!(restored_edits.active_rule_set.is_none());
    assert_eq!(restored_edits.settings.dns.server_name, "dns.invalid");
}

#[test]
fn restoring_a_session_without_an_active_set_keeps_inactive_sets() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save_config(store.path(), AppConfig::default());
    let snapshot = AppliedSnapshot::from_config(&store.load().unwrap());
    let set = create_rule_set(&store, "New", RuleTarget::Proxy).unwrap();
    crate::set_dns(&store, crate::DnsPreset::Google.settings()).unwrap();

    let failed = restore_rules_and_dns(&store, &snapshot).unwrap();
    assert_eq!(failed.rule_set, Some(set.clone()));
    let restored = store.load().unwrap();
    assert!(restored.active_rule_set.is_none());
    assert_eq!(restored.rule_sets, vec![set]);
    assert_eq!(restored.settings.dns, snapshot.dns);
}

#[test]
fn failed_snapshot_save_leaves_rules_and_dns_unchanged() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut config = AppConfig::default();
    let original = RuleSet::new(RuleSetId::new("1"), "Original", RuleTarget::Proxy);
    config.rule_sets.push(original.clone());
    config.active_rule_set = Some(original.id.clone());
    save_config(store.path(), config);
    let mut snapshot = AppliedSnapshot::from_config(&store.load().unwrap());
    snapshot.rule_set.as_mut().unwrap().default_target = RuleTarget::Block;
    snapshot.dns.server_name = "dns.invalid".into();

    store.fail_next_save_for_test();
    assert_no_write!(
        store,
        restore_rules_and_dns(&store, &snapshot),
        RuleSetError::Store(StoreError::Io { .. })
    );
}

#[test]
fn restoring_a_set_snapshot_writes_the_file_as_it_was_before_the_edit() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut config = AppConfig::default();
    let mut set = RuleSet::new(RuleSetId::new("1"), "Main", RuleTarget::Proxy);
    set.rules = vec![rule("1", "a.example.com"), rule("2", "b.example.com")];
    config.rule_sets.push(set);
    save_config(store.path(), config);
    let before = fs::read(store.path()).unwrap();
    let snapshot = RuleSetsSnapshot::of(&store.load().unwrap(), &[RuleSetId::new("1")], false);

    remove_rule(&store, &RuleSetId::new("1"), &RuleId::new("1")).unwrap();
    let restored = restore_rule_sets(&store, &snapshot).unwrap();

    assert_eq!(fs::read(store.path()).unwrap(), before);
    assert_eq!(restored.dropped, 0);
    assert_eq!(
        restored.previous.sets[0].set.as_ref().unwrap().rules.len(),
        1
    );
    restore_rule_sets(&store, &restored.previous).unwrap();
    assert_eq!(store.load().unwrap().rule_sets[0].rules.len(), 1);
}

#[test]
fn restoring_a_deleted_set_puts_it_back_in_place_and_active() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let config = AppConfig {
        rule_sets: vec![
            RuleSet::new(RuleSetId::new("1"), "First", RuleTarget::Proxy),
            RuleSet::new(RuleSetId::new("2"), "Second", RuleTarget::Direct),
            RuleSet::new(RuleSetId::new("3"), "Third", RuleTarget::Proxy),
        ],
        active_rule_set: Some(RuleSetId::new("2")),
        ..AppConfig::default()
    };
    save_config(store.path(), config.clone());
    let snapshot = RuleSetsSnapshot::of(&config, &[RuleSetId::new("2")], true);

    delete_rule_set(&store, &RuleSetId::new("2")).unwrap();
    let restored = restore_rule_sets(&store, &snapshot).unwrap();

    assert_eq!(store.load().unwrap(), config);
    assert_eq!(restored.previous.sets[0].set, None);
    assert_eq!(restored.previous.active, Some(None));
    restore_rule_sets(&store, &restored.previous).unwrap();
    let deleted = store.load().unwrap();
    assert_eq!(deleted.rule_sets.len(), 2);
    assert_eq!(deleted.active_rule_set, None);
}

#[test]
fn restoring_a_snapshot_of_a_set_that_did_not_exist_removes_it() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save_config(store.path(), AppConfig::default());
    let config = store.load().unwrap();
    let created = create_rule_set(&store, "New", RuleTarget::Proxy).unwrap();
    let snapshot = RuleSetsSnapshot::of(&config, &[created.id], true);

    restore_rule_sets(&store, &snapshot).unwrap();

    let restored = store.load().unwrap();
    assert!(restored.rule_sets.is_empty());
    assert_eq!(restored.active_rule_set, None);
}

#[test]
fn restoring_leaves_out_rules_of_missing_lists_and_blocks_missing_exits() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut config = AppConfig::default();
    config
        .rule_sets
        .push(RuleSet::new(RuleSetId::new("1"), "Main", RuleTarget::Proxy));
    save_config(store.path(), config);
    let mut set = RuleSet::new(RuleSetId::new("1"), "Main", RuleTarget::Proxy);
    set.rules = vec![
        rule("1", "example.com"),
        Rule {
            matcher: RuleMatcher::List {
                list: rosetun_config::ListId::new("gone"),
                category: None,
            },
            ..rule("2", "unused.invalid")
        },
        Rule {
            target: RuleTarget::Exit,
            exit: Some(ExitId::new("gone")),
            ..rule("3", "exit.example.com")
        },
    ];
    let snapshot = RuleSetsSnapshot {
        list_ids: Vec::new(),
        lists: None,
        sets: vec![SetSnapshot {
            id: set.id.clone(),
            index: 0,
            set: Some(set),
        }],
        active: None,
    };

    let restored = restore_rule_sets(&store, &snapshot).unwrap();

    assert_eq!(restored.dropped, 1);
    let rules = &store.load().unwrap().rule_sets[0].rules;
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[1].target, RuleTarget::Block);
    assert_eq!(rules[1].exit, None);
}

#[test]
fn create_and_rename_rule_sets_validate_names_and_select_only_the_first() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let first = create_rule_set(&store, "  First  ", RuleTarget::Direct).unwrap();
    assert_eq!(
        first,
        RuleSet::new(RuleSetId::new("1"), "First", RuleTarget::Direct)
    );
    assert_eq!(
        store.load().unwrap().active_rule_set,
        Some(first.id.clone())
    );

    let second = create_rule_set(&store, "Second", RuleTarget::Block).unwrap();
    assert_eq!(second.id, RuleSetId::new("2"));
    assert_eq!(
        store.load().unwrap().active_rule_set,
        Some(first.id.clone())
    );

    rename_rule_set(&store, &second.id, "  Renamed  ").unwrap();
    let config = store.load().unwrap();
    assert_eq!(config.rule_sets[1].name, "Renamed");
    assert_eq!(config.active_rule_set, Some(first.id));
    assert_no_write!(
        store,
        create_rule_set(&store, " \t ", RuleTarget::Proxy),
        RuleSetError::EmptyName
    );
    assert_no_write!(
        store,
        rename_rule_set(&store, &second.id, "  "),
        RuleSetError::EmptyName
    );
    assert_no_write!(
        store,
        rename_rule_set(&store, &RuleSetId::new("missing"), "Name"),
        RuleSetError::SetNotFound
    );
}

#[test]
fn deletion_clears_only_the_active_rule_set() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let first = create_rule_set(&store, "First", RuleTarget::Proxy).unwrap();
    let second = create_rule_set(&store, "Second", RuleTarget::Block).unwrap();

    delete_rule_set(&store, &second.id).unwrap();
    assert_eq!(
        store.load().unwrap().active_rule_set,
        Some(first.id.clone())
    );
    assert_no_write!(
        store,
        delete_rule_set(&store, &second.id),
        RuleSetError::SetNotFound
    );
    delete_rule_set(&store, &first.id).unwrap();
    let config = store.load().unwrap();
    assert!(config.rule_sets.is_empty());
    assert_eq!(config.active_rule_set, None);

    let replacement = create_rule_set(&store, "Replacement", RuleTarget::Proxy).unwrap();
    assert_eq!(replacement.id, RuleSetId::new("1"));
    assert_eq!(store.load().unwrap().active_rule_set, Some(replacement.id));
}

#[test]
fn deleting_active_set_does_not_select_an_inactive_set() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let first = create_rule_set(&store, "First", RuleTarget::Proxy).unwrap();
    let second = create_rule_set(&store, "Second", RuleTarget::Direct).unwrap();
    delete_rule_set(&store, &first.id).unwrap();
    assert_eq!(store.load().unwrap().rule_sets[0].id, second.id);
    assert_eq!(store.load().unwrap().active_rule_set, None);
    create_rule_set(&store, "Third", RuleTarget::Proxy).unwrap();
    assert_eq!(store.load().unwrap().active_rule_set, None);
}

#[test]
fn set_default_target_persists_and_missing_set_does_not_write() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    set_default_target(&store, &set.id, RuleTarget::Block).unwrap();
    assert_eq!(
        store.load().unwrap().rule_sets[0].default_target,
        RuleTarget::Block
    );
    assert_no_write!(
        store,
        set_default_target(&store, &RuleSetId::new("missing"), RuleTarget::Direct),
        RuleSetError::SetNotFound
    );
}

#[test]
fn added_rules_are_enabled_first_and_unique_even_when_disabled() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let first = add_rule(
        &store,
        &set.id,
        domain("a.example"),
        &RuleDestination::Direct,
        FlowPriority::Normal,
    )
    .unwrap();
    let second = add_rule(
        &store,
        &set.id,
        domain("b.example"),
        &RuleDestination::Block,
        FlowPriority::Normal,
    )
    .unwrap();
    assert_eq!(first.id, RuleId::new("1"));
    assert_eq!(second.id, RuleId::new("2"));
    assert!(second.enabled);
    assert_eq!(second.target, RuleTarget::Block);
    assert_eq!(
        store.load().unwrap().rule_sets[0].rules,
        vec![second, first.clone()]
    );

    set_rule_enabled(&store, &set.id, &first.id, false).unwrap();
    assert_no_write!(
        store,
        add_rule(
            &store,
            &set.id,
            domain("a.example"),
            &RuleDestination::Block,
            FlowPriority::Normal
        ),
        RuleSetError::DuplicateRule
    );
    assert_no_write!(
        store,
        add_rule(
            &store,
            &RuleSetId::new("missing"),
            domain("c.example"),
            &RuleDestination::Proxy,
            FlowPriority::Normal
        ),
        RuleSetError::SetNotFound
    );
}

#[test]
fn temporary_rules_skip_existing_and_repeated_matchers_without_reusing_ids() {
    let existing = [rule("t1", "old.example"), rule("t3", "other.example")];
    let result = temporary_rules(
        &existing,
        vec![
            domain("first.example"),
            domain("old.example"),
            domain("second.example"),
            domain("first.example"),
        ],
        &RuleDestination::Direct,
        FlowPriority::Normal,
    )
    .unwrap();
    assert_eq!(result.skipped, 2);
    assert_eq!(result.added.len(), 2);
    assert_eq!(result.added[0].id, RuleId::new("t2"));
    assert_eq!(result.added[1].id, RuleId::new("t4"));
    assert_eq!(result.added[0].matcher, domain("first.example"));
    assert_eq!(result.added[1].matcher, domain("second.example"));
    assert!(
        result
            .added
            .iter()
            .all(|rule| rule.enabled && rule.target == RuleTarget::Direct)
    );
    assert_eq!(
        temporary_rules(
            &existing,
            vec![domain("old.example")],
            &RuleDestination::Proxy,
            FlowPriority::Normal
        )
        .unwrap(),
        AddedRules {
            added: Vec::new(),
            skipped: 1
        }
    );
}

#[test]
fn batch_add_preserves_input_order_at_the_top_and_skips_duplicates() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let old = add_rule(
        &store,
        &set.id,
        domain("old.example"),
        &RuleDestination::Block,
        FlowPriority::Normal,
    )
    .unwrap();
    let result = add_rules(
        &store,
        &set.id,
        vec![
            domain("first.example"),
            domain("old.example"),
            domain("second.example"),
            domain("first.example"),
        ],
        &RuleDestination::Direct,
        FlowPriority::Normal,
    )
    .unwrap();
    assert_eq!(result.skipped, 2);
    assert_eq!(result.added.len(), 2);
    assert_eq!(result.added[0].id, RuleId::new("2"));
    assert_eq!(result.added[1].id, RuleId::new("3"));
    assert_eq!(result.added[0].matcher, domain("first.example"));
    assert_eq!(result.added[1].matcher, domain("second.example"));
    assert!(
        result
            .added
            .iter()
            .all(|rule| rule.enabled && rule.target == RuleTarget::Direct)
    );
    assert_eq!(
        store.load().unwrap().rule_sets[0].rules,
        vec![result.added[0].clone(), result.added[1].clone(), old]
    );
    assert_no_write!(
        store,
        add_rules(
            &store,
            &set.id,
            vec![domain("old.example"), domain("first.example")],
            &RuleDestination::Proxy,
            FlowPriority::Normal
        ),
        RuleSetError::DuplicateRule
    );
    let before = fs::read(store.path()).unwrap();
    assert_eq!(
        add_rules(
            &store,
            &set.id,
            Vec::new(),
            &RuleDestination::Proxy,
            FlowPriority::Normal
        )
        .unwrap(),
        AddedRules {
            added: Vec::new(),
            skipped: 0
        }
    );
    assert_eq!(fs::read(store.path()).unwrap(), before);
}

#[test]
fn update_rule_keeps_identity_position_and_enabled_and_rejects_other_matchers() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let first = add_rule(
        &store,
        &set.id,
        domain("first.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    let middle = add_rule(
        &store,
        &set.id,
        domain("middle.example"),
        &RuleDestination::Block,
        FlowPriority::Normal,
    )
    .unwrap();
    let last = add_rule(
        &store,
        &set.id,
        domain("last.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    set_rule_enabled(&store, &set.id, &middle.id, false).unwrap();
    assert_no_write!(
        store,
        update_rule(
            &store,
            &set.id,
            &middle.id,
            domain("first.example"),
            &RuleDestination::Direct,
            FlowPriority::Normal
        ),
        RuleSetError::DuplicateRule
    );
    assert_no_write!(
        store,
        update_rule(
            &store,
            &set.id,
            &RuleId::new("missing"),
            domain("new.example"),
            &RuleDestination::Proxy,
            FlowPriority::Normal
        ),
        RuleSetError::RuleNotFound
    );
    update_rule(
        &store,
        &set.id,
        &middle.id,
        domain("middle.example"),
        &RuleDestination::Direct,
        FlowPriority::Normal,
    )
    .unwrap();
    update_rule(
        &store,
        &set.id,
        &middle.id,
        domain("new.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    let rules = store.load().unwrap().rule_sets.remove(0).rules;
    assert_eq!(rules[0], last);
    assert_eq!(rules[1].id, middle.id);
    assert!(!rules[1].enabled);
    assert_eq!(rules[1].matcher, domain("new.example"));
    assert_eq!(rules[1].target, RuleTarget::Proxy);
    assert_eq!(rules[2], first);
}

#[test]
fn new_ids_reuse_gaps_and_ignore_non_numeric_ids() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut set = RuleSet::new(RuleSetId::new("1"), "Set", RuleTarget::Proxy);
    set.rules = vec![
        rule("3", "a.example"),
        rule("custom", "b.example"),
        rule("1", "c.example"),
    ];
    let config = AppConfig {
        rule_sets: vec![
            set,
            RuleSet::new(RuleSetId::new("custom"), "Other", RuleTarget::Proxy),
            RuleSet::new(RuleSetId::new("3"), "Third", RuleTarget::Proxy),
        ],
        active_rule_set: Some(RuleSetId::new("1")),
        ..AppConfig::default()
    };
    save_config(store.path(), config);

    let created = create_rule_set(&store, "New", RuleTarget::Direct).unwrap();
    assert_eq!(created.id, RuleSetId::new("2"));
    assert_eq!(
        store.load().unwrap().active_rule_set,
        Some(RuleSetId::new("1"))
    );
    let in_existing = add_rule(
        &store,
        &RuleSetId::new("1"),
        domain("d.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    assert_eq!(in_existing.id, RuleId::new("2"));
    let in_new = add_rule(
        &store,
        &created.id,
        domain("d.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    assert_eq!(in_new.id, RuleId::new("1"));
}

#[test]
fn changing_rule_target_and_enabled_state_persists() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let rule = add_rule(
        &store,
        &set.id,
        domain("a.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    set_rule_target(&store, &set.id, &rule.id, &RuleDestination::Direct).unwrap();
    set_rule_enabled(&store, &set.id, &rule.id, false).unwrap();
    assert_eq!(
        store.load().unwrap().rule_sets[0].rules[0].target,
        RuleTarget::Direct
    );
    assert!(!store.load().unwrap().rule_sets[0].rules[0].enabled);
    set_rule_enabled(&store, &set.id, &rule.id, true).unwrap();
    assert!(store.load().unwrap().rule_sets[0].rules[0].enabled);

    let missing_set = RuleSetId::new("missing");
    let missing_rule = RuleId::new("missing");
    assert_no_write!(
        store,
        set_rule_target(&store, &missing_set, &rule.id, &RuleDestination::Block),
        RuleSetError::SetNotFound
    );
    assert_no_write!(
        store,
        set_rule_target(&store, &set.id, &missing_rule, &RuleDestination::Block),
        RuleSetError::RuleNotFound
    );
    assert_no_write!(
        store,
        set_rule_enabled(&store, &missing_set, &rule.id, false),
        RuleSetError::SetNotFound
    );
    assert_no_write!(
        store,
        set_rule_enabled(&store, &set.id, &missing_rule, false),
        RuleSetError::RuleNotFound
    );
}

#[test]
fn moving_rules_up_down_and_past_the_end_preserves_order() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let first = add_rule(
        &store,
        &set.id,
        domain("a.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    let middle = add_rule(
        &store,
        &set.id,
        domain("b.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    let last = add_rule(
        &store,
        &set.id,
        domain("c.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();

    let ids = || {
        store.load().unwrap().rule_sets[0]
            .rules
            .iter()
            .map(|rule| rule.id.clone())
            .collect::<Vec<_>>()
    };
    move_rule(&store, &set.id, &first.id, 0).unwrap();
    assert_eq!(
        ids(),
        vec![first.id.clone(), last.id.clone(), middle.id.clone()]
    );
    move_rule(&store, &set.id, &first.id, 2).unwrap();
    assert_eq!(
        ids(),
        vec![last.id.clone(), middle.id.clone(), first.id.clone()]
    );
    move_rule(&store, &set.id, &last.id, usize::MAX).unwrap();
    assert_eq!(ids(), vec![middle.id, first.id.clone(), last.id.clone()]);

    assert_no_write!(
        store,
        move_rule(&store, &RuleSetId::new("missing"), &last.id, 0),
        RuleSetError::SetNotFound
    );
    assert_no_write!(
        store,
        move_rule(&store, &set.id, &RuleId::new("missing"), 0),
        RuleSetError::RuleNotFound
    );
}

#[test]
fn moving_several_rules_preserves_source_order_and_clamps_after_removal() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let rules = ["a", "b", "c", "d", "e"]
        .into_iter()
        .map(|value| {
            add_rule(
                &store,
                &set.id,
                domain(value),
                &RuleDestination::Proxy,
                FlowPriority::Normal,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let ids = || {
        store.load().unwrap().rule_sets[0]
            .rules
            .iter()
            .map(|rule| rule.id.clone())
            .collect::<Vec<_>>()
    };

    move_rules(
        &store,
        &set.id,
        &[
            rules[3].id.clone(),
            rules[1].id.clone(),
            rules[1].id.clone(),
        ],
        0,
    )
    .unwrap();
    assert_eq!(
        ids(),
        vec![
            rules[3].id.clone(),
            rules[1].id.clone(),
            rules[4].id.clone(),
            rules[2].id.clone(),
            rules[0].id.clone(),
        ]
    );

    move_rules(
        &store,
        &set.id,
        &[rules[1].id.clone(), rules[3].id.clone()],
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        ids(),
        vec![
            rules[4].id.clone(),
            rules[2].id.clone(),
            rules[0].id.clone(),
            rules[3].id.clone(),
            rules[1].id.clone(),
        ]
    );

    move_rules(
        &store,
        &set.id,
        &[rules[1].id.clone(), rules[4].id.clone()],
        1,
    )
    .unwrap();
    assert_eq!(
        ids(),
        vec![
            rules[2].id.clone(),
            rules[4].id.clone(),
            rules[1].id.clone(),
            rules[0].id.clone(),
            rules[3].id.clone(),
        ]
    );

    move_rules(
        &store,
        &set.id,
        &[rules[4].id.clone(), rules[1].id.clone()],
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        ids(),
        vec![
            rules[2].id.clone(),
            rules[0].id.clone(),
            rules[3].id.clone(),
            rules[4].id.clone(),
            rules[1].id.clone(),
        ]
    );

    assert_no_write!(
        store,
        move_rules(
            &store,
            &set.id,
            &[rules[0].id.clone(), RuleId::new("missing")],
            0,
        ),
        RuleSetError::RuleNotFound
    );

    let before = fs::read(store.path()).unwrap();
    move_rules(&store, &RuleSetId::new("missing"), &[], 0).unwrap();
    assert_eq!(fs::read(store.path()).unwrap(), before);
}

#[test]
fn removing_rules_persists_and_missing_ids_do_not_write() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let rule = add_rule(
        &store,
        &set.id,
        domain("a.example"),
        &RuleDestination::Direct,
        FlowPriority::Normal,
    )
    .unwrap();
    assert_no_write!(
        store,
        remove_rule(&store, &RuleSetId::new("missing"), &rule.id),
        RuleSetError::SetNotFound
    );
    assert_no_write!(
        store,
        remove_rule(&store, &set.id, &RuleId::new("missing")),
        RuleSetError::RuleNotFound
    );
    remove_rule(&store, &set.id, &rule.id).unwrap();
    assert!(store.load().unwrap().rule_sets[0].rules.is_empty());
    assert_no_write!(
        store,
        remove_rule(&store, &set.id, &rule.id),
        RuleSetError::RuleNotFound
    );
}

#[test]
fn removing_several_rules_deduplicates_and_validates_before_writing() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let rules = ["a", "b", "c", "d"]
        .into_iter()
        .map(|value| {
            add_rule(
                &store,
                &set.id,
                domain(value),
                &RuleDestination::Proxy,
                FlowPriority::Normal,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();

    assert_no_write!(
        store,
        remove_rules(
            &store,
            &set.id,
            &[rules[0].id.clone(), RuleId::new("missing")],
        ),
        RuleSetError::RuleNotFound
    );

    remove_rules(
        &store,
        &set.id,
        &[
            rules[2].id.clone(),
            rules[0].id.clone(),
            rules[2].id.clone(),
        ],
    )
    .unwrap();
    assert_eq!(
        store.load().unwrap().rule_sets[0]
            .rules
            .iter()
            .map(|rule| rule.id.clone())
            .collect::<Vec<_>>(),
        vec![rules[3].id.clone(), rules[1].id.clone()]
    );

    let before = fs::read(store.path()).unwrap();
    remove_rules(&store, &RuleSetId::new("missing"), &[]).unwrap();
    assert_eq!(fs::read(store.path()).unwrap(), before);
}

#[test]
fn domain_input_accepts_exact_suffix_urls_and_idns() {
    for (input, expected) in [
        ("example.com", DomainMatch::Exact("example.com".to_owned())),
        (
            "youtube.com/watch?v=1",
            DomainMatch::Exact("youtube.com".to_owned()),
        ),
        (
            "*.example.com/x",
            DomainMatch::Suffix("example.com".to_owned()),
        ),
        (
            "example.com#top",
            DomainMatch::Exact("example.com".to_owned()),
        ),
        (
            "*.Example.COM",
            DomainMatch::Suffix("example.com".to_owned()),
        ),
        (".ru", DomainMatch::Suffix("ru".to_owned())),
        (
            "https://GitHub.com/path?q=1",
            DomainMatch::Exact("github.com".to_owned()),
        ),
        (
            " example.com. ",
            DomainMatch::Exact("example.com".to_owned()),
        ),
        (
            "пример.рф",
            DomainMatch::Exact("xn--e1afmkfd.xn--p1ai".to_owned()),
        ),
    ] {
        assert_eq!(parse_domain_input(input), Ok(expected), "{input}");
    }
}

#[test]
fn domain_input_rejects_ips_and_invalid_domains() {
    for input in ["1.2.3.4", "[::1]", "https://1.2.3.4/path", "https://[::1]/"] {
        assert_eq!(
            parse_domain_input(input),
            Err(RuleInputError::IpAddress),
            "{input}"
        );
    }
    for input in [
        "a.*.com",
        "example.com:443",
        "example.com:443/x",
        "ex ample.com",
        "",
        "  ",
        "ftp://example.com",
        "*.",
        "https:///",
    ] {
        assert_eq!(
            parse_domain_input(input),
            Err(RuleInputError::InvalidDomain),
            "{input}"
        );
    }
}

#[test]
fn with_subdomains_drops_www_and_keeps_an_explicit_suffix() {
    for (input, subdomains, expected) in [
        (
            "youtube.com",
            true,
            DomainMatch::Suffix("youtube.com".into()),
        ),
        (
            "https://www.youtube.com/watch?v=1",
            true,
            DomainMatch::Suffix("youtube.com".into()),
        ),
        ("www.com", true, DomainMatch::Suffix("www.com".into())),
        (
            "www.youtube.com",
            false,
            DomainMatch::Exact("www.youtube.com".into()),
        ),
        (
            "*.example.com",
            false,
            DomainMatch::Suffix("example.com".into()),
        ),
    ] {
        let domain = parse_domain_input(input).unwrap();
        assert_eq!(with_subdomains(domain, subdomains), expected, "{input}");
    }
    assert_eq!(parse_domain_input("ru"), Err(RuleInputError::SingleLabel));
    assert_eq!(
        parse_domain_input("192.168.1.1"),
        Err(RuleInputError::IpAddress)
    );
}

#[test]
fn ip_input_is_normalized_to_a_subnet() {
    for (input, expected) in [
        ("192.0.2.1", "192.0.2.1/32"),
        ("192.0.2.1/32", "192.0.2.1/32"),
        ("198.51.100.0/24", "198.51.100.0/24"),
        ("2001:DB8::1", "2001:db8::1/128"),
        ("2001:db8::/32", "2001:db8::/32"),
    ] {
        assert_eq!(parse_ip_cidr(input).as_deref(), Ok(expected), "{input}");
    }
}

#[test]
fn ip_input_reports_host_bits_with_a_correction_and_refuses_the_rest() {
    for (input, corrected) in [
        ("192.0.2.5/24", "192.0.2.0/24"),
        ("2001:db8::1/32", "2001:db8::/32"),
    ] {
        assert_eq!(
            parse_ip_cidr(input),
            Err(IpCidrError::HostBits {
                corrected: corrected.into()
            })
        );
    }
    for input in ["example.com", "192.0.2.0/33", "2001:db8::/129"] {
        assert_eq!(parse_ip_cidr(input), Err(IpCidrError::Invalid), "{input}");
    }
}

#[test]
fn a_public_address_is_no_local_one() {
    let lines = |address: &str| IpLines {
        addresses: vec![address.into()],
        ..IpLines::default()
    };
    assert!(!ip_lines_have_local_address(&lines("192.0.2.1/32")));
    assert!(ip_lines_have_local_address(&lines("192.168.1.0/24")));
}

#[test]
fn local_network_warning_covers_only_the_requested_prefixes() {
    assert!(local_v4_prefix(10, 0));
    assert!(local_v4_prefix(172, 16));
    assert!(local_v4_prefix(172, 31));
    assert!(!local_v4_prefix(172, 32));
    assert!(local_v4_prefix(192, 168));
    assert!(local_v4_prefix(169, 254));
    assert!(local_v6_prefix(0xfc, 0));
    assert!(local_v6_prefix(0xfd, 0));
    assert!(local_v6_prefix(0xfe, 0x80));
    assert!(local_v6_prefix(0xfe, 0xbf));
    assert!(!local_v6_prefix(0xfe, 0xc0));
}

#[test]
fn process_input_accepts_names_and_absolute_paths() {
    for (input, expected) in [
        (
            "Telegram.exe",
            ProcessMatch::Name("Telegram.exe".to_owned()),
        ),
        (
            "\"C:\\Program Files\\App\\app.exe\"",
            ProcessMatch::Path(PathBuf::from("C:\\Program Files\\App\\app.exe")),
        ),
        (
            "C:/Apps/app.exe",
            ProcessMatch::Path(PathBuf::from("C:/Apps/app.exe")),
        ),
        (
            "/usr/bin/app",
            ProcessMatch::Path(PathBuf::from("/usr/bin/app")),
        ),
        (
            "\\\\server\\share\\app.exe",
            ProcessMatch::Path(PathBuf::from("\\\\server\\share\\app.exe")),
        ),
    ] {
        assert_eq!(parse_process_input(input), Ok(expected), "{input}");
    }
}

#[test]
fn process_input_rejects_relative_paths_and_invalid_names() {
    for input in [
        "apps\\app.exe",
        "apps/app.exe",
        "C:apps\\app.exe",
        "\\app.exe",
    ] {
        assert_eq!(
            parse_process_input(input),
            Err(RuleInputError::RelativePath),
            "{input}"
        );
    }
    for input in ["app*.exe", "", "  ", "\"\"", "app?.exe", "bad:name.exe"] {
        assert_eq!(
            parse_process_input(input),
            Err(RuleInputError::InvalidProcess),
            "{input}"
        );
    }
}

#[test]
fn identical_group_rules_are_unique_even_when_disabled() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let matcher = RuleTemplate::RussianSites.to_group("Russian sites");
    let first = add_rule(
        &store,
        &set.id,
        matcher.clone(),
        &RuleDestination::Direct,
        FlowPriority::Normal,
    )
    .unwrap();
    set_rule_enabled(&store, &set.id, &first.id, false).unwrap();
    assert_no_write!(
        store,
        add_rule(
            &store,
            &set.id,
            matcher,
            &RuleDestination::Block,
            FlowPriority::Normal
        ),
        RuleSetError::DuplicateRule
    );
    assert!(
        add_rule(
            &store,
            &set.id,
            RuleTemplate::Youtube.to_group("YouTube"),
            &RuleDestination::Proxy,
            FlowPriority::Normal
        )
        .is_ok()
    );
}

#[test]
fn template_contents_pass_rule_input_validation() {
    for template in RuleTemplate::ALL {
        for matcher in template.matchers() {
            match matcher {
                RuleMatcher::Domain(DomainMatch::Suffix(domain)) => assert_eq!(
                    parse_domain_input(&format!("*.{domain}")),
                    Ok(DomainMatch::Suffix(domain))
                ),
                RuleMatcher::Domain(DomainMatch::Exact(domain)) => {
                    assert_eq!(parse_domain_input(&domain), Ok(DomainMatch::Exact(domain)));
                }
                RuleMatcher::Domain(DomainMatch::Regex(pattern)) => {
                    assert!(
                        rosetun_config::compile_rule_regex(&pattern).is_some(),
                        "invalid regex in {}: {pattern}",
                        template.key()
                    );
                }
                RuleMatcher::Process(ProcessMatch::Name(name)) => {
                    assert_eq!(parse_process_input(&name), Ok(ProcessMatch::Name(name)));
                }
                other => panic!("unexpected matcher in {}: {other:?}", template.key()),
            }
        }
    }
}

#[test]
fn rule_value_text_formats_every_matcher() {
    for (matcher, expected) in [
        (domain("example.com"), "example.com"),
        (
            RuleMatcher::Domain(DomainMatch::Suffix("example.com".to_owned())),
            "*.example.com",
        ),
        (
            RuleMatcher::Domain(DomainMatch::Keyword("example".to_owned())),
            "contains \"example\"",
        ),
        (
            RuleMatcher::Process(ProcessMatch::Name("Telegram.exe".to_owned())),
            "Telegram.exe",
        ),
        (
            RuleMatcher::Process(ProcessMatch::Path(PathBuf::from("/usr/bin/app"))),
            "/usr/bin/app",
        ),
        (
            RuleMatcher::IpCidr("192.0.2.0/24".to_owned()),
            "192.0.2.0/24",
        ),
        (
            RuleTemplate::RussianSites.to_group("Russian sites"),
            "Russian sites",
        ),
    ] {
        assert_eq!(rule_value_text(&matcher), expected);
    }
}

#[test]
fn exact_and_suffix_domains_round_trip_through_text() {
    for matcher in [
        domain("example.com"),
        RuleMatcher::Domain(DomainMatch::Suffix("example.com".to_owned())),
    ] {
        assert_eq!(
            parse_domain_input(&rule_value_text(&matcher)).map(RuleMatcher::Domain),
            Ok(matcher)
        );
    }
}

#[test]
fn group_ungroup_and_remove_group_item_work_atomically() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();
    let r1 = add_rule(
        &store,
        &set.id,
        domain("a.example"),
        &RuleDestination::Direct,
        FlowPriority::Normal,
    )
    .unwrap();
    let r2 = add_rule(
        &store,
        &set.id,
        domain("b.example"),
        &RuleDestination::Direct,
        FlowPriority::Normal,
    )
    .unwrap();
    let r3 = add_rule(
        &store,
        &set.id,
        domain("c.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();

    // Rules are inserted at 0, so order is [r3, r2, r1]. Grouping r2 and r1 inserts at index 1.
    let group = group_rules(
        &store,
        &set.id,
        &[r1.id.clone(), r2.id.clone()],
        "  My group  ",
        &RuleDestination::Direct,
    )
    .unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded.rule_sets[0].rules.len(), 2);
    assert_eq!(loaded.rule_sets[0].rules[0].id, r3.id);
    assert_eq!(loaded.rule_sets[0].rules[1].id, group.id);
    assert_eq!(
        loaded.rule_sets[0].rules[1].matcher,
        RuleMatcher::Group {
            name: "My group".into(),
            items: vec![domain("b.example"), domain("a.example")],
        }
    );

    // Removing one item keeps the group with 1 item; removing the last item is refused.
    remove_group_item(&store, &set.id, &group.id, 0).unwrap();
    assert_no_write!(
        store,
        remove_group_item(&store, &set.id, &group.id, 0),
        RuleSetError::InvalidGroup
    );

    // Edit group to add another item and rename.
    update_rule(
        &store,
        &set.id,
        &group.id,
        RuleMatcher::Group {
            name: "Renamed".into(),
            items: vec![domain("a.example"), domain("d.example")],
        },
        &RuleDestination::Block,
        FlowPriority::Normal,
    )
    .unwrap();
    set_rule_enabled(&store, &set.id, &group.id, false).unwrap();

    // Ungroup replaces in place, inheriting disabled state and Block target.
    let expanded = ungroup_rule(&store, &set.id, &group.id).unwrap();
    assert_eq!(expanded.len(), 2);
    let loaded = store.load().unwrap();
    assert_eq!(loaded.rule_sets[0].rules.len(), 3);
    assert_eq!(loaded.rule_sets[0].rules[1].matcher, domain("a.example"));
    assert_eq!(loaded.rule_sets[0].rules[2].matcher, domain("d.example"));
    assert!(!loaded.rule_sets[0].rules[1].enabled);
    assert_eq!(loaded.rule_sets[0].rules[1].target, RuleTarget::Block);
}

#[test]
fn invalid_groups_are_rejected_without_writing() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();

    let empty_name = RuleMatcher::Group {
        name: "   ".into(),
        items: vec![domain("example.com")],
    };
    let empty_items = RuleMatcher::Group {
        name: "Empty".into(),
        items: Vec::new(),
    };
    let nested = RuleMatcher::Group {
        name: "Outer".into(),
        items: vec![RuleMatcher::Group {
            name: "Inner".into(),
            items: vec![domain("example.com")],
        }],
    };
    for invalid in [empty_name, empty_items, nested] {
        assert_no_write!(
            store,
            add_rule(
                &store,
                &set.id,
                invalid,
                &RuleDestination::Proxy,
                FlowPriority::Normal
            ),
            RuleSetError::InvalidGroup
        );
    }
}

#[test]
fn add_rules_to_group_merges_deduplicates_and_preserves_target_group() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let set = create_rule_set(&store, "Set", RuleTarget::Proxy).unwrap();

    let first = add_rule(
        &store,
        &set.id,
        domain("keep.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    let target = add_rule(
        &store,
        &set.id,
        RuleMatcher::Group {
            name: "Games".into(),
            items: vec![domain("steam.example")],
        },
        &RuleDestination::Direct,
        FlowPriority::Normal,
    )
    .unwrap();
    set_rule_enabled(&store, &set.id, &target.id, false).unwrap();

    let single = add_rule(
        &store,
        &set.id,
        domain("valorant.example"),
        &RuleDestination::Proxy,
        FlowPriority::Normal,
    )
    .unwrap();
    let other_group = add_rule(
        &store,
        &set.id,
        RuleMatcher::Group {
            name: "Extra".into(),
            items: vec![domain("steam.example"), domain("epic.example")],
        },
        &RuleDestination::Block,
        FlowPriority::Normal,
    )
    .unwrap();

    // Including target itself in the selection is tolerated and ignored; other
    // selected rules and groups are flattened, deduplicated, and removed.
    let updated = add_rules_to_group(
        &store,
        &set.id,
        &[target.id.clone(), single.id.clone(), other_group.id.clone()],
        &target.id,
    )
    .unwrap();
    assert_eq!(updated.id, target.id);
    assert!(!updated.enabled);
    assert_eq!(updated.target, RuleTarget::Direct);
    assert_eq!(
        updated.matcher,
        RuleMatcher::Group {
            name: "Games".into(),
            items: vec![
                domain("steam.example"),
                domain("epic.example"),
                domain("valorant.example"),
            ],
        }
    );

    let loaded = store.load().unwrap();
    assert_eq!(loaded.rule_sets[0].rules.len(), 2);
    assert_eq!(loaded.rule_sets[0].rules[0].id, target.id);
    assert_eq!(loaded.rule_sets[0].rules[1].id, first.id);

    // Reject self-only, non-group target, and unknown rule IDs without writing.
    assert_no_write!(
        store,
        add_rules_to_group(
            &store,
            &set.id,
            std::slice::from_ref(&target.id),
            &target.id
        ),
        RuleSetError::InvalidGroup
    );
    assert_no_write!(
        store,
        add_rules_to_group(&store, &set.id, std::slice::from_ref(&target.id), &first.id),
        RuleSetError::InvalidGroup
    );
    assert_no_write!(
        store,
        add_rules_to_group(&store, &set.id, &[RuleId::new("missing")], &target.id),
        RuleSetError::RuleNotFound
    );
}
