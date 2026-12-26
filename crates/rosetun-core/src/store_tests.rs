use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{StoreError, backup_with_link, config_path_with, load, save};
use crate::Store;
use rosetun_config::{
    AppConfig, CONFIG_VERSION, ConfigError, DomainMatch, Node, NodeId, Outbound, Rule, RuleId,
    RuleMatcher, RuleSet, RuleSetId, RuleTarget, Selection, StreamSettings, Subscription,
    SubscriptionId, TrojanParams, from_json,
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new() -> Self {
        loop {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("rosetun-store-{}-{sequence}", std::process::id()));

            match fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create test directory: {error}"),
            }
        }
    }

    fn config_path(&self) -> PathBuf {
        self.path.join("config.json")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn config_temporaries(directory: &TestDirectory) -> Vec<PathBuf> {
    fs::read_dir(&directory.path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            name.starts_with("config.json.") && name.ends_with(".tmp")
        })
        .collect()
}

fn selected_config() -> AppConfig {
    let subscription_id = SubscriptionId::new("subscription");
    let node_id = NodeId::new("node");
    let rule_set_id = RuleSetId::new("rules");
    let node = Node {
        id: node_id.clone(),
        name: "Test node".to_owned(),
        server: "example.com".to_owned(),
        port: 443,
        outbound: Outbound::Trojan(TrojanParams {
            password: "test-secret".to_owned(),
        }),
        stream: StreamSettings::default(),
        raw: None,
    };

    let mut rule_set = RuleSet::new(rule_set_id.clone(), "Test rules", RuleTarget::Proxy);
    rule_set.rules.push(Rule {
        id: RuleId::new("block"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("192.0.2.0/24".to_owned()),
        target: RuleTarget::Block,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });

    AppConfig {
        subscriptions: vec![Subscription {
            id: subscription_id.clone(),
            name: "Test subscription".to_owned(),
            url: "https://example.com/subscription".to_owned(),
            nodes: vec![node],
            auto_update: false,
            updated_at_unix: None,
            user_agent: None,
            send_hwid: true,
            hwid_scope: rosetun_config::HwidScope::Machine,
            info: None,
            update_interval_hours: None,
            support_url: None,
            web_page_url: None,
            announce: None,
            notices: Vec::new(),
            unknown_options: Vec::new(),
            favorites: Vec::new(),
            via: None,
        }],
        rule_sets: vec![rule_set],
        active: Some(Selection {
            subscription: subscription_id,
            node: node_id,
        }),
        active_rule_set: Some(rule_set_id),
        ..AppConfig::default()
    }
}

fn dangling_node_config() -> AppConfig {
    AppConfig {
        active: Some(Selection {
            subscription: SubscriptionId::new("missing"),
            node: NodeId::new("missing"),
        }),
        ..AppConfig::default()
    }
}

fn dangling_rules_config() -> AppConfig {
    AppConfig {
        active_rule_set: Some(RuleSetId::new("missing")),
        ..AppConfig::default()
    }
}

fn parsed_from_template(subscription: &Subscription) -> rosetun_subscription::Parsed {
    rosetun_subscription::Parsed {
        format: rosetun_subscription::Format::Links { base64: false },
        nodes: subscription.nodes.clone(),
        skipped: Vec::new(),
        unknown_options: Default::default(),
        meta: rosetun_subscription::SubscriptionMeta {
            title: None,
            info: subscription.info.clone(),
            update_interval_hours: subscription.update_interval_hours,
            support_url: subscription.support_url.clone(),
            web_page_url: subscription.web_page_url.clone(),
            announce: subscription.announce.clone(),
            notices: subscription.notices.clone(),
            routing: None,
        },
    }
}

#[test]
fn adding_duplicate_url_preserves_existing_bytes() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let initial = selected_config();
    let prepared = initial.subscriptions[0].clone();

    save(store.path(), &AppConfig::default()).unwrap();
    assert!(store.load().unwrap().subscriptions.is_empty());

    save(store.path(), &initial).unwrap();
    let before = fs::read(store.path()).unwrap();
    let parsed = parsed_from_template(&prepared);
    let result = crate::add_subscription(&store, prepared, parsed, 42);

    assert!(matches!(
        result,
        Err(crate::AddSubscriptionError::AlreadyExists)
    ));
    assert_eq!(fs::read(store.path()).unwrap(), before);
    assert_eq!(store.load().unwrap(), initial);
}

#[test]
fn adding_subscription_allocates_smallest_free_positive_id() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut initial = selected_config();
    let mut prepared = initial.subscriptions[0].clone();

    for id in ["1", "3", "01", "custom"] {
        let mut subscription = prepared.clone();
        subscription.id = SubscriptionId::new(id);
        initial.subscriptions.push(subscription);
    }
    save(store.path(), &initial).unwrap();

    prepared.url = "https://new.example.com/subscription".into();
    let parsed = parsed_from_template(&prepared);
    let (added, report) = crate::add_subscription(&store, prepared.clone(), parsed, 42).unwrap();

    assert_eq!(added.id, SubscriptionId::new("2"));
    let mut expected_added = prepared;
    expected_added.updated_at_unix = Some(42);
    expected_added.id = SubscriptionId::new("2");
    assert_eq!(report.added, expected_added.nodes.len());
    assert_eq!(report.removed, 0);
    assert_eq!(report.retained, 0);
    assert!(!report.selection_cleared);
    assert_eq!(report.notices, expected_added.notices);
    assert_eq!(added, expected_added);

    let saved = store.load().unwrap();
    initial.subscriptions.push(added);
    assert_eq!(saved, initial);
}

#[test]
fn adding_subscription_uses_configuration_changed_before_commit() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let initial = selected_config();
    save(store.path(), &initial).unwrap();
    let mut prepared = initial.subscriptions[0].clone();

    store
        .modify(|current| {
            let mut external = prepared.clone();
            external.id = SubscriptionId::new("1");
            external.name = "Added during fetch".to_owned();
            current.subscriptions.push(external);
            current.subscriptions[0].name = "Renamed during fetch".to_owned();
            current.active = None;
            Ok::<_, StoreError>(())
        })
        .unwrap();
    let before = store.load().unwrap();

    prepared.url = "https://new.example.com/subscription".into();
    let parsed = parsed_from_template(&prepared);
    let (added, _) = crate::add_subscription(&store, prepared, parsed, 42).unwrap();

    assert_eq!(added.id, SubscriptionId::new("2"));
    let mut expected = before;
    expected.subscriptions.push(added);
    assert_eq!(store.load().unwrap(), expected);
}

#[test]
fn adding_first_subscription_creates_configuration_without_selecting_node() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let prepared = selected_config().subscriptions.remove(0);

    let parsed = parsed_from_template(&prepared);
    let (added, _) = crate::add_subscription(&store, prepared, parsed, 42).unwrap();

    assert_eq!(added.id, SubscriptionId::new("1"));
    let saved = store.load().unwrap();
    let mut expected = AppConfig::default();
    expected.subscriptions.push(added);
    assert_eq!(saved, expected);
}

#[test]
fn failed_addition_save_preserves_existing_configuration() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let initial = selected_config();
    save(store.path(), &initial).unwrap();
    let before = fs::read(store.path()).unwrap();
    store.fail_next_save_for_test();

    let mut prepared = initial.subscriptions[0].clone();
    prepared.url = "https://new.example.com/subscription".into();
    let parsed = parsed_from_template(&prepared);
    let result = crate::add_subscription(&store, prepared, parsed, 42);

    assert!(matches!(
        result,
        Err(crate::AddSubscriptionError::Store(StoreError::Io { .. }))
    ));
    assert_eq!(fs::read(store.path()).unwrap(), before);
    assert_eq!(store.load().unwrap(), initial);
}

#[test]
fn removing_selected_subscription_preserves_rules() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let initial = selected_config();
    save(store.path(), &initial).unwrap();

    crate::remove_subscription(&store, &SubscriptionId::new("subscription")).unwrap();

    let saved = store.load().unwrap();
    let mut expected = initial;
    expected.subscriptions.clear();
    expected.active = None;
    assert_eq!(saved, expected);
    assert!(!saved.rule_sets.is_empty());
    assert!(saved.active_rule_set.is_some());
}

#[test]
fn removing_other_subscription_preserves_active_selection() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut initial = selected_config();
    let mut other = initial.subscriptions[0].clone();
    other.id = SubscriptionId::new("other");
    initial.subscriptions.push(other);
    save(store.path(), &initial).unwrap();

    crate::remove_subscription(&store, &SubscriptionId::new("other")).unwrap();

    let saved = store.load().unwrap();
    let mut expected = initial;
    expected.subscriptions.pop();
    assert_eq!(saved, expected);
    assert!(saved.active.is_some());
}

#[test]
fn removing_unknown_subscription_preserves_existing_bytes() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save(store.path(), &selected_config()).unwrap();
    let before = fs::read(store.path()).unwrap();

    let result = crate::remove_subscription(&store, &SubscriptionId::new("missing"));

    assert!(matches!(
        result,
        Err(crate::RemoveSubscriptionError::SubscriptionNotFound)
    ));
    assert_eq!(fs::read(store.path()).unwrap(), before);
}

#[test]
fn removing_unknown_subscription_does_not_create_configuration() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());

    let result = crate::remove_subscription(&store, &SubscriptionId::new("missing"));

    assert!(matches!(
        result,
        Err(crate::RemoveSubscriptionError::SubscriptionNotFound)
    ));
    assert!(!store.path().exists());
}

#[test]
fn failed_removal_save_preserves_subscription_selection_and_rules() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let initial = selected_config();
    save(store.path(), &initial).unwrap();
    let before = fs::read(store.path()).unwrap();
    store.fail_next_save_for_test();

    let result = crate::remove_subscription(&store, &SubscriptionId::new("subscription"));

    assert!(matches!(
        result,
        Err(crate::RemoveSubscriptionError::Store(StoreError::Io { .. }))
    ));
    assert_eq!(fs::read(store.path()).unwrap(), before);
    assert_eq!(store.load().unwrap(), initial);
}

#[test]
fn selecting_node_preserves_rules_and_local_preferences() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut initial = selected_config();
    initial.active = None;
    save(store.path(), &initial).unwrap();

    let name = crate::select_node(
        &store,
        &SubscriptionId::new("subscription"),
        &NodeId::new("node"),
    )
    .unwrap();

    let saved = store.load().unwrap();
    assert_eq!(name, "Test node");
    assert_eq!(
        saved.active,
        Some(Selection {
            subscription: SubscriptionId::new("subscription"),
            node: NodeId::new("node"),
        })
    );

    let mut expected = initial;
    expected.active = saved.active.clone();
    expected.interface.recent_servers = saved.active.clone().into_iter().collect();
    assert_eq!(saved, expected);
}

#[test]
fn invalid_selection_preserves_existing_bytes() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save(store.path(), &selected_config()).unwrap();
    let before = fs::read(store.path()).unwrap();

    let result = crate::select_node(
        &store,
        &SubscriptionId::new("missing"),
        &NodeId::new("node"),
    );
    assert!(matches!(
        result,
        Err(crate::SelectNodeError::SubscriptionNotFound)
    ));
    assert_eq!(fs::read(store.path()).unwrap(), before);

    let result = crate::select_node(
        &store,
        &SubscriptionId::new("subscription"),
        &NodeId::new("missing"),
    );
    assert!(matches!(result, Err(crate::SelectNodeError::NodeNotFound)));
    assert_eq!(fs::read(store.path()).unwrap(), before);
}

#[test]
fn selecting_missing_subscription_does_not_create_configuration() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());

    let result = crate::select_node(
        &store,
        &SubscriptionId::new("missing"),
        &NodeId::new("missing"),
    );

    assert!(matches!(
        result,
        Err(crate::SelectNodeError::SubscriptionNotFound)
    ));
    assert!(!store.path().exists());
}

#[test]
fn failed_selection_save_preserves_previous_configuration() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut initial = selected_config();
    initial.active = None;
    save(store.path(), &initial).unwrap();
    let before = fs::read(store.path()).unwrap();
    store.fail_next_save_for_test();

    let result = crate::select_node(
        &store,
        &SubscriptionId::new("subscription"),
        &NodeId::new("node"),
    );

    assert!(matches!(
        result,
        Err(crate::SelectNodeError::Store(StoreError::Io { .. }))
    ));
    assert_eq!(fs::read(store.path()).unwrap(), before);
    assert_eq!(store.load().unwrap(), initial);
}

#[test]
fn rule_selection_and_reset_preserve_other_settings() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut initial = selected_config();
    initial.active_rule_set = None;
    save(store.path(), &initial).unwrap();

    crate::select_rule_set(&store, Some(&RuleSetId::new("rules"))).unwrap();
    let mut expected = initial.clone();
    expected.active_rule_set = Some(RuleSetId::new("rules"));
    assert_eq!(store.load().unwrap(), expected);

    let before = fs::read(store.path()).unwrap();
    assert!(matches!(
        crate::select_rule_set(&store, Some(&RuleSetId::new("missing"))),
        Err(crate::SelectRuleSetError::NotFound)
    ));
    assert_eq!(fs::read(store.path()).unwrap(), before);

    crate::select_rule_set(&store, None).unwrap();
    assert_eq!(store.load().unwrap(), initial);
}

#[test]
fn kill_switch_mutation_changes_only_that_setting() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let initial = selected_config();
    save(store.path(), &initial).unwrap();
    let mut expected = initial.clone();

    for enabled in [true, false] {
        crate::set_kill_switch(&store, enabled).unwrap();
        expected.settings.kill_switch = enabled;
        assert_eq!(store.load().unwrap(), expected);
    }
}

#[test]
fn modify_reloads_configuration_before_applying_change() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save(store.path(), &selected_config()).unwrap();

    let stale = store.load().unwrap();
    let mut external = stale.clone();
    let mut second_node = external.subscriptions[0].nodes[0].clone();
    second_node.id = NodeId::new("external-node");
    second_node.name = "Externally selected node".to_owned();
    external.subscriptions[0].nodes.push(second_node);
    external.active.as_mut().unwrap().node = NodeId::new("external-node");

    fs::write(store.path(), serde_json::to_vec_pretty(&external).unwrap()).unwrap();

    store
        .modify(|config| {
            config.subscriptions[0].name = "Updated name".to_owned();
            Ok::<_, StoreError>(())
        })
        .unwrap();

    let saved = store.load().unwrap();
    assert_eq!(saved.active, external.active);
    assert_eq!(
        saved.subscriptions[0].nodes,
        external.subscriptions[0].nodes
    );
    assert_eq!(saved.subscriptions[0].name, "Updated name");
    assert_ne!(saved.active, stale.active);
}

#[test]
fn cloned_stores_serialize_writes() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|worker| {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                for entry in 0..25 {
                    store
                        .modify(|config| {
                            config.rule_sets.push(RuleSet::new(
                                RuleSetId::new(format!("{worker}-{entry}")),
                                "Concurrent rules",
                                RuleTarget::Proxy,
                            ));
                            Ok::<_, StoreError>(())
                        })
                        .unwrap();
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }

    let persisted = store.load().unwrap();
    assert_eq!(persisted.rule_sets.len(), 200);
    let ids: std::collections::HashSet<_> =
        persisted.rule_sets.iter().map(|rules| &rules.id).collect();
    assert_eq!(ids.len(), 200);
}

#[test]
fn independently_opened_stores_preserve_concurrent_edits() {
    let directory = TestDirectory::new();
    let first = Store::at(directory.config_path());
    let second = Store::at(directory.config_path());
    save(first.path(), &selected_config()).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

    let first_barrier = barrier.clone();
    let rules = std::thread::spawn(move || {
        first_barrier.wait();
        for index in 0..100 {
            first
                .modify(|config| {
                    config.rule_sets.push(RuleSet::new(
                        RuleSetId::new(format!("rules-{index}")),
                        "Added rules",
                        RuleTarget::Proxy,
                    ));
                    Ok::<_, StoreError>(())
                })
                .unwrap();
        }
    });
    let subscriptions = std::thread::spawn(move || {
        barrier.wait();
        for index in 0..100 {
            second
                .modify(|config| {
                    let mut subscription = config.subscriptions[0].clone();
                    subscription.id = SubscriptionId::new(format!("subscription-{index}"));
                    config.subscriptions.push(subscription);
                    Ok::<_, StoreError>(())
                })
                .unwrap();
        }
    });
    rules.join().unwrap();
    subscriptions.join().unwrap();

    let persisted = Store::at(directory.config_path()).load().unwrap();
    assert!(directory.path.join("config.json.lock").is_file());
    assert_eq!(persisted.rule_sets.len(), 101);
    assert_eq!(persisted.subscriptions.len(), 101);
    assert_eq!(
        persisted
            .rule_sets
            .iter()
            .map(|rules| &rules.id)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        101
    );
    assert_eq!(
        persisted
            .subscriptions
            .iter()
            .map(|subscription| &subscription.id)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        101
    );
}

#[test]
fn two_processes_preserve_concurrent_rules() {
    const CHILD: &str = "ROSETUN_STORE_TEST_CHILD";
    const PATH: &str = "ROSETUN_STORE_TEST_PATH";
    const TEST: &str = "store::tests::two_processes_preserve_concurrent_rules";
    const READY: &str = "ROSETUN_STORE_READY";

    if let Some(worker) = std::env::var_os(CHILD) {
        let store = Store::at(std::env::var_os(PATH).expect("child config path"));
        println!("\n{READY}");
        io::stdout().flush().unwrap();
        let mut signal = String::new();
        io::stdin().read_line(&mut signal).unwrap();
        assert_eq!(signal.trim(), "go");

        for index in 0..50 {
            let id = format!("{worker}-{index}", worker = worker.to_string_lossy());
            store
                .modify(|config| {
                    config.rule_sets[0].rules.push(Rule {
                        id: RuleId::new(id.clone()),
                        enabled: true,
                        matcher: RuleMatcher::Domain(DomainMatch::Exact(format!(
                            "{id}.example.com"
                        ))),
                        target: RuleTarget::Direct,
                        exit: None,
                        priority: rosetun_config::FlowPriority::Normal,
                    });
                    Ok::<_, StoreError>(())
                })
                .unwrap();
        }
        return;
    }

    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save(store.path(), &selected_config()).unwrap();
    let executable = std::env::current_exe().unwrap();
    let mut children: Vec<_> = (0..2)
        .map(|worker| {
            Command::new(&executable)
                .args(["--exact", TEST, "--nocapture"])
                .env(CHILD, worker.to_string())
                .env(PATH, store.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut outputs: Vec<_> = children
        .iter_mut()
        .map(|child| BufReader::new(child.stdout.take().unwrap()))
        .collect();
    for output in &mut outputs {
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                output.read_line(&mut line).unwrap(),
                0,
                "child exited before ready"
            );
            if line.contains(READY) {
                break;
            }
        }
    }
    for child in &mut children {
        writeln!(child.stdin.take().unwrap(), "go").unwrap();
    }
    for (child, output) in children.iter_mut().zip(&mut outputs) {
        let status = child.wait().unwrap();
        let mut remainder = String::new();
        output.read_to_string(&mut remainder).unwrap();
        assert!(status.success(), "child failed: {remainder}");
    }

    let persisted = store.load().unwrap();
    assert_eq!(persisted.rule_sets[0].rules.len(), 101);
    let ids: std::collections::HashSet<_> = persisted.rule_sets[0]
        .rules
        .iter()
        .map(|rule| rule.id.as_str())
        .collect();
    assert_eq!(ids.len(), 101);
    for worker in 0..2 {
        for index in 0..50 {
            assert!(ids.contains(format!("{worker}-{index}").as_str()));
        }
    }
}

#[test]
fn poisoned_write_lock_does_not_prevent_later_writes() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save(store.path(), &selected_config()).unwrap();
    let before = fs::read(store.path()).unwrap();
    let panicking = store.clone();
    assert!(
        std::thread::spawn(move || {
            let _ = panicking.modify::<(), StoreError>(|config| {
                config.subscriptions.clear();
                panic!("interrupted mutation");
            });
        })
        .join()
        .is_err()
    );
    assert_eq!(fs::read(store.path()).unwrap(), before);

    store
        .modify(|config| {
            config.subscriptions[0].name = "Recovered".to_owned();
            Ok::<_, StoreError>(())
        })
        .unwrap();
    assert_eq!(store.load().unwrap().subscriptions[0].name, "Recovered");
}

#[test]
fn change_error_preserves_existing_bytes() {
    #[derive(Debug, thiserror::Error)]
    enum ChangeError {
        #[error(transparent)]
        Store(#[from] StoreError),
        #[error("change rejected")]
        Rejected,
    }

    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save(store.path(), &selected_config()).unwrap();
    let original = fs::read(store.path()).unwrap();

    let result = store.modify(|config| {
        config.subscriptions.clear();
        config.active = None;
        Err::<(), _>(ChangeError::Rejected)
    });

    assert!(matches!(result, Err(ChangeError::Rejected)));
    assert_eq!(fs::read(store.path()).unwrap(), original);
}

#[test]
fn failed_modify_save_preserves_existing_bytes() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save(store.path(), &selected_config()).unwrap();
    let original = fs::read(store.path()).unwrap();
    store.fail_next_save_for_test();

    let result = store.modify(|config| {
        config.subscriptions[0].name = "Unsaved name".to_owned();
        Ok::<_, StoreError>(())
    });

    assert!(matches!(result, Err(StoreError::Io { .. })));
    assert_eq!(fs::read(store.path()).unwrap(), original);
}

#[test]
fn change_error_does_not_create_a_missing_file() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());

    let result = store.modify(|_| Err::<(), _>(StoreError::NoConfigDir));

    assert!(matches!(result, Err(StoreError::NoConfigDir)));
    assert!(!store.path().exists());
}

#[test]
fn missing_file_loads_defaults_without_creating_a_file() {
    let directory = TestDirectory::new();
    let path = directory.config_path();

    assert_eq!(load(&path).unwrap(), AppConfig::default());
    assert!(!path.exists());
}

#[test]
fn save_and_load_round_trip_and_replace_existing_file() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let config = selected_config();

    save(&path, &AppConfig::default()).unwrap();
    save(&path, &config).unwrap();

    assert_eq!(load(&path).unwrap(), config);
    assert!(config_temporaries(&directory).is_empty());
}

#[test]
fn save_does_not_touch_old_temporary_files() {
    let directory = TestDirectory::new();
    let old = directory.path.join("config.json.12345.0.tmp");
    fs::write(&old, b"unfinished").unwrap();

    save(&directory.config_path(), &selected_config()).unwrap();

    assert_eq!(fs::read(&old).unwrap(), b"unfinished");
    assert_eq!(config_temporaries(&directory), vec![old]);
}

#[test]
fn missing_fields_load_defaults() {
    let directory = TestDirectory::new();
    let path = directory.config_path();

    for contents in ["{}", r#"{"version":1}"#] {
        fs::write(&path, contents).unwrap();
        assert_eq!(load(&path).unwrap(), AppConfig::default());
        assert_eq!(fs::read_to_string(&path).unwrap(), contents);
    }
}

#[test]
fn leading_utf8_bom_is_removed_once() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let contents = b"\xef\xbb\xbf{}";

    fs::write(&path, contents).unwrap();
    assert_eq!(load(&path).unwrap(), AppConfig::default());
    assert_eq!(fs::read(&path).unwrap(), contents);

    fs::write(&path, b"\xef\xbb\xbf\xef\xbb\xbf{}").unwrap();
    assert!(matches!(load(&path), Err(StoreError::Parse { .. })));
}

#[test]
fn released_alpha_configuration_round_trips_through_a_modification() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let original = include_bytes!("../../rosetun-config/tests/fixtures/v0.1.0-alpha.1.json");
    fs::write(store.path(), original).unwrap();
    let (mut expected, migrated_from) = from_json(original).unwrap();
    assert_eq!(migrated_from, Some(1));
    assert_eq!(store.load().unwrap(), expected);
    assert!(!directory.path.join("config.v1.json").exists());

    store
        .modify(|config| {
            config.settings.kill_switch = false;
            Ok::<_, StoreError>(())
        })
        .unwrap();
    expected.settings.kill_switch = false;
    assert_eq!(store.load().unwrap(), expected);
    assert_eq!(store.load().unwrap().version, CONFIG_VERSION);
    assert_eq!(
        fs::read(directory.path.join("config.v1.json")).unwrap(),
        original
    );
}

#[test]
fn format_six_is_backed_up_and_its_subscriptions_keep_the_machine_id() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let original = include_bytes!("../../rosetun-config/tests/fixtures/v6.json");
    fs::write(store.path(), original).unwrap();

    store
        .modify(|config| {
            config.settings.kill_switch = false;
            Ok::<_, StoreError>(())
        })
        .unwrap();

    assert_eq!(
        fs::read(directory.path.join("config.v6.json")).unwrap(),
        original
    );
    let saved: serde_json::Value =
        serde_json::from_slice(&fs::read(store.path()).unwrap()).unwrap();
    assert_eq!(saved["version"], CONFIG_VERSION);
    let subscriptions = saved["subscriptions"].as_array().unwrap();
    assert!(!subscriptions.is_empty());
    for subscription in subscriptions {
        assert_eq!(subscription["hwid_scope"], "machine");
    }
}

#[test]
fn migrating_a_legacy_file_keeps_its_original_bytes_only_once() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let backup = directory.path.join("config.v1.json");
    let original = b"\xef\xbb\xbf{\n  \"version\": 1, \"settings\": {\"kill_switch\": true}\n}";
    fs::write(store.path(), original).unwrap();

    assert!(store.load().unwrap().settings.kill_switch);
    assert!(!backup.exists());
    assert_eq!(fs::read(store.path()).unwrap(), original);

    store
        .modify(|config| {
            config.interface.scale_percent = 125;
            Ok::<_, StoreError>(())
        })
        .unwrap();
    assert_eq!(fs::read(&backup).unwrap(), original);
    assert_eq!(store.load().unwrap().version, CONFIG_VERSION);
    assert!(store.load().unwrap().settings.kill_switch);
    assert_eq!(store.load().unwrap().interface.scale_percent, 125);

    store
        .modify(|config| {
            config.interface.scale_percent = 150;
            Ok::<_, StoreError>(())
        })
        .unwrap();
    assert_eq!(fs::read(&backup).unwrap(), original);
    assert_eq!(store.load().unwrap().interface.scale_percent, 150);
}

#[test]
fn migrating_version_two_preserves_original_bytes_in_a_version_two_backup() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let original = include_bytes!("../../rosetun-config/tests/fixtures/v2.json");
    let backup = directory.path.join("config.v2.json");
    fs::write(store.path(), original).unwrap();

    assert_eq!(store.load().unwrap().version, CONFIG_VERSION);
    assert!(!backup.exists());
    store.modify(|_| Ok::<_, StoreError>(())).unwrap();
    assert_eq!(fs::read(&backup).unwrap(), original);
    assert_eq!(store.load().unwrap().version, CONFIG_VERSION);
    assert!(store.load().unwrap().lists.is_empty());
    store.modify(|_| Ok::<_, StoreError>(())).unwrap();
    assert_eq!(fs::read(&backup).unwrap(), original);
}

#[test]
fn existing_backup_is_never_overwritten() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let backup = directory.path.join("config.v1.json");
    fs::write(store.path(), br#"{"version":1}"#).unwrap();
    fs::write(&backup, b"earlier backup").unwrap();

    store.modify(|_| Ok::<_, StoreError>(())).unwrap();

    assert_eq!(fs::read(&backup).unwrap(), b"earlier backup");
    assert_eq!(store.load().unwrap().version, CONFIG_VERSION);
}

#[test]
fn backup_without_hard_links_preserves_bytes_and_does_not_overwrite() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let backup = directory.path.join("config.v1.json");
    let contents = b"{\n  \"version\": 1\n}";
    fs::write(&path, contents).unwrap();

    backup_with_link(&path, 1, contents, |_, _| {
        Err(io::ErrorKind::Unsupported.into())
    })
    .unwrap();
    assert_eq!(fs::read(&backup).unwrap(), contents);
    assert_eq!(fs::read_dir(&directory.path).unwrap().count(), 2);

    fs::remove_file(&backup).unwrap();
    backup_with_link(&path, 1, contents, |_, _| {
        fs::write(&backup, b"earlier backup").unwrap();
        Err(io::ErrorKind::Unsupported.into())
    })
    .unwrap();
    assert_eq!(fs::read(&backup).unwrap(), b"earlier backup");
    assert_eq!(fs::read_dir(&directory.path).unwrap().count(), 2);
}

#[test]
fn an_occupied_backup_path_prevents_migration_without_changing_the_source() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let original = br#"{"version":1}"#;
    fs::write(store.path(), original).unwrap();
    fs::create_dir(directory.path.join("config.v1.json")).unwrap();

    let result = store.modify(|_| Ok::<_, StoreError>(()));

    assert!(matches!(result, Err(StoreError::Io { .. })));
    assert_eq!(fs::read(store.path()).unwrap(), original);
    assert!(!directory.path.join("config.v1.json.tmp").exists());
}

#[test]
fn current_version_and_rejected_legacy_changes_do_not_create_backups() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let backup = directory.path.join("config.v1.json");
    let original = br#"{"version":1}"#;
    fs::write(store.path(), original).unwrap();

    let result = store.modify(|_| Err::<(), _>(StoreError::NoConfigDir));
    assert!(matches!(result, Err(StoreError::NoConfigDir)));
    assert_eq!(fs::read(store.path()).unwrap(), original);
    assert!(!backup.exists());

    save(store.path(), &AppConfig::default()).unwrap();
    store.modify(|_| Ok::<_, StoreError>(())).unwrap();
    assert!(!backup.exists());
}

#[test]
fn custom_filename_gets_a_neighboring_versioned_backup() {
    let directory = TestDirectory::new();
    let path = directory.path.join("custom.json");
    let store = Store::at(&path);
    let original = br#"{"version":1}"#;
    fs::write(&path, original).unwrap();

    store.modify(|_| Ok::<_, StoreError>(())).unwrap();

    assert_eq!(
        fs::read(directory.path.join("custom.v1.json")).unwrap(),
        original
    );
    assert_eq!(store.load().unwrap().version, CONFIG_VERSION);
}

#[test]
fn invalid_versions_never_change_the_source_or_create_a_backup() {
    for version in ["0", "-1", "\"1\"", "1.0", "4294967296"] {
        let directory = TestDirectory::new();
        let store = Store::at(directory.config_path());
        let original = format!("{{\"version\":{version}}}");
        fs::write(store.path(), &original).unwrap();

        assert!(matches!(
            store.modify(|_| Ok::<_, StoreError>(())),
            Err(StoreError::Format { .. })
        ));
        assert_eq!(fs::read_to_string(store.path()).unwrap(), original);
        assert!(!directory.path.join("config.v1.json").exists());
    }
}

#[cfg(unix)]
#[test]
fn migrated_backup_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    fs::write(store.path(), br#"{"version":1}"#).unwrap();

    store.modify(|_| Ok::<_, StoreError>(())).unwrap();

    let mode = fs::metadata(directory.path.join("config.v1.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn future_version_is_invalid() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let found = CONFIG_VERSION + 1;

    let original = format!(r#"{{"version":{found}}}"#);
    fs::write(&path, &original).unwrap();

    match load(&path) {
        Err(StoreError::Invalid {
            path: error_path,
            source:
                ConfigError::UnsupportedVersion {
                    found: actual_found,
                    expected,
                },
        }) => {
            assert_eq!(error_path, path);
            assert_eq!(actual_found, found);
            assert_eq!(expected, CONFIG_VERSION);
        }
        result => panic!("expected unsupported version error, got {result:?}"),
    }
    assert!(matches!(
        Store::at(&path).modify(|_| Ok::<_, StoreError>(())),
        Err(StoreError::Invalid {
            source: ConfigError::UnsupportedVersion { .. },
            ..
        })
    ));
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    assert!(!directory.path.join("config.v1.json").exists());
}

#[test]
fn dangling_node_is_invalid_on_load() {
    let directory = TestDirectory::new();
    let path = directory.config_path();

    fs::write(&path, serde_json::to_vec(&dangling_node_config()).unwrap()).unwrap();

    assert!(matches!(
        load(&path),
        Err(StoreError::Invalid {
            path: error_path,
            source: ConfigError::DanglingSelection { .. },
        }) if error_path == path
    ));
}

#[test]
fn dangling_rule_set_is_invalid_on_load() {
    let directory = TestDirectory::new();
    let path = directory.config_path();

    fs::write(&path, serde_json::to_vec(&dangling_rules_config()).unwrap()).unwrap();

    assert!(matches!(
        load(&path),
        Err(StoreError::Invalid {
            path: error_path,
            source: ConfigError::DanglingRuleSet(_),
        }) if error_path == path
    ));
}

#[test]
fn invalid_save_preserves_existing_bytes() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let original = selected_config();
    save(&path, &original).unwrap();
    let original_bytes = fs::read(&path).unwrap();

    let future = AppConfig {
        version: CONFIG_VERSION + 1,
        ..AppConfig::default()
    };

    for invalid in [dangling_node_config(), dangling_rules_config(), future] {
        assert!(matches!(
            save(&path, &invalid),
            Err(StoreError::Invalid { path: error_path, .. }) if error_path == path
        ));
        assert_eq!(fs::read(&path).unwrap(), original_bytes);
        assert_eq!(load(&path).unwrap(), original);
        assert!(config_temporaries(&directory).is_empty());
    }
}

#[test]
fn invalid_json_reports_path_without_changing_file() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let contents = b"{ invalid JSON";

    fs::write(&path, contents).unwrap();

    assert!(matches!(
        load(&path),
        Err(StoreError::Parse { path: error_path, .. }) if error_path == path
    ));
    assert_eq!(fs::read(&path).unwrap(), contents);
}

#[test]
fn failed_save_leaves_old_configuration_usable() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let original = selected_config();

    save(store.path(), &original).unwrap();
    let original_bytes = fs::read(store.path()).unwrap();
    store.fail_next_save_for_test();

    assert!(matches!(
        store.modify(|config| {
            config.subscriptions.clear();
            config.active = None;
            Ok::<_, StoreError>(())
        }),
        Err(StoreError::Io { .. })
    ));
    assert_eq!(fs::read(store.path()).unwrap(), original_bytes);
    assert_eq!(store.load().unwrap(), original);
    assert!(config_temporaries(&directory).is_empty());
}

#[test]
fn save_creates_missing_parent_directories() {
    let directory = TestDirectory::new();
    let path = directory
        .path
        .join("nested")
        .join("rosetun")
        .join("config.json");

    save(&path, &selected_config()).unwrap();

    assert_eq!(load(&path).unwrap(), selected_config());
}

#[test]
fn failed_rename_removes_temporary_file() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("keep"), b"unchanged").unwrap();

    assert!(matches!(
        save(&path, &AppConfig::default()),
        Err(StoreError::Io { path: error_path, .. }) if error_path == path
    ));
    assert!(config_temporaries(&directory).is_empty());
    assert_eq!(fs::read(path.join("keep")).unwrap(), b"unchanged");
}

#[cfg(unix)]
#[test]
fn saved_configuration_has_private_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new();
    let path = directory.config_path();
    save(&path, &selected_config()).unwrap();

    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn config_path_override_has_priority_on_every_platform() {
    let directory = TestDirectory::new();
    let override_path = directory.path.join("custom.json");

    for windows in [false, true] {
        let lookup = |name: &str| match name {
            "ROSETUN_CONFIG" => Some(override_path.clone().into_os_string()),
            "APPDATA" | "XDG_CONFIG_HOME" | "HOME" => Some(directory.path.clone().into_os_string()),
            _ => None,
        };

        assert_eq!(config_path_with(lookup, windows).unwrap(), override_path);
    }
}

#[test]
fn windows_config_path_uses_appdata() {
    let directory = TestDirectory::new();
    let lookup = |name: &str| match name {
        "ROSETUN_CONFIG" => Some(OsString::new()),
        "APPDATA" => Some(directory.path.clone().into_os_string()),
        "XDG_CONFIG_HOME" | "HOME" => Some(OsString::from("ignored")),
        _ => None,
    };

    assert_eq!(
        config_path_with(lookup, true).unwrap(),
        directory.path.join("Rosetun").join("config.json")
    );
}

#[test]
fn unix_config_path_prefers_xdg() {
    let directory = TestDirectory::new();
    let lookup = |name: &str| match name {
        "ROSETUN_CONFIG" => Some(OsString::new()),
        "XDG_CONFIG_HOME" => Some(directory.path.clone().into_os_string()),
        "HOME" => Some(OsString::from("ignored")),
        _ => None,
    };

    assert_eq!(
        config_path_with(lookup, false).unwrap(),
        directory.path.join("rosetun").join("config.json")
    );
}

#[test]
fn unix_config_path_falls_back_to_home() {
    let directory = TestDirectory::new();
    let lookup = |name: &str| match name {
        "ROSETUN_CONFIG" | "XDG_CONFIG_HOME" => Some(OsString::new()),
        "HOME" => Some(directory.path.clone().into_os_string()),
        _ => None,
    };

    assert_eq!(
        config_path_with(lookup, false).unwrap(),
        directory
            .path
            .join(".config")
            .join("rosetun")
            .join("config.json")
    );
}

#[test]
fn config_path_requires_a_platform_config_directory() {
    let _directory = TestDirectory::new();

    for windows in [false, true] {
        assert!(matches!(
            config_path_with(|_| None, windows),
            Err(StoreError::NoConfigDir)
        ));
        assert!(matches!(
            config_path_with(|_| Some(OsString::new()), windows),
            Err(StoreError::NoConfigDir)
        ));
    }

    assert!(matches!(
        config_path_with(
            |name| match name {
                "HOME" | "XDG_CONFIG_HOME" => Some(OsString::from("ignored")),
                _ => None,
            },
            true,
        ),
        Err(StoreError::NoConfigDir)
    ));
}

/// The settings of `selected_config` in `version`, with a second server, and `favorites.json`.
fn with_old_favorites(directory: &TestDirectory, version: u32, favorites: &str) -> Store {
    let store = Store::at(directory.config_path());
    let mut config = selected_config();
    let mut second = config.subscriptions[0].nodes[0].clone();
    second.id = NodeId::new("second");
    config.subscriptions[0].nodes.push(second);
    let mut value = serde_json::to_value(config).unwrap();
    value["version"] = version.into();
    fs::write(store.path(), serde_json::to_vec(&value).unwrap()).unwrap();
    fs::write(directory.path.join("favorites.json"), favorites).unwrap();
    store
}

fn change_scale(store: &Store) -> Result<(), StoreError> {
    store.modify(|config| {
        config.interface.scale_percent = 125;
        Ok(())
    })
}

#[test]
fn old_favorites_move_into_the_settings_on_the_first_save() {
    // 17 as well: settings may have been converted before favorites moved.
    for version in [16, 17] {
        let directory = TestDirectory::new();
        let old = r#"[["gone","node"],["subscription","gone"],["subscription","second"]]"#;
        let store = with_old_favorites(&directory, version, old);
        let file = directory.path.join("favorites.json");
        let expected =
            crate::Favorites::from([(SubscriptionId::new("subscription"), NodeId::new("second"))]);

        assert_eq!(crate::favorites(&store.load().unwrap()), expected);
        assert!(file.exists(), "reading changes no file");

        store.fail_next_save_for_test();
        assert!(change_scale(&store).is_err());
        assert!(file.exists(), "a failed save keeps the only copy");

        change_scale(&store).unwrap();
        assert!(!file.exists());
        let backup = fs::read_to_string(directory.path.join("favorites.v16.json")).unwrap();
        assert_eq!(backup, old);
        assert_eq!(crate::favorites(&store.load().unwrap()), expected);

        crate::set_favorites(&store, &crate::Favorites::new()).unwrap();
        assert!(crate::favorites(&store.load().unwrap()).is_empty());
    }
}

#[test]
fn unreadable_old_favorites_stay_in_place_and_do_not_block_the_settings() {
    let directory = TestDirectory::new();
    let store = with_old_favorites(&directory, 16, "not json");
    assert!(store.old_favorites_unreadable());
    change_scale(&store).unwrap();
    let file = directory.path.join("favorites.json");
    assert_eq!(fs::read_to_string(file).unwrap(), "not json");

    let items =
        crate::Favorites::from([(SubscriptionId::new("subscription"), NodeId::new("second"))]);
    crate::set_favorites(&store, &items).unwrap();
    assert_eq!(crate::favorites(&store.load().unwrap()), items);
}

#[test]
fn a_favorite_returns_with_its_server_until_the_next_change() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut config = selected_config();
    let id = config.subscriptions[0].id.clone();
    let node = config.subscriptions[0].nodes[0].clone();
    config.subscriptions[0].favorites = vec![node.id.clone()];
    config.active = None;
    config.subscriptions[0].nodes.clear();
    save(store.path(), &config).unwrap();
    assert!(crate::favorites(&store.load().unwrap()).is_empty());

    let returned = |config: &mut AppConfig| {
        config.subscriptions[0].nodes = vec![node.clone()];
        Ok::<_, StoreError>(())
    };
    store.modify(returned).unwrap();
    let items = crate::Favorites::from([(id.clone(), node.id.clone())]);
    assert_eq!(crate::favorites(&store.load().unwrap()), items);

    crate::remove_subscription(&store, &id).unwrap();
    assert!(crate::favorites(&store.load().unwrap()).is_empty());
}
