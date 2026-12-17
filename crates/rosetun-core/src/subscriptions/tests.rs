use rosetun_config::{AppConfig, HwidScope};
use rosetun_subscription::ParseError;

use super::*;

static NEXT_DIRECTORY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[test]
fn manual_proxy_edit_preserves_selection_and_never_fetches_a_subscription() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let node = crate::parse_proxy_uri(
        "https://fixture-user:fixture-password@proxy.example.com:443#Example",
    )
    .unwrap();
    let (subscription, _) = save_proxy(&store, None, node).unwrap();
    let node_id = subscription.nodes[0].id.clone();
    assert!(is_local_proxy(&subscription));
    assert!(!subscription.url.contains("fixture-password"));
    crate::select_node(&store, &subscription.id, &node_id).unwrap();
    let mut edited = subscription.nodes[0].clone();
    edited.port = 8443;
    edited.server = "2001:db8::1".into();
    let (saved, _) = save_proxy(&store, Some(&subscription.id), edited.clone()).unwrap();
    assert_eq!(saved.nodes[0].id, node_id);
    assert_eq!(saved.nodes[0].outbound, edited.outbound);
    assert_eq!(saved.nodes[0].stream, edited.stream);
    assert_eq!(
        store.load().unwrap().active_node().unwrap().1,
        &saved.nodes[0]
    );
    let mut calls = 0;
    let results = update_all_with(&store, Timeouts::default(), |_, _| {
        calls += 1;
        panic!("manual proxies must not fetch")
    })
    .unwrap();
    assert_eq!(calls, 0);
    assert!(results.is_empty());
    assert!(
        prepare_subscription(
            &store,
            "https://example.com/subscription",
            AddOptions::default()
        )
        .is_ok()
    );
}

#[test]
fn import_local_subscription_parses_xray_json_with_balancer_and_never_fetches() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let xray_json = serde_json::json!({
        "remarks": "Failover Profile",
        "burstObservatory": {
            "subjectSelector": ["Europe"],
            "pingConfig": {
                "destination": "https://www.gstatic.com/generate_204",
                "interval": "1m",
                "sampling": 1,
                "timeout": "5s"
            }
        },
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "192.0.2.10",
                        "port": 443,
                        "users": [{
                            "id": "00000000-0000-4000-8000-000000000001",
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                        }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "fingerprint": "firefox",
                        "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "serverName": "example.com",
                        "shortId": "0123456789abcdef"
                    }
                }
            },
            {
                "tag": "Europe",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "198.51.100.10",
                        "port": 443,
                        "users": [{
                            "id": "00000000-0000-4000-8000-000000000001",
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                        }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "fingerprint": "firefox",
                        "publicKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                        "serverName": "eu.example.com"
                    }
                }
            },
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
        ],
        "routing": {
            "balancers": [{
                "tag": "bal-europe",
                "selector": ["Europe"],
                "fallbackTag": "proxy",
                "strategy": {
                    "type": "leastLoad",
                    "settings": { "maxRTT": "3000ms", "tolerance": 0.5 }
                }
            }],
            "rules": [
                { "network": "tcp,udp", "balancerTag": "bal-europe" }
            ]
        }
    });
    let body = serde_json::to_vec(&xray_json).unwrap();
    let (subscription, report) = import_local_subscription(&store, &body, None, "Config").unwrap();
    assert!(is_local_import(&subscription));
    assert!(is_local_subscription(&subscription));
    assert!(!is_local_proxy(&subscription));
    assert_eq!(subscription.name, "Failover Profile");
    assert_eq!(report.added, 1);
    assert_eq!(subscription.nodes.len(), 1);
    assert_eq!(subscription.nodes[0].name, "Failover Profile");

    let mut calls = 0;
    let results = update_all_with(&store, Timeouts::default(), |_, _| {
        calls += 1;
        panic!("local imports must not fetch")
    })
    .unwrap();
    assert_eq!(calls, 0);
    assert!(results.is_empty());
}

struct TestDirectory(std::path::PathBuf);

impl TestDirectory {
    fn new() -> Self {
        loop {
            let sequence = NEXT_DIRECTORY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "rosetun-subscriptions-{}-{sequence}",
                std::process::id()
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create test directory: {error}"),
            }
        }
    }

    fn config_path(&self) -> std::path::PathBuf {
        self.0.join("config.json")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn save_config(path: &std::path::Path, config: &AppConfig) -> Result<(), StoreError> {
    Store::at(path).modify(|current| {
        *current = config.clone();
        Ok::<_, StoreError>(())
    })
}

fn assert_no_save_temporaries(directory: &TestDirectory) {
    assert!(std::fs::read_dir(&directory.0).unwrap().all(|entry| {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy();
        !name.starts_with("config.json.") || !name.ends_with(".tmp")
    }));
}

fn test_subscription(id: &str) -> Subscription {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "name": "Chosen name",
        "url": format!("https://sub.example.com/private-token?id={id}"),
        "nodes": [{
            "id": "old",
            "name": "Old node",
            "server": "old.example.com",
            "port": 443,
            "outbound": {
                "trojan": {
                    "password": "old-secret"
                }
            }
        }],
        "updated_at_unix": 1
    }))
    .unwrap()
}

fn test_config() -> AppConfig {
    AppConfig {
        subscriptions: vec![test_subscription("1")],
        active: Some(rosetun_config::Selection {
            subscription: SubscriptionId::new("1"),
            node: rosetun_config::NodeId::new("old"),
        }),
        ..AppConfig::default()
    }
}

#[test]
fn moving_subscriptions_preserves_selection_and_subscription_contents() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut original = test_config();
    original.subscriptions.push(test_subscription("2"));
    original.subscriptions.push(test_subscription("3"));
    save_config(store.path(), &original).unwrap();

    let ids = |store: &Store| {
        store
            .load()
            .unwrap()
            .subscriptions
            .iter()
            .map(|subscription| subscription.id.clone())
            .collect::<Vec<_>>()
    };
    move_subscription(&store, &SubscriptionId::new("3"), 0).unwrap();
    assert_eq!(ids(&store), ["3", "1", "2"].map(SubscriptionId::new));
    move_subscription(&store, &SubscriptionId::new("3"), 2).unwrap();
    assert_eq!(ids(&store), ["1", "2", "3"].map(SubscriptionId::new));
    move_subscription(&store, &SubscriptionId::new("1"), usize::MAX).unwrap();
    assert_eq!(ids(&store), ["2", "3", "1"].map(SubscriptionId::new));

    let saved = store.load().unwrap();
    assert_eq!(saved.subscriptions[0], original.subscriptions[1]);
    assert_eq!(saved.subscriptions[1], original.subscriptions[2]);
    assert_eq!(saved.subscriptions[2], original.subscriptions[0]);
    assert_eq!(saved.active, original.active);
    assert_eq!(saved.rule_sets, original.rule_sets);
    assert_eq!(saved.active_rule_set, original.active_rule_set);
}

#[test]
fn moving_missing_subscription_does_not_write() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save_config(store.path(), &test_config()).unwrap();
    let before = std::fs::read(store.path()).unwrap();

    assert!(matches!(
        move_subscription(&store, &SubscriptionId::new("missing"), 0),
        Err(MoveSubscriptionError::NotFound)
    ));
    assert_eq!(std::fs::read(store.path()).unwrap(), before);
}

#[test]
fn renaming_subscription_trims_name_and_preserves_other_data() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut original = test_config();
    original.subscriptions.push(test_subscription("2"));
    save_config(store.path(), &original).unwrap();

    rename_subscription(&store, &SubscriptionId::new("1"), "  Мой VPN  ").unwrap();

    let mut expected = original;
    expected.subscriptions[0].name = "Мой VPN".to_owned();
    assert_eq!(store.load().unwrap(), expected);
}

#[test]
fn renaming_subscription_rejects_empty_name_without_writing() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save_config(store.path(), &test_config()).unwrap();
    let before = std::fs::read(store.path()).unwrap();

    assert!(matches!(
        rename_subscription(&store, &SubscriptionId::new("1"), "   "),
        Err(RenameSubscriptionError::EmptyName)
    ));
    assert_eq!(std::fs::read(store.path()).unwrap(), before);
}

#[test]
fn renaming_missing_subscription_returns_not_found() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save_config(store.path(), &test_config()).unwrap();

    assert!(matches!(
        rename_subscription(&store, &SubscriptionId::new("missing"), "Name"),
        Err(RenameSubscriptionError::NotFound)
    ));
}

#[test]
fn renaming_subscription_limits_unicode_characters() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save_config(store.path(), &test_config()).unwrap();

    rename_subscription(&store, &SubscriptionId::new("1"), &"я".repeat(200)).unwrap();
    assert_eq!(store.load().unwrap().subscriptions[0].name, "я".repeat(128));
}

#[test]
fn updating_subscription_settings_validates_and_saves_user_agent() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save_config(store.path(), &test_config()).unwrap();

    update_subscription_settings(
        &store,
        &SubscriptionId::new("1"),
        "  Provider  ",
        Some("  Happ/2.0.0  "),
    )
    .unwrap();
    let saved = store.load().unwrap();
    assert_eq!(saved.subscriptions[0].name, "Provider");
    assert_eq!(
        saved.subscriptions[0].user_agent.as_deref(),
        Some("Happ/2.0.0")
    );

    assert!(matches!(
        update_subscription_settings(
            &store,
            &SubscriptionId::new("1"),
            "Provider",
            Some("Happ/2.0\nEvil"),
        ),
        Err(RenameSubscriptionError::InvalidUserAgent)
    ));
    assert_eq!(
        store.load().unwrap().subscriptions[0].user_agent.as_deref(),
        Some("Happ/2.0.0")
    );

    update_subscription_settings(&store, &SubscriptionId::new("1"), "Provider", Some("   "))
        .unwrap();
    assert_eq!(store.load().unwrap().subscriptions[0].user_agent, None);
}

fn successful_update() -> Parsed {
    rosetun_subscription::parse(
        b"trojan://new-secret@new.example.com:443#New",
        &|name| match name {
            "profile-title" => Some("Changed provider title".to_owned()),
            "profile-update-interval" => Some("12".to_owned()),
            "subscription-userinfo" => {
                Some("upload=10; download=20; total=100; expire=200".to_owned())
            }
            _ => None,
        },
    )
    .unwrap()
}

#[test]
fn preparation_rejects_duplicate_before_fetch_and_sanitizes_id() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut config = test_config();
    config.active = None;
    config.subscriptions[0].id = SubscriptionId::new("id\n\u{202e}secret");
    save_config(store.path(), &config).unwrap();
    let before = std::fs::read(store.path()).unwrap();
    let mut fetched = false;
    let result = prepare_subscription(&store, &config.subscriptions[0].url, AddOptions::default())
        .and_then(|prepared| {
            add_prepared_subscription_with(&store, prepared, Timeouts::default(), |_, _| {
                fetched = true;
                Ok(successful_update())
            })
        });
    assert!(matches!(result, Err(AddFromUrlError::AlreadyExists(_))));
    assert_eq!(
        result.unwrap_err().to_string(),
        "already added as id  secret"
    );
    assert!(!fetched);
    assert_eq!(std::fs::read(store.path()).unwrap(), before);
}

#[test]
fn addition_uses_explicit_name_then_title_then_host() {
    for (name, title, expected) in [
        (Some("Explicit"), Some("Provider"), "Explicit"),
        (None, Some("Provider"), "Provider"),
        (None, None, "sub.example.com"),
    ] {
        let directory = TestDirectory::new();
        let store = Store::at(directory.config_path());
        let prepared = prepare_subscription(
            &store,
            "https://sub.example.com/private-token",
            AddOptions {
                name: name.map(str::to_owned),
                user_agent: Some("Test client".to_owned()),
                send_hwid: false,
            },
        )
        .unwrap();
        let (added, _) =
            add_prepared_subscription_with(&store, prepared, Timeouts::default(), |template, _| {
                assert_eq!(template.name, "sub.example.com");
                assert_eq!(template.user_agent.as_deref(), Some("Test client"));
                assert!(!template.send_hwid);
                let mut parsed = successful_update();
                parsed.meta.title = title.map(str::to_owned);
                Ok(parsed)
            })
            .unwrap();
        assert_eq!(added.name, expected);
        assert!(added.updated_at_unix.is_some());
        assert_eq!(store.load().unwrap().subscriptions, vec![added]);
        assert!(store.load().unwrap().active.is_none());
    }
}

fn sent_hwid(subscription: &Subscription) -> Option<String> {
    crate::fetch::request_device(subscription, |scope| {
        Ok(rosetun_hwid::DeviceInfo {
            hwid: rosetun_hwid::hwid_for("00000000-0000-4000-8000-000000000001", scope)?,
            os: "Windows",
            os_version: "10.0.26100".to_owned(),
            model: "Test PC".to_owned(),
        })
    })
    .map(|device| device.hwid.as_str().to_owned())
}

#[test]
fn a_re_added_subscription_gets_the_same_provider_id_each_time() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let mut sent = Vec::new();
    for _ in 0..2 {
        let prepared = prepare_subscription(
            &store,
            "https://sub.example.com/private-token",
            AddOptions::default(),
        )
        .unwrap();
        assert_eq!(prepared.template.hwid_scope, HwidScope::Provider);
        let (added, _) =
            add_prepared_subscription_with(&store, prepared, Timeouts::default(), |template, _| {
                sent.push(sent_hwid(template).unwrap());
                Ok(successful_update())
            })
            .unwrap();
        assert_eq!(added.hwid_scope, HwidScope::Provider);
        remove_subscription(&store, &added.id).unwrap();
    }

    assert_eq!(sent[0], sent[1]);
    let machine =
        rosetun_hwid::hwid_from_machine_id("00000000-0000-4000-8000-000000000001").unwrap();
    assert_ne!(sent[0], machine.as_str());
}

#[test]
fn update_and_rename_keep_the_machine_id_of_an_existing_subscription() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save_config(store.path(), &test_config()).unwrap();
    let id = SubscriptionId::new("1");

    rename_subscription(&store, &id, "Renamed").unwrap();
    update_subscription_with(&store, &id, Timeouts::default(), &mut |requested, _| {
        assert_eq!(requested.hwid_scope, HwidScope::Machine);
        Ok(successful_update())
    })
    .unwrap();

    let subscription = &store.load().unwrap().subscriptions[0];
    assert_eq!(subscription.hwid_scope, HwidScope::Machine);
    assert_eq!(
        sent_hwid(subscription).unwrap(),
        rosetun_hwid::hwid_from_machine_id("00000000-0000-4000-8000-000000000001")
            .unwrap()
            .as_str()
    );
}

#[test]
fn preparation_reports_plain_http_after_normalizing_import_links() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    for (input, plain_http) in [
        ("http://sub.example.com/token", true),
        ("https://sub.example.com/token", false),
        ("happ://add/http://sub.example.com/token", true),
    ] {
        let prepared = prepare_subscription(&store, input, AddOptions::default()).unwrap();
        assert_eq!(prepared.uses_plain_http(), plain_http);
        assert!(prepared.template.send_hwid);
    }
    assert!(!store.path().exists());
}

#[test]
fn failed_add_fetch_preserves_exact_persisted_bytes_and_typed_source() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    save_config(store.path(), &test_config()).unwrap();
    let before = std::fs::read(store.path()).unwrap();
    let prepared = prepare_subscription(
        &store,
        "https://new.example.com/token",
        AddOptions::default(),
    )
    .unwrap();
    let result = add_prepared_subscription_with(&store, prepared, Timeouts::default(), |_, _| {
        Err(FetchError::AccessDenied)
    });
    assert!(matches!(
        result,
        Err(AddFromUrlError::Fetch {
            source: FetchError::AccessDenied,
            ..
        })
    ));
    assert_eq!(std::fs::read(store.path()).unwrap(), before);
}

#[test]
fn addition_rechecks_duplicates_at_commit() {
    let directory = TestDirectory::new();
    let store = Store::at(directory.config_path());
    let config = test_config();
    let prepared =
        prepare_subscription(&store, &config.subscriptions[0].url, AddOptions::default()).unwrap();
    let mut committed_bytes = Vec::new();
    let result = add_prepared_subscription_with(&store, prepared, Timeouts::default(), |_, _| {
        save_config(store.path(), &config).unwrap();
        committed_bytes = std::fs::read(store.path()).unwrap();
        Ok(successful_update())
    });
    assert!(matches!(
        result,
        Err(AddFromUrlError::Commit(AddSubscriptionError::AlreadyExists))
    ));
    assert_eq!(
        result.unwrap_err().to_string(),
        "subscription URL is already added"
    );
    assert_eq!(std::fs::read(store.path()).unwrap(), committed_bytes);
}

#[test]
fn commit_reloads_preferences_changed_during_fetch() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let store = Store::at(&path);
    let original = test_config();
    save_config(&path, &original).unwrap();
    let requested = original.subscriptions[0].clone();

    let mut external = original.clone();
    external.subscriptions[0].name = "Renamed during fetch".to_owned();
    external.subscriptions[0].auto_update = true;
    external.active = None;
    save_config(&path, &external).unwrap();

    let (subscription, _) =
        commit_subscription_update(&store, &requested, successful_update(), 42).unwrap();

    let saved = store.load().unwrap();
    assert_eq!(subscription, saved.subscriptions[0]);
    assert_eq!(saved.subscriptions[0].name, "Renamed during fetch");
    assert!(saved.subscriptions[0].auto_update);
    assert!(saved.active.is_none());
    assert_eq!(saved.rule_sets, external.rule_sets);
    assert_eq!(saved.active_rule_set, external.active_rule_set);
    assert_eq!(saved.subscriptions[0].updated_at_unix, Some(42));
    assert_eq!(saved.subscriptions[0].nodes[0].server, "new.example.com");
    assert_eq!(original, test_config());
}

#[test]
fn successful_update_is_persisted_and_dangling_selection_is_cleared() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let store = Store::at(&path);
    let original = test_config();
    save_config(&path, &original).unwrap();

    let (subscription, report) =
        commit_subscription_update(&store, &original.subscriptions[0], successful_update(), 42)
            .unwrap();

    assert!(report.selection_cleared);
    assert_eq!(report.added, 1);
    assert_eq!(report.removed, 1);
    assert_eq!(report.retained, 0);

    let saved = store.load().unwrap();
    assert_eq!(subscription, saved.subscriptions[0]);
    assert!(saved.active.is_none());
    assert_eq!(saved.subscriptions[0].name, "Chosen name");
    assert_eq!(saved.subscriptions[0].updated_at_unix, Some(42));
    assert_eq!(saved.subscriptions[0].update_interval_hours, Some(12));
    assert_eq!(saved.subscriptions[0].info.as_ref().unwrap().download, 20);
    assert_eq!(saved.subscriptions[0].nodes[0].server, "new.example.com");
    assert_eq!(saved.rule_sets, original.rule_sets);
    assert_eq!(saved.active_rule_set, original.active_rule_set);
}

#[test]
fn fetch_and_parse_errors_preserve_disk_and_snapshot() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let store = Store::at(&path);
    let original = test_config();
    save_config(&path, &original).unwrap();
    let original_bytes = std::fs::read(&path).unwrap();

    let errors = [
        FetchError::RequestFailed,
        FetchError::ResponseTooLarge,
        FetchError::AccessDenied,
        FetchError::Parse(ParseError::DeviceLimit {
            max_devices_reached: true,
            not_supported: false,
            announce: Some("Device limit reached".to_owned()),
        }),
        FetchError::Parse(ParseError::NoUsableNodes {
            skipped: Vec::new(),
            notices: vec!["Subscription expired".to_owned()],
        }),
    ];

    for error in errors {
        let snapshot = store.load().unwrap();
        let mut pending = Some(error);
        let mut calls = 0;
        let result = update_subscription_with(
            &store,
            &SubscriptionId::new("1"),
            Timeouts::default(),
            &mut |subscription, _| {
                calls += 1;
                assert_eq!(subscription, &original.subscriptions[0]);
                Err(pending.take().unwrap())
            },
        );

        assert!(matches!(result, Err(UpdateSubscriptionError::Fetch { .. })));
        assert_eq!(calls, 1);
        assert_eq!(snapshot, original);
        assert_eq!(store.load().unwrap(), original);
        assert_eq!(std::fs::read(&path).unwrap(), original_bytes);
        assert_no_save_temporaries(&directory);
    }
}

#[test]
fn failed_save_preserves_snapshot_and_previous_file() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let store = Store::at(&path);
    let original = test_config();
    save_config(&path, &original).unwrap();
    let original_bytes = std::fs::read(&path).unwrap();
    store.fail_next_save_for_test();

    let result = update_subscription_with(
        &store,
        &SubscriptionId::new("1"),
        Timeouts::default(),
        &mut |_, _| Ok(successful_update()),
    );

    assert!(matches!(result, Err(UpdateSubscriptionError::Store(_))));
    assert_eq!(original, test_config());
    assert_eq!(store.load().unwrap(), original);
    assert_eq!(std::fs::read(&path).unwrap(), original_bytes);
}

#[test]
fn failed_subscription_does_not_prevent_a_later_successful_commit() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let store = Store::at(&path);
    let mut original = test_config();
    original.subscriptions.push(test_subscription("2"));
    save_config(&path, &original).unwrap();

    let mut fetched_ids = Vec::new();
    let results = update_all_with(&store, Timeouts::default(), |subscription, _| {
        fetched_ids.push(subscription.id.clone());
        if subscription.id == SubscriptionId::new("1") {
            Err(FetchError::AccessDenied)
        } else {
            Ok(successful_update())
        }
    })
    .unwrap();

    assert_eq!(
        fetched_ids,
        vec![SubscriptionId::new("1"), SubscriptionId::new("2")]
    );
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].0, SubscriptionId::new("1"));
    assert!(matches!(
        &results[0].1,
        Err(UpdateSubscriptionError::Fetch {
            source: FetchError::AccessDenied,
            ..
        })
    ));
    assert_eq!(results[1].0, SubscriptionId::new("2"));
    let (subscription, report) = results[1].1.as_ref().unwrap();
    assert_eq!(subscription.id, SubscriptionId::new("2"));
    assert_eq!(report.added, 1);
    assert_eq!(report.removed, 1);
    assert!(!report.selection_cleared);

    let saved = store.load().unwrap();
    assert_eq!(saved.subscriptions[0], original.subscriptions[0]);
    assert_eq!(saved.subscriptions[1].name, "Chosen name");
    assert_eq!(saved.subscriptions[1].nodes[0].server, "new.example.com");
    assert!(saved.subscriptions[1].updated_at_unix.is_some());
    assert_eq!(saved.active, original.active);
    assert_eq!(saved.rule_sets, original.rule_sets);
    assert_eq!(saved.active_rule_set, original.active_rule_set);
}

#[test]
fn unknown_update_target_does_not_create_configuration() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let store = Store::at(&path);

    let result = update_subscription_with(
        &store,
        &SubscriptionId::new("missing"),
        Timeouts::default(),
        &mut |_, _| panic!("an unknown subscription must not be fetched"),
    );

    assert!(matches!(result, Err(UpdateSubscriptionError::NotFound)));
    assert_eq!(store.load().unwrap(), AppConfig::default());
    assert!(!path.exists());
    assert_no_save_temporaries(&directory);
}

#[test]
fn update_error_display_preserves_details_and_redacts_requested_url() {
    let directory = TestDirectory::new();
    let path = directory.config_path();
    let store = Store::at(&path);
    let config = test_config();
    save_config(&path, &config).unwrap();
    let before = std::fs::read(&path).unwrap();
    let requested_url = config.subscriptions[0].url.clone();

    let error = update_subscription_with(
        &store,
        &SubscriptionId::new("1"),
        Timeouts::default(),
        &mut |_, _| {
            Err(FetchError::Parse(ParseError::DeviceLimit {
                max_devices_reached: true,
                not_supported: false,
                announce: Some(format!("Visit {requested_url}")),
            }))
        },
    )
    .unwrap_err();

    assert_eq!(
        error.to_string(),
        "device limit reached for this subscription; remove an old device in your provider's panel\n  announce: Visit https://sub.example.com/…"
    );
    assert!(!error.to_string().contains("private-token"));
    assert!(matches!(
        &error,
        UpdateSubscriptionError::Fetch {
            source: FetchError::Parse(ParseError::DeviceLimit {
                max_devices_reached: true,
                ..
            }),
            ..
        }
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn setting_proxy_via_validates_target_and_clears_on_parent_removal() {
    let dir = TestDirectory::new();
    let store = Store::at(dir.0.join("config.json"));
    store
        .modify(|config| -> Result<(), StoreError> {
            *config = test_config();
            Ok(())
        })
        .unwrap();

    let proxy = rosetun_config::Node {
        id: rosetun_config::NodeId::new("proxy"),
        name: "Singapore".into(),
        server: "198.51.100.20".into(),
        port: 1080,
        outbound: rosetun_config::Outbound::Socks5(Default::default()),
        stream: rosetun_config::StreamSettings::default(),
        raw: None,
    };
    let (saved, _) = save_proxy(&store, None, proxy).unwrap();
    let parent_sel = rosetun_config::Selection {
        subscription: SubscriptionId::new("1"),
        node: rosetun_config::NodeId::new("old"),
    };

    // Valid first-hop succeeds.
    set_subscription_via(&store, &saved.id, Some(parent_sel.clone())).unwrap();
    let loaded = store.load().unwrap();
    let proxy_sub = loaded
        .subscriptions
        .iter()
        .find(|s| s.id == saved.id)
        .unwrap();
    assert_eq!(proxy_sub.via.as_ref(), Some(&parent_sel));
    assert!(subscription_via_node(&loaded, proxy_sub).is_some());

    // Self-reference is rejected.
    let self_sel = rosetun_config::Selection {
        subscription: saved.id.clone(),
        node: saved.nodes[0].id.clone(),
    };
    assert!(matches!(
        set_subscription_via(&store, &saved.id, Some(self_sel)),
        Err(SetSubscriptionViaError::InvalidTarget)
    ));

    // Removing the parent subscription clears `via` automatically.
    remove_subscription(&store, &SubscriptionId::new("1")).unwrap();
    let after_remove = store.load().unwrap();
    let proxy_sub = after_remove
        .subscriptions
        .iter()
        .find(|s| s.id == saved.id)
        .unwrap();
    assert_eq!(proxy_sub.via, None);
}
