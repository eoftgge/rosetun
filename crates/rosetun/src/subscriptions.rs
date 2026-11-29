use std::time::{SystemTime, UNIX_EPOCH};

use rosetun_config::{Subscription, SubscriptionId};
use rosetun_core::{
    Timeouts, UpdateReport, expiry_text, node_address, node_protocol, node_tls, node_transport,
    provider_link, provider_text, skipped_lines, terminal_text, traffic_text, updated_text,
};

use crate::subcommands::SubCommand;

pub(crate) fn run(command: SubCommand) -> Result<(), String> {
    match command {
        SubCommand::Add {
            url,
            name,
            user_agent,
            send_hwid,
        } => add(&url, name, user_agent, send_hwid),
        SubCommand::Import { path, name } => import(&path, name),
        SubCommand::Update { id } => update_subscriptions(id.as_deref()),
        SubCommand::List => list(),
        SubCommand::Remove { id } => remove(&id),
    }
}

fn import(path: &str, name: Option<String>) -> Result<(), String> {
    const LIMIT: u64 = 4 * 1024 * 1024;
    let (body, fallback_name) = if path == "-" {
        use std::io::Read;
        let mut buf = Vec::new();
        std::io::stdin()
            .take(LIMIT + 1)
            .read_to_end(&mut buf)
            .map_err(|error| format!("could not read stdin: {error}"))?;
        (buf, "Config".to_owned())
    } else {
        let meta = std::fs::metadata(path)
            .map_err(|error| format!("could not inspect configuration file: {error}"))?;
        if meta.len() > LIMIT {
            return Err("configuration file is too large (max 4 MiB)".to_owned());
        }
        let body = std::fs::read(path)
            .map_err(|error| format!("could not read configuration file: {error}"))?;
        let stem = std::path::Path::new(path)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("Config")
            .to_owned();
        (body, stem)
    };
    let store = rosetun_core::Store::open_default().map_err(|error| error.to_string())?;
    let (subscription, report) =
        rosetun_core::import_local_subscription(&store, &body, name, &fallback_name)
            .map_err(|error| error.to_string())?;
    println!("configuration imported:");
    print_subscription(&subscription, subscription.updated_at_unix.unwrap_or(0));
    print_details(&report, &subscription.url);
    Ok(())
}

fn now_unix() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "system clock is before the Unix epoch".to_owned())
}

fn add(
    input: &str,
    name: Option<String>,
    user_agent: Option<String>,
    send_hwid: bool,
) -> Result<(), String> {
    let current_store = rosetun_core::Store::open_default().map_err(|error| error.to_string())?;
    let prepared = rosetun_core::prepare_subscription(
        &current_store,
        input,
        rosetun_core::AddOptions {
            name,
            user_agent,
            send_hwid,
        },
    )
    .map_err(|error| error.to_string())?;

    if prepared.uses_plain_http() {
        eprintln!(
            "warning: this subscription uses HTTP; its token is transmitted without encryption"
        );
    }
    let (subscription, report) =
        rosetun_core::add_prepared_subscription(&current_store, prepared, Timeouts::default())
            .map_err(|error| error.to_string())?;

    println!("subscription added:");
    print_subscription(&subscription, subscription.updated_at_unix.unwrap_or(0));
    print_details(&report, &subscription.url);

    Ok(())
}

fn update_subscriptions(id: Option<&str>) -> Result<(), String> {
    let store = rosetun_core::Store::open_default().map_err(|error| error.to_string())?;
    let initial = store.load().map_err(|error| error.to_string())?;
    let timeouts = Timeouts::default();

    let results = match id {
        Some(id) => {
            let id = SubscriptionId::new(id);
            let Some(existing) = initial
                .subscriptions
                .iter()
                .find(|subscription| subscription.id == id)
            else {
                return Err("subscription does not exist".to_owned());
            };
            if rosetun_core::is_local_subscription(existing) {
                return Err("local configuration or proxy cannot be updated".to_owned());
            }

            let result = rosetun_core::update_subscription(&store, &id, timeouts);
            vec![(id, result)]
        }
        None => rosetun_core::update_all(&store, timeouts).map_err(|error| error.to_string())?,
    };

    let now = now_unix()?;
    let mut failed = false;
    for (id, result) in results {
        let (subscription, report) = match result {
            Ok(updated) => updated,
            Err(error) => {
                let original = initial
                    .subscriptions
                    .iter()
                    .find(|subscription| subscription.id == id);
                let label = match original {
                    Some(subscription) => format!(
                        "{} ({})",
                        terminal_text(id.as_str()),
                        terminal_text(&subscription.name)
                    ),
                    None => terminal_text(id.as_str()),
                };
                eprintln!("{label}: {error}");
                failed = true;
                continue;
            }
        };

        let label = format!(
            "{} ({})",
            terminal_text(id.as_str()),
            terminal_text(&subscription.name)
        );
        println!(
            "{label}: updated; {} added, {} removed, {} retained",
            report.added, report.removed, report.retained
        );
        if report.selection_cleared {
            println!("active node selection cleared: the selected node was removed");
        }
        print_details(&report, &subscription.url);
        print_info(&subscription, now);
    }

    if failed {
        Err("one or more subscriptions could not be updated".to_owned())
    } else {
        Ok(())
    }
}

fn list() -> Result<(), String> {
    let config = rosetun_core::Store::open_default()
        .map_err(|error| error.to_string())?
        .load()
        .map_err(|error| error.to_string())?;
    let now = now_unix()?;

    if config.subscriptions.is_empty() {
        println!("no subscriptions");
    }
    for subscription in &config.subscriptions {
        print_subscription(subscription, now);
    }
    Ok(())
}

fn remove(id: &str) -> Result<(), String> {
    let current_store = rosetun_core::Store::open_default().map_err(|error| error.to_string())?;

    rosetun_core::remove_subscription(&current_store, &SubscriptionId::new(id))
        .map_err(|error| error.to_string())?;

    println!("removed subscription: {}", terminal_text(id));

    Ok(())
}

pub(crate) fn nodes(id: Option<&str>) -> Result<(), String> {
    let config = rosetun_core::Store::open_default()
        .map_err(|error| error.to_string())?
        .load()
        .map_err(|error| error.to_string())?;

    if let Some(id) = id
        && !config.subscriptions.iter().any(|sub| sub.id.as_str() == id)
    {
        return Err("subscription does not exist".to_owned());
    }

    println!("  SUBSCRIPTION\tNODE\tNAME\tPROTOCOL\tTRANSPORT\tTLS\tSERVER");
    for subscription in &config.subscriptions {
        if id.is_some_and(|id| subscription.id.as_str() != id) {
            continue;
        }
        for node in &subscription.nodes {
            let active = config.active.as_ref().is_some_and(|selection| {
                selection.subscription == subscription.id && selection.node == node.id
            });

            let protocol = node_protocol(node);
            let transport = node_transport(node);
            let tls = node_tls(node);
            let server = node_address(node);

            println!(
                "{} {}\t{}\t{}\t{protocol}\t{transport}\t{tls}\t{}",
                if active { "*" } else { " " },
                terminal_text(subscription.id.as_str()),
                terminal_text(node.id.as_str()),
                terminal_text(&node.name),
                terminal_text(&server),
            );
        }
    }
    Ok(())
}

fn print_subscription(subscription: &Subscription, now: u64) {
    let source = if rosetun_core::is_local_import(subscription) {
        "local config".to_owned()
    } else if rosetun_core::is_local_proxy(subscription) {
        "local proxy".to_owned()
    } else {
        rosetun_core::redacted_subscription_url(&subscription.url)
    };
    println!(
        "{}: {} | {} | {} nodes",
        terminal_text(subscription.id.as_str()),
        terminal_text(&subscription.name),
        source,
        subscription.nodes.len()
    );
    if !rosetun_core::is_local_subscription(subscription) {
        match subscription.updated_at_unix {
            Some(timestamp) => println!("  last updated: {}", updated_text(timestamp, now)),
            None => println!("  last updated: never"),
        }
    }
    print_info(subscription, now);
}

fn print_info(subscription: &Subscription, now: u64) {
    if let Some(info) = &subscription.info {
        println!("  traffic: {}", traffic_text(info));
        if let Some(expiry) = info.expire_unix {
            println!("  {}", expiry_text(expiry, now));
        }
    }
    if let Some(announce) = &subscription.announce {
        println!("  announce: {}", provider_text(announce, &subscription.url));
    }
    if let Some(link) = subscription
        .support_url
        .as_deref()
        .and_then(|link| provider_link(link, &subscription.url))
    {
        println!("  support: {link}");
    }
    if let Some(link) = subscription
        .web_page_url
        .as_deref()
        .and_then(|link| provider_link(link, &subscription.url))
    {
        println!("  web page: {link}");
    }
}

fn print_details(report: &UpdateReport, subscription_url: &str) {
    for line in skipped_lines(&report.skipped, &report.unsupported_protocols) {
        println!("  {line}");
    }
    for notice in &report.notices {
        println!("  notice: {}", provider_text(notice, subscription_url));
    }
}
