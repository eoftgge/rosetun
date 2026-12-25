use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rosetun_config::{NodeId, OptionChoice, Selection, Subscription, SubscriptionId};
use rosetun_core::{
    Timeouts, UpdateReport, expiry_text, provider_link, provider_text, skipped_lines,
    terminal_text, traffic_text, updated_text,
};

use crate::args::SubCommand;
use crate::service::{load, open_store};

pub(crate) fn run(command: SubCommand) -> Result<(), String> {
    match command {
        SubCommand::Add {
            url,
            name,
            user_agent,
            no_hwid,
        } => add(&url, name, user_agent, !no_hwid),
        SubCommand::Import { path, name } => import(&path, name),
        SubCommand::Update { id } => update_subscriptions(id.as_deref()),
        SubCommand::List => list(),
        SubCommand::Rename { id, name } => {
            rosetun_core::rename_subscription(&open_store()?, &SubscriptionId::new(id), &name)
                .map_err(|error| error.to_string())?;
            println!("saved");
            Ok(())
        }
        SubCommand::Via {
            id,
            subscription,
            node,
            none: _,
        } => {
            let via = subscription
                .zip(node)
                .map(|(subscription, node)| Selection {
                    subscription: SubscriptionId::new(subscription),
                    node: NodeId::new(node),
                });
            rosetun_core::set_subscription_via(&open_store()?, &SubscriptionId::new(id), via)
                .map_err(|error| error.to_string())?;
            println!("saved");
            Ok(())
        }
        SubCommand::Options {
            id,
            names,
            keep,
            skip,
        } => {
            let choice = match (keep, skip) {
                (true, _) => Some(OptionChoice::Keep),
                (_, true) => Some(OptionChoice::Skip),
                _ => None,
            };
            options(&SubscriptionId::new(id), names, choice)
        }
        SubCommand::Remove { id } => remove(&id),
    }
}

fn import(path: &Path, name: Option<String>) -> Result<(), String> {
    const LIMIT: u64 = 4 * 1024 * 1024;
    let (body, fallback_name) = if path == Path::new("-") {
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
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("Config")
            .to_owned();
        (body, stem)
    };
    let store = open_store()?;
    let (subscription, report) =
        rosetun_core::import_local_subscription(&store, &body, name, &fallback_name)
            .map_err(|error| error.to_string())?;
    println!("configuration imported:");
    print_subscription(&subscription, subscription.updated_at_unix.unwrap_or(0));
    print_details(&report, &subscription);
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
    let current_store = open_store()?;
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
    print_details(&report, &subscription);

    Ok(())
}

fn update_subscriptions(id: Option<&str>) -> Result<(), String> {
    let (store, initial) = load()?;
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
        print_details(&report, &subscription);
        print_info(&subscription, now);
    }

    if failed {
        Err("one or more subscriptions could not be updated".to_owned())
    } else {
        Ok(())
    }
}

fn list() -> Result<(), String> {
    let (_, config) = load()?;
    let now = now_unix()?;

    if config.subscriptions.is_empty() {
        println!("no subscriptions");
    }
    for subscription in &config.subscriptions {
        print_subscription(subscription, now);
    }
    Ok(())
}

fn options(
    id: &SubscriptionId,
    mut names: Vec<String>,
    choice: Option<OptionChoice>,
) -> Result<(), String> {
    let (store, config) = load()?;
    let subscription = config
        .subscriptions
        .iter()
        .find(|subscription| &subscription.id == id)
        .ok_or("subscription does not exist")?;
    let options = &subscription.unknown_options;

    let Some(choice) = choice else {
        if options.is_empty() {
            println!("no unknown options");
        }
        for option in options {
            if names.is_empty() || names.contains(&option.name) {
                let answer = match option.choice {
                    OptionChoice::Ask => "not decided, imported",
                    OptionChoice::Keep => "keep",
                    OptionChoice::Skip => "skip",
                };
                println!(
                    "{}: {answer} | {} nodes",
                    terminal_text(&option.name),
                    option.nodes.len()
                );
            }
        }
        return Ok(());
    };

    if names.is_empty() {
        names = options.iter().map(|option| option.name.clone()).collect();
    }
    let returning = choice == OptionChoice::Keep
        && options.iter().any(|option| {
            option.choice == OptionChoice::Skip
                && !option.nodes.is_empty()
                && names.contains(&option.name)
        });
    let removed = rosetun_core::answer_unknown_options(&store, id, &names, choice)
        .map_err(|error| error.to_string())?;
    println!("saved; {removed} nodes removed");
    if returning {
        if rosetun_core::is_local_subscription(subscription) {
            println!("import the configuration again to bring its nodes back");
        } else {
            println!(
                "bring the nodes back with `rosetun sub update {}`",
                terminal_text(id.as_str())
            );
        }
    }
    Ok(())
}

fn remove(id: &str) -> Result<(), String> {
    let current_store = open_store()?;

    rosetun_core::remove_subscription(&current_store, &SubscriptionId::new(id))
        .map_err(|error| error.to_string())?;

    println!("removed subscription: {}", terminal_text(id));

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

fn print_details(report: &UpdateReport, subscription: &Subscription) {
    for line in skipped_lines(&report.skipped, &report.unsupported_protocols) {
        println!("  {line}");
    }
    for notice in &report.notices {
        println!("  notice: {}", provider_text(notice, &subscription.url));
    }
    let names = |choice| {
        subscription
            .unknown_options
            .iter()
            .filter(|option| option.choice == choice && !option.nodes.is_empty())
            .map(|option| terminal_text(&option.name))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let nodes = |choice| rosetun_core::option_nodes(&subscription.unknown_options, choice).len();
    if nodes(OptionChoice::Skip) > 0 {
        println!(
            "  left out {} nodes with options: {}",
            nodes(OptionChoice::Skip),
            names(OptionChoice::Skip)
        );
    }
    if nodes(OptionChoice::Ask) > 0 {
        println!(
            "  warning: {} nodes have unknown options that are not applied: {}",
            nodes(OptionChoice::Ask),
            names(OptionChoice::Ask)
        );
        println!(
            "  decide with `rosetun sub options {} --keep` or `--skip`",
            terminal_text(subscription.id.as_str())
        );
    }
}
