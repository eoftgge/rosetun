//! `rosetun node`: the servers of the subscriptions.

use std::path::Path;
use std::process::ExitCode;

use rosetun_config::{NodeId, Selection, SubscriptionId};
use rosetun_core::{node_address, node_protocol, node_tls, node_transport, terminal_text};
use rosetun_ipc::{HelperClient, ProbeOutcome, ProbeRequest};

use crate::args::NodeCommand;
use crate::service::{load, local_result, open_store, report_helper_error, with_helper};
use crate::session::prepare_connect_request;

pub(crate) fn run(command: NodeCommand) -> ExitCode {
    match command {
        NodeCommand::List { subscription } => local_result(nodes(subscription.as_deref())),
        NodeCommand::Select { subscription, node } => {
            local_result(select_node(&subscription, &node))
        }
        NodeCommand::Check {
            subscription,
            node,
            request,
        } => {
            let prepared = match (subscription, node) {
                (Some(subscription), Some(node)) => probe_node(&subscription, &node),
                _ => probe_request(request.as_deref()),
            };
            match prepared {
                Ok(request) => with_helper(|client| probe(client, request)),
                Err(message) => local_result(Err(message)),
            }
        }
    }
}

/// The active server, or the one of a request file.
fn probe_request(path: Option<&Path>) -> Result<ProbeRequest, String> {
    let request = prepare_connect_request(path)?;
    let url = load()
        .ok()
        .and_then(|(_, config)| config.interface.delay_url);
    Ok(ProbeRequest {
        nodes: vec![request.node],
        via: request.primary_via,
        settings: request.settings,
        url,
    })
}

/// A server that need not be the active one, as the app's full check.
fn probe_node(subscription: &str, node: &str) -> Result<ProbeRequest, String> {
    let (_, config) = load()?;
    let selection = Selection {
        subscription: SubscriptionId::new(subscription),
        node: NodeId::new(node),
    };
    let (subscription, node) = config
        .node_at(&selection)
        .ok_or("server does not exist; see rosetun node list")?;
    Ok(ProbeRequest {
        nodes: vec![node.clone()],
        via: rosetun_core::subscription_via_node(&config, subscription).cloned(),
        settings: config.settings.clone(),
        url: config.interface.delay_url.clone(),
    })
}

fn probe(client: &mut HelperClient, request: ProbeRequest) -> ExitCode {
    match client.probe_nodes(request) {
        Ok(results) if results.len() == 1 => {
            print_probe_outcome(results[0].outcome);
            ExitCode::SUCCESS
        }
        Ok(_) => {
            tracing::error!("helper returned an unexpected number of server check results");
            ExitCode::FAILURE
        }
        Err(error) => {
            report_helper_error(&error, "failed to check server");
            ExitCode::FAILURE
        }
    }
}

fn print_probe_outcome(outcome: ProbeOutcome) {
    match outcome {
        ProbeOutcome::Works { millis } => println!("works {millis} ms"),
        ProbeOutcome::Fails => println!("fails"),
        ProbeOutcome::Unresolved => println!("unresolved"),
        ProbeOutcome::Unsupported => println!("unsupported"),
    }
}

fn select_node(subscription_id: &str, node_id: &str) -> Result<(), String> {
    let current_store = open_store()?;

    let node_name = rosetun_core::select_node(
        &current_store,
        &SubscriptionId::new(subscription_id),
        &NodeId::new(node_id),
    )
    .map_err(|error| error.to_string())?;

    println!("selected node: {}", terminal_text(&node_name));

    Ok(())
}

fn nodes(id: Option<&str>) -> Result<(), String> {
    let (_, config) = load()?;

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
