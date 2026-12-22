mod args;
mod condition;
mod connections;
mod exits;
mod legacy;
mod lists;
mod nodes;
mod policy;
mod rule_edit;
mod rules;
mod service;
mod session;
mod settings;
mod status;
mod subscriptions;
mod temporary;
mod usage;

use std::process::ExitCode;

use clap::CommandFactory;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::prelude::*;

use crate::args::{Cli, Command, ConnectionCommand};
use crate::service::{follow_service_status, local_result, with_helper};

fn main() -> ExitCode {
    let env_filter = tracing_subscriber::EnvFilter::try_from_env("ROSETUN_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    // HTTP-library diagnostics can contain subscription URIs, so an environment
    // log filter must never be able to enable their terminal output.
    let safe_targets =
        filter_fn(|metadata| !rosetun_core::is_sensitive_log_target(metadata.target()));

    tracing_subscriber::registry()
        .with(env_filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(safe_targets),
        )
        .init();

    match usage::parse(std::env::args_os().skip(1)) {
        Ok(cli) => run(cli.command.unwrap_or(Command::Status { json: false })),
        Err(usage::Stop::Text(text)) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(usage::Stop::Error(message)) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> ExitCode {
    match command {
        Command::Status { json } => with_helper(|client| status::run(client, json)),
        Command::Connect(file) => session::run_connect(file.request.as_deref()),
        Command::Apply(file) => session::run_apply(file.request.as_deref()),
        Command::Disconnect => with_helper(session::disconnect),
        Command::Reconnect { current } => with_helper(|client| session::reconnect(client, current)),
        Command::Delay { mode } => {
            with_helper(|client| session::delay(client, mode.map(Into::into)))
        }
        Command::Connection(ConnectionCommand::List) => with_helper(connections::run),
        Command::Connection(ConnectionCommand::Close { id }) => {
            with_helper(|client| connections::close(client, &id))
        }
        Command::Sub(command) => {
            if command.uses_network() {
                follow_service_status();
            }
            local_result(subscriptions::run(command))
        }
        Command::Node(command) => nodes::run(command),
        Command::Rule(command) => rules::run(command),
        Command::Ruleset(command) => local_result(rule_edit::run_set(command)),
        Command::List(command) => local_result(lists::run(command)),
        Command::Exit(command) => local_result(exits::run(command)),
        Command::Settings(command) => local_result(settings::run(command)),
        Command::Policy(command) => policy::run(command),
        Command::Stop => with_helper(session::shutdown),
        Command::Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "rosetun",
                &mut std::io::stdout(),
            );
            ExitCode::SUCCESS
        }
    }
}
