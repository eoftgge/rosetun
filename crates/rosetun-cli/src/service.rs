//! The connection to the service, and what every command shares.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use rosetun_config::AppConfig;
#[cfg(target_os = "linux")]
use rosetun_config::ConnectionState;
use rosetun_core::Store;
use rosetun_ipc::{ClientError, ErrorCode, HelperClient};

const CLIENT_NAME: &str = concat!("rosetun/", env!("CARGO_PKG_VERSION"));

pub(crate) fn open_store() -> Result<Store, String> {
    Store::open_default().map_err(|error| error.to_string())
}

pub(crate) fn load() -> Result<(Store, AppConfig), String> {
    let store = open_store()?;
    let config = store.load().map_err(|error| error.to_string())?;
    Ok((store, config))
}

/// The service, for a command that only adds to its answer with it.
pub(crate) fn try_connect() -> Option<HelperClient> {
    HelperClient::connect(&rosetun_ipc::default_endpoint(), CLIENT_NAME).ok()
}

pub(crate) fn with_helper(run: impl FnOnce(&mut HelperClient) -> ExitCode) -> ExitCode {
    let endpoint = rosetun_ipc::default_endpoint();
    match HelperClient::connect(&endpoint, CLIENT_NAME) {
        Ok(mut client) => {
            tracing::info!(helper = client.helper_version(), "connection established");
            run(&mut client)
        }
        Err(error) => {
            if let Some(message) = access_denied_message(&error) {
                eprintln!("{message}");
            } else {
                tracing::error!(endpoint = %endpoint.display(), %error, "helper unavailable");
            }
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn local_result(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn access_denied_message(error: &ClientError) -> Option<&'static str> {
    matches!(error, ClientError::Helper(helper) if helper.code == ErrorCode::AccessDenied)
        .then_some(
            "the tunnel is connected from another account; only that account or an administrator can control it",
        )
}

pub(crate) fn report_helper_error(error: &ClientError, context: &str) {
    if let Some(message) = access_denied_message(error) {
        eprintln!("{message}");
    } else {
        tracing::error!(%error, "{context}");
    }
}

/// Under Lockdown the CLI resolves names itself (`rosetun_core::follow_service_status`).
/// On Linux it also runs again in its own scope, which Lockdown permits
/// while no session runs, and connects again from there: the service
/// looks for the scope when a client says hello.
pub(crate) fn follow_service_status() {
    let endpoint = rosetun_ipc::default_endpoint();
    let status = HelperClient::connect(&endpoint, CLIENT_NAME)
        .and_then(|mut client| client.status())
        .ok();
    #[cfg(target_os = "linux")]
    let status = match status {
        Some(found) if found.lockdown && found.state != ConnectionState::Connected => {
            if let rosetun_core::Scope::Outside(reason) =
                rosetun_core::enter_scope(rosetun_core::ScopeProgram::Cli)
            {
                eprintln!(
                    "warning: under Lockdown this command has no network without a connection: {reason}"
                );
            }
            HelperClient::connect(&endpoint, CLIENT_NAME)
                .and_then(|mut client| client.status())
                .ok()
        }
        other => other,
    };
    rosetun_core::follow_service_status(status.as_ref());
}

/// Asks before a change that is hard to take back. `console` reads the answer
/// from the terminal while standard input carries a document.
pub(crate) fn confirm(label: &str, console: bool) -> Result<bool, String> {
    eprint!("{label} [y/N] ");
    io::stderr().flush().map_err(|_| "could not write prompt")?;
    let mut answer = String::new();
    if console {
        let path = if cfg!(windows) { "CONIN$" } else { "/dev/tty" };
        let input = std::fs::File::open(path).map_err(
            |_| "confirmation requires a terminal; review the preview and retry with --yes",
        )?;
        io::BufReader::new(input)
            .read_line(&mut answer)
            .map_err(|_| "could not read confirmation")?;
    } else {
        io::stdin()
            .lock()
            .read_line(&mut answer)
            .map_err(|_| "could not read confirmation")?;
    }
    Ok(answer.trim().eq_ignore_ascii_case("y") || answer.trim().eq_ignore_ascii_case("yes"))
}

/// `confirm` for commands with `--yes`: a refused question changes nothing.
pub(crate) fn require_confirmation(question: &str, yes: bool) -> Result<(), String> {
    if yes || confirm(question, false)? {
        Ok(())
    } else {
        Err("nothing changed; confirm the question or pass --yes".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use rosetun_ipc::HelperError;

    use super::*;

    #[test]
    fn denied_control_has_a_clear_message() {
        let denied = ClientError::Helper(HelperError::new(
            ErrorCode::AccessDenied,
            "the tunnel belongs to another account",
        ));
        let message = "the tunnel is connected from another account; only that account or an administrator can control it";
        assert_eq!(access_denied_message(&denied), Some(message));
        assert_eq!(access_denied_message(&ClientError::Closed), None);
    }
}
