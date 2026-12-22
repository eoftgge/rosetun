//! The session commands: connect, apply, reconnect, disconnect, delay, stop.

use std::path::Path;
use std::process::ExitCode;

use rosetun_config::{
    AppConfig, DelayMode, ExitId, ProtectionCapabilities, Rule, Selection, Settings,
};
use rosetun_core::{ListOperation, PreparedConnection, Store};
use rosetun_ipc::{ClientError, ConnectRequest, ErrorCode, HelperClient, ProbeOutcome};

use crate::exits;
use crate::service::{
    access_denied_message, load, local_result, open_store, report_helper_error, with_helper,
};

pub(crate) fn run_connect(request_path: Option<&Path>) -> ExitCode {
    match prepare_list_request(request_path) {
        Ok(request) => with_helper(|client| connect(client, request)),
        Err(message) => local_result(Err(message)),
    }
}

pub(crate) fn run_apply(request_path: Option<&Path>) -> ExitCode {
    let Some(path) = request_path else {
        return with_helper(
            |client| match prepare_session_request(client, ListOperation::Apply) {
                Ok(request) => apply(client, request),
                Err(message) => local_result(Err(message)),
            },
        );
    };
    match prepare_list_request(Some(path)) {
        Ok(request) => with_helper(|client| apply(client, request)),
        Err(message) => local_result(Err(message)),
    }
}

pub(crate) enum PreparedCliRequest {
    Raw(ConnectRequest),
    Lists(PreparedConnection),
}

fn connect(client: &mut HelperClient, request: PreparedCliRequest) -> ExitCode {
    match send_connection(client, request, ListOperation::Connect) {
        Ok(()) => {
            println!("connected");
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_helper_error(&error, "failed to connect tunnel");
            ExitCode::FAILURE
        }
    }
}

fn apply(client: &mut HelperClient, request: PreparedCliRequest) -> ExitCode {
    match send_connection(client, request, ListOperation::Apply) {
        Ok(()) => {
            println!("session changes applied");
            ExitCode::SUCCESS
        }
        Err(error) => {
            if let Some(message) = apply_error_message(&error) {
                eprintln!("{message}");
            } else {
                tracing::error!(%error, "failed to apply session changes");
            }
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn apply_error_message(error: &ClientError) -> Option<&'static str> {
    match error {
        ClientError::Helper(helper)
            if helper.code == ErrorCode::InvalidState
                && helper.message == "reconnect to change protection settings" =>
        {
            Some("protection settings changed; run `rosetun reconnect`")
        }
        _ => access_denied_message(error),
    }
}

pub(crate) fn send_connection(
    client: &mut HelperClient,
    request: PreparedCliRequest,
    operation: ListOperation,
) -> Result<(), ClientError> {
    match request {
        PreparedCliRequest::Raw(request) => match operation {
            ListOperation::Connect => client.connect_tunnel(request),
            ListOperation::Apply => client.apply_tunnel(request),
            ListOperation::Reconnect => client.reconnect_tunnel_with(request),
        },
        PreparedCliRequest::Lists(mut prepared) => {
            let (limited, warning) = limit_to_protection(prepared.request, client.protection());
            prepared.request = limited;
            if let Some(warning) = warning {
                eprintln!("{warning}");
            }
            let cached = prepared.missing_categories.len() - prepared.skipped_categories.len();
            if cached > 0 {
                eprintln!(
                    "warning: {cached} list rules use a category that is no longer in the list; the last known version is used"
                );
            }
            if !prepared.skipped_categories.is_empty() {
                eprintln!(
                    "warning: {} list rules use a category that is no longer in the list; these rules are skipped",
                    prepared.skipped_categories.len()
                );
            }
            rosetun_core::send_prepared(client, &prepared, operation)
        }
    }
}

const KILL_SWITCH_LEFT_OUT: &str =
    "warning: the kill switch is not available on this system and is left off";

/// A request built from the saved configuration, as the helper can serve it,
/// and the warning to print when the saved kill switch is left out. The
/// setting itself is not changed. A request file given by the user is sent
/// as written and the helper refuses what it cannot give.
fn limit_to_protection(
    request: ConnectRequest,
    protection: ProtectionCapabilities,
) -> (ConnectRequest, Option<&'static str>) {
    let saved = request.settings.kill_switch;
    let request = request.limited_to(protection);
    let warning = (saved && !request.settings.kill_switch).then_some(KILL_SWITCH_LEFT_OUT);
    (request, warning)
}

pub(crate) fn delay(client: &mut HelperClient, mode: Option<DelayMode>) -> ExitCode {
    let config = Store::open_default()
        .ok()
        .and_then(|store| store.load().ok());
    let mode = mode
        .or_else(|| config.as_ref().map(|config| config.interface.delay_mode))
        .unwrap_or_default();
    let url = config
        .as_ref()
        .and_then(|config| config.interface.delay_url.clone());
    match client.tunnel_delay(mode, url) {
        Ok(delays) => {
            match delays.proxy {
                ProbeOutcome::Works { millis } => println!("works {millis} ms"),
                _ => println!("fails"),
            }
            if !delays.exits.is_empty() {
                for line in exits::delay_lines(config.as_ref(), &delays.exits) {
                    println!("{line}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_helper_error(&error, "failed to check tunnel delay");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn reconnect(client: &mut HelperClient, current: bool) -> ExitCode {
    let result = if current {
        client.reconnect_tunnel()
    } else {
        match prepare_session_request(client, ListOperation::Reconnect) {
            Ok(request) => send_connection(client, request, ListOperation::Reconnect),
            Err(message) => return local_result(Err(message)),
        }
    };
    match result {
        Ok(()) => {
            println!("tunnel reconnected");
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_helper_error(&error, "failed to reconnect tunnel");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn disconnect(client: &mut HelperClient) -> ExitCode {
    match client.disconnect_tunnel() {
        Ok(()) => {
            println!("tunnel disconnected");
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_helper_error(&error, "failed to disconnect tunnel");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn shutdown(client: &mut HelperClient) -> ExitCode {
    match client.shutdown() {
        Ok(()) => {
            println!("helper shut down");
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_helper_error(&error, "failed to shut down helper");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn prepare_connect_request(
    request_path: Option<&Path>,
) -> Result<ConnectRequest, String> {
    if let Some(path) = request_path {
        return read_connect_request(path);
    }

    let (_, config) = load()?;
    ConnectRequest::from_config_with_exits(&config, rosetun_ipc::ExitContext::default())
        .map_err(connect_request_error)
}

fn prepare_list_request(request_path: Option<&Path>) -> Result<PreparedCliRequest, String> {
    if let Some(path) = request_path {
        return read_connect_request(path).map(PreparedCliRequest::Raw);
    }
    let request = prepare_connect_request(None)?;
    let store = open_store()?;
    rosetun_core::prepare_lists(&store, request)
        .map(PreparedCliRequest::Lists)
        .map_err(|error| error.to_string())
}

fn prepare_session_request(
    client: &mut HelperClient,
    operation: ListOperation,
) -> Result<PreparedCliRequest, String> {
    let inputs = client.session_inputs().map_err(|error| {
        access_denied_message(&error).map_or_else(|| error.to_string(), str::to_owned)
    })?;
    let (store, config) = load()?;
    update_request(
        &store,
        &config,
        matches!(operation, ListOperation::Apply).then_some(&inputs.settings),
        inputs.temporary_rules,
        exits::pinned(inputs.exits),
    )
}

pub(crate) fn update_request(
    store: &Store,
    config: &AppConfig,
    running: Option<&Settings>,
    temporary: Vec<Rule>,
    pinned: Vec<(ExitId, Selection)>,
) -> Result<PreparedCliRequest, String> {
    let request =
        apply_request(config, running, temporary, pinned).map_err(connect_request_error)?;
    rosetun_core::prepare_lists(store, request)
        .map(PreparedCliRequest::Lists)
        .map_err(|error| error.to_string())
}

/// Like the GUI, `apply` keeps each exit on the node the session already uses.
pub(crate) fn apply_request(
    config: &AppConfig,
    running: Option<&Settings>,
    temporary: Vec<Rule>,
    pinned: Vec<(ExitId, Selection)>,
) -> Result<ConnectRequest, rosetun_ipc::ConnectRequestError> {
    ConnectRequest::for_session_update(
        config,
        running,
        temporary,
        rosetun_ipc::ExitContext {
            delays: &[],
            selected: &pinned,
        },
    )
}

pub(crate) fn connect_request_error(error: rosetun_ipc::ConnectRequestError) -> String {
    match error {
        rosetun_ipc::ConnectRequestError::NodeNotFound
        | rosetun_ipc::ConnectRequestError::SelectionMissing => {
            "select an existing node with rosetun node select <subscription-id> <node-id>"
                .to_owned()
        }
        rosetun_ipc::ConnectRequestError::UnsupportedExitChain
        | rosetun_ipc::ConnectRequestError::RuleSetNotFound
        | rosetun_ipc::ConnectRequestError::TooManyExtraNodes => error.to_string(),
    }
}

fn read_connect_request(path: &Path) -> Result<ConnectRequest, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;

    serde_json::from_str(&contents)
        .map_err(|error| format!("could not parse {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use rosetun_ipc::HelperError;

    use super::*;

    #[test]
    fn apply_reconnect_error_has_an_actionable_message() {
        let reconnect = ClientError::Helper(HelperError::new(
            ErrorCode::InvalidState,
            "reconnect to change protection settings",
        ));
        assert_eq!(
            apply_error_message(&reconnect),
            Some("protection settings changed; run `rosetun reconnect`")
        );
        assert_eq!(
            apply_error_message(&ClientError::Helper(HelperError::new(
                ErrorCode::InvalidState,
                "another invalid state",
            ))),
            None
        );
        assert_eq!(apply_error_message(&ClientError::Closed), None);
    }

    #[test]
    fn apply_keeps_the_exit_node_the_service_reports() {
        use crate::exits::tests::{config, selection};
        use ExitId;
        use rosetun_ipc::SessionExit;

        let config = config();
        let unpinned = apply_request(&config, None, Vec::new(), Vec::new()).unwrap();
        assert_eq!(unpinned.extra_nodes[0].selection, selection("nl-1"));
        let pinned = exits::pinned(vec![SessionExit {
            exit: ExitId::new("nl"),
            selection: selection("nl-2"),
        }]);
        let request = apply_request(&config, None, Vec::new(), pinned).unwrap();
        assert_eq!(request.extra_nodes.len(), 1);
        assert_eq!(request.extra_nodes[0].selection, selection("nl-2"));
    }

    #[test]
    fn a_saved_kill_switch_is_left_out_with_one_warning_where_the_helper_has_none() {
        let full = ProtectionCapabilities {
            kill_switch: true,
            lockdown: true,
        };
        let mut config = exits::tests::config();
        config.settings.kill_switch = true;
        let request = apply_request(&config, None, Vec::new(), Vec::new()).unwrap();

        let (kept, warning) = limit_to_protection(request.clone(), full);
        assert_eq!(kept, request);
        assert_eq!(warning, None);

        let (left, warning) =
            limit_to_protection(request.clone(), ProtectionCapabilities::default());
        assert!(!left.settings.kill_switch);
        assert_eq!(
            warning,
            Some("warning: the kill switch is not available on this system and is left off")
        );
        assert!(config.settings.kill_switch, "the saved setting is kept");

        config.settings.kill_switch = false;
        let request = apply_request(&config, None, Vec::new(), Vec::new()).unwrap();
        let (left, warning) = limit_to_protection(request, ProtectionCapabilities::default());
        assert!(!left.settings.kill_switch);
        assert_eq!(
            warning, None,
            "nothing was asked for, so nothing is left out"
        );
    }

    #[test]
    fn saved_changes_wait_for_reconnect_without_displacing_running_protection() {
        use rosetun_config::ConnectionMode;
        let mut config = exits::tests::config();
        let mut running = config.settings.clone();
        running.connection_mode = ConnectionMode::Tun;
        running.kill_switch = true;
        running.allow_lan = false;
        config.settings.connection_mode = ConnectionMode::SystemProxy;
        config.settings.kill_switch = false;
        config.settings.allow_lan = true;
        config.settings.auto_reconnect = !running.auto_reconnect;
        let applied = apply_request(&config, Some(&running), vec![], vec![]).unwrap();
        assert_eq!(applied.settings.connection_mode, ConnectionMode::Tun);
        assert!(applied.settings.kill_switch);
        assert!(!applied.settings.allow_lan);
        assert_eq!(
            applied.settings.auto_reconnect,
            config.settings.auto_reconnect
        );
        let reconnected = apply_request(&config, None, vec![], vec![]).unwrap();
        assert_eq!(reconnected.settings, config.settings);
    }
}
