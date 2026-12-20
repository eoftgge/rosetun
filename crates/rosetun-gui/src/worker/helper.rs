use super::*;

impl WorkerDispatcher {
    pub(crate) fn connect(&self, inputs: RequestInputs) {
        self.spawn_task("rosetun-connect", move |publisher| {
            tracing::info!("connect command started");
            let result = publisher
                .store
                .load()
                .map_err(HelperCommandError::Store)
                .and_then(|config| {
                    let request = inputs.limit(ConnectRequest::from_config_with_exits(
                        &config,
                        inputs.context(),
                    )?);
                    let prepared = rosetun_core::prepare_lists(&publisher.store, request.clone())?;
                    let snapshot = AppliedSnapshot::from_config(&config);
                    with_helper(|client| {
                        rosetun_core::send_prepared(client, &prepared, ListOperation::Connect)
                    })?;
                    Ok((request, snapshot))
                });
            let result = match result {
                Ok((request, snapshot)) => {
                    tracing::info!("connect command succeeded");
                    emit(
                        &publisher.tx,
                        &publisher.repaint,
                        WorkerEvent::Connection(ConnectionEvent::ConnectSnapshot(snapshot)),
                    );
                    Ok(request)
                }
                Err(error) => {
                    tracing::warn!(%error, "connect command failed");
                    Err(error)
                }
            };
            publisher.complete(WorkerEvent::Connection(ConnectionEvent::Connect(result)));
        });
    }

    pub(crate) fn apply(&self, request: Box<ConnectRequest>) {
        self.spawn_task("rosetun-apply", move |publisher| {
            tracing::info!("apply command started");
            let result = rosetun_core::prepare_lists(&publisher.store, request.as_ref().clone())
                .map_err(HelperCommandError::from)
                .and_then(|prepared| {
                    with_helper(|client| {
                        rosetun_core::send_prepared(client, &prepared, ListOperation::Apply)
                    })
                })
                .map(|()| *request);
            match &result {
                Ok(_) => tracing::info!("apply command succeeded"),
                Err(error) => tracing::warn!(%error, "apply command failed"),
            }
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Session(SessionEvent::Apply(result)),
            );
        });
    }

    pub(crate) fn restore_applied(&self, snapshot: AppliedSnapshot) {
        self.spawn_complete("rosetun-restore-applied", move |store| {
            WorkerEvent::Session(SessionEvent::RestoreApplied(restore_rules_and_dns(
                store, &snapshot,
            )))
        });
    }

    pub(crate) fn restore_edits(&self, snapshot: AppliedSnapshot) {
        self.spawn_complete("rosetun-restore-edits", move |store| {
            WorkerEvent::Session(SessionEvent::RestoreEdits(restore_rules_and_dns(
                store, &snapshot,
            )))
        });
    }

    pub(crate) fn load_temporary_rules(&self, request: u64) {
        self.spawn_helper(
            "rosetun-load-temporary-rules",
            HelperClient::temporary_rules,
            move |publisher, result| {
                emit(
                    &publisher.tx,
                    &publisher.repaint,
                    WorkerEvent::Session(SessionEvent::TemporaryRules { request, result }),
                );
            },
        );
    }

    pub(crate) fn disconnect(&self) {
        self.spawn_task("rosetun-disconnect", move |publisher| {
            tracing::info!("disconnect command started");
            let result = with_helper(HelperClient::disconnect_tunnel);
            match &result {
                Ok(()) => tracing::info!("disconnect command succeeded"),
                Err(error) => tracing::warn!(%error, "disconnect command failed"),
            }
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Connection(ConnectionEvent::Disconnect(result)),
            );
        });
    }

    pub(crate) fn reconnect(&self, request: Option<Box<ConnectRequest>>) {
        self.spawn_task("rosetun-reconnect", move |publisher| {
            tracing::info!("reconnect command started");
            let result = match request {
                Some(request) => {
                    rosetun_core::prepare_lists(&publisher.store, request.as_ref().clone())
                        .map_err(HelperCommandError::from)
                        .and_then(|prepared| {
                            with_helper(|client| {
                                rosetun_core::send_prepared(
                                    client,
                                    &prepared,
                                    ListOperation::Reconnect,
                                )
                            })
                        })
                        .map(|()| Some(request))
                }
                None => with_helper(HelperClient::reconnect_tunnel).map(|()| None),
            };
            match &result {
                Ok(_) => tracing::info!("reconnect command succeeded"),
                Err(error) => tracing::warn!(%error, "reconnect command failed"),
            }
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Connection(ConnectionEvent::Reconnect(result)),
            );
        });
    }

    pub(crate) fn join_service_group(&self) {
        self.spawn_task("rosetun-join-group", move |publisher| {
            let result = join_service_group();
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Connection(ConnectionEvent::JoinServiceGroup(result)),
            );
        });
    }

    pub(crate) fn open_network(&self) {
        self.spawn_task("rosetun-open-network", move |publisher| {
            let result = with_helper(HelperClient::open_network);
            match &result {
                Ok(()) => tracing::info!("network opened after the upgrade"),
                Err(error) => tracing::warn!(%error, "could not open the network"),
            }
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Connection(ConnectionEvent::OpenNetwork(result)),
            );
        });
    }

    pub(crate) fn check_failure_interference(&self, request: u64, own_alias: String) {
        self.spawn_task("rosetun-check-failure-interference", move |publisher| {
            let adapters = rosetun_adapters::other_tunnels(&own_alias);
            let processes = running_processes();
            if adapters.is_err() || processes.is_err() {
                tracing::warn!("could not inspect possible connection conflicts");
            }
            let hints = FailureInterference {
                other_vpns: adapters.unwrap_or_default(),
                traffic_tools: processes.map(conflicting_processes).unwrap_or_default(),
            };
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Connection(ConnectionEvent::FailureInterference { request, hints }),
            );
        });
    }

    pub(crate) fn set_kill_switch(&self, enabled: bool) {
        self.spawn_complete("rosetun-set-kill-switch", move |store| {
            WorkerEvent::Connection(ConnectionEvent::SetKillSwitch(set_kill_switch(
                store, enabled,
            )))
        });
    }

    /// The saved "Local network" value is read here, not when the job was
    /// queued: a LAN change sends this right after it is written.
    ///
    /// Only an administrator changes Lockdown, so the GUI runs the CLI next
    /// to it elevated and passes the LAN value: the elevated process may run
    /// as another account with its own settings.
    pub(crate) fn set_lockdown(&self, enabled: bool) {
        self.spawn_task("rosetun-set-lockdown", move |publisher| {
            tracing::info!(enabled, "Lockdown command started");
            let result = if enabled {
                publisher
                    .store
                    .load()
                    .map_err(HelperCommandError::Store)
                    .and_then(|config| {
                        run_lockdown_command(
                            true,
                            config.settings.allow_lan,
                            config.settings.private_networks,
                        )
                    })
            } else {
                run_lockdown_command(false, false, false)
            };
            match &result {
                Ok(LockdownChange::Done) => tracing::info!(enabled, "Lockdown command succeeded"),
                #[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
                Ok(LockdownChange::Declined) => {
                    tracing::info!("Lockdown command cancelled at the administrator prompt");
                }
                Err(error) => tracing::warn!(%error, "Lockdown command failed"),
            }
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Connection(ConnectionEvent::SetLockdown { enabled, result }),
            );
        });
    }

    #[cfg(windows)]
    pub(crate) fn set_virtual_networks(&self, enabled: bool) {
        self.spawn_task("rosetun-virtual-networks", move |publisher| {
            let value = if enabled { "on" } else { "off" };
            let result = run_elevated_lockdown(&format!("lockdown virtual-networks {value}"));
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Connection(ConnectionEvent::VirtualNetworks(result)),
            );
        });
    }

    #[cfg(windows)]
    pub(crate) fn set_server_ports(&self, ports: Vec<u16>) {
        self.spawn_task("rosetun-server-ports", move |publisher| {
            let value = if ports.is_empty() {
                "off".to_owned()
            } else {
                ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let result = run_elevated_lockdown(&format!("lockdown server-ports {value}"));
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Connection(ConnectionEvent::ServerPorts(result)),
            );
        });
    }

    pub(crate) fn tunnel_delay(&self, mode: DelayMode, url: Option<String>) {
        self.spawn_helper(
            "rosetun-tunnel-delay",
            move |client| client.tunnel_delay(mode, url),
            move |publisher, result| {
                publisher.complete(WorkerEvent::Connection(ConnectionEvent::TunnelDelay(
                    mode, result,
                )));
            },
        );
    }

    /// Asked once a second while the Traffic tab is open, so one pipe
    /// connection is kept for it instead of a new one (and a service log line)
    /// per request. It closes after [`CONNECTIONS_IDLE`] without requests.
    /// Emits without reloading the configuration.
    pub(crate) fn connections(&self) {
        let mut sender = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(requests) = sender.as_ref()
            && requests.send(()).is_ok()
        {
            return;
        }
        let (requests, received) = std::sync::mpsc::channel();
        let publisher = self.publisher.clone();
        let spawned = thread::Builder::new()
            .name("rosetun-connections".into())
            .spawn(move || serve_connections(&received, &publisher));
        if spawned.is_ok() && requests.send(()).is_ok() {
            *sender = Some(requests);
        }
    }

    pub(crate) fn close_connection(&self, id: String) {
        self.spawn_helper(
            "rosetun-close-connection",
            move |client| client.close_connection(&id),
            |publisher, result| {
                emit(
                    &publisher.tx,
                    &publisher.repaint,
                    WorkerEvent::Traffic(TrafficEvent::CloseConnection(result)),
                );
            },
        );
    }

    pub(crate) fn lookup_exit(&self, generation: u64, route: ExitRoute) {
        self.spawn_task("rosetun-lookup-exit", move |publisher| {
            let timeout = Duration::from_secs(5);
            let result = match route {
                ExitRoute::Direct => rosetun_core::exit_info(timeout),
                ExitRoute::Tunnel => rosetun_core::exit_info_via_vpn(timeout),
            };
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Connection(ConnectionEvent::Exit {
                    generation,
                    route,
                    result,
                }),
            );
        });
    }
}

/// `rosetun.exe lockdown …` from the GUI's folder, elevated through UAC.
#[cfg(windows)]
fn run_lockdown_command(
    enabled: bool,
    allow_lan: bool,
    private_networks: bool,
) -> Result<LockdownChange, HelperCommandError> {
    run_elevated_lockdown(&lockdown_arguments(enabled, allow_lan, private_networks))
}

#[cfg(windows)]
fn run_elevated_lockdown(arguments: &str) -> Result<LockdownChange, HelperCommandError> {
    let cli = std::env::current_exe()
        .map_err(HelperCommandError::LockdownLaunch)?
        .with_file_name(format!("rosetun{}", std::env::consts::EXE_SUFFIX));
    match rosetun_shell::run_elevated(&cli, arguments) {
        Ok(None) => Ok(LockdownChange::Declined),
        Ok(Some(0)) => Ok(LockdownChange::Done),
        Ok(Some(code)) => Err(HelperCommandError::LockdownCommand(code)),
        Err(error) => Err(HelperCommandError::LockdownLaunch(error)),
    }
}

#[cfg(target_os = "linux")]
fn join_service_group() -> ServiceGroupResult {
    use rosetun_shell::ServiceGroupJoin;

    match rosetun_shell::join_service_group() {
        Ok(ServiceGroupJoin::Joined) => ServiceGroupResult::Joined,
        Ok(ServiceGroupJoin::Declined) => ServiceGroupResult::Declined,
        Err(error) => {
            tracing::warn!(%error, "could not add the account to the service's group");
            ServiceGroupResult::Failed
        }
    }
}

/// Only Linux guards the service's socket with a group.
#[cfg(not(target_os = "linux"))]
fn join_service_group() -> ServiceGroupResult {
    ServiceGroupResult::Failed
}

/// The installed CLI through `pkexec`, so polkit asks for an administrator
/// as UAC does on Windows. Only the fixed program and fixed arguments:
/// `pkexec` runs it with a clean environment, and the policy's action
/// names this very path.
#[cfg(target_os = "linux")]
fn run_lockdown_command(
    enabled: bool,
    allow_lan: bool,
    private_networks: bool,
) -> Result<LockdownChange, HelperCommandError> {
    const PKEXEC: &str = "/usr/bin/pkexec";
    const INSTALLED_CLI: &str = "/usr/lib/rosetun/rosetun";
    /// The prompt was dismissed or the account is not allowed.
    const NOT_AUTHORIZED: i32 = 126;
    if !Path::new(PKEXEC).is_file() {
        return Err(HelperCommandError::LockdownLaunch(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "pkexec is missing",
        )));
    }
    let arguments = lockdown_arguments(enabled, allow_lan, private_networks);
    let status = std::process::Command::new(PKEXEC)
        .arg(INSTALLED_CLI)
        .args(arguments.split(' '))
        .stdin(std::process::Stdio::null())
        .status()
        .map_err(HelperCommandError::LockdownLaunch)?;
    match status.code() {
        Some(0) => Ok(LockdownChange::Done),
        Some(NOT_AUTHORIZED) => Ok(LockdownChange::Declined),
        Some(code) => Err(HelperCommandError::LockdownCommand(
            u32::try_from(code).unwrap_or(u32::MAX),
        )),
        None => Err(HelperCommandError::LockdownCommand(u32::MAX)),
    }
}

/// Elevate the packaged CLI, not a binary resolved from the user's PATH.
#[cfg(target_os = "macos")]
fn run_lockdown_command(
    enabled: bool,
    allow_lan: bool,
    private_networks: bool,
) -> Result<LockdownChange, HelperCommandError> {
    let arguments = lockdown_arguments(enabled, allow_lan, private_networks);
    let script = format!(
        "do shell script \"/usr/bin/env -i HOME=/var/root PATH=/usr/bin:/bin:/usr/sbin:/sbin \
         /Library/PrivilegedHelperTools/io.github.eoftgge.rosetun.cli {arguments}\" \
         with administrator privileges"
    );
    let output = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(HelperCommandError::LockdownLaunch)?;
    macos_lockdown_result(output.status.code(), &output.stderr)
}

#[cfg(any(target_os = "macos", test))]
fn macos_lockdown_result(
    code: Option<i32>,
    stderr: &[u8],
) -> Result<LockdownChange, HelperCommandError> {
    match code {
        Some(0) => Ok(LockdownChange::Done),
        Some(1)
            if String::from_utf8_lossy(stderr)
                .trim_end()
                .ends_with("(-128)") =>
        {
            Ok(LockdownChange::Declined)
        }
        _ => Err(HelperCommandError::LockdownCommand(
            code.and_then(|code| u32::try_from(code).ok())
                .unwrap_or(u32::MAX),
        )),
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn run_lockdown_command(
    _enabled: bool,
    _allow_lan: bool,
    _private_networks: bool,
) -> Result<LockdownChange, HelperCommandError> {
    Err(HelperCommandError::LockdownLaunch(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Lockdown is not supported on this platform",
    )))
}

#[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
fn lockdown_arguments(enabled: bool, allow_lan: bool, private_networks: bool) -> String {
    if enabled {
        let lan = match (allow_lan, private_networks) {
            (false, _) => "off",
            (true, false) => "on",
            (true, true) => "private",
        };
        format!("lockdown on --lan {lan} --no-save")
    } else {
        "lockdown off".to_owned()
    }
}

fn conflicting_processes(processes: Vec<RunningProcess>) -> Vec<String> {
    let mut names: Vec<_> = processes
        .into_iter()
        .filter(|process| process.name.eq_ignore_ascii_case("goodbyedpi.exe"))
        .map(|process| process.name)
        .collect();
    names.sort_by_key(|name| name.to_ascii_lowercase());
    names.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    names
}

const CONNECTIONS_IDLE: Duration = Duration::from_secs(30);

fn serve_connections(requests: &std::sync::mpsc::Receiver<()>, publisher: &ConfigPublisher) {
    let mut client: Option<HelperClient> = None;
    loop {
        match requests.recv_timeout(CONNECTIONS_IDLE) {
            Ok(()) => {
                let result = match client.take() {
                    Some(client) => Ok(client),
                    None => HelperClient::connect(&rosetun_ipc::default_endpoint(), CLIENT_NAME),
                }
                .and_then(|mut connected| {
                    let list = connected.connections();
                    // A transport failure may leave the pipe out of step; the next request
                    // reconnects. A refusal from the service keeps it usable.
                    if matches!(list, Ok(_) | Err(ClientError::Helper(_))) {
                        client = Some(connected);
                    }
                    list
                })
                .map_err(HelperCommandError::from);
                let received_ms = crate::display::monotonic_ms();
                if !emit(
                    &publisher.tx,
                    &publisher.repaint,
                    WorkerEvent::Traffic(TrafficEvent::Connections {
                        result,
                        received_ms,
                    }),
                ) {
                    return;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => client = None,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod lockdown_command_tests {
    use super::lockdown_arguments;

    #[test]
    fn the_elevated_command_carries_the_lan_value_only_when_turning_on() {
        assert_eq!(
            lockdown_arguments(true, true, false),
            "lockdown on --lan on --no-save"
        );
        assert_eq!(
            lockdown_arguments(true, true, true),
            "lockdown on --lan private --no-save"
        );
        assert_eq!(
            lockdown_arguments(true, false, true),
            "lockdown on --lan off --no-save"
        );
        assert_eq!(lockdown_arguments(false, true, false), "lockdown off");
    }

    #[test]
    fn macos_lockdown_distinguishes_success_cancellation_and_failure() {
        assert!(matches!(
            super::macos_lockdown_result(Some(0), b""),
            Ok(super::LockdownChange::Done)
        ));
        assert!(matches!(
            super::macos_lockdown_result(Some(1), b"execution error: User canceled. (-128)\n"),
            Ok(super::LockdownChange::Declined)
        ));
        assert!(matches!(
            super::macos_lockdown_result(Some(1), b"execution error: command failed (1)\n"),
            Err(super::HelperCommandError::LockdownCommand(1))
        ));
        assert!(matches!(
            super::macos_lockdown_result(None, b""),
            Err(super::HelperCommandError::LockdownCommand(u32::MAX))
        ));
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    #[test]
    fn lockdown_is_unsupported_for_every_lan_and_enabled_value() {
        for enabled in [false, true] {
            for allow_lan in [false, true] {
                let error = super::run_lockdown_command(enabled, allow_lan, allow_lan).unwrap_err();
                assert!(matches!(
                    error,
                    super::HelperCommandError::LockdownLaunch(error)
                        if error.kind() == std::io::ErrorKind::Unsupported
                ));
            }
        }
    }
}

#[cfg(test)]
mod failure_interference_tests {
    use super::{RunningProcess, conflicting_processes};

    #[test]
    fn identifies_traffic_tools_without_process_name_case_or_duplicates() {
        let processes = ["GOODBYEDPI.exe", "goodbyedpi.exe", "example.exe"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| RunningProcess {
                pid: index as u32 + 5,
                name: name.into(),
                path: None,
                has_window: false,
            })
            .collect();
        assert_eq!(conflicting_processes(processes), ["GOODBYEDPI.exe"]);
    }
}
