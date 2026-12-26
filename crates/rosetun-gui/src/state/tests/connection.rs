use super::*;

#[test]
fn primary_label_matches_reconnecting_action_and_busy_state() {
    let mut state = State {
        helper_available: true,
        ..State::default()
    };
    state.status.state = ConnectionState::Reconnecting;
    assert_eq!(state.primary_action(), PrimaryAction::Disconnect);
    assert_eq!(primary_label(&state), tr!("disconnect"));

    state.operations.helper = true;
    assert_eq!(state.primary_action(), PrimaryAction::Disabled);
    assert_eq!(primary_label(&state), tr!("working"));

    state.operations.helper = false;
    state.status.state = ConnectionState::Connecting;
    assert_eq!(primary_label(&state), tr!("connecting-action"));
}

#[test]
fn exit_lookup_waits_for_status_and_runs_once_per_route() {
    let mut state = State::default();
    assert!(state.take_exit_lookup().is_none());
    assert_eq!(state.exit, ExitLookup::None);
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperAvailable {
            version: "test".into(),
            protection: crate::worker::FULL_PROTECTION,
        },
    ));
    assert!(state.take_exit_lookup().is_none());

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status::default()),
    ));
    assert!(matches!(
        state.take_exit_lookup(),
        Some(Job::Connection(ConnectionJob::LookupExit {
            generation: 1,
            route: ExitRoute::Direct
        }))
    ));
    assert_eq!(state.exit, ExitLookup::Pending(ExitRoute::Direct));
    assert!(state.take_exit_lookup().is_none());

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connecting,
            ..Status::default()
        }),
    ));
    assert!(state.take_exit_lookup().is_none());
    assert_eq!(state.exit, ExitLookup::None);
    assert!(!state.exit_revealed);

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            ..Status::default()
        }),
    ));
    assert!(matches!(
        state.take_exit_lookup(),
        Some(Job::Connection(ConnectionJob::LookupExit {
            generation: 2,
            route: ExitRoute::Tunnel
        }))
    ));
    assert_eq!(state.exit, ExitLookup::Pending(ExitRoute::Tunnel));
    assert!(state.take_exit_lookup().is_none());

    for connection in [
        ConnectionState::Reconnecting,
        ConnectionState::FailedProtected {
            failure_kind: None,
            reason: "failure".into(),
        },
    ] {
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(Status {
                state: connection,
                ..Status::default()
            }),
        ));
        assert!(state.take_exit_lookup().is_none());
        assert_eq!(state.exit, ExitLookup::None);
    }
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Failed {
                failure_kind: None,
                reason: "failure".into(),
            },
            ..Status::default()
        }),
    ));
    assert!(matches!(
        state.take_exit_lookup(),
        Some(Job::Connection(ConnectionJob::LookupExit {
            generation: 3,
            route: ExitRoute::Direct
        }))
    ));
}

#[test]
fn exit_lookup_uses_direct_route_when_helper_is_unavailable() {
    let mut state = State::default();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperUnavailable(ClientError::Closed),
    ));
    assert!(matches!(
        state.take_exit_lookup(),
        Some(Job::Connection(ConnectionJob::LookupExit {
            generation: 1,
            route: ExitRoute::Direct
        }))
    ));
    assert!(state.take_exit_lookup().is_none());

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperAvailable {
            version: "test".into(),
            protection: crate::worker::FULL_PROTECTION,
        },
    ));
    assert!(state.take_exit_lookup().is_none());
    assert_eq!(state.exit, ExitLookup::None);
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            ..Status::default()
        }),
    ));
    assert!(matches!(
        state.take_exit_lookup(),
        Some(Job::Connection(ConnectionJob::LookupExit {
            generation: 2,
            route: ExitRoute::Tunnel
        }))
    ));
}

#[test]
fn exit_lookup_discards_old_replies_and_hides_new_addresses() {
    let mut state = State::default();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperAvailable {
            version: "test".into(),
            protection: crate::worker::FULL_PROTECTION,
        },
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status::default()),
    ));
    assert!(state.take_exit_lookup().is_some());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            ..Status::default()
        }),
    ));
    assert!(state.take_exit_lookup().is_some());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Exit {
            generation: 1,
            route: ExitRoute::Direct,
            result: Ok(exit_info("203.0.113.1")),
        },
    ));
    assert_eq!(state.exit, ExitLookup::Pending(ExitRoute::Tunnel));

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Exit {
            generation: 2,
            route: ExitRoute::Tunnel,
            result: Ok(exit_info("203.0.113.2")),
        },
    ));
    assert!(matches!(state.exit, ExitLookup::Known { .. }));
    assert!(!state.exit_revealed);
    state.act(Action::Connection(ConnectionAction::ToggleExitReveal));
    assert!(state.exit_revealed);
    state.act(Action::Connection(ConnectionAction::ToggleExitReveal));
    assert!(!state.exit_revealed);
    state.act(Action::Connection(ConnectionAction::ToggleExitReveal));

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Reconnecting,
            ..Status::default()
        }),
    ));
    assert!(state.take_exit_lookup().is_none());
    assert_eq!(state.exit, ExitLookup::None);
    assert!(!state.exit_revealed);
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Exit {
            generation: 2,
            route: ExitRoute::Tunnel,
            result: Ok(exit_info("203.0.113.2")),
        },
    ));
    assert_eq!(state.exit, ExitLookup::None);
    state.act(Action::Connection(ConnectionAction::ToggleExitReveal));
    assert!(!state.exit_revealed);

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            ..Status::default()
        }),
    ));
    assert!(matches!(
        state.take_exit_lookup(),
        Some(Job::Connection(ConnectionJob::LookupExit {
            generation: 3,
            route: ExitRoute::Tunnel
        }))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Exit {
            generation: 3,
            route: ExitRoute::Tunnel,
            result: Ok(exit_info("203.0.113.3")),
        },
    ));
    assert!(matches!(
        &state.exit,
        ExitLookup::Known { info, .. } if info.ip == "203.0.113.3".parse::<std::net::IpAddr>().unwrap()
    ));
    assert!(!state.exit_revealed);
}

#[test]
fn exit_lookup_failure_does_not_retry_until_route_changes() {
    let mut state = State::default();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperUnavailable(ClientError::Closed),
    ));
    assert!(state.take_exit_lookup().is_some());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Exit {
            generation: 1,
            route: ExitRoute::Direct,
            result: Err(rosetun_core::ExitInfoError::Parse),
        },
    ));
    assert_eq!(state.exit, ExitLookup::Failed(ExitRoute::Direct));
    assert!(state.take_exit_lookup().is_none());
}

#[test]
fn tunnel_delay_starts_after_three_seconds_once_per_session() {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            since_unix: Some(1_000),
            ..Status::default()
        }),
    ));
    assert!(state.take_tunnel_delay(1_002).is_none());
    assert!(matches!(
        state.take_tunnel_delay(1_003),
        Some(Job::Connection(ConnectionJob::TunnelDelay(
            DelayMode::Repeated
        )))
    ));
    assert_eq!(state.tunnel_delay, TunnelDelay::Measuring);
    assert!(state.take_tunnel_delay(1_004).is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::TunnelDelay(
            DelayMode::Repeated,
            Ok(main_delay(ProbeOutcome::Works { millis: 85 })),
        ),
    ));
    assert_eq!(
        state.tunnel_delay,
        TunnelDelay::Done(main_delay(ProbeOutcome::Works { millis: 85 }))
    );
    assert!(state.take_tunnel_delay(1_100).is_none());

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status::default()),
    ));
    assert_eq!(state.tunnel_delay, TunnelDelay::Idle);
    assert!(state.take_tunnel_delay(1_200).is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            since_unix: Some(1_200),
            ..Status::default()
        }),
    ));
    assert!(state.take_tunnel_delay(1_202).is_none());
    assert!(matches!(
        state.take_tunnel_delay(1_203),
        Some(Job::Connection(ConnectionJob::TunnelDelay(
            DelayMode::Repeated
        )))
    ));
}

#[test]
fn tunnel_delay_retries_busy_auto_measurements_after_ten_seconds() {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            since_unix: Some(1_000),
            ..Status::default()
        }),
    ));
    assert!(matches!(
        state.take_tunnel_delay(1_003),
        Some(Job::Connection(ConnectionJob::TunnelDelay(
            DelayMode::Repeated
        )))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::TunnelDelay(
            DelayMode::Repeated,
            Err(HelperCommandError::Client(ClientError::Helper(
                HelperError::new(ErrorCode::Busy, ""),
            ))),
        ),
    ));
    assert_eq!(state.tunnel_delay, TunnelDelay::Idle);
    assert!(state.take_tunnel_delay(1_012).is_none());
    assert!(matches!(
        state.take_tunnel_delay(1_013),
        Some(Job::Connection(ConnectionJob::TunnelDelay(
            DelayMode::Repeated
        )))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::TunnelDelay(
            DelayMode::Repeated,
            Err(HelperCommandError::Client(ClientError::Helper(
                HelperError::new(ErrorCode::Busy, ""),
            ))),
        ),
    ));
    assert!(state.take_tunnel_delay(1_022).is_none());
    assert!(matches!(
        state.take_tunnel_delay(1_023),
        Some(Job::Connection(ConnectionJob::TunnelDelay(
            DelayMode::Repeated
        )))
    ));
}

#[test]
fn tunnel_delay_manual_refresh_and_stale_completion() {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            since_unix: Some(1_000),
            ..Status::default()
        }),
    ));
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::MeasureDelay)),
        Some(Job::Connection(ConnectionJob::TunnelDelay(
            DelayMode::Repeated
        )))
    ));
    assert!(
        state
            .act(Action::Connection(ConnectionAction::MeasureDelay))
            .is_none()
    );
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::TunnelDelay(
            DelayMode::Repeated,
            Err(HelperCommandError::Client(ClientError::Helper(
                HelperError::new(ErrorCode::Busy, ""),
            ))),
        ),
    ));
    assert_eq!(state.tunnel_delay, TunnelDelay::Idle);
    assert!(state.operation_error.is_none());
    assert!(matches!(
        state.take_tunnel_delay(1_003),
        Some(Job::Connection(ConnectionJob::TunnelDelay(
            DelayMode::Repeated
        )))
    ));
    assert!(
        state
            .act(Action::Connection(ConnectionAction::MeasureDelay))
            .is_none()
    );
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::TunnelDelay(
            DelayMode::Repeated,
            Err(HelperCommandError::Client(ClientError::Closed)),
        ),
    ));
    assert_eq!(
        state.tunnel_delay,
        TunnelDelay::Done(main_delay(ProbeOutcome::Fails))
    );
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::MeasureDelay)),
        Some(Job::Connection(ConnectionJob::TunnelDelay(
            DelayMode::Repeated
        )))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status::default()),
    ));
    assert_eq!(state.tunnel_delay, TunnelDelay::Idle);
    assert!(
        state
            .act(Action::Connection(ConnectionAction::MeasureDelay))
            .is_none()
    );
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::TunnelDelay(
            DelayMode::Repeated,
            Ok(main_delay(ProbeOutcome::Works { millis: 25 })),
        ),
    ));
    assert_eq!(state.tunnel_delay, TunnelDelay::Idle);
}

#[test]
fn helper_recovery_keeps_last_status_hidden_until_available() {
    let mut state = State::default();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            ..Status::default()
        }),
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperUnavailable(ClientError::Closed),
    ));
    assert!(!state.helper_available);
    assert!(matches!(state.status.state, ConnectionState::Connected));
    assert!(state.visible_status().is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperAvailable {
            version: "test".into(),
            protection: crate::worker::FULL_PROTECTION,
        },
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Disconnected,
            ..Status::default()
        }),
    ));
    assert!(state.helper_available);
    assert!(state.helper_error.is_none());
    assert!(matches!(
        state.visible_status().map(|status| &status.state),
        Some(ConnectionState::Disconnected)
    ));
}

#[test]
fn failure_conflicts_are_checked_once_and_stale_results_are_ignored() {
    let mut state = state_for_auto_connect();
    let failure = Status {
        state: ConnectionState::Failed {
            reason: "dial tcp 203.0.113.10:443: i/o timeout".into(),
            failure_kind: Some(FailureKind::ServerUnreachable),
        },
        ..Status::default()
    };
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(failure.clone()),
    ));
    let Some(Job::Connection(ConnectionJob::CheckFailureInterference { request, own_alias })) =
        state.take_failure_interference()
    else {
        panic!("expected one failure check");
    };
    assert_eq!(own_alias, state.config.settings.tun.name);
    assert!(state.take_failure_interference().is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::FailureInterference {
            request,
            hints: FailureInterference {
                other_vpns: vec!["Example VPN".into()],
                traffic_tools: vec!["winws.exe".into()],
            },
        },
    ));
    assert_eq!(
        state.failure_interference.as_ref().unwrap().other_vpns,
        ["Example VPN"]
    );
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(failure),
    ));
    assert!(state.take_failure_interference().is_none());
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::Primary)),
        Some(Job::Connection(ConnectionJob::Connect(_)))
    ));
    assert!(state.failure_interference.is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::FailureInterference {
            request,
            hints: FailureInterference {
                other_vpns: vec!["Stale VPN".into()],
                ..FailureInterference::default()
            },
        },
    ));
    assert!(state.failure_interference.is_none());
}

#[test]
fn unrelated_dns_timeout_and_no_network_failures_do_not_scan_for_conflicts() {
    let mut state = state_for_auto_connect();
    for kind in [
        None,
        Some(FailureKind::DnsTimeout),
        Some(FailureKind::NoNetwork),
    ] {
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(Status {
                state: ConnectionState::Failed {
                    reason: "no DNS answer".into(),
                    failure_kind: kind,
                },
                ..Status::default()
            }),
        ));
        assert!(state.take_failure_interference().is_none());
    }
}

#[test]
fn no_network_keeps_retry_and_protection_controls() {
    let mut state = state_for_auto_connect();
    state.status.state = ConnectionState::Failed {
        reason: "physical network is unavailable".into(),
        failure_kind: Some(FailureKind::NoNetwork),
    };
    assert_eq!(state.primary_action(), PrimaryAction::Retry);
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::Primary)),
        Some(Job::Connection(ConnectionJob::Connect(_)))
    ));
    state.operations.helper = false;

    state.status.state = ConnectionState::FailedProtected {
        reason: "physical network is unavailable".into(),
        failure_kind: Some(FailureKind::NoNetwork),
    };
    assert_eq!(state.primary_action(), PrimaryAction::Reconnect);
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::Primary)),
        Some(Job::Connection(ConnectionJob::Connect(_)))
    ));
    state.operations.helper = false;
    state.act(Action::Connection(ConnectionAction::RequestProtectionOff));
    assert!(state.protection_confirmation);
}

#[test]
fn cancelling_a_connect_ignores_a_late_success_in_either_order() {
    for connect_first in [false, true] {
        let mut state = state_for_auto_connect();
        let request = ConnectRequest::from_config(&state.config).unwrap();
        assert!(matches!(
            state.act(Action::Connection(ConnectionAction::Primary)),
            Some(Job::Connection(ConnectionJob::Connect(_)))
        ));
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(Status {
                state: ConnectionState::Connecting,
                ..Status::default()
            }),
        ));
        assert!(matches!(
            state.act(Action::Connection(ConnectionAction::CancelConnection)),
            Some(Job::Connection(ConnectionJob::Disconnect))
        ));
        assert!(
            state
                .act(Action::Connection(ConnectionAction::CancelConnection))
                .is_none()
        );
        if connect_first {
            state.reduce(WorkerEvent::Connection(
                crate::worker::ConnectionEvent::Connect(Ok(request)),
            ));
            assert!(state.operations.helper);
            assert!(state.session.session_request.is_none());
            state.reduce(WorkerEvent::Connection(
                crate::worker::ConnectionEvent::Disconnect(Ok(())),
            ));
        } else {
            state.reduce(WorkerEvent::Connection(
                crate::worker::ConnectionEvent::Disconnect(Ok(())),
            ));
            assert!(state.operations.helper);
            state.reduce(WorkerEvent::Connection(
                crate::worker::ConnectionEvent::Connect(Ok(request)),
            ));
        }
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(Status::default()),
        ));
        assert!(state.session.session_request.is_none());
        assert!(!state.operations.helper);
        assert!(!state.cancel_in_flight);
        assert!(matches!(
            state.act(Action::Connection(ConnectionAction::Primary)),
            Some(Job::Connection(ConnectionJob::Connect(_)))
        ));
        assert!(!state.cancelled_connect);
    }
}

#[test]
fn failed_cancellation_restores_a_completed_connect() {
    let mut state = state_for_auto_connect();
    let request = ConnectRequest::from_config(&state.config).unwrap();
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::Primary)),
        Some(Job::Connection(ConnectionJob::Connect(_)))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connecting,
            ..Status::default()
        }),
    ));
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::CancelConnection)),
        Some(Job::Connection(ConnectionJob::Disconnect))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request.clone())),
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Disconnect(Err(HelperCommandError::Client(
            ClientError::Closed,
        ))),
    ));
    assert_eq!(state.session.session_request, Some(request));
    assert!(!state.cancel_in_flight);
    assert!(!state.cancelled_connect);
    assert!(!state.operations.helper);
    assert!(state.operation_error.is_some());
}

#[test]
fn cancelling_an_automatic_reconnect_needs_no_connect_worker() {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Reconnecting,
            ..Status::default()
        }),
    ));
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::CancelConnection)),
        Some(Job::Connection(ConnectionJob::Disconnect))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Disconnect(Ok(())),
    ));
    assert!(!state.operations.helper);
}

#[test]
fn command_completion_clears_flags_and_maps_selection_errors() {
    let mut state = State::default();
    state.operations.helper = true;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Err(HelperCommandError::Request(
            ConnectRequestError::NodeNotFound,
        ))),
    ));
    assert!(!state.operations.helper);
    assert_eq!(
        state.operation_error.as_deref(),
        Some(tr!("select-server")).as_deref()
    );
    state.operations.selection = true;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectNode(Err(
            rosetun_core::SelectNodeError::NodeNotFound,
        )),
    ));
    assert!(!state.operations.selection);
    state.operations.rules = true;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectRuleSet(Ok(())),
    ));
    assert!(!state.operations.rules);
    assert!(state.operation_error.is_none());
    state.operations.kill_switch = true;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetKillSwitch(Err(StoreError::NoConfigDir)),
    ));
    assert!(!state.operations.kill_switch);
    assert!(state.operation_error.is_some());
}

#[test]
fn failed_connect_reported_by_status_has_no_second_error() {
    for code in [
        ErrorCode::EngineFailed,
        ErrorCode::NoNetwork,
        ErrorCode::RoutingFailed,
        ErrorCode::UnsupportedRules,
    ] {
        let mut state = State {
            status: Status {
                state: ConnectionState::Failed {
                    failure_kind: None,
                    reason: "boom".into(),
                },
                ..Status::default()
            },
            operation_error: Some("old error".into()),
            ..State::default()
        };
        state.operations.helper = true;
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Connect(Err(HelperCommandError::Client(
                ClientError::Helper(HelperError::new(code, "boom")),
            ))),
        ));
        assert!(!state.operations.helper);
        assert!(state.operation_error.is_none());
        assert!(matches!(state.status.state, ConnectionState::Failed { .. }));
    }
}

#[test]
fn busy_connect_and_failed_disconnect_still_show_errors() {
    let mut state = State::default();
    state.operations.helper = true;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Err(HelperCommandError::Client(
            ClientError::Helper(HelperError::new(ErrorCode::Busy, "retry")),
        ))),
    ));
    assert!(!state.operations.helper);
    assert_eq!(
        state.operation_error.as_deref(),
        Some("the service is busy with another operation: retry")
    );

    state.operations.helper = true;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Disconnect(Err(HelperCommandError::Client(
            ClientError::Helper(HelperError::new(ErrorCode::EngineFailed, "boom")),
        ))),
    ));
    assert!(!state.operations.helper);
    assert_eq!(
        state.operation_error.as_deref(),
        Some("the engine did not start; try again or save a report for support")
    );
}

#[test]
fn protected_disconnect_requires_explicit_confirmation() {
    let mut state = State {
        helper_available: true,
        status: Status {
            state: ConnectionState::FailedProtected {
                failure_kind: None,
                reason: "failed".into(),
            },
            ..Status::default()
        },
        ..State::default()
    };
    assert!(
        state
            .act(Action::Connection(ConnectionAction::ConfirmProtectionOff))
            .is_none()
    );
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::Primary)),
        Some(Job::Connection(ConnectionJob::Connect(_)))
    ));
    let request = ConnectRequest::from_config(&state_for_auto_connect().config).unwrap();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request)),
    ));
    state.act(Action::Connection(ConnectionAction::RequestProtectionOff));
    assert!(state.protection_confirmation);
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::ConfirmProtectionOff)),
        Some(Job::Connection(ConnectionJob::Disconnect))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Disconnect(Err(HelperCommandError::Client(
            ClientError::Closed,
        ))),
    ));
    assert!(state.protection_confirmation);
    assert!(!state.operations.helper);
    state.act(Action::Connection(ConnectionAction::KeepBlocked));
    assert!(!state.protection_confirmation);
}

fn state_with_lockdown(lockdown: bool) -> State {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            lockdown,
            ..Status::default()
        }),
    ));
    state
}

#[test]
#[cfg(windows)]
fn virtual_networks_require_a_live_lockdown_tunnel() {
    let mut state = state_with_lockdown(true);
    let enable = || Action::Connection(ConnectionAction::SetVirtualNetworks(true));
    assert!(state.act(enable()).is_none());
    state.status.state = ConnectionState::Connected;
    state.status.protection.connection_mode = Some(ConnectionMode::SystemProxy);
    assert!(state.act(enable()).is_none());
    state.status.protection.connection_mode = Some(ConnectionMode::Tun);
    assert!(matches!(
        state.act(enable()),
        Some(Job::Connection(ConnectionJob::SetVirtualNetworks(true)))
    ));
    assert!(state.act(enable()).is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::VirtualNetworks(Ok(LockdownChange::Declined)),
    ));
    assert_eq!(state.virtual_networks(), Some(false));
}

#[test]
#[cfg(windows)]
fn server_ports_follow_the_helper_and_require_a_connected_session() {
    let mut state = state_with_lockdown(true);
    let enable = || Action::Connection(ConnectionAction::SetServerPorts(vec![25565]));
    assert!(state.act(enable()).is_none());
    state.status.state = ConnectionState::Connected;
    assert!(
        matches!(state.act(enable()), Some(Job::Connection(ConnectionJob::SetServerPorts(ports))) if ports == [25565])
    );
    assert!(state.act(enable()).is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::ServerPorts(Ok(LockdownChange::Declined)),
    ));
    assert_eq!(state.server_ports(), Some([].as_slice()));
    state.status.server_ports = vec![25565];
    assert!(
        matches!(state.act(Action::Connection(ConnectionAction::SetServerPorts(vec![]))), Some(Job::Connection(ConnectionJob::SetServerPorts(ports))) if ports.is_empty())
    );
}

#[test]
fn lockdown_uses_service_lan_policy_and_can_be_lifted_without_settings() {
    let mut state = state_with_lockdown(true);
    state.config.settings.allow_lan = true;
    state.status.allow_lan = false;
    assert!(!state.lockdown_lan_open());
    state.config.settings.allow_lan = false;
    state.status.allow_lan = true;
    assert!(state.lockdown_lan_open());
    state.config_ready = false;
    assert!(state.can_change_lockdown());
    state.status.lockdown = false;
    assert!(!state.can_change_lockdown());
}

#[test]
fn lockdown_changes_only_after_confirmation() {
    let mut state = state_with_lockdown(false);
    assert!(
        state
            .act(Action::Connection(ConnectionAction::RequestLockdown(true)))
            .is_none()
    );
    assert_eq!(state.lockdown_confirmation, Some(true));
    assert!(!state.operations.lockdown);
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::ConfirmLockdown)),
        Some(Job::Connection(ConnectionJob::SetLockdown(true)))
    ));
    assert!(state.operations.lockdown);
    assert!(
        state
            .act(Action::Connection(ConnectionAction::ConfirmLockdown))
            .is_none()
    );
    assert!(
        state
            .act(Action::Connection(ConnectionAction::CancelLockdown))
            .is_none()
    );
    assert_eq!(state.lockdown_confirmation, Some(true));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetLockdown {
            enabled: true,
            result: Ok(LockdownChange::Done),
        },
    ));
    assert!(!state.operations.lockdown);
    assert!(state.lockdown_confirmation.is_none());
    assert!(state.lockdown_active());

    assert!(
        state
            .act(Action::Connection(ConnectionAction::RequestLockdown(false)))
            .is_none()
    );
    assert_eq!(state.lockdown_confirmation, Some(false));
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::ConfirmLockdown)),
        Some(Job::Connection(ConnectionJob::SetLockdown(false)))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetLockdown {
            enabled: false,
            result: Ok(LockdownChange::Done),
        },
    ));
    assert!(!state.lockdown_active());
}

#[test]
fn a_declined_administrator_prompt_closes_the_dialog_quietly() {
    let mut state = state_with_lockdown(false);
    state.act(Action::Connection(ConnectionAction::RequestLockdown(true)));
    state.act(Action::Connection(ConnectionAction::ConfirmLockdown));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetLockdown {
            enabled: true,
            result: Ok(LockdownChange::Declined),
        },
    ));
    assert!(!state.operations.lockdown);
    assert!(state.lockdown_confirmation.is_none());
    assert!(!state.lockdown_active());
    assert!(state.operation_error.is_none());
}

#[test]
fn a_failed_lockdown_command_names_the_way_out() {
    for error in [
        HelperCommandError::LockdownCommand(1),
        HelperCommandError::LockdownLaunch(std::io::Error::other("test")),
    ] {
        let message = errors::helper_command(crate::i18n::Language::English, &error);
        if cfg!(any(windows, target_os = "linux")) {
            assert!(message.contains("rosetun policy lockdown"), "{message}");
        } else {
            assert_eq!(message, "Lockdown is unavailable on this system.");
        }
    }
}

#[test]
fn cancelled_lockdown_sends_nothing() {
    let mut state = state_with_lockdown(false);
    state.act(Action::Connection(ConnectionAction::RequestLockdown(true)));
    assert!(
        state
            .act(Action::Connection(ConnectionAction::CancelLockdown))
            .is_none()
    );
    assert!(state.lockdown_confirmation.is_none());
    assert!(
        state
            .act(Action::Connection(ConnectionAction::ConfirmLockdown))
            .is_none()
    );
    assert!(!state.operations.lockdown);
}

#[test]
fn unsupported_lockdown_keeps_the_state_and_explains_unavailability() {
    for enabled in [false, true] {
        let mut state = state_with_lockdown(!enabled);
        state.act(Action::Connection(ConnectionAction::RequestLockdown(
            enabled,
        )));
        state.act(Action::Connection(ConnectionAction::ConfirmLockdown));
        let error = HelperCommandError::LockdownLaunch(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "test",
        ));
        for (language, expected) in [
            (
                crate::i18n::Language::English,
                "Lockdown is unavailable on this system.",
            ),
            (
                crate::i18n::Language::Russian,
                "Lockdown недоступен в этой системе.",
            ),
        ] {
            assert_eq!(errors::helper_command(language, &error), expected);
        }
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::SetLockdown {
                enabled,
                result: Err(error),
            },
        ));
        assert_eq!(state.status.lockdown, !enabled);
        assert!(!state.operations.lockdown);
        assert_eq!(state.lockdown_confirmation, Some(enabled));
        assert!(state.operation_error.is_some());
    }
}

#[test]
fn failed_lockdown_keeps_the_dialog_and_the_state() {
    let mut state = state_with_lockdown(false);
    state.act(Action::Connection(ConnectionAction::RequestLockdown(true)));
    state.act(Action::Connection(ConnectionAction::ConfirmLockdown));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetLockdown {
            enabled: true,
            result: Err(HelperCommandError::Client(ClientError::Helper(
                HelperError {
                    code: ErrorCode::RoutingFailed,
                    message: "test".into(),
                },
            ))),
        },
    ));
    assert!(!state.operations.lockdown);
    assert_eq!(state.lockdown_confirmation, Some(true));
    assert!(!state.lockdown_active());
    assert!(state.operation_error.is_some());
}

#[test]
fn lockdown_needs_the_service_and_no_running_operation() {
    let mut state = state_for_auto_connect();
    assert!(!state.can_change_lockdown());
    assert!(
        state
            .act(Action::Connection(ConnectionAction::RequestLockdown(true)))
            .is_none()
    );
    assert!(state.lockdown_confirmation.is_none());

    let mut state = state_with_lockdown(false);
    state.operations.helper = true;
    assert!(
        state
            .act(Action::Connection(ConnectionAction::RequestLockdown(true)))
            .is_none()
    );
    assert!(state.lockdown_confirmation.is_none());
    state.operations.helper = false;
    assert!(
        state
            .act(Action::Connection(ConnectionAction::RequestLockdown(false)))
            .is_none()
    );
    assert!(state.lockdown_confirmation.is_none());

    let mut state = state_with_lockdown(true);
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperUnavailable(ClientError::Closed),
    ));
    assert!(!state.lockdown_active());
    assert!(!state.can_change_lockdown());
}

#[test]
fn kill_switch_is_locked_while_lockdown_is_on() {
    let mut state = state_with_lockdown(true);
    assert!(
        state
            .act(Action::Connection(ConnectionAction::SetKillSwitch(false)))
            .is_none()
    );
    assert!(!state.operations.kill_switch);

    let mut state = state_with_lockdown(false);
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::SetKillSwitch(false))),
        Some(Job::Connection(ConnectionJob::SetKillSwitch(false)))
    ));
}

#[test]
fn local_network_change_updates_lockdown_only_while_it_is_on() {
    for lockdown in [true, false] {
        let mut state = state_with_lockdown(lockdown);
        assert!(matches!(
            state.act(Action::Settings(SettingsAction::SetAllowLan(true))),
            Some(Job::Settings(SettingsJob::Setting(
                SettingChange::AllowLan(true)
            )))
        ));
        state.reduce(WorkerEvent::Settings(
            crate::worker::SettingsEvent::Setting(SettingChange::AllowLan(true), Ok(())),
        ));
        if lockdown {
            assert!(matches!(
                state.take_lockdown_lan(),
                Some(Job::Connection(ConnectionJob::SetLockdown(true)))
            ));
            assert!(state.operations.lockdown);
        }
        assert!(state.take_lockdown_lan().is_none());
    }

    let mut state = state_with_lockdown(true);
    state.act(Action::Settings(SettingsAction::SetAllowLan(true)));
    state.reduce(WorkerEvent::Settings(
        crate::worker::SettingsEvent::Setting(
            SettingChange::AllowLan(true),
            Err(rosetun_core::SettingsError::Store(StoreError::NoConfigDir)),
        ),
    ));
    assert!(state.take_lockdown_lan().is_none());

    let mut state = state_with_lockdown(true);
    state.act(Action::Settings(SettingsAction::SetAllowLan(true)));
    state.operations.helper = true;
    state.reduce(WorkerEvent::Settings(
        crate::worker::SettingsEvent::Setting(SettingChange::AllowLan(true), Ok(())),
    ));
    assert!(state.take_lockdown_lan().is_none());
    state.operations.helper = false;
    assert!(matches!(
        state.take_lockdown_lan(),
        Some(Job::Connection(ConnectionJob::SetLockdown(true)))
    ));
}

#[test]
fn a_declined_prompt_for_a_local_network_change_says_lockdown_kept_it() {
    let mut state = state_with_lockdown(true);
    state.act(Action::Settings(SettingsAction::SetAllowLan(true)));
    state.reduce(WorkerEvent::Settings(
        crate::worker::SettingsEvent::Setting(SettingChange::AllowLan(true), Ok(())),
    ));
    assert!(matches!(
        state.take_lockdown_lan(),
        Some(Job::Connection(ConnectionJob::SetLockdown(true)))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetLockdown {
            enabled: true,
            result: Ok(LockdownChange::Declined),
        },
    ));
    assert!(state.lockdown_lan_kept);
    assert!(state.lockdown_active());

    state.act(Action::Settings(SettingsAction::SetAllowLan(false)));
    state.reduce(WorkerEvent::Settings(
        crate::worker::SettingsEvent::Setting(SettingChange::AllowLan(false), Ok(())),
    ));
    assert!(state.take_lockdown_lan().is_some());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetLockdown {
            enabled: true,
            result: Ok(LockdownChange::Done),
        },
    ));
    assert!(!state.lockdown_lan_kept);
}

#[test]
fn declining_the_prompt_to_turn_lockdown_off_is_no_lan_notice() {
    let mut state = state_with_lockdown(true);
    state.act(Action::Connection(ConnectionAction::RequestLockdown(false)));
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::ConfirmLockdown)),
        Some(Job::Connection(ConnectionJob::SetLockdown(false)))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetLockdown {
            enabled: false,
            result: Ok(LockdownChange::Declined),
        },
    ));
    assert!(!state.lockdown_lan_kept);
    assert!(state.lockdown_active());
}

#[test]
fn failure_details_are_scrubbed_and_fold_on_a_new_state() {
    let mut state = State {
        helper_available: true,
        ..State::default()
    };
    assert!(state.failure_details().is_none());
    state.act(Action::Connection(ConnectionAction::ToggleFailureDetails));
    assert!(!state.failure_details_open);
    for failure_kind in [None, Some(FailureKind::ServerUnreachable)] {
        for failed in [
            ConnectionState::Failed {
                reason: "dial tcp 203.0.113.5:443: i/o timeout".into(),
                failure_kind,
            },
            ConnectionState::FailedProtected {
                reason: "dial tcp 203.0.113.5:443: i/o timeout".into(),
                failure_kind,
            },
        ] {
            state.reduce(WorkerEvent::Connection(
                crate::worker::ConnectionEvent::Status(Status {
                    state: failed,
                    ..Status::default()
                }),
            ));
            let details = state.failure_details().unwrap();
            assert!(details.contains("i/o timeout"), "{details}");
            assert!(!details.contains("203.0.113"), "{details}");
            assert!(!state.failure_details_open);
            state.act(Action::Connection(ConnectionAction::ToggleFailureDetails));
            assert!(state.failure_details_open);
            state.reduce(WorkerEvent::Connection(
                crate::worker::ConnectionEvent::Status(Status {
                    state: ConnectionState::Connecting,
                    ..Status::default()
                }),
            ));
            assert!(!state.failure_details_open);
        }
    }
}

fn checking_engine(xray: bool, since: u64) -> State {
    let mut state = State {
        helper_available: true,
        ..State::default()
    };
    state.status = Status {
        state: ConnectionState::Connecting,
        connect_stage: Some(rosetun_config::ConnectStage::CheckingEngine),
        stage_since_unix: Some(since),
        xray,
        ..Status::default()
    };
    state
}

#[test]
fn the_engine_check_reports_preparing_the_tunnel_and_tray_label() {
    use rosetun_config::ConnectStage;
    let line = checking_engine(false, 100).stage_line(103).unwrap();
    assert_eq!(
        line.text,
        crate::i18n::connection_stage(ConnectStage::CheckingEngine, 3)
    );
    let line = checking_engine(true, 100).stage_line(100).unwrap();
    assert!(line.text.contains(&tr!("stage-checking-engine")));

    assert_eq!(
        checking_engine(true, 100).tray_stage_label(),
        Some(tr!("stage-checking-engine"))
    );
    let mut starting = checking_engine(false, 100);
    starting.status.connect_stage = Some(ConnectStage::StartingEngine);
    assert_eq!(starting.tray_stage_label(), None);
    assert!(starting.stage_line(130).unwrap().hint.is_none());
}

#[test]
fn the_engine_check_hint_appears_after_ten_seconds_and_not_before() {
    let state = checking_engine(false, 100);
    assert_eq!(state.stage_line(100).unwrap().hint, None);
    assert_eq!(state.stage_line(110).unwrap().hint, None);
    assert_eq!(
        state.stage_line(111).unwrap().hint,
        Some(tr!("stage-checking-engine-hint"))
    );

    let mut connected = checking_engine(false, 100);
    connected.status.state = ConnectionState::Connected;
    assert_eq!(connected.stage_line(200), None);
    assert_eq!(connected.tray_stage_label(), None);
}

fn held(state: ConnectionState) -> Status {
    Status {
        state,
        upgrade_hold: true,
        ..Status::default()
    }
}

#[test]
fn the_upgrade_hold_banner_shows_only_while_held_without_a_connection() {
    let mut state = state_for_auto_connect();
    for shown in [
        ConnectionState::Disconnected,
        ConnectionState::Failed {
            reason: "test".into(),
            failure_kind: None,
        },
        ConnectionState::FailedProtected {
            reason: "test".into(),
            failure_kind: None,
        },
    ] {
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(held(shown)),
        ));
        assert!(state.upgrade_hold_shown());
    }
    for hidden in [
        ConnectionState::Connecting,
        ConnectionState::Connected,
        ConnectionState::Reconnecting,
    ] {
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(held(hidden)),
        ));
        assert!(!state.upgrade_hold_shown());
    }
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status::default()),
    ));
    assert!(!state.upgrade_hold_shown());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(held(ConnectionState::Disconnected)),
    ));
    state.helper_available = false;
    assert!(!state.upgrade_hold_shown());
}

#[test]
fn the_upgrade_hold_banner_connects_or_opens_the_network() {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(held(ConnectionState::Disconnected)),
    ));
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::Primary)),
        Some(Job::Connection(ConnectionJob::Connect(_)))
    ));

    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(held(ConnectionState::Disconnected)),
    ));
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::OpenNetwork)),
        Some(Job::Connection(ConnectionJob::OpenNetwork))
    ));
    assert!(state.operations.helper);
    assert!(
        state
            .act(Action::Connection(ConnectionAction::OpenNetwork))
            .is_none(),
        "one at a time"
    );
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::OpenNetwork(Ok(())),
    ));
    assert!(!state.operations.helper);
    assert!(!state.upgrade_hold_shown());
    assert!(
        state
            .act(Action::Connection(ConnectionAction::OpenNetwork))
            .is_none(),
        "nothing left to open"
    );
}

#[test]
fn a_failure_to_open_the_network_keeps_the_banner_and_says_why() {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(held(ConnectionState::Disconnected)),
    ));
    state.act(Action::Connection(ConnectionAction::OpenNetwork));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::OpenNetwork(Err(HelperCommandError::Client(
            ClientError::Helper(HelperError::new(ErrorCode::AccessDenied, "")),
        ))),
    ));
    assert!(!state.operations.helper);
    assert!(state.upgrade_hold_shown());
    assert!(state.operation_error.is_some());
}

#[test]
fn reconnect_runs_once_and_only_while_connected() {
    let mut state = connected_state_for_apply();
    assert!(state.can_reconnect());
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::Reconnect)),
        Some(Job::Connection(ConnectionJob::Reconnect(_)))
    ));
    assert!(state.operations.helper);
    assert!(!state.can_reconnect());
    assert!(
        state
            .act(Action::Connection(ConnectionAction::Reconnect))
            .is_none()
    );

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Reconnect(Ok(None)),
    ));
    assert!(!state.operations.helper);
    assert!(state.can_reconnect());

    for connection in [
        ConnectionState::Reconnecting,
        ConnectionState::Connecting,
        ConnectionState::Disconnected,
    ] {
        state.status.state = connection;
        assert!(
            state
                .act(Action::Connection(ConnectionAction::Reconnect))
                .is_none()
        );
        assert!(!state.operations.helper);
    }

    state.status.state = ConnectionState::Connected;
    state.helper_available = false;
    assert!(
        state
            .act(Action::Connection(ConnectionAction::Reconnect))
            .is_none()
    );
}

#[test]
fn a_refused_reconnect_shows_why_and_a_failed_engine_leaves_it_to_the_status() {
    let refused = |code, message: &str| {
        HelperCommandError::Client(ClientError::Helper(HelperError::new(code, message)))
    };
    let mut state = connected_state_for_apply();
    assert!(
        state
            .act(Action::Connection(ConnectionAction::Reconnect))
            .is_some()
    );
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Reconnect(Err(refused(ErrorCode::AccessDenied, "denied"))),
    ));
    assert!(!state.operations.helper);
    assert!(state.operation_error.is_some());

    assert!(
        state
            .act(Action::Connection(ConnectionAction::Reconnect))
            .is_some()
    );
    assert!(state.operation_error.is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Reconnect(Err(refused(ErrorCode::EngineFailed, "stopped"))),
    ));
    assert!(!state.operations.helper);
    assert!(state.operation_error.is_none());
}

fn connected_with_the_mode(mode: DelayMode) -> State {
    let mut state = state_for_auto_connect();
    state.config.interface.delay_mode = mode;
    state.tunnel_delay_mode = mode;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            since_unix: Some(1_000),
            ..Status::default()
        }),
    ));
    state
}

fn config_with_the_mode(state: &State, mode: DelayMode, generation: u64) -> WorkerEvent {
    let mut config = state.config.clone();
    config.interface.delay_mode = mode;
    WorkerEvent::Config { generation, config }
}

#[test]
fn choosing_a_delay_mode_saves_it_and_the_same_mode_does_nothing() {
    let mut state = State {
        config_ready: true,
        ..State::default()
    };
    assert!(
        state
            .act(Action::Settings(SettingsAction::SetDelayMode(
                DelayMode::Repeated
            )))
            .is_none()
    );
    assert!(matches!(
        state.act(Action::Settings(SettingsAction::SetDelayMode(
            DelayMode::Full
        ))),
        Some(Job::Settings(SettingsJob::Setting(
            SettingChange::DelayMode(DelayMode::Full)
        )))
    ));
}

#[test]
fn a_new_delay_mode_starts_a_new_check_at_once_and_drops_the_old_number() {
    let mut state = connected_with_the_mode(DelayMode::Repeated);
    assert!(matches!(
        state.take_tunnel_delay(1_003),
        Some(Job::Connection(ConnectionJob::TunnelDelay(
            DelayMode::Repeated
        )))
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::TunnelDelay(
            DelayMode::Repeated,
            Ok(main_delay(ProbeOutcome::Works { millis: 40 })),
        ),
    ));
    assert!(state.tunnel_delay.proxy().is_some());

    let event = config_with_the_mode(&state, DelayMode::Full, 1);
    state.reduce(event);
    // The old number is gone in the same step the caption changes.
    assert_eq!(state.tunnel_delay, TunnelDelay::Idle);
    assert!(matches!(
        state.take_tunnel_delay(1_004),
        Some(Job::Connection(ConnectionJob::TunnelDelay(DelayMode::Full)))
    ));
    assert_eq!(state.tunnel_delay, TunnelDelay::Measuring);
}

#[test]
fn an_answer_to_the_mode_before_the_change_is_ignored() {
    let mut state = connected_with_the_mode(DelayMode::Repeated);
    assert!(state.take_tunnel_delay(1_003).is_some());
    let event = config_with_the_mode(&state, DelayMode::Full, 1);
    state.reduce(event);
    assert!(matches!(
        state.take_tunnel_delay(1_004),
        Some(Job::Connection(ConnectionJob::TunnelDelay(DelayMode::Full)))
    ));

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::TunnelDelay(
            DelayMode::Repeated,
            Ok(main_delay(ProbeOutcome::Works { millis: 40 })),
        ),
    ));
    assert_eq!(state.tunnel_delay, TunnelDelay::Measuring);
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::TunnelDelay(
            DelayMode::Full,
            Ok(main_delay(ProbeOutcome::Works { millis: 260 })),
        ),
    ));
    assert_eq!(
        state.tunnel_delay,
        TunnelDelay::Done(main_delay(ProbeOutcome::Works { millis: 260 }))
    );
}

#[test]
fn a_manual_check_asks_in_the_saved_mode() {
    let mut state = connected_with_the_mode(DelayMode::Full);
    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::MeasureDelay)),
        Some(Job::Connection(ConnectionJob::TunnelDelay(DelayMode::Full)))
    ));
}

fn state_offline_after_restart(lockdown: bool) -> State {
    let mut state = state_with_lockdown(lockdown);
    state.config.interface.connect_on_start = false;
    state.reduce(WorkerEvent::Settings(
        crate::worker::SettingsEvent::AutostartLoaded(Ok(rosetun_shell::AutostartState::Off)),
    ));
    state
}

fn confirm_lockdown(state: &mut State, result: LockdownChange) {
    state.act(Action::Connection(ConnectionAction::ConfirmLockdown));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetLockdown {
            enabled: true,
            result: Ok(result),
        },
    ));
}

#[test]
fn lockdown_sets_up_startup_once_it_is_on() {
    let mut state = state_offline_after_restart(false);
    assert!(!state.startup_offered());
    state.act(Action::Connection(ConnectionAction::RequestLockdown(true)));
    assert!(state.startup_offered() && state.startup.wanted);
    state.act(Action::Connection(ConnectionAction::ConfirmLockdown));
    assert!(state.take_queued_setting().is_none(), "Lockdown is not on");
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SetLockdown {
            enabled: true,
            result: Ok(LockdownChange::Done),
        },
    ));
    assert!(matches!(
        state.take_queued_setting(),
        Some(Job::Settings(SettingsJob::Setting(
            SettingChange::ConnectOnStart(true)
        )))
    ));
    state.config.interface.connect_on_start = true;
    state.reduce(WorkerEvent::Settings(
        crate::worker::SettingsEvent::Setting(SettingChange::ConnectOnStart(true), Ok(())),
    ));
    assert!(matches!(
        state.take_queued_setting(),
        Some(Job::Settings(SettingsJob::SetAutostart(true)))
    ));
    state.reduce(WorkerEvent::Settings(
        crate::worker::SettingsEvent::SetAutostart(Ok(rosetun_shell::AutostartState::On)),
    ));
    assert!(state.take_queued_setting().is_none());
    assert!(!state.startup_reminder_shown());
}

#[test]
fn a_declined_lockdown_leaves_startup_alone() {
    let mut state = state_offline_after_restart(false);
    state.act(Action::Connection(ConnectionAction::RequestLockdown(true)));
    confirm_lockdown(&mut state, LockdownChange::Declined);
    assert!(state.take_queued_setting().is_none());
    assert!(!state.config.interface.startup_reminder_hidden);
}

#[test]
fn an_unchecked_box_also_hides_the_reminder() {
    let mut state = state_offline_after_restart(false);
    state.act(Action::Connection(ConnectionAction::RequestLockdown(true)));
    state.act(Action::Settings(SettingsAction::WantConnectAtSignIn(false)));
    confirm_lockdown(&mut state, LockdownChange::Done);
    assert!(
        !state.startup_reminder_shown(),
        "the answer is not saved yet"
    );
    assert!(matches!(
        state.take_queued_setting(),
        Some(Job::Settings(SettingsJob::Setting(
            SettingChange::StartupReminderHidden(true)
        )))
    ));
    assert!(!state.startup_reminder_shown(), "the answer is being saved");
    state.config.interface.startup_reminder_hidden = true;
    state.reduce(WorkerEvent::Settings(
        crate::worker::SettingsEvent::Setting(SettingChange::StartupReminderHidden(true), Ok(())),
    ));
    assert!(state.take_queued_setting().is_none());
    assert!(state.lockdown_active() && !state.startup_reminder_shown());

    state.act(Action::Connection(ConnectionAction::RequestLockdown(false)));
    state.act(Action::Connection(ConnectionAction::CancelLockdown));
    assert!(state.operations.settings.is_none());
}

#[test]
fn only_its_own_answer_hides_the_reminder_while_it_is_saved() {
    let mut state = state_offline_after_restart(true);
    assert!(
        state
            .act(Action::Settings(SettingsAction::SetAutoReconnect(
                !state.config.settings.auto_reconnect
            )))
            .is_some()
    );
    assert!(state.startup_reminder_shown(), "another setting is saved");
    state.operations.settings = None;
    assert!(state.take_queued_setting().is_none());

    assert!(
        state
            .act(Action::Settings(SettingsAction::HideStartupReminder))
            .is_some()
    );
    assert!(!state.startup_reminder_shown(), "the answer is being saved");
    state.reduce(WorkerEvent::Settings(
        crate::worker::SettingsEvent::Setting(
            SettingChange::StartupReminderHidden(true),
            Err(rosetun_core::SettingsError::Store(StoreError::NoConfigDir)),
        ),
    ));
    assert!(state.take_queued_setting().is_none());
    assert!(state.startup_reminder_shown(), "the answer was not saved");
}

#[test]
fn the_reminder_needs_lockdown_and_a_known_missing_startup() {
    use rosetun_shell::AutostartState;

    assert!(!state_offline_after_restart(false).startup_reminder_shown());
    let mut state = state_offline_after_restart(true);
    assert!(state.startup_reminder_shown());
    for (autostart, connect, shown) in [
        (Some(AutostartState::On), false, true),
        (Some(AutostartState::Off), true, true),
        (Some(AutostartState::On), true, false),
        (Some(AutostartState::OtherCopy), true, false),
        (None, false, false),
    ] {
        state.settings.screen.autostart = autostart;
        state.config.interface.connect_on_start = connect;
        assert_eq!(
            state.startup_reminder_shown(),
            shown,
            "{autostart:?}, {connect}"
        );
    }
    // Only what is missing is changed.
    state.settings.screen.autostart = Some(AutostartState::Off);
    state.config.interface.connect_on_start = true;
    assert!(matches!(
        state.act(Action::Settings(SettingsAction::ConnectAtSignIn)),
        Some(Job::Settings(SettingsJob::SetAutostart(true)))
    ));
}
