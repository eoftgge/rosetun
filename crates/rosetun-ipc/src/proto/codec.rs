use std::io::{BufRead, Read, Write};

use crate::Frame;

pub const MAX_FRAME_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to decode frame: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("frame is longer than {MAX_FRAME_BYTES} bytes")]
    TooLarge,
}

pub fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> Result<(), CodecError> {
    let mut line = serde_json::to_vec(frame)?;
    line.push(b'\n');
    writer.write_all(&line)?;
    writer.flush()?;
    Ok(())
}

pub fn read_frame<R: BufRead>(reader: &mut R) -> Result<Option<Frame>, CodecError> {
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.by_ref().take(MAX_FRAME_BYTES).read_line(&mut line)?;
        if read == 0 {
            return Ok(None);
        }
        if read as u64 == MAX_FRAME_BYTES && !line.ends_with('\n') {
            return Err(CodecError::TooLarge);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        return Ok(Some(serde_json::from_str(trimmed)?));
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use rosetun_config::{
        ConnectionState, DelayMode, DomainMatch, ExitId, Node, NodeId, Outbound, Rule, RuleId,
        RuleMatcher, RuleSet, RuleSetId, RuleTarget, Selection, Settings, StreamSettings,
        SubscriptionId, TrojanParams,
    };

    use super::*;
    use crate::{
        ConnectRequest, Event, ExitDelay, ExitOutcome, ProbeOutcome, ProbeRequest, ProbeResult,
        Request, Response, SessionExit, TunnelDelays,
    };

    fn roundtrip(frame: &Frame) -> Frame {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, frame).expect("frame written");
        let mut reader = BufReader::new(buffer.as_slice());
        read_frame(&mut reader)
            .expect("the frame is read")
            .expect("the frame is not empty")
    }

    #[test]
    fn request_survives_roundtrip() {
        let frame = Frame::Request {
            id: 7,
            body: Request::Status,
        };
        assert_eq!(roundtrip(&frame), frame);
    }

    #[test]
    fn a_one_mebibyte_list_chunk_fits_in_one_frame() {
        let frame = Frame::Request {
            id: 1,
            body: Request::PutListChunk {
                sha256: "a".repeat(64),
                format: crate::ListFormat::Source,
                total_size: crate::MAX_LIST_PAYLOAD_BYTES,
                offset: 0,
                data: "A".repeat(4 * crate::MAX_LIST_CHUNK_BYTES.div_ceil(3)),
            },
        };
        assert!((serde_json::to_vec(&frame).unwrap().len() as u64) < MAX_FRAME_BYTES);
        assert_eq!(roundtrip(&frame), frame);
    }

    #[test]
    fn apply_request_survives_roundtrip() {
        let frame = Frame::Request {
            id: 8,
            body: Request::Apply(Box::new(ConnectRequest {
                selection: Selection {
                    subscription: SubscriptionId::new("subscription"),
                    node: NodeId::new("node"),
                },
                node: Node {
                    id: NodeId::new("node"),
                    name: "Test node".to_owned(),
                    server: "example.com".to_owned(),
                    port: 443,
                    outbound: Outbound::Trojan(TrojanParams {
                        password: "test-password".to_owned(),
                    }),
                    stream: StreamSettings::default(),
                    raw: None,
                },
                rule_set: RuleSet::new(RuleSetId::new("rules"), "Rules", RuleTarget::Proxy),
                extra_nodes: Vec::new(),
                primary_via: None,
                temporary_rules: vec![Rule {
                    id: RuleId::new("temporary"),
                    enabled: true,
                    matcher: RuleMatcher::Domain(DomainMatch::Exact("example.com".into())),
                    target: RuleTarget::Direct,
                    exit: None,
                    priority: rosetun_config::FlowPriority::High,
                }],
                lists: Vec::new(),
                settings: Settings::default(),
                rule_groups: Vec::new(),
            })),
        };
        assert_eq!(roundtrip(&frame), frame);
    }

    #[test]
    fn temporary_rules_frames_survive_roundtrip() {
        let request = Frame::Request {
            id: 11,
            body: Request::TemporaryRules,
        };
        assert_eq!(roundtrip(&request), request);
        let response = Frame::Response {
            id: 11,
            body: Response::TemporaryRules(vec![Rule {
                id: RuleId::new("temporary"),
                enabled: true,
                matcher: RuleMatcher::IpCidr("192.0.2.0/24".into()),
                target: RuleTarget::Block,
                exit: None,
                priority: rosetun_config::FlowPriority::Normal,
            }]),
        };
        assert_eq!(roundtrip(&response), response);
    }

    #[test]
    fn old_connect_request_json_defaults_to_no_temporary_rules() {
        let old = serde_json::json!({
            "selection": { "subscription": "subscription", "node": "node" },
            "node": {
                "id": "node", "name": "Test node", "server": "example.com", "port": 443,
                "outbound": { "trojan": { "password": "test-password" } },
                "stream": { "transport": "tcp", "tls": "plain" }
            },
            "rule_set": { "id": "rules", "name": "Rules", "rules": [], "default_target": "proxy" },
            "settings": serde_json::to_value(Settings::default()).unwrap()
        });
        let request: ConnectRequest = serde_json::from_value(old.clone()).unwrap();
        assert!(request.temporary_rules.is_empty());
        assert!(
            serde_json::to_value(&request)
                .unwrap()
                .get("temporary_rules")
                .is_none()
        );
    }

    #[test]
    fn a_delay_request_names_its_mode_and_an_unknown_mode_is_refused() {
        for (mode, name) in [(DelayMode::Full, "full"), (DelayMode::Repeated, "repeated")] {
            assert_eq!(
                serde_json::to_string(&Request::TunnelDelay { mode, url: None }).unwrap(),
                format!(r#"{{"tunnel_delay":{{"mode":"{name}"}}}}"#)
            );
        }
        for refused in [
            r#"{"tunnel_delay":{"mode":"instant"}}"#,
            r#"{"tunnel_delay":{"mode":null}}"#,
            r#"{"tunnel_delay":{}}"#,
            r#""tunnel_delay""#,
        ] {
            assert!(
                serde_json::from_str::<Request>(refused).is_err(),
                "{refused} must be refused"
            );
        }
    }

    #[test]
    fn probe_requests_and_responses_survive_roundtrip() {
        let request = Frame::Request {
            id: 9,
            body: Request::ProbeNodes(Box::new(ProbeRequest {
                nodes: vec![Node {
                    id: NodeId::new("secret-node-uuid"),
                    name: "Test node".to_owned(),
                    server: "example.com".to_owned(),
                    port: 443,
                    outbound: Outbound::Trojan(TrojanParams {
                        password: "test-password".to_owned(),
                    }),
                    stream: StreamSettings::default(),
                    raw: None,
                }],
                via: None,
                settings: Settings::default(),
                url: None,
            })),
        };
        assert_eq!(roundtrip(&request), request);
        for mode in DelayMode::ALL {
            let delay_request = Frame::Request {
                id: 10,
                body: Request::TunnelDelay { mode, url: None },
            };
            assert_eq!(roundtrip(&delay_request), delay_request);
        }

        let results = Frame::Response {
            id: 9,
            body: Response::Probe(vec![ProbeResult {
                node: NodeId::new("secret-node-uuid"),
                outcome: ProbeOutcome::Works { millis: 42 },
            }]),
        };
        assert_eq!(roundtrip(&results), results);
        let delay = Frame::Response {
            id: 10,
            body: Response::Delay(TunnelDelays {
                proxy: ProbeOutcome::Fails,
                exits: Vec::new(),
            }),
        };
        assert_eq!(roundtrip(&delay), delay);
    }

    #[test]
    fn exit_delays_and_session_exits_survive_roundtrip() {
        let delay = Frame::Response {
            id: 12,
            body: Response::Delay(TunnelDelays {
                proxy: ProbeOutcome::Works { millis: 40 },
                exits: vec![
                    ExitDelay {
                        exit: ExitId::new("exit-a"),
                        outcome: ExitOutcome::Probed(ProbeOutcome::Works { millis: 90 }),
                    },
                    ExitDelay {
                        exit: ExitId::new("exit-b"),
                        outcome: ExitOutcome::Probed(ProbeOutcome::Fails),
                    },
                    ExitDelay {
                        exit: ExitId::new("exit-c"),
                        outcome: ExitOutcome::NoAddress,
                    },
                ],
            }),
        };
        assert_eq!(roundtrip(&delay), delay);

        let request = Frame::Request {
            id: 13,
            body: Request::SessionExits,
        };
        assert_eq!(roundtrip(&request), request);
        let response = Frame::Response {
            id: 13,
            body: Response::SessionExits(vec![SessionExit {
                exit: ExitId::new("exit-a"),
                selection: Selection {
                    subscription: SubscriptionId::new("subscription"),
                    node: NodeId::new("node"),
                },
            }]),
        };
        assert_eq!(roundtrip(&response), response);
    }

    #[test]
    fn main_delay_without_exits_omits_the_field() {
        let json = serde_json::to_value(TunnelDelays {
            proxy: ProbeOutcome::Works { millis: 7 },
            exits: Vec::new(),
        })
        .unwrap();
        assert!(json.get("exits").is_none());
    }

    #[test]
    fn event_survives_roundtrip() {
        let frame = Frame::Event(Event::State(ConnectionState::Failed {
            failure_kind: None,
            reason: "handshake timeout".to_owned(),
        }));
        assert_eq!(roundtrip(&frame), frame);
    }

    #[test]
    fn stream_carries_several_frames() {
        let first = Frame::Request {
            id: 1,
            body: Request::Status,
        };
        let second = Frame::Request {
            id: 2,
            body: Request::Disconnect,
        };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &first).unwrap();
        write_frame(&mut buffer, &second).unwrap();

        let mut reader = BufReader::new(buffer.as_slice());
        assert_eq!(read_frame(&mut reader).unwrap(), Some(first));
        assert_eq!(read_frame(&mut reader).unwrap(), Some(second));
        assert_eq!(read_frame(&mut reader).unwrap(), None);
    }

    #[test]
    fn blank_lines_are_skipped() {
        let mut buffer = b"\n\n".to_vec();
        write_frame(
            &mut buffer,
            &Frame::Request {
                id: 3,
                body: Request::Status,
            },
        )
        .unwrap();
        let mut reader = BufReader::new(buffer.as_slice());
        assert!(matches!(
            read_frame(&mut reader).unwrap(),
            Some(Frame::Request { id: 3, .. })
        ));
    }
}
