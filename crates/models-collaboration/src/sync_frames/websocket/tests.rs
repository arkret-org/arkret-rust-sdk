#[test]
fn shared_controls_use_the_opened_channel_schema() {
    let ingress = WebSocketFrameIngress::new(262_144, None);
    for kind in ["checkpoint", "catchup_complete"] {
        let bytes=serde_json::to_vec(&serde_json::json!({"kind":"control","channel_key":"events","payload":{"kind":kind,"cursor":"ak:cursor:b3BhcXVlLXJlc3VtZQ"}})).unwrap();
        let frame = ingress
            .decode_server_frame_for_channels(&bytes, |_| {
                Some(WebSocketOperationId::CommittedEventStreamSubscribe)
            })
            .unwrap();
        assert!(matches!(
            frame,
            WebSocketServerFrame::ChannelControl {
                payload: WebSocketChannelControlPayload::Events(_),
                ..
            }
        ));
        assert!(
            ingress
                .decode_server_frame_for_channels(&bytes, |_| Some(
                    WebSocketOperationId::SignalStreamSubscribe
                ))
                .is_err()
        );
    }
    for &operation in WebSocketOperationId::ALL {
        let frame = ingress
            .decode_server_frame_for_channels(
                br#"{"kind":"control","channel_key":"known","payload":{"kind":"unauthorized"}}"#,
                |_| Some(operation),
            )
            .unwrap();
        match (operation, frame) {
            (
                WebSocketOperationId::AccountStreamSubscribe,
                WebSocketServerFrame::ChannelControl {
                    payload: WebSocketChannelControlPayload::Account(_),
                    ..
                },
            )
            | (
                WebSocketOperationId::CommittedEventStreamSubscribe,
                WebSocketServerFrame::ChannelControl {
                    payload: WebSocketChannelControlPayload::Events(_),
                    ..
                },
            )
            | (
                WebSocketOperationId::SignalStreamSubscribe,
                WebSocketServerFrame::ChannelControl {
                    payload: WebSocketChannelControlPayload::Signal(_),
                    ..
                },
            ) => {}
            _ => panic!("control was assigned by union order"),
        }
    }
    assert!(ingress.decode_server_frame_for_channels(br#"{"kind":"control","channel_key":"known","payload":{"kind":"checkpoint","cursor":"opaque-resume","cursor":"duplicate"}}"#, |_|Some(WebSocketOperationId::CommittedEventStreamSubscribe)).is_err());
}

#[test]
fn server_ingress_checks_selectors_before_parameters() {
    let ingress = WebSocketFrameIngress::new(262_144, None);
    use WebSocketChannelErrorCode::*;
    for (fields, code) in [
        (
            json!({"parameters":{"invalid":true}}),
            OperationSelectorRequired,
        ),
        (json!({"operation":"events"}), UnsupportedOperationVersion),
        (
            json!({"operation":"ak.self.signal.command.send.v1","parameters":{"invalid":true}}),
            UnsupportedOperationVersion,
        ),
        (
            json!({"operation":"ak.self.signal.stream.subscribe.v1"}),
            ParamInvalid,
        ),
        (
            json!({"operation":"ak.self.signal.stream.subscribe.v1","parameters":{"after":"x"}}),
            ParamInvalid,
        ),
        (
            json!({"operation":"ak.self.account.stream.subscribe.v1","parameters":{"after":null}}),
            ParamInvalid,
        ),
        (
            json!({"operation":"ak.self.account.stream.subscribe.v1","parameters":{"after":"x"}}),
            CursorInvalid,
        ),
    ] {
        let mut frame = json!({"kind":"open","channel_key":"events-1"});
        frame
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let WebSocketClientIngress::Open(open) = ingress
            .decode_server_ingress(&serde_json::to_vec(&frame).unwrap())
            .unwrap()
        else {
            panic!("expected open envelope");
        };
        assert_eq!(open.channel_key, "events-1");
        assert_eq!(open.into_parameters().unwrap_err(), code);
    }
    for frame in [
        json!({"kind":"open","channel_key":"events-1","operation":"events bad","parameters":{}}),
        json!({"kind":"open","channel_key":"events-1","unknown":true}),
        json!({"kind":"open","channel_key":"events-1","parameters":null}),
        json!({"kind":"open","channel_key":"events-1","operation":"x".repeat(129)}),
        json!({"kind":"open","channel_key":"events-1","operation":123}),
    ] {
        assert_eq!(
            ingress
                .decode_server_ingress(&serde_json::to_vec(&frame).unwrap())
                .unwrap_err()
                .close_code,
            Some(WebSocketCloseCode::ProtocolError)
        );
    }
    let WebSocketClientIngress::Open(open) = ingress.decode_server_ingress(br#"{"kind":"open","channel_key":"signal-1","operation":"ak.self.signal.stream.subscribe.v1","parameters":{}}"#).unwrap() else {panic!("expected open envelope")};
    assert!(matches!(
        open.into_parameters(),
        Ok(WebSocketOpenParameters::Signal(_))
    ));
    assert_eq!(
        ingress
            .decode_server_ingress(br#"{"kind":"open","channel_key":"a","channel_key":"b"}"#)
            .unwrap_err()
            .close_code,
        Some(WebSocketCloseCode::ProtocolError)
    );
    assert_eq!(
        WebSocketFrameIngress::new(1024, None)
            .decode_server_ingress(&vec![b' '; 1025])
            .unwrap_err()
            .close_code,
        Some(WebSocketCloseCode::MessageTooBig)
    );
}

use serde_json::json;

use super::*;

fn limits() -> WebSocketConnectionLimits {
    WebSocketConnectionLimits {
        max_frame_bytes: 65_536,
        max_channel_count: 2,
        max_connection_pending_bytes: 1_048_576,
        max_channel_pending_bytes: 262_144,
        max_connection_pending_frame_count: 256,
        max_channel_pending_frame_count: 64,
        heartbeat_interval_ms: 30_000,
    }
}

fn instant() -> Timestamp {
    Timestamp::from_utc_calendar(2026, 9, 16, 12, 0, 0).unwrap()
}

fn connection_nonce() -> String {
    "conn-00000000000000000001".to_owned()
}

fn nonce() -> String {
    "nonce-0000000000000000001".to_owned()
}

fn challenge() -> WebSocketServerFrame {
    WebSocketServerFrame::Challenge {
        connection_nonce: connection_nonce(),
        nonce: nonce(),
        expires_at: instant(),
    }
}

fn welcome() -> WebSocketServerFrame {
    WebSocketServerFrame::Welcome {
        limits: limits(),
        authentication_expires_at: instant(),
    }
}

fn events_open(channel: &str) -> WebSocketClientFrame {
    WebSocketClientFrame::Open {
        channel_key: channel.to_owned(),
        operation: WebSocketOperationId::CommittedEventStreamSubscribe,
        parameters: WebSocketOpenParameters::Events(WebSocketEventsOpenParameters {
            stream_refs: Some(vec![StreamRef::Realm {
                realm_id: arkret_wire::RealmId::new(
                    "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs",
                )
                .unwrap(),
            }]),
            actor_ids: None,
            after: None,
            catchup: None,
            include_authority_signatures: None,
        }),
    }
}

fn ready() -> WebSocketConnectionState {
    let mut state = WebSocketConnectionState::new();
    state.observe_server(&challenge()).unwrap();
    state.observe_server(&welcome()).unwrap();
    state
}

#[test]
fn welcome_before_challenge_is_refused() {
    let mut state = WebSocketConnectionState::new();
    assert!(state.observe_server(&welcome()).is_err());
}

#[test]
fn challenge_then_welcome_reaches_ready_and_records_limits() {
    let state = ready();
    assert_eq!(state.phase(), WebSocketConnectionPhase::Ready);
    assert_eq!(state.limits(), Some(&limits()));
    assert_eq!(state.connection_nonce(), Some(connection_nonce().as_str()));
}

#[test]
fn channels_cannot_be_opened_before_ready() {
    let mut state = WebSocketConnectionState::new();
    state.observe_server(&challenge()).unwrap();
    assert!(state.observe_client(&events_open("c1")).is_err());
}

#[test]
fn max_channels_is_enforced_locally() {
    let mut state = ready();
    state.observe_client(&events_open("c1")).unwrap();
    state.observe_client(&events_open("c2")).unwrap();
    assert!(
        state
            .observe_client(&events_open("c3"))
            .unwrap_err()
            .to_string()
            .contains("max_channel_count")
    );
}

#[test]
fn a_frame_for_an_unopened_channel_is_refused() {
    let mut state = ready();
    let frame = WebSocketServerFrame::Opened {
        channel_key: "c9".to_owned(),
    };
    assert!(
        state
            .observe_server(&frame)
            .unwrap_err()
            .to_string()
            .contains("never opened")
    );
}

#[test]
fn open_parameters_must_match_the_channel_operation() {
    let frame = WebSocketClientFrame::Open {
        channel_key: "c1".to_owned(),
        operation: WebSocketOperationId::SignalStreamSubscribe,
        parameters: WebSocketOpenParameters::Events(WebSocketEventsOpenParameters::default()),
    };
    assert!(frame.validate().is_err());
}

#[test]
fn signal_open_parameters_are_a_closed_empty_object() {
    let value = json!({});
    let parameters: WebSocketSignalOpenParameters = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(parameters).unwrap(), value);
    assert!(
        serde_json::from_value::<WebSocketSignalOpenParameters>(json!({"after": "x"})).is_err()
    );
}

#[test]
fn an_empty_parameters_object_follows_its_operation() {
    // `{}` is legal for both the Signal channel and the account channel, so
    // the shape the frame decodes to must come from `operation` alone.
    for (operation, expected) in [
        (
            "ak.self.signal.stream.subscribe.v1",
            WebSocketOpenParameters::Signal(WebSocketSignalOpenParameters {}),
        ),
        (
            "ak.self.account.stream.subscribe.v1",
            WebSocketOpenParameters::Account(WebSocketAccountOpenParameters::default()),
        ),
    ] {
        let value = json!({
            "kind": "open",
            "channel_key": "channel-1",
            "operation": operation,
            "parameters": {},
        });
        let frame: WebSocketClientFrame = serde_json::from_value(value.clone()).unwrap();
        let WebSocketClientFrame::Open { parameters, .. } = &frame else {
            panic!("expected an open frame");
        };
        assert_eq!(parameters, &expected);
        frame.validate().unwrap();
        assert_eq!(serde_json::to_value(&frame).unwrap(), value);
    }
}

#[test]
fn open_parameters_of_the_wrong_shape_are_rejected_at_decode() {
    // An events selector offered to the Signal channel must not survive as
    // some other channel's parameters.
    let error = serde_json::from_value::<WebSocketClientFrame>(json!({
        "kind": "open",
        "channel_key": "channel-1",
        "operation": "ak.self.signal.stream.subscribe.v1",
        "parameters": {"stream_refs": []},
    }))
    .expect_err("the Signal channel takes no members");
    assert!(error.to_string().contains("stream_refs"), "{error}");
}

#[test]
fn events_channel_requires_a_selector() {
    assert!(WebSocketEventsOpenParameters::default().validate().is_err());
}

#[test]
fn a_drain_moves_the_connection_out_of_ready_but_keeps_per_channel_cursors() {
    let mut state = ready();
    state.observe_client(&events_open("c1")).unwrap();
    state
        .observe_server(&WebSocketServerFrame::Opened {
            channel_key: "c1".to_owned(),
        })
        .unwrap();
    state
        .observe_server(&WebSocketServerFrame::ChannelControl {
            channel_key: "c1".to_owned(),
            payload: WebSocketChannelControlPayload::Events(Box::new(
                CommittedEventSubscribeFrame {
                    stream_heads: None,
                    anchored_stream_commits: None,
                    kind: CommittedEventSubscribeFrameKind::Checkpoint,
                    stream_ref: None,
                    cursor: Some("ak:cursor:abc".to_owned()),
                    payload: None,
                    reconnect_after_ms: None,
                },
            )),
        })
        .unwrap();
    state
        .observe_server(&WebSocketServerFrame::ConnectionControl {
            payload: WebSocketConnectionDrainPayload {
                kind: WebSocketDrainMarker::Drain,
                reconnect_after_ms: 2_000,
                close_at: instant(),
                reason: Some("rotation".to_owned()),
            },
        })
        .unwrap();
    assert_eq!(state.phase(), WebSocketConnectionPhase::Draining);
    let plan = state.resume_plan();
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0].resume_cursor.as_deref(), Some("ak:cursor:abc"));
}

#[test]
fn a_control_payload_may_not_be_a_positional_frame() {
    let decoded: WebSocketChannelControlPayload =
        serde_json::from_str(r#"{"kind":"heartbeat"}"#).unwrap();
    assert!(matches!(
        decoded,
        WebSocketChannelControlPayload::Heartbeat(_)
    ));

    let payload = WebSocketChannelControlPayload::Events(Box::new(CommittedEventSubscribeFrame {
        stream_heads: None,
        anchored_stream_commits: None,
        kind: CommittedEventSubscribeFrameKind::Heartbeat,
        stream_ref: None,
        cursor: None,
        payload: None,
        reconnect_after_ms: None,
    }));
    payload.validate().unwrap();

    let signal = WebSocketChannelControlPayload::Signal(Box::new(SignalStreamFrame::Heartbeat));
    signal.validate().unwrap();
}

#[test]
fn drain_reason_and_delay_are_bounded() {
    let mut payload = WebSocketConnectionDrainPayload {
        kind: WebSocketDrainMarker::Drain,
        reconnect_after_ms: 2_000,
        close_at: instant(),
        reason: Some("a".repeat(129)),
    };
    assert!(payload.validate().is_err());
    payload.reason = None;
    payload.reconnect_after_ms = 300_001;
    assert!(payload.validate().is_err());
}

#[test]
fn welcome_limits_are_range_checked() {
    let mut over = limits();
    over.max_channel_count = 257;
    assert!(over.validate().is_err());
    let mut under = limits();
    under.heartbeat_interval_ms = 999;
    assert!(under.validate().is_err());
}

#[test]
fn server_frame_kind_tags_match_the_schema() {
    let value = serde_json::to_value(challenge()).unwrap();
    assert_eq!(value["kind"], json!("challenge"));
    let control = serde_json::to_value(WebSocketServerFrame::ConnectionControl {
        payload: WebSocketConnectionDrainPayload {
            kind: WebSocketDrainMarker::Drain,
            reconnect_after_ms: 0,
            close_at: instant(),
            reason: None,
        },
    })
    .unwrap();
    assert_eq!(control["kind"], json!("control"));
    assert!(control.get("frame_scope").is_none());
    assert_eq!(control["payload"]["kind"], json!("drain"));
}

/// Channel scope is indicated by channel_key alone.
#[test]
fn a_shared_kind_tag_is_disambiguated_by_channel_key() {
    let frame = WebSocketServerFrame::ConnectionControl {
        payload: WebSocketConnectionDrainPayload {
            kind: WebSocketDrainMarker::Drain,
            reconnect_after_ms: 0,
            close_at: instant(),
            reason: None,
        },
    };
    let encoded = serde_json::to_value(&frame).unwrap();
    let decoded: WebSocketServerFrame = serde_json::from_value(encoded.clone()).unwrap();
    assert!(matches!(
        decoded,
        WebSocketServerFrame::ConnectionControl { .. }
    ));
    assert_eq!(serde_json::to_value(&decoded).unwrap(), encoded);
}

#[test]
fn client_frame_kind_tags_match_the_schema() {
    let value = serde_json::to_value(WebSocketClientFrame::Pong {
        ping_nonce: "ping-0000000000001".to_owned(),
    })
    .unwrap();
    assert_eq!(value["kind"], json!("pong"));
    let open = serde_json::to_value(events_open("c1")).unwrap();
    assert_eq!(open["kind"], json!("open"));
    assert_eq!(
        open["operation"],
        json!("ak.self.committed_event.stream.subscribe.v1")
    );
}

#[test]
fn ingress_enforces_bytes_before_json_and_rejects_duplicate_members() {
    let ingress = WebSocketFrameIngress::new(1024, Some(2048));
    assert_eq!(
        ingress.reject_binary_message().close_code,
        Some(WebSocketCloseCode::ProtocolError)
    );
    assert_eq!(
        ingress
            .decode_client_frame(&vec![b' '; 1025])
            .unwrap_err()
            .close_code,
        Some(WebSocketCloseCode::MessageTooBig)
    );
    let duplicate =
        br#"{"kind":"pong","ping_nonce":"ping-0000000000001","ping_nonce":"ping-0000000000002"}"#;
    assert_eq!(
        ingress
            .decode_client_frame(duplicate)
            .unwrap_err()
            .close_code,
        Some(WebSocketCloseCode::ProtocolError)
    );
    let parsed = ingress
        .decode_client_frame(br#"{"kind":"pong","ping_nonce":"ping-0000000000001"}"#)
        .unwrap();
    assert!(matches!(parsed, WebSocketClientFrame::Pong { .. }));
}

#[test]
fn a_channel_rejects_control_payload_from_another_operation() {
    let mut state = ready();
    state
        .observe_client(&WebSocketClientFrame::Open {
            channel_key: "signal-1".to_owned(),
            operation: WebSocketOperationId::SignalStreamSubscribe,
            parameters: WebSocketOpenParameters::Signal(Default::default()),
        })
        .unwrap();
    let frame = WebSocketServerFrame::ChannelControl {
        channel_key: "signal-1".to_owned(),
        payload: WebSocketChannelControlPayload::Events(Box::new(CommittedEventSubscribeFrame {
            stream_heads: None,
            anchored_stream_commits: None,
            kind: CommittedEventSubscribeFrameKind::Checkpoint,
            stream_ref: None,
            cursor: Some("ak:cursor:ZXZlbnRzLWN1cnNvci0wMDAx".to_owned()),
            payload: None,
            reconnect_after_ms: None,
        })),
    };
    assert!(
        state
            .observe_server(&frame)
            .unwrap_err()
            .to_string()
            .contains("channel operation")
    );
    assert!(!state.channel("signal-1").unwrap().closed);

    let heartbeat =
        br#"{"channel_key":"signal-1","kind":"control","payload":{"kind":"heartbeat"}}"#;
    let parsed = WebSocketFrameIngress::new(4096, None)
        .decode_server_frame(heartbeat)
        .unwrap();
    state.observe_server(&parsed).unwrap();

    let wire =
        br#"{"channel_key":"signal-1","kind":"control","payload":{"kind":"resync_required"}}"#;
    let parsed = WebSocketFrameIngress::new(4096, None)
        .decode_server_frame(wire)
        .unwrap();
    assert!(state.observe_server(&parsed).is_err());

    let unopened = br#"{"channel_key":"never-opened","kind":"data","payload":{"cursor":"ak:cursor:YWNjountY3Vyc29yLTAwMDE","kind":"delta"}}"#;
    let parsed = WebSocketFrameIngress::new(4096, None)
        .decode_server_frame(unopened)
        .unwrap();
    assert!(state.observe_server(&parsed).is_err());
}

#[test]
fn fallback_and_consumer_switch_follow_closed_budgets() {
    let mut policy = WebSocketReconnectPolicy::new();
    for _ in 0..2 {
        assert!(matches!(
            policy.on_close(WebSocketCloseCode::ServiceRestart, None),
            WebSocketTransportAction::RetryWebSocket { .. }
        ));
    }
    assert_eq!(
        policy.on_close(WebSocketCloseCode::ServiceRestart, None),
        WebSocketTransportAction::FallbackHttp
    );
    assert_eq!(
        WebSocketReconnectPolicy::new().on_handshake_failure(WebSocketUpgradeFailure::ProxyBlocked),
        WebSocketTransportAction::FallbackHttp
    );
    let mut policy = WebSocketReconnectPolicy::new();
    assert!(matches!(
        policy.on_close(WebSocketCloseCode::PolicyViolation, None),
        WebSocketTransportAction::RetryWebSocket { .. }
    ));
    assert_eq!(
        policy.on_close(WebSocketCloseCode::PolicyViolation, None),
        WebSocketTransportAction::FallbackHttp
    );

    let mut owner = WebSocketConsumerTransition::new();
    owner.start(WebSocketConsumerOwner::WebSocket).unwrap();
    assert!(owner.switch_to(WebSocketConsumerOwner::Http).is_err());
    owner.stop();
    assert!(owner.switch_to(WebSocketConsumerOwner::Http).is_err());
    owner.persist_cursors();
    owner.switch_to(WebSocketConsumerOwner::Http).unwrap();
    assert_eq!(owner.owner(), Some(WebSocketConsumerOwner::Http));
}

#[test]
fn same_verified_event_is_filtered_only_after_channel_decode() {
    use crate::sync_frames::committed_event_subscribe::{
        CommittedEventStreamTrace, CommittedEventStreamTraceError,
    };
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../arkret/spec/v1/artifacts/fixtures/websocket-binding-fixture.json");
    let fixture: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let frame = |name: &str| {
        let case = fixture["frame_schema_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap();
        serde_json::from_str::<serde_json::Value>(case["wire_utf8"].as_str().unwrap()).unwrap()
    };
    let ingress = WebSocketFrameIngress::new(262_144, None);
    let decode = |value: &serde_json::Value| {
        ingress.decode_server_frame_for_channels(&serde_json::to_vec(value).unwrap(), |_| {
            Some(WebSocketOperationId::CommittedEventStreamSubscribe)
        })
    };
    let data = frame("events_data");
    let WebSocketServerFrame::Data {
        payload: WebSocketDataPayload::Events(event),
        ..
    } = decode(&data).unwrap()
    else {
        panic!("expected events data")
    };
    let other = &fixture["event_filter_basis"]["other_subscription"];
    for (open, checkpoint, selected) in [
        (frame("open_events"), frame("events_checkpoint"), true),
        (
            other["open_events"].clone(),
            other["events_checkpoint"].clone(),
            false,
        ),
    ] {
        let streams = serde_json::from_value(open["parameters"]["stream_refs"].clone()).unwrap();
        let mut trace = CommittedEventStreamTrace::for_selection(false, None, streams);
        let WebSocketServerFrame::ChannelControl {
            payload: WebSocketChannelControlPayload::Events(boundary),
            ..
        } = decode(&checkpoint).unwrap()
        else {
            panic!("expected events checkpoint")
        };
        trace.push(&boundary).unwrap();
        let result = trace.push(&event);
        if selected {
            result.unwrap();
        } else {
            assert!(matches!(
                result,
                Err(CommittedEventStreamTraceError::InvalidBoundary)
            ));
        }
        assert_eq!(
            trace.resume_cursor(),
            checkpoint["payload"]["cursor"].as_str()
        );
    }
    let mut invalid = data.clone();
    invalid["payload"]["cursor"] = frame("events_checkpoint")["payload"]["cursor"].clone();
    assert!(decode(&invalid).is_err());
    let mut invalid = data;
    invalid["payload"]["payload"]["commit"]["signature"]["context"] =
        "ak.stream_commit_signature.v1".into();
    assert!(decode(&invalid).is_err());
}

#[test]
fn open_errors_are_closed_and_channel_scoped() {
    let ingress = WebSocketFrameIngress::new(262_144, None);
    for code in [
        "operation_selector_required",
        "unsupported_operation_version",
        "channel_key_reused",
        "param_invalid",
        "cursor_invalid",
        "cursor_expired",
        "cursor_integrity_invalid",
        "rate_limited",
        "unknown",
    ] {
        let mut frame = json!({"kind":"error","error":{"error_code":code,"message":"refused"}});
        assert_eq!(
            ingress
                .decode_server_frame(&serde_json::to_vec(&frame).unwrap())
                .is_ok(),
            code == "rate_limited"
        );
        frame["channel_key"] = json!("events-1");
        let result = ingress.decode_server_frame(&serde_json::to_vec(&frame).unwrap());
        assert_eq!(result.is_ok(), code != "unknown");
        if let Ok(decoded) = result {
            assert_eq!(serde_json::to_value(decoded).unwrap(), frame);
        }
    }
}

#[test]
fn a_reused_key_does_not_terminate_or_reactivate_the_original_channel() {
    let mut state = ready();
    for id in ["first", "sibling"] {
        state.observe_client(&events_open(id)).unwrap();
    }
    let reused = WebSocketServerFrame::ChannelError {
        channel_key: "first".into(),
        error: WebSocketTransportError::new(
            WebSocketChannelErrorCode::ChannelKeyReused,
            "already used",
        ),
    };
    state.observe_server(&reused).unwrap();
    state
        .observe_server(&WebSocketServerFrame::Opened {
            channel_key: "first".into(),
        })
        .unwrap();
    state.observe_server(&reused).unwrap();
    assert_eq!(state.open_channels().count(), 2);
    state
        .observe_server(&WebSocketServerFrame::Closed {
            channel_key: "first".into(),
            reason: WebSocketClosedReason::ClientRequest,
        })
        .unwrap();
    state.observe_server(&reused).unwrap();
    assert!(state.channel("first").unwrap().closed);
    assert!(!state.channel("sibling").unwrap().closed);
    assert!(state.observe_client(&events_open("first")).is_err());
}
