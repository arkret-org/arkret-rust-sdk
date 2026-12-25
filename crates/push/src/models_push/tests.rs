use serde_json::json;

use super::*;

#[test]
fn unread_increment_count_is_non_null_bounded_and_omission_stays_empty() {
    assert_eq!(
        serde_json::to_value(PushCounts::default()).unwrap(),
        json!({})
    );
    for count in [0, 99] {
        let value = json!({"unread_increment_count":count});
        let counts: PushCounts = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(counts).unwrap(), value);
    }
    for count in [json!(null), json!(-1), json!(100), json!(1.5), json!("1")] {
        assert!(
            serde_json::from_value::<PushCounts>(json!({"unread_increment_count":count})).is_err()
        );
    }
    for field in ["badge", "missed_call"] {
        let mut invalid = json!({});
        invalid[field] = Value::Null;
        assert!(serde_json::from_value::<PushCounts>(invalid).is_err());
    }
    assert!(serde_json::from_value::<PushCounts>(json!({"unread_increment":1})).is_err());
    let invalid = PushCounts {
        unread_increment_count: Some(100),
        ..PushCounts::default()
    };
    assert!(serde_json::to_value(invalid).is_err());
}

fn valid_request() -> PushNotifyRequestBody {
    PushNotifyRequestBody {
        notification: PushNotificationEnvelope {
            push_target_id: Some(
                PushTargetId::new("ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8")
                    .unwrap(),
            ),
            wakeup_kind: Some("message".to_owned()),

            devices: vec![
                PushDeviceRoute {
                    push_registration_handle: PushRegistrationId::new(
                        "registration_01904100000070008000000000000001",
                    )
                    .unwrap(),
                },
                PushDeviceRoute {
                    push_registration_handle: PushRegistrationId::new(
                        "registration_01904100000070008000000000000002",
                    )
                    .unwrap(),
                },
            ],
            ..PushNotificationEnvelope::default()
        },
    }
}

#[test]
fn notify_device_routes_cannot_override_registration() {
    let valid = valid_request();
    assert!(validate_push_notify_contract_shape(&valid).is_ok());
    for (key, value) in [
        ("push_key", json!("token")),
        ("app_id", json!("app")),
        ("platform", json!("ios")),
        ("target_route_token", json!("opaque")),
        ("visible_notification_opted_in", json!(true)),
    ] {
        let mut raw = serde_json::to_value(&valid).unwrap();
        raw["devices"][0][key] = value;
        assert!(
            serde_json::from_value::<PushNotifyRequestBody>(raw).is_err(),
            "{key}"
        );
    }
    let mut raw = serde_json::to_value(&valid).unwrap();
    raw["timing_profile_hint"] = json!("default");
    assert!(serde_json::from_value::<PushNotifyRequestBody>(raw).is_err());
    let mut raw = serde_json::to_value(&valid).unwrap();
    raw["route_tokens"] = json!({"mention_redirect_target_route_tokens": []});
    assert!(serde_json::from_value::<PushNotifyRequestBody>(raw).is_err());
}

#[test]
fn push_notify_request_reason_code_is_open_and_wire_validated() {
    for code in ["historical_only", "future_reason_42"] {
        let parsed: PushNotifyRequestReasonCode =
            serde_json::from_value(json!(code)).expect("valid open request reason code");
        assert_eq!(parsed.as_str(), code);
        assert_eq!(serde_json::to_value(parsed).unwrap(), json!(code));
    }

    let max_length = format!("a{}", "_".repeat(63));
    assert!(PushNotifyRequestReasonCode::new(max_length).is_ok());

    for invalid in ["", "HistoricalOnly", "historical-only", "1historical_only"] {
        assert!(
            serde_json::from_value::<PushNotifyRequestReasonCode>(json!(invalid)).is_err(),
            "{invalid:?} must not be a legal reason_code"
        );
    }

    let mut request = serde_json::to_value(valid_request()).unwrap();
    request["reason_code"] = json!("historical_only");
    assert!(serde_json::from_value::<PushNotifyRequestBody>(request).is_err());
}

#[test]
fn classifies_agent_event_kinds() {
    assert_eq!(
        classify_agent_event_kind("ak.agent.pause"),
        Some(AgentEventRouting::DurableLifecycle)
    );
    assert_eq!(
        classify_agent_event_kind("ak.agent.action_request"),
        Some(AgentEventRouting::ActorPrivateDrop)
    );
    assert_eq!(classify_agent_event_kind("ak.message.create"), None);
}

#[test]
fn validates_push_notify_shape() {
    let request = valid_request();
    validate_push_notify_contract_shape(&request).unwrap();
}

#[test]
fn rejects_duplicate_push_notify_request_registration_handles() {
    let mut request = valid_request();
    request.notification.devices[1].push_registration_handle = request.notification.devices[0]
        .push_registration_handle
        .clone();

    let error = validate_push_notify_contract_shape(&request).unwrap_err();
    assert!(error.contains("duplicate push_registration_handle"));
}

#[test]
fn push_notify_outcome_serializes_gateway_status_and_reason_code() {
    let request = valid_request();
    let outcome = PushNotifyResponseBody {
        push_target_id: request.notification.push_target_id.clone().unwrap(),
        outcomes: vec![
            PushGatewaySubmissionOutcome::accepted(
                request.notification.devices[0]
                    .push_registration_handle
                    .clone(),
            ),
            PushGatewaySubmissionOutcome::rejected(
                request.notification.devices[1]
                    .push_registration_handle
                    .clone(),
                PushNotifyReasonCode::RateLimited,
                Some(500),
            ),
        ],
    };

    let encoded = serde_json::to_value(&outcome).unwrap();
    assert_eq!(encoded["outcomes"][0]["gateway_status"], "accepted");
    assert_eq!(encoded["outcomes"][1]["reason_code"], "rate_limited");
    assert!(encoded["outcomes"][0].get("reason_code").is_none());
}

#[test]
fn push_notify_matches_the_exact_installations_without_trusting_order() {
    let request = valid_request();
    let mut response = PushNotifyResponseBody {
        push_target_id: request.notification.push_target_id.clone().unwrap(),
        outcomes: request
            .notification
            .devices
            .iter()
            .rev()
            .map(|d| PushGatewaySubmissionOutcome::accepted(d.push_registration_handle.clone()))
            .collect(),
    };
    response.validate_for_request(&request).unwrap();
    let mut wire = serde_json::to_value(&response).unwrap();
    wire["outcomes"][0]["device_id"] = json!("ak:device:01964137-0000-7000-8000-000000000000");
    assert!(serde_json::from_value::<PushNotifyResponseBody>(wire).is_err());
    let mut wire = serde_json::to_value(&request).unwrap();
    wire["devices"][0]["device_id"] = json!("ak:device:01964137-0000-7000-8000-000000000000");
    assert!(serde_json::from_value::<PushNotifyRequestBody>(wire).is_err());
    let mut other = response.clone();
    other.push_target_id =
        PushTargetId::new("ak:pseudonym:push:-iPd89kiumtd_UVMuoD3ago5lW2D2BC1wB8zWLjqdHY").unwrap();
    assert!(other.validate_for_request(&request).is_err());
    response.outcomes.pop();
    assert!(response.validate_for_request(&request).is_err());
    response.outcomes.push(response.outcomes[0].clone());
    assert!(response.validate_for_request(&request).is_err());
    response.outcomes[1].push_registration_handle =
        PushRegistrationId::new("registration_other_00000000").unwrap();
    assert!(response.validate_for_request(&request).is_err());
}

#[test]
fn rejects_invalid_push_notify_device_outcome_fields() {
    let push_registration_handle =
        PushRegistrationId::new("registration_01904100000070008000000000000001").unwrap();
    let accepted_with_reason = PushGatewaySubmissionOutcome {
        push_registration_handle: push_registration_handle.clone(),
        gateway_status: PushNotifyGatewayStatus::Accepted,
        reason_code: Some(PushNotifyReasonCode::PushTokenInvalid),
        retry_after_ms: None,
    };
    assert!(accepted_with_reason.validate().is_err());

    let rejected_without_reason = PushGatewaySubmissionOutcome {
        push_registration_handle: push_registration_handle.clone(),
        gateway_status: PushNotifyGatewayStatus::Rejected,
        reason_code: None,
        retry_after_ms: None,
    };
    assert!(rejected_without_reason.validate().is_err());

    let non_retryable_backoff = PushGatewaySubmissionOutcome::rejected(
        push_registration_handle,
        PushNotifyReasonCode::PushTokenInvalid,
        Some(500),
    );
    assert!(non_retryable_backoff.validate().is_err());
}

#[test]
fn push_count_indicators_reject_absolute_counts_and_invalid_buckets() {
    for invalid in [
        json!(1),
        json!(-1),
        json!("01"),
        json!("5-2"),
        json!("1--2"),
    ] {
        assert!(serde_json::from_value::<PushCountIndicator>(invalid).is_err());
    }
    assert_eq!(
        serde_json::from_value::<PushCountIndicator>(json!(true)).unwrap(),
        PushCountIndicator::Present(true)
    );
    assert_eq!(
        serde_json::from_value::<PushCountIndicator>(json!("6-20")).unwrap(),
        PushCountIndicator::Bucket("6-20".to_owned())
    );
}

#[test]
fn push_route_token_enforces_the_exact_schema_lexical_space() {
    for valid in ["a".repeat(22), "A0._~-".repeat(85) + "ab"] {
        let token = PushRouteToken::new(valid.clone()).unwrap();
        assert_eq!(token.as_str(), valid);
        assert_eq!(serde_json::to_value(&token).unwrap(), json!(valid));
    }

    for invalid in [
        "a".repeat(21),
        "a".repeat(513),
        format!("{}:", "a".repeat(21)),
        format!("{} ", "a".repeat(21)),
    ] {
        assert!(PushRouteToken::new(invalid.clone()).is_err());
        assert!(serde_json::from_value::<PushRouteToken>(json!(invalid)).is_err());
    }
}

#[test]
fn push_key_enforces_schema_length_in_unicode_code_points() {
    for valid in ["令".to_owned(), "x".repeat(4096)] {
        let key = PushKey::new(valid.clone()).unwrap();
        assert_eq!(key.as_str(), valid);
        assert_eq!(serde_json::to_value(&key).unwrap(), json!(valid));
    }

    for invalid in [String::new(), "密".repeat(4097)] {
        assert!(PushKey::new(invalid.clone()).is_err());
        assert!(serde_json::from_value::<PushKey>(json!(invalid)).is_err());
    }
}

#[test]
fn push_registration_id_enforces_the_closed_handoff_lexical_space() {
    for valid in ["r".repeat(22), "A0._~-".repeat(21) + "ab"] {
        let registration_id = PushRegistrationId::new(valid.clone()).unwrap();
        assert_eq!(registration_id.as_str(), valid);
        assert_eq!(
            serde_json::to_value(&registration_id).unwrap(),
            json!(valid)
        );
    }

    for invalid in [
        "r".repeat(21),
        "r".repeat(129),
        "ak:registration:not-opaque".to_owned(),
        format!("{}:", "r".repeat(21)),
    ] {
        assert!(PushRegistrationId::new(invalid.clone()).is_err());
        assert!(serde_json::from_value::<PushRegistrationId>(json!(invalid)).is_err());
    }
}

fn active_handoff() -> PushRegistrationHandoffRequestBody {
    serde_json::from_value(json!({
        "push_registration_handle": "registration_0123456789abcdef",
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "state": "active",
        "push_key": "provider-secret",
        "platform": "apns",
        "visible_notification_opted_in": false
    }))
    .unwrap()
}

#[test]
fn handoff_request_is_a_closed_active_or_revoked_union() {
    let active = active_handoff();
    active.validate().unwrap();
    assert_eq!(active.state(), PushRegistrationHandoffState::Active);
    assert_eq!(active.request_digest().unwrap().as_str().len(), 71);

    let revoked: PushRegistrationHandoffRequestBody = serde_json::from_value(json!({
        "push_registration_handle": "registration_0123456789abcdef",
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "state": "revoked"
    }))
    .unwrap();
    revoked.validate().unwrap();
    for body in [&active, &revoked] {
        let mut legacy = serde_json::to_value(body).unwrap();
        legacy["device_id"] = json!("ak:device:01964137-0000-7000-8000-000000000000");
        assert!(serde_json::from_value::<PushRegistrationHandoffRequestBody>(legacy).is_err());
    }
    assert_eq!(revoked.state(), PushRegistrationHandoffState::Revoked);

    let surplus = json!({
        "push_registration_handle": "registration_0123456789abcdef",
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "state": "revoked",
        "push_key": "must-not-survive-a-tombstone"
    });
    assert!(serde_json::from_value::<PushRegistrationHandoffRequestBody>(surplus).is_err());

    let reserved_app_id: PushRegistrationHandoffRequestBody = serde_json::from_value(json!({
        "push_registration_handle": "registration_0123456789abcdef",
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "state": "active",
        "push_key": "provider-secret",
        "app_id": "ak:not-an-external-app-id",
        "visible_notification_opted_in": false
    }))
    .unwrap();
    assert!(reserved_app_id.validate().is_err());
}

#[test]
fn installation_receipt_binds_exact_handoff_and_gateway_signer() {
    let request = active_handoff();
    let source_station_id =
        project_did_to_core_id(&Did::new("did:web:source.example").unwrap()).unwrap();
    let destination_gateway_id =
        project_did_to_core_id(&Did::new("did:web:gateway.example").unwrap()).unwrap();
    let stored_at = "2026-09-20T12:34:56Z".parse::<Timestamp>().unwrap();
    let mut receipt = PushRegistrationInstallationReceipt {
        push_registration_handle: request.push_registration_handle().clone(),
        push_target_id: request.push_target_id().clone(),
        state: request.state(),
        request_digest: request.request_digest().unwrap(),
        source_station_id: source_station_id.clone(),
        destination_gateway_id: destination_gateway_id.clone(),
        stored_at,
        proof: PayloadProof {
            verification_method: DidUrl::new("did:web:gateway.example#key-1").unwrap(),
            payload_digest: Some(Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap()),
            created_at: stored_at,
            domain: None,
            audience: Some(Audience::Single(source_station_id.as_str().to_owned())),
            proof_purpose: None,
            signature: Some("A".repeat(86)),
        },
    };
    let mut legacy = serde_json::to_value(&receipt).unwrap();
    legacy["device_id"] = json!("ak:device:01964137-0000-7000-8000-000000000000");
    assert!(serde_json::from_value::<PushRegistrationInstallationReceipt>(legacy).is_err());
    receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
    receipt
        .validate_for_handoff(&request, &source_station_id, &destination_gateway_id)
        .unwrap();

    let transcript: Value = serde_json::from_slice(
        receipt
            .proof_binding_bytes()
            .unwrap()
            .strip_prefix(b"ak.push_registration_installation_receipt_proof.v1\n")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        transcript["context"],
        arkret_wire::ProofContextId::PUSH_REGISTRATION_INSTALLATION_RECEIPT_PROOF_V1
    );
    assert_eq!(transcript["audience"], source_station_id.as_str());

    receipt.proof.audience = Some(Audience::Single("did:web:other.example".to_owned()));
    assert!(receipt.validate_proof_binding().is_err());
}

#[test]
fn push_hint_and_l10n_key_enforce_spec_closed_pair() {
    let mut req = valid_request();
    req.notification.push_hint = Some("new_message".to_owned());
    validate_push_notify_contract_shape(&req).unwrap();

    req.notification.push_hint = Some("l10n_key".to_owned());
    assert!(validate_push_notify_contract_shape(&req).is_err());

    req.notification.push_hint_l10n_key = Some("message.new".to_owned());
    validate_push_notify_contract_shape(&req).unwrap();

    req.notification.push_hint_l10n_key = Some("did:webvh:alice".to_owned());
    assert!(validate_push_notify_contract_shape(&req).is_err());

    req.notification.push_hint = Some("new_message".to_owned());
    req.notification.push_hint_l10n_key = Some("message.new".to_owned());
    assert!(validate_push_notify_contract_shape(&req).is_err());

    req.notification.push_hint = None;
    assert!(validate_push_notify_contract_shape(&req).is_err());

    req.notification.push_hint = Some("l10n_key:message.new".to_owned());
    req.notification.push_hint_l10n_key = None;
    assert!(validate_push_notify_contract_shape(&req).is_err());
}
