use arkret_models_crypto::KeyPackageClaimRecord;
use arkret_models_crypto::http_bodies::{
    KeyPackageConsumeReceipt, KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody,
    KeyPackagesConsumeResponseBody, PeerKeyPackagesClaimFields, RecipientMlsDurableReceipt,
};
use serde_json::json;

#[test]
fn keypackage_family_arrays_and_retry_minima_match_schema() {
    use arkret_models_crypto::http_bodies::{
        KeyPackagesRevokeRequestBody, KeyPackagesUploadResponseBody,
        PeerKeyPackagesClaimQueryResponseBody,
    };
    use arkret_models_crypto::{Failure, KeyPackageUploadEntry};
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    let upload = &cases
        .iter()
        .find(|case| case["case_id"] == "upload_batch_required_fields")
        .unwrap()["unsigned_request"]["keypackages"][0];
    serde_json::from_value::<KeyPackageUploadEntry>(upload.clone()).unwrap();
    for field in ["cipher_suites", "capabilities"] {
        for value in [
            json!([]),
            json!([upload[field][0], upload[field][0]]),
            json!([""]),
            serde_json::Value::Null,
        ] {
            let mut invalid = upload.clone();
            invalid[field] = value;
            assert!(
                serde_json::from_value::<KeyPackageUploadEntry>(invalid).is_err(),
                "{field}"
            );
        }
    }
    let revoke = &cases
        .iter()
        .find(|case| case["case_id"] == "revoke_with_reason")
        .unwrap()["unsigned_request"];
    serde_json::from_value::<KeyPackagesRevokeRequestBody>(revoke.clone()).unwrap();
    let outcome = json!({"accepted_count":1,"keypackage_refs":[revoke["keypackage_refs"][0]]});
    serde_json::from_value::<KeyPackagesUploadResponseBody>(outcome.clone()).unwrap();
    serde_json::from_value::<KeyPackagesUploadResponseBody>(json!({"accepted_count":0})).unwrap();
    for retired in [
        json!({"accepted": 1}),
        json!({"accepted_count": 1, "accepted": 1}),
    ] {
        assert!(serde_json::from_value::<KeyPackagesUploadResponseBody>(retired).is_err());
    }
    for value in [
        json!([]),
        json!([revoke["keypackage_refs"][0], revoke["keypackage_refs"][0]]),
        json!([""]),
        serde_json::Value::Null,
    ] {
        let mut invalid = revoke.clone();
        invalid["keypackage_refs"] = value.clone();
        assert!(serde_json::from_value::<KeyPackagesRevokeRequestBody>(invalid).is_err());
        let mut invalid = outcome.clone();
        invalid["keypackage_refs"] = value;
        assert!(serde_json::from_value::<KeyPackagesUploadResponseBody>(invalid).is_err());
    }
    serde_json::from_value::<Failure>(json!({"reason_code":"not_found","retry_after_ms":1}))
        .unwrap();
    let pending = json!({"claim_request_token":"AAAAAAAAAAAAAAAAAAAAAQ","state":"pending","retry_after_ms":1});
    serde_json::from_value::<PeerKeyPackagesClaimQueryResponseBody>(pending.clone())
        .unwrap()
        .validate_shape()
        .unwrap();
    for value in [json!(0), serde_json::Value::Null] {
        assert!(
            serde_json::from_value::<Failure>(
                json!({"reason_code":"not_found","retry_after_ms":value})
            )
            .is_err()
        );
        let mut invalid = pending.clone();
        invalid["retry_after_ms"] = value;
        assert!(serde_json::from_value::<PeerKeyPackagesClaimQueryResponseBody>(invalid).is_err());
    }
}

#[test]
fn human_claim_account_station_is_bound() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/keypackage-lifecycle-fixture.json")
            .unwrap();
    let request = fixture["unsigned_selector_transcripts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["branch"] == "device")
        .unwrap()["unsigned_request"]
        .clone();
    let parsed: PeerKeyPackagesClaimFields = serde_json::from_value(request.clone()).unwrap();
    let canonical = arkret_canonical::canonical_json_bytes(&parsed).unwrap();

    let mut other_station = request;
    other_station["target_account_id"]["station_id"] =
        json!("ak:did_core:webvh:z6mkfixtureotherstation");
    let other_station: PeerKeyPackagesClaimFields = serde_json::from_value(other_station).unwrap();
    assert_ne!(
        canonical,
        arkret_canonical::canonical_json_bytes(&other_station).unwrap(),
        "same principal at another Station is a distinct claim target"
    );
}

#[test]
fn keypackage_claim_record_rejects_schema_invalid_scalars_and_mixed_authority() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/mimi-key-material-claim-fixture.json",
    )
    .unwrap();
    let valid = fixture["outcome"]["claim_outcome"]["claims"][0].clone();
    assert!(serde_json::from_value::<KeyPackageClaimRecord>(valid.clone()).is_ok());

    for (field, invalid) in [
        ("claim_id", json!("")),
        ("keypackage_ref", json!("")),
        ("keypackage", json!("not+base64url")),
        ("capabilities", json!([])),
        ("capabilities", json!(["duplicate", "duplicate"])),
        ("revocation_status", json!("unknown")),
    ] {
        let mut candidate = valid.clone();
        candidate[field] = invalid;
        assert!(
            serde_json::from_value::<KeyPackageClaimRecord>(candidate).is_err(),
            "field {field} accepted a schema-invalid value"
        );
    }

    let mut mixed = valid;
    mixed["agent_verification_method"] = json!("did:webvh:z6mkfixture#runtime");
    mixed["agent_key_authorize_event_id"] =
        json!("ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM");
    assert!(serde_json::from_value::<KeyPackageClaimRecord>(mixed).is_err());
}

#[test]
fn keypackages_claim_outcome_uses_typed_records_and_failures() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/mimi-key-material-claim-fixture.json",
    )
    .unwrap();
    let outcome = fixture["outcome"]["claim_outcome"].clone();
    let principal = outcome["claims"][0]["actor_id"]["account_id"]["principal_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for field in ["principal_id", "agent_id"] {
        let mut claim = outcome["claims"][0].clone();
        assert!(claim.get(field).is_none());
        claim[field] = json!(principal);
        assert!(
            serde_json::from_value::<arkret_models_crypto::KeyPackageClaimRecord>(claim).is_err()
        );
    }
    let mut empty = outcome.clone();
    empty["claims"] = json!([]);
    assert!(serde_json::from_value::<KeyPackagesClaimResponseBody>(empty.clone()).is_err());
    assert!(serde_json::from_value::<KeyPackagesClaimResponseBody>(empty).is_err());
    let parsed: KeyPackagesClaimResponseBody = serde_json::from_value(outcome).unwrap();
    assert_eq!(
        parsed.claims[0]
            .actor_id
            .signing_principal_id()
            .unwrap()
            .as_str(),
        principal
    );
    assert_eq!(
        parsed.claims[0].authorization_event_id,
        parsed.claims[0].claim_attestation.authorization_event_ref
    );

    let malformed_claim = json!({
        "claims": [{
            "claim_id": "keypackage-t-01:Y2xhaW0tbm9uY2U",
            "keypackage_ref": "ak:mls:keypackage:test-01",
            "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:z6mkfixture","station_id":"ak:did_core:webvh:z6mkfixtureservice"}},
            "device_id": "ak:device:01904100-0000-7000-8000-000000000001",
            "keypackage": "AQID",
            "capabilities": ["ak.mls.profile.full"],
            "device_authorize_event_id": "ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM",
            "expires_at": "2100-01-01T00:00:00.000Z",
            "unexpected": true
        }]
    });
    assert!(serde_json::from_value::<KeyPackagesClaimResponseBody>(malformed_claim).is_err());

    let malformed_failure = json!({
        "claims": [],
        "failures": [{
            "reason_code": "not_found",
            "unexpected": true
        }]
    });
    assert!(serde_json::from_value::<KeyPackagesClaimResponseBody>(malformed_failure).is_err());
}

#[test]
fn consume_receipt_coordinates_have_one_nested_carrier() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let receipt = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "consume_receipt_single_source_coordinates")
        .unwrap()["signed_receipt"]
        .clone();

    let parsed: KeyPackageConsumeReceipt = serde_json::from_value(receipt.clone()).unwrap();
    parsed.validate_shape().unwrap();
    for forbidden in [
        "claim_request_token",
        "claim_id",
        "keypackage_ref",
        "welcome_delivery_id",
        "welcome_ref",
        "realm_id",
        "mls_group_id",
        "mls_epoch",
        "source_id",
    ] {
        let mut with_forbidden = receipt.clone();
        with_forbidden
            .as_object_mut()
            .unwrap()
            .insert(forbidden.to_owned(), serde_json::Value::Null);
        assert!(serde_json::from_value::<KeyPackageConsumeReceipt>(with_forbidden).is_err());
    }

    let mut tampered = parsed;
    tampered.recipient_durable_receipt.signature.signature =
        arkret_wire::Base64UrlString::new("AA").unwrap();
    assert!(tampered.validate_shape().is_err());
    for path in ["/signature", "/recipient_durable_receipt/signature"] {
        let mut invalid = receipt.clone();
        invalid.pointer_mut(path).unwrap()["signature_algorithm"] = json!("Ed25519");
        assert!(serde_json::from_value::<KeyPackageConsumeReceipt>(invalid).is_err());
    }
    let mut projected = receipt.clone();
    projected
        .as_object_mut()
        .unwrap()
        .remove("recipient_durable_receipt");
    let outcome = json!({
        "consume_receipt": projected,
        "consume_signing_key": {
            "verification_method": receipt["signature"]["verification_method"],
            "public_key_base64url": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        }
    });
    assert!(serde_json::from_value::<KeyPackagesConsumeResponseBody>(outcome.clone()).is_ok());
    // Unprojected full receipt inside self-consume response is rejected.
    let unprojected_outcome = json!({
        "consume_receipt": receipt,
        "consume_signing_key": {
            "verification_method": receipt["signature"]["verification_method"],
            "public_key_base64url": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        }
    });
    assert!(serde_json::from_value::<KeyPackagesConsumeResponseBody>(unprojected_outcome).is_err());
    let mut outcome_with_forbidden = outcome;
    outcome_with_forbidden.as_object_mut().unwrap().insert(
        "consumed_keypackage_ref".to_owned(),
        json!("sha256:1111111111111111111111111111111111111111111111111111111111111111"),
    );
    assert!(
        serde_json::from_value::<KeyPackagesConsumeResponseBody>(outcome_with_forbidden).is_err()
    );
}

#[test]
fn consume_command_is_the_signed_durable_receipt() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let request = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "consume_receipt_single_source_coordinates")
        .unwrap()["signed_receipt"]["recipient_durable_receipt"]
        .clone();
    let parsed: RecipientMlsDurableReceipt = serde_json::from_value(request.clone()).unwrap();
    parsed.validate_shape().unwrap();

    for forbidden in [
        "owner_principal_id",
        "recipient_durable_receipt",
        "principal_id",
        "consumer_device_id",
        "consumer_agent_id",
        "consumer_agent_verification_method",
        "consumer_agent_key_authorize_event_id",
    ] {
        let mut with_forbidden = request.clone();
        with_forbidden
            .as_object_mut()
            .unwrap()
            .insert(forbidden.to_owned(), serde_json::Value::Null);
        assert!(serde_json::from_value::<RecipientMlsDurableReceipt>(with_forbidden).is_err());
    }
}

#[test]
fn claim_selectors_reject_explicit_null() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/keypackage-lifecycle-fixture.json")
            .unwrap();
    for row in fixture["unsigned_selector_transcripts"].as_array().unwrap() {
        let request = &row["unsigned_request"];
        let parsed: PeerKeyPackagesClaimFields = serde_json::from_value(request.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), *request);
        for field in [
            "target_account_id",
            "requester_account_id",
            "target_agent_account_id",
            "target_agent_verification_method",
            "target_agent_key_authorize_event_id",
            "timeout_ms",
            "strand_id",
            "pair_key",
            "last_resort_allowed",
        ] {
            let mut null = request.clone();
            null[field] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<PeerKeyPackagesClaimFields>(null).is_err(),
                "{field}"
            );
        }
    }
}

#[test]
fn claim_arrays_preserve_presence_and_timeout_obeys_schema_minimum() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/keypackage-lifecycle-fixture.json")
            .unwrap();
    let authorization =
        fixture["schema_validation_cases"][0]["instance"]["requester_authorization"].clone();
    for row in fixture["unsigned_selector_transcripts"].as_array().unwrap() {
        let value = row["unsigned_request"].clone();
        let unsigned: PeerKeyPackagesClaimFields = serde_json::from_value(value.clone()).unwrap();
        unsigned.validate_shape().unwrap();
        assert_eq!(serde_json::to_value(&unsigned).unwrap(), value);
        let mut signed = value.clone();
        signed["requester_authorization"] = authorization.clone();
        signed["service_binding"] = json!({
            "source_id": value["requester_account_id"]["station_id"],
            "destination_id": "ak:did_core:webvh:z6mkfixturepsexample"
        });
        let self_body: KeyPackagesClaimRequestBody =
            serde_json::from_value(signed.clone()).unwrap();
        self_body.validate_shape().unwrap();
        for source in [true, false] {
            let mut other = self_body.clone();
            let station = "ak:did_core:web:unrelated-station.example".parse().unwrap();
            if source {
                other.service_binding.source_id = station;
            } else {
                other.service_binding.destination_id = station;
            }
            assert!(other.validate_shape().is_err());
            assert!(
                arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
                    &unsigned,
                    &other.service_binding,
                    &other.requester_authorization
                )
                .is_err()
            );
        }
        let peer_body: KeyPackagesClaimRequestBody =
            serde_json::from_value(signed.clone()).unwrap();
        peer_body.validate_shape().unwrap();
        let transcript = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
            &unsigned,
            &self_body.service_binding,
            &self_body.requester_authorization,
        )
        .unwrap();
        assert_eq!(
            transcript,
            arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
                &self_body.unsigned_request(),
                &peer_body.service_binding,
                &peer_body.requester_authorization,
            )
            .unwrap()
        );
        for (field, invalid) in [
            ("target_device_ids", json!([])),
            ("target_device_ids", serde_json::Value::Null),
            (
                "target_device_ids",
                json!([
                    "ak:device:0196419b-0000-7000-8000-000000000001",
                    "ak:device:0196419b-0000-7000-8000-000000000001"
                ]),
            ),
            ("required_capabilities", json!([])),
            (
                "required_capabilities",
                json!(["ak.content.v1", "ak.content.v1"]),
            ),
            ("timeout_ms", json!(0)),
            ("timeout_ms", serde_json::Value::Null),
        ] {
            let mut unsigned_invalid = value.clone();
            unsigned_invalid[field] = invalid.clone();
            let mut signed_invalid = signed.clone();
            signed_invalid[field] = invalid;
            assert!(
                serde_json::from_value::<PeerKeyPackagesClaimFields>(unsigned_invalid).is_err(),
                "unsigned {} {field}",
                row["branch"]
            );
            assert!(
                serde_json::from_value::<KeyPackagesClaimRequestBody>(signed_invalid.clone())
                    .is_err(),
                "self {} {field}",
                row["branch"]
            );
            assert!(
                serde_json::from_value::<KeyPackagesClaimRequestBody>(signed_invalid).is_err(),
                "peer {} {field}",
                row["branch"]
            );
        }
        let mut smallest = value;
        smallest["timeout_ms"] = json!(1);
        serde_json::from_value::<PeerKeyPackagesClaimFields>(smallest)
            .unwrap()
            .validate_shape()
            .unwrap();
        let mut zero_constructed = unsigned;
        zero_constructed.timeout_ms = Some(0);
        assert!(zero_constructed.validate_shape().is_err());
    }
    let mut mixed = fixture["unsigned_selector_transcripts"][1]["unsigned_request"].clone();
    mixed["target_device_ids"] = json!(["ak:device:0196419b-0000-7000-8000-000000000001"]);
    assert!(
        serde_json::from_value::<PeerKeyPackagesClaimFields>(mixed)
            .unwrap()
            .validate_shape()
            .is_err()
    );
    let mut missing_human = fixture["unsigned_selector_transcripts"][0]["unsigned_request"].clone();
    missing_human
        .as_object_mut()
        .unwrap()
        .remove("target_device_ids");
    assert!(
        serde_json::from_value::<PeerKeyPackagesClaimFields>(missing_human)
            .unwrap()
            .validate_shape()
            .is_err()
    );
}

#[test]
fn durable_recipient_receipt_rejects_retired_members_and_null() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let request = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "consume_receipt_single_source_coordinates")
        .unwrap()["signed_receipt"]["recipient_durable_receipt"]
        .clone();
    let receipt = &request;
    let parsed: RecipientMlsDurableReceipt = serde_json::from_value(receipt.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), *receipt);
    for field in [
        "recipient_actor_id",
        "recipient_endpoint",
        "authorization_event_id",
    ] {
        let mut incomplete = receipt.clone();
        incomplete.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<RecipientMlsDurableReceipt>(incomplete).is_err(),
            "{field}"
        );
    }
    let mut different_method = receipt.clone();
    different_method["recipient_endpoint"]["verification_method"] =
        json!("did:web:other.example#runtime");
    assert!(
        serde_json::from_value::<RecipientMlsDurableReceipt>(different_method.clone()).is_err()
    );
    different_method["signature"]["verification_method"] =
        different_method["recipient_endpoint"]["verification_method"].clone();
    assert!(serde_json::from_value::<RecipientMlsDurableReceipt>(different_method).is_err());
    let mut another_authorization = parsed.clone();
    another_authorization.authorization_event_id =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [12; 32]);
    assert_ne!(
        parsed.canonical_signing_bytes().unwrap(),
        another_authorization.canonical_signing_bytes().unwrap()
    );
    let mut device = parsed;
    device.recipient_actor_id = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        device.recipient_id.clone(),
    ));
    device.recipient_endpoint = arkret_wire::EndpointId::Device {
        device_id: "ak:device:01964137-0000-7000-8000-000000000001"
            .parse()
            .unwrap(),
    };
    device.signature.kid = serde_json::from_value(json!("did:web:alice.example#device")).unwrap();
    device.validate_shape().unwrap();
    let mut foreign = serde_json::to_value(&device).unwrap();
    foreign["recipient_id"] = json!("ak:did_core:web:foreign.example");
    assert!(serde_json::from_value::<RecipientMlsDurableReceipt>(foreign).is_err());
    for field in [
        "recipient_account_id",
        "recipient_device_id",
        "device_verification_method",
        "recipient_agent_id",
        "recipient_agent_verification_method",
        "agent_key_authorize_event_id",
    ] {
        let mut invalid = receipt.clone();
        invalid[field] = serde_json::Value::Null;
        assert!(
            serde_json::from_value::<RecipientMlsDurableReceipt>(invalid).is_err(),
            "{field}"
        );
    }
}

#[test]
fn claim_query_request_carries_only_the_typed_claim_id() {
    use arkret_models_crypto::http_bodies::KeyPackagesClaimQueryRequestBody;

    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/schema-validation-fixture.json")
            .unwrap();
    let cases = fixture["schema_validation_cases"].as_array().unwrap();
    let instance =
        |name: &str| cases.iter().find(|case| case["case_id"] == name).unwrap()["instance"].clone();
    let valid: KeyPackagesClaimQueryRequestBody =
        serde_json::from_value(instance("keypackages_claim_query_request_valid")).unwrap();
    assert_eq!(
        serde_json::to_value(&valid).unwrap(),
        instance("keypackages_claim_query_request_valid")
    );
    for rejected in [
        "keypackages_claim_query_request_rejects_request_digest",
        "keypackages_claim_query_request_rejects_untyped_claim_id",
    ] {
        assert!(
            serde_json::from_value::<KeyPackagesClaimQueryRequestBody>(instance(rejected)).is_err(),
            "{rejected}"
        );
    }
}

#[test]
fn keypackage_optional_members_preserve_absence_and_reject_null() {
    use arkret_models_crypto::http_bodies::{
        KeyPackagesRevokeRequestBody, PeerKeyPackagesClaimQueryResponseBody,
    };
    use arkret_models_crypto::{Failure, KeyOperationSignature};

    fn check<T: serde::de::DeserializeOwned + serde::Serialize>(
        value: serde_json::Value,
        fields: &[&str],
    ) {
        let parsed: T = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), value);
        for field in fields {
            let mut invalid = value.clone();
            invalid[*field] = serde_json::Value::Null;
            assert!(serde_json::from_value::<T>(invalid).is_err(), "{field}");
        }
    }

    let signature =
        json!({"verification_method":"did:web:station.example#service","signature":"AQID"});
    check::<KeyOperationSignature>(signature.clone(), &["signature_algorithm"]);
    let mut explicit_algorithm = signature.clone();
    explicit_algorithm["signature_algorithm"] = json!("Ed25519");
    assert!(serde_json::from_value::<KeyOperationSignature>(explicit_algorithm).is_err());
    check::<Failure>(
        json!({"reason_code":"not_found"}),
        &["keypackage_ref", "device_id", "retry_after_ms"],
    );

    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let revoke = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "revoke_with_reason")
        .unwrap()["unsigned_request"]
        .clone();
    check::<KeyPackagesRevokeRequestBody>(revoke.clone(), &["reason"]);
    let mut signed_revoke = revoke;
    signed_revoke["signature"] = signature;
    assert!(serde_json::from_value::<KeyPackagesRevokeRequestBody>(signed_revoke).is_err());

    let unknown = json!({"claim_request_token":"AAAAAAAAAAAAAAAAAAAAAQ","state":"unknown"});
    serde_json::from_value::<PeerKeyPackagesClaimQueryResponseBody>(unknown.clone())
        .unwrap()
        .validate_shape()
        .unwrap();
    check::<PeerKeyPackagesClaimQueryResponseBody>(
        unknown,
        &[
            "claim_outcome",
            "consume_receipt",
            "terminal_receipt",
            "retry_after_ms",
            "error_code",
        ],
    );
    let pending = json!({"claim_request_token":"AAAAAAAAAAAAAAAAAAAAAQ","state":"pending","retry_after_ms":100});
    serde_json::from_value::<PeerKeyPackagesClaimQueryResponseBody>(pending.clone())
        .unwrap()
        .validate_shape()
        .unwrap();
    check::<PeerKeyPackagesClaimQueryResponseBody>(pending, &["retry_after_ms"]);
}

#[test]
fn terminal_receipt_optional_refs_follow_the_terminal_state() {
    use arkret_models_crypto::http_bodies::KeyPackageClaimTerminalReceipt;
    use arkret_wire::DomainSeparationId;

    let mut receipt = json!({
        "domain": DomainSeparationId::KEYPACKAGE_CLAIM_TERMINAL_RECEIPT_V1,
        "claim_request_token":"AAAAAAAAAAAAAAAAAAAAAQ",
        "request_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "terminal_state":"never_claimed",
        "source_id":"ak:did_core:webvh:z6mkfixtureservice",
        "destination_id":"ak:did_core:webvh:z6mkfixtureservice",
        "terminal_at":"2099-01-01T00:00:00.000Z",
        "signature":{"verification_method":"did:webvh:z6mkfixtureservice:service.example#key-1","signature": arkret_canonical::base64url_encode([0;64])}
    });
    let mut explicit_algorithm = receipt.clone();
    explicit_algorithm["signature"]["signature_algorithm"] = json!("Ed25519");
    assert!(serde_json::from_value::<KeyPackageClaimTerminalReceipt>(explicit_algorithm).is_err());
    let mut truncated = receipt.clone();
    truncated["signature"]["signature"] = json!("AQID");
    assert!(
        serde_json::from_value::<KeyPackageClaimTerminalReceipt>(truncated)
            .unwrap()
            .validate_shape()
            .is_err()
    );
    let parsed: KeyPackageClaimTerminalReceipt = serde_json::from_value(receipt.clone()).unwrap();
    parsed.validate_shape().unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), receipt);
    receipt["keypackage_refs"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<KeyPackageClaimTerminalReceipt>(receipt.clone()).is_err());
    receipt["keypackage_refs"] = json!(["ak:mls:keypackage:test-01"]);
    assert!(
        serde_json::from_value::<KeyPackageClaimTerminalReceipt>(receipt.clone())
            .unwrap()
            .validate_shape()
            .is_err()
    );
    receipt["terminal_state"] = json!("expired");
    serde_json::from_value::<KeyPackageClaimTerminalReceipt>(receipt)
        .unwrap()
        .validate_shape()
        .unwrap();
}

#[test]
fn keypackage_upload_identity_matches_registered_schema_before_publication() {
    use arkret_models_crypto::{KeyPackageUploadEntry, KeyPackagesUploadRequestBody};
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/keypackage-write-transcript-fixture.json",
    )
    .unwrap();
    let unsigned = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "upload_batch_required_fields")
        .unwrap()["unsigned_request"]
        .clone();
    let entry = unsigned["keypackages"][0].clone();
    let mut registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()
        .unwrap()
        .expect("this conformance test requires the formal spec checkout");
    let schema =
        arkret_schema_conformance::spec_json_artifact("schemas/keypackage-operations.schema.json")
            .unwrap();
    registry
        .register_fragment(
            "test:mls_keypackage_entry",
            schema,
            "#/$defs/keypackage_upload_entry",
        )
        .unwrap();
    registry
        .validate_value("test:mls_keypackage_entry", &entry)
        .unwrap();
    let original: KeyPackagesUploadRequestBody = serde_json::from_value(unsigned).unwrap();
    assert!(original.validate_shape().is_ok());
    for invalid in [
        "opaque-package",
        "ak:mls:kp:",
        "ak:mls:kp:01964137-0000-4000-8000-000000000001",
        "ak:mls:kp:01964137-0000-7000-7000-000000000001",
        "ak:mls:kp:01964137-0000-7000-c000-000000000001",
        "ak:mls:kp:01964137-0000-7000-8000-00000000000A",
        "ak:mls:kp:01964137-0000-7000-8000-000000000001x",
        "ak:mls:kp:01964137000070008000000000000001",
    ] {
        let mut wire = entry.clone();
        wire["keypackage_id"] = json!(invalid);
        assert!(
            registry
                .validate_value("test:mls_keypackage_entry", &wire)
                .is_err(),
            "{invalid}"
        );
        assert!(
            serde_json::from_value::<KeyPackageUploadEntry>(wire).is_err(),
            "{invalid}"
        );
        let mut body = original.clone();
        body.keypackages[0].keypackage_id = invalid.to_owned();
        assert!(body.validate_shape().is_err(), "{invalid}");
        assert!(
            serde_json::from_value::<KeyPackagesUploadRequestBody>(
                serde_json::to_value(&body).unwrap()
            )
            .is_err(),
            "{invalid}"
        );
    }
    let mut duplicate = original;
    duplicate.keypackages.push(duplicate.keypackages[0].clone());
    assert!(duplicate.validate_shape().is_err());
    assert!(
        serde_json::from_value::<KeyPackagesUploadRequestBody>(
            serde_json::to_value(duplicate).unwrap()
        )
        .is_err()
    );
}
