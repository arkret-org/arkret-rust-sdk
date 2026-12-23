use serde_json::json;

use super::*;

fn vector(name: &str) -> Value {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/session-grant-issuance-fixture.json",
    )
    .unwrap();
    fixture["accepted_vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap()
        .clone()
}

fn human_grant_value() -> Value {
    let mut value = vector("issuer_a_standard")["metadata"].clone();
    value["revocation_ref"] = json!("issuer-ledger:1");
    value
}

fn request_value() -> Value {
    let row = vector("issuer_a_standard");
    json!({"session_grant": row["session_grant"], "audience_id": row["metadata"]["audience_id"]})
}

fn outcome() -> SessionGrantValidationResponseBody {
    SessionGrantValidationResponseBody {
        active: true,
        status: SessionGrantAdminIntrospectionStatus::Active,
        evaluated_at: Some(
            serde_json::from_value(human_grant_value()["not_before"].clone()).unwrap(),
        ),
        proof_required: false,
        one_time_use_consumed: false,
        grant: Some(serde_json::from_value(human_grant_value()).unwrap()),
    }
}

#[test]
fn introspection_keeps_exact_secret_and_management_xor_closed() {
    let exact = request_value();
    let parsed: SessionGrantValidationInput = serde_json::from_value(exact.clone()).unwrap();
    assert!(matches!(parsed, SessionGrantValidationInput::BySecret(_)));
    assert_eq!(serde_json::to_value(parsed).unwrap(), exact);
    let id = human_grant_value()["id"].clone();
    assert!(matches!(
        serde_json::from_value::<SessionGrantValidationInput>(json!({"id":id})).unwrap(),
        SessionGrantValidationInput::ById(_)
    ));
    for invalid in [
        json!({}),
        json!({"session_grant":exact["session_grant"]}),
        json!({"id":id,"session_grant":exact["session_grant"],"audience_id":exact["audience_id"]}),
        json!({"grant_jwt":exact["session_grant"],"audience_id":exact["audience_id"]}),
    ] {
        assert!(serde_json::from_value::<SessionGrantValidationInput>(invalid).is_err());
    }
}

#[test]
fn metadata_roundtrip_uses_one_strict_identity_type() {
    let value = human_grant_value();
    let parsed: SessionGrantValidationMetadata = serde_json::from_value(value.clone()).unwrap();
    parsed.human_device_authorization_selector().unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), value);
    for (field, replacement) in [
        ("unknown", json!(true)),
        ("cnf_jkt", json!("A".repeat(43))),
        ("device_binding", Value::Null),
        ("revoked_at", Value::Null),
    ] {
        let mut invalid = value.clone();
        invalid[field] = replacement;
        assert!(serde_json::from_value::<SessionGrantValidationMetadata>(invalid).is_err());
    }
}

#[test]
fn active_result_requires_metadata_and_consistent_current_status() {
    outcome().validate().unwrap();
    let mut missing = outcome();
    missing.grant = None;
    assert!(missing.validate().is_err());
    let mut revoked = outcome();
    revoked.status = SessionGrantAdminIntrospectionStatus::Revoked;
    assert!(revoked.validate().is_err());
    let mut consumed = outcome();
    consumed.one_time_use_consumed = true;
    assert!(consumed.validate().is_err());
    let mut proof = outcome();
    proof.proof_required = true;
    assert!(proof.validate().is_err());
    let mut revoked = outcome();
    let revoked_at = revoked.grant.as_ref().unwrap().metadata.not_before;
    revoked.grant.as_mut().unwrap().revoked_at = Some(revoked_at);
    assert!(revoked.validate().is_err());
}

#[test]
fn authenticated_issuer_sample_is_mandatory_only_for_active_exact_queries() {
    let request: SessionGrantValidationInput = serde_json::from_value(request_value()).unwrap();
    let mut result = outcome();
    let metadata = result.grant.as_ref().unwrap().metadata.clone();
    let by_id = SessionGrantValidationInput::ById(SessionGrantValidationById {
        id: metadata.id.clone(),
        audience_id: None,
        proof: None,
    });
    assert!(result.validate_for(&request).is_ok());
    assert!(result.validate_for(&by_id).is_err());
    result.evaluated_at = Some(metadata.expires_at);
    assert!(result.validate_for(&request).is_err());
    result.evaluated_at = None;
    assert!(result.validate_for(&request).is_err());
    assert!(result.validate_for(&by_id).is_ok());
    for (delta, valid) in [(525, true), (30000, true), (30001, false)] {
        let at = metadata.not_before - jiff::SignedDuration::from_millis(delta);
        assert_eq!(
            metadata
                .validate_active_issuance(
                    &metadata.grant_ref(),
                    &metadata.account_id,
                    &metadata.audience_id,
                    at
                )
                .is_ok(),
            valid
        );
        assert!(
            metadata
                .validate_request_binding(
                    &metadata.grant_ref(),
                    &metadata.account_id,
                    &metadata.audience_id,
                    at
                )
                .is_err()
        );
    }
}

#[test]
fn issuer_binding_and_management_results_cannot_authorize_another_secret() {
    let response = outcome();
    let grant = response.grant.as_ref().unwrap().metadata.clone();
    let request: SessionGrantValidationInput = serde_json::from_value(request_value()).unwrap();
    let secret: SessionGrantSecret =
        serde_json::from_value(request_value()["session_grant"].clone()).unwrap();
    let result = SessionGrantValidationBinding::from_authenticated_response(
        &request,
        &grant.issuer_id,
        response,
    )
    .unwrap();
    result
        .validate_request_binding(
            &secret,
            &grant.issuer_id,
            &grant.account_id,
            &grant.audience_id,
            grant.not_before,
        )
        .unwrap();
    let management = SessionGrantValidationInput::ById(SessionGrantValidationById {
        id: grant.id.clone(),
        audience_id: Some(grant.audience_id.clone()),
        proof: None,
    });
    assert!(
        SessionGrantValidationBinding::from_authenticated_response(
            &management,
            &grant.issuer_id,
            outcome()
        )
        .is_err()
    );
    assert!(
        result
            .validate_request_binding(
                &secret,
                &"ak:did_core:web:another-issuer.example".parse().unwrap(),
                &grant.account_id,
                &grant.audience_id,
                grant.not_before
            )
            .is_err()
    );
    assert!(
        result
            .validate_request_binding(
                &SessionGrantSecret::from_bytes([9; 32]),
                &grant.issuer_id,
                &grant.account_id,
                &grant.audience_id,
                grant.not_before
            )
            .is_err()
    );
    assert!(
        result
            .validate_request_binding(
                &secret,
                &grant.issuer_id,
                &grant.account_id,
                &grant.audience_id,
                grant.expires_at
            )
            .is_err()
    );
}

#[test]
fn holder_confirmation_binds_full_issuer_ref_and_ascii_secret_digest() {
    let row = vector("issuer_a_standard");
    let secret: SessionGrantSecret = serde_json::from_value(row["session_grant"].clone()).unwrap();
    let metadata: SessionGrantMetadata = serde_json::from_value(row["metadata"].clone()).unwrap();
    let proof = SessionGrantHolderProofClaims {
        context: SessionGrantHolderProofContext::V1,
        session_grant_ref: metadata.grant_ref(),
        session_grant_digest: Hash::new(canonical::sha256_digest(secret.as_str().as_bytes()))
            .unwrap(),
        audience_id: metadata.audience_id.clone(),
        challenge: "one-server-challenge".into(),
        issued_at: metadata.not_before,
        expires_at: metadata.not_before + jiff::SignedDuration::from_secs(60),
    };
    proof
        .validate_binding(
            &metadata.grant_ref(),
            &secret,
            &metadata.audience_id,
            "one-server-challenge",
            metadata.not_before,
        )
        .unwrap();
    let mut other = metadata.grant_ref();
    other.issuer_id = "ak:did_core:web:other.example".parse().unwrap();
    assert!(
        proof
            .validate_binding(
                &other,
                &secret,
                &metadata.audience_id,
                "one-server-challenge",
                metadata.not_before
            )
            .is_err()
    );
    assert!(
        proof
            .validate_binding(
                &metadata.grant_ref(),
                &SessionGrantSecret::from_bytes([9; 32]),
                &metadata.audience_id,
                "one-server-challenge",
                metadata.not_before
            )
            .is_err()
    );
}

#[test]
fn auth_logout_carries_the_exact_opaque_secret_and_closed_reason() {
    let request = request_value();
    let value = json!({"session_grant":request["session_grant"],"reason_code":"account_logout",
        "logout_request_digest":format!("sha256:{}","1".repeat(64)),"validated_at":"2026-08-08T12:00:00.000Z"});
    let decoded: AuthenticationSessionTerminationInput =
        serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), value);
    let mut invalid = value.clone();
    invalid["reason_code"] = json!("other");
    assert!(serde_json::from_value::<AuthenticationSessionTerminationInput>(invalid).is_err());
    let mut invalid = value;
    let secret = invalid
        .as_object_mut()
        .unwrap()
        .remove("session_grant")
        .unwrap();
    invalid["grant_jwt"] = secret;
    assert!(serde_json::from_value::<AuthenticationSessionTerminationInput>(invalid).is_err());
}
