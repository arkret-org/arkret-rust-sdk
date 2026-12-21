use arkret_models_crypto::{KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody};
use arkret_schema_conformance::spec_json_artifact;
use serde_json::Value;

#[test]
fn original_signed_first_join_request_and_issued_batch_round_trip() {
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let allocation = &fixture["post_join_allocation"];
    let query: KeyPackagesClaimRequestBody =
        serde_json::from_value(allocation["claim"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&query).unwrap(), allocation["claim"]);
    query.validate_shape().unwrap();
    let outcome: KeyPackagesClaimResponseBody =
        serde_json::from_value(allocation["claim_outcome"].clone()).unwrap();
    outcome.validate_for_request(&query).unwrap();
    assert_eq!(
        serde_json::to_value(outcome).unwrap(),
        allocation["claim_outcome"]
    );
    let mut changed = allocation["claim"].clone();
    changed["mls_join_admission_receipt"]["reservation"]["post_join_claim_max_count"] =
        Value::from(2);
    assert!(serde_json::from_value::<KeyPackagesClaimRequestBody>(changed).is_err());
    let mut legacy = allocation["claim"].clone();
    let reservation = legacy["mls_join_admission_receipt"]["reservation"]
        .as_object_mut()
        .unwrap();
    let count = reservation.remove("post_join_claim_max_count").unwrap();
    reservation.insert("post_join_claim_limit".into(), count);
    assert!(serde_json::from_value::<KeyPackagesClaimRequestBody>(legacy).is_err());
    let mut without_consent = allocation["claim"].clone();
    without_consent["mls_join_admission_receipt"]["reservation"]
        .as_object_mut()
        .unwrap()
        .remove("post_join_claim_max_count");
    assert!(serde_json::from_value::<KeyPackagesClaimRequestBody>(without_consent).is_err());
    let mut changed = query;
    changed.target_membership_commit_id = None;
    assert!(changed.validate_shape().is_err());
}

#[test]
fn reservation_distinguishes_a_new_device_signature_on_the_same_event() {
    use arkret_models_crypto::MlsJoinReservation;
    use arkret_wire::Event;

    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let case = &fixture["resigned_member_events"]["cases"][0];
    let mut event = fixture["reserved_member_event"].clone();
    let original = fixture["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "rejoin_join_signed_receipt")
        .unwrap();
    let mut reservation: MlsJoinReservation =
        serde_json::from_value(original["instance"]["reservation"].clone()).unwrap();
    let original_event: Event = serde_json::from_value(event.clone()).unwrap();
    reservation.join_event_envelope_digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&original_event).unwrap())
            .unwrap();
    reservation.verify_member_event(&original_event).unwrap();
    event["producer_proof"] = case["producer_proof"].clone();
    let resigned: Event = serde_json::from_value(event).unwrap();
    assert_eq!(resigned.event_id, reservation.join_event_ref);
    assert!(reservation.verify_member_event(&resigned).is_err());
    let mut replacement: MlsJoinReservation =
        serde_json::from_value(case["new_reservation"].clone()).unwrap();
    replacement.join_event_envelope_digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&resigned).unwrap()).unwrap();
    replacement.verify_member_event(&resigned).unwrap();
    assert_ne!(replacement.admission_id, reservation.admission_id);
}

#[test]
fn existing_member_claim_binds_the_private_authorization_to_both_transcripts() {
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let case = &fixture["existing_member_leaf_allocation"];
    let mut request: KeyPackagesClaimRequestBody =
        serde_json::from_value(case["first_claim"].clone()).unwrap();
    request.validate_shape().unwrap();
    assert_eq!(serde_json::to_value(&request).unwrap(), case["first_claim"]);
    let outcome: KeyPackagesClaimResponseBody =
        serde_json::from_value(case["first_outcome"].clone()).unwrap();
    outcome.validate_shape().unwrap();
    outcome.validate_for_request(&request).unwrap();
    let mut unrelated = request.clone();
    unrelated.expires_at += jiff::SignedDuration::from_secs(1);
    assert!(outcome.validate_for_request(&unrelated).is_err());
    let mut clipped = outcome;
    clipped.claim_receipt.expires_at -= jiff::SignedDuration::from_secs(1);
    for record in &mut clipped.claims {
        record.claim_attestation.expires_at =
            record.expires_at.min(clipped.claim_receipt.expires_at);
    }
    clipped.claim_receipt.claims_digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&clipped.claims).unwrap())
            .unwrap();
    clipped.validate_for_request(&request).unwrap();
    clipped.claim_receipt.expires_at = request.expires_at + jiff::SignedDuration::from_secs(1);
    assert!(clipped.validate_for_request(&request).is_err());
    request.leaf_allocation.as_mut().unwrap().committer =
        request.leaf_allocation.as_ref().unwrap().target.clone();
    assert!(request.validate_shape().is_err());
}

#[test]
fn leaf_allocation_shape_binds_the_agent_committer_to_its_source_station() {
    use arkret_models_crypto::PeerKeyPackageRequesterAuthorization;
    use arkret_wire::{DidUrl, EndpointId, NonEmptyString};

    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let mut request: KeyPackagesClaimRequestBody =
        serde_json::from_value(fixture["existing_member_leaf_allocation"]["first_claim"].clone())
            .unwrap();
    let account = request.requester_account_id.take().unwrap();
    let PeerKeyPackageRequesterAuthorization::Device {
        device_authorize_event_id,
        signed_at,
        mut signature,
        ..
    } = request.requester_authorization
    else {
        panic!("expected a device-authorized source fixture")
    };

    let method = DidUrl::new("did:webvh:z6mkfixture:alice.example#runtime".to_owned()).unwrap();
    signature.kid = NonEmptyString::new(method.as_str()).unwrap();
    request.requester_authorization = PeerKeyPackageRequesterAuthorization::Agent {
        verification_method: method.clone(),
        requester_agent_id: account.principal_id,
        agent_key_authorize_event_id: device_authorize_event_id,
        signed_at,
        signature,
    };
    let grant = request.leaf_allocation.as_mut().unwrap();
    grant.committer.verification_method = method.clone();
    grant.committer.endpoint = EndpointId::AgentRuntime {
        verification_method: method,
    };

    request.validate_shape().unwrap();

    let mut other_station = request.clone();
    other_station.service_binding.source_id = request.service_binding.destination_id.clone();
    assert!(other_station.validate_shape().is_err());

    let other_agent = request
        .target_account_id
        .as_ref()
        .unwrap()
        .principal_id
        .clone();
    let PeerKeyPackageRequesterAuthorization::Agent {
        requester_agent_id, ..
    } = &mut request.requester_authorization
    else {
        unreachable!()
    };
    assert_ne!(*requester_agent_id, other_agent);
    *requester_agent_id = other_agent;
    assert!(request.validate_shape().is_err());
}

#[test]
fn restored_negative_finality_uses_the_original_request_without_the_allocated_batch() {
    use arkret_models_crypto::PeerKeyPackagesClaimQueryResponseBody;
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let original = &fixture["existing_member_leaf_allocation"];
    let wire = &original["unaccepted_recovery"]["peer_response"];
    let response: PeerKeyPackagesClaimQueryResponseBody =
        serde_json::from_value(wire.clone()).unwrap();
    response.validate_command_shape().unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), *wire);
    let receipt = response.terminal_receipt.unwrap();
    assert_eq!(
        receipt.request_digest.as_str(),
        arkret_canonical::canonical_sha256(&original["first_claim"]).unwrap()
    );
    let mut mismatch = wire.clone();
    mismatch["terminal_receipt"]["terminal_state"] = Value::from("never_claimed");
    let mismatch: PeerKeyPackagesClaimQueryResponseBody = serde_json::from_value(mismatch).unwrap();
    assert!(mismatch.validate_shape().is_err());
}

#[test]
fn finality_query_distinguishes_pending_from_the_governance_proof() {
    use arkret_wire::MlsClaimFinalityResponseBody;
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let original = &fixture["existing_member_leaf_allocation"];
    let proof = &original["unaccepted_recovery"]["governance_proof"];
    let wire = serde_json::json!({"proof": proof});
    let response: MlsClaimFinalityResponseBody = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), wire);
    let MlsClaimFinalityResponseBody::Proof { proof } = response else {
        panic!("missing proof")
    };
    assert_eq!(
        serde_json::to_value(&proof.claim_attestation).unwrap(),
        original["first_outcome"]["claims"][0]["claim_attestation"]
    );
    assert!(
        proof
            .signing_bytes()
            .unwrap()
            .starts_with(b"ak.mls_claim_finality.v1\n")
    );
    assert!(
        serde_json::from_value::<MlsClaimFinalityResponseBody>(
            serde_json::json!({"pending": true})
        )
        .is_ok()
    );
    for bad in [
        serde_json::json!({"pending": false}),
        serde_json::json!({"pending":true,"proof":proof}),
    ] {
        assert!(serde_json::from_value::<MlsClaimFinalityResponseBody>(bad).is_err());
    }
}

#[test]
fn closed_batch_receipts_round_trip_without_reopening_an_allocation() {
    use arkret_models_crypto::PeerKeyPackagesClaimQueryResponseBody;
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let responses = fixture["closed_batch_recovery"]["signed_responses"]
        .as_array()
        .unwrap();
    assert_eq!(responses.len(), 3);
    for wire in responses {
        let response: PeerKeyPackagesClaimQueryResponseBody =
            serde_json::from_value(wire.clone()).unwrap();
        response.validate_command_shape().unwrap();
        assert_eq!(serde_json::to_value(&response).unwrap(), *wire);
        let mut mismatch = wire.clone();
        mismatch["terminal_receipt"]["terminal_state"] = Value::from("unaccepted_expired");
        let invalid: PeerKeyPackagesClaimQueryResponseBody =
            serde_json::from_value(mismatch).unwrap();
        assert!(invalid.validate_shape().is_err());
    }
}

#[test]
fn directed_acceptance_binds_the_complete_envelope_account_without_a_payload_mirror() {
    use arkret_models_crypto::MlsJoinReservation;
    use arkret_wire::{Event, InviteId};
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let mut reservation: MlsJoinReservation = serde_json::from_value(
        fixture["resigned_member_events"]["cases"][0]["new_reservation"].clone(),
    )
    .unwrap();
    let mut body = fixture["reserved_member_event"].clone();
    body["actor_id"] = serde_json::to_value(&reservation.target.actor_id).unwrap();
    body["kind"] = Value::from("ak.invite.accept");
    body["payload"] = serde_json::json!({
        "invite_id": InviteId::from_event_id(&reservation.join_event_ref),
        "expected_state": "pending"
    });
    let mut event: Event = serde_json::from_value(body).unwrap();
    event.event_id = event
        .derive_event_id_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    reservation.join_event_ref = event.event_id.clone();
    reservation.join_event_envelope_digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&event).unwrap()).unwrap();
    reservation.verify_member_event(&event).unwrap();
    reservation.target.actor_id = reservation.committer.actor_id.clone();
    assert!(reservation.verify_member_event(&event).is_err());
}

#[test]
fn timeout_cut_binds_single_use_reservation_and_requires_no_add_or_leaf() {
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let a = &fixture["post_join_allocation"];
    let receipt: arkret_wire::MlsJoinAdmissionReceipt =
        serde_json::from_value(a["claim"]["mls_join_admission_receipt"].clone()).unwrap();
    assert!(receipt.reservation.timeout_authorization.is_some());
    let raw = &a["compensation_forward"]["atomic_submission"]["membership_compensation_evidence"]["mls_join_timeout_compensation"];
    let mut cut: arkret_wire::MlsJoinTimeoutCompensation =
        serde_json::from_value(raw.clone()).unwrap();
    cut.validate_shape().unwrap();
    assert_eq!(
        serde_json::to_value(&cut.join_commit_id).unwrap(),
        a["claim"]["target_membership_commit_id"]
    );
    assert!(cut.checked_at >= receipt.reservation.expires_at);
    cut.active_leaf_count = 1;
    assert!(cut.validate_shape().is_err());
    cut.active_leaf_count = 0;
    cut.admitted_add_count = 1;
    assert!(cut.validate_shape().is_err());
    let mut legacy = raw.clone();
    legacy["claim_id"] = serde_json::json!("retired");
    assert!(serde_json::from_value::<arkret_wire::MlsJoinTimeoutCompensation>(legacy).is_err());
}

#[test]
fn original_issuer_query_binds_all_three_join_outcomes() {
    assert_eq!(
        arkret_wire::ServiceOperationId::PeerMlsJoinFinalityReadResolveV1.as_str(),
        "ak.peer.mls.join_finality.read.resolve.v1"
    );
    use arkret_wire::{MlsJoinFinalityRequestBody, MlsJoinFinalityResponseBody};
    let f = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let a = &f["post_join_allocation"];
    let request: MlsJoinFinalityRequestBody = serde_json::from_value(serde_json::json!({
        "join_commit_id":a["accepted_join_ref"],
        "admission_id":a["claim"]["mls_join_admission_receipt"]["reservation"]["admission_id"],
        "claim_attestation":a["claim_outcome"]["claims"][0]["claim_attestation"]
    }))
    .unwrap();
    request.validate().unwrap();
    for name in ["admitted_add", "compensated_timeout_remove", "superseded"] {
        let response: MlsJoinFinalityResponseBody = serde_json::from_value(serde_json::json!({
            "terminal_receipt":a["join_claim_terminal_receipts"][name]
        }))
        .unwrap();
        response.validate_for_request(&request).unwrap();
        let mut other = request.clone();
        other.join_commit_id = arkret_wire::StreamCommitId::from_digest([42; 32]);
        assert!(response.validate_for_request(&other).is_err());
    }
    assert!(
        serde_json::from_value::<MlsJoinFinalityResponseBody>(serde_json::json!({"pending":false}))
            .is_err()
    );
}
