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
    assert_eq!(
        serde_json::to_value(query.target_membership_commit_id).unwrap(),
        allocation["accepted_join_ref"]
    );
}

#[test]
// ak.self.mls.first_leaf.command.reconcile.v1 binds the same signed leaf as the subsequent claim.
// ak.peer.mls.first_leaf.command.reconcile.v1 binds the same signed leaf as the subsequent claim.
fn existing_member_claim_binds_the_private_authorization_to_both_transcripts() {
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let case = &fixture["existing_member_leaf_allocation"];
    let mut request: KeyPackagesClaimRequestBody =
        serde_json::from_value(case["first_claim"].clone()).unwrap();
    request.validate_shape().unwrap();
    assert_eq!(serde_json::to_value(&request).unwrap(), case["first_claim"]);
    let leaf = request.leaf_allocation.as_deref().unwrap();
    let mut delivery = arkret_wire::MlsFirstLeafRequestBody {
        realm_id: leaf.effective_scope.realm_id().unwrap().clone(),
        target_membership_commit_id: leaf.target_membership_commit_id.clone(),
        caller: leaf.target.clone(),
        leaf_allocation: Some(Box::new(leaf.clone())),
    };
    delivery.validate().unwrap();
    delivery.validate_response(leaf).unwrap();
    delivery.leaf_allocation = None;
    delivery.validate().unwrap();
    delivery.validate_response(leaf).unwrap();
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
    assert!(matches!(
        request.leaf_allocation.take().unwrap().committer,
        arkret_wire::MlsLeafCommitter::Current(_)
    ));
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
fn timeout_cut_binds_single_use_grant_and_requires_no_add_or_leaf() {
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let a = &fixture["post_join_allocation"];
    let receipt: arkret_wire::MlsJoinKeypackageGrant =
        serde_json::from_value(a["grant"].clone()).unwrap();
    assert_eq!(receipt.post_join_claim_max_count, 1);
    let raw = &a["internal_compensation"]["membership_compensation_evidence"]["mls_join_timeout_compensation"];
    let mut cut: arkret_wire::MlsJoinTimeoutCompensation =
        serde_json::from_value(raw.clone()).unwrap();
    cut.validate_shape().unwrap();
    assert_eq!(
        serde_json::to_value(&cut.join_commit_id).unwrap(),
        a["claim"]["target_membership_commit_id"]
    );
    assert!(cut.checked_at >= receipt.expires_at);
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
