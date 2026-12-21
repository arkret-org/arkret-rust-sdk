//! Exercise the published Event and MLS escrow signatures through SDK verifiers.
use arkret_identity::mls_join_delegation::verify_mls_join_timeout_compensation_signature;
use arkret_schema_conformance::spec_json_artifact;
use arkret_signatures::{
    PublicKeyMaterial, verify_ed25519_raw_transcript_signature, verify_event_producer_proof,
};
use arkret_wire::{Event, MlsJoinClaimTerminalReceipt, MlsJoinTimeoutCompensation};
use serde_json::{Value, json};

fn public_key(row: &Value) -> [u8; 32] {
    let hex = row["public_key_hex"].as_str().unwrap();
    assert_eq!(hex.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn verify_original(row: &Value, input: Value) {
    let name = &row["case_id"];
    let event: Event = serde_json::from_value(input).unwrap_or_else(|err| panic!("{name}: {err}"));
    assert_eq!(
        event.event_id.as_str(),
        row["expected_event_id"].as_str().unwrap(),
        "{name}"
    );
    assert_eq!(
        event
            .producer_proof
            .as_ref()
            .unwrap()
            .ed25519_signature()
            .unwrap(),
        row["expected_signature"].as_str().unwrap(),
        "{name}"
    );
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: public_key(row).to_vec(),
    };
    verify_event_producer_proof(&event, &key, arkret_canonical::DigestSuite::Sha256)
        .unwrap_or_else(|err| panic!("{name}: {err}"));
}

#[test]
fn published_event_originals_match_their_content_ids_and_raw_signatures() {
    let suite = spec_json_artifact("fixtures/event-acceptance-fixture.json").unwrap();
    let cases = suite["event_cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for row in cases {
        verify_original(row, row["input"].clone());
    }
}

#[test]
fn published_root_events_verify_with_the_registered_source_payloads() {
    let suite = spec_json_artifact("fixtures/crypto-signature-fixture.json").unwrap();
    let cases = suite["event_cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for row in cases {
        let (path, pointer) = row["source"].as_str().unwrap().split_once('#').unwrap();
        let source = spec_json_artifact(path).unwrap();
        let object = source.pointer(pointer).unwrap();
        let actor = object.get("actor_id").cloned().unwrap_or_else(|| {
            json!({
                "kind":"account", "account_id": object["account_id"]
            })
        });
        // These are transcript KATs, not admission examples. In particular
        // root_device_authorize uses a synthetic realm_genesis scope.
        let body = json!({
            "actor_id":actor, "kind":row["event_kind"], "scope_ref":row["scope_ref"],
            "created_at":row["created_at"], "payload":object.get("payload").unwrap_or(object),
        });
        let bytes = arkret_canonical::canonical_json_bytes(&body).unwrap();
        let suite = arkret_canonical::DigestSuite::Sha256;
        let digest = arkret_canonical::digest_bytes(suite, &bytes);
        let id = arkret_wire::EventId::from_digest(suite, digest);
        assert_eq!(id.as_str(), row["expected_event_id"].as_str().unwrap());
        let proof = serde_json::from_value(json!({
            "created_at":row["created_at"], "verification_method":row["verification_method"],
            "signature":row["expected_signature"]
        }))
        .unwrap();
        let key = PublicKeyMaterial::Ed25519Raw {
            bytes: public_key(row).to_vec(),
        };
        let actor = serde_json::from_value(actor).unwrap();
        arkret_signatures::verify_ed25519_event_proof(&proof, &bytes, &actor, &key)
            .unwrap_or_else(|err| panic!("{}: {err}", row["name"]));
    }
}

#[test]
fn timeout_and_terminal_signatures_cover_the_registered_domains_and_complete_carriers() {
    let suite = spec_json_artifact("fixtures/crypto-signature-fixture.json").unwrap();
    let timeout = &suite["transcript_kats"]["ak.mls_join_timeout_compensation.v1"];
    let terminal = &suite["transcript_kats"]["ak.mls_join_claim_terminal_receipt.v1"];
    let mut escrow: MlsJoinTimeoutCompensation =
        serde_json::from_value(timeout["carrier"].clone()).unwrap();
    let receipt: MlsJoinClaimTerminalReceipt =
        serde_json::from_value(terminal["carrier"].clone()).unwrap();
    assert_eq!(escrow.join_commit_id, receipt.join_commit_id);
    assert_eq!(escrow.realm_id, receipt.realm_id);
    assert_eq!(escrow.keypackage_ref, receipt.keypackage_ref);
    assert_eq!(escrow.claim_id, receipt.claim_id);
    for (row, bytes, signature) in [
        (
            timeout,
            escrow.signing_bytes().unwrap(),
            escrow.signature.as_str(),
        ),
        (
            terminal,
            receipt.signing_bytes().unwrap(),
            receipt.signature.as_str(),
        ),
    ] {
        assert_eq!(
            arkret_canonical::sha256_digest(&bytes),
            format!("sha256:{}", row["input_sha256"].as_str().unwrap())
        );
        let key = PublicKeyMaterial::Ed25519Raw {
            bytes: public_key(row).to_vec(),
        };
        verify_ed25519_raw_transcript_signature(&bytes, signature, &key).unwrap();
        let (_, json) = bytes.split_at(bytes.iter().position(|b| *b == b'\n').unwrap() + 1);
        assert!(verify_ed25519_raw_transcript_signature(json, signature, &key).is_err());
        let wrong_domain = [b"ak.event_proof.v1\n".as_slice(), json].concat();
        assert!(verify_ed25519_raw_transcript_signature(&wrong_domain, signature, &key).is_err());
    }
    let author = public_key(timeout);
    verify_mls_join_timeout_compensation_signature(&escrow, &author).unwrap();
    let mut wrong_key = author;
    wrong_key[0] ^= 1;
    assert!(verify_mls_join_timeout_compensation_signature(&escrow, &wrong_key).is_err());
    escrow.verification_method = receipt.verification_method;
    assert!(verify_mls_join_timeout_compensation_signature(&escrow, &author).is_err());
}

/// Use the published single-use reservation shape, with an independent author
/// and fresh signatures. Published fixture keys are forbidden on submission.
#[test]
fn reserved_membership_precedes_claim_and_optional_compensation_is_always_verified() {
    use arkret_canonical::{DigestSuite, canonical_sha256};
    use arkret_identity::mls_join_delegation::{
        verify_mls_join_delegation_author, verify_reserved_membership_author,
    };
    use arkret_signatures::keypackages::sign_keypackage_signing_input;
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    use arkret_wire::{
        AuthoredEvent, Base64UrlString, DidUrl, EventAdmissionSubmission, Hash,
        MlsJoinAdmissionReceipt,
    };
    use jiff::SignedDuration;
    let fixture = spec_json_artifact("fixtures/mls-roster-authority-fixture.json").unwrap();
    let allocation = &fixture["post_join_allocation"];
    let mut receipt: MlsJoinAdmissionReceipt =
        serde_json::from_value(allocation["claim"]["mls_join_admission_receipt"].clone()).unwrap();
    let mut event = fixture["reserved_member_event"].clone();
    event["actor_id"]["account_id"]["principal_id"] = json!("ak:did_core:web:member.arkret.org");
    event["payload"]["member_actor_id"] = event["actor_id"].clone();
    event.as_object_mut().unwrap().remove("producer_proof");
    let mut event: Event = serde_json::from_value(event).unwrap();
    event
        .refresh_content_bound_identity_with_digest_suite(DigestSuite::Sha256)
        .unwrap();
    let mut authored =
        AuthoredEvent::finalize_with_digest_suite(event, DigestSuite::Sha256).unwrap();
    let method =
        DidUrl::new("did:web:member.arkret.org#ak:device:01904100-0000-7000-8000-00000000aa11")
            .unwrap();
    let signer = Ed25519DetachedJwsSigner::from_seed([173; 32], method.as_str());
    let public = signer.verifying_key().to_bytes();
    let created = authored.created_at;
    sign_event(
        &mut authored,
        &signer,
        SignEventOptions::new().with_created_at(created),
    )
    .unwrap();
    let mut submission = EventAdmissionSubmission::new(authored.into_event());
    let reservation = &mut receipt.reservation;
    reservation.join_event_ref = submission.event.event_id.clone();
    reservation.join_event_envelope_digest =
        Hash::new(canonical_sha256(&submission.event).unwrap()).unwrap();
    reservation.target.actor_id = submission.event.actor_id.clone();
    reservation.target.verification_method = method.clone();
    reservation.signature = sign_keypackage_signing_input(
        &[173; 32],
        method.as_str(),
        &reservation.signing_bytes().unwrap(),
    )
    .unwrap();
    let commitment = &mut receipt.commitment;
    commitment.reservation_digest = Hash::new(canonical_sha256(&reservation).unwrap()).unwrap();
    commitment.signature = sign_keypackage_signing_input(
        &[174; 32],
        reservation.committer.verification_method.as_str(),
        &commitment.signing_bytes().unwrap(),
    )
    .unwrap();
    let outcome = &mut receipt.receipt;
    outcome.commitment_digest = Hash::new(canonical_sha256(&commitment).unwrap()).unwrap();
    outcome.signature = sign_keypackage_signing_input(
        &[175; 32],
        outcome.signature.kid.as_str(),
        &outcome.signing_bytes().unwrap(),
    )
    .unwrap();
    let issued = outcome.issued_at;
    let expires = reservation.expires_at;
    submission.mls_join_admission_receipt = Some(Box::new(receipt));
    let verify =
        |unit: &EventAdmissionSubmission, at| verify_reserved_membership_author(unit, &public, at);
    verify(&submission, issued).unwrap();
    assert!(verify_mls_join_delegation_author(&submission, &public, issued).is_err());
    assert!(verify(&submission, issued - SignedDuration::from_millis(1)).is_err());
    assert!(verify(&submission, expires).is_err());
    assert!(verify_reserved_membership_author(&submission, &[0; 32], issued).is_err());
    let mut forged = submission.clone();
    forged
        .mls_join_admission_receipt
        .as_mut()
        .unwrap()
        .reservation
        .post_join_claim_max_count = Some(2);
    assert!(forged.validate().is_err());
    let mut escrow: MlsJoinTimeoutCompensation =
        serde_json::from_value(allocation["timeout_compensation"].clone()).unwrap();
    escrow.verification_method = method;
    escrow.signature =
        Base64UrlString::new(signer.sign_raw_base64url(&escrow.signing_bytes().unwrap())).unwrap();
    submission.mls_join_timeout_compensation = Some(Box::new(escrow));
    assert!(submission.validate().is_err());
    let mut claim: arkret_wire::KeyPackageClaimAttestation = serde_json::from_value(
        allocation["claim_outcome"]["claims"][0]["claim_attestation"].clone(),
    )
    .unwrap();
    // This test verifies the author's key only. C's proof is verified separately at G.
    claim.actor_id = submission.event.actor_id.clone();
    submission.post_join_claim_attestation = Some(Box::new(claim));
    let mut orphan_claim = submission.clone();
    orphan_claim.mls_join_timeout_compensation = None;
    assert!(orphan_claim.validate().is_err());
    let mut unrelated = submission.clone();
    unrelated
        .post_join_claim_attestation
        .as_mut()
        .unwrap()
        .target_membership_commit_id = None;
    assert!(unrelated.validate().is_err());
    verify(&submission, issued).unwrap();
    verify_mls_join_delegation_author(&submission, &public, issued).unwrap();
    let mut orphan = submission.clone();
    orphan.mls_join_admission_receipt = None;
    assert!(orphan.validate().is_err());
    submission
        .mls_join_timeout_compensation
        .as_mut()
        .unwrap()
        .allocated_leaf_index += 1;
    submission.validate().unwrap();
    assert!(verify(&submission, issued).is_err());
}
