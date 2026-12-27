use serde_json::json;

use super::*;

fn service(name: &str) -> DidCoreId {
    DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap()
}

fn snapshot(n: u64) -> AccountErasureHomeSeal {
    let peers: Vec<_> = (0..n)
        .map(|i| AccountErasureAffectedPeerEntry {
            service_id: service(&format!("peer{i:04}")),
            mandatory_storage_boundaries: vec![],
        })
        .collect();
    let issued_at = "2026-08-07T00:01:00.000Z".parse::<Timestamp>().unwrap();
    let record_digest = Hash::new(canonical::sha256_digest(b"record")).unwrap();
    let mut manifest = AccountErasureAffectedPeerManifest {
        schema: AccountErasureAffectedPeerManifest::SCHEMA.into(),
        account_status_record_id: AccountStatusRecordId::from_record_digest([3; 32]),
        record_digest: record_digest.clone(),
        account_authority_id: service("origin"),
        account_id: AccountId::new(service("alice"), service("home")),
        status_sequence: 2,
        total_peer_count: n,
        peers_digest: Hash::new(canonical::canonical_sha256(&peers).unwrap()).unwrap(),
        issued_at,
        proof: AccountErasureAffectedPeerManifestProof {
            payload_digest: record_digest,
            verification_method: DidUrl::new("did:web:home.example#assertion").unwrap(),
            created_at: issued_at,
            // Only encoding is verified by the DTO. The holder verifies the signature.
            signature: arkret_canonical::base64url_encode([7; 64]),
        },
    };
    manifest.proof.payload_digest = manifest.payload_digest().unwrap();
    AccountErasureHomeSeal { manifest, peers }
}

fn refresh_digest(s: &mut AccountErasureHomeSeal) {
    s.manifest.peers_digest = Hash::new(canonical::canonical_sha256(&s.peers).unwrap()).unwrap();
    s.manifest.proof.payload_digest = s.manifest.payload_digest().unwrap();
}

#[test]
fn empty_home_seal_has_a_closed_domain_separated_unsigned_core() {
    let s = snapshot(0);
    let m = &s.manifest;
    let mut unsigned = serde_json::to_value(m).unwrap();
    unsigned.as_object_mut().unwrap().remove("proof");
    let bytes = canonical::canonical_json_bytes(&unsigned).unwrap();
    assert_eq!(
        m.proof.payload_digest.as_str(),
        canonical::sha256_digest(&bytes)
    );
    assert_eq!(
        m.canonical_proof_input().unwrap(),
        [
            b"ak.account_erasure_peer_manifest_proof.v1\n".as_slice(),
            bytes.as_slice()
        ]
        .concat()
    );
    assert_eq!(m.peers_digest.as_str(), canonical::sha256_digest(b"[]"));
    s.validate().unwrap();
    let mut bad = serde_json::to_value(&s).unwrap();
    bad["manifest"]["proof"]["domain"] = json!("unregistered");
    assert!(serde_json::from_value::<AccountErasureHomeSeal>(bad).is_err());
    let mut extra = serde_json::to_value(&s).unwrap();
    extra["manifest"]["page_count"] = json!(1);
    assert!(serde_json::from_value::<AccountErasureHomeSeal>(extra).is_err());
}

#[test]
fn rehashed_duplicate_peers_home_origin_and_unsorted_floors_are_invalid() {
    for name in ["home", "origin", "peer0001", "z"] {
        let mut s = snapshot(2);
        s.peers[0].service_id = service(name);
        refresh_digest(&mut s);
        assert!(s.validate().is_err());
    }
    let mut s = snapshot(1);
    s.peers[0].mandatory_storage_boundaries = vec![
        ErasureStorageBoundary::PushRoutes,
        ErasureStorageBoundary::BlobStore,
    ];
    refresh_digest(&mut s);
    assert!(s.validate().is_err());
    let mut s = snapshot(1);
    s.manifest.proof.created_at = "2026-08-07T00:02:00.000Z".parse().unwrap();
    assert!(s.validate().is_err());
}

fn receipt(m: &AccountErasureAffectedPeerManifest, issuer: &str, empty: bool) -> ErasureReceipt {
    let mut body = json!({
        "schema": ErasureReceipt::SCHEMA,
        "receipt_id": "ak:receipt:01970e58-0004-7000-8000-000000000001",
        "trigger": {"kind":"account_status_record","account_status_record_id":m.account_status_record_id},
        "issuer_id":service(issuer),
        "subject":{"kind":"principal","subject_ref":m.account_id.principal_id},
        "applicable_storage_boundaries":[],
        "outcome":"no_applicable_boundaries",
        "completed_at":"2026-08-07T00:02:00.000Z",
        "proofs":[{"verification_method":format!("did:web:{issuer}.example#assertion"),"signature":arkret_canonical::base64url_encode([8;64])}]
    });
    if !empty {
        body["outcome"] = json!("completed");
        body["scope"] = json!({"storage_boundary":"blob_store"});
        body["applicable_storage_boundaries"] = json!(["blob_store"]);
        body["erased_classes"] = json!([]);
    }
    serde_json::from_value(body).unwrap()
}

fn status() -> AccountErasureStatusResponseBody {
    let s = snapshot(1);
    let m = &s.manifest;
    let receipts = vec![
        receipt(m, "home", false),
        receipt(m, "origin", false),
        receipt(m, "peer0000", true),
    ];
    AccountErasureStatusResponseBody {
        application: serde_json::from_value(json!({
            "account_id":m.account_id, "request_id":"ak:request:019b0000-0000-7000-8000-000000000001",
            "recorded_at":"2026-08-07T00:00:00.000Z", "retention_expires_at":"2026-09-07T00:00:00.000Z"
        })).unwrap(),
        erasure_state: ErasureState::Completed,
        affected_peer_manifest: Some(s.manifest),
        peers:s.peers,
        total_receipt_count:receipts.len() as u64,
        receipts_digest:Hash::new(canonical::canonical_sha256(&receipts).unwrap()).unwrap(),
        receipts,
        has_more:false,
        next_cursor:None,
    }
}

fn update(page: &mut AccountErasureStatusResponseBody) {
    page.total_receipt_count = page.receipts.len() as u64;
    page.receipts_digest = evidence_digest(&page.receipts).unwrap();
    if let Some(m) = &mut page.affected_peer_manifest {
        m.peers_digest = evidence_digest(&page.peers).unwrap();
        m.proof.payload_digest = m.payload_digest().unwrap();
    }
}

fn coverage(page: &AccountErasureStatusResponseBody, origin: &DidCoreId) -> Result<bool> {
    AccountErasureStatusResponseBody::assemble(vec![page.clone()])?
        .validate_coverage(origin)
        .map(|cut| cut.erasure_complete)
}

#[test]
fn coverage_requires_all_winners_and_enforces_signed_floors() {
    let mut value = status();
    let origin = service("origin");
    assert!(coverage(&value, &origin).unwrap());
    assert!(coverage(&value, &service("other")).is_err());
    let bytes = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        serde_json::from_slice::<AccountErasureStatusResponseBody>(&bytes).unwrap(),
        value
    );
    value.peers[0]
        .mandatory_storage_boundaries
        .push(ErasureStorageBoundary::BlobStore);
    update(&mut value);
    assert!(coverage(&value, &origin).is_err());
    value.receipts[2] = receipt(
        value.affected_peer_manifest.as_ref().unwrap(),
        "peer0000",
        false,
    );
    update(&mut value);
    assert!(coverage(&value, &origin).unwrap());
    value.receipts[2]
        .applicable_storage_boundaries
        .push(ErasureStorageBoundary::PushRoutes);
    update(&mut value);
    assert!(coverage(&value, &origin).is_err());
    value.erasure_state = ErasureState::ErasurePending;
    assert!(!coverage(&value, &origin).unwrap());
    let sparse = AccountErasureStatusResponseBody::assemble(vec![value.clone()]).unwrap();
    assert!(!sparse.validate_coverage(&origin).unwrap().feedback_complete);
    let mut second = value.receipts[2].clone();
    second.scope.as_mut().unwrap().storage_boundary = ErasureStorageBoundary::PushRoutes;
    value.receipts.push(second);
    update(&mut value);
    assert!(coverage(&value, &origin).is_err());
    value.receipts[3].receipt_id = "ak:receipt:01970e58-0004-7000-8000-000000000002".into();
    value.erasure_state = ErasureState::Completed;
    update(&mut value);
    assert!(coverage(&value, &origin).unwrap());
    value.receipts.swap(2, 3);
    update(&mut value);
    assert!(coverage(&value, &origin).is_err());
}

#[test]
fn unsealed_status_cannot_complete_or_include_an_unrelated_issuer() {
    let origin = service("origin");
    let mut value = status();
    value.affected_peer_manifest = None;
    value.peers.clear();
    assert!(serde_json::to_vec(&value).is_err());
    value.erasure_state = ErasureState::ErasurePending;
    assert!(coverage(&value, &origin).is_err());
    value.receipts.pop();
    update(&mut value);
    assert!(!coverage(&value, &origin).unwrap());
    value.receipts[1].trigger = ErasureTrigger::AccountStatusRecord {
        account_status_record_id: AccountStatusRecordId::from_record_digest([4; 32]),
    };
    update(&mut value);
    assert!(coverage(&value, &origin).is_err());
    for state in [ErasureState::Accepted, ErasureState::Withdrawn] {
        let mut value = status();
        value.erasure_state = state;
        value.receipts.clear();
        update(&mut value);
        assert!(coverage(&value, &origin).is_err());
        value.affected_peer_manifest = None;
        value.peers.clear();
        assert!(!coverage(&value, &origin).unwrap());
        assert!(
            serde_json::to_value(value)
                .unwrap()
                .get("affected_peer_manifest")
                .is_none()
        );
    }
}

#[test]
fn same_service_identity_counts_once_and_still_requires_a_nonempty_manifest() {
    let mut value = status();
    let home = service("home");
    let m = value.affected_peer_manifest.as_mut().unwrap();
    m.account_authority_id = home.clone();
    let empty = receipt(m, "home", true);
    value.receipts.remove(1);
    update(&mut value);
    assert!(coverage(&value, &home).unwrap());
    value.receipts[0].outcome = ErasureAttemptOutcome::PartiallyCompleted;
    update(&mut value);
    assert!(coverage(&value, &home).is_err());
    value.receipts[0] = empty;
    update(&mut value);
    assert!(coverage(&value, &home).is_err());
}

fn pages() -> Vec<AccountErasureStatusResponseBody> {
    let mut last = status();
    let mut first = last.clone();
    first.receipts.clear();
    first.has_more = true;
    first.next_cursor = Some(arkret_wire::Cursor::new("ak:cursor:b3RoZXI").unwrap());
    last.peers.clear();
    let mut middle = last.clone();
    middle.receipts.truncate(1);
    middle.has_more = true;
    middle.next_cursor = Some(arkret_wire::Cursor::new("ak:cursor:bmV4dA").unwrap());
    last.receipts.remove(0);
    vec![first, middle, last]
}

#[test]
fn holder_assembly_requires_an_entire_frozen_cut_in_peer_then_receipt_order() {
    let assemble = AccountErasureStatusResponseBody::assemble;
    let evidence = assemble(pages()).unwrap();
    let coverage = evidence.validate_coverage(&service("origin")).unwrap();
    assert!(coverage.feedback_complete && coverage.erasure_complete);
    assert_eq!(evidence.receipts, status().receipts);
    assert!(assemble(vec![]).is_err());
    let mut truncated = pages();
    truncated.pop();
    assert!(assemble(truncated).is_err());
    let mut mixed = pages();
    mixed[1].erasure_state = ErasureState::ErasurePending;
    assert!(assemble(mixed).is_err());
    let mut swapped = pages();
    swapped.swap(0, 1);
    assert!(assemble(swapped).is_err());
    let mut repeated = pages();
    repeated[1].next_cursor = repeated[0].next_cursor.clone();
    assert!(assemble(repeated).is_err());
    let mut changed = pages();
    changed[1].receipts[0].proofs[0].signature = arkret_canonical::base64url_encode([9; 64]);
    assert!(assemble(changed).is_err());
    let mut empty = pages();
    empty[2].receipts.clear();
    assert!(assemble(empty).is_err());
    let mut duplicate = pages();
    duplicate[2].receipts[0] = duplicate[1].receipts[0].clone();
    assert!(assemble(duplicate).is_err());
    let mut full = status();
    full.has_more = true;
    assert!(serde_json::to_vec(&full).is_err());
    let mut invalid = serde_json::to_value(status()).unwrap();
    invalid["next_cursor"] = json!(null);
    assert!(serde_json::from_value::<AccountErasureStatusResponseBody>(invalid).is_err());
}

#[test]
fn evidence_size_is_measured_over_the_whole_canonical_page() {
    let mut oversized = status();
    oversized.receipts[0].scope.as_mut().unwrap().service_scope =
        Some("a".repeat(ERASURE_STATUS_MAX_PAGE_BYTES));
    assert!(oversized.validate_shape().is_err());
}

#[test]
fn invalid_page_poisons_the_assembler_even_after_an_otherwise_valid_prefix() {
    let mut chain = AccountErasureEvidenceAssembler::default();
    let mut pages = pages();
    chain.push(pages.remove(0)).unwrap();
    let mut altered = pages[0].clone();
    altered
        .affected_peer_manifest
        .as_mut()
        .unwrap()
        .proof
        .signature = arkret_canonical::base64url_encode([10; 64]);
    assert!(chain.push(altered).is_err());
    assert!(chain.push(pages.remove(0)).is_err());
    assert!(chain.finish().is_err());
}
