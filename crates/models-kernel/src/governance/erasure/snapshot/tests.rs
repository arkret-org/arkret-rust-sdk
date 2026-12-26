use serde_json::json;

use super::*;

fn service(name: &str) -> DidCoreId {
    DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap()
}

fn snapshot(n: u64) -> AccountErasureAffectedPeerSnapshot {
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
        page_count: n.div_ceil(256).max(1),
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
    AccountErasureAffectedPeerSnapshot { manifest, peers }
}

fn refresh_digest(s: &mut AccountErasureAffectedPeerSnapshot) {
    s.manifest.peers_digest = Hash::new(canonical::canonical_sha256(&s.peers).unwrap()).unwrap();
    s.manifest.proof.payload_digest = s.manifest.payload_digest().unwrap();
}

#[test]
fn empty_snapshot_has_one_page_and_a_domain_separated_unsigned_core() {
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
    let mut page = AccountErasurePeersResolveResponseBody {
        manifest: m.clone(),
        page_index: 0,
        peers: vec![],
        has_more: false,
        next_cursor: None,
    };
    assert_eq!(
        AccountErasureAffectedPeerSnapshot::from_pages(vec![page.clone()]).unwrap(),
        s
    );
    page.manifest.page_count = 0;
    page.manifest.proof.payload_digest = page.manifest.payload_digest().unwrap();
    assert!(page.validate_shape().is_err());
    let mut bad = serde_json::to_value(s).unwrap();
    bad["manifest"]["proof"]["domain"] = json!("unregistered");
    assert!(serde_json::from_value::<AccountErasureAffectedPeerSnapshot>(bad).is_err());
}

#[test]
fn erasure_peer_pages_require_continuity_and_the_complete_frozen_table() {
    let op = arkret_wire::ServiceOperationId::PeerAccountStatusErasurePeersReadResolveV1;
    assert!(op.matches_http_request("POST", "/_arkret/peer/account-status/erasure-peers/resolve"));
    let s = snapshot(300);
    let m = &s.manifest;
    let request = AccountErasurePeersResolveRequestBody {
        account_authority_id: m.account_authority_id.clone(),
        account_id: m.account_id.clone(),
        account_status_record_id: m.account_status_record_id.clone(),
        cursor: None,
    };
    let mut page = AccountErasurePeersResolveResponseBody {
        manifest: m.clone(),
        page_index: 0,
        peers: s.peers[..256].to_vec(),
        has_more: true,
        next_cursor: Some(Cursor::new("ak:cursor:b3RoZXI").unwrap()),
    };
    let last = AccountErasurePeersResolveResponseBody {
        manifest: m.clone(),
        page_index: 1,
        peers: s.peers[256..].to_vec(),
        has_more: false,
        next_cursor: None,
    };
    page.validate_for_request(&request).unwrap();
    assert!(last.validate_for_request(&request).is_err());
    let assemble = AccountErasureAffectedPeerSnapshot::from_pages;
    assert_eq!(assemble(vec![page.clone(), last.clone()]).unwrap(), s);
    assert!(assemble(vec![page.clone()]).is_err());
    assert!(assemble(vec![last.clone(), page.clone()]).is_err());
    assert!(assemble(vec![page.clone(), page.clone()]).is_err());
    let mut other = last.clone();
    other.manifest.proof.signature = arkret_canonical::base64url_encode([9; 64]);
    assert!(assemble(vec![page.clone(), other]).is_err());
    let mut other = last.clone();
    other.peers[0]
        .mandatory_storage_boundaries
        .push(ErasureStorageBoundary::BlobStore);
    assert!(assemble(vec![page.clone(), other]).is_err());
    page.peers.pop();
    assert!(page.validate_shape().is_err());
    let mut invalid = serde_json::to_value(last).unwrap();
    invalid["next_cursor"] = json!(null);
    assert!(serde_json::from_value::<AccountErasurePeersResolveResponseBody>(invalid).is_err());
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
    AccountErasureStatusResponseBody {
        application: serde_json::from_value(json!({
            "account_id":m.account_id, "request_id":"ak:request:019b0000-0000-7000-8000-000000000001",
            "recorded_at":"2026-08-07T00:00:00.000Z", "retention_expires_at":"2026-09-07T00:00:00.000Z"
        })).unwrap(),
        erasure_state: ErasureState::Completed,
        receipts: vec![receipt(m,"home",false),receipt(m,"origin",false),receipt(m,"peer0000",true)],
        affected_peer_snapshot: Some(s),
    }
}

#[test]
fn coverage_requires_all_winners_and_enforces_signed_floors() {
    let mut value = status();
    let origin = service("origin");
    assert!(value.validate_coverage(&origin).unwrap());
    assert!(value.validate_coverage(&service("other")).is_err());
    let bytes = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        serde_json::from_slice::<AccountErasureStatusResponseBody>(&bytes).unwrap(),
        value
    );
    let s = value.affected_peer_snapshot.as_mut().unwrap();
    s.peers[0]
        .mandatory_storage_boundaries
        .push(ErasureStorageBoundary::BlobStore);
    refresh_digest(s);
    let executed = receipt(&s.manifest, "peer0000", false);
    assert!(value.validate_coverage(&origin).is_err());
    value.receipts[2] = executed;
    assert!(value.validate_coverage(&origin).unwrap());
    value.receipts[2]
        .applicable_storage_boundaries
        .push(ErasureStorageBoundary::PushRoutes);
    assert!(value.validate_coverage(&origin).is_err());
    value.erasure_state = ErasureState::ErasurePending;
    assert!(!value.validate_coverage(&origin).unwrap());
    let mut second = value.receipts[2].clone();
    second.scope.as_mut().unwrap().storage_boundary = ErasureStorageBoundary::PushRoutes;
    value.receipts.push(second);
    assert!(value.validate_coverage(&origin).is_err());
    value.receipts[3].receipt_id = "ak:receipt:01970e58-0004-7000-8000-000000000002".into();
    value.erasure_state = ErasureState::Completed;
    assert!(value.validate_coverage(&origin).unwrap());
    value.receipts.swap(2, 3);
    assert!(value.validate_coverage(&origin).is_err());
}

#[test]
fn unsealed_status_cannot_complete_or_include_an_unrelated_issuer() {
    let origin = service("origin");
    let mut value = status();
    value.affected_peer_snapshot = None;
    assert!(serde_json::to_vec(&value).is_err());
    value.erasure_state = ErasureState::ErasurePending;
    assert!(value.validate_coverage(&origin).is_err());
    value.receipts.pop();
    assert!(!value.validate_coverage(&origin).unwrap());
    value.receipts[1].trigger = ErasureTrigger::AccountStatusRecord {
        account_status_record_id: AccountStatusRecordId::from_record_digest([4; 32]),
    };
    assert!(value.validate_coverage(&origin).is_err());
    for state in [ErasureState::Accepted, ErasureState::Withdrawn] {
        let mut value = status();
        value.erasure_state = state;
        value.receipts.clear();
        assert!(value.validate_coverage(&origin).is_err());
        value.affected_peer_snapshot = None;
        assert!(!value.validate_coverage(&origin).unwrap());
        assert!(
            serde_json::to_value(value)
                .unwrap()
                .get("affected_peer_snapshot")
                .is_none()
        );
    }
}

#[test]
fn same_service_identity_counts_once_and_still_requires_a_nonempty_manifest() {
    let mut value = status();
    let home = service("home");
    let s = value.affected_peer_snapshot.as_mut().unwrap();
    s.manifest.account_authority_id = home.clone();
    refresh_digest(s);
    let empty = receipt(&s.manifest, "home", true);
    value.receipts.remove(1);
    assert!(value.validate_coverage(&home).unwrap());
    value.receipts[0].outcome = ErasureAttemptOutcome::PartiallyCompleted;
    assert!(value.validate_coverage(&home).is_err());
    value.receipts[0] = empty;
    assert!(value.validate_coverage(&home).is_err());
}
