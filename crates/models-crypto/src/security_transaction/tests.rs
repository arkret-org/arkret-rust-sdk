use super::*;

fn erase_binding() -> BackupRotationBinding {
    serde_json::from_value(serde_json::json!({
        "backup_kind": "secret_storage",
        "previous_series_id": "ak:backup_series:019a7400-0000-7000-8000-000000000001",
        "new_series_id": "ak:backup_series:019a7400-0000-7000-8000-000000000002",
        "new_backups": [{
            "backup_id": "ak:backup:019a7400-0000-7000-8000-000000000003",
            "ciphertext_digest": format!("sha256:{}", "a".repeat(64))
        }],
        "active_series_event_id": "ak:event:AWKDhmQTc5zyfilaLwPF3xnhoZAjxSha7Z-6grioN9aW",
        "old_backups": [{
            "backup_id": "ak:backup:019a7400-0000-7000-8000-000000000005",
            "ciphertext_digest": format!("sha256:{}", "b".repeat(64))
        }]
    }))
    .unwrap()
}

/// Known-answer vectors for the two non-circular reserved digests of
/// security-transactions.md §3. The expected values were computed
/// independently of this crate (RFC 8785 JCS + SHA-256) from the
/// normative preimages, whose discriminator member is `schema`.
#[test]
fn security_rotation_reserved_digests_match_the_normative_preimage_kat() {
    let transaction_id =
        TransactionId::new("ak:transaction:019a7400-0000-7000-8000-000000000006").unwrap();
    let bindings = vec![erase_binding()];

    let erase_preimage = serde_json::json!({
        "schema": "ak.backup_series_erase_confirmation_preimage.v1",
        "transaction_id": transaction_id,
        "series": bindings,
    });
    assert_eq!(
        String::from_utf8(arkret_canonical::canonical_json_bytes(&erase_preimage).unwrap())
            .unwrap(),
        concat!(
            r#"{"schema":"ak.backup_series_erase_confirmation_preimage.v1","series":[{"#,
            r#""active_series_event_id":"ak:event:AWKDhmQTc5zyfilaLwPF3xnhoZAjxSha7Z-6grioN9aW","#,
            r#""backup_kind":"secret_storage","new_backups":[{"backup_id":"#,
            r#""ak:backup:019a7400-0000-7000-8000-000000000003","ciphertext_digest":"#,
            r#""sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"#,
            r#""new_series_id":"ak:backup_series:019a7400-0000-7000-8000-000000000002","#,
            r#""old_backups":[{"backup_id":"ak:backup:019a7400-0000-7000-8000-000000000005","#,
            r#""ciphertext_digest":"#,
            r#""sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"#,
            r#""previous_series_id":"ak:backup_series:019a7400-0000-7000-8000-000000000001"}],"#,
            r#""transaction_id":"ak:transaction:019a7400-0000-7000-8000-000000000006"}"#,
        )
    );
    assert_eq!(
        security_rotation_erase_confirmation_digest(&transaction_id, &bindings)
            .unwrap()
            .as_str(),
        "sha256:3e7c058a76c28ad2c456d38b6cd039e30e8c6722c82303e7ccf0b6954e58d1fa"
    );
    // The retired `domain` discriminator produces a different digest and
    // must never be accepted as the reserved value.
    let legacy = serde_json::json!({
        "domain": "ak.backup_series_erase_confirmation_preimage.v1",
        "transaction_id": transaction_id,
        "series": bindings,
    });
    assert_ne!(
        digest_value(arkret_canonical::DigestSuite::Sha256, &legacy).unwrap(),
        security_rotation_erase_confirmation_digest(&transaction_id, &bindings).unwrap()
    );
}

#[test]
fn rotation_continuation_binds_the_remaining_work_and_deadline() {
    let at = Timestamp::from_parts(1_800_000_000, 0).unwrap();
    let digest = Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    let basis = SecurityRotationContinuationBasis {
        transaction_request_digest: digest.clone(),
        prepared_plan_digest: digest.clone(),
        accepted_steps_digest: digest.clone(),
        accepted_step_count: 2,
        previous_window_expires_at: at - SignedDuration::from_mins(5),
        remaining_work_commitment: digest.clone(),
    };
    let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let account_id = AccountId::new(
        DidCoreId::new("ak:did_core:web:holder.example").unwrap(),
        station.clone(),
    );
    let request = SecurityRotationApprovalRequestBody::ContinueIrreversiblePrefix {
        account_id: account_id.clone(),
        authorizing_device_id: DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001")
            .unwrap(),
        device_generation: 42,
        transaction_id: TransactionId::new("ak:transaction:019a7400-0000-7000-8000-000000000006")
            .unwrap(),
        prepared_plan_digest: digest.clone(),
        continuation_basis: basis.clone(),
        execution_window_expires_at: at + SignedDuration::from_mins(12),
    };
    request.validate(at).unwrap();
    let mut approval = SecurityRotationAaApproval {
        issuer_id: station.clone(),
        station_id: station.clone(),
        account_id,
        authorizing_device_id: request.authorizing_device_id().clone(),
        transaction_id: request.transaction_id().clone(),
        device_generation: 42,
        prepared_plan_digest: digest,
        purpose: request.purpose(),
        request_intent_digest: request.derive_request_intent_digest(&station).unwrap(),
        issued_at: at,
        expires_at: at + SignedDuration::from_mins(1),
        execution_window_expires_at: request.execution_window_expires_at(),
        verification_method: DidUrl::new("did:web:station.example#key").unwrap(),
        signature: Base64UrlString::new("A".repeat(86)).unwrap(),
    };
    request.validate_response(&approval).unwrap();
    let mut wire = serde_json::to_value(&approval).unwrap();
    assert_eq!(wire["device_generation"], 42);
    wire["device_generation"] = serde_json::json!("42");
    assert!(serde_json::from_value::<SecurityRotationAaApproval>(wire).is_err());
    for generation in [0, 9_007_199_254_740_992] {
        let mut invalid = approval.clone();
        invalid.device_generation = generation;
        assert!(invalid.validate_structural().is_err());
    }
    assert_eq!(
        approval.request_intent_digest,
        basis.request_intent_digest(&approval).unwrap()
    );
    let mut changed = basis;
    changed.remaining_work_commitment = Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
    assert_ne!(
        approval.request_intent_digest,
        changed.request_intent_digest(&approval).unwrap()
    );
    approval.execution_window_expires_at = Some(at + SignedDuration::from_mins(11));
    assert!(request.validate_response(&approval).is_err());
    approval.execution_window_expires_at = None;
    assert!(approval.validate_structural().is_err());
}

#[test]
fn continue_request_rejects_retired_client_attestation_shape() {
    let value = serde_json::json!({
        "request_digest": format!("sha256:{}", "a".repeat(64)),
        "prepared_plan_digest": format!("sha256:{}", "b".repeat(64)),
        "expected_accepted_step_count": 0
    });
    assert!(serde_json::from_value::<SecurityTransactionContinueRequestBody>(value).is_err());
}

#[test]
fn accepted_step_carries_only_acceptor_and_time() {
    let value = serde_json::json!({
        "acceptor": {
            "kind": "device",
            "device_id": "ak:device:019a7400-0000-7000-8000-000000000003"
        },
        "accepted_at": "2026-09-24T00:00:00.000Z"
    });
    let step: AcceptedSecurityTransactionStep = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(step).unwrap(), value);
    for field in ["prepared_material_digest", "output_ref", "output_digest"] {
        let mut legacy = value.clone();
        legacy[field] = serde_json::json!("retired");
        assert!(serde_json::from_value::<AcceptedSecurityTransactionStep>(legacy).is_err());
    }
}
