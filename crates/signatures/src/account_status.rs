//! Canonical Account Authority issuer-record signing and verification.

use arkret_models_kernel::account_status::{
    AccountStatusReceipt, AccountStatusRecord, UnsignedAccountStatusReceipt,
    UnsignedAccountStatusRecord,
};
use arkret_models_kernel::governance::erasure::{
    AccountErasureAffectedPeerEntry, AccountErasureAffectedPeerManifest,
    AccountErasureAffectedPeerManifestProof, AccountErasureHomeSeal, evidence_digest,
};
use arkret_wire::DidUrl;
use ed25519_dalek::SigningKey;

use crate::{PublicKeyMaterial, Result, sign_native_ed25519};

pub fn sign_account_status_record(
    unsigned: UnsignedAccountStatusRecord,
    verification_method: DidUrl,
    signing_key: &SigningKey,
) -> Result<AccountStatusRecord> {
    let metadata = unsigned.proof_metadata(verification_method)?;
    let binding = unsigned.canonical_proof_binding_bytes(&metadata)?;
    let signature = sign_native_ed25519(signing_key, &binding);
    let proof = metadata.finalize(signature)?;
    unsigned.attach_proof(proof).map_err(Into::into)
}

pub fn verify_account_status_record(
    record: &AccountStatusRecord,
    public_key: &PublicKeyMaterial,
) -> Result<()> {
    record.validate_shape()?;
    crate::verify_ed25519_payload_proof(
        &record.proof,
        &record.canonical_proof_binding_bytes()?,
        public_key,
    )
    .map(|_| ())
    .map_err(|_| crate::Error::Protocol("account status record signature is invalid".to_owned()))
}

pub fn sign_account_status_receipt(
    unsigned: UnsignedAccountStatusReceipt,
    signing_key: &SigningKey,
) -> Result<AccountStatusReceipt> {
    let metadata = unsigned.proof_metadata()?;
    let binding = unsigned.canonical_proof_binding_bytes(&metadata)?;
    let signature = sign_native_ed25519(signing_key, &binding);
    let proof = metadata.finalize(signature)?;
    unsigned.attach_proof(proof).map_err(Into::into)
}

/// Seal the home Station's frozen external custody list at durable acceptance.
/// The caller independently authenticates the issuer's original record and
/// authorizes the home assertion method at the signed acceptance time.
pub fn sign_erasure_home_seal(
    record: &AccountStatusRecord,
    receipt: &AccountStatusReceipt,
    peers: Vec<AccountErasureAffectedPeerEntry>,
    key: &SigningKey,
) -> Result<AccountErasureHomeSeal> {
    receipt.validate_for_record(record)?;
    if receipt.receiver_id != record.account_id.station_id
        || record.status
            != arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
    {
        return Err(crate::Error::Protocol(
            "only the home erasure acceptance can seal peers".into(),
        ));
    }
    verify_account_status_receipt(
        receipt,
        &PublicKeyMaterial::Ed25519Raw {
            bytes: key.verifying_key().to_bytes().to_vec(),
        },
    )?;
    let mut manifest = AccountErasureAffectedPeerManifest {
        schema: AccountErasureAffectedPeerManifest::SCHEMA.into(),
        account_status_record_id: receipt.account_status_record_id.clone(),
        record_digest: receipt.record_digest.clone(),
        account_authority_id: receipt.account_authority_id.clone(),
        account_id: receipt.account_id.clone(),
        status_sequence: receipt.status_sequence,
        total_peer_count: peers.len() as u64,
        peers_digest: evidence_digest(&peers)?,
        issued_at: receipt.accepted_at,
        // The entire proof is excluded from both canonical projections.
        proof: AccountErasureAffectedPeerManifestProof {
            verification_method: receipt.proof.verification_method.clone(),
            created_at: receipt.accepted_at,
            payload_digest: receipt.record_digest.clone(),
            signature: String::new(),
        },
    };
    manifest.proof.payload_digest = manifest.payload_digest()?;
    manifest.proof.signature = sign_native_ed25519(key, &manifest.canonical_proof_input()?);
    manifest.validate_for_record(record, receipt.accepted_at)?;
    let seal = AccountErasureHomeSeal { manifest, peers };
    seal.validate()?;
    Ok(seal)
}

pub fn verify_account_status_receipt(
    receipt: &AccountStatusReceipt,
    public_key: &PublicKeyMaterial,
) -> Result<()> {
    receipt.validate_shape()?;
    crate::verify_ed25519_payload_proof(
        &receipt.proof,
        &receipt.canonical_proof_binding_bytes()?,
        public_key,
    )
    .map(|_| ())
    .map_err(|_| crate::Error::Protocol("account status receipt signature is invalid".to_owned()))
}

#[cfg(test)]
mod tests {
    use arkret_models_kernel::account_status::{
        UnsignedAccountStatusReceipt, UnsignedAccountStatusRecord,
    };
    use arkret_models_kernel::objects::account_status::AccountStatus;
    use arkret_wire::{AccountId, DidCoreId, DidUrl, RealmId, ReceiptId, SchemaId};

    use super::*;

    fn unsigned() -> UnsignedAccountStatusRecord {
        UnsignedAccountStatusRecord {
            schema: SchemaId::ACCOUNT_STATUS_RECORD_V1.to_owned(),
            account_authority_id: DidCoreId::new("ak:did_core:web:authority.example").unwrap(),
            account_id: AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
            ),
            principal_control_realm_id: RealmId::new(
                "ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir",
            )
            .unwrap(),
            binding_revision: 7,
            status_sequence: 1,
            previous_account_status_record_id: None,
            status: AccountStatus::Active,
            reason_code: None,
            reason: None,
            issued_at: "2026-08-16T00:00:00.000Z".parse().unwrap(),
            expires_at: None,
        }
    }

    fn authority_method() -> DidUrl {
        DidUrl::new("did:web:authority.example#account-status-key").unwrap()
    }

    #[test]
    fn erasure_proof_authenticates_each_inclusion_coordinate_and_authorization() {
        use arkret_models_kernel::governance::erasure::{ErasureAuthorizationRef, ErasureReceipt};
        use arkret_wire::{EventId, StreamRef};
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/schema-validation-fixture.json",
        )
        .unwrap();
        let case = fixture["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["case_id"] == "erasure_receipt_typed_targets_and_commit_inclusion_valid")
            .unwrap();
        let mut receipt: ErasureReceipt = serde_json::from_value(case["instance"].clone()).unwrap();
        receipt.validate_minimal().unwrap();
        let key = SigningKey::from_bytes(&[94; 32]);
        let public = PublicKeyMaterial::Ed25519Raw {
            bytes: key.verifying_key().to_bytes().to_vec(),
        };
        receipt.proofs[0].signature =
            sign_native_ed25519(&key, &receipt.canonical_proof_input().unwrap());
        let verify = |r: &ErasureReceipt| {
            crate::verify_ed25519_raw_transcript_signature(
                &r.canonical_proof_input().unwrap(),
                &r.proofs[0].signature,
                &public,
            )
        };
        verify(&receipt).unwrap();
        let other = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [21; 32]);
        for field in [
            "event",
            "commit",
            "stream",
            "position",
            "authorization",
            "targets",
        ] {
            let mut changed = receipt.clone();
            let linkage = changed.verification_linkage.as_mut().unwrap();
            let inclusion = linkage.commit_inclusion.as_mut().unwrap();
            match field {
                "event" => inclusion.event_id = other.clone(),
                "commit" => {
                    inclusion.commit_id = arkret_wire::StreamCommitId::from_digest([31; 32])
                }
                "stream" => {
                    inclusion.stream_ref = StreamRef::Realm {
                        realm_id: RealmId::from_event_id(&other),
                    }
                }
                "position" => inclusion.stream_position += 1,
                "authorization" => {
                    linkage.redaction_authorization_ref =
                        Some(ErasureAuthorizationRef::Event(other.clone()))
                }
                "targets" => changed
                    .scope
                    .as_mut()
                    .unwrap()
                    .target_refs
                    .as_mut()
                    .unwrap()
                    .push(other.to_string()),
                _ => unreachable!(),
            }
            changed.validate_minimal().unwrap();
            assert!(verify(&changed).is_err(), "unsigned change to {field}");
        }
    }

    #[test]
    fn erasure_manifest_binds_home_acceptance_and_the_exact_signed_trigger() {
        use arkret_wire::AccountStatusRecordId;

        let mut pending = unsigned();
        pending.previous_account_status_record_id =
            Some(AccountStatusRecordId::from_record_digest([5; 32]));
        pending.status_sequence = 2;
        pending.status = AccountStatus::ErasurePending;
        let record = sign_account_status_record(
            pending,
            authority_method(),
            &SigningKey::from_bytes(&[23; 32]),
        )
        .unwrap();
        let accepted_at = "2026-08-16T00:00:01.000Z".parse().unwrap();
        let home = SigningKey::from_bytes(&[24; 32]);
        let historical = PublicKeyMaterial::Ed25519Raw {
            bytes: home.verifying_key().to_bytes().to_vec(),
        };
        let receipt = sign_account_status_receipt(
            UnsignedAccountStatusReceipt {
                receipt_id: ReceiptId::new("ak:receipt:01904100-0000-7000-8000-000000000035")
                    .unwrap(),
                account_status_record_id: record.account_status_record_id.clone(),
                record_digest: record.signed_record_digest().unwrap(),
                account_authority_id: record.account_authority_id.clone(),
                account_id: record.account_id.clone(),
                status_sequence: record.status_sequence,
                receiver_id: record.account_id.station_id.clone(),
                accepted_at,
                verification_method: DidUrl::new("did:web:principal.example#assertion").unwrap(),
            },
            &home,
        )
        .unwrap();
        let mut manifest = sign_erasure_home_seal(&record, &receipt, vec![], &home)
            .unwrap()
            .manifest;
        assert_eq!(
            manifest.proof.verification_method,
            receipt.proof.verification_method
        );
        let wrong_key = SigningKey::from_bytes(&[25; 32]);
        assert!(sign_erasure_home_seal(&record, &receipt, vec![], &wrong_key).is_err());
        let peer = AccountErasureAffectedPeerEntry {
            service_id: DidCoreId::new("ak:did_core:web:peer.example").unwrap(),
            mandatory_storage_boundaries: vec![],
        };
        let sealed = sign_erasure_home_seal(&record, &receipt, vec![peer.clone()], &home).unwrap();
        assert_ne!(sealed.manifest.peers_digest, manifest.peers_digest);
        assert!(
            sign_erasure_home_seal(&record, &receipt, vec![peer.clone(), peer], &home).is_err()
        );
        let mut mismatch = receipt.clone();
        mismatch.status_sequence = 1;
        assert!(sign_erasure_home_seal(&record, &mismatch, vec![], &home).is_err());
        manifest.validate_for_record(&record, accepted_at).unwrap();
        use arkret_models_kernel::account_lifecycle::{
            AccountStatusResolveRequestBody, AccountStatusResolveResponseBody,
        };
        let mut request = AccountStatusResolveRequestBody {
            account_authority_id: record.account_authority_id.clone(),
            account_id: record.account_id.clone(),
            from_status_sequence: 2,
            limit: 1,
        };
        let mut page = AccountStatusResolveResponseBody {
            account_authority_id: record.account_authority_id.clone(),
            account_id: record.account_id.clone(),
            records: vec![record.clone()],
            next_status_sequence: None,
            has_more: false,
        };
        page.validate_for_erasure(&request, &record).unwrap();
        page.next_status_sequence = Some(3);
        page.has_more = true;
        assert!(page.validate_for_erasure(&request, &record).is_err());
        page.next_status_sequence = None;
        page.has_more = false;
        page.records.clear();
        assert!(page.validate_for_erasure(&request, &record).is_err());
        request.from_status_sequence = 3;
        page.validate_for_erasure(&request, &record).unwrap();
        request.from_status_sequence = u64::MAX;
        assert!(request.validate().is_err());
        assert!(
            manifest
                .validate_for_record(&record, record.issued_at)
                .is_err()
        );
        let verify = |m: &AccountErasureAffectedPeerManifest| {
            crate::verify_ed25519_raw_transcript_signature(
                &m.canonical_proof_input().unwrap(),
                &m.proof.signature,
                &historical,
            )
        };
        verify(&manifest).unwrap();
        manifest.record_digest = record.payload_digest().unwrap();
        manifest.proof.payload_digest = manifest.payload_digest().unwrap();
        assert!(manifest.validate_for_record(&record, accepted_at).is_err());
        assert!(verify(&manifest).is_err());
    }

    #[test]
    fn canonical_helper_signs_and_verifies_exact_evidence() {
        let key = SigningKey::from_bytes(&[23; 32]);
        let record = sign_account_status_record(unsigned(), authority_method(), &key).unwrap();
        verify_account_status_record(
            &record,
            &PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
    }

    #[test]
    fn signature_does_not_survive_binding_version_mutation() {
        let key = SigningKey::from_bytes(&[29; 32]);
        let mut record = sign_account_status_record(unsigned(), authority_method(), &key).unwrap();
        record.binding_revision += 1;
        assert!(
            verify_account_status_record(
                &record,
                &PublicKeyMaterial::Ed25519Raw {
                    bytes: key.verifying_key().to_bytes().to_vec(),
                },
            )
            .is_err()
        );
    }

    #[test]
    fn receipt_and_gap_wire_branches_match_the_issuer_ledger() {
        use arkret_models_kernel::account_lifecycle::{
            AccountStatusPublicationRequestBody, AccountStatusPublicationResponseBody,
        };
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/account-status-issuer-ledger-fixture.json",
        )
        .unwrap();
        let request = AccountStatusPublicationRequestBody {
            record: serde_json::from_value(fixture["ledger"]["records"][2]["record"].clone())
                .unwrap(),
        };
        let kat = &fixture["receipt_kat"];
        for name in ["accepted", "duplicate", "genesis_gap", "intermediate_gap"] {
            let body: AccountStatusPublicationResponseBody =
                serde_json::from_value(kat[name].clone()).unwrap();
            body.validate_for_request(&request).unwrap();
            assert_eq!(serde_json::to_value(&body).unwrap(), kat[name]);
            if let Some(receipt) = body.receipt {
                let key = |field: &str| PublicKeyMaterial::Ed25519Raw {
                    bytes: arkret_canonical::base64url_decode(kat[field].as_str().unwrap())
                        .unwrap(),
                };
                verify_account_status_receipt(&receipt, &key("after_public_key")).unwrap();
                assert!(
                    verify_account_status_receipt(&receipt, &key("before_public_key")).is_err()
                );
            }
        }
        for case in kat["invalid_cases"].as_array().unwrap() {
            assert!(
                serde_json::from_value::<AccountStatusPublicationResponseBody>(case.clone())
                    .is_err()
            );
        }
        for (case, field, bad) in [
            ("intermediate_gap", "current_status_sequence", 2),
            ("intermediate_gap", "required_status_sequence", 3),
            ("accepted", "current_status_sequence", 1),
            ("duplicate", "pending_destination_count", 1),
        ] {
            let mut invalid = kat[case].clone();
            invalid[field] = bad.into();
            assert!(
                serde_json::from_value::<AccountStatusPublicationResponseBody>(invalid).is_err()
            );
        }
    }

    #[test]
    fn receipt_signature_and_record_binding_are_both_required() {
        let authority_key = SigningKey::from_bytes(&[33; 32]);
        let receiver_key = SigningKey::from_bytes(&[35; 32]);
        let record =
            sign_account_status_record(unsigned(), authority_method(), &authority_key).unwrap();
        let receipt = sign_account_status_receipt(
            UnsignedAccountStatusReceipt {
                receipt_id: ReceiptId::new("ak:receipt:01904100-0000-7000-8000-000000000035")
                    .unwrap(),
                account_status_record_id: record.account_status_record_id.clone(),
                record_digest: record.signed_record_digest().unwrap(),
                account_authority_id: record.account_authority_id.clone(),
                account_id: record.account_id.clone(),
                status_sequence: record.status_sequence,
                receiver_id: DidCoreId::new("ak:did_core:web:receiver.example").unwrap(),
                accepted_at: "2026-08-16T00:00:01.000Z".parse().unwrap(),
                verification_method: DidUrl::new("did:web:receiver.example#notary-key").unwrap(),
            },
            &receiver_key,
        )
        .unwrap();
        verify_account_status_receipt(
            &receipt,
            &PublicKeyMaterial::Ed25519Raw {
                bytes: receiver_key.verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
        receipt.validate_for_record(&record).unwrap();

        let mut other_record = record;
        other_record.status_sequence += 1;
        assert!(receipt.validate_for_record(&other_record).is_err());
    }

    #[test]
    fn record_rejects_unknown_authority_ref_field() {
        let key = SigningKey::from_bytes(&[31; 32]);
        let record = sign_account_status_record(unsigned(), authority_method(), &key).unwrap();
        let mut encoded = serde_json::to_value(record).unwrap();
        encoded.as_object_mut().unwrap().insert(
            "authority_ref".to_owned(),
            serde_json::json!("did:web:authority.example#invalid-delegation"),
        );

        assert!(serde_json::from_value::<AccountStatusRecord>(encoded).is_err());
    }

    #[test]
    fn retired_effective_at_is_rejected_even_when_equal_or_backdated() {
        let key = SigningKey::from_bytes(&[31; 32]);
        let record = sign_account_status_record(unsigned(), authority_method(), &key).unwrap();
        for timestamp in [
            "2026-08-15T00:00:00.000Z",
            "2026-08-16T00:00:00.000Z",
            "2026-08-17T00:00:00.000Z",
        ] {
            let mut encoded = serde_json::to_value(&record).unwrap();
            encoded["effective_at"] = serde_json::json!(timestamp);
            assert!(serde_json::from_value::<AccountStatusRecord>(encoded).is_err());
            let mut core = serde_json::to_value(unsigned()).unwrap();
            core["effective_at"] = serde_json::json!(timestamp);
            assert!(serde_json::from_value::<UnsignedAccountStatusRecord>(core).is_err());
        }
    }

    #[test]
    fn issued_at_binds_identity_and_signature_without_an_activation_clock() {
        let key = SigningKey::from_bytes(&[31; 32]);
        let public_key = PublicKeyMaterial::Ed25519Raw {
            bytes: key.verifying_key().to_bytes().to_vec(),
        };
        for timestamp in ["2020-01-01T00:00:00.000Z", "2099-01-01T00:00:00.000Z"] {
            let mut core = unsigned();
            core.issued_at = timestamp.parse().unwrap();
            let record =
                sign_account_status_record(core.clone(), authority_method(), &key).unwrap();
            verify_account_status_record(&record, &public_key).unwrap();
            assert_eq!(record.proof.created_at, core.issued_at);
            assert_eq!(record.account_status_record_id, core.record_id().unwrap());
            assert!(
                !serde_json::to_value(&record)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .contains_key("effective_at")
            );
            let replay = sign_account_status_record(core, authority_method(), &key).unwrap();
            assert_eq!(record, replay);
            let mut changed = record;
            changed.issued_at += jiff::SignedDuration::from_secs(1);
            assert!(verify_account_status_record(&changed, &public_key).is_err());
        }
    }
}
