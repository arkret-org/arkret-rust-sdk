//! Immutable erasure receipts and their delivery acknowledgements.
//! All verification linkage is covered by the detached receipt signature.

use arkret_canonical::{Timestamp, canonical};
use arkret_wire::{
    AccountStatusRecordId, DidCoreId, DidUrl, Hash, PolicyId, RealmId, Result, SchemaId, WireError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub const ERASURE_RECEIPT_DIGEST_DOMAIN: &[u8] = b"ak.erasure_receipt.payload.v1\n";

/// Deterministic receipt id for one account-status record/storage-boundary execution.
/// Retries and crash recovery therefore address the same resource without a
/// second operation id namespace.
pub fn account_erasure_receipt_id(
    triggering_status_record_id: &AccountStatusRecordId,
    storage_boundary: ErasureStorageBoundary,
) -> String {
    let mut input = triggering_status_record_id.as_str().as_bytes().to_vec();
    input.push(0);
    input.extend_from_slice(
        serde_json::to_value(storage_boundary)
            .expect("erasure storage boundary serializes")
            .as_str()
            .expect("erasure storage boundary is a string")
            .as_bytes(),
    );
    let digest = Sha256::digest(input);
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!("ak:receipt:{}", uuid::Uuid::from_bytes(bytes))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(transparent)]
pub struct ErasureReceiptPackage {
    pub receipt: ErasureReceipt,
}

impl ErasureReceiptPackage {
    pub fn computed_receipt_digest(&self) -> Result<Hash> {
        let bytes = canonical::canonical_json_bytes(&self.receipt)?;
        let mut preimage = Vec::with_capacity(ERASURE_RECEIPT_DIGEST_DOMAIN.len() + bytes.len());
        preimage.extend_from_slice(ERASURE_RECEIPT_DIGEST_DOMAIN);
        preimage.extend_from_slice(&bytes);
        Ok(Hash::new(canonical::sha256_digest(&preimage))?)
    }

    pub fn validate_bindings(&self) -> Result<()> {
        self.receipt.validate_minimal()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasureReceiptAcceptanceStatus {
    Accepted,
    Duplicate,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ErasureReceiptAcceptance {
    pub status: ErasureReceiptAcceptanceStatus,
    pub receipt_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasureReceiptRejectionReason {
    ErasureReceiptAuthorityInvalid,
    ErasureReceiptProofInvalid,
    DuplicateConflict,
    Unauthorized,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ErasureReceiptRejection {
    pub status: ErasureReceiptRejectionStatus,
    pub receipt_id: String,
    pub reason_code: ErasureReceiptRejectionReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasureReceiptRejectionStatus {
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(untagged)]
pub enum ErasureReceiptSubmitResponseBody {
    Accepted(ErasureReceiptAcceptance),
    Rejected(ErasureReceiptRejection),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasureSubjectKind {
    Principal,
    #[serde(rename = "realm")]
    Space,
    Event,
    Blob,
    Device,
    AccountPrivateState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasureStorageBoundary {
    CanonicalLogMinimization,
    BlobStore,
    ProjectionStore,
    AccountPrivateStore,
    SearchIndex,
    PushRoutes,
    DeviceSecretStore,
    MediaDerivatives,
    ServiceDefined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasureAttemptOutcome {
    Completed,
    PartiallyCompleted,
    BlockedByLegalHold,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasedClass {
    CanonicalPayloadBytes,
    BlobBytes,
    ProjectionRows,
    AccountPrivateState,
    PushRoutes,
    DeviceSecrets,
    SearchIndexEntries,
    DerivedPlaintext,
    MediaDerivatives,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ErasureSubject {
    pub kind: ErasureSubjectKind,
    pub subject_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ErasureScope {
    pub storage_boundary: ErasureStorageBoundary,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_refs: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub retention_policy_id: Option<PolicyId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub service_scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ErasureReceiptProof {
    pub verification_method: DidUrl,
    pub signature: String,
}

/// Cross-Station erasure-receipt fanout aggregate status tracked by
/// the issuing server (mirrors `erasure-receipt.schema.json#/properties/peer_receipts/items`
/// `fanout_status`; models/realm-and-space.md §2.6.2). Replaces the dropped point-dotted pseudo
/// kind `ak.audit.erasure_receipt.fanout_status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasureFanoutStatus {
    /// Peers still within `erasure_propagation_window_ms` and not all
    /// acknowledged.
    Pending,
    /// Every peer that ever held this Realm's content returned a receipt.
    Complete,
    /// At least one peer failed to acknowledge within
    /// `erasure_propagation_window_ms`. The issuing server MUST surface this
    /// to audit/UI and MUST NOT silently swallow it.
    Incomplete,
}

/// Per-peer fanout acknowledgement status (mirrors
/// `erasure-receipt.schema.json#/properties/peer_receipts/items` `peer_receipts[].status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasurePeerStatus {
    /// Awaiting this peer's feedback receipt.
    Pending,
    /// Peer returned a receipt (regardless of its outcome).
    Acknowledged,
    /// Peer reported a non-completed feedback outcome
    /// (`partially_completed` / `blocked_by_legal_hold`).
    Failed,
    /// No feedback within `erasure_propagation_window_ms`.
    TimedOut,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ErasureReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub trigger: crate::events_payloads::event_wire::ErasureTrigger,
    pub issuer_id: DidCoreId,
    pub subject: ErasureSubject,
    pub scope: ErasureScope,
    pub outcome: ErasureAttemptOutcome,
    pub erased_classes: Vec<ErasedClass>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub legal_hold_ref: Option<String>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub completed_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub issued_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub verification_linkage: Option<ErasureVerificationLinkage>,
    pub proofs: Vec<ErasureReceiptProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ErasureVerificationLinkage {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub retained_digests: Option<Vec<Hash>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub commit_inclusion: Option<ErasureCommitInclusion>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub redaction_authorization_ref: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ErasureCommitInclusion {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub commit_ref: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub source_commit_ref: Option<Hash>,
}

fn valid_link(value: &str) -> bool {
    static PATTERN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(did:[^\s]+|(?:ak:(realm|event|message|strand|relation):[A-Za-z0-9_-]{44}|ak:(device|policy|receipt):[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})|ak:blob:[A-Za-z0-9_-]{44}|sha256:[0-9a-f]{64})$").expect("compiled erasure subject reference profile")
    });
    if value.starts_with("ak:blob:") {
        return arkret_wire::BlobRef::new(value).is_ok();
    }
    PATTERN.is_match(value)
}
fn repeats<T: PartialEq>(values: &[T]) -> bool {
    values
        .iter()
        .enumerate()
        .any(|(i, v)| values[..i].contains(v))
}

impl ErasureReceipt {
    pub const SCHEMA: &'static str = SchemaId::ERASURE_RECEIPT_V1;

    pub fn validate_minimal(&self) -> Result<()> {
        let valid_id = self
            .receipt_id
            .strip_prefix("ak:receipt:")
            .and_then(|id| uuid::Uuid::parse_str(id).ok())
            .is_some_and(|id| {
                id.get_version_num() == 7
                    && id.get_variant() == uuid::Variant::RFC4122
                    && self.receipt_id == format!("ak:receipt:{id}")
            });
        let subject = self.subject.subject_ref.as_str();
        let valid_subject = match self.subject.kind {
            ErasureSubjectKind::Principal => DidCoreId::new(subject).is_ok(),
            ErasureSubjectKind::Space => RealmId::new(subject).is_ok(),
            ErasureSubjectKind::Event => arkret_wire::EventId::new(subject).is_ok(),
            ErasureSubjectKind::Blob => arkret_wire::BlobRef::new(subject).is_ok(),
            ErasureSubjectKind::Device => arkret_wire::DeviceId::new(subject).is_ok(),
            ErasureSubjectKind::AccountPrivateState => Hash::new(subject).is_ok(),
        };
        if !valid_id
            || !valid_subject
            || self
                .scope
                .target_refs
                .as_ref()
                .is_some_and(|refs| repeats(refs) || refs.iter().any(|v| !valid_link(v)))
            || self.legal_hold_ref.as_ref().is_some_and(|v| {
                PolicyId::new(v.as_str()).is_err() && Hash::new(v.as_str()).is_err()
            })
            || self.proofs.iter().any(|proof| proof.signature.is_empty())
            || self.verification_linkage.as_ref().is_some_and(|link| {
                link.retained_digests.as_ref().is_some_and(|v| repeats(v))
                    || link
                        .commit_inclusion
                        .as_ref()
                        .and_then(|c| c.commit_ref.as_ref())
                        .is_some_and(|v| !valid_link(v))
                    || link
                        .redaction_authorization_ref
                        .as_ref()
                        .is_some_and(|v| !valid_link(v))
            })
            || self
                .scope
                .service_scope
                .as_ref()
                .is_some_and(String::is_empty)
            || self
                .erased_classes
                .iter()
                .enumerate()
                .any(|(index, class)| self.erased_classes[..index].contains(class))
        {
            return Err(WireError::Protocol(
                "erasure receipt violates its closed schema constraints".into(),
            ));
        }
        if self.schema != SchemaId::ERASURE_RECEIPT_V1 {
            return Err(WireError::Protocol(
                "erasure receipt schema mismatch".to_owned(),
            ));
        }
        if self.proofs.is_empty() {
            return Err(WireError::Protocol(
                "erasure receipt proofs must not be empty".to_owned(),
            ));
        }
        if matches!(self.outcome, ErasureAttemptOutcome::BlockedByLegalHold)
            && self.legal_hold_ref.is_none()
        {
            return Err(WireError::Protocol(
                "blocked erasure receipt requires legal_hold_ref".to_owned(),
            ));
        }
        Ok(())
    }

    /// Canonical bytes signed by every receipt proof. The `proofs` array is
    /// excluded so proof payload digests cannot recursively depend on their
    /// own signatures.
    pub fn canonical_proof_input(&self) -> Result<Vec<u8>> {
        let value = canonical::unsigned_value(self, &["proofs"])?;
        Ok(canonical::canonical_json_bytes(&value)?)
    }

    pub fn canonical_payload_digest(&self) -> Result<Hash> {
        let input = self.canonical_proof_input()?;
        Ok(Hash::new(canonical::sha256_digest(&input))?)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn receipt() -> ErasureReceipt {
        let mut receipt = ErasureReceipt {
            receipt_id: format!("ak:receipt:{}", uuid::Uuid::now_v7()),
            trigger: crate::events_payloads::event_wire::ErasureTrigger::Event {
                event_id: arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [3; 32],
                ),
            },
            schema: ErasureReceipt::SCHEMA.into(),
            issuer_id: DidCoreId::new("ak:did_core:web:issuer.example").unwrap(),
            subject: ErasureSubject {
                kind: ErasureSubjectKind::Principal,
                subject_ref: "ak:did_core:web:alice.example".into(),
            },
            scope: ErasureScope {
                storage_boundary: ErasureStorageBoundary::ServiceDefined,
                realm_id: None,
                target_refs: None,
                retention_policy_id: None,
                service_scope: Some("schema verification".into()),
            },
            outcome: ErasureAttemptOutcome::PartiallyCompleted,
            erased_classes: Vec::new(),
            verification_linkage: None,
            legal_hold_ref: None,
            completed_at: arkret_canonical::normalize_timestamp_canonical(Timestamp::now()),
            issued_at: None,
            proofs: Vec::new(),
        };
        receipt.proofs.push(ErasureReceiptProof {
            verification_method: DidUrl::new("did:web:issuer.example#notary-key").unwrap(),
            signature: "schema test does not exercise signature acceptance".into(),
        });
        receipt
    }

    #[test]
    fn receipt_subject_and_scope_preserve_closed_schema_boundaries() {
        let value = serde_json::to_value(receipt()).unwrap();
        assert!(serde_json::from_value::<ErasureReceipt>(value.clone()).is_ok());
        for path in [Vec::<&str>::new(), vec!["subject"], vec!["scope"]] {
            let mut corrupt = value.clone();
            let mut row = &mut corrupt;
            for field in path {
                row = &mut row[field];
            }
            row.as_object_mut()
                .unwrap()
                .insert("undocumented".into(), Value::Bool(true));
            assert!(serde_json::from_value::<ErasureReceipt>(corrupt).is_err());
        }
    }

    #[test]
    fn signed_linkage_is_immutable_and_closed() {
        let mut original = receipt();
        let input = original.canonical_proof_input().unwrap();
        original.verification_linkage = Some(ErasureVerificationLinkage {
            retained_digests: Some(vec![original.canonical_payload_digest().unwrap()]),
            commit_inclusion: None,
            redaction_authorization_ref: None,
        });
        original.validate_minimal().unwrap();
        assert_ne!(input, original.canonical_proof_input().unwrap());
        let value = serde_json::to_value(&original).unwrap();
        let package: ErasureReceiptPackage = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(package.receipt, original);
        assert_eq!(serde_json::to_value(package).unwrap(), value);
        for field in ["retained_stub", "retained_stub_digest"] {
            let mut stale = value.clone();
            stale[field] = Value::Null;
            assert!(serde_json::from_value::<ErasureReceiptPackage>(stale).is_err());
        }
        let mut stale = value.clone();
        stale["proofs"][0]["payload_digest"] = Value::Null;
        assert!(serde_json::from_value::<ErasureReceiptPackage>(stale).is_err());
        let mut bad = value;
        let repeated = bad["verification_linkage"]["retained_digests"][0].clone();
        bad["verification_linkage"]["retained_digests"]
            .as_array_mut()
            .unwrap()
            .push(repeated);
        assert!(
            serde_json::from_value::<ErasureReceipt>(bad)
                .unwrap()
                .validate_minimal()
                .is_err()
        );
    }
    #[test]
    fn receipt_identity_and_erased_classes_follow_the_registered_schema() {
        let valid = receipt();
        valid.validate_minimal().unwrap();
        let mut invalid = valid.clone();
        invalid.receipt_id = "ak:receipt:01904100-0000-4000-8000-000000000001".into();
        assert!(invalid.validate_minimal().is_err());
        invalid = valid;
        invalid.erased_classes = vec![ErasedClass::BlobBytes, ErasedClass::BlobBytes];
        assert!(invalid.validate_minimal().is_err());
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountErasureStatusResponseBody {
    pub application: arkret_models_identity::ErasureApplication,
    pub erasure_state: ErasureState,
    pub receipts: Vec<ErasureReceipt>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErasureState {
    Accepted,
    Withdrawn,
    ErasurePending,
    Completed,
}
