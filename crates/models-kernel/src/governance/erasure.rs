//! Immutable erasure receipts and their delivery acknowledgements.
//! All verification linkage is covered by the detached receipt signature.

use arkret_canonical::{Timestamp, canonical};
use arkret_wire::{
    AccountStatusRecordId, DidCoreId, DidUrl, Hash, PolicyId, RealmId, Result, SchemaId, WireError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

mod snapshot;
pub use snapshot::*;

pub const ERASURE_RECEIPT_DIGEST_DOMAIN: &[u8] =
    arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_ERASURE_RECEIPT_PAYLOAD_V1;

/// Deterministic receipt id for one issuer, account-status record and storage boundary.
/// Retries and crash recovery therefore address the same resource without a
/// second operation id namespace.
pub fn account_erasure_receipt_id(
    issuer_id: &DidCoreId,
    triggering_status_record_id: &AccountStatusRecordId,
    storage_boundary: ErasureStorageBoundary,
) -> String {
    let mut input = issuer_id.as_str().as_bytes().to_vec();
    input.push(0);
    input.extend_from_slice(triggering_status_record_id.as_str().as_bytes());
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
        let preimage =
            canonical::signature_transcript(ERASURE_RECEIPT_DIGEST_DOMAIN, &self.receipt)?;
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
    Realm,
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

impl ErasureStorageBoundary {
    /// Wire order is bytewise, independent of Rust variant order.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanonicalLogMinimization => "canonical_log_minimization",
            Self::BlobStore => "blob_store",
            Self::ProjectionStore => "projection_store",
            Self::AccountPrivateStore => "account_private_store",
            Self::SearchIndex => "search_index",
            Self::PushRoutes => "push_routes",
            Self::DeviceSecretStore => "device_secret_store",
            Self::MediaDerivatives => "media_derivatives",
            Self::ServiceDefined => "service_defined",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErasureAttemptOutcome {
    Completed,
    PartiallyCompleted,
    BlockedByLegalHold,
    NoApplicableBoundaries,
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
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ErasureReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub trigger: crate::events_payloads::event_wire::ErasureTrigger,
    pub issuer_id: DidCoreId,
    pub subject: ErasureSubject,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub scope: Option<ErasureScope>,
    pub applicable_storage_boundaries: Vec<ErasureStorageBoundary>,
    pub outcome: ErasureAttemptOutcome,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub supersedes_receipt_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub erased_classes: Option<Vec<ErasedClass>>,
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
    pub commit_inclusion: Option<arkret_wire::CommittedEventRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub redaction_authorization_ref: Option<ErasureAuthorizationRef>,
}

/// The reference is encoded as its typed identifier, without an extra discriminator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(untagged)]
pub enum ErasureAuthorizationRef {
    Event(arkret_wire::EventId),
    Policy(PolicyId),
    AccountStatusRecord(AccountStatusRecordId),
}

fn valid_link(value: &str) -> bool {
    use arkret_wire::{BlobRef, DeviceId, EventId, MessageId, RelationId, SpaceId, StrandId};
    DidCoreId::new(value).is_ok()
        || RealmId::new(value).is_ok()
        || SpaceId::new(value).is_ok()
        || StrandId::new(value).is_ok()
        || MessageId::new(value).is_ok()
        || RelationId::new(value).is_ok()
        || EventId::new(value).is_ok()
        || BlobRef::new(value).is_ok()
        || DeviceId::new(value).is_ok()
        || PolicyId::new(value).is_ok()
        || valid_receipt_id(value)
        || Hash::new(value).is_ok()
}

fn repeats<T: PartialEq>(values: &[T]) -> bool {
    values
        .iter()
        .enumerate()
        .any(|(i, v)| values[..i].contains(v))
}

impl Serialize for ErasureReceipt {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate_manifest_shape()
            .map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for ErasureReceipt {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let receipt = Self::deserialize(deserializer)?;
        receipt
            .validate_manifest_shape()
            .map_err(serde::de::Error::custom)?;
        Ok(receipt)
    }
}

fn valid_receipt_id(value: &str) -> bool {
    value
        .strip_prefix("ak:receipt:")
        .and_then(|id| uuid::Uuid::parse_str(id).ok())
        .is_some_and(|id| {
            id.get_version_num() == 7
                && id.get_variant() == uuid::Variant::RFC4122
                && value == format!("ak:receipt:{id}")
        })
}

impl ErasureReceipt {
    pub const SCHEMA: &'static str = SchemaId::ERASURE_RECEIPT_V1;

    fn validate_manifest_shape(&self) -> Result<()> {
        let valid = if self.outcome == ErasureAttemptOutcome::NoApplicableBoundaries {
            self.applicable_storage_boundaries.is_empty()
                && self.scope.is_none()
                && self.erased_classes.is_none()
                && self.legal_hold_ref.is_none()
                && self.supersedes_receipt_id.is_none()
                && self.verification_linkage.is_none()
        } else {
            (1..=9).contains(&self.applicable_storage_boundaries.len())
                && self.scope.is_some()
                && self.erased_classes.is_some()
                && (self.outcome != ErasureAttemptOutcome::BlockedByLegalHold
                    || (self.legal_hold_ref.is_some() && self.supersedes_receipt_id.is_none()))
        };
        if !valid {
            return Err(WireError::Protocol(
                "invalid erasure receipt manifest branch".into(),
            ));
        }
        Ok(())
    }

    /// Validate receipt structure before allocating an idempotency slot.
    /// Manifest conflicts are evaluated separately after issuer and duplicate checks.
    pub fn validate_schema(&self) -> Result<()> {
        self.validate_manifest_shape()?;
        let subject = self.subject.subject_ref.as_str();
        let valid_subject = match self.subject.kind {
            ErasureSubjectKind::Principal => DidCoreId::new(subject).is_ok(),
            ErasureSubjectKind::Realm => RealmId::new(subject).is_ok(),
            ErasureSubjectKind::Event => arkret_wire::EventId::new(subject).is_ok(),
            ErasureSubjectKind::Blob => arkret_wire::BlobRef::new(subject).is_ok(),
            ErasureSubjectKind::Device => arkret_wire::DeviceId::new(subject).is_ok(),
            ErasureSubjectKind::AccountPrivateState => Hash::new(subject).is_ok(),
        };
        if !valid_receipt_id(&self.receipt_id)
            || !valid_subject
            || repeats(&self.applicable_storage_boundaries)
            || self.scope.as_ref().is_some_and(|scope| {
                scope.service_scope.as_ref().is_some_and(String::is_empty)
                    || scope
                        .target_refs
                        .as_ref()
                        .is_some_and(|refs| repeats(refs) || refs.iter().any(|v| !valid_link(v)))
            })
            || self
                .supersedes_receipt_id
                .as_ref()
                .is_some_and(|id| !valid_receipt_id(id))
            || self.legal_hold_ref.as_ref().is_some_and(|v| {
                PolicyId::new(v.as_str()).is_err() && Hash::new(v.as_str()).is_err()
            })
            || self.proofs.iter().any(|proof| proof.signature.is_empty())
            || self.verification_linkage.as_ref().is_some_and(|link| {
                (link.retained_digests.is_none()
                    && link.commit_inclusion.is_none()
                    && link.redaction_authorization_ref.is_none())
                    || link.retained_digests.as_ref().is_some_and(|v| repeats(v))
                    || link
                        .commit_inclusion
                        .as_ref()
                        .is_some_and(|c| c.stream_position > 9_007_199_254_740_991)
            })
            || self.erased_classes.as_deref().is_some_and(repeats)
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
        Ok(())
    }

    /// Check local evidence consistency. The receiving Station must also
    /// compare the manifest and predecessor with its authenticated ledger.
    pub fn validate_minimal(&self) -> Result<()> {
        self.validate_schema()?;
        if self
            .applicable_storage_boundaries
            .windows(2)
            .any(|pair| pair[0].as_str() >= pair[1].as_str())
            || self.scope.as_ref().is_some_and(|scope| {
                !self
                    .applicable_storage_boundaries
                    .contains(&scope.storage_boundary)
            })
            || self.supersedes_receipt_id.as_ref() == Some(&self.receipt_id)
        {
            return Err(WireError::Protocol(
                "inconsistent signed erasure manifest or predecessor".into(),
            ));
        }
        Ok(())
    }

    /// Canonical bytes signed by every receipt proof. The `proofs` array is
    /// excluded so proof payload digests cannot recursively depend on their
    /// own signatures.
    pub fn canonical_proof_input(&self) -> Result<Vec<u8>> {
        let value = canonical::unsigned_value(self, &["proofs"])?;
        Ok(canonical::signature_transcript(
            ERASURE_RECEIPT_DIGEST_DOMAIN,
            &value,
        )?)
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

    #[test]
    fn inclusion_requires_all_four_commit_coordinates() {
        let event =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
        let reference = arkret_wire::CommittedEventRef {
            event_id: event.clone(),
            commit_id: arkret_wire::StreamCommitId::from_digest([8; 32]),
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: arkret_wire::RealmId::from_event_id(&event),
            },
            stream_position: 0,
        };
        let raw = serde_json::json!({"commit_inclusion":reference});
        let link: ErasureVerificationLinkage = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(link).unwrap(), raw);
        for key in ["event_id", "commit_id", "stream_ref", "stream_position"] {
            let mut bad = raw.clone();
            bad["commit_inclusion"].as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<ErasureVerificationLinkage>(bad).is_err());
        }
        let mut empty = receipt();
        empty.verification_linkage = Some(serde_json::from_value(serde_json::json!({})).unwrap());
        assert!(empty.validate_schema().is_err());
    }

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
            applicable_storage_boundaries: vec![ErasureStorageBoundary::ServiceDefined],
            supersedes_receipt_id: None,
            scope: Some(ErasureScope {
                storage_boundary: ErasureStorageBoundary::ServiceDefined,
                realm_id: None,
                target_refs: None,
                retention_policy_id: None,
                service_scope: Some("schema verification".into()),
            }),
            outcome: ErasureAttemptOutcome::PartiallyCompleted,
            erased_classes: Some(Vec::new()),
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
    fn issuer_scopes_retries_and_signatures_bind_the_registered_domain() {
        let mut value = receipt();
        let record: AccountStatusRecordId =
            "ak:account_status_record:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g"
                .parse()
                .unwrap();
        let id = |issuer| {
            account_erasure_receipt_id(
                issuer,
                &record,
                value.scope.as_ref().unwrap().storage_boundary,
            )
        };
        assert_eq!(id(&value.issuer_id), id(&value.issuer_id));
        assert_ne!(
            id(&value.issuer_id),
            id(&"ak:did_core:web:other.example".parse().unwrap())
        );
        let bytes = value.canonical_proof_input().unwrap();
        let payload = bytes
            .strip_prefix(b"ak.erasure_receipt.payload.v1\n")
            .unwrap();
        let unsigned = canonical::unsigned_value(&value, &["proofs"]).unwrap();
        assert_eq!(payload, canonical::canonical_json_bytes(&unsigned).unwrap());
        value.proofs.clear();
        assert_eq!(bytes, value.canonical_proof_input().unwrap());
    }

    #[test]
    fn transport_failures_are_not_receipt_rejections() {
        for reason in ["unauthorized", "duplicate_conflict"] {
            assert!(
                serde_json::from_value::<ErasureReceiptRejectionReason>(Value::from(reason))
                    .is_err()
            );
        }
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
    fn erasure_receipt_matches_the_typed_reference_cases() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/schema-validation-fixture.json",
        )
        .unwrap();
        let mut exercised = (0, 0);
        for row in fixture["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["schema_ref"] == "schemas/erasure-receipt.schema.json")
        {
            let parsed = serde_json::from_value::<ErasureReceipt>(row["instance"].clone());
            if row["expect_valid"].as_bool().unwrap() {
                let receipt = parsed.unwrap();
                receipt.validate_minimal().unwrap();
                assert_eq!(serde_json::to_value(&receipt).unwrap(), row["instance"]);
                exercised.0 += 1;
            } else {
                assert!(
                    !parsed.is_ok_and(|value| value.validate_schema().is_ok()),
                    "accepted {}",
                    row["case_id"]
                );
                exercised.1 += 1;
            }
        }
        assert!(exercised.0 >= 1 && exercised.1 >= 4);
    }

    #[test]
    fn erasure_authorization_refs_are_narrower_than_target_refs() {
        let value = receipt();
        let event =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [4; 32]);
        let realm = RealmId::from_event_id(&event);
        let mut subject = value.clone();
        subject.subject.kind = ErasureSubjectKind::Realm;
        subject.subject.subject_ref = realm.to_string();
        subject.validate_schema().unwrap();
        assert_eq!(
            serde_json::to_value(&subject).unwrap()["subject"]["kind"],
            "realm"
        );
        subject.subject.subject_ref = arkret_wire::SpaceId::from_event_id(&event).to_string();
        assert!(subject.validate_schema().is_err());
        for reference in [
            value.receipt_id,
            realm.to_string(),
            subject.subject.subject_ref,
            value.issuer_id.to_string(),
            format!("blake3:{}", "c".repeat(64)),
            format!("sha256:{}", "0".repeat(64)),
        ] {
            assert!(valid_link(&reference));
            assert!(
                serde_json::from_value::<ErasureAuthorizationRef>(Value::String(reference))
                    .is_err()
            );
        }
        for invalid in ["did:web:issuer.example", "ak:space:invalid", "blake3:bad"] {
            assert!(!valid_link(invalid));
        }
        for reference in [
            event.as_str(),
            "ak:policy:0196417d-8400-7000-8000-000000000000",
            "ak:account_status_record:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g",
        ] {
            let typed: ErasureAuthorizationRef =
                serde_json::from_value(Value::from(reference)).unwrap();
            assert_eq!(serde_json::to_value(typed).unwrap(), reference);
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
        invalid.erased_classes = Some(vec![ErasedClass::BlobBytes, ErasedClass::BlobBytes]);
        assert!(invalid.validate_minimal().is_err());
    }

    #[test]
    fn empty_manifest_is_signed_without_execution_or_storage_information() {
        let mut value = receipt();
        let original = value.canonical_proof_input().unwrap();
        value.applicable_storage_boundaries.clear();
        value.outcome = ErasureAttemptOutcome::NoApplicableBoundaries;
        assert!(value.validate_minimal().is_err());
        value.scope = None;
        value.erased_classes = None;
        value.validate_minimal().unwrap();
        assert_ne!(original, value.canonical_proof_input().unwrap());
        let wire = serde_json::to_value(&value).unwrap();
        assert_eq!(
            serde_json::from_value::<ErasureReceipt>(wire.clone()).unwrap(),
            value
        );
        for field in [
            "scope",
            "erased_classes",
            "legal_hold_ref",
            "supersedes_receipt_id",
            "verification_linkage",
        ] {
            assert!(wire.get(field).is_none());
            let mut bad = wire.clone();
            bad[field] = Value::Null;
            assert!(serde_json::from_value::<ErasureReceipt>(bad).is_err());
        }
        for (field, object) in [
            ("erased_classes", serde_json::json!([])),
            ("verification_linkage", serde_json::json!({})),
        ] {
            let mut bad = wire.clone();
            bad[field] = object;
            assert!(serde_json::from_value::<ErasureReceipt>(bad).is_err());
        }
    }

    #[test]
    fn manifest_binds_boundary_order_membership_and_predecessor() {
        use ErasureStorageBoundary::{BlobStore, ServiceDefined};
        let proof_conflict = |value: &ErasureReceipt| {
            let bytes = canonical::canonical_json_bytes(value).unwrap();
            let parsed: ErasureReceiptPackage = serde_json::from_slice(&bytes).unwrap();
            parsed.receipt.validate_schema().unwrap();
            assert_eq!(
                parsed.receipt.canonical_proof_input().unwrap(),
                value.canonical_proof_input().unwrap()
            );
            assert!(parsed.validate_bindings().is_err());
        };
        let mut value = receipt();
        let original = value.canonical_proof_input().unwrap();
        value.applicable_storage_boundaries = vec![ServiceDefined, ServiceDefined];
        assert!(value.validate_schema().is_err());
        for invalid in [vec![BlobStore], vec![ServiceDefined, BlobStore]] {
            value.applicable_storage_boundaries = invalid;
            proof_conflict(&value);
        }
        value.applicable_storage_boundaries = vec![BlobStore, ServiceDefined];
        value.validate_minimal().unwrap();
        assert_ne!(original, value.canonical_proof_input().unwrap());
        value.supersedes_receipt_id = Some(value.receipt_id.clone());
        proof_conflict(&value);
        value.supersedes_receipt_id = Some(receipt().receipt_id);
        value.validate_minimal().unwrap();
        value.outcome = ErasureAttemptOutcome::BlockedByLegalHold;
        value.legal_hold_ref = Some(format!("sha256:{}", "a".repeat(64)));
        assert!(value.validate_minimal().is_err());
        value.supersedes_receipt_id = None;
        value.validate_minimal().unwrap();
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AccountErasureStatusResponseBody {
    pub application: arkret_models_identity::ErasureApplication,
    pub erasure_state: ErasureState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub affected_peer_manifest: Option<AccountErasureAffectedPeerManifest>,
    pub peers: Vec<AccountErasureAffectedPeerEntry>,
    pub total_receipt_count: u64,
    pub receipts_digest: Hash,
    pub receipts: Vec<ErasureReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub next_cursor: Option<arkret_wire::Cursor>,
    pub has_more: bool,
}

impl Serialize for AccountErasureStatusResponseBody {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate_shape().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AccountErasureStatusResponseBody {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        value.validate_shape().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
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
