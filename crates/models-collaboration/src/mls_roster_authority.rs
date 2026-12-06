//! Closed MLS historical leaf authority and signed roster read carriers.

use arkret_models_crypto::KeyOperationSignature;
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::cursor::validate_stream_cursor;
use arkret_wire::{
    ActorId, Base64UrlString, BlobRef, DidCoreId, EventId, Hash, MlsGroupId,
    MlsWelcomeRecipientEndpoint, RealmId, ScopeRef,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::internal_prelude::{Result, WireError};

fn signing_bytes<T: Serialize>(value: &T, domain: &[u8]) -> Result<Vec<u8>> {
    let mut unsigned = serde_json::to_value(value)
        .map_err(|error| WireError::Protocol(format!("MLS roster signing body: {error}")))?;
    unsigned
        .as_object_mut()
        .and_then(|object| object.remove("signature"))
        .ok_or_else(|| WireError::Protocol("MLS roster signing body lacks signature".to_owned()))?;
    let canonical = arkret_canonical::canonical_json_bytes(&unsigned)
        .map_err(|error| WireError::Protocol(error.to_string()))?;
    let mut bytes = Vec::with_capacity(domain.len() + canonical.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(&canonical);
    Ok(bytes)
}

/// Member selectors contain only the exact accepted target already held by
/// the caller. Genesis is derived at the own Station's authorized read cut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsMemberRosterAuthorityReadRequestBody {
    pub realm_id: RealmId,
    pub effective_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    pub target_commit_event_ref: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub target_epoch: u64,
    pub caller_actor_id: ActorId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cursor: Option<String>,
}

impl MlsMemberRosterAuthorityReadRequestBody {
    pub fn validate(&self) -> Result<()> {
        if self.effective_scope.realm_id_opt() != Some(&self.realm_id)
            || !matches!(
                &self.effective_scope,
                ScopeRef::Realm { .. } | ScopeRef::Sidecar { .. }
            )
        {
            return Err(WireError::Protocol(
                "MLS member roster selectors are inconsistent".to_owned(),
            ));
        }
        if let Some(cursor) = &self.cursor {
            validate_stream_cursor(cursor, "MLS member roster cursor")?;
        }
        Ok(())
    }

    /// Native own-Station provenance or its authenticated signed manifest is
    /// required before this exact peer selector can be used.
    pub fn with_accepted_genesis(
        &self,
        genesis_event_ref: EventId,
    ) -> MlsRosterAuthorityReadRequestBody {
        MlsRosterAuthorityReadRequestBody {
            realm_id: self.realm_id.clone(),
            effective_scope: self.effective_scope.clone(),
            mls_group_id: self.mls_group_id.clone(),
            genesis_event_ref,
            target_commit_event_ref: self.target_commit_event_ref.clone(),
            target_epoch: self.target_epoch,
            caller_actor_id: self.caller_actor_id.clone(),
            cursor: self.cursor.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterAuthorityReadRequestBody {
    pub realm_id: RealmId,
    pub effective_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    pub genesis_event_ref: EventId,
    pub target_commit_event_ref: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub target_epoch: u64,
    pub caller_actor_id: ActorId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cursor: Option<String>,
}

impl MlsRosterAuthorityReadRequestBody {
    pub fn validate(&self) -> Result<()> {
        if self.effective_scope.realm_id_opt() != Some(&self.realm_id)
            || !matches!(
                &self.effective_scope,
                ScopeRef::Realm { .. } | ScopeRef::Sidecar { .. }
            )
            || (self.target_epoch == 0 && self.target_commit_event_ref != self.genesis_event_ref)
        {
            return Err(WireError::Protocol(
                "MLS roster request selectors are inconsistent".to_owned(),
            ));
        }
        if let Some(cursor) = &self.cursor {
            validate_stream_cursor(cursor, "MLS governor roster cursor")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep the existing public wire variants inline for callers constructing signed roster records."
)]
pub enum MlsRosterRecord {
    Genesis {
        genesis_event_ref: EventId,
        actor_id: ActorId,
        leaf_signature_key_base64url: Base64UrlString,
        endpoint: MlsWelcomeRecipientEndpoint,
        authorization_event_ref: EventId,
    },
    Add {
        commit_event_ref: EventId,
        consumed_proposal_ordinal: u64,
        sender_actor_id: ActorId,
        proposal_wire_base64url: Base64UrlString,
        commit_stream_position: u64,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        epoch: u64,
        claim_attestation: arkret_wire::KeyPackageClaimAttestation,
        claim_issuer_resolution: AuthenticatedServiceResolution,
    },
    Recovery {
        commit_event: arkret_wire::Event,
        covering_commit: arkret_wire::RealmCommit,
        producer_signer_fact: crate::authority_commit::HistoricalProducerSignerFact,
        recovery_source: crate::content_history::ContentRecoverySource,
        base_group_info_ref: BlobRef,
        base_ratchet_tree_ref: BlobRef,
    },
}

impl MlsRosterRecord {
    /// The projected key is the original producer key committed by the winning RealmCommit.
    pub fn recovery_producer_key(&self) -> Result<&str> {
        use crate::authority_commit::HistoricalProducerSignerFact as Fact;
        let Self::Recovery {
            producer_signer_fact,
            recovery_source,
            ..
        } = self
        else {
            return Err(WireError::Protocol(
                "expected a recovery roster record".into(),
            ));
        };
        let key = match producer_signer_fact {
            Fact::AccountDevice(fact) => fact.key.public_key_base64url.as_str(),
            Fact::AgentRuntime(fact) => fact.public_key_base64url.as_str(),
            _ => {
                return Err(WireError::Protocol(
                    "unsupported recovery roster producer".into(),
                ));
            }
        };
        if key
            != recovery_source
                .attestation
                .replacement
                .signature_key_base64url
        {
            return Err(WireError::Protocol(
                "historical producer key differs from recovery leaf key".into(),
            ));
        }
        Ok(key)
    }

    pub fn validate_shape(&self) -> Result<()> {
        if let Self::Recovery {
            commit_event,
            covering_commit,
            producer_signer_fact,
            recovery_source,
            base_group_info_ref,
            base_ratchet_tree_ref,
        } = self
        {
            crate::mls_group_state_material::material_digest_from_ref(base_group_info_ref)?;
            crate::mls_group_state_material::material_digest_from_ref(base_ratchet_tree_ref)?;
            if commit_event.kind != arkret_wire::EventKind::MlsCommit
                || !commit_event.semantic_refs.is_empty()
                || commit_event.external_ref.is_some()
            {
                return Err(WireError::Protocol(
                    "recovery roster discloses an invalid Commit Event".into(),
                ));
            }
            let full = arkret_wire::CommittedEventFullView {
                event: commit_event.clone(),
                commit: covering_commit.clone(),
            };
            producer_signer_fact
                .validate_commit_binding(&full, arkret_canonical::DigestSuite::Sha256)?;
            let payload: arkret_models_crypto::MlsCommitPayload =
                serde_json::from_value(serde_json::to_value(&commit_event.payload)?)?;
            if payload.recovery_binding().is_none() {
                return Err(WireError::Protocol(
                    "recovery roster lacks replacement binding".into(),
                ));
            }
            recovery_source.validate_original_binding(
                commit_event,
                covering_commit.committed_at,
                producer_signer_fact,
            )?;
            self.recovery_producer_key()?;
        }
        if let Self::Add {
            proposal_wire_base64url,
            claim_attestation,
            claim_issuer_resolution,
            ..
        } = self
        {
            if claim_issuer_resolution.service_id != claim_attestation.issuer_station_id
                || claim_issuer_resolution.service_kind != "station"
            {
                return Err(WireError::Protocol(
                    "invalid historical claim issuer".into(),
                ));
            }
            let proposal =
                arkret_canonical::base64url::base64url_decode(proposal_wire_base64url.as_str())
                    .map_err(|_| {
                        WireError::Protocol("MLS roster Proposal is not base64url".to_owned())
                    })?;
            if proposal.is_empty()
                || arkret_canonical::base64url::base64url_encode(&proposal)
                    != proposal_wire_base64url.as_str()
            {
                return Err(WireError::Protocol(
                    "MLS roster Proposal is not canonical TLS bytes".to_owned(),
                ));
            }
            claim_attestation.validate_shape()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterAuthorityManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub sidecar_backup_strategy: Option<arkret_wire::EncryptionBackupStrategy>,
    pub governance_station_id: DidCoreId,
    pub realm_id: RealmId,
    pub effective_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    pub genesis_event_ref: EventId,
    pub group_info_ref: BlobRef,
    pub ratchet_tree_ref: BlobRef,
    pub target_commit_event_ref: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub target_epoch: u64,
    pub authority_head_commit_event_ref: EventId,
    pub caller_actor_id: ActorId,
    pub total_record_count: u64,
    pub page_count: u64,
    pub records_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    pub signature: KeyOperationSignature,
}

impl MlsRosterAuthorityManifest {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, b"ak.mls_roster_authority_manifest.v1\n")
    }

    pub fn validate_for_member_request(
        &self,
        request: &MlsMemberRosterAuthorityReadRequestBody,
    ) -> Result<()> {
        request.validate()?;
        self.validate_for_request(&request.with_accepted_genesis(self.genesis_event_ref.clone()))
    }

    pub fn validate_for_request(&self, request: &MlsRosterAuthorityReadRequestBody) -> Result<()> {
        request.validate()?;
        crate::mls_group_state_material::material_digest_from_ref(&self.group_info_ref)?;
        crate::mls_group_state_material::material_digest_from_ref(&self.ratchet_tree_ref)?;
        if self.sidecar_backup_strategy.is_some()
            != matches!(self.effective_scope, ScopeRef::Sidecar { .. })
        {
            return Err(WireError::Protocol(
                "backup strategy disclosure requires the native Sidecar roster".to_owned(),
            ));
        }
        if self.realm_id != request.realm_id
            || self.effective_scope != request.effective_scope
            || self.mls_group_id != request.mls_group_id
            || self.genesis_event_ref != request.genesis_event_ref
            || self.target_commit_event_ref != request.target_commit_event_ref
            || self.target_epoch != request.target_epoch
            || self.caller_actor_id != request.caller_actor_id
            || self.total_record_count == 0
            || self.page_count < self.total_record_count.div_ceil(8)
            || self.page_count > self.total_record_count
            || (self.target_epoch == 0
                && (self.target_commit_event_ref != self.genesis_event_ref
                    || self.authority_head_commit_event_ref != self.genesis_event_ref))
            || !self.records_digest.as_str().starts_with("sha256:")
        {
            return Err(WireError::Protocol(
                "MLS roster manifest does not match the requested cut".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterAuthorityReadResponseBody {
    pub manifest: MlsRosterAuthorityManifest,
    pub page_index: u64,
    pub records: Vec<MlsRosterRecord>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

impl MlsRosterAuthorityReadResponseBody {
    pub fn validate_continuation(&self) -> Result<()> {
        if self.has_more != self.next_cursor.is_some() {
            return Err(WireError::Protocol(
                "MLS roster has_more must agree with next_cursor".to_owned(),
            ));
        }
        if let Some(cursor) = &self.next_cursor {
            validate_stream_cursor(cursor, "MLS roster next_cursor")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterSigningKey {
    pub verification_method: arkret_wire::DidUrl,
    pub public_key_base64url: Base64UrlString,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterAddSigningKeys {
    pub record_digest: Hash,
    pub claim_attestation_signing_key: MlsRosterSigningKey,
}

include!("generated/mls_roster_authority_contracts.rs");

/// Exact non-portable key result from the authenticated own Account Station.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsSelfRosterAuthorityReadResponseBody {
    pub roster: MlsRosterAuthorityReadResponseBody,
    pub manifest_signing_key: MlsRosterSigningKey,
    pub add_signing_keys: Vec<MlsRosterAddSigningKeys>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub recovery_signing_keys: Option<Vec<MlsRosterRecoverySigningKey>>,
}

#[cfg(all(test, feature = "openapi"))]
mod openapi_tests {
    use serde_json::{Value, json};

    use super::*;

    fn resolve<'a>(schema: &'a Value, document: &'a Value) -> &'a Value {
        match schema.get("$ref").and_then(Value::as_str) {
            Some(reference) => document
                .pointer(reference.strip_prefix('#').unwrap())
                .expect("SDK schema reference"),
            None => schema,
        }
    }

    #[test]
    fn original_claim_openapi_requires_issuer_and_endpoint_binding() {
        let mut components = salvo_oapi::Components::new();
        let claim = serde_json::to_value(
            <arkret_wire::KeyPackageClaimAttestation as salvo_oapi::ToSchema>::to_schema(
                &mut components,
            ),
        )
        .unwrap();
        let document = json!({"components":components});
        let schema = resolve(&claim, &document);
        let required = schema["required"].as_array().unwrap();
        for field in [
            "claim_id",
            "signature",
            "issuer_station_id",
            "authorization_event_ref",
            "endpoint",
        ] {
            assert!(required.contains(&json!(field)), "{field}");
        }
    }
}
