//! Closed MLS historical leaf authority and signed roster read carriers.

use arkret_models_crypto::KeyOperationSignature;
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::cursor::validate_stream_cursor;
use arkret_wire::{
    ActorId, Base64UrlString, BlobRef, DidCoreId, EndpointId, EventId, Hash, MlsGroupId, ScopeRef,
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub installation_nonce: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub full_manifest_digest: Option<Hash>,
}

impl MlsMemberRosterAuthorityReadRequestBody {
    pub fn validate(&self) -> Result<()> {
        if !matches!(
            &self.effective_scope,
            ScopeRef::Realm { .. } | ScopeRef::Sidecar { .. } | ScopeRef::Call { .. }
        ) {
            return Err(WireError::Protocol(
                "MLS member roster selectors are inconsistent".to_owned(),
            ));
        }
        if self.installation_nonce.as_ref().is_some_and(|nonce| {
            self.full_manifest_digest.is_some()
                || nonce.len() != 43
                || arkret_canonical::base64url::base64url_decode(nonce)
                    .map_or(true, |bytes| bytes.len() != 32)
        }) {
            return Err(WireError::Protocol(
                "invalid roster installation selector".into(),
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
            effective_scope: self.effective_scope.clone(),
            mls_group_id: self.mls_group_id.clone(),
            genesis_event_ref,
            target_commit_event_ref: self.target_commit_event_ref.clone(),
            target_epoch: self.target_epoch,
            caller_actor_id: self.caller_actor_id.clone(),
            cursor: self.cursor.clone(),
            installation_nonce: self.installation_nonce.clone(),
            full_manifest_digest: self.full_manifest_digest.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterAuthorityReadRequestBody {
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub installation_nonce: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub full_manifest_digest: Option<Hash>,
}

impl MlsRosterAuthorityReadRequestBody {
    pub fn validate(&self) -> Result<()> {
        if !matches!(
            &self.effective_scope,
            ScopeRef::Realm { .. } | ScopeRef::Sidecar { .. } | ScopeRef::Call { .. }
        ) || (self.target_epoch == 0 && self.target_commit_event_ref != self.genesis_event_ref)
        {
            return Err(WireError::Protocol(
                "MLS roster request selectors are inconsistent".to_owned(),
            ));
        }
        if self.installation_nonce.as_ref().is_some_and(|nonce| {
            self.full_manifest_digest.is_some()
                || nonce.len() != 43
                || arkret_canonical::base64url::base64url_decode(nonce)
                    .map_or(true, |bytes| bytes.len() != 32)
        }) {
            return Err(WireError::Protocol(
                "invalid roster installation selector".into(),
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
        endpoint: EndpointId,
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
        covering_commit: arkret_wire::StreamCommit,
        producer_signer_fact: crate::authority_commit::HistoricalProducerSignerFact,
        recovery_source: crate::content_history::ContentRecoverySource,
        base_group_info_ref: BlobRef,
        base_ratchet_tree_ref: BlobRef,
    },
}

impl MlsRosterRecord {
    /// The projected key is the original producer key committed by the winning StreamCommit.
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
        if self.effective_scope != request.effective_scope
            || self.mls_group_id != request.mls_group_id
            || self.genesis_event_ref != request.genesis_event_ref
            || self.target_commit_event_ref != request.target_commit_event_ref
            || self.target_epoch != request.target_epoch
            || self.caller_actor_id != request.caller_actor_id
            || self.total_record_count == 0
            || self.page_count < self.total_record_count.div_ceil(256)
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterInstallationManifest {
    pub installation_nonce: String,
    pub full_manifest_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub target_ratchet_tree_ref: BlobRef,
    pub total_record_count: u64,
    pub page_count: u64,
    pub records_digest: Hash,
    pub signature: KeyOperationSignature,
}
impl MlsRosterInstallationManifest {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, b"ak.mls_roster_installation_manifest.v1\n")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MlsRosterInstallationPurpose {
    Genesis,
    ActiveEndpoint,
    Dependency,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterInstallationSource {
    pub record_index: u64,
    pub purpose: MlsRosterInstallationPurpose,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterInstallation {
    pub manifest: MlsRosterInstallationManifest,
    pub sources: Vec<MlsRosterInstallationSource>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterAuthorityReadResponseBody {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub installation: Option<MlsRosterInstallation>,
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
    pub fn selected_page_count(&self) -> u64 {
        self.installation
            .as_ref()
            .map_or(self.manifest.page_count, |selection| {
                selection.manifest.page_count
            })
    }

    pub fn validate_selection(&self, request: &MlsRosterAuthorityReadRequestBody) -> Result<()> {
        self.validate_continuation()?;
        if self
            .installation
            .as_ref()
            .map(|selection| &selection.manifest.installation_nonce)
            != request.installation_nonce.as_ref()
        {
            return Err(WireError::Protocol(
                "MLS response differs from the requested roster view".into(),
            ));
        }
        if let Some(full_digest) = self
            .installation
            .as_ref()
            .map(|selection| &selection.manifest.full_manifest_digest)
            .or(request.full_manifest_digest.as_ref())
        {
            if full_digest.as_str()
                != arkret_canonical::canonical_sha256(&self.manifest)
                    .map_err(|err| WireError::Protocol(err.to_string()))?
            {
                return Err(WireError::Protocol(
                    "MLS roster is not the selected signed manifest".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn validate_continuation(&self) -> Result<()> {
        if let Some(installation) = &self.installation {
            let sources = &installation.sources;
            if sources.is_empty()
                || sources.len() > 256
                || sources.len() != self.records.len()
                || sources
                    .windows(2)
                    .any(|pair| pair[0].record_index >= pair[1].record_index)
                || sources
                    .iter()
                    .any(|source| source.record_index >= self.manifest.total_record_count)
                || self.page_index >= installation.manifest.page_count
                || installation.manifest.total_record_count == 0
                || installation.manifest.total_record_count > self.manifest.total_record_count
                || installation.manifest.page_count
                    < installation.manifest.total_record_count.div_ceil(256)
                || installation.manifest.page_count > installation.manifest.total_record_count
                || installation.manifest.signature.kid != self.manifest.signature.kid
                || sources.iter().any(|source| {
                    (source.record_index == 0)
                        != (source.purpose == MlsRosterInstallationPurpose::Genesis)
                })
                || (self.page_index == 0 && sources[0].record_index != 0)
            {
                return Err(WireError::Protocol(
                    "invalid MLS roster installation sources".into(),
                ));
            }
        }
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRemovalTargetsReadRequestBody {
    pub effective_scope: ScopeRef,
    pub genesis_event_ref: EventId,
    pub current_mls_commit_event_ref: EventId,
    pub caller_actor_id: ActorId,
    pub endpoint: EndpointId,
    pub authorization_event_ref: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub recovery_authorization_event_ref: Option<EventId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRemovalTargetsReadResponseBody {
    pub effective_scope: ScopeRef,
    pub genesis_event_ref: EventId,
    pub current_mls_commit_event_ref: EventId,
    pub caller_actor_id: ActorId,
    pub endpoint: EndpointId,
    pub authorization_event_ref: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub recovery_authorization_event_ref: Option<EventId>,
    pub public_tree_ref: BlobRef,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub epoch: u64,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub current_key_access_revision: u64,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub covered_key_access_revision: u64,
    pub removal_leaf_indices: Vec<u32>,
    pub governance_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub signature: KeyOperationSignature,
}

impl MlsRemovalTargetsReadRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.effective_scope.authority_scope().validate_chat()?;
        self.caller_actor_id.validate()?;
        match (&self.caller_actor_id, &self.endpoint) {
            (ActorId::Account { .. }, _) => Ok(()),
            (ActorId::Realm { realm_actor_id }, EndpointId::Device { .. })
                if self.effective_scope.authority_scope().as_realm_scope()
                    == Some(&realm_actor_id.realm_id) =>
            {
                Ok(())
            }
            _ => Err(WireError::Protocol(
                "invalid removal target caller and endpoint".into(),
            )),
        }
    }
}
impl MlsRemovalTargetsReadResponseBody {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, b"ak.mls.removal_targets.v1\n")
    }

    pub fn validate_for_request(
        &self,
        request: &MlsRemovalTargetsReadRequestBody,
        now: DateTime<Utc>,
    ) -> Result<()> {
        request.validate()?;
        if self.effective_scope != request.effective_scope
            || self.genesis_event_ref != request.genesis_event_ref
            || self.current_mls_commit_event_ref != request.current_mls_commit_event_ref
            || self.caller_actor_id != request.caller_actor_id
            || self.endpoint != request.endpoint
            || self.authorization_event_ref != request.authorization_event_ref
            || self.recovery_authorization_event_ref != request.recovery_authorization_event_ref
            || self.issued_at > now
            || self.expires_at <= now
            || self.expires_at - self.issued_at > chrono::Duration::seconds(60)
            || self
                .removal_leaf_indices
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(WireError::Protocol(
                "MLS removal targets selector, lifetime or order mismatch".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod removal_target_tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn endpoint_bound_removal_projection_matches_both_formal_carriers() {
        let registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()
            .unwrap()
            .unwrap();
        let event = |n| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32]);
        let realm = arkret_wire::RealmId::from_event_id(&event(1));
        let selector = json!({
            "effective_scope":{"kind":"realm","realm_id":realm},
            "genesis_event_ref":event(2),
            "current_mls_commit_event_ref":event(3),
            "caller_actor_id":{"kind":"realm","realm_actor_id":{"realm_id":realm,"principal_id":"ak:did_core:webvh:z6mkfixturegateway"}},
            "endpoint":{"kind":"device","device_id":"ak:device:01904100-0000-7000-8000-000000000001"},
            "authorization_event_ref":event(4)
        });
        let request: MlsRemovalTargetsReadRequestBody =
            serde_json::from_value(selector.clone()).unwrap();
        let mut response = selector.clone();
        response.as_object_mut().unwrap().extend(json!({
            "public_tree_ref":format!("ak:blob:{}",arkret_canonical::canonical::digest(arkret_canonical::DigestSuite::Sha256,b"tree")),
            "epoch":"4","current_key_access_revision":"8","covered_key_access_revision":"6",
            "removal_leaf_indices":[1,8],"governance_station_id":"ak:did_core:webvh:z6mkfixturestation",
            "governance_generation":"2","issued_at":"2026-12-13T00:00:00.000Z","expires_at":"2026-12-13T00:01:00.000Z",
            "signature":{"kid":"did:webvh:station#key","signature":"YQ"}
        }).as_object().unwrap().clone());
        let projection: MlsRemovalTargetsReadResponseBody =
            serde_json::from_value(response.clone()).unwrap();
        projection
            .validate_for_request(&request, projection.issued_at)
            .unwrap();
        for (shape, value) in [("request", selector), ("response", response.clone())] {
            registry
                .validate_value(
                    &format!(
                        "{}#/$defs/mls_removal_targets_read_{shape}_body",
                        arkret_wire::SchemaId::MLS_ROSTER_AUTHORITY_V1
                    ),
                    &value,
                )
                .unwrap();
        }
        assert_eq!(serde_json::to_value(&projection).unwrap(), response);
        response.as_object_mut().unwrap().remove("signature");
        let mut bytes = b"ak.mls.removal_targets.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&response).unwrap());
        assert_eq!(projection.signing_bytes().unwrap(), bytes);
    }
}
