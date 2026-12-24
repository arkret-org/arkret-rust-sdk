//! Closed MLS historical leaf authority and signed roster read carriers.

use arkret_canonical::Timestamp;
use arkret_models_crypto::KeyOperationSignature;
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::cursor::validate_stream_cursor;
use arkret_wire::{
    ActorId, Base64UrlString, BlobRef, DidCoreId, EndpointId, EventId, Hash, ScopeRef,
};
use serde::{Deserialize, Serialize};

use crate::internal_prelude::{Result, WireError};

pub const MLS_ROSTER_PEER_BYTES: usize = 4_194_304;
pub const MLS_ROSTER_SELF_BYTES: usize = 2_097_152;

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
    #[serde(rename = "target_commit_event_id")]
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
        if !matches!(
            &self.effective_scope,
            ScopeRef::Realm { .. } | ScopeRef::Call { .. }
        ) {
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
            effective_scope: self.effective_scope.clone(),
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
    pub effective_scope: ScopeRef,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: EventId,
    #[serde(rename = "target_commit_event_id")]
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
        if !matches!(
            &self.effective_scope,
            ScopeRef::Realm { .. } | ScopeRef::Call { .. }
        ) || (self.target_epoch == 0 && self.target_commit_event_ref != self.genesis_event_ref)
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

/// Counterpart: `content-encryption.schema.json#/$defs/roster_recovery_source`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterRecoverySource {
    pub attestation: arkret_models_crypto::ContentRecoverySourceAttestation,
    pub origin_resolution_digest: Hash,
}

impl MlsRosterRecoverySource {
    pub fn restore(
        &self,
        resolution: &AuthenticatedServiceResolution,
    ) -> Result<crate::content_history::ContentRecoverySource> {
        if resolution_digest(resolution)? != self.origin_resolution_digest {
            return Err(WireError::Protocol(
                "recovery source resolution digest mismatch".into(),
            ));
        }
        Ok(crate::content_history::ContentRecoverySource {
            attestation: self.attestation.clone(),
            origin_resolution: resolution.clone(),
        })
    }
}

pub fn resolution_digest(resolution: &AuthenticatedServiceResolution) -> Result<Hash> {
    Ok(Hash::new(arkret_canonical::canonical_sha256(resolution)?)?)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep the existing public wire variants inline for callers constructing signed roster records."
)]
pub enum MlsRosterRecord {
    Genesis {
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        committed_at: Timestamp,
        #[serde(rename = "genesis_event_id")]
        genesis_event_ref: EventId,
        actor_id: ActorId,
        leaf_signature_key_base64url: Base64UrlString,
        endpoint: EndpointId,
        #[serde(rename = "authorization_event_id")]
        authorization_event_ref: EventId,
    },
    Add {
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        committed_at: Timestamp,
        #[serde(rename = "commit_event_id")]
        commit_event_ref: EventId,
        consumed_proposal_ordinal: u64,
        sender_actor_id: ActorId,
        proposal_wire_base64url: Base64UrlString,
        commit_stream_position: u64,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        epoch: u64,
        claim_attestation: arkret_wire::KeyPackageClaimAttestation,
        claim_issuer_resolution_digest: Hash,
    },
    Recovery {
        commit_event: arkret_wire::Event,
        covering_commit: arkret_wire::StreamCommit,
        producer_signer_fact: crate::authority_commit::HistoricalProducerSignerFact,
        recovery_source: MlsRosterRecoverySource,
        base_group_info_ref: BlobRef,
        base_ratchet_tree_ref: BlobRef,
    },
}

impl MlsRosterRecord {
    pub fn resolution_digest(&self) -> Option<&Hash> {
        match self {
            Self::Genesis { .. } => None,
            Self::Add {
                claim_issuer_resolution_digest,
                ..
            } => Some(claim_issuer_resolution_digest),
            Self::Recovery {
                recovery_source, ..
            } => Some(&recovery_source.origin_resolution_digest),
        }
    }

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
        if self
            .resolution_digest()
            .is_some_and(|hash| !hash.as_str().starts_with("sha256:"))
        {
            return Err(WireError::Protocol(
                "invalid roster resolution digest".into(),
            ));
        }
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
            crate::content_history::validate_original_attestation(
                &recovery_source.attestation,
                commit_event,
                covering_commit.committed_at,
                producer_signer_fact,
            )?;
            self.recovery_producer_key()?;
        }
        if let Self::Add {
            committed_at,
            proposal_wire_base64url,
            claim_attestation,
            ..
        } = self
        {
            if !arkret_wire::ProtocolTimeToleranceScenario::MlsClaimReplay.accepts_window(
                claim_attestation.claimed_at,
                claim_attestation.expires_at,
                *committed_at,
            ) {
                return Err(WireError::Protocol(
                    "MLS admission is outside the KeyPackage claim window".into(),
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
    pub governance_station_id: DidCoreId,
    pub effective_scope: ScopeRef,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: EventId,
    pub group_info_ref: BlobRef,
    pub ratchet_tree_ref: BlobRef,
    #[serde(rename = "target_commit_event_id")]
    pub target_commit_event_ref: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub target_epoch: u64,
    #[serde(rename = "authority_head_commit_event_id")]
    pub authority_head_commit_event_ref: EventId,
    pub caller_actor_id: ActorId,
    pub total_record_count: u64,
    pub page_count: u64,
    pub records_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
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
        if self.effective_scope != request.effective_scope
            || self.effective_scope.canonical_mls_group_id()?
                != request.effective_scope.canonical_mls_group_id()?
            || self.genesis_event_ref != request.genesis_event_ref
            || self.target_commit_event_ref != request.target_commit_event_ref
            || self.target_epoch != request.target_epoch
            || self.caller_actor_id != request.caller_actor_id
            || self.total_record_count > 9_007_199_254_740_991
            || self.signature.kid.as_str().chars().count() > 2304
            || arkret_canonical::canonical_json_bytes(self)?.len() > 32768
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

/// Counterpart: `mls-roster-authority.schema.json#/$defs/self_roster_page`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsSelfRosterPage {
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
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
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
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
    pub service_resolutions: Vec<AuthenticatedServiceResolution>,
}

impl MlsRosterAuthorityReadResponseBody {
    pub fn selected_page_count(&self) -> u64 {
        self.manifest.page_count
    }
    pub fn validate_continuation(&self) -> Result<()> {
        validate_roster_cursor(self.has_more, self.next_cursor.as_deref())
    }
    pub fn self_page(&self) -> MlsSelfRosterPage {
        MlsSelfRosterPage {
            manifest: self.manifest.clone(),
            page_index: self.page_index,
            records: self.records.clone(),
            next_cursor: self.next_cursor.clone(),
            has_more: self.has_more,
            endpoint_auth_bundles: self.endpoint_auth_bundles.clone(),
        }
    }
    pub fn resolution_index(
        &self,
    ) -> Result<std::collections::BTreeMap<&str, &AuthenticatedServiceResolution>> {
        let mut index = std::collections::BTreeMap::new();
        let mut originals = self.service_resolutions.iter();
        for digest in self
            .records
            .iter()
            .filter_map(MlsRosterRecord::resolution_digest)
        {
            if index.contains_key(digest.as_str()) {
                continue;
            }
            let original = originals
                .next()
                .ok_or_else(|| WireError::Protocol("missing roster resolution".into()))?;
            if &resolution_digest(original)? != digest || original.service_kind != "station" {
                return Err(WireError::Protocol(
                    "invalid roster resolution or dictionary order".into(),
                ));
            }
            index.insert(digest.as_str(), original);
        }
        if originals.next().is_some() {
            return Err(WireError::Protocol("surplus roster resolution".into()));
        }
        Ok(index)
    }
    pub fn validate_selection(&self, request: &MlsRosterAuthorityReadRequestBody) -> Result<()> {
        self.resolution_index()?;
        if arkret_canonical::canonical_json_bytes(self)?.len() > MLS_ROSTER_PEER_BYTES {
            return Err(WireError::Protocol(
                "peer roster page exceeds budget".into(),
            ));
        }
        self.validate_continuation()?;
        self.manifest.validate_for_request(request)
    }
}

/// Independent JCS bounds for admission and longest-prefix partitioning.
/// The placeholders are single JSON digits. Both pages reserve a continuation.
pub fn roster_page_bounds(
    records: &[MlsRosterRecord],
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    resolutions: &[AuthenticatedServiceResolution],
) -> Result<(usize, usize)> {
    use serde_json::json;
    let mut core =
        json!({"manifest":0,"page_index":0,"records":records,"next_cursor":0,"has_more":true});
    if !bundles.is_empty() {
        core["endpoint_auth_bundles"] = json!(bundles);
    }
    let key = "A".repeat(43);
    let mut adds = Vec::new();
    let mut recoveries = Vec::new();
    for record in records {
        match record {
            MlsRosterRecord::Genesis{..}=>(),
            MlsRosterRecord::Add{claim_attestation,..}=>adds.push(json!({
                "record_digest":arkret_canonical::canonical_sha256(record)?,
                "claim_attestation_signing_key":{"verification_method":claim_attestation.signature.kid,"public_key_base64url":key}
            })),
            MlsRosterRecord::Recovery{..}=>recoveries.push(json!({
                "record_digest":arkret_canonical::canonical_sha256(record)?,
                "public_key_base64url":key
            }))
        }
    }
    let mut wrapper = json!({"roster":core,"manifest_signing_key":{"verification_method":0,"public_key_base64url":key},"add_signing_keys":adds});
    if !recoveries.is_empty() {
        wrapper["recovery_signing_keys"] = json!(recoveries);
    }
    core["service_resolutions"] = json!(resolutions);
    const RESERVED: usize = (32768 - 1) + (16 - 1) + (6146 - 1);
    Ok((
        arkret_canonical::canonical_json_bytes(&core)?.len() + RESERVED,
        arkret_canonical::canonical_json_bytes(&wrapper)?.len() + RESERVED + (13826 - 1),
    ))
}

impl MlsSelfRosterPage {
    pub fn selected_page_count(&self) -> u64 {
        self.manifest.page_count
    }

    pub fn validate_selection(&self, request: &MlsRosterAuthorityReadRequestBody) -> Result<()> {
        self.validate_continuation()?;
        self.manifest.validate_for_request(request)
    }

    pub fn validate_continuation(&self) -> Result<()> {
        validate_roster_cursor(self.has_more, self.next_cursor.as_deref())
    }
}

fn validate_roster_cursor(has_more: bool, next_cursor: Option<&str>) -> Result<()> {
    if has_more != next_cursor.is_some() {
        return Err(WireError::Protocol(
            "MLS roster has_more must agree with next_cursor".to_owned(),
        ));
    }
    if let Some(cursor) = next_cursor {
        validate_stream_cursor(cursor, "MLS roster next_cursor")?;
    }
    Ok(())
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
    pub roster: MlsSelfRosterPage,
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
            "authorization_event_id",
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
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: EventId,
    #[serde(rename = "current_mls_commit_event_id")]
    pub current_mls_commit_event_ref: EventId,
    pub caller_actor_id: ActorId,
    pub endpoint: EndpointId,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "recovery_authorization_event_id")]
    pub recovery_authorization_event_ref: Option<EventId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRemovalTargetsReadResponseBody {
    pub effective_scope: ScopeRef,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: EventId,
    #[serde(rename = "current_mls_commit_event_id")]
    pub current_mls_commit_event_ref: EventId,
    pub caller_actor_id: ActorId,
    pub endpoint: EndpointId,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "recovery_authorization_event_id")]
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
    pub fn validate_for_request(&self, request: &MlsRemovalTargetsReadRequestBody) -> Result<()> {
        request.validate()?;
        if self.effective_scope != request.effective_scope
            || self.genesis_event_ref != request.genesis_event_ref
            || self.current_mls_commit_event_ref != request.current_mls_commit_event_ref
            || self.caller_actor_id != request.caller_actor_id
            || self.endpoint != request.endpoint
            || self.authorization_event_ref != request.authorization_event_ref
            || self.recovery_authorization_event_ref != request.recovery_authorization_event_ref
            || self
                .removal_leaf_indices
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(WireError::Protocol(
                "MLS removal targets selector or order mismatch".into(),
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
            "genesis_event_id":event(2),
            "current_mls_commit_event_id":event(3),
        "caller_actor_id": arkret_wire::ActorId::realm(arkret_wire::RealmActorId::from_creation(realm.clone(), &event(4))),
            "endpoint":{"kind":"device","device_id":"ak:device:01904100-0000-7000-8000-000000000001"},
            "authorization_event_id":event(4)
        });
        let request: MlsRemovalTargetsReadRequestBody =
            serde_json::from_value(selector.clone()).unwrap();
        let mut response = selector.clone();
        response.as_object_mut().unwrap().extend(json!({
            "public_tree_ref":format!("ak:blob:{}",arkret_canonical::canonical::digest(arkret_canonical::DigestSuite::Sha256,b"tree")),
            "epoch":"4","current_key_access_revision":"8","covered_key_access_revision":"6",
            "removal_leaf_indices":[1,8],"governance_station_id":"ak:did_core:webvh:z6mkfixturestation",
            "governance_generation":"2"
        }).as_object_mut().unwrap().clone());
        let projection: MlsRemovalTargetsReadResponseBody =
            serde_json::from_value(response.clone()).unwrap();
        projection.validate_for_request(&request).unwrap();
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
    }
}
