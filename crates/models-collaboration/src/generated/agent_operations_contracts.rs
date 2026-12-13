// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/account-operations.schema.json
// Input: schemas/agent-operations.schema.json
// Input: schemas/authenticated-signer-resolution-evidence.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/service-operation-dtos.schema.json
// Input: schemas/string-profiles.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `agent-operations.schema.json#/$defs/agent_projection`.
/// Read projection of one Agent.
///
/// Field declaration order is byte-for-byte the properties order of
/// `agent-operations.schema.json#/$defs/agent_projection`. The definition is
/// closed (`additionalProperties: false`), so the projection carries no commit
/// coordinate: durable coordinates reach callers through the operation outcome
/// that accepted the Event, never through this read projection.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProjection {
    pub agent_id: DidCoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub display_name: Option<String>,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub avatar_blob_ref: Option<BlobRef>,
    pub lifecycle: AgentLifecycleState,
    pub readiness: AgentReadiness,
    pub presence: AgentPresence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_page`.
/// Field declaration order is byte-for-byte the properties order of
/// `agent-operations.schema.json#/$defs/agent_page`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPage {
    pub agents: Vec<AgentProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_view`.
/// Field declaration order is byte-for-byte the properties order of
/// `agent-operations.schema.json#/$defs/agent_view`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentView {
    pub agent: AgentProjection,
    #[serde(default)]
    pub grants: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub key_state: Option<KeyState>,
}

/// Counterpart: `agent-operations.schema.json#/$defs/key_state`.
/// Controller-private key, pairing-handle and authorization material for a
/// generic Agent view.
///
/// It deliberately carries no lifecycle, readiness, presence, runtime_state or
/// backup-readiness member: the three generic status axes are siblings on
/// `AgentProjection`, and the operation-local `runtime_state` diagnostic is
/// exposed only by the pairing poll.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyState {
    pub agent_id: DidCoreId,
    pub controller_account_id: AccountId,
    pub principal_control_realm_id: RealmId,
    pub controller_authorization_ref: DidUrl,
    pub requested_scope: AgentKeyScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub authorized_event_ref: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub authorized_verification_method: Option<DidUrl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub authorized_public_key_digest: Option<Hash>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_authorizations: Vec<AgentKeyAuthorizationState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub signer_resolution_evidence_ref: Option<SignerEvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub current_signer_evidence: Option<KeyStateCurrentSignerEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub current_key_authorization: Option<Box<arkret_wire::CommittedEventView>>,
    pub control_commit_id: StreamCommitId,
}

/// Counterpart: `agent-operations.schema.json#/$defs/sidecar_view`.
/// Read projection of one hosted Sidecar at its stream's committed head.
///
/// `desired_agent_ids` and `effective_agent_ids` are derived, never authored:
/// the effective set is a subset of the desired set, and the controller is
/// represented by `sidecar.controller_account_id` rather than being duplicated
/// into either array.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarView {
    pub sidecar: Sidecar,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub mls_context: Option<SidecarMlsContext>,
    pub access_readiness: SidecarAccessReadiness,
    pub participant_authority: crate::sidecar::SidecarParticipantAuthorityPreimage,
    pub effective_endpoints: Vec<crate::sidecar::SidecarEffectiveEndpoint>,
    pub audience_state: crate::sidecar::SidecarAudienceState,
    pub main_strand_id: arkret_wire::StrandId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub project_resume_candidate: Option<crate::sidecar::SidecarProjectResumeView>,
}

/// Counterpart: `agent-operations.schema.json#/$defs/sidecar_page`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarPage {
    pub sidecars: Vec<SidecarView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub next_cursor: Option<NonEmptyString>,
    pub has_more: bool,
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_current_signer_evidence`.
/// Complete content-addressed Agent signer root for the currently authorized
/// runtime key. `signer_resolution_evidence_ref` is the registered
/// `ak:signer_evidence` form of `SHA-256(RFC8785-JCS(authenticated_signer_evidence))`
/// and equals the sibling `KeyState::signer_resolution_evidence_ref` byte for
/// byte.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyStateCurrentSignerEvidence {
    pub signer_resolution_evidence_ref: SignerEvidenceRef,
    pub authenticated_signer_evidence: AuthenticatedSignerResolutionEvidence,
}
