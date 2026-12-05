// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/event-payload.schema.json
// sha256=d1232103456208ca3b21c58cbd7e511b93e3f0f51fd5ae66ee941f0aab9863fe
//
// Input: schemas/string-profiles.schema.json
// sha256=7c7522a769204b050b9711b53c1b911bc660645962ed6c0243f95fae72473f78
//
// Input: schemas/account-operations.schema.json
// sha256=2279e4933fbe2814097a09c0e19066a001f82d99f875ecbb2d520d60527b6de9
//
// Input: schemas/common-ids.schema.json
// sha256=ae6baf950ed498eca1dd09dead1981d034269b2a6621d17e38826870ecf86bc3
//
// Input: schemas/content-encryption.schema.json
// sha256=057eb16d3ec5f319b4dcf86b2112d11ea5b9527195ba1f47722fce78022da6d2
//
// Input: schemas/time.schema.json
// sha256=7d4e6b177c7028caef664ddbb893c09cef4ffab791f19fbff1d7d710a2104a61
//
// Input: schemas/current-state.schema.json
// sha256=7d52399bc70b7a30f255333d895459b102ff31177e44aa3bf50fd677d2e8676f
//
// Input: schemas/agent-provision.schema.json
// sha256=9fd05ffd6b0ea5ee7437f17c2883c0d1811fe7e77e1cfc46c3405c63b4788e27
//
// Input: schemas/agent-operations.schema.json
// sha256=577c56821c07968a5461908fc7fab586a3da0ff30952b96139e18ca3d96ddb92
//
// Input: schemas/agent-draft-private.schema.json
// sha256=e6147e907122167a8508f61447213db99f752a00791fab1f44a851515fec88f1
//
// Bindings: tools/closed-model-bindings.json
// sha256=9eaea0878b0b9830c9388a40c86886d508a2dcec27b5d8620fdf8f48f7200333

/// Counterpart: `event-payload.schema.json#/$defs/agent_action_approve_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_action_approve_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentActionApprovePayload {
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub approval_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_wire::deserialize_optional_bounded_non_typed_identifier")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_wire::deserialize_optional_bounded_non_typed_identifier")]
    pub draft_id: Option<String>,
    pub agent_id: DidCoreId,
    pub proposed_action: String,
    pub target: AgentActionTarget,
    pub approved_event_id: EventId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub draft_content_digest: Option<Hash>,
    pub approval_nonce: String,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_action_reject_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_action_reject_payload`.
/// The only rejection target is one action request; a draft's workflow
/// state is controller-encrypted Account Data, never a Station target.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentActionRejectPayload {
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub rejection_id: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub request_id: String,
    pub agent_id: DidCoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<AuditReasonText>,
    #[serde(with = "canonical_timestamp")]
    pub rejected_at: DateTime<Utc>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_action_request_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_action_request_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentActionRequestPayload {
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_wire::deserialize_optional_bounded_non_typed_identifier")]
    pub draft_id: Option<String>,
    pub agent_id: DidCoreId,
    pub controller_account_id: AccountId,
    pub proposed_action: String,
    pub target: AgentActionTarget,
    pub request_canonical_digest: Hash,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "canonical_timestamp")]
    pub created_at: DateTime<Utc>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_deactivate_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_deactivate_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDeactivatePayload {
    pub transition: String,
    pub previous_status: String,
    #[serde(with = "canonical_timestamp")]
    pub status_changed_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<AuditReasonText>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_draft_propose_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_draft_propose_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDraftProposePayload {
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub draft_id: String,
    pub agent_id: DidCoreId,
    pub controller_account_id: AccountId,
    pub proposed_action: String,
    pub target: AgentActionTarget,
    pub content_digest: Hash,
    pub content_handoff: AgentDraftContentHandoff,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "canonical_timestamp")]
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub summary: Option<String>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_key_scope`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_key_scope`
/// (also `agent-operations.schema.json#/$defs/agent_key_scope` via `$ref`).
///
/// Scope object used as the required immutable provision ceiling and as a
/// narrower per-key ceiling. `actions` may include service operation ids and
/// content capability action tokens. Provisioning records it but grants no
/// Realm access; later key scopes, Realm grants, participation and sessions
/// must remain subsets, and provision constraints stay mandatory.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AgentKeyScope {
    pub actions: Vec<String>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub resources: Vec<AgentKeyScopeResource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub constraints: Vec<GrantConstraint>,
}

/// Counterpart:
/// `event-payload.schema.json#/$defs/agent_key_authorize_payload/properties/runtime_attestation`.
/// Closed runtime attestation carried by an Agent key authorize Event.
///
/// `event-payload.schema.json#/$defs/agent_key_authorize_payload/properties/runtime_attestation`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AgentKeyAuthorizePayloadRuntimeAttestation {
    pub kind: AgentKeyRuntimeAttestationKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub software: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub attestation_ref: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub recipient_hpke_key_base64url: Option<Base64UrlString>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_key_authorize_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_key_authorize_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKeyAuthorizePayload {
    pub agent_id: DidCoreId,
    #[serde(deserialize_with = "arkret_wire::deserialize_agent_key_identifier")]
    pub key_id: NonEmptyString,
    pub verification_method: DidUrl,
    pub public_key: crate::governance::agent_artifacts::PublicKey,
    pub accountable_principal_id: DidCoreId,
    pub agent_key_scope: AgentKeyScope,
    pub audience: Vec<String>,
    #[serde(with = "canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_canonical_timestamp"
    )]
    pub expires_at: Option<DateTime<Utc>>,
    pub approval_evidence: AgentKeyApprovalEvidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supersedes: Vec<AgentKeySupersession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub revocation_check_ref: Option<ObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub runtime_attestation: Option<AgentKeyAuthorizePayloadRuntimeAttestation>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_key_revoke_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_key_revoke_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKeyRevokePayload {
    pub agent_id: DidCoreId,
    #[serde(deserialize_with = "arkret_wire::deserialize_agent_key_identifier")]
    pub key_id: NonEmptyString,
    pub revoked_by: DidCoreId,
    #[serde(with = "canonical_timestamp")]
    pub revoked_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<AuditReasonText>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_pause_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_pause_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPausePayload {
    pub transition: String,
    pub previous_status: String,
    #[serde(with = "canonical_timestamp")]
    pub status_changed_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<AuditReasonText>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_resume_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_resume_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentResumePayload {
    pub transition: String,
    pub previous_status: String,
    #[serde(with = "canonical_timestamp")]
    pub status_changed_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<AuditReasonText>,
}

/// Counterpart: `current-state.schema.json#/$defs/agent_provisioning_value`.
/// Value of the `agent_provisioning` current state
/// (`current-state.schema.json#/$defs/agent_provisioning_value`): the
/// create-locked members a reader holding only the Agent DID needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisioningValue {
    pub controller_principal_id: DidCoreId,
    pub principal_control_realm_id: RealmId,
    pub controller_authorization_ref: DidUrl,
    pub requested_scope_digest: Hash,
}

/// Counterpart: `current-state.schema.json#/$defs/agent_pcr_genesis_declaration_value`.
/// Value of the `agent_pcr_genesis_declaration` current state
/// (`current-state.schema.json#/$defs/agent_pcr_genesis_declaration_value`):
/// the index from a forward-declared Agent PCR id to its Agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPcrGenesisDeclarationValue {
    pub agent_id: DidCoreId,
}

/// Counterpart: `agent-provision.schema.json`.
/// Counterpart for `spec/v1/artifacts/schemas/agent-provision.schema.json`.
///
/// The containing Event proof is the only signature. Receivers project the
/// provision, accountability and selector cells atomically from this payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisionPayload {
    pub schema: AgentProvisionSchema,
    pub agent_id: DidCoreId,
    pub controller_principal_id: DidCoreId,
    pub principal_control_realm_id: RealmId,
    pub controller_authorization_ref: DidUrl,
    pub agent_slug: String,
    pub accountability_scope: AgentProvisionAccountabilityScope,
    pub requested_scope_digest: Hash,
    pub selector_visibility: HandleVisibility,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub selector_audience: Option<String>,
    #[serde(with = "canonical_timestamp")]
    pub created_at: DateTime<Utc>,
    pub history_custody: arkret_models_crypto::AgentHistoryCustody,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_action_target`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_action_target`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentActionTarget {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub realm_id: Option<RealmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub object_ref: Option<ObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub account_data_key: Option<String>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_key_approval_evidence`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_key_approval_evidence`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKeyApprovalEvidence {
    pub kind: AgentKeyApprovalEvidenceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub evidence_ref: Option<ObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub request_canonical_digest: Option<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub pairing_request_id: Option<OpaqueLocalId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub approved_by: Option<DidCoreId>,
}

/// Counterpart: `event-payload.schema.json#/$defs/agent_key_scope/properties/resources/items`.
/// Counterpart for the `agent_key_scope.resources[]` item shape in
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/agent_key_scope`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct AgentKeyScopeResource {
    pub kind: AgentKeyScopeResourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub realm_id: Option<RealmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub resource_ref: Option<AgentKeyScopeResourceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub schema_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub service_id: Option<DidCoreId>,
}

/// Counterpart:
/// `agent-draft-private.schema.json#/$defs/agent_draft_content_handoff_plaintext/properties/
/// schema`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AgentDraftContentHandoffPlaintextSchema {
    #[serde(rename = "ak.schema.agent_draft_content_handoff_plaintext.v1")]
    V1,
}

/// Counterpart: `agent-draft-private.schema.json#/$defs/agent_draft_content_handoff_plaintext`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDraftContentHandoffPlaintext {
    pub schema: AgentDraftContentHandoffPlaintextSchema,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub draft_id: String,
    pub agent_id: DidCoreId,
    pub content: Value,
    pub content_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
}

/// Counterpart:
/// `agent-draft-private.schema.json#/$defs/agent_draft_account_data_value/properties/schema`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AgentDraftAccountDataValueSchema {
    #[serde(rename = "ak.schema.agent_draft.v1")]
    V1,
}

/// Counterpart: `agent-draft-private.schema.json#/$defs/agent_draft_account_data_value`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDraftAccountDataValue {
    pub schema: AgentDraftAccountDataValueSchema,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub draft_id: String,
    pub agent_id: DidCoreId,
    pub proposed_action: NonEmptyString,
    pub target: AgentActionTarget,
    pub content: Value,
    pub content_digest: Hash,
    pub source_pending_event_id: EventId,
    pub workflow_state: AgentDraftWorkflowState,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
}

/// Counterpart:
/// `agent-draft-private.schema.json#/$defs/agent_draft_account_data_value/properties/
/// workflow_state`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AgentDraftWorkflowState {
    #[serde(rename = "proposed")]
    Proposed,
    #[serde(rename = "approved")]
    Approved,
    #[serde(rename = "published")]
    Published,
    #[serde(rename = "rejected")]
    Rejected,
}
