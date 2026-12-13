//! Current Agent lifecycle HTTP DTOs.
//!
//! All durable mutations carry producer Events for submission to the governing
//! authority. There is no prepare/reservation phase and no client-authored
//! acceptance or history checkpoint.

pub use arkret_models_identity::AgentLifecycleState;
use arkret_models_identity::{AuthenticatedSignerResolutionEvidence, ResolutionCommitment};
use arkret_wire::serde_helpers::canonical_timestamp;
use arkret_wire::{
    AccountId, BlobRef, Did, DidCoreId, DidUrl, EventAdmissionSubmission, EventId, Hash,
    IdempotencyKey, NonEmptyString, OpaqueLocalId, ProtocolOpaqueId, ProtocolOperationId, RealmId,
    Result, SignerEvidenceRef, StreamCommitId, WireError, canonical,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::agent_scope::AgentKeyPairRequestBody;
use crate::events_payloads::agent::AgentKeyScope;
use crate::governance::agent_artifacts::AgentKeyAuthorizationState;
use crate::sidecar::{Sidecar, SidecarAccessReadiness, SidecarMlsContext};
use crate::string_marker;

/// Canonical `kind` of the controller approval binding object defined by
/// `key-management.md` §3.6.2.
pub const AGENT_KEY_PAIRING_REQUEST_BINDING_KIND: &str = "ak.agent.key_pairing_request_binding.v1";

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKeyPairResponseBody {
    pub activation_state: AgentKeyPairActivationState,
    pub authorize_event_ref: EventId,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKeyPairActivationState {
    AwaitingSourceCommit,
    Active,
    Cancelled,
}

string_marker!(AgentProvisionPreparePhase, Prepare, "prepare");
string_marker!(AgentProvisionCommitPhase, Commit, "commit");
string_marker!(
    AgentProvisionAwaitingControllerEventStatus,
    AwaitingControllerEvent,
    "awaiting_controller_event"
);
string_marker!(
    AgentProvisionAwaitingPcrGenesisStatus,
    AwaitingPcrGenesis,
    "awaiting_pcr_genesis"
);
string_marker!(
    AgentProvisionAwaitingDidBindingStatus,
    AwaitingDidBinding,
    "awaiting_did_binding"
);
string_marker!(AgentProvisionCompleteStatus, Complete, "complete");

/// The controller first presents a PCR-independent accepted DID inception.
/// The governing Station allocates a handle but does not author a provision Event.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisionPrepareRequestBody {
    pub phase: AgentProvisionPreparePhase,
    pub operation_id: ProtocolOperationId,
    pub idempotency_key: IdempotencyKey,
    pub did: Did,
    pub slug: String,
    pub requested_scope: AgentKeyScope,
    pub controller_station_id: DidCoreId,
}

/// The controller freezes PCR genesis locally and authors the exact Event.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisionCommitRequestBody {
    pub phase: AgentProvisionCommitPhase,
    pub operation_id: ProtocolOperationId,
    pub idempotency_key: IdempotencyKey,
    pub agent_id: DidCoreId,
    pub did: Did,
    pub principal_control_realm_id: RealmId,
    pub slug: String,
    pub requested_scope: AgentKeyScope,
    pub allocation_handle: ProtocolOpaqueId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub provision_event: EventAdmissionSubmission,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum AgentProvisionRequestBody {
    Prepare(AgentProvisionPrepareRequestBody),
    Commit(AgentProvisionCommitRequestBody),
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisionAwaitingControllerEvent {
    pub status: AgentProvisionAwaitingControllerEventStatus,
    pub agent_id: DidCoreId,
    pub did: Did,
    pub initial_resolution: ResolutionCommitment,
    pub controller_realm_id: RealmId,
    pub allocation_handle: ProtocolOpaqueId,
    pub controller_authorization_ref: DidUrl,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisionAwaitingPcrGenesis {
    pub status: AgentProvisionAwaitingPcrGenesisStatus,
    pub agent_id: DidCoreId,
    pub did: Did,
    pub initial_resolution: ResolutionCommitment,
    pub principal_control_realm_id: RealmId,
    pub allocation_handle: ProtocolOpaqueId,
    pub controller_authorization_ref: DidUrl,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisionAwaitingDidBinding {
    pub status: AgentProvisionAwaitingDidBindingStatus,
    pub agent_id: DidCoreId,
    pub did: Did,
    pub initial_resolution: ResolutionCommitment,
    pub principal_control_realm_id: RealmId,
    pub allocation_handle: ProtocolOpaqueId,
    pub controller_authorization_ref: DidUrl,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisionComplete {
    pub status: AgentProvisionCompleteStatus,
    pub agent_id: DidCoreId,
    pub did: Did,
    pub initial_resolution: ResolutionCommitment,
    pub principal_control_realm_id: RealmId,
    pub controller_authorization_ref: DidUrl,
    pub pairing_request_id: OpaqueLocalId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_code: Option<String>,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
}

/// Closed four-stage transport result; only `Complete` exposes a pairing handle.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentProvisionResponseBody {
    AwaitingControllerEvent(AgentProvisionAwaitingControllerEvent),
    AwaitingPcrGenesis(AgentProvisionAwaitingPcrGenesis),
    AwaitingDidBinding(AgentProvisionAwaitingDidBinding),
    Complete(AgentProvisionComplete),
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRenewPairingRequestBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_ttl_ms: Option<u64>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRenewPairingResponseBody {
    pub agent_id: DidCoreId,
    pub principal_control_realm_id: RealmId,
    pub controller_authorization_ref: DidUrl,
    pub requested_scope_digest: Hash,
    pub pairing_request_id: OpaqueLocalId,
    pub pairing_code: String,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum AgentRuntimeState {
    PendingRuntimeKey,
    Ready,
}

impl AgentRuntimeState {
    /// Authorization readiness is derived solely from the active runtime key.
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::PendingRuntimeKey => "pending_runtime_key",
            Self::Ready => "ready",
        }
    }

    pub fn derive(has_active_authorization: bool) -> Self {
        if has_active_authorization {
            Self::Ready
        } else {
            Self::PendingRuntimeKey
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentReadinessState {
    Ready,
    NotReady,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentReadinessBlocker {
    RuntimeKeyMissing,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentReadiness {
    pub state: AgentReadinessState,
    pub blockers: Vec<AgentReadinessBlocker>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentPresenceState {
    Online,
    Offline,
    Unknown,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPresence {
    pub state: AgentPresenceState,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "canonical_timestamp")]
    pub refresh_at: DateTime<Utc>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPairingRuntimeIdentity {
    pub controller_account_id: AccountId,
    pub verification_method: DidUrl,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPairingBootstrap {
    pub arkret_base_url: String,
    pub service_id: DidCoreId,
    pub agent_id: DidCoreId,
    pub pairing_request_id: OpaqueLocalId,
    pub pairing_code: String,
    #[serde(with = "canonical_timestamp")]
    pub pairing_expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_identity: Option<AgentPairingRuntimeIdentity>,
}

impl AgentPairingBootstrap {
    pub fn validated_runtime_identity(
        &self,
    ) -> std::result::Result<&AgentPairingRuntimeIdentity, String> {
        let identity = self.runtime_identity.as_ref().ok_or_else(|| {
            "Pairing service did not provide runtime identity; resolve a new pairing link"
                .to_owned()
        })?;
        identity
            .controller_account_id
            .validate()
            .map_err(|error| error.to_string())?;
        let (controller, _) = identity
            .verification_method
            .as_str()
            .rsplit_once('#')
            .filter(|(_, fragment)| !fragment.is_empty())
            .ok_or_else(|| {
                "Pairing runtime verification method must be a complete DID URL".to_owned()
            })?;
        let did = Did::new(controller.to_owned()).map_err(|error| error.to_string())?;
        if arkret_wire::project_did_to_core_id(&did).map_err(|error| error.to_string())?
            != self.agent_id
        {
            return Err(
                "Pairing runtime verification method does not belong to the paired Agent"
                    .to_owned(),
            );
        }
        Ok(identity)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPairingResolveRequestBody {
    pub pairing_token: String,
}

// Authenticated minimal frozen candidate projection delivered to the
// controller. It carries neither the full possession proof nor the pairing
// secret; the controller inspects the exact Agent, key fingerprint, scope,
// expiry and supersedes in the Event before signing.
// Field declaration order is byte-for-byte the properties order of
// agent-operations.schema.json#/$defs/agent_runtime_approval_controller_projection.

/// Runtime receipt for submitting a stable pending key candidate.
/// agent-operations.schema.json#/$defs/agent_runtime_approval_response_body.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeApprovalResponseBody {
    pub approval_request_id: OpaqueLocalId,
    pub status: AgentLifecycleState,
}

/// Runtime-side status credential; all three members are required in the
/// body, never a URL path or query parameter.
/// agent-operations.schema.json#/$defs/agent_runtime_approval_status_request_body.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeApprovalStatusRequestBody {
    pub pairing_request_id: OpaqueLocalId,
    pub pairing_code: NonEmptyString,
    pub agent_id: DidCoreId,
}

impl AgentRuntimeApprovalStatusRequestBody {
    pub fn validate(&self) -> Result<()> {
        let code = self.pairing_code.as_str();
        if code.len() != 8 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(WireError::Protocol(
                "Agent pairing code must contain exactly eight ASCII decimal digits".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Operation-local status; key activation requires the complete authenticated
/// signer root in addition to the provenance Event reference.
/// agent-operations.schema.json#/$defs/agent_runtime_approval_status_response_body.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeApprovalStatusResponseBody {
    pub lifecycle: AgentLifecycleState,
    pub runtime_state: AgentRuntimeState,
    pub readiness: AgentReadiness,
    pub presence: AgentPresence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_request_id: Option<OpaqueLocalId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_event_ref: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_verification_method: Option<DidUrl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_public_key_digest: Option<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_resolution_evidence_ref: Option<SignerEvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_signer_evidence: Option<KeyStateCurrentSignerEvidence>,
}

impl AgentRuntimeApprovalStatusResponseBody {
    pub fn validate_signer_evidence_delivery(&self) -> Result<()> {
        let all = [
            self.authorized_event_ref.is_some(),
            self.authorized_verification_method.is_some(),
            self.authorized_public_key_digest.is_some(),
            self.signer_resolution_evidence_ref.is_some(),
            self.current_signer_evidence.is_some(),
        ];
        if all.iter().any(|present| *present != all[0]) {
            return Err(WireError::Protocol(
                "Agent runtime approval status must carry the complete authorization and signer evidence closure".to_owned(),
            ));
        }
        if let (Some(reference), Some(evidence)) = (
            &self.signer_resolution_evidence_ref,
            &self.current_signer_evidence,
        ) {
            evidence.validate_against(reference)?;
        }
        Ok(())
    }
}

// Complete content-addressed Agent signer root for the currently authorized
// runtime key. `signer_resolution_evidence_ref` is the registered
// `ak:signer_evidence` form of `SHA-256(RFC8785-JCS(authenticated_signer_evidence))`
// and equals the sibling `KeyState::signer_resolution_evidence_ref` byte for
// byte.
// Field declaration order is byte-for-byte the properties order of
// agent-operations.schema.json#/$defs/key_state/properties/current_signer_evidence.

impl KeyStateCurrentSignerEvidence {
    /// Recompute the content address and require it to equal both the carried
    /// member and the sibling `KeyState` reference.
    pub fn validate_against(&self, sibling_ref: &SignerEvidenceRef) -> Result<()> {
        let recomputed = self.authenticated_signer_evidence.signer_evidence_ref()?;
        if recomputed != self.signer_resolution_evidence_ref || &recomputed != sibling_ref {
            return Err(WireError::Protocol(
                "Agent signer evidence reference does not address its carried evidence".to_owned(),
            ));
        }
        Ok(())
    }
}

// Controller-private key, pairing-handle and authorization material for a
// generic Agent view.
//
// It deliberately carries no lifecycle, readiness, presence, runtime_state or
// backup-readiness member: the three generic status axes are siblings on
// `AgentProjection`, and the operation-local `runtime_state` diagnostic is
// exposed only by the pairing poll.
// Field declaration order is byte-for-byte the properties order of
// agent-operations.schema.json#/$defs/key_state.

impl KeyState {
    /// An active authorization delivers the complete activation closure; an
    /// Agent with no active authorization delivers none.
    pub fn validate_signer_evidence_delivery(&self) -> Result<()> {
        let has_reference = self.signer_resolution_evidence_ref.is_some();
        if has_reference != self.current_signer_evidence.is_some()
            || has_reference != self.current_key_authorization.is_some()
            || has_reference == self.active_authorizations.is_empty()
        {
            return Err(WireError::Protocol(
                "active Agent key state must carry its complete signer evidence and reference"
                    .to_owned(),
            ));
        }
        if let (Some(evidence_ref), Some(evidence)) = (
            &self.signer_resolution_evidence_ref,
            &self.current_signer_evidence,
        ) {
            evidence.validate_against(evidence_ref)?;
            let source = self.current_key_authorization.as_ref().ok_or_else(|| {
                WireError::Protocol("active Agent key source is absent".to_owned())
            })?;
            source.validate_shape()?;
            let event = source.reducer_input().ok_or_else(|| {
                WireError::Protocol("active Agent authorization source is withheld".to_owned())
            })?;
            let commit = source.commit();
            commit.validate_content_address()?;
            event.verify_event_id_matches_content_with_digest_suite(
                self.principal_control_realm_id
                    .digest_suite_code()
                    .digest_suite(),
            )?;
            let payload = crate::events_payloads::agent::AgentKeyAuthorizePayload::try_from(event)
                .map_err(|error| WireError::Protocol(error.to_string()))?;
            let key = arkret_models_identity::agent_signer_evidence::AgentAuthorizedSigningKey::from_event(event)?;
            event
                .verify_producer_proof_self_consistency(
                    self.principal_control_realm_id
                        .digest_suite_code()
                        .digest_suite(),
                )
                .map_err(|error| WireError::Protocol(error.to_string()))?;
            let actor = AccountId::new(
                self.agent_id.clone(),
                self.controller_account_id.station_id.clone(),
            );
            if event.actor_id.as_account_id() != Some(&actor)
                || event.producer_proof.is_none()
                || event
                    .executed_by
                    .as_ref()
                    .and_then(arkret_wire::ActorId::as_account_id)
                    != Some(&self.controller_account_id)
                || event.authorization_ref.as_deref()
                    != Some(self.controller_authorization_ref.as_str())
                || event.realm_id().as_ref() != Some(&self.principal_control_realm_id)
                || commit.realm_id() != Some(&self.principal_control_realm_id)
                || commit.stream_ref
                    != (arkret_wire::StreamRef::Realm {
                        realm_id: self.principal_control_realm_id.clone(),
                    })
                || commit.event_ref != event.event_id
                || self.authorized_event_ref.as_ref() != Some(&event.event_id)
                || self.authorized_verification_method.as_ref() != Some(&key.verification_method)
                || self.authorized_public_key_digest.as_ref() != Some(&key.public_key_digest)
                || key.agent_id != self.agent_id
                || key.controller_principal_id != self.controller_account_id.principal_id
                || evidence.authenticated_signer_evidence.authority_commit_id != commit.commit_id
                || evidence.authenticated_signer_evidence.signer_kind
                    != arkret_models_identity::AuthenticatedSignerKind::Agent
                || evidence.authenticated_signer_evidence.subject_id != self.agent_id
                || evidence.authenticated_signer_evidence.verification_method
                    != key.verification_method
                || evidence
                    .authenticated_signer_evidence
                    .public_key_jwk
                    .as_map()
                    .get("kty")
                    .and_then(Value::as_str)
                    != Some("OKP")
                || evidence
                    .authenticated_signer_evidence
                    .public_key_jwk
                    .as_map()
                    .get("crv")
                    .and_then(Value::as_str)
                    != Some("Ed25519")
                || evidence
                    .authenticated_signer_evidence
                    .public_key_jwk
                    .as_map()
                    .get("x")
                    .and_then(Value::as_str)
                    != Some(key.public_key.key.as_str())
                || !self.active_authorizations.iter().any(|dot| {
                    dot.authorized_event_ref == event.event_id
                        && dot.key_id == payload.key_id
                        && dot.verification_method == payload.verification_method
                        && dot.expires_at == payload.expires_at
                })
            {
                return Err(WireError::Protocol(
                    "current Agent key source differs from its accepted binding".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Sole SDK helper for the controller approval digest defined by
/// `key-management.md` §3.6.2. It binds the frozen candidate and the approval
/// instance; refreshing the possession proof does not alter the approved
/// intent, and the object carries neither the pairing secret nor a proof
/// digest.
#[allow(clippy::too_many_arguments)]
pub fn agent_key_pairing_request_binding_digest(
    operation_id: &str,
    controller_principal_id: &DidCoreId,
    agent_id: &DidCoreId,
    pairing_request_id: &OpaqueLocalId,
    approval_request_id: &OpaqueLocalId,
    pairing_expires_at: DateTime<Utc>,
    audience: &DidCoreId,
    runtime_key_binding_digest: &Hash,
) -> Result<Hash> {
    let value = serde_json::json!({
        "kind": AGENT_KEY_PAIRING_REQUEST_BINDING_KIND,
        "operation_id": operation_id,
        "controller_principal_id": controller_principal_id,
        "agent_id": agent_id,
        "pairing_request_id": pairing_request_id,
        "approval_request_id": approval_request_id,
        // §3.6.2: the binding, the projection and the transcript all use the
        // byte-identical canonical UTC millisecond spelling of this instant.
        "expires_at": canonical::format_timestamp_canonical(pairing_expires_at),
        "audience_id": audience,
        "runtime_key_binding_digest": runtime_key_binding_digest,
    });
    Hash::new(canonical::canonical_sha256(&value)?)
        .map_err(|error| WireError::Protocol(error.to_string()))
}

impl AgentPage {
    /// Wire prefix every `next_cursor` token carries
    /// (`agent-operations.schema.json#/$defs/agent_page`).
    pub const CURSOR_PREFIX: &'static str = "ak:cursor:";

    /// Reject a continuation token that is not the opaque `ak:cursor:` form the
    /// closed schema pattern admits.
    pub fn validate(&self) -> Result<()> {
        let Some(cursor) = self.next_cursor.as_deref() else {
            return Ok(());
        };
        let body = cursor.strip_prefix(Self::CURSOR_PREFIX).unwrap_or_default();
        if body.is_empty()
            || !body
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(WireError::Protocol(
                "Agent list next_cursor is not an ak:cursor: continuation token".to_owned(),
            ));
        }
        Ok(())
    }
}

impl SidecarView {
    pub fn validate(&self) -> Result<()> {
        self.sidecar.validate_shape()?;
        let authority = &self.participant_authority;
        let digest = authority.digest()?;
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: authority.realm_id.clone(),
        };
        if self.audience_state.realm_id != authority.realm_id
            || self.audience_state.participant_authority_digest != digest
            || self.audience_state.governance_station_id
                != authority.controller_account_id.station_id
            || self.audience_state.encryption_mode != self.sidecar.encryption_mode
        {
            return Err(WireError::Protocol(
                "Sidecar audience does not match its authority".into(),
            ));
        }
        if let Some(candidate) = &self.project_resume_candidate {
            candidate.validate_against(
                &self.audience_state,
                authority,
                self.mls_context
                    .as_ref()
                    .ok_or_else(|| WireError::Protocol("resume candidate requires MLS".into()))?,
            )?;
        }
        if authority.realm_id != RealmId::from_event_id(&self.sidecar.id.event_id())
            || authority.source_realm_id != self.sidecar.source_realm_id
            || authority.controller_account_id != self.sidecar.controller_account_id
        {
            return Err(WireError::Protocol(
                "Sidecar authority must bind this owner and project".into(),
            ));
        }
        if let Some(mls) = &self.mls_context {
            if mls.participant_authority_digest != digest
                || mls.mls_group_id != scope.canonical_mls_group_id()?
            {
                return Err(WireError::Protocol(
                    "Sidecar MLS context differs from the current authority".into(),
                ));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for active in &self.effective_endpoints {
            if !authority.agents().iter().any(|agent| {
                agent.agent_account_id == active.agent_account_id
                    && agent.admission_generation == active.admission_generation
            }) || !seen.insert(arkret_canonical::canonical_json_bytes(&(
                &active.agent_account_id,
                &active.endpoint,
            ))?) {
                return Err(WireError::Protocol(
                    "Sidecar effective endpoint is duplicated or outside its admission".into(),
                ));
            }
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// agent-operations.schema.json#/$defs/sidecar_page.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_approval_status_requires_complete_authorization_closure() {
        let now = Utc::now();
        let mut outcome = AgentRuntimeApprovalStatusResponseBody {
            lifecycle: AgentLifecycleState::Active,
            runtime_state: AgentRuntimeState::PendingRuntimeKey,
            readiness: AgentReadiness {
                state: AgentReadinessState::NotReady,
                blockers: vec![AgentReadinessBlocker::RuntimeKeyMissing],
            },
            presence: AgentPresence {
                state: AgentPresenceState::Unknown,
                expires_at: now,
                refresh_at: now,
            },
            approval_request_id: None,
            authorized_event_ref: None,
            authorized_verification_method: None,
            authorized_public_key_digest: None,
            signer_resolution_evidence_ref: None,
            current_signer_evidence: None,
        };
        outcome.validate_signer_evidence_delivery().unwrap();
        outcome.authorized_event_ref = Some(EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x44; 32],
        ));
        assert!(outcome.validate_signer_evidence_delivery().is_err());
    }

    #[test]
    fn runtime_approval_status_request_requires_closed_pairing_secret() {
        let request = |pairing_code: &str| -> AgentRuntimeApprovalStatusRequestBody {
            serde_json::from_value(serde_json::json!({
                "pairing_request_id": "pairing_request:01964137-0000-7000-8000-000000000000",
                "pairing_code": pairing_code,
                "agent_id": "ak:did_core:webvh:z6mkagent"
            }))
            .unwrap()
        };
        request("01234567").validate().unwrap();
        request("99999999").validate().unwrap();
        for rejected in [
            "1234567",
            "123456789",
            "1234567a",
            "１２３４５６７８",
            "ABCDEFGHIJKLMNOPQRSTUV",
        ] {
            assert!(request(rejected).validate().is_err(), "{rejected}");
        }
    }

    // Legacy digest KAT from arkret 3a74a6570^, agent-vectors-fixture.json.
    // Direct authorization retired pairing from the live protocol fixtures.
    fn runtime_key_binding_vector() -> Value {
        serde_json::json!({
            "pairing_request_binding_input": {
                "controller_principal_id": "ak:did_core:webvh:z6mkcontroller",
                "agent_id": "ak:did_core:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey",
                "verification_method": "did:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey:agent.example#runtime-1",
                "pairing_request_id": "pairing_request:01964137-0000-7000-8000-000000000000",
                "pairing_code": "01234567",
                "pairing_expires_at_inputs": [
                    "2026-07-17T13:50:07.734Z"
                ],
                "rejected_noncanonical_pairing_expires_at_inputs": [
                    "2026-07-17T13:50:07.734997Z",
                    "2026-07-17T21:50:07.734+08:00"
                ],
                "audience_id": "ak:did_core:webvh:z6mkfixturepairexample",
                "approval_request_id": "approval_request:01964137-0000-7000-8000-000000000000"
            },
            "expected_binding_digest": "sha256:decd9c3f255fc94de28715c7c3b1bbc1f3dc5b3be5ffaa8ef1f5d362222b45f3",
            "expected_pairing_request_binding_digest": "sha256:3431d2babe511100e320582fff9b4b01b2eeb23fda4c6bc36c4e02242c086ea5",
            "canonical_pairing_expires_at": "2026-07-17T13:50:07.734Z"
        })
    }

    fn vector_pairing_request_binding_digest(vector: &Value, expires_at: &str) -> Result<Hash> {
        let input = &vector["pairing_request_binding_input"];
        let text = |key: &str| input[key].as_str().unwrap();
        agent_key_pairing_request_binding_digest(
            "ak.gate.account.command.pair_agent_key.v1",
            &DidCoreId::new(text("controller_principal_id")).unwrap(),
            &DidCoreId::new(text("agent_id")).unwrap(),
            &OpaqueLocalId::new(text("pairing_request_id")).unwrap(),
            &OpaqueLocalId::new(text("approval_request_id")).unwrap(),
            expires_at.parse().unwrap(),
            &DidCoreId::new(text("audience_id")).unwrap(),
            &Hash::new(vector["expected_binding_digest"].as_str().unwrap()).unwrap(),
        )
    }

    /// `spec/v1/artifacts/fixtures/agent-vectors-fixture.json`, vector
    /// `ak.vector.agent.runtime_key_binding.v1`.
    #[test]
    fn pairing_request_binding_digest_matches_the_historical_spec_vector() {
        let vector = runtime_key_binding_vector();
        for expires_at in vector["pairing_request_binding_input"]["pairing_expires_at_inputs"]
            .as_array()
            .unwrap()
        {
            let digest =
                vector_pairing_request_binding_digest(&vector, expires_at.as_str().unwrap())
                    .unwrap();
            assert_eq!(
                digest.as_str(),
                vector["expected_pairing_request_binding_digest"]
                    .as_str()
                    .unwrap()
            );
        }
    }

    /// A sub-millisecond instant is floored, then spelled with exactly three
    /// fractional digits, so the binding never depends on the caller's
    /// timestamp precision (`key-management.md` §3.6.2).
    #[test]
    fn pairing_request_binding_digest_uses_the_canonical_millisecond_spelling() {
        let vector = runtime_key_binding_vector();
        let canonical = vector["canonical_pairing_expires_at"].as_str().unwrap();
        let expected = vector_pairing_request_binding_digest(&vector, canonical).unwrap();
        for instant in [
            "2026-07-17T13:50:07.734997Z",
            "2026-07-17T21:50:07.734+08:00",
        ] {
            assert_eq!(
                vector_pairing_request_binding_digest(&vector, instant).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn lifecycle_and_runtime_wire_tokens_round_trip() {
        for state in [
            AgentLifecycleState::Active,
            AgentLifecycleState::Paused,
            AgentLifecycleState::Deactivated,
        ] {
            assert_eq!(
                AgentLifecycleState::from_wire_str(state.as_wire_str()),
                Some(state)
            );
            assert_eq!(
                serde_json::to_value(state).unwrap(),
                Value::String(state.as_wire_str().to_owned())
            );
        }
        for state in [
            AgentRuntimeState::PendingRuntimeKey,
            AgentRuntimeState::Ready,
        ] {
            assert_eq!(
                serde_json::to_value(state).unwrap(),
                Value::String(state.as_wire_str().to_owned())
            );
        }
    }

    /// The generic Agent projections carry no lifecycle, readiness, presence or
    /// runtime-state member: those three axes are siblings on
    /// `AgentProjection` and the runtime-state diagnostic belongs to the
    /// pairing poll alone.
    #[test]
    fn key_state_carries_no_status_axis() {
        let value = serde_json::json!({
            "agent_id": "ak:did_core:webvh:z6mkagent",
            "controller_account_id": {
                "principal_id": "ak:did_core:webvh:z6mkcontroller",
                "station_id": "ak:did_core:web:station.example"
            },
            "principal_control_realm_id": "ak:realm:01964137-0000-7000-8000-000000000001",
            "controller_authorization_ref": "did:webvh:z6mkagent:agent.example#controller-1",
            "requested_scope": { "actions": ["ak.self.committed_event.read.scan.v1"] },
            "runtime_state": "ready"
        });
        assert!(serde_json::from_value::<KeyState>(value).is_err());
    }

    fn agent_projection_value() -> Value {
        serde_json::json!({
            "agent_id": "ak:did_core:webvh:z6mkagent",
            "slug": "summary",
            "lifecycle": "active",
            "readiness": { "state": "ready", "blockers": [] },
            "presence": {
                "state": "unknown",
                "expires_at": "2026-07-18T00:15:00.000Z",
                "refresh_at": "2026-07-18T00:00:00.000Z"
            }
        })
    }

    /// `agent_page` names its array `agents`; the closed
    /// `agent-operations.schema.json#/$defs/agent_page` admits no other member.
    #[test]
    fn an_agent_list_names_its_array_agents() {
        let list: AgentPage = serde_json::from_value(serde_json::json!({
            "agents": [agent_projection_value()],
            "has_more": false
        }))
        .expect("the spec member name deserializes");
        assert_eq!(list.agents.len(), 1);
        list.validate().unwrap();

        assert!(
            serde_json::from_value::<AgentPage>(serde_json::json!({
                "agent_projections": [agent_projection_value()],
                "has_more": false
            }))
            .is_err(),
            "the pre-migration member name must not deserialize"
        );
    }

    /// The projection is a read view, not a commit coordinate carrier: the
    /// closed schema has no `provision_ref`; callers track their own accepted
    /// Event/StreamCommit coordinates from the governance submit path.
    #[test]
    fn an_agent_projection_carries_no_commit_coordinate() {
        serde_json::from_value::<AgentProjection>(agent_projection_value())
            .expect("the closed projection deserializes");
        let mut value = agent_projection_value();
        value["provision_ref"] = serde_json::json!({
            "event_id": "ak:event:sha256:AAAA",
            "commit_id": "ak:stream_commit:AAAA",
            "stream_ref": { "kind": "realm", "realm_id": "ak:realm:AAAA" },
            "stream_position": 1
        });
        assert!(serde_json::from_value::<AgentProjection>(value).is_err());
    }

    #[test]
    fn a_next_cursor_outside_the_ak_cursor_form_is_rejected() {
        let mut list: AgentPage = serde_json::from_value(serde_json::json!({
            "agents": [agent_projection_value()],
            "next_cursor": "ak:cursor:aGVsbG8-_",
            "has_more": true
        }))
        .unwrap();
        list.validate().unwrap();

        for rejected in ["", "ak:cursor:", "opaque", "ak:cursor:has space"] {
            list.next_cursor = Some(rejected.to_owned());
            assert!(
                list.validate().is_err(),
                "{rejected:?} is not an ak:cursor: token"
            );
        }
    }
}

include!("generated/agent_operations_contracts.rs");

impl SidecarPage {
    pub fn validate(&self) -> Result<()> {
        arkret_wire::cursor::validate_page_boundary(
            self.sidecars.len(),
            100,
            self.has_more,
            self.next_cursor.as_ref().map(|cursor| cursor.as_str()),
        )?;
        if self
            .sidecars
            .windows(2)
            .any(|pair| pair[0].sidecar.id.as_str() >= pair[1].sidecar.id.as_str())
        {
            return Err(WireError::Protocol(
                "Sidecar page identifiers are not in unique UTF-8 order".into(),
            ));
        }
        arkret_wire::cursor::validate_self_read_page_bytes(self)
    }
}

string_marker!(AgentControllerProjectionKind, Controller, "controller");
string_marker!(AgentIssuerProjectionKind, Issuer, "issuer");
string_marker!(AgentRuntimeSelfProjectionKind, RuntimeSelf, "runtime_self");

/// Counterpart: `agent-operations.schema.json#/$defs/agent_verified_birth`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentVerifiedBirth {
    pub provision_event_ref: EventId,
    pub genesis_event_ref: EventId,
    pub requested_scope_digest: Hash,
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_controller_view`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentControllerView {
    pub projection_kind: AgentControllerProjectionKind,
    pub agent: AgentProjection,
    #[serde(default)]
    pub grants: Vec<Value>,
    pub key_state: KeyState,
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_issuer_view`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIssuerView {
    pub projection_kind: AgentIssuerProjectionKind,
    pub agent_account_id: AccountId,
    pub controller_account_id: AccountId,
    pub principal_control_realm_id: RealmId,
    pub control_commit_id: StreamCommitId,
    pub lifecycle: AgentLifecycleState,
    pub current_key_authorization: Box<arkret_wire::CommittedEventView>,
    pub current_signer_evidence: KeyStateCurrentSignerEvidence,
    pub signer_resolution_evidence_ref: SignerEvidenceRef,
    pub verified_birth: AgentVerifiedBirth,
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_runtime_self_view`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeSelfView {
    pub projection_kind: AgentRuntimeSelfProjectionKind,
    pub agent_account_id: AccountId,
    pub principal_control_realm_id: RealmId,
    pub verification_method: DidUrl,
    pub authorized_event_ref: EventId,
    pub current_signer_evidence: KeyStateCurrentSignerEvidence,
    pub signer_resolution_evidence_ref: SignerEvidenceRef,
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_get_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentGetResponseBody {
    Controller(AgentControllerView),
    Issuer(AgentIssuerView),
    RuntimeSelf(AgentRuntimeSelfView),
}
