//! Current Agent lifecycle HTTP DTOs.
//!
//! All durable mutations carry producer Events for submission to the governing
//! authority. There is no prepare/reservation phase and no client-authored
//! acceptance or history checkpoint.

use arkret_canonical::{Timestamp, string_marker};
pub use arkret_models_identity::AgentLifecycleState;
use arkret_models_identity::{AuthenticatedSignerResolutionEvidence, ResolutionCommitment};
use arkret_models_kernel::governance::agent_artifacts::AgentKeyAuthorizationState;
use arkret_wire::serde_helpers::canonical_timestamp;
use arkret_wire::{
    AccountId, BlobRef, Did, DidCoreId, DidUrl, EventAdmissionSubmission, EventId, Hash,
    NonEmptyString, RealmId, Result, SignerEvidenceRef, StreamCommitId, WireError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events_payloads::agent::AgentKeyScope;
use crate::sidecar::{Sidecar, SidecarAccessReadiness, SidecarMlsContext};

/// The controller freezes both producer Events before submitting one operation.
/// The replay key belongs to the HTTP request, never to either Event preimage.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisionRequestBody {
    pub did: arkret_wire::DidKey,
    pub slug: String,
    pub requested_scope: AgentKeyScope,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub provision_event: EventAdmissionSubmission,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub genesis_event: EventAdmissionSubmission,
}

impl AgentProvisionRequestBody {
    pub fn agent_id(&self) -> Result<&DidCoreId> {
        self.genesis_event
            .event
            .actor_id
            .as_account_id()
            .map(|account| &account.principal_id)
            .ok_or_else(|| WireError::Protocol("Agent genesis Account missing".into()))
    }

    pub fn principal_control_realm_id(&self) -> RealmId {
        RealmId::from_event_id(&self.genesis_event.event.event_id)
    }

    /// Check the two original Events and the requested-scope commitment. Signature
    /// authority and uniqueness on the owning Station remain admission checks.
    pub fn validate(&self) -> Result<()> {
        use arkret_models_kernel::events_payloads::realm::{RealmCreatePayload, RealmPurpose};
        use arkret_wire::{EventKind, ScopeRef};

        use crate::events_payloads::agent::AgentProvisionPayload;
        let declaration = &self.provision_event.event;
        let genesis = &self.genesis_event.event;
        let bad = || {
            WireError::Protocol("Agent provision originals differ from the declared birth".into())
        };
        let controller = declaration.actor_id.as_account_id().ok_or_else(bad)?;
        let agent = genesis.actor_id.as_account_id().ok_or_else(bad)?;
        if declaration.kind != EventKind::AgentProvision
            || genesis.kind != EventKind::RealmCreate
            || !matches!(declaration.scope_ref, ScopeRef::Realm { .. })
            || genesis.scope_ref != ScopeRef::RealmGenesis
            || declaration.executed_by.is_some()
            || declaration.applet_id.is_some()
            || genesis.applet_id.is_some()
            || genesis.executed_by.as_ref() != Some(&declaration.actor_id)
            || genesis.authorization_ref.as_deref()
                != Some(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
            || !self.did.as_str().starts_with("did:key:")
            || arkret_wire::project_did_to_core_id(&Did::new(self.did.as_str())?)?
                != agent.principal_id
            || agent.station_id != controller.station_id
            || agent.principal_id == controller.principal_id
            || declaration.require_realm_id()? == self.principal_control_realm_id()
        {
            return Err(bad());
        }
        let payload: AgentProvisionPayload =
            serde_json::from_value(serde_json::to_value(&declaration.payload)?)?;
        let creation: RealmCreatePayload =
            serde_json::from_value(serde_json::to_value(&genesis.payload)?)?;
        payload.validate()?;
        creation.object.validate()?;
        let proof = creation.birth_anchor_assertion.as_ref().ok_or_else(bad)?;
        let head = arkret_canonical::sha256_digest(self.did.as_str().as_bytes());
        if creation.object.purpose != RealmPurpose::AgentControl
            || creation.object.governance_station_id != controller.station_id
            || creation
                .object
                .initial_resolution
                .as_ref()
                .is_none_or(|resolution| {
                    resolution.did.as_str() != self.did.as_str()
                        || resolution.method_history_head != head
                        || resolution.version_id != format!("synthetic-did-{head}")
                })
            || proof.requested_scope_digest != payload.requested_scope_digest
            || proof.signature_algorithm != "Ed25519"
            || !arkret_canonical::base64url_decode(proof.signature.as_str()).is_ok_and(|sig| {
                sig.len() == 64
                    && arkret_canonical::base64url_encode(sig) == proof.signature.as_str()
            })
            || payload.agent_id != agent.principal_id
            || payload.agent_slug != self.slug
            || payload.controller_principal_id != controller.principal_id
            || payload.principal_control_realm_id != self.principal_control_realm_id()
            || payload.requested_scope_digest
                != crate::agent_scope::agent_requested_scope_digest(
                    &agent.principal_id,
                    &controller.principal_id,
                    &self.requested_scope,
                )?
        {
            return Err(bad());
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisionResponseBody {
    pub agent_id: DidCoreId,
    pub initial_resolution: ResolutionCommitment,
    pub principal_control_realm_id: RealmId,
    pub agent_account_id: AccountId,
    pub controller_account_id: AccountId,
    pub station_base_url: String,
    #[serde(rename = "account_authority_base_url")]
    pub auth_base_url: String,
}

/// Provisioning completes only when both original Events were accepted.
pub use AgentProvisionResponseBody as AgentProvisionComplete;

impl AgentProvisionResponseBody {
    pub fn validate_for_request(&self, request: &AgentProvisionRequestBody) -> Result<()> {
        let creation: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
            serde_json::from_value(serde_json::to_value(&request.genesis_event.event.payload)?)?;
        if self.initial_resolution.did.as_str() != request.did.as_str()
            || &self.agent_id != request.agent_id()?
            || self.principal_control_realm_id != request.principal_control_realm_id()
            || Some(&self.agent_account_id) != request.genesis_event.event.actor_id.as_account_id()
            || Some(&self.controller_account_id)
                != request.provision_event.event.actor_id.as_account_id()
            || creation.object.initial_resolution.as_ref() != Some(&self.initial_resolution)
        {
            return Err(WireError::Protocol(
                "Agent provision receipt does not match submitted birth".into(),
            ));
        }
        Ok(())
    }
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
    pub expires_at: Timestamp,
    #[serde(with = "canonical_timestamp")]
    pub refresh_at: Timestamp,
}

// Complete content-addressed Agent signer root for the currently authorized
// runtime key. `signer_resolution_evidence_ref` is the registered
// `ak:signer_evidence` form of `SHA-256(RFC8785-JCS(authenticated_signer_evidence))`
// and is carried once inside the compact root.
// Field declaration order is byte-for-byte the properties order of
// agent-operations.schema.json#/$defs/key_state/properties/current_signer_evidence.

impl KeyStateCurrentSignerEvidence {
    /// Compare the recomputed content address against the expected reference.
    pub fn validate_against(&self, expected_ref: &SignerEvidenceRef) -> Result<()> {
        let recomputed = self.authenticated_signer_evidence.signer_evidence_ref()?;
        if &recomputed != expected_ref {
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
        let has_evidence = self.current_signer_evidence.is_some();
        if has_evidence != self.current_key_authorization.is_some()
            || has_evidence == self.active_authorizations.is_empty()
        {
            return Err(WireError::Protocol(
                "active Agent key state must carry its complete signer evidence and reference"
                    .to_owned(),
            ));
        }
        if let Some(evidence) = &self.current_signer_evidence {
            let _ = evidence
                .authenticated_signer_evidence
                .signer_evidence_ref()?;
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
                    != Some(self.principal_control_realm_id.event_id().as_str())
                || event.realm_id().as_ref() != Some(&self.principal_control_realm_id)
                || commit.realm_id() != Some(&self.principal_control_realm_id)
                || commit.stream_ref
                    != (arkret_wire::StreamRef::Realm {
                        realm_id: self.principal_control_realm_id.clone(),
                    })
                || commit.event_ref != event.event_id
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
                        && dot.runtime_installation_id == payload.runtime_installation_id
                        && dot.verification_method == payload.public_key.verification_method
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
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: self.sidecar.id.clone(),
        };
        if self.mls_context.mls_group_id != scope.canonical_mls_group_id()? {
            return Err(WireError::Protocol("Sidecar MLS scope mismatch".into()));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut previous = None;
        for permission in self.current_permissions.iter().flatten() {
            let coordinates = (
                arkret_canonical::canonical_json_bytes(&permission.agent_account_id)?,
                permission.admission_generation,
            );
            let media = &permission.allowed_call_media;
            if permission.agent_account_id.station_id
                != self.sidecar.controller_account_id.station_id
                || permission.agent_account_id == self.sidecar.controller_account_id
                || previous.as_ref().is_some_and(|key| key >= &coordinates)
                || (permission.permission_commit_id.is_none()
                    && (permission.reply_allowed
                        || permission.call_initiate_allowed
                        || permission.recording_allowed
                        || permission.transcription_allowed
                        || media.audio
                        || media.video
                        || media.screen))
            {
                return Err(WireError::Protocol(
                    "Invalid private permission projection".into(),
                ));
            }
            previous = Some(coordinates);
        }
        for active in &self.effective_endpoints {
            if active.agent_account_id.station_id != self.sidecar.controller_account_id.station_id
                || active.agent_account_id == self.sidecar.controller_account_id
                || !seen.insert(arkret_canonical::canonical_json_bytes(&(
                    &active.agent_account_id,
                    &active.endpoint,
                ))?)
            {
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
            "requested_scope": { "actions": ["ak.self.committed_event.read.scan.v1"] },
            "runtime_state": "ready"
        });
        assert!(serde_json::from_value::<KeyState>(value).is_err());
    }

    #[test]
    fn only_complete_provision_exports_a_target_and_inactive_keys_export_no_connection() {
        let did = "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG";
        let principal = arkret_wire::project_did_to_core_id(&Did::new(did).unwrap()).unwrap();
        let station = "ak:did_core:web:station.example";
        let head = arkret_canonical::sha256_digest(did.as_bytes());
        let mut receipt = serde_json::json!({
            "agent_id":principal,
            "initial_resolution":{"did":did, "method_history_head":head,"version_id":format!("synthetic-did-{head}")},
            "agent_account_id":{"principal_id":principal,"station_id":station},
            "controller_account_id":{"principal_id":"ak:did_core:web:controller.example","station_id":station},
            "principal_control_realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
            "station_base_url":"https://station.example/path",
            "account_authority_base_url":"https://account.example/auth"
        });
        let complete = serde_json::from_value(receipt.clone()).unwrap();
        let target = AgentRuntimeTargetConfig::from_provision(
            &complete,
            arkret_wire::AgentKeyId::new("runtime").unwrap(),
            1,
            serde_json::from_value(
                serde_json::json!({"actions":["ak.message.create"],"resources":[]}),
            )
            .unwrap(),
        )
        .unwrap();
        let exported = serde_json::to_value(&target).unwrap();
        let fields = exported.as_object().unwrap();
        assert_eq!(fields.len(), 8);
        for (name, value) in fields {
            if let Some(expected) = receipt.get(name) {
                assert_eq!(value, expected);
            }
        }
        let key: KeyState = serde_json::from_value(serde_json::json!({
            "agent_id":principal,
            "controller_account_id":target.controller_account_id,
            "principal_control_realm_id":target.principal_control_realm_id,
            "control_commit_id":StreamCommitId::from_digest([55;32]),
            "requested_scope":{"actions":["ak.message.create"],"resources":[]}
        }))
        .unwrap();
        assert!(target.connection(&key).unwrap().is_none());
        for status in ["awaiting_controller_event", "awaiting_pcr_genesis"] {
            receipt["status"] = serde_json::json!(status);
            assert!(serde_json::from_value::<AgentProvisionComplete>(receipt.clone()).is_err());
        }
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
            "next_cursor": "ak:cursor:YUdWc2JHOC1f",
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
    #[serde(rename = "provision_event_id")]
    pub provision_event_ref: EventId,
    #[serde(rename = "genesis_event_id")]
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
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub grants: arkret_canonical::OptionalField<
        Vec<arkret_models_kernel::governance::agent_artifacts::AgentGrantView>,
    >,
    pub key_state: Box<KeyState>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AgentIssuerAuthorizationStatus {
    Unknown,
    Revoked,
    GenerationFenced,
    Superseded,
    Expired,
    Current,
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_issuer_evaluated_authorization`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AgentIssuerEvaluatedAuthorization {
    pub authorization_event_id: EventId,
    pub status: AgentIssuerAuthorizationStatus,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub verification_method: Option<DidUrl>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub public_key: Option<crate::agent_scope::AgentRuntimePublicKey>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub accepted_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub effective_expires_at: Option<Timestamp>,
}

impl AgentIssuerEvaluatedAuthorization {
    pub fn validate(&self) -> Result<()> {
        let valid = match (
            &self.verification_method,
            &self.public_key,
            self.accepted_at,
            self.effective_expires_at,
        ) {
            (None, None, None, None) => self.status == AgentIssuerAuthorizationStatus::Unknown,
            (Some(method), Some(key), Some(_), Some(_)) => {
                self.status != AgentIssuerAuthorizationStatus::Unknown
                    && method == &key.verification_method
                    && key.kty.as_str() == "OKP"
                    && key.algorithm.as_str() == "Ed25519"
                    && arkret_identifiers::is_canonical_base64url_32(key.key.as_str())
            }
            _ => false,
        };
        if !valid {
            return Err(WireError::Protocol(
                "inconsistent issuer authorization evidence".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for AgentIssuerEvaluatedAuthorization {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AgentIssuerEvaluatedAuthorization {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_issuer_view`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AgentIssuerView {
    pub projection_kind: AgentIssuerProjectionKind,
    pub agent_account_id: AccountId,
    pub controller_account_id: AccountId,
    pub principal_control_realm_id: RealmId,
    pub control_commit_id: StreamCommitId,
    pub lifecycle: AgentLifecycleState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_key_authorization: Option<Box<arkret_wire::CommittedEventView>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_signer_evidence: Option<KeyStateCurrentSignerEvidence>,
    pub verified_birth: AgentVerifiedBirth,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub current_effective_expires_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub evaluated_authorization: Option<AgentIssuerEvaluatedAuthorization>,
}

impl AgentIssuerView {
    /// Check the delivered projection. Current authority and possession still
    /// require independent verification by the Account Authority.
    pub fn validate(&self) -> Result<()> {
        if let Some(row) = &self.evaluated_authorization {
            row.validate()?;
        }
        let status = self.evaluated_authorization.as_ref().map(|row| row.status);
        let (source, evidence, expiry) = match (
            self.current_key_authorization.as_deref(),
            self.current_signer_evidence.as_ref(),
            self.current_effective_expires_at,
        ) {
            (None, None, None) if status != Some(AgentIssuerAuthorizationStatus::Current) => {
                return Ok(());
            }
            (Some(source), Some(evidence), Some(expiry))
                if status != Some(AgentIssuerAuthorizationStatus::Expired) =>
            {
                (source, &evidence.authenticated_signer_evidence, expiry)
            }
            _ => {
                return Err(WireError::Protocol(
                    "incomplete or unexpected current Agent authorization".into(),
                ));
            }
        };
        let arkret_wire::CommittedEventView::Full(original) = source else {
            return Err(WireError::Protocol(
                "issuer requires a full Agent authorization".into(),
            ));
        };
        if let Some(row) = &self.evaluated_authorization {
            if row.status == AgentIssuerAuthorizationStatus::Current {
                let payload = crate::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
                    &original.event,
                )
                .map_err(|error| WireError::Protocol(error.to_string()))?;
                if row.authorization_event_id != original.event.event_id
                    || row.authorization_event_id != original.commit.event_ref
                    || row.accepted_at != Some(original.commit.committed_at)
                    || row.effective_expires_at != Some(expiry)
                    || original.commit.committed_at >= expiry
                    || row.public_key.as_ref() != Some(&payload.public_key)
                    || evidence.verification_method != payload.public_key.verification_method
                    || evidence.authority_commit_id != original.commit.commit_id
                    || evidence
                        .public_key_jwk
                        .as_map()
                        .get("x")
                        .and_then(Value::as_str)
                        != Some(payload.public_key.key.as_str())
                {
                    return Err(WireError::Protocol(
                        "issuer evaluation differs from current authorization".into(),
                    ));
                }
            } else if row.authorization_event_id == original.event.event_id {
                return Err(WireError::Protocol(
                    "historical issuer evidence cannot name the current instance".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn validate_for_request(&self, requested: Option<&EventId>) -> Result<()> {
        self.validate()?;
        if self
            .evaluated_authorization
            .as_ref()
            .map(|row| &row.authorization_event_id)
            != requested
        {
            return Err(WireError::Protocol(
                "issuer evaluation differs from the requested authorization".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for AgentIssuerView {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AgentIssuerView {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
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
    #[serde(rename = "authorized_event_id")]
    pub authorized_event_ref: EventId,
    pub current_signer_evidence: KeyStateCurrentSignerEvidence,
    pub current_key_authorization: Box<arkret_wire::CommittedEventView>,
    pub endpoint_bundle_ref: arkret_wire::EndpointBundleRef,
    pub endpoint_auth_bundles: [arkret_wire::EndpointAuthBundleEntry; 1],
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_runtime_target_config`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeTargetConfig {
    pub station_base_url: String,
    #[serde(rename = "account_authority_base_url")]
    pub auth_base_url: String,
    pub agent_account_id: AccountId,
    pub controller_account_id: AccountId,
    pub principal_control_realm_id: RealmId,
    pub key_id: arkret_wire::AgentKeyId,
    pub controller_device_generation: u64,
    pub proposed_key_scope: AgentKeyScope,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeEnrollmentPackage {
    pub agent_runtime_key_claim: arkret_wire::AgentRuntimeKeyClaim,
    pub endpoint_capability_candidate_pop: AgentRuntimeCandidatePop,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeCandidatePop {
    pub candidate: arkret_wire::EndpointCapabilityCandidatePopInput,
    pub candidate_pop_signature: arkret_wire::Base64UrlString,
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_runtime_connection_config`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeConnectionConfig {
    pub station_base_url: String,
    #[serde(rename = "account_authority_base_url")]
    pub auth_base_url: String,
    pub agent_account_id: AccountId,
    pub controller_account_id: AccountId,
    pub principal_control_realm_id: RealmId,
    pub verification_method: DidUrl,
    #[serde(rename = "authorized_event_id")]
    pub authorized_event_ref: EventId,
    pub authority_commit_id: StreamCommitId,
}

impl AgentRuntimeTargetConfig {
    /// Only the completed, independently accepted provision outcome contains
    /// the Agent's own control realm and the authenticated deployment bases.
    pub fn from_provision(
        provision: &AgentProvisionComplete,
        key_id: arkret_wire::AgentKeyId,
        controller_device_generation: u64,
        proposed_key_scope: AgentKeyScope,
    ) -> Result<Self> {
        if !(1..=9_007_199_254_740_991).contains(&controller_device_generation)
            || provision.agent_id.as_str().strip_prefix("ak:did_core:key:") == Some(key_id.as_str())
        {
            return Err(WireError::Protocol(
                "Invalid Agent enrollment generation or key fragment".into(),
            ));
        }
        let did = provision.initial_resolution.did.as_str();
        let head = arkret_canonical::sha256_digest(did.as_bytes());
        if !did.starts_with("did:key:")
            || provision.initial_resolution.method_history_head != head
            || provision.initial_resolution.version_id != format!("synthetic-did-{head}")
            || provision.agent_id != provision.agent_account_id.principal_id
            || provision.controller_account_id.station_id != provision.agent_account_id.station_id
            || arkret_wire::project_did_to_core_id(&provision.initial_resolution.did)?
                != provision.agent_id
        {
            return Err(WireError::Protocol(
                "inconsistent Agent provision target".into(),
            ));
        }
        Ok(Self {
            station_base_url: provision.station_base_url.clone(),
            auth_base_url: provision.auth_base_url.clone(),
            agent_account_id: provision.agent_account_id.clone(),
            controller_account_id: provision.controller_account_id.clone(),
            principal_control_realm_id: provision.principal_control_realm_id.clone(),
            key_id,
            controller_device_generation,
            proposed_key_scope,
        })
    }

    /// Reconstruct the entire candidate from the frozen target and runtime public key.
    pub fn enrollment_candidate(
        &self,
        claim: &arkret_wire::AgentRuntimeKeyClaim,
        candidate_issued_at: Timestamp,
    ) -> Result<arkret_wire::EndpointCapabilityCandidatePopInput> {
        claim.validate()?;
        if self.agent_account_id != claim.agent_account_id
            || self.controller_account_id != claim.controller_account_id
            || self.principal_control_realm_id != claim.principal_control_realm_id
            || self.controller_account_id.station_id != self.agent_account_id.station_id
            || !(1..=9_007_199_254_740_991).contains(&self.controller_device_generation)
        {
            return Err(WireError::Protocol("Agent claim and target differ".into()));
        }
        let id = &self.agent_account_id.principal_id;
        let key = id
            .as_str()
            .strip_prefix("ak:did_core:key:")
            .ok_or_else(|| WireError::Protocol("Agent target is not an owned Agent".into()))?;
        if key == self.key_id.as_str() {
            return Err(WireError::Protocol(
                "Agent runtime cannot select its birth key".into(),
            ));
        }
        let endpoint_subject = arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id: id.clone(),
            key_id: self.key_id.clone(),
            signing_key: claim.public_key.key.clone(),
            verification_method: DidUrl::new(format!("did:key:{key}#{}", self.key_id.as_str()))
                .map_err(|e| WireError::Protocol(e.into()))?,
            agent_key_scope_digest: Hash::new(arkret_canonical::canonical_sha256(
                &self.proposed_key_scope,
            )?)?,
        };
        endpoint_subject.validate_shape()?;
        Ok(arkret_wire::EndpointCapabilityCandidatePopInput {
            account_id: self.controller_account_id.clone(),
            device_generation: self.controller_device_generation,
            endpoint_subject,
            candidate_issued_at,
        })
    }

    /// Export only after validating the complete controller source. Lifecycle
    /// changes may advance control_commit_id without changing the authorization.
    pub fn connection(&self, key: &KeyState) -> Result<Option<AgentRuntimeConnectionConfig>> {
        if key.agent_id != self.agent_account_id.principal_id
            || key.controller_account_id != self.controller_account_id
            || key.principal_control_realm_id != self.principal_control_realm_id
            || self.agent_account_id.station_id != self.controller_account_id.station_id
        {
            return Err(WireError::Protocol(
                "Agent key state changed the provision target".into(),
            ));
        }
        key.validate_signer_evidence_delivery()?;
        let Some(source) = &key.current_key_authorization else {
            return Ok(None);
        };
        let Some(evidence) = &key.current_signer_evidence else {
            return Err(WireError::Protocol(
                "Agent authorization omitted signer evidence".into(),
            ));
        };
        let method = &evidence.authenticated_signer_evidence.verification_method;
        let connection = AgentRuntimeConnectionConfig {
            station_base_url: self.station_base_url.clone(),
            auth_base_url: self.auth_base_url.clone(),
            agent_account_id: self.agent_account_id.clone(),
            controller_account_id: self.controller_account_id.clone(),
            principal_control_realm_id: self.principal_control_realm_id.clone(),
            verification_method: method.clone(),
            authorized_event_ref: source.commit().event_ref.clone(),
            authority_commit_id: source.commit().commit_id.clone(),
        };
        connection.require_target(self)?;
        Ok(Some(connection))
    }
}

impl AgentRuntimeConnectionConfig {
    /// The two packages are separate trusted deliveries. Never accept a new
    /// target just because the pasted connection is internally consistent.
    pub fn require_target(&self, target: &AgentRuntimeTargetConfig) -> Result<()> {
        let (controller, fragment) = self
            .verification_method
            .as_str()
            .split_once('#')
            .ok_or_else(|| WireError::Protocol("missing Agent runtime key fragment".into()))?;
        arkret_wire::validate_agent_key_identifier(fragment)?;
        if fragment != target.key_id.as_str()
            || self.station_base_url != target.station_base_url
            || self.auth_base_url != target.auth_base_url
            || self.agent_account_id != target.agent_account_id
            || self.controller_account_id != target.controller_account_id
            || self.principal_control_realm_id != target.principal_control_realm_id
            || self.agent_account_id.station_id != self.controller_account_id.station_id
            || !controller.starts_with("did:key:")
            || controller.strip_prefix("did:key:") == Some(fragment)
            || arkret_wire::project_did_to_core_id(&Did::new(controller.to_owned())?)?
                != target.agent_account_id.principal_id
        {
            return Err(WireError::Protocol(
                "Agent runtime connection differs from target".into(),
            ));
        }
        Ok(())
    }
}

/// Counterpart: `agent-operations.schema.json#/$defs/agent_get_response_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentGetResponseBody {
    Controller(Box<AgentControllerView>),
    Issuer(Box<AgentIssuerView>),
    RuntimeSelf(Box<AgentRuntimeSelfView>),
}

#[cfg(test)]
mod issuer_projection_tests {
    use serde_json::json;

    use super::*;

    fn issuer() -> Value {
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
        json!({
            "projection_kind": "issuer",
            "agent_account_id": {"principal_id":"ak:did_core:web:agent.example","station_id":"ak:did_core:web:station.example"},
            "controller_account_id": {"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"},
            "principal_control_realm_id": RealmId::from_event_id(&id),
            "control_commit_id": StreamCommitId::from_digest([1;32]),
            "lifecycle": "paused",
            "verified_birth": {
                "provision_event_id": EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [8;32]),
                "genesis_event_id": id,
                "requested_scope_digest": format!("sha256:{}", "a".repeat(64))
            }
        })
    }

    #[test]
    fn issuer_can_report_absent_or_unknown_without_disclosing_current_evidence() {
        let mut body = issuer();
        let bare = serde_json::from_value::<AgentIssuerView>(body.clone()).unwrap();
        bare.validate_for_request(None).unwrap();
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
        assert!(bare.validate_for_request(Some(&id)).is_err());
        body["evaluated_authorization"] = json!({"authorization_event_id":id,"status":"unknown"});
        let projected = serde_json::from_value::<AgentIssuerView>(body.clone()).unwrap();
        projected.validate_for_request(Some(&id)).unwrap();
        assert!(projected.validate_for_request(None).is_err());
        assert_eq!(serde_json::to_value(projected).unwrap(), body);
        for field in [
            "current_key_authorization",
            "current_signer_evidence",
            "current_effective_expires_at",
            "evaluated_authorization",
        ] {
            let mut bad = body.clone();
            bad[field] = Value::Null;
            assert!(serde_json::from_value::<AgentIssuerView>(bad).is_err());
        }
        body["current_effective_expires_at"] =
            json!(Timestamp::from_parts(1_800_000_001, 0).unwrap());
        assert!(serde_json::from_value::<AgentIssuerView>(body).is_err());
    }

    #[test]
    fn historical_possession_requires_the_complete_original_key_and_cannot_claim_current_authority()
    {
        let mut body = issuer();
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
        body["evaluated_authorization"] = json!({
            "authorization_event_id":id,
            "status":"expired",
            "verification_method":"did:web:agent.example#key",
            "public_key": {"kty":"OKP","algorithm":"Ed25519","verification_method":"did:web:agent.example#key","key":"A".repeat(43)},
            "accepted_at":Timestamp::from_parts(1_800_000_000,0).unwrap(),
            "effective_expires_at":Timestamp::from_parts(1_800_000_001,0).unwrap()
        });
        for status in ["expired", "superseded", "generation_fenced", "revoked"] {
            body["evaluated_authorization"]["status"] = json!(status);
            let view = serde_json::from_value::<AgentIssuerView>(body.clone()).unwrap();
            view.validate_for_request(Some(&id)).unwrap();
        }
        for status in ["unknown", "current", "unavailable"] {
            let mut invalid = body.clone();
            invalid["evaluated_authorization"]["status"] = json!(status);
            assert!(serde_json::from_value::<AgentIssuerView>(invalid).is_err());
        }
        body["evaluated_authorization"]["verification_method"] =
            json!("did:web:agent.example#replacement");
        assert!(serde_json::from_value::<AgentIssuerView>(body).is_err());
    }
}
