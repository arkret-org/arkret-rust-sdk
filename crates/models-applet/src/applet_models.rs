//! Applet install / edge operation body DTOs.
//!
//! The install preview / install request bodies embed the applet package
//! (`AppletPackage`, this crate's `applet::registration`), so they live here.
//! Applet transaction and revoke carriers live here with the rest of the
//! Applet-owned edge contract.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_models_identity::authenticated_signer_resolution_evidence::{
    AuthenticatedSignerKind, AuthenticatedSignerResolutionEvidence,
};
use arkret_wire::{
    ActorId, AppletId, AppletRevokeMode, BlobRef, CommittedEventRef, Did, DidCoreId, DidUrl, Event,
    EventAdmissionSubmission, EventId, GrantId, Hash, PayloadSigner, ProtocolOperationId, RealmId,
    ReasonCode, Result, ScopeRef, SignalEnvelope, SignerEvidenceRef, StreamCommitId, WireError,
    canonical,
};
use serde::{Deserialize, Serialize};

use crate::applet::{AppletPackage, AppletRegistrationEpochEvidence, GhostExternalTuple};
pub use crate::applet_installation_authority::AppletCommittedEvent;
use crate::artifacts_applet::{
    AppletEventRejection, E2eePolicy, ExternalRef, FieldDefinition, ProtocolInstance,
};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletPingResponseBody {
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub protocol_version: arkret_wire::ServiceProtocolVersion,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletTransactionStatus {
    Accepted,
    Partial,
    Rejected,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum AppletTransactionResponseBody {
    Accepted {
        /// Required even when the transaction accepts only Signals.
        committed_event_refs: Vec<CommittedEventRef>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rejections: Vec<AppletEventRejection>,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
    },
    Partial {
        committed_event_refs: Vec<CommittedEventRef>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rejections: Vec<AppletEventRejection>,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
    },
    Rejected {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rejections: Vec<AppletEventRejection>,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
    },
}

impl AppletTransactionResponseBody {
    pub fn status(&self) -> AppletTransactionStatus {
        match self {
            Self::Accepted { .. } => AppletTransactionStatus::Accepted,
            Self::Partial { .. } => AppletTransactionStatus::Partial,
            Self::Rejected { .. } => AppletTransactionStatus::Rejected,
        }
    }

    pub fn committed_event_refs(&self) -> &[CommittedEventRef] {
        match self {
            Self::Accepted {
                committed_event_refs,
                ..
            }
            | Self::Partial {
                committed_event_refs,
                ..
            } => committed_event_refs,
            Self::Rejected { .. } => &[],
        }
    }

    pub fn rejections(&self) -> &[AppletEventRejection] {
        match self {
            Self::Accepted { rejections, .. }
            | Self::Partial { rejections, .. }
            | Self::Rejected { rejections, .. } => rejections,
        }
    }

    pub fn retry_after_ms(&self) -> Option<u64> {
        match self {
            Self::Accepted { retry_after_ms, .. }
            | Self::Partial { retry_after_ms, .. }
            | Self::Rejected { retry_after_ms, .. } => *retry_after_ms,
        }
    }
}

/// Current Applet edge transaction. Producer submissions and authoring
/// management material are separate directional branches.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AppletTransactionRequestBody {
    Events(AppletEventTransactionRequestBody),
    Authoring(Box<AppletAuthoringTransactionRequestBody>),
}

impl AppletTransactionRequestBody {
    pub fn applet_id(&self) -> &AppletId {
        match self {
            Self::Events(body) => &body.applet_id,
            Self::Authoring(body) => &body.applet_id,
        }
    }

    pub fn source_id(&self) -> &DidCoreId {
        match self {
            Self::Events(body) => &body.source_id,
            Self::Authoring(body) => &body.source_id,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Events(body) => body.validate(),
            Self::Authoring(body) => body.authoring_context.validate(),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletEventTransactionRequestBody {
    pub applet_id: AppletId,
    pub source_id: DidCoreId,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "nonempty_applet_items"
    )]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub events: Vec<Event>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "nonempty_applet_items"
    )]
    pub signals: Vec<SignalEnvelope>,
}

fn nonempty_applet_items<'de, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let items = Vec::<T>::deserialize(deserializer)?;
    if items.is_empty() {
        return Err(serde::de::Error::custom(
            "present Applet item arrays must be nonempty",
        ));
    }
    Ok(items)
}

impl AppletEventTransactionRequestBody {
    pub fn validate(&self) -> Result<()> {
        if self.events.is_empty() && self.signals.is_empty() {
            return Err(WireError::Protocol(
                "applet transaction requires at least one Event or Signal".into(),
            ));
        }
        self.owning_realm()?;
        Ok(())
    }

    /// Select the HTTP signer registration from the common explicit Realm,
    /// including Signal-only batches. This does not authorize any producer.
    pub fn owning_realm(&self) -> Result<&RealmId> {
        let mut scopes = self
            .events
            .iter()
            .map(|event| &event.scope_ref)
            .chain(self.signals.iter().map(|signal| &signal.scope_ref));
        let scope = scopes.next().ok_or_else(|| {
            WireError::Protocol("applet transaction requires at least one Event or Signal".into())
        })?;
        let realm = scope.require_realm_id()?;
        if scopes.any(|scope| scope.realm_id() != Some(realm)) {
            return Err(WireError::Protocol(
                "one Applet transaction requires one common Realm".into(),
            ));
        }
        Ok(realm)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletAuthoringTransactionRequestBody {
    pub applet_id: AppletId,
    pub source_id: DidCoreId,
    pub authoring_context: AppletManagedActorAuthoringContext,
}

/// Complete content-addressed Service signer root selected by the accepted
/// registration epoch.
///
/// The Service branch is a leaf: it carries no recursive dependency array,
/// because a Service key is resolved against its own registration epoch and
/// has nothing further to close over.
// Field declaration order is byte-for-byte the `properties` order of
// `applet-edge-operations.schema.json#/$defs/applet_service_signer_evidence`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletServiceSignerEvidence {
    pub signer_resolution_evidence_ref: SignerEvidenceRef,
    pub authenticated_signer_evidence: AuthenticatedSignerResolutionEvidence,
}

impl AppletServiceSignerEvidence {
    pub fn validate(&self) -> Result<()> {
        validate_signer_root(
            &self.authenticated_signer_evidence,
            &self.signer_resolution_evidence_ref,
            AuthenticatedSignerKind::Service,
            "Applet Service signer root",
        )
    }
}

/// Complete content-addressed Principal signer root for the accepted managed
/// Actor resolution, plus its one exact Station Service attester leaf.
///
/// Signer-resolution evidence carries no attester ref of its own, so the leaf
/// is bound positionally here and by equality of `authority_commit_id` with
/// `authenticated_signer_evidence`. Omitted, surplus or mismatched closure is
/// invalid — an attester resolved at a different commit attests a different
/// state than the one this context froze.
// Field declaration order is byte-for-byte the `properties` order of
// `applet-edge-operations.schema.json#/$defs/managed_actor_principal_signer_evidence`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedActorPrincipalSignerEvidence {
    pub signer_resolution_evidence_ref: SignerEvidenceRef,
    pub authenticated_signer_evidence: AuthenticatedSignerResolutionEvidence,
    pub attester_signer_evidence: AuthenticatedSignerResolutionEvidence,
}

impl ManagedActorPrincipalSignerEvidence {
    pub fn validate(&self) -> Result<()> {
        validate_signer_root(
            &self.authenticated_signer_evidence,
            &self.signer_resolution_evidence_ref,
            AuthenticatedSignerKind::Principal,
            "managed Actor Principal signer root",
        )?;
        self.attester_signer_evidence.validate()?;
        if self.attester_signer_evidence.signer_kind != AuthenticatedSignerKind::Service {
            return Err(WireError::Protocol(
                "managed Actor attester leaf must be the Station Service that signed the resolution"
                    .to_owned(),
            ));
        }
        if self.attester_signer_evidence.authority_commit_id
            != self.authenticated_signer_evidence.authority_commit_id
        {
            return Err(WireError::Protocol(
                "managed Actor attester leaf was resolved at a different authority commit"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

fn validate_signer_root(
    evidence: &AuthenticatedSignerResolutionEvidence,
    reported_ref: &SignerEvidenceRef,
    expected_kind: AuthenticatedSignerKind,
    role: &str,
) -> Result<()> {
    evidence.validate()?;
    if evidence.signer_kind != expected_kind {
        return Err(WireError::Protocol(format!(
            "{role} carries the wrong signer_kind"
        )));
    }
    if !evidence.matches_ref(reported_ref)? {
        return Err(WireError::Protocol(format!(
            "{role} ref is not the content address of the evidence beside it"
        )));
    }
    Ok(())
}

/// Exact private Realm actor material from its current governor.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedActorAuthoringContext {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub material: crate::RealmActorMaterialResponseBody,
}
impl AppletManagedActorAuthoringContext {
    pub fn validate(&self) -> Result<()> {
        self.material.validate()
    }
}

/// Request that atomically fences an Applet installation and submits the
/// producer-authored effects to their governance Station.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeRequestBody {
    pub revoke_plan_digest: Hash,
    pub effective_scope: ScopeRef,
    pub service_id: DidCoreId,
    pub reason_code: ReasonCode,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub revoke_mode: AppletRevokeMode,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub capability_revoke_events: Vec<EventAdmissionSubmission>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub membership_state_events: Vec<EventAdmissionSubmission>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletApprovalRequest {
    pub approve_actions: Vec<String>,
    pub ghost_actor_mode: AppletGhostActorMode,
    pub delegated_native_actors_allowed: bool,
    pub e2ee_join_allowed: bool,
    pub widget_allowed: bool,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletGhostActorMode {
    Disallowed,
    ControllerApproved,
    PolicyDeclared,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletActorPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghost_actor_mode: Option<AppletGhostActorMode>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletWidgetPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widget_allowed: Option<bool>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletScopeRejection {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub requested_scope: Option<String>,
    pub reason_code: ReasonCode,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletInstallEffectiveStatus {
    Installed,
    PartiallyInstalled,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallResponseBody {
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub install_id: String,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    #[serde(rename = "registration_event_id")]
    pub registration_event_ref: EventId,
    pub registration_epoch: Hash,
    #[serde(rename = "capability_grant_ids")]
    pub capability_grant_refs: Vec<GrantId>,
    #[serde(rename = "e2ee_authorization_event_ids")]
    pub e2ee_authorization_refs: Vec<EventId>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    #[serde(rename = "widget_policy_event_id")]
    pub widget_policy_ref: Option<EventId>,
    pub effective_status: AppletInstallEffectiveStatus,
    pub rejections: Vec<AppletScopeRejection>,
}

impl AppletInstallResponseBody {
    /// Bind an observed receipt to the submitted originals. Current authority
    /// and original Event disclosure still require their own verified reads.
    pub fn validate_for_request(&self, request: &AppletInstallRequestBody) -> Result<()> {
        let basis = &request.authoring_request_basis;
        let requested = basis
            .capability_grant_events
            .iter()
            .map(|event| GrantId::from_event_id(&event.event_id))
            .collect::<std::collections::BTreeSet<_>>();
        let accepted = self
            .capability_grant_refs
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        if self.applet_id != request.applet_package.applet_id
            || self.applet_id != basis.applet_id
            || self.service_id != basis.service_id
            || self.service_id != request.applet_package.service_id
            || self.registration_epoch != request.applet_package.registration_epoch
            || self.registration_event_ref != basis.registration_event.event_id
            || accepted.len() != self.capability_grant_refs.len()
            || !accepted.is_subset(&requested)
            || (basis.widget_policy.is_none() && self.widget_policy_ref.is_some())
            || self.e2ee_authorization_refs != request.e2ee_join_authorization_refs()?
            || (self.effective_status == AppletInstallEffectiveStatus::Installed
                && (!self.rejections.is_empty() || accepted != requested))
        {
            return Err(WireError::Protocol(
                "Applet installation receipt differs from its request".into(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokePreviewRequestBody {
    pub effective_scope: ScopeRef,
    pub service_id: DidCoreId,
    pub reason_code: ReasonCode,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub revoke_mode: AppletRevokeMode,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletCapabilityRevokeIntent {
    pub event_kind: String,
    pub grant_id: GrantId,
    /// Exact revision of the same active Grant selected by the governing
    /// Station's preview snapshot. This value is covered by the canonical
    /// revoke-plan digest and copied unchanged into the signed revoke Event.
    pub expected_commit_id: StreamCommitId,
    pub registration_epoch: Hash,
    pub reason_code: ReasonCode,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletMembershipRemoveIntent {
    pub event_kind: String,
    #[serde(rename = "member_actor_id")]
    pub member_id: ActorId,
    pub membership: AppletManagedMembershipRemoval,
    pub reason_code: ReasonCode,
}

#[cfg(test)]
mod membership_remove_identity_tests {
    use arkret_wire::AccountId;
    use serde_json::json;

    use super::*;

    #[test]
    fn applet_membership_removal_preserves_full_actor_schema() {
        let registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()
            .unwrap()
            .expect("spec schema registry");
        let schema = format!(
            "{}#/$defs/applet_membership_remove_intent",
            arkret_wire::SchemaId::APPLET_INSTALL_OPERATIONS_V1
        );
        let principal = DidCoreId::new("ak:did_core:web:member.example").unwrap();
        let mut identities = std::collections::BTreeSet::new();
        for actor in [
            ActorId::account(AccountId::new(
                principal.clone(),
                DidCoreId::new("ak:did_core:web:station-a.example").unwrap(),
            )),
            ActorId::account(AccountId::new(
                principal.clone(),
                DidCoreId::new("ak:did_core:web:station-b.example").unwrap(),
            )),
            ActorId::service(principal),
        ] {
            let wire = json!({"event_kind": "ak.member.state", "member_actor_id": actor, "membership": "leave", "reason_code": "applet_revoked"});
            registry.validate_value(&schema, &wire).unwrap();
            let decoded: AppletMembershipRemoveIntent =
                serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(decoded.member_id, actor);
            assert_eq!(serde_json::to_value(decoded).unwrap(), wire);
            assert!(identities.insert(actor));
            let mut invalid = wire;
            invalid["membership"] = json!("remove");
            assert!(registry.validate_value(&schema, &invalid).is_err());
            assert!(serde_json::from_value::<AppletMembershipRemoveIntent>(invalid).is_err());
        }
        assert_eq!(identities.len(), 3);
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletManagedMembershipRemoval {
    Leave,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokePlan {
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub effective_scope: ScopeRef,
    pub registration_epoch: Hash,
    pub reason_code: ReasonCode,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub revoke_mode: AppletRevokeMode,
    pub capability_revocations: Vec<AppletCapabilityRevokeIntent>,
    pub membership_removals: Vec<AppletMembershipRemoveIntent>,
    pub widget_token_refs: Vec<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokePreviewResponseBody {
    pub revoke_plan: AppletRevokePlan,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeSagaStatus {
    Complete,
    InProgress,
    PartiallyCompleted,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeEventEffectKind {
    CapabilityRevokeEvent,
    MembershipStateEvent,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeLocalEffectKind {
    WidgetTokenInvalidation,
    LocalAppletFence,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeSubmittedEventStatus {
    Pending,
    Rejected,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeCommittedEventStatus {
    Accepted,
    Duplicate,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeLocalEffectStatus {
    Pending,
    Accepted,
    Duplicate,
    Rejected,
}

/// Service-local revoke effect identity. Event and StreamCommit identifiers
/// are rejected because only Event admission can produce the corresponding
/// committed effect coordinate.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AppletRevokeLocalEffectRef(String);

impl AppletRevokeLocalEffectRef {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let Some(rest) = value.strip_prefix("ak:") else {
            return Err(WireError::Protocol(
                "Applet revoke local effect ref must start with ak:".to_owned(),
            ));
        };
        let Some((kind, payload)) = rest.split_once(':') else {
            return Err(WireError::Protocol(
                "Applet revoke local effect ref must contain a typed payload".to_owned(),
            ));
        };
        let valid_kind = !kind.is_empty()
            && kind != "event"
            && kind != "stream_commit"
            && kind.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_lowercase() || (index > 0 && (byte.is_ascii_digit() || byte == b'_'))
            });
        let valid_payload = !payload.is_empty()
            && payload.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'.' | b'_' | b'~' | b':' | b'/' | b'-')
            });
        if !valid_kind || !valid_payload {
            return Err(WireError::Protocol(
                "Applet revoke local effect ref must be a non-Event typed resource".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for AppletRevokeLocalEffectRef {
    type Error = WireError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<AppletRevokeLocalEffectRef> for String {
    fn from(value: AppletRevokeLocalEffectRef) -> Self {
        value.0
    }
}

/// Durable effect reference returned by an Applet revoke saga.
///
/// Authority-accepted Event effects carry their exact commit coordinate;
/// local resource invalidations retain their protocol-typed resource string.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AppletRevokeEffectRef {
    CommittedEvent(CommittedEventRef),
    TypedResource(AppletRevokeLocalEffectRef),
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeSubmittedEventStep {
    pub effect_kind: AppletRevokeEventEffectKind,
    pub submitted_event_id: EventId,
    pub status: AppletRevokeSubmittedEventStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<ReasonCode>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeCommittedEventStep {
    pub effect_kind: AppletRevokeEventEffectKind,
    pub committed_event_ref: CommittedEventRef,
    pub status: AppletRevokeCommittedEventStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<ReasonCode>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeLocalEffectStep {
    pub effect_kind: AppletRevokeLocalEffectKind,
    pub effect_ref: AppletRevokeLocalEffectRef,
    pub status: AppletRevokeLocalEffectStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<ReasonCode>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AppletRevokeStep {
    SubmittedEvent(AppletRevokeSubmittedEventStep),
    CommittedEvent(AppletRevokeCommittedEventStep),
    LocalEffect(AppletRevokeLocalEffectStep),
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeResponseBody {
    pub operation_id: ProtocolOperationId,
    pub revoke_plan_digest: Hash,
    pub status: AppletRevokeSagaStatus,
    pub steps: Vec<AppletRevokeStep>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub revoked_refs: arkret_canonical::OptionalField<Vec<AppletRevokeEffectRef>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub rejections: arkret_canonical::OptionalField<Vec<AppletScopeRejection>>,
}

impl AppletRevokeResponseBody {
    pub fn validate_for_applet(
        &self,
        applet: &AppletId,
        request: &AppletRevokeRequestBody,
    ) -> Result<()> {
        self.validate_for_request(request)?;
        if self.steps.iter().any(|step| matches!(step, AppletRevokeStep::LocalEffect(step)
            if step.effect_kind == AppletRevokeLocalEffectKind::LocalAppletFence && step.effect_ref.as_str() != applet.as_str())) {
            return Err(WireError::Protocol("Applet revoke fence belongs to another Applet".into()));
        }
        Ok(())
    }

    pub fn validate_for_plan(
        &self,
        plan: &AppletRevokePlan,
        request: &AppletRevokeRequestBody,
    ) -> Result<()> {
        self.validate_for_applet(&plan.applet_id, request)?;
        let widget_refs = self
            .steps
            .iter()
            .filter_map(|step| match step {
                AppletRevokeStep::LocalEffect(step)
                    if step.effect_kind == AppletRevokeLocalEffectKind::WidgetTokenInvalidation =>
                {
                    Some(step.effect_ref.as_str())
                }
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>();
        if plan.service_id != request.service_id
            || plan.effective_scope != request.effective_scope
            || plan.reason_code != request.reason_code
            || plan.revoke_mode != request.revoke_mode
            || canonical::canonical_sha256(plan)? != request.revoke_plan_digest.as_str()
            || widget_refs != plan.widget_token_refs.iter().map(String::as_str).collect()
        {
            return Err(WireError::Protocol(
                "Applet revoke receipt differs from its selected plan".into(),
            ));
        }
        Ok(())
    }

    /// Validate all returned effect coordinates against the frozen producer
    /// request. A response is a receipt, not independent current authority.
    pub fn validate_for_request(&self, request: &AppletRevokeRequestBody) -> Result<()> {
        let invalid =
            || WireError::Protocol("Applet revoke receipt differs from its request".into());
        if self.revoke_plan_digest != request.revoke_plan_digest {
            return Err(invalid());
        }
        let expected = request
            .capability_revoke_events
            .iter()
            .map(|submission| {
                (
                    &submission.event.event_id,
                    AppletRevokeEventEffectKind::CapabilityRevokeEvent,
                )
            })
            .chain(request.membership_state_events.iter().map(|submission| {
                (
                    &submission.event.event_id,
                    AppletRevokeEventEffectKind::MembershipStateEvent,
                )
            }))
            .collect::<BTreeMap<_, _>>();
        let mut seen = std::collections::BTreeSet::new();
        let mut accepted = Vec::new();
        let mut local_refs = std::collections::BTreeSet::new();
        let mut fences = 0;
        let mut unfinished = false;
        for step in &self.steps {
            match step {
                AppletRevokeStep::SubmittedEvent(step) => {
                    if expected.get(&step.submitted_event_id) != Some(&step.effect_kind)
                        || !seen.insert(&step.submitted_event_id)
                    {
                        return Err(invalid());
                    }
                    unfinished = true;
                }
                AppletRevokeStep::CommittedEvent(step) => {
                    let reference = &step.committed_event_ref;
                    if expected.get(&reference.event_id) != Some(&step.effect_kind)
                        || !seen.insert(&reference.event_id)
                        || reference.stream_ref
                            != arkret_wire::StreamRef::from_scope(
                                &request
                                    .capability_revoke_events
                                    .iter()
                                    .chain(&request.membership_state_events)
                                    .find(|submission| {
                                        submission.event.event_id == reference.event_id
                                    })
                                    .ok_or_else(invalid)?
                                    .event
                                    .scope_ref,
                                None,
                            )?
                    {
                        return Err(invalid());
                    }
                    accepted.push(AppletRevokeEffectRef::CommittedEvent(reference.clone()));
                }
                AppletRevokeStep::LocalEffect(step) => {
                    if !local_refs.insert(&step.effect_ref) {
                        return Err(invalid());
                    }
                    if step.effect_kind == AppletRevokeLocalEffectKind::LocalAppletFence {
                        fences += 1;
                    }
                    match step.status {
                        AppletRevokeLocalEffectStatus::Accepted
                        | AppletRevokeLocalEffectStatus::Duplicate => accepted.push(
                            AppletRevokeEffectRef::TypedResource(step.effect_ref.clone()),
                        ),
                        _ => unfinished = true,
                    }
                }
            }
        }
        let expected_fences = usize::from(matches!(
            request.revoke_mode,
            AppletRevokeMode::RevokeAll | AppletRevokeMode::RevokeRuntimeOnly
        ));
        if fences != expected_fences
            || seen.len() != expected.len()
            || accepted.len() != self.revoked_refs.len()
            || accepted.iter().any(|reference| {
                self.revoked_refs
                    .iter()
                    .filter(|actual| *actual == reference)
                    .count()
                    != 1
            })
            || (self.status == AppletRevokeSagaStatus::Complete
                && (unfinished || !self.rejections.is_empty()))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletActorResolveRequestBody {
    #[serde(deserialize_with = "deserialize_realm_actor")]
    pub actor_id: ActorId,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq)]
pub struct AppletActorView {
    pub exists: bool,
    pub actor_id: Option<ActorId>,
    pub display_name: Option<String>,
    pub external_ref: Option<ExternalRef>,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "AppletActorView", deny_unknown_fields)]
struct AppletActorViewWire {
    pub exists: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_realm_actor"
    )]
    pub actor_id: Option<ActorId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub external_ref: Option<ExternalRef>,
}

fn valid_view_origin(origin: &ExternalRef) -> bool {
    let valid = |id: &str| arkret_wire::validate_bounded_non_typed_identifier(id, 256).is_ok();
    arkret_wire::valid_ghost_protocol(&origin.protocol)
        && valid(&origin.external_id)
        && origin.instance_id.as_deref().is_none_or(valid)
}

impl AppletActorView {
    pub fn validate(&self) -> Result<()> {
        if self.exists != self.actor_id.is_some()
            || (!self.exists && (self.display_name.is_some() || self.external_ref.is_some()))
            || self
                .actor_id
                .as_ref()
                .is_some_and(|actor| actor.as_realm_actor_id().is_none())
            || self
                .external_ref
                .as_ref()
                .is_some_and(|origin| !valid_view_origin(origin))
        {
            return Err(WireError::Protocol(
                "invalid AppletActorView existence branch".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for AppletActorView {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        AppletActorViewWire::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AppletActorView {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = AppletActorViewWire::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

/// Exact lookup selector; all coordinates are required and no enumeration exists.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletGhostLookupQuery {
    pub applet_id: AppletId,
    pub realm_id: RealmId,
    #[serde(with = "arkret_wire::applet_protocol")]
    pub protocol: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub instance_id: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub external_id: String,
}

impl AppletGhostLookupQuery {
    pub fn external_ref(&self) -> GhostExternalTuple {
        GhostExternalTuple {
            protocol: self.protocol.clone(),
            instance_id: self.instance_id.clone(),
            external_id: self.external_id.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        arkret_models_kernel::events_payloads::realm::GhostExternalNamespace {
            protocol: self.protocol.clone(),
            instance_id: self.instance_id.clone(),
        }
        .validate()?;
        arkret_wire::validate_bounded_non_typed_identifier(&self.external_id, 256)
            .map_err(|reason| WireError::Protocol(reason.into()))
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletGhostLookupResponseBody {
    pub exists: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub actor_id: Option<arkret_wire::GhostActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub external_ref: Option<GhostExternalTuple>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub status: Option<arkret_models_kernel::events_payloads::realm::RealmGhostStatus>,
}

impl AppletGhostLookupResponseBody {
    pub fn validate_for_query(&self, query: &AppletGhostLookupQuery) -> Result<()> {
        query.validate()?;
        if self.exists != self.status.is_some() {
            return Err(WireError::Protocol(
                "Ghost lookup hit requires status and absence forbids it".into(),
            ));
        }
        let valid = match (&self.actor_id, &self.external_ref) {
            (Some(actor), Some(external)) => {
                self.exists
                    && actor.realm_ghost_id().realm_id == query.realm_id
                    && external == &query.external_ref()
            }
            (None, None) => !self.exists,
            _ => false,
        };
        if !valid {
            return Err(WireError::Protocol(
                "third-party user lookup differs from its exact selector".into(),
            ));
        }
        Ok(())
    }
}

fn deserialize_optional_realm_actor<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ActorId>, D::Error> {
    deserialize_realm_actor(deserializer).map(Some)
}

fn deserialize_realm_actor<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<ActorId, D::Error> {
    let actor = ActorId::deserialize(deserializer)?;
    if actor.as_realm_actor_id().is_none() {
        return Err(serde::de::Error::custom(
            "Applet actor lookup requires a Realm ActorId",
        ));
    }
    Ok(actor)
}

#[cfg(test)]
mod actor_view_tests {
    #[test]
    fn applet_protocol_external_ref_rejects_invalid_input_and_mutated_output() {
        let mut value = serde_json::json!({"protocol":"s_2.x-y","external_id":"room"});
        let mut reference = serde_json::from_value::<super::ExternalRef>(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&reference).unwrap(), value);
        for invalid in ["", "a\n", "Mixed", "a/b", &"a".repeat(65)] {
            value["protocol"] = serde_json::json!(invalid);
            assert!(serde_json::from_value::<super::ExternalRef>(value.clone()).is_err());
            reference.protocol = invalid.into();
            assert!(serde_json::to_value(&reference).is_err());
        }
    }

    use arkret_wire::{AccountId, SchemaId};
    use serde_json::json;

    use super::*;

    #[test]
    fn ghost_lookup_preserves_exact_tuple_and_closed_presence() {
        let query = AppletGhostLookupQuery {
            applet_id: "ak:applet:01904100-0000-7000-8000-000000000001"
                .parse()
                .unwrap(),
            realm_id: RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [7; 32],
            )),
            protocol: "slack".into(),
            instance_id: "T".into(),
            external_id: "用".repeat(256),
        };
        let actor = arkret_wire::GhostActorId::new(arkret_wire::RealmGhostId::from_creation(
            query.realm_id.clone(),
            &EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [8; 32]),
        ));
        let response = AppletGhostLookupResponseBody {
            status: Some(arkret_models_kernel::events_payloads::realm::RealmGhostStatus::Paused),
            exists: true,
            actor_id: Some(actor),
            external_ref: Some(query.external_ref()),
        };
        response.validate_for_query(&query).unwrap();
        let source = arkret_models_kernel::events_payloads::realm::GhostExternalRef {
            protocol: query.protocol.clone(),
            instance_id: query.instance_id.clone(),
            external_user_id: query.external_id.clone(),
        };
        assert_eq!(query.external_ref(), GhostExternalTuple::from(&source));
        let decoded: AppletGhostLookupResponseBody =
            serde_json::from_value(serde_json::to_value(&response).unwrap()).unwrap();
        assert_eq!(decoded, response);
        let registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()
            .unwrap()
            .unwrap();
        registry
            .validate_value(
                &format!(
                    "{}#/$defs/applet_ghost_lookup_query",
                    SchemaId::APPLET_EDGE_OPERATIONS_V1
                ),
                &serde_json::to_value(&query).unwrap(),
            )
            .unwrap();
        registry
            .validate_value(
                &format!(
                    "{}#/$defs/applet_ghost_lookup_response_body",
                    SchemaId::APPLET_EDGE_OPERATIONS_V1
                ),
                &serde_json::to_value(&response).unwrap(),
            )
            .unwrap();
        let mut changed = response.clone();
        changed.exists = false;
        assert!(changed.validate_for_query(&query).is_err());
        let mut changed_query = query.clone();
        changed_query.external_id.push('x');
        assert!(response.validate_for_query(&changed_query).is_err());
        for field in ["actor_id", "external_ref"] {
            let mut raw = serde_json::to_value(&response).unwrap();
            raw[field] = serde_json::Value::Null;
            assert!(serde_json::from_value::<AppletGhostLookupResponseBody>(raw).is_err());
        }
        for field in [
            "applet_id",
            "realm_id",
            "protocol",
            "instance_id",
            "external_id",
        ] {
            let mut raw = serde_json::to_value(&query).unwrap();
            raw.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<AppletGhostLookupQuery>(raw).is_err());
        }
        let mut bad = query.clone();
        bad.instance_id = "ak:realm:external".into();
        assert!(bad.validate().is_err());
        let mut no_status = response;
        no_status.status = None;
        assert!(no_status.validate_for_query(&query).is_err());
        let absent = AppletGhostLookupResponseBody {
            status: None,
            exists: false,
            actor_id: None,
            external_ref: None,
        };
        absent.validate_for_query(&query).unwrap();
    }

    #[test]
    fn applet_view_existence_branches_are_closed() {
        for raw in [
            json!({"exists":true}),
            json!({"exists":false,"display_name":"hidden"}),
            json!({"exists":false,"external_ref":{"protocol":"slack","external_id":"x"}}),
        ] {
            assert!(serde_json::from_value::<AppletActorView>(raw).is_err());
        }
        let realm = "ak:realm:Adoyg50aOV537gzxNy87EOdUlHiIujznqwZcMLSGFmzg";
        for raw in [
            json!({"exists":true}),
            json!({"exists":false,"realm_id":realm}),
            json!({"exists":false,"title":"hidden"}),
            json!({"exists":true,"realm_id":realm,"external_ref":{"protocol":"slack","external_id":"C456"}}),
            json!({"exists":true,"realm_id":realm,"external_ref":{"protocol":"slack","instance_id":"","external_id":"C456"}}),
        ] {
            assert!(serde_json::from_value::<AppletRealmView>(raw).is_err());
        }
        for raw in [
            json!({"exists":false}),
            json!({"exists":true,"realm_id":realm}),
            json!({"exists":true,"realm_id":realm,"external_ref":{"protocol":"slack","instance_id":"T123","external_id":"C456"}}),
        ] {
            let view = serde_json::from_value::<AppletRealmView>(raw.clone()).unwrap();
            assert_eq!(serde_json::to_value(view).unwrap(), raw);
        }
    }

    #[test]
    fn applet_actor_view_preserves_exact_realm_identity() {
        let registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()
            .unwrap()
            .expect("spec schema registry");
        let schema = format!(
            "{}#/$defs/applet_actor_view",
            SchemaId::APPLET_EDGE_OPERATIONS_V1
        );
        let principal = DidCoreId::new("ak:did_core:webvh:zbot").unwrap();
        let mut identities = std::collections::BTreeSet::new();
        for seed in [1, 2] {
            let realm = RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [seed; 32],
            ));
            let actor =
                ActorId::realm(arkret_wire::RealmActorId::new(realm, principal.clone()).unwrap());
            let value = json!({"exists":true,"actor_id":actor});
            registry.validate_value(&schema, &value).unwrap();
            let decoded: AppletActorView = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(decoded.actor_id.as_ref(), Some(&actor));
            assert_eq!(serde_json::to_value(decoded).unwrap(), value);
            let request = json!({"actor_id":actor});
            serde_json::from_value::<AppletActorResolveRequestBody>(request).unwrap();
            assert!(identities.insert(actor));
        }
        for actor in [
            ActorId::service(principal.clone()),
            ActorId::account(AccountId::new(
                principal,
                DidCoreId::new("ak:did_core:webvh:zstation").unwrap(),
            )),
        ] {
            let value = json!({"exists":true,"actor_id":actor});
            assert!(registry.validate_value(&schema, &value).is_err());
            assert!(serde_json::from_value::<AppletActorView>(value).is_err());
            let request = json!({"actor_id":actor});
            assert!(serde_json::from_value::<AppletActorResolveRequestBody>(request).is_err());
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq)]
pub struct AppletRealmView {
    pub exists: bool,
    pub realm_id: Option<RealmId>,
    pub title: Option<String>,
    pub external_ref: Option<ExternalRef>,
}

#[derive(Serialize, Deserialize)]
/// Wire boundary: `applet-edge-operations.schema.json#/$defs/applet_realm_view`.
#[serde(remote = "AppletRealmView", deny_unknown_fields)]
struct AppletRealmViewWire {
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub external_ref: Option<ExternalRef>,
}

impl AppletRealmView {
    pub fn validate(&self) -> Result<()> {
        if self.exists != self.realm_id.is_some()
            || (!self.exists && (self.title.is_some() || self.external_ref.is_some()))
            || self
                .external_ref
                .as_ref()
                .is_some_and(|origin| origin.instance_id.is_none() || !valid_view_origin(origin))
        {
            return Err(WireError::Protocol(
                "invalid AppletRealmView existence branch".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for AppletRealmView {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        AppletRealmViewWire::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AppletRealmView {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = AppletRealmViewWire::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
/// Wire boundary: `applet-edge-operations.schema.json#/$defs/applet_protocol_metadata`.
#[serde(deny_unknown_fields)]
pub struct AppletProtocolMetadata {
    #[serde(with = "arkret_wire::applet_protocol")]
    pub protocol: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub icon_blob_ref: Option<BlobRef>,
    pub field_definitions: BTreeMap<String, FieldDefinition>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub instances: arkret_canonical::OptionalField<Vec<ProtocolInstance>>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallPrepareRequestBody {
    pub applet_package: AppletPackage,
    pub install_intent: AppletInstallIntent,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletManagedActorPurpose {
    ProvisionBot,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallAuthoringRequestBasis {
    pub schema: String,
    pub target_station_id: DidCoreId,
    pub install_actor_id: ActorId,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub package_digest: Hash,
    pub effective_scope: ScopeRef,
    pub approval_request: AppletApprovalRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_policy: Option<AppletActorPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_policy: Option<E2eePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widget_policy: Option<AppletWidgetPolicy>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub registration_event: Event,
    #[cfg_attr(
        feature = "openapi",
        salvo(schema(value_type = Vec<serde_json::Value>))
    )]
    pub capability_grant_events: Vec<Event>,
}

impl AppletInstallAuthoringRequestBasis {
    pub const SCHEMA: &'static str =
        arkret_wire::SchemaId::APPLET_INSTALL_AUTHORING_REQUEST_BASIS_V1;

    /// Validate a newly presented installation request.
    pub fn validate(&self) -> Result<()> {
        if self.schema != Self::SCHEMA || self.capability_grant_events.is_empty() {
            return Err(WireError::Protocol(
                "applet install authoring request basis is invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppletInstallAuthoringRequestBasisWire {
    schema: String,
    target_station_id: DidCoreId,
    install_actor_id: ActorId,
    applet_id: AppletId,
    service_id: DidCoreId,
    package_digest: Hash,
    effective_scope: ScopeRef,
    approval_request: AppletApprovalRequest,
    actor_policy: Option<AppletActorPolicy>,
    e2ee_policy: Option<E2eePolicy>,
    widget_policy: Option<AppletWidgetPolicy>,
    registration_event: Event,
    capability_grant_events: Vec<Event>,
}

impl<'de> Deserialize<'de> for AppletInstallAuthoringRequestBasis {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = AppletInstallAuthoringRequestBasisWire::deserialize(deserializer)?;
        let evidence = wire
            .registration_event
            .payload
            .get("manifest")
            .and_then(serde_json::Value::as_object)
            .and_then(|manifest| manifest.get("registration_epoch_evidence"))
            .cloned()
            .ok_or_else(|| {
                serde::de::Error::missing_field(
                    "registration_event.payload.manifest.registration_epoch_evidence",
                )
            })?;
        serde_json::from_value::<AppletRegistrationEpochEvidence>(evidence)
            .map_err(serde::de::Error::custom)?;
        if wire.capability_grant_events.is_empty() {
            return Err(serde::de::Error::custom(
                "capability_grant_events must not be empty",
            ));
        }
        let basis = Self {
            schema: wire.schema,
            target_station_id: wire.target_station_id,
            install_actor_id: wire.install_actor_id,
            applet_id: wire.applet_id,
            service_id: wire.service_id,
            package_digest: wire.package_digest,
            effective_scope: wire.effective_scope,
            approval_request: wire.approval_request,
            actor_policy: wire.actor_policy,
            e2ee_policy: wire.e2ee_policy,
            widget_policy: wire.widget_policy,
            registration_event: wire.registration_event,
            capability_grant_events: wire.capability_grant_events,
        };
        basis.validate().map_err(serde::de::Error::custom)?;
        Ok(basis)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AppletManagedActorAuthoringBasis {
    ProvisionBot(Box<AppletBotAuthoringRequestBasis>),
}
impl AppletManagedActorAuthoringBasis {
    pub fn purpose(&self) -> AppletManagedActorPurpose {
        match self {
            Self::ProvisionBot(_) => AppletManagedActorPurpose::ProvisionBot,
        }
    }
    pub fn target_station_id(&self) -> &DidCoreId {
        match self {
            Self::ProvisionBot(v) => &v.target_station_id,
        }
    }
    pub fn service_id(&self) -> &DidCoreId {
        match self {
            Self::ProvisionBot(v) => &v.service_id,
        }
    }
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::ProvisionBot(v) => v.validate(),
        }
    }
    pub fn bot(&self) -> Option<&AppletBotAuthoringRequestBasis> {
        match self {
            Self::ProvisionBot(v) => Some(v),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedActorProof {
    pub verification_method: DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub audience_id: DidCoreId,
    pub signature: String,
}

/// Core id of the DID that controls `method`.
///
/// An authoring request names its governance Station by core id alone, so the
/// only thing tying the proof to that Station on the wire is the controller of
/// the verification method. A consumer recomputes it here rather than trusting
/// a second copy of the identity travelling beside it.
pub(crate) fn verification_method_controller(method: &DidUrl) -> Result<DidCoreId> {
    let controller = method
        .as_str()
        .split_once('#')
        .map(|(controller, _)| controller)
        .ok_or_else(|| {
            WireError::Protocol(
                "Applet authoring request verification_method has no fragment".to_owned(),
            )
        })?;
    arkret_wire::project_did_to_core_id(&Did::new(controller.to_owned())?).map_err(Into::into)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedActorAuthoringRequest {
    pub schema: String,
    pub purpose: AppletManagedActorPurpose,
    pub basis: AppletManagedActorAuthoringBasis,
    /// Current governance Station service identity for the target Realm.
    ///
    /// The Station signs the resulting StreamCommit after revalidating this
    /// request at the stream head, so the request binds the identity and
    /// nothing else: a frozen generation or signer set here would be a second,
    /// staler answer to a question the commit re-asks.
    pub governance_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub proof: AppletManagedActorProof,
}

impl AppletManagedActorAuthoringRequest {
    pub const SCHEMA: &'static str =
        arkret_wire::SchemaId::APPLET_MANAGED_ACTOR_AUTHORING_REQUEST_V1;
    pub const PROOF_CONTEXT: &'static str =
        arkret_wire::DomainSeparationId::APPLET_MANAGED_ACTOR_AUTHORING_REQUEST_PROOF_V1;

    pub fn unsigned_payload_value(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": self.schema,
            "purpose": self.purpose,
            "basis": self.basis,
            "governance_station_id": self.governance_station_id,
            "issued_at": arkret_canonical::format_timestamp_canonical(self.issued_at),
            "expires_at": arkret_canonical::format_timestamp_canonical(self.expires_at),
        })
    }

    pub fn payload_digest(&self) -> Result<Hash> {
        Hash::new(canonical::canonical_sha256(&self.unsigned_payload_value())?).map_err(Into::into)
    }

    pub fn canonical_digest(&self) -> Result<Hash> {
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }

    pub fn proof_binding_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = Self::PROOF_CONTEXT.as_bytes().to_vec();
        bytes.push(b'\n');
        bytes.extend(canonical::canonical_json_bytes(&serde_json::json!({
            "context": Self::PROOF_CONTEXT,
            "payload_digest": self.payload_digest()?,
            "verification_method": self.proof.verification_method,
            "created_at": arkret_canonical::format_timestamp_canonical(self.proof.created_at),
            "audience_id": self.proof.audience_id,
        }))?);
        Ok(bytes)
    }

    pub fn validate_bindings(&self) -> Result<()> {
        self.basis.validate()?;
        if self.schema != Self::SCHEMA
            || self.purpose != self.basis.purpose()
            || &self.proof.audience_id != self.basis.service_id()
            || verification_method_controller(&self.proof.verification_method)?
                != self.governance_station_id
            || self.governance_station_id != *self.basis.target_station_id()
            || self.issued_at >= self.expires_at
            || self.expires_at - self.issued_at > jiff::SignedDuration::from_mins(5)
            || self.proof.created_at >= self.expires_at
            || self.proof.created_at != self.issued_at
            || !arkret_canonical::base64url_decode(&self.proof.signature)
                .is_ok_and(|sig| sig.len() == 64)
        {
            return Err(WireError::Protocol(
                "applet managed actor authoring request binding mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn sign_bot<S: PayloadSigner + ?Sized>(
        basis: AppletBotAuthoringRequestBasis,
        governance_station_id: DidCoreId,
        issued_at: Timestamp,
        expires_at: Timestamp,
        signer: &S,
    ) -> Result<Self> {
        basis.validate()?;
        if governance_station_id != basis.target_station_id
            || verification_method_controller(signer.verification_method_id())?
                != governance_station_id
            || arkret_wire::project_did_to_core_id(signer.signer_did())? != governance_station_id
        {
            return Err(WireError::Protocol(
                "governance Station does not match the install authoring signer".to_owned(),
            ));
        }
        let issued_at = arkret_canonical::canonical::normalize_timestamp_canonical(issued_at);
        let expires_at = arkret_canonical::canonical::normalize_timestamp_canonical(expires_at);
        let audience = basis.service_id.clone();
        let mut request = Self {
            schema: Self::SCHEMA.to_owned(),
            purpose: AppletManagedActorPurpose::ProvisionBot,
            basis: AppletManagedActorAuthoringBasis::ProvisionBot(Box::new(basis)),
            governance_station_id,
            issued_at,
            expires_at,
            proof: AppletManagedActorProof {
                verification_method: signer.verification_method_id().clone(),
                created_at: issued_at,
                audience_id: audience,
                signature: String::new(),
            },
        };
        request.proof.signature =
            arkret_canonical::base64url_encode(signer.sign_raw(&request.proof_binding_bytes()?)?);
        request.validate_bindings()?;
        Ok(request)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallPrepareResponseBody {
    pub plan: crate::AppletInstallPlan,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedActorAuthorRequestBody {
    pub authoring_request: AppletManagedActorAuthoringRequest,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedActorAuthorResponseBody {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub create_event: Event,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallRequestBody {
    pub applet_package: AppletPackage,
    pub authoring_request_basis: AppletInstallAuthoringRequestBasis,
    pub plan_digest: Hash,
}

impl AppletInstallRequestBody {
    pub fn applet_package(&self) -> &AppletPackage {
        &self.applet_package
    }

    /// The existing installation originals that record explicit MLS consent.
    /// This checks declarations only. Acceptance must independently verify the
    /// admin, original Event proofs, exact grants and current Realm Policy.
    pub fn e2ee_join_authorization_refs(&self) -> Result<Vec<EventId>> {
        let package = &self.applet_package;
        if package.e2ee_policy.mls_join_requested != Some(true) {
            return Ok(Vec::new());
        }
        let basis = &self.authoring_request_basis;
        basis.validate()?;
        if !package.e2ee_policy.enabled
            || !package
                .claimed_profiles
                .iter()
                .any(|profile| profile == arkret_wire::ProfileId::APPLET_E2EE_JOIN_V1)
            || !basis.approval_request.e2ee_join_allowed
            || basis.e2ee_policy.as_ref().and_then(|p| p.mls_join_allowed) != Some(true)
        {
            return Err(WireError::Protocol(
                "applet_e2ee_join_unauthorized: explicit installation MLS consent is absent"
                    .to_owned(),
            ));
        }
        let mut refs = vec![basis.registration_event.event_id.clone()];
        refs.extend(
            basis
                .capability_grant_events
                .iter()
                .map(|event| event.event_id.clone()),
        );
        if refs.iter().collect::<std::collections::BTreeSet<_>>().len() != refs.len() {
            return Err(WireError::Protocol(
                "applet_e2ee_join_unauthorized: installation originals are not unique".to_owned(),
            ));
        }
        Ok(refs)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletBotAuthoringRequestBasis {
    pub schema: String,
    pub purpose: AppletManagedActorPurpose,
    pub target_station_id: DidCoreId,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_preview_name"
    )]
    pub display_name: Option<String>,
    #[serde(rename = "registration_event_id")]
    pub registration_event_ref: EventId,
    pub authorization_ref: GrantId,
    pub registration_epoch_evidence: AppletRegistrationEpochEvidence,
    pub package_digest: Hash,
    pub effective_scope: ScopeRef,
    pub request_id: arkret_wire::RequestId,
}
impl AppletBotAuthoringRequestBasis {
    pub const SCHEMA: &'static str = arkret_wire::SchemaId::APPLET_BOT_AUTHORING_REQUEST_BASIS_V1;
    pub fn validate(&self) -> Result<()> {
        if let Some(name) = &self.display_name {
            arkret_wire::validate_single_line_display_text(name, 256)?;
        }
        if self.schema != Self::SCHEMA
            || self.purpose != AppletManagedActorPurpose::ProvisionBot
            || self.effective_scope.as_realm_scope().is_none()
        {
            return Err(WireError::Protocol("invalid Bot authoring basis".into()));
        }
        Ok(())
    }
}

fn deserialize_preview_name<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    let name = String::deserialize(d)?;
    arkret_wire::validate_single_line_display_text(&name, 256).map_err(serde::de::Error::custom)?;
    Ok(Some(name))
}

/// Stable RFC 9421 metadata for one accepted Realm actor Device.
/// Fresh nonces belong exclusively to the transport Signature-Input.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedDeviceMetadata {
    pub actor_id: ActorId,
    pub device_id: arkret_wire::DeviceId,
    pub authorization_event_id: EventId,
    pub applet_id: AppletId,
    pub effective_scope: ScopeRef,
}
impl AppletManagedDeviceMetadata {
    pub const HEADER: &'static str = "Arkret-Managed-Device";
    pub fn validate(&self) -> Result<()> {
        self.actor_id.validate()?;
        if self
            .actor_id
            .as_realm_actor_id()
            .is_none_or(|actor| self.effective_scope.realm_id() != Some(&actor.realm_id))
        {
            return Err(WireError::Protocol(
                "managed Device metadata requires an exact Realm actor and scope".into(),
            ));
        }

        if !matches!(self.effective_scope, ScopeRef::Realm { .. }) {
            return Err(WireError::Protocol(
                "managed Device needs business scope".into(),
            ));
        }
        Ok(())
    }
    pub fn to_header_value(&self) -> Result<String> {
        self.validate()?;
        Ok(arkret_canonical::base64url_encode(
            canonical::canonical_json_bytes(self)?,
        ))
    }
    pub fn from_header_value(value: &str) -> Result<Self> {
        let bytes = arkret_canonical::base64url_decode(value)?;
        let metadata: Self = serde_json::from_slice(&bytes)?;
        metadata.validate()?;
        if canonical::canonical_json_bytes(&metadata)? != bytes
            || metadata.to_header_value()? != value
        {
            return Err(WireError::Protocol(
                "managed Device metadata is not canonical".into(),
            ));
        }
        Ok(metadata)
    }
}

impl AppletInstallResponseBody {
    pub fn validate(&self) -> Result<()> {
        arkret_wire::validate_bounded_non_typed_identifier(&self.install_id, 256)
            .map_err(|error| WireError::Protocol(error.into()))
    }
}

use arkret_models_kernel::governance::grant_constraint::{
    GrantConstraint, GrantConstraintSubkind, IssuerAuthorityRef,
};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallCapabilityGrantIntent {
    pub actions: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub constraints: arkret_canonical::OptionalField<Vec<GrantConstraint>>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallIntent {
    #[serde(deserialize_with = "install_schema")]
    pub schema: String,
    pub target_station_id: DidCoreId,
    pub install_actor_id: ActorId,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub package_digest: Hash,
    pub effective_scope: ScopeRef,
    pub approval_request: AppletApprovalRequest,
    pub expected_registration_epoch: Hash,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub expected_commit_id: Option<StreamCommitId>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    pub authority_ref: EventId,
    pub capability_grants: Vec<InstallCapabilityGrantIntent>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub actor_policy: Option<AppletActorPolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub e2ee_policy: Option<E2eePolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub widget_policy: Option<AppletWidgetPolicy>,
}

fn invalid_install(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}

impl AppletInstallIntent {
    /// Check package, actor, scope and authority-independent grant restrictions.
    pub fn validate_for(&self, p: &AppletPackage) -> Result<()> {
        if self.schema != arkret_wire::SchemaId::APPLET_INSTALL_INTENT_V1
            || self.applet_id != p.applet_id
            || self.service_id != p.service_id
            || p.package_digest.as_ref() != Some(&self.package_digest)
            || self.package_digest != p.compute_package_digest()?
            || self.expected_registration_epoch != p.registration_epoch
            || !self
                .expected_registration_epoch
                .as_str()
                .starts_with("sha256:")
            || self.install_actor_id.as_account_id().map(|a| &a.station_id)
                != Some(&self.target_station_id)
            || !matches!(self.effective_scope, ScopeRef::Realm { .. })
            || !(1..=256).contains(&self.capability_grants.len())
            || self.approval_request.approve_actions.is_empty()
            || self
                .approval_request
                .approve_actions
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.approval_request.approve_actions.len()
            || self
                .approval_request
                .approve_actions
                .iter()
                .any(|a| a.is_empty() || !p.requested_scopes.contains(a))
        {
            return Err(invalid_install(
                "installation identity, scope, digest, epoch or approval differs",
            ));
        }
        self.normalized_grants()?;
        Ok(())
    }

    fn normalized_grants(&self) -> Result<Vec<crate::ScopeGrant>> {
        let realm = self.effective_scope.require_realm_id()?;
        let binding = GrantConstraint::applet_authority(
            self.applet_id.clone(),
            ActorId::service(self.service_id.clone()),
            self.expected_registration_epoch.clone(),
        );

        let mut scopes = BTreeMap::new();
        for item in &self.capability_grants {
            let mut actions = item.actions.clone();
            if !(1..=64).contains(&actions.len())
                || actions.iter().any(|a| {
                    a.is_empty()
                        || a.chars().count() > 128
                        || !self.approval_request.approve_actions.contains(a)
                })
            {
                return Err(invalid_install("unapproved or empty installation action"));
            }
            actions.sort();
            actions.dedup();
            let mut authority = binding.clone();
            let mut supplied = false;
            let mut constraints = BTreeMap::new();
            for c in &item.constraints {
                c.validate_identifiers()?;
                if c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority) {
                    if !supplied {
                        authority.ghost_external_namespace = c.ghost_external_namespace.clone();
                        authority.ghost_lookup_namespaces = c.ghost_lookup_namespaces.clone();
                        authority.allowed_channel_bindings = c.allowed_channel_bindings.clone();
                    }
                    if c != &authority {
                        return Err(invalid_install("conflicting applet authority constraint"));
                    }
                    supplied = true;
                } else {
                    constraints.insert(canonical::canonical_json_bytes(c)?, c.clone());
                }
            }
            if actions
                .iter()
                .any(|action| action == "ak.realm.ghost.create")
                && authority.ghost_external_namespace.is_none()
            {
                return Err(invalid_install(
                    "ghost creation requires an exact external namespace",
                ));
            }
            let resolve = arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE;
            if actions.iter().any(|action| action == resolve)
                != authority.ghost_lookup_namespaces.is_some()
                || (authority.ghost_lookup_namespaces.is_some() && actions.len() != 1)
            {
                return Err(invalid_install(
                    "ghost lookup requires a dedicated action and explicit lookup namespaces",
                ));
            }
            constraints.insert(canonical::canonical_json_bytes(&authority)?, authority);
            let scope = crate::ScopeGrant {
                actions,
                realm_ids: vec![realm.clone()],
                constraints: constraints.into_values().collect(),
            };
            if scopes
                .insert(canonical::canonical_json_bytes(&scope)?, scope)
                .is_some()
            {
                return Err(invalid_install("duplicate normalized installation grant"));
            }
        }
        Ok(scopes.into_values().collect())
    }

    /// Project each grant once. The Station resolves the exact authority source at its current cut.
    pub fn project_grants(
        &self,
        package: &AppletPackage,
        authority: IssuerAuthorityRef,
    ) -> Result<(Vec<crate::ScopeGrant>, Vec<crate::PlannedEvent>)> {
        self.validate_for(package)?;
        let realm = self.effective_scope.require_realm_id()?;
        let matches = match &authority {
            IssuerAuthorityRef::RealmRoot {
                realm_id,
                authority_event_ref,
                ..
            } => realm_id == realm && authority_event_ref == &self.authority_ref,
            IssuerAuthorityRef::Grant { grant_id } => {
                grant_id == &GrantId::from_event_id(&self.authority_ref)
            }
            _ => false,
        };
        if !matches {
            return Err(invalid_install(
                "authority does not match the requested source",
            ));
        }
        let scopes = self.normalized_grants()?;
        let mut events = BTreeMap::new();
        for scope in &scopes {
            if scope
                .actions
                .iter()
                .any(|a| a == arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE)
                && !matches!(authority, IssuerAuthorityRef::Grant { .. })
            {
                return Err(invalid_install(
                    "ghost lookup requires an explicit administrator grant",
                ));
            }
            let payload = serde_json::json!({"grant":{
                "schema":arkret_wire::SchemaId::CAPABILITY_V1,"realm_id":realm,"issuer_actor_id":self.install_actor_id,
                "subject":ActorId::service(self.service_id.clone()),"resources":[arkret_wire::WireResourceSelector::realm(realm.clone())],
                "actions":scope.actions,"constraints":scope.constraints,
                "issued_at":arkret_canonical::format_timestamp_canonical(self.issued_at),
                "issuer_authority_refs":[authority]
            }});
            let grant: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
                serde_json::from_value(payload.clone())?;
            grant.validate_identifiers()?;
            events.insert(
                canonical::canonical_json_bytes(&payload)?,
                crate::PlannedEvent {
                    event_kind: arkret_wire::EventKind::CapabilityGrant.as_str().into(),
                    payload: serde_json::from_value(payload)?,
                    semantic_refs: None,
                },
            );
        }
        Ok((scopes, events.into_values().collect()))
    }
}

impl AppletInstallIntent {
    pub fn planned_registration(&self, p: &AppletPackage) -> Result<crate::PlannedEvent> {
        self.validate_for(p)?;
        let package = serde_json::to_value(p)?;
        let mut payload =
            serde_json::json!({"expected_commit_id":self.expected_commit_id,"manifest":{}});
        for key in [
            "applet_id",
            "service_id",
            "controller_principal_id",
            "base_url",
            "claimed_profiles",
            "protocols",
            "namespaces",
            "events_subscribed",
            "signals_subscribed",
            "rate_limited",
            "requested_scopes",
            "registration_epoch",
            "webhook_signature_policy",
            "created_at",
            "proof",
        ] {
            payload[key] = package
                .get(key)
                .ok_or_else(|| invalid_install("incomplete package registration projection"))?
                .clone();
        }
        for key in [
            "claimed_profiles",
            "limits",
            "ghost_policy",
            "delegation_policy",
            "e2ee_policy",
            "widget",
        ] {
            if let Some(value) = package.get(key) {
                payload["manifest"][key] = value.clone();
            }
        }
        Ok(crate::PlannedEvent {
            event_kind: arkret_wire::EventKind::AppletRegistration.as_str().into(),
            payload: serde_json::from_value(payload)?,
            semantic_refs: None,
        })
    }
}

impl AppletInstallAuthoringRequestBasis {
    /// Recover only the unsigned inputs. Callers still verify signatures and resolve live
    /// authority.
    pub fn install_intent(&self) -> Result<AppletInstallIntent> {
        self.validate()?;
        let registration: crate::AppletRegistrationPayload =
            serde_json::from_value(serde_json::to_value(&self.registration_event.payload)?)?;
        let mut common = None;
        let mut capability_grants = Vec::new();
        for event in &self.capability_grant_events {
            let payload: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            payload.validate_identifiers()?;
            let g = payload.grant;
            let [source] = g.issuer_authority_refs.as_slice() else {
                return Err(invalid_install("one authority required per grant"));
            };
            let pair = (g.issued_at, source.clone());
            if common.as_ref().is_some_and(|prior| prior != &pair) {
                return Err(invalid_install(
                    "inconsistent installation authority or timestamp",
                ));
            }
            common = Some(pair);
            capability_grants.push(InstallCapabilityGrantIntent {
                actions: g.actions,
                constraints: g.constraints.into(),
            });
        }
        let (issued_at, source) =
            common.ok_or_else(|| invalid_install("installation grants required"))?;
        let authority_ref = match source {
            IssuerAuthorityRef::RealmRoot {
                authority_event_ref,
                ..
            } => authority_event_ref,
            IssuerAuthorityRef::Grant { grant_id } => {
                EventId::new(grant_id.as_str().replacen("ak:grant:", "ak:event:", 1))?
            }
            _ => return Err(invalid_install("unsupported installation authority")),
        };
        Ok(AppletInstallIntent {
            schema: arkret_wire::SchemaId::APPLET_INSTALL_INTENT_V1.to_owned(),
            target_station_id: self.target_station_id.clone(),
            install_actor_id: self.install_actor_id.clone(),
            applet_id: self.applet_id.clone(),
            service_id: self.service_id.clone(),
            package_digest: self.package_digest.clone(),
            effective_scope: self.effective_scope.clone(),
            approval_request: self.approval_request.clone(),
            expected_registration_epoch: registration.registration_epoch,
            expected_commit_id: registration.expected_commit_id,
            issued_at,
            authority_ref,
            capability_grants,
            actor_policy: self.actor_policy.clone(),
            e2ee_policy: self.e2ee_policy.clone(),
            widget_policy: self.widget_policy.clone(),
        })
    }
}
fn install_schema<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if value != arkret_wire::SchemaId::APPLET_INSTALL_INTENT_V1 {
        return Err(serde::de::Error::custom("invalid install intent schema"));
    }
    Ok(value)
}
