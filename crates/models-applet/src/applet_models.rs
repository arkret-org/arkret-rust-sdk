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
    ActorId, AppletId, BlobRef, CommittedEventRef, Did, DidCoreId, DidUrl, Event,
    EventAdmissionSubmission, EventId, GrantId, Hash, PayloadSigner, RealmId, ReasonCode, Result,
    ScopeRef, SignalEnvelope, SignerEvidenceRef, StreamCommitId, WireError, canonical,
};
pub use arkret_wire::{AppletFenceRef, AppletFenceScope, AppletRevokeMode};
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
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
    },
    Partial {
        committed_event_refs: Vec<CommittedEventRef>,
        #[serde(deserialize_with = "nonempty_applet_items")]
        rejections: Vec<AppletEventRejection>,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
    },
    Rejected {
        #[serde(deserialize_with = "nonempty_applet_items")]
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
            Self::Accepted { .. } => &[],
            Self::Partial { rejections, .. } | Self::Rejected { rejections, .. } => rejections,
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

pub const MAX_APPLET_INBOUND_SIGNALS: usize = 64;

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
        deserialize_with = "deserialize_applet_inbound_signals"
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

fn validate_inbound_signal_envelope_shape(signal: &SignalEnvelope) -> Result<()> {
    if !matches!(
        (
            &signal.scope_ref,
            &signal.sender_actor_id,
            &signal.sender_endpoint
        ),
        (
            ScopeRef::Realm { realm_id },
            ActorId::Realm { realm_actor_id },
            arkret_wire::EndpointId::Device { .. }
        ) if realm_id == &realm_actor_id.realm_id
    ) {
        return Err(WireError::Protocol(
            "Applet Signal requires a device of the owning Realm actor".into(),
        ));
    }
    Ok(())
}

fn deserialize_applet_inbound_signals<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<SignalEnvelope>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = nonempty_applet_items::<D, SignalEnvelope>(deserializer)?;
    if items.len() > MAX_APPLET_INBOUND_SIGNALS {
        return Err(serde::de::Error::custom(
            "Applet inbound signals array exceeds 64 items",
        ));
    }
    for signal in &items {
        validate_inbound_signal_envelope_shape(signal).map_err(serde::de::Error::custom)?;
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
        if self.signals.len() > MAX_APPLET_INBOUND_SIGNALS {
            return Err(WireError::Protocol(
                "Applet inbound signals array exceeds 64 items".into(),
            ));
        }
        let realm = self.owning_realm()?;
        // The Service signs the delivery, never a user's Signal. Only the
        // installation's Realm device can supply an independent producer proof.
        for signal in &self.signals {
            validate_inbound_signal_envelope_shape(signal)?;
            if signal.scope_ref.realm_id() != Some(realm) {
                return Err(WireError::Protocol(
                    "Applet Signal requires a device of the owning Realm actor".into(),
                ));
            }
        }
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletInstallEffectiveStatus {
    Installed,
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

#[cfg(test)]
mod actor_view_tests;

use arkret_models_kernel::governance::grant_constraint::{
    GrantConstraint, GrantConstraintSubkind, IssuerAuthorityRef,
};

mod installation;
pub use installation::*;
mod realm_view;
pub use realm_view::*;
mod install_intent;
pub use install_intent::*;
