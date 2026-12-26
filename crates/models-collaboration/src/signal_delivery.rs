//! One authenticated transient delivery, including scoped product authority.
use arkret_models_kernel::governance::grant_constraint::CapabilityGrant;
use arkret_models_kernel::governance::operation_wire::Policy;
use arkret_wire::*;
use serde::{Deserialize, Serialize};

use crate::events_payloads::agent::AgentKeyScope;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SignalProductAuthority {
    Realm(Box<RealmSignalProductAuthority>),
    Sidecar(Box<SidecarSignalProductAuthority>),
}
impl SignalProductAuthority {
    pub fn validate_for_envelope(&self, envelope: &SignalEnvelope) -> Result<()> {
        match self {
            Self::Realm(product) => product.validate_for_envelope(envelope),
            Self::Sidecar(_) if envelope.sender_actor_id.as_realm_actor_id().is_some() => Err(
                WireError::Protocol("Realm sender requires Applet product authority".into()),
            ),
            Self::Sidecar(product) => product.validate_for_envelope(envelope),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarSignalProductKind {
    Sidecar,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SidecarSignalAction {
    #[serde(rename = "ak.message.stream.send")]
    MessageStreamSend,
    #[serde(rename = "ak.sidecar.write")]
    SidecarWrite,
    #[serde(rename = "ak.typing.broadcast")]
    TypingBroadcast,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SidecarSignalSender {
    Owner {
        active: bool,
        writable: bool,
    },
    Agent {
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        admission_generation: u64,
        effective: bool,
        reply_allowed: bool,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        #[serde(rename = "project_expires_at")]
        project_valid_until: arkret_canonical::Timestamp,
        key_scope: Vec<SidecarSignalAction>,
    },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarSignalProductAuthority {
    pub kind: SidecarSignalProductKind,
    pub authority_commit_id: StreamCommitId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub sent_at: arkret_canonical::Timestamp,
    pub current_scope_head: CommitStreamHead,
    pub historical_sender: SidecarSignalSender,
    pub current_sender: SidecarSignalSender,
    pub attached_context_refs: Vec<SidecarContextRef>,
}
impl SidecarSignalProductAuthority {
    pub fn validate_for_envelope(&self, envelope: &SignalEnvelope) -> Result<()> {
        if envelope.sender_actor_id.as_account_id().is_none()
            || !matches!(envelope.scope_ref, ScopeRef::Realm { .. })
            || self.sent_at != envelope.sent_at
            || self.authority_commit_id != envelope.authority_commit_id
            || self.current_scope_head.stream_ref
                != StreamRef::from_scope(&envelope.scope_ref, None)?
            || arkret_canonical::canonical_json_bytes(self)?.len()
                > RealmSignalProductAuthority::MAX_CANONICAL_BYTES
            || self
                .attached_context_refs
                .iter()
                .enumerate()
                .any(|(index, item)| self.attached_context_refs[..index].contains(item))
        {
            return Err(WireError::Protocol(
                "Sidecar Signal authority differs from its delivery".into(),
            ));
        }
        for sender in [&self.historical_sender, &self.current_sender] {
            match sender {
                SidecarSignalSender::Owner { .. }
                    if matches!(
                        envelope.sender_endpoint,
                        arkret_wire::EndpointId::Device { .. }
                    ) => {}
                SidecarSignalSender::Agent { key_scope, .. }
                    if matches!(
                        envelope.sender_endpoint,
                        arkret_wire::EndpointId::AgentRuntime { .. }
                    ) && key_scope.len() <= 3
                        && !key_scope
                            .iter()
                            .enumerate()
                            .any(|(index, item)| key_scope[..index].contains(item)) => {}
                _ => {
                    return Err(WireError::Protocol(
                        "Invalid Sidecar Signal sender authority".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Counterpart: `signal-stream-frame.schema.json#/$defs/product_authority`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSignalProductAuthority {
    pub current_realm_head: CommitStreamHead,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub grants: Vec<CapabilityGrant>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_grants: Option<Vec<CapabilityGrant>>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub historical_product_policies: Vec<Policy>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_product_policies: Option<Vec<Policy>>,
    pub owner_actions: Vec<String>,
    pub profile_actions: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub agent: Option<SignalAgentProductAuthority>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_matches_historical: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub applet: Option<SignalAppletProductAuthority>,
}

/// Counterpart: `signal-stream-frame.schema.json#/$defs/applet_product_authority`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalAppletProductAuthority {
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub registration_epoch: Hash,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub historical_management_policies: Vec<Policy>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_management_policies: Option<Vec<Policy>>,
}

impl SignalAppletProductAuthority {
    fn current_policies(&self, same: bool) -> Option<&[Policy]> {
        self.current_management_policies
            .as_deref()
            .or_else(|| same.then_some(self.historical_management_policies.as_slice()))
    }

    fn validate_cut(
        &self,
        realm: &RealmId,
        sender: &ActorId,
        grants: &[CapabilityGrant],
        policies: &[Policy],
    ) -> Result<()> {
        use arkret_models_kernel::governance::grant_constraint::{
            CapabilityGrantStatus, CapabilitySubject, GrantConstraintEffect, GrantConstraintKind,
            GrantConstraintSubkind, IssuerAuthorityRef,
        };
        let invalid = || WireError::Protocol("invalid Signal Applet management cut".into());
        if !(2..=64).contains(&grants.len())
            || policies.len() > 64
            || policies.iter().any(|policy| {
                policy.realm_id.as_ref() != Some(realm) || policy.policy_kind != PolicyKind::Applet
            })
            || !self.registration_epoch.as_str().starts_with("sha256:")
        {
            return Err(invalid());
        }
        let service = ActorId::service(self.service_id.clone());
        let mut parents = std::collections::BTreeSet::new();
        let mut referenced = std::collections::BTreeSet::new();
        let mut ids = std::collections::BTreeSet::new();
        for grant in grants {
            grant.validate_authority_shape()?;
            let CapabilitySubject::Actor(subject) = &grant.subject else {
                return Err(invalid());
            };
            let mut bindings = grant.constraints.iter().filter(|constraint| {
                constraint.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority)
            });
            let binding = bindings.next().ok_or_else(invalid)?;
            if grant.status != CapabilityGrantStatus::Active
                || grant.realm_id.as_ref() != Some(realm)
                || !ids.insert(&grant.id)
                || bindings.next().is_some()
                || binding.constraint_kind != GrantConstraintKind::AuthorityControl
                || binding.effect != GrantConstraintEffect::Allow
                || binding.applet_id.as_ref() != Some(&self.applet_id)
                || binding.registration_epoch.as_ref() != Some(&self.registration_epoch)
                || binding.executed_by.as_ref() != Some(subject)
            {
                return Err(invalid());
            }
            if subject == &service {
                parents.insert(&grant.id);
            } else if subject == sender && grant.issuer_id == service {
                for reference in &grant.issuer_authority_refs {
                    let IssuerAuthorityRef::Grant { grant_id } = reference else {
                        return Err(invalid());
                    };
                    referenced.insert(grant_id);
                }
            } else {
                return Err(invalid());
            }
        }
        if parents.is_empty() || parents != referenced {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Counterpart: `signal-stream-frame.schema.json#/$defs/agent_product_authority`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalAgentProductAuthority {
    pub controller_account_id: AccountId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub controller_grants: Vec<CapabilityGrant>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_controller_grants: Option<Vec<CapabilityGrant>>,
    pub historical_controller_owner_actions: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_controller_owner_actions: Option<Vec<String>>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub historical_management_policies: Vec<Policy>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_management_policies: Option<Vec<Policy>>,
    pub key_scope: AgentKeyScope,
}

pub struct CurrentSignalController<'a> {
    pub grants: &'a [CapabilityGrant],
    pub owner_actions: &'a [String],
    pub policies: &'a [Policy],
}

impl PartialEq for RealmSignalProductAuthority {
    fn eq(&self, other: &Self) -> bool {
        matches!((serde_json::to_value(self), serde_json::to_value(other)), (Ok(left), Ok(right)) if left == right)
    }
}

impl RealmSignalProductAuthority {
    pub const MAX_CANONICAL_BYTES: usize = 32 * 1024;
    pub fn current_controller(&self) -> Option<CurrentSignalController<'_>> {
        let agent = self.agent.as_ref()?;
        let same = self.current_matches_historical == Some(true);
        Some(CurrentSignalController {
            grants: agent
                .current_controller_grants
                .as_deref()
                .or_else(|| same.then_some(agent.controller_grants.as_slice()))?,
            owner_actions: agent
                .current_controller_owner_actions
                .as_deref()
                .or_else(|| same.then_some(agent.historical_controller_owner_actions.as_slice()))?,
            policies: agent
                .current_management_policies
                .as_deref()
                .or_else(|| same.then_some(agent.historical_management_policies.as_slice()))?,
        })
    }

    fn cuts_equal(&self) -> Result<bool> {
        fn same<T: Serialize>(a: &[T], b: &[T]) -> Result<bool> {
            Ok(arkret_canonical::canonical_json_bytes(&a)?
                == arkret_canonical::canonical_json_bytes(&b)?)
        }
        let missing = || WireError::Protocol("missing current Signal cut".into());
        if let Some(applet) = &self.applet
            && !same(
                &applet.historical_management_policies,
                applet
                    .current_policies(self.current_matches_historical == Some(true))
                    .ok_or_else(missing)?,
            )?
        {
            return Ok(false);
        }
        if !same(&self.grants, self.current_grants().ok_or_else(missing)?)?
            || !same(
                &self.historical_product_policies,
                self.current_product_policies().ok_or_else(missing)?,
            )?
        {
            return Ok(false);
        }
        if let Some(agent) = &self.agent {
            let current = self.current_controller().ok_or_else(missing)?;
            return Ok(same(&agent.controller_grants, current.grants)?
                && same(
                    &agent.historical_controller_owner_actions,
                    current.owner_actions,
                )?
                && same(&agent.historical_management_policies, current.policies)?);
        }
        Ok(true)
    }

    pub fn compact_current_if_equal(&mut self) -> Result<()> {
        if self.cuts_equal()? {
            self.current_matches_historical = Some(true);
            self.current_grants = None;
            self.current_product_policies = None;
            if let Some(applet) = self.applet.as_mut() {
                applet.current_management_policies = None;
            }
            if let Some(agent) = self.agent.as_mut() {
                agent.current_controller_grants = None;
                agent.current_controller_owner_actions = None;
                agent.current_management_policies = None;
            }
        }
        Ok(())
    }

    pub fn current_grants(&self) -> Option<&[CapabilityGrant]> {
        self.current_grants.as_deref().or_else(|| {
            (self.current_matches_historical == Some(true)).then_some(self.grants.as_slice())
        })
    }

    pub fn current_product_policies(&self) -> Option<&[Policy]> {
        self.current_product_policies.as_deref().or_else(|| {
            (self.current_matches_historical == Some(true))
                .then_some(self.historical_product_policies.as_slice())
        })
    }

    pub fn validate_for_envelope(&self, envelope: &SignalEnvelope) -> Result<()> {
        let realm_id = envelope.scope_ref.require_realm_id()?;
        let realm_stream = StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let current_grants = self
            .current_grants()
            .ok_or_else(|| WireError::Protocol("missing current product grants".into()))?;
        let current_policies = self
            .current_product_policies()
            .ok_or_else(|| WireError::Protocol("missing current product policies".into()))?;
        if self.current_matches_historical == Some(true) && !self.cuts_equal()? {
            return Err(WireError::Protocol(
                "contradictory current product authority".into(),
            ));
        }
        if self.current_realm_head.stream_ref != realm_stream
            || StreamRef::from_scope(&envelope.scope_ref, None)? != realm_stream
            || self.applet.is_some() != envelope.sender_actor_id.as_realm_actor_id().is_some()
            || (self.agent.is_some()
                != matches!(
                    envelope.sender_endpoint,
                    arkret_wire::EndpointId::AgentRuntime { .. }
                ))
            || arkret_canonical::canonical_json_bytes(self)?.len() > Self::MAX_CANONICAL_BYTES
        {
            return Err(WireError::Protocol(
                "Signal product authority differs from its delivery".into(),
            ));
        }
        for (actions, allowed) in [
            (
                &self.owner_actions,
                &[CapabilityActionId::MESSAGE_CREATE][..],
            ),
            (
                &self.profile_actions,
                &[
                    CapabilityActionId::MESSAGE_CREATE,
                    CapabilityActionId::MESSAGE_STREAM_SEND,
                    CapabilityActionId::TYPING_BROADCAST,
                ][..],
            ),
        ] {
            if actions.len() > allowed.len()
                || actions
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != actions.len()
                || actions.iter().any(|a| !allowed.contains(&a.as_str()))
            {
                return Err(WireError::Protocol(
                    "Signal product authority names an unrelated action".into(),
                ));
            }
        }
        fn validate_grants(
            grants: &[CapabilityGrant],
            realm: &RealmId,
            actor: &ActorId,
        ) -> Result<()> {
            let mut seen = std::collections::BTreeSet::new();
            if grants.len() > 64 || grants.iter().any(|grant|
                grant.status != arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus::Active
                || grant.realm_id.as_ref() != Some(realm)
                || !matches!(&grant.subject, arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(subject) if subject == actor)
                || !seen.insert(grant.id.clone())) {
                return Err(WireError::Protocol("Signal product grants differ from the verified actor".into()));
            }
            Ok(())
        }
        if let Some(applet) = &self.applet {
            if self.agent.is_some()
                || !self.owner_actions.is_empty()
                || !self.profile_actions.is_empty()
            {
                return Err(WireError::Protocol(
                    "unexpected Signal Applet fallback".into(),
                ));
            }
            applet.validate_cut(
                realm_id,
                &envelope.sender_actor_id,
                &self.grants,
                &applet.historical_management_policies,
            )?;
            let current = applet
                .current_policies(self.current_matches_historical == Some(true))
                .ok_or_else(|| {
                    WireError::Protocol("missing current Signal Applet policies".into())
                })?;
            applet.validate_cut(realm_id, &envelope.sender_actor_id, current_grants, current)?;
        } else {
            validate_grants(&self.grants, realm_id, &envelope.sender_actor_id)?;
            validate_grants(current_grants, realm_id, &envelope.sender_actor_id)?;
        }
        for policies in [
            self.historical_product_policies.as_slice(),
            current_policies,
        ] {
            if policies.len() > 64
                || policies.iter().any(|policy| {
                    policy.realm_id.as_ref() != Some(realm_id)
                        || !matches!(
                            policy.policy_kind,
                            PolicyKind::Access | PolicyKind::Moderation
                        )
                        || policy.validate().is_err()
                })
            {
                return Err(WireError::Protocol(
                    "Signal product policies differ from their scope".into(),
                ));
            }
        }
        if let Some(agent) = &self.agent {
            let current = self.current_controller().ok_or_else(|| {
                WireError::Protocol("missing current controller authority".into())
            })?;
            let controller = ActorId::account(agent.controller_account_id.clone());
            if controller == envelope.sender_actor_id
                || agent.historical_controller_owner_actions.len() > 1
                || current.owner_actions.len() > 1
                || agent.key_scope.actions.is_empty()
                || agent.key_scope.resources.is_empty()
                || agent
                    .historical_controller_owner_actions
                    .iter()
                    .chain(current.owner_actions)
                    .any(|a| !matches!(a.as_str(), CapabilityActionId::MESSAGE_CREATE))
            {
                return Err(WireError::Protocol(
                    "Signal Agent controller authority differs".into(),
                ));
            }
            validate_grants(&agent.controller_grants, realm_id, &controller)?;
            validate_grants(current.grants, realm_id, &controller)?;
            for policies in [
                agent.historical_management_policies.as_slice(),
                current.policies,
            ] {
                if policies.len() > 64
                    || policies.iter().any(|p| {
                        p.realm_id.as_ref() != Some(realm_id) || p.policy_kind != PolicyKind::Agent
                    })
                {
                    return Err(WireError::Protocol(
                        "Signal Agent management material differs".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn station_key_error(code: ErrorCode, message: &str) -> WireError {
    WireError::ProtocolCode {
        code,
        message: message.into(),
    }
}

/// Counterpart: `signal-stream-frame.schema.json#/$defs/delivery_authority`.
/// Authenticated Signal delivery may carry product authority or the registered
/// call invitation view; the recipient and envelope checks bind the selected material.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalDeliveryAuthority {
    pub key: StationSigningKey,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub product_authority: Option<Box<SignalProductAuthority>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub call_invitation: Option<Box<crate::call_invitation::CallInvitationEnvelope>>,
}

impl SignalDeliveryAuthority {
    pub fn validate_for_recipient(
        &self,
        envelope: &SignalEnvelope,
        recipient: &AccountId,
    ) -> Result<()> {
        recipient.validate()?;
        self.validate_for_envelope(envelope)?;
        if self
            .call_invitation
            .as_ref()
            .is_some_and(|invitation| &invitation.holder_account_id != recipient)
        {
            return Err(station_key_error(
                ErrorCode::SchemaViolation,
                "call invitation holder differs from the authenticated Signal recipient",
            ));
        }
        Ok(())
    }

    pub fn validate_for_envelope(&self, envelope: &SignalEnvelope) -> Result<()> {
        self.key.validate()?;
        if self.key.actor != envelope.sender_actor_id
            || self.key.verification_method != envelope.proof.verification_method
        {
            return Err(station_key_error(
                ErrorCode::SchemaViolation,
                "Signal delivery authority does not bind the exact sender",
            ));
        }
        if let Some(invitation) = &self.call_invitation {
            invitation.validate_for_envelope(envelope)?;
        }
        if let Some(authority) = &self.product_authority {
            authority.validate_for_envelope(envelope)?;
        }
        Ok(())
    }
}

/// Counterpart: `signal-stream-frame.schema.json`.
/// Closed frame union for `ak.self.signal.stream.subscribe.v1`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
// Tagged wire union; boxing a variant changes the public constructor shape
// without changing the JSON.
#[allow(clippy::large_enum_variant)]
pub enum SignalStreamFrame {
    Signal {
        envelope: SignalEnvelope,
        delivery_authority: SignalDeliveryAuthority,
    },
    CallMediaLease {
        scope_ref: ScopeRef,
        call_id: CallId,
        roster_join_commit_id: StreamCommitId,
        actor_id: ActorId,
        endpoint: EndpointId,
        #[serde(rename = "authorization_event_id")]
        authorization_event_ref: EventId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        call_key_access_revision: u64,
        granted_media: crate::call_invitation::CallInvitationMedia,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        issued_at: arkret_canonical::Timestamp,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        #[serde(rename = "authority_expires_at")]
        authority_valid_until: arkret_canonical::Timestamp,
    },
    Heartbeat,
    Drain {
        #[serde(skip_serializing_if = "Option::is_none")]
        reconnect_after_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Unauthorized {
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl SignalStreamFrame {
    pub fn signal(envelope: SignalEnvelope, delivery_authority: SignalDeliveryAuthority) -> Self {
        Self::Signal {
            envelope,
            delivery_authority,
        }
    }

    pub const HEARTBEAT: Self = Self::Heartbeat;

    /// Validate at the online delivery cut. Historical decoding only checks shape.
    pub fn validate_at(&self, now: arkret_canonical::Timestamp) -> Result<()> {
        self.validate()?;
        let fresh = match self {
            Self::Signal { envelope, .. } => envelope.is_fresh_at(now),
            Self::CallMediaLease {
                issued_at,
                authority_valid_until,
                ..
            } => ProtocolTimeToleranceScenario::CallMediaLease.accepts_window(
                *issued_at,
                *authority_valid_until,
                now,
            ),
            _ => true,
        };
        if !fresh {
            return Err(WireError::Protocol(
                "signal delivery is outside its online window".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Signal {
                envelope,
                delivery_authority,
            } => {
                envelope.validate_structural()?;
                delivery_authority.validate_for_envelope(envelope)
            }
            Self::CallMediaLease {
                scope_ref,
                actor_id,
                issued_at,
                authority_valid_until,
                ..
            } => {
                scope_ref.validate_chat()?;
                actor_id.validate()?;
                if !ProtocolTimeToleranceScenario::CallMediaLease
                    .accepts_lifetime(*issued_at, *authority_valid_until)
                {
                    return Err(WireError::Protocol(
                        "invalid Call media lease window".into(),
                    ));
                }
                Ok(())
            }
            Self::Heartbeat => Ok(()),
            Self::Drain {
                reconnect_after_ms,
                reason,
            } => {
                if reconnect_after_ms
                    .is_some_and(|value| value > MAX_SIGNAL_STREAM_RECONNECT_AFTER_MS)
                {
                    return Err(WireError::Protocol(format!(
                        "Signal drain reconnect_after_ms exceeds \
                         {MAX_SIGNAL_STREAM_RECONNECT_AFTER_MS}"
                    )));
                }
                validate_signal_stream_reason(reason.as_deref())
            }
            Self::Unauthorized { reason } => validate_signal_stream_reason(reason.as_deref()),
        }
    }
}

fn validate_signal_stream_reason(reason: Option<&str>) -> Result<()> {
    if reason.is_some_and(|value| value.chars().count() > MAX_SIGNAL_STREAM_REASON_CHARS) {
        return Err(WireError::Protocol(format!(
            "Signal stream reason exceeds {MAX_SIGNAL_STREAM_REASON_CHARS} characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use arkret_canonical::Timestamp;
    use jiff::SignedDuration;

    use super::*;
    fn realm() -> RealmId {
        RealmId::new("ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI").unwrap()
    }

    fn sent_at() -> Timestamp {
        Timestamp::from_utc_calendar(2026, 7, 28, 12, 0, 0).unwrap()
    }

    fn actor() -> ActorId {
        ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ))
    }

    fn actor_did() -> Did {
        Did::new("did:webvh:z6mkfixture:alice.example").unwrap()
    }

    fn device() -> DeviceId {
        DeviceId::new("ak:device:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap()
    }

    fn envelope(signal_class: SignalClass, ttl_seconds: i64) -> SignalEnvelope {
        test_support::structural_signal_envelope_at(
            ScopeRef::Realm { realm_id: realm() },
            actor(),
            device(),
            DidUrl::new(format!("{}#{}", actor_did(), device())).unwrap(),
            StreamCommitId::from_digest([0xaa; 32]),
            signal_class,
            sent_at(),
            sent_at() + SignedDuration::from_secs(ttl_seconds),
        )
    }

    #[test]
    fn product_material_is_bound_closed_and_bounded() {
        let envelope = envelope(SignalClass::Session, 30);
        let head = CommitStreamHead {
            stream_ref: StreamRef::Realm { realm_id: realm() },
            commit_id: envelope.authority_commit_id.clone(),
            stream_position: 7,
        };
        let product = RealmSignalProductAuthority {
            current_realm_head: head,
            current_matches_historical: None,
            grants: vec![],
            current_grants: Some(vec![]),
            historical_product_policies: vec![],
            current_product_policies: Some(vec![]),
            owner_actions: vec![],
            profile_actions: vec![],
            agent: None,
            applet: None,
        };
        product.validate_for_envelope(&envelope).unwrap();
        let mut injected = serde_json::to_value(&product).unwrap();
        injected["applet"] = serde_json::json!({
            "applet_id": "ak:applet:01904100-0000-7000-8000-cccccccccccc",
            "service_id": "ak:did_core:web:bot.example",
            "registration_epoch": format!("sha256:{}", "1".repeat(64)),
            "historical_management_policies": [],
            "current_management_policies": []
        });
        let cross_role: RealmSignalProductAuthority =
            serde_json::from_value(injected.clone()).unwrap();
        assert!(cross_role.validate_for_envelope(&envelope).is_err());
        injected["applet"]["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<RealmSignalProductAuthority>(injected).is_err());
        let mut absent = serde_json::to_value(&product).unwrap();
        absent["applet"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<RealmSignalProductAuthority>(absent).is_err());
        let mut compact = product.clone();
        compact.current_product_policies = None;
        compact.current_grants = None;
        assert!(compact.validate_for_envelope(&envelope).is_err());
        compact.current_matches_historical = Some(true);
        compact.validate_for_envelope(&envelope).unwrap();
        let mut missing = serde_json::to_value(&compact).unwrap();
        missing
            .as_object_mut()
            .unwrap()
            .remove("historical_product_policies");
        assert!(serde_json::from_value::<RealmSignalProductAuthority>(missing).is_err());
        let mut typing_profile = product.clone();
        typing_profile.profile_actions = vec![
            CapabilityActionId::MESSAGE_CREATE.into(),
            CapabilityActionId::TYPING_BROADCAST.into(),
        ];
        typing_profile.validate_for_envelope(&envelope).unwrap();
        typing_profile.owner_actions = vec![CapabilityActionId::TYPING_BROADCAST.into()];
        assert!(typing_profile.validate_for_envelope(&envelope).is_err());
        let mut wrong_role = product.clone();
        wrong_role.owner_actions = vec![CapabilityActionId::MESSAGE_STREAM_SEND.into()];
        assert!(wrong_role.validate_for_envelope(&envelope).is_err());
        for field in [
            "parent_realm_authority_commit_id",
            "agent",
            "authority_commit_id",
            "current_scope_head",
            "sent_at",
            "current_matches_historical",
            "current_grants",
            "current_product_policies",
        ] {
            let mut value = serde_json::to_value(&product).unwrap();
            value[field] = serde_json::Value::Null;
            assert!(serde_json::from_value::<RealmSignalProductAuthority>(value).is_err());
        }
        let mut value = serde_json::to_value(&product).unwrap();
        value["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<RealmSignalProductAuthority>(value).is_err());
        let mut oversized = product;
        oversized.owner_actions =
            vec!["x".repeat(RealmSignalProductAuthority::MAX_CANONICAL_BYTES)];
        assert!(oversized.validate_for_envelope(&envelope).is_err());
    }

    #[test]
    fn stream_frames_are_closed_and_bounded() {
        let envelope = envelope(SignalClass::Session, 30);
        let authority = SignalDeliveryAuthority {
            call_invitation: None,
            product_authority: None,
            key: StationSigningKey {
                actor: envelope.sender_actor_id.clone(),
                verification_method: envelope.proof.verification_method.clone(),
                public_key_base64url: Base64UrlString::new("A".repeat(43)).unwrap(),
                authorization_ref: EventId::from_digest(canonical::DigestSuite::Sha256, [0x42; 32]),
            },
        };
        let mut unsupported = serde_json::to_value(&authority).unwrap();
        unsupported["unregistered_invitation"] = serde_json::json!({});
        let error = serde_json::from_value::<SignalDeliveryAuthority>(unsupported).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unknown field `unregistered_invitation`")
        );
        let mut malformed = serde_json::to_value(&authority).unwrap();
        malformed["call_invitation"] = serde_json::json!({});
        assert!(serde_json::from_value::<SignalDeliveryAuthority>(malformed).is_err());
        let signal = SignalStreamFrame::signal(envelope, authority);
        signal.validate().unwrap();
        use crate::sync_frames::websocket::{WebSocketDataPayload, WebSocketServerFrame};
        let websocket = WebSocketServerFrame::Data {
            channel_key: "signals".into(),
            payload: WebSocketDataPayload::Signal(Box::new(signal.clone())),
        };
        let encoded = serde_json::to_value(&websocket).unwrap();
        assert_eq!(
            encoded["payload"],
            serde_json::to_value(&signal).unwrap()["envelope"]
        );
        assert_eq!(
            encoded["delivery_authority"],
            serde_json::to_value(&signal).unwrap()["delivery_authority"]
        );
        let decoded: WebSocketServerFrame = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), encoded);
        let old = serde_json::json!({"kind":"data","channel_key":"signals","payload":&signal});
        assert!(serde_json::from_value::<WebSocketServerFrame>(old).is_err());
        assert_eq!(
            serde_json::to_value(signal).unwrap()["kind"],
            serde_json::json!("signal")
        );
        assert_eq!(
            serde_json::to_value(SignalStreamFrame::HEARTBEAT).unwrap(),
            serde_json::json!({"kind": "heartbeat"})
        );
        assert!(
            SignalStreamFrame::Drain {
                reconnect_after_ms: Some(MAX_SIGNAL_STREAM_RECONNECT_AFTER_MS + 1),
                reason: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            SignalStreamFrame::Unauthorized {
                reason: Some("x".repeat(MAX_SIGNAL_STREAM_REASON_CHARS + 1)),
            }
            .validate()
            .is_err()
        );
    }
}
