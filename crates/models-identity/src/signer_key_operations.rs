//! Authenticated self-query for current or exact committed historical signing
//! keys. Results are query-local projections, not portable authority evidence.

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, ActorId, Base64UrlString, CommittedEventRef, CurrentRevision, DeviceId, DidUrl,
    ErrorCode, EventId, RealmId, RequestId, Result, StreamCommitId, StreamRef,
};
use serde::{Deserialize, Serialize};

use crate::agent_signer_state::{
    SELF_SIGNER_OUTCOME_MAX_BYTES, SELF_SIGNER_REQUEST_MAX_BYTES, SELF_SIGNER_RESULT_MAX_BYTES,
    StationSigningKey, self_signer_error, validate_ed25519_public_key, validate_self_signer_bytes,
};

fn validate_query_recipient(
    account: Option<&AccountId>,
    actor: Option<&ActorId>,
    stream: &StreamRef,
) -> Result<()> {
    match (account, actor) {
        (Some(account), None) => account.validate(),
        (None, Some(actor))
            if actor
                .as_realm_actor_id()
                .is_some_and(|id| Some(&id.realm_id) == stream.realm_id()) =>
        {
            actor.validate()
        }
        _ => Err(self_signer_error(
            ErrorCode::SchemaViolation,
            "signer recipient must select exactly one Account or same-Realm actor",
        )),
    }
}

pub const MAX_SIGNER_KEY_QUERIES: usize = 64;

/// Closed three-coordinate target of a historical Event within the enclosing
/// query request/response `stream_ref`.
///
/// Counterpart: `signer-key-operations.schema.json#/$defs/historical_target_ref`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct HistoricalTargetRef {
    pub event_id: EventId,
    pub commit_id: StreamCommitId,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub stream_position: u64,
}

impl HistoricalTargetRef {
    /// Check the independently selected batch before removing the stream.
    pub fn for_stream(reference: &CommittedEventRef, stream: &StreamRef) -> Result<Self> {
        if &reference.stream_ref != stream {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "historical signer Event belongs to another stream",
            ));
        }
        Ok(Self::from_committed_ref(reference))
    }

    #[must_use]
    pub fn from_committed_ref(reference: &CommittedEventRef) -> Self {
        Self {
            event_id: reference.event_id.clone(),
            commit_id: reference.commit_id.clone(),
            stream_position: reference.stream_position,
        }
    }

    #[must_use]
    pub fn with_stream(&self, stream_ref: StreamRef) -> CommittedEventRef {
        CommittedEventRef {
            event_id: self.event_id.clone(),
            commit_id: self.commit_id.clone(),
            stream_ref,
            stream_position: self.stream_position,
        }
    }
}

/// One exact signer a query names.
///
/// The two nested enums are the complete closed cross product of the two query
/// axes. The outer `verification_mode` tag selects current admission versus one
/// exact accepted historical Event; the flattened inner `sender_kind` tag
/// selects a device-bound account sender versus an Agent sender. Encoding both
/// axes separately is part of the canonical wire contract.
///
/// A historical selector addresses its Event by [`HistoricalTargetRef`], whose
/// complete `stream_ref` is derived from the enclosing request/response
/// `stream_ref`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verification_mode", rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum SignerKeyQuerySelector {
    #[serde(rename = "current")]
    CurrentRealmDevice {
        sender_kind: RealmDeviceSignerKind,
        actor_id: ActorId,
        device_id: DeviceId,
        verification_method: DidUrl,
    },
    #[serde(rename = "historical")]
    HistoricalRealmDevice {
        sender_kind: RealmDeviceSignerKind,
        actor_id: ActorId,
        device_id: DeviceId,
        verification_method: DidUrl,
        committed_event_ref: HistoricalTargetRef,
    },
    CurrentAdmission {
        #[serde(flatten)]
        sender: CurrentSignerKeyQuerySender,
    },
    HistoricalEvent {
        #[serde(flatten)]
        sender: HistoricalSignerKeyQuerySender,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum RealmDeviceSignerKind {
    #[serde(rename = "realm_device")]
    RealmDevice,
}

/// Sender-specific fields for a current-admission query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "sender_kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum CurrentSignerKeyQuerySender {
    AccountDevice {
        actor: ActorId,
        device_id: DeviceId,
        verification_method: DidUrl,
    },
    Agent {
        actor: ActorId,
        verification_method: DidUrl,
    },
}

/// Sender-specific fields for an exact historical-Event query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "sender_kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum HistoricalSignerKeyQuerySender {
    AccountDevice {
        actor: ActorId,
        device_id: DeviceId,
        verification_method: DidUrl,
        committed_event_ref: HistoricalTargetRef,
    },
    Agent {
        actor: ActorId,
        verification_method: DidUrl,
        committed_event_ref: HistoricalTargetRef,
    },
    Service {
        actor: ActorId,
        verification_method: DidUrl,
        committed_event_ref: HistoricalTargetRef,
    },
}

impl SignerKeyQuerySelector {
    pub fn actor(&self) -> &ActorId {
        match self {
            Self::CurrentRealmDevice { actor_id, .. }
            | Self::HistoricalRealmDevice { actor_id, .. } => actor_id,
            Self::CurrentAdmission { sender } => sender.actor(),
            Self::HistoricalEvent { sender } => sender.actor(),
        }
    }

    pub fn verification_method(&self) -> &DidUrl {
        match self {
            Self::CurrentRealmDevice {
                verification_method,
                ..
            }
            | Self::HistoricalRealmDevice {
                verification_method,
                ..
            } => verification_method,
            Self::CurrentAdmission { sender } => sender.verification_method(),
            Self::HistoricalEvent { sender } => sender.verification_method(),
        }
    }

    /// The device this selector is bound to, or `None` for an Agent selector.
    pub fn device_id(&self) -> Option<&DeviceId> {
        match self {
            Self::CurrentRealmDevice { device_id, .. }
            | Self::HistoricalRealmDevice { device_id, .. } => Some(device_id),
            Self::CurrentAdmission { sender } => sender.device_id(),
            Self::HistoricalEvent { sender } => sender.device_id(),
        }
    }

    /// The exact accepted Event target a historical selector names within the
    /// enclosing request/response `stream_ref`.
    pub fn committed_event_ref(&self) -> Option<&HistoricalTargetRef> {
        match self {
            Self::CurrentRealmDevice { .. } => None,
            Self::HistoricalRealmDevice {
                committed_event_ref,
                ..
            } => Some(committed_event_ref),
            Self::CurrentAdmission { .. } => None,
            Self::HistoricalEvent { sender } => Some(sender.committed_event_ref()),
        }
    }

    pub const fn is_historical(&self) -> bool {
        matches!(
            self,
            Self::HistoricalEvent { .. } | Self::HistoricalRealmDevice { .. }
        )
    }

    pub fn validate(&self, realm_id: &RealmId) -> Result<()> {
        self.validate_for_stream(&StreamRef::Realm {
            realm_id: realm_id.clone(),
        })
    }

    pub fn validate_for_stream(&self, stream: &StreamRef) -> Result<()> {
        let service = matches!(
            self,
            Self::HistoricalEvent {
                sender: HistoricalSignerKeyQuerySender::Service { .. }
            }
        );
        let realm = matches!(
            self,
            Self::CurrentRealmDevice { .. } | Self::HistoricalRealmDevice { .. }
        );
        if service != matches!(self.actor(), ActorId::Service { .. })
            || realm != self.actor().as_realm_actor_id().is_some()
            || realm
                && self
                    .actor()
                    .as_realm_actor_id()
                    .is_none_or(|actor| Some(&actor.realm_id) != stream.realm_id())
            || (!service && !realm && self.actor().as_account_id().is_none())
        {
            return Err(self_signer_error(
                ErrorCode::SchemaViolation,
                "signer selector actor differs from its sender kind",
            ));
        }
        self.actor().validate()?;
        Ok(())
    }
}

impl CurrentSignerKeyQuerySender {
    fn actor(&self) -> &ActorId {
        match self {
            Self::AccountDevice { actor, .. } | Self::Agent { actor, .. } => actor,
        }
    }

    fn verification_method(&self) -> &DidUrl {
        match self {
            Self::AccountDevice {
                verification_method,
                ..
            }
            | Self::Agent {
                verification_method,
                ..
            } => verification_method,
        }
    }

    fn device_id(&self) -> Option<&DeviceId> {
        match self {
            Self::AccountDevice { device_id, .. } => Some(device_id),
            Self::Agent { .. } => None,
        }
    }
}

impl HistoricalSignerKeyQuerySender {
    fn actor(&self) -> &ActorId {
        match self {
            Self::AccountDevice { actor, .. }
            | Self::Agent { actor, .. }
            | Self::Service { actor, .. } => actor,
        }
    }

    fn verification_method(&self) -> &DidUrl {
        match self {
            Self::AccountDevice {
                verification_method,
                ..
            }
            | Self::Service {
                verification_method,
                ..
            }
            | Self::Agent {
                verification_method,
                ..
            } => verification_method,
        }
    }

    fn device_id(&self) -> Option<&DeviceId> {
        match self {
            Self::AccountDevice { device_id, .. } => Some(device_id),
            Self::Agent { .. } | Self::Service { .. } => None,
        }
    }

    fn committed_event_ref(&self) -> &HistoricalTargetRef {
        match self {
            Self::AccountDevice {
                committed_event_ref,
                ..
            }
            | Self::Service {
                committed_event_ref,
                ..
            }
            | Self::Agent {
                committed_event_ref,
                ..
            } => committed_event_ref,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SignerKeysQueryRequestBody {
    pub request_id: RequestId,
    pub stream_ref: StreamRef,
    /// Supplied by the authenticated invocation, never on the wire.
    #[serde(skip)]
    pub recipient_account_id: Option<AccountId>,
    pub queries: Vec<SignerKeyQuerySelector>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "known_bundle_ids"
    )]
    pub known_endpoint_bundle_ids: Vec<arkret_wire::EndpointAuthBundleId>,
    /// Supplied by the authenticated invocation, never on the wire.
    #[serde(skip)]
    pub recipient_actor_id: Option<ActorId>,
}

fn known_bundle_ids<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<arkret_wire::EndpointAuthBundleId>, D::Error> {
    let ids = Vec::<arkret_wire::EndpointAuthBundleId>::deserialize(d)?;
    if ids.is_empty() || ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err(serde::de::Error::custom(
            "cached endpoint bundle IDs must be nonempty and unique",
        ));
    }
    Ok(ids)
}

impl SignerKeysQueryRequestBody {
    pub fn validate(&self) -> Result<()> {
        validate_self_signer_bytes(self, SELF_SIGNER_REQUEST_MAX_BYTES, true)?;
        validate_query_recipient(
            self.recipient_account_id.as_ref(),
            self.recipient_actor_id.as_ref(),
            &self.stream_ref,
        )?;
        if self
            .known_endpoint_bundle_ids
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != self.known_endpoint_bundle_ids.len()
        {
            return Err(self_signer_error(
                ErrorCode::SchemaViolation,
                "duplicate known endpoint bundle ID",
            ));
        }
        if self.queries.is_empty() || self.queries.len() > MAX_SIGNER_KEY_QUERIES {
            return Err(self_signer_error(
                ErrorCode::SchemaViolation,
                "signer-key query requires 1..=64 selectors",
            ));
        }
        let mut seen = BTreeSet::new();
        for selector in &self.queries {
            selector.validate_for_stream(&self.stream_ref)?;
            if !seen.insert(arkret_canonical::canonical_json_bytes(selector)?) {
                return Err(self_signer_error(
                    ErrorCode::SchemaViolation,
                    "duplicate signer-key selector",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ResolvedSignerKey {
    pub public_key_base64url: Base64UrlString,
    pub authorization_ref: CommittedEventRef,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub revision_anchor: CurrentRevision,
    /// Governance generation verified by `revision.commit_id`.
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
}

impl ResolvedSignerKey {
    pub fn validate(&self) -> Result<()> {
        validate_ed25519_public_key(self.public_key_base64url.as_str())?;
        if self.authorization_ref.commit_id == self.revision_anchor.commit_id
            && self.authorization_ref.stream_position != self.revision_anchor.stream_position
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "resolved signing key authorization and its revision name one commit at two stream positions",
            ));
        }
        if self.authorization_ref.stream_position > self.revision_anchor.stream_position {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "resolved signing key is not covered by its authority-stream revision",
            ));
        }
        Ok(())
    }

    /// Check the key and selector as two independent committed coordinates.
    ///
    /// A historical selector names the Event whose producer signature is being
    /// checked. `authorization_ref` independently names the accepted Event that
    /// made this key valid there. They may be equal, but equality is neither
    /// required nor sufficient: each reference is validated for its own role.
    pub fn validate_for_selector(
        &self,
        selector: &SignerKeyQuerySelector,
        realm_id: &RealmId,
    ) -> Result<()> {
        self.validate_for_stream_selector(
            selector,
            &StreamRef::Realm {
                realm_id: realm_id.clone(),
            },
        )
    }

    pub fn validate_for_stream_selector(
        &self,
        selector: &SignerKeyQuerySelector,
        stream: &StreamRef,
    ) -> Result<()> {
        selector.validate_for_stream(stream)?;
        self.validate()?;
        if matches!(
            selector,
            SignerKeyQuerySelector::HistoricalEvent {
                sender: HistoricalSignerKeyQuerySender::Service { .. }
            }
        ) {
            return Err(self_signer_error(
                ErrorCode::SchemaViolation,
                "account and Agent key cannot answer a Service selector",
            ));
        }
        // `realm_id` scopes the queried producer Event. An Agent's key
        // authorization lives in its own PCR, and a device authorization can
        // likewise live outside the target collaboration Realm. The result's
        // revision is validated against that authorization stream, never the
        // target Event's stream.
        Ok(())
    }

    /// Lift a Station signing key into the answer for one exact selector.
    ///
    /// A [`StationSigningKey`] names its authorization by bare `event_id`, and
    /// a query answer needs the commit coordinate of that Event plus the
    /// revision it was projected at. Neither is derivable from the key, so the
    /// Station supplies both from the same read and this constructor refuses
    /// any pair that does not name the key's own authorization Event.
    pub fn from_station_key(
        key: StationSigningKey,
        authorization_ref: CommittedEventRef,
        revision: CurrentRevision,
        governance_generation: u64,
        selector: &SignerKeyQuerySelector,
        realm_id: &RealmId,
    ) -> Result<Self> {
        key.validate()?;
        selector.validate(realm_id)?;
        if key.actor != *selector.actor()
            || key.verification_method != *selector.verification_method()
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "signing key does not match the exact selector",
            ));
        }
        if authorization_ref.event_id != key.authorization_ref {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "committed authorization reference names another Event than the signing key",
            ));
        }
        let resolved = Self {
            public_key_base64url: key.public_key_base64url,
            authorization_ref,
            revision_anchor: revision,
            governance_generation,
        };
        resolved.validate_for_selector(selector, realm_id)?;
        Ok(resolved)
    }
}

/// Own-Station verified human current key; never a portable authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct CurrentDeviceSigningKey {
    pub public_key_base64url: Base64UrlString,
}

impl CurrentDeviceSigningKey {
    pub fn validate(&self) -> Result<()> {
        validate_ed25519_public_key(self.public_key_base64url.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ServiceHistoricalSigningKey {
    pub public_key_base64url: Base64UrlString,
    pub applet_id: arkret_wire::AppletId,
    pub registration_epoch: arkret_wire::Hash,
    pub registration_ref: CommittedEventRef,
    pub authorization_ref: CommittedEventRef,
    pub effective_scope: arkret_wire::ScopeRef,
}

#[cfg(test)]
mod tests;

mod history;
pub use history::*;
mod resolution;
pub use resolution::*;
mod wire;
pub use wire::*;
