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
    pub revision: CurrentRevision,
    /// Governance generation verified by `revision.commit_id`.
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
}

impl ResolvedSignerKey {
    pub fn validate(&self) -> Result<()> {
        validate_ed25519_public_key(self.public_key_base64url.as_str())?;
        if self.authorization_ref.commit_id == self.revision.commit_id
            && self.authorization_ref.stream_position != self.revision.stream_position
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "resolved signing key authorization and its revision name one commit at two stream positions",
            ));
        }
        if self.authorization_ref.stream_position > self.revision.stream_position {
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
            revision,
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
impl ServiceHistoricalSigningKey {
    pub fn validate(&self) -> Result<()> {
        validate_ed25519_public_key(self.public_key_base64url.as_str())?;
        let realm = self.effective_scope.realm_id().ok_or_else(|| {
            self_signer_error(
                ErrorCode::SchemaViolation,
                "Service key lacks a collaboration scope",
            )
        })?;
        if !matches!(self.effective_scope, arkret_wire::ScopeRef::Realm { .. })
            || self.registration_ref.stream_ref.realm_id() != Some(realm)
            || self.authorization_ref.stream_ref.realm_id() != Some(realm)
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "Service installation references differ from its scope",
            ));
        }
        Ok(())
    }
    pub fn validate_for_selector(
        &self,
        selector: &SignerKeyQuerySelector,
        realm: &RealmId,
    ) -> Result<()> {
        selector.validate(realm)?;
        self.validate()?;
        if !matches!(
            selector,
            SignerKeyQuerySelector::HistoricalEvent {
                sender: HistoricalSignerKeyQuerySender::Service { .. }
            }
        ) || self.effective_scope.realm_id() != Some(realm)
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "Service key requires an exact Service historical selector",
            ));
        }
        Ok(())
    }
}

/// Original governing Station or assigned Call media-service key. This is historical evidence only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct CallServiceHistoricalSigningKey {
    pub public_key_base64url: Base64UrlString,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub media_assignment_ref: Option<CommittedEventRef>,
}

impl CallServiceHistoricalSigningKey {
    pub fn validate_for_stream(&self, stream: &StreamRef) -> Result<()> {
        match stream {
            StreamRef::Realm { realm_id } => self.validate_for_realm(realm_id),
            _ => Err(self_signer_error(
                ErrorCode::StateMismatch,
                "Call authority differs from its parent stream",
            )),
        }
    }

    pub fn validate_for_realm(&self, realm: &RealmId) -> Result<()> {
        validate_ed25519_public_key(self.public_key_base64url.as_str())?;
        if self
            .media_assignment_ref
            .as_ref()
            .is_some_and(|value| value.stream_ref.realm_id() != Some(realm))
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "Call media assignment belongs to another Realm",
            ));
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(untagged)]
enum QueryKeyWire {
    Device(CurrentDeviceSigningKey),
    Committed(ResolvedSignerKey),
    Service(ServiceHistoricalSigningKey),
    CallService(CallServiceHistoricalSigningKey),
}

#[derive(Serialize)]
#[serde(untagged)]
enum QueryKeyWireRef<'a> {
    Device(&'a CurrentDeviceSigningKey),
    Committed(&'a ResolvedSignerKey),
    Service(&'a ServiceHistoricalSigningKey),
    CallService(&'a CallServiceHistoricalSigningKey),
}

/// One answer to one exact selector.
///
/// `resolved` carries key material and `unavailable` carries none. Historical
/// resolved answers additionally carry the authorization-effective
/// `accepted_at`; current answers cannot carry that member. The enum therefore
/// mirrors the schema's closed outcome branches instead of treating the time as
/// a nullable or reusable current-state field.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum SignerKeyResolution {
    CompensationStationResolved {
        selector: SignerKeyQuerySelector,
        key: CurrentDeviceSigningKey,
        accepted_at: Timestamp,
        compensation_basis_digest: arkret_wire::Hash,
    },
    CompensationDeviceResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        selector: SignerKeyQuerySelector,
        key: ResolvedSignerKey,
        accepted_at: Timestamp,
        compensation_basis_digest: arkret_wire::Hash,
    },
    HistoricalRealmDeviceResolved {
        authorization_event_id: arkret_wire::EventId,
        authorized_device_generation: u64,
        applet_admission: Option<Box<arkret_wire::AppletAdmission>>,
        ghost_binding: Option<Box<arkret_wire::GhostBinding>>,
        selector: SignerKeyQuerySelector,
        key: CurrentDeviceSigningKey,
        accepted_at: Timestamp,
    },
    CurrentRealmDeviceResolved {
        selector: SignerKeyQuerySelector,
        key: CurrentDeviceSigningKey,
    },
    CurrentDeviceResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        selector: SignerKeyQuerySelector,
        key: CurrentDeviceSigningKey,
    },
    CurrentResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        selector: SignerKeyQuerySelector,
        key: ResolvedSignerKey,
    },
    HistoricalResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        selector: SignerKeyQuerySelector,
        key: ResolvedSignerKey,
        accepted_at: Timestamp,
    },
    HistoricalServiceResolved {
        selector: SignerKeyQuerySelector,
        key: ServiceHistoricalSigningKey,
        accepted_at: Timestamp,
    },
    HistoricalCallServiceResolved {
        selector: SignerKeyQuerySelector,
        key: CallServiceHistoricalSigningKey,
        accepted_at: Timestamp,
    },
    /// The Station holds no answer it may give for this exact selector.
    ///
    /// It is one indistinguishable bucket on purpose: "no such signer", "not
    /// authorized to see it" and "not retained" are not separated, so a caller
    /// cannot probe for the existence of a signer it may not read.
    Unavailable { selector: SignerKeyQuerySelector },
}

impl SignerKeyResolution {
    /// Cross-check observable row substitutions before any consumer installs
    /// this batch. Cached originals still require the consumer's own key,
    /// authorization, history and purpose-specific signature verification.
    fn validate_original(&self, bundle: &arkret_wire::EndpointAuthBundle) -> Result<()> {
        use arkret_wire::EndpointSubject;
        let mismatch = || {
            self_signer_error(
                ErrorCode::StateMismatch,
                "signer result does not match the endpoint original for its slot",
            )
        };
        let key = match self {
            Self::CurrentDeviceResolved { key, .. } => &key.public_key_base64url,
            Self::CurrentResolved { key, .. }
            | Self::HistoricalResolved { key, .. }
            | Self::CompensationDeviceResolved { key, .. } => &key.public_key_base64url,
            _ => return Err(mismatch()),
        };
        let selector = self.selector();
        let account = selector.actor().as_account_id().ok_or_else(mismatch)?;
        let matches = match bundle
            .capability_certificates
            .last()
            .map(|cert| &cert.endpoint_subject)
        {
            None => {
                let anchor = &bundle
                    .generation_entries
                    .last()
                    .ok_or_else(mismatch)?
                    .certificate;
                account == &bundle.account_id
                    && selector.device_id() == Some(&anchor.anchor_device_id)
                    && key == &anchor.anchor_signing_key
            }
            Some(EndpointSubject::HumanDevice {
                device_id,
                signing_key,
                ..
            }) => {
                account == &bundle.account_id
                    && selector.device_id() == Some(device_id)
                    && key == signing_key
            }
            Some(EndpointSubject::OwnedAgentRuntime {
                agent_id,
                verification_method,
                signing_key,
                ..
            }) => {
                selector.device_id().is_none()
                    && &account.principal_id == agent_id
                    && account.station_id == bundle.account_id.station_id
                    && selector.verification_method() == verification_method
                    && key == signing_key
            }
            Some(EndpointSubject::EphemeralSession { .. }) => false,
        };
        if !matches {
            return Err(mismatch());
        }
        Ok(())
    }

    pub fn endpoint_auth_bundle_id(&self) -> Option<&arkret_wire::EndpointAuthBundleId> {
        match self {
            Self::CurrentDeviceResolved {
                endpoint_auth_bundle_id,
                ..
            }
            | Self::CurrentResolved {
                endpoint_auth_bundle_id,
                ..
            }
            | Self::HistoricalResolved {
                endpoint_auth_bundle_id,
                ..
            }
            | Self::CompensationDeviceResolved {
                endpoint_auth_bundle_id,
                ..
            } => Some(endpoint_auth_bundle_id),
            _ => None,
        }
    }
    pub fn selector(&self) -> &SignerKeyQuerySelector {
        match self {
            Self::HistoricalRealmDeviceResolved { selector, .. }
            | Self::CurrentRealmDeviceResolved { selector, .. }
            | Self::CurrentDeviceResolved { selector, .. }
            | Self::CurrentResolved { selector, .. }
            | Self::HistoricalResolved { selector, .. }
            | Self::HistoricalServiceResolved { selector, .. }
            | Self::HistoricalCallServiceResolved { selector, .. }
            | Self::CompensationDeviceResolved { selector, .. }
            | Self::CompensationStationResolved { selector, .. }
            | Self::Unavailable { selector } => selector,
        }
    }

    pub fn key(&self) -> Option<&ResolvedSignerKey> {
        match self {
            Self::CurrentResolved { key, .. } | Self::HistoricalResolved { key, .. } => Some(key),
            Self::HistoricalRealmDeviceResolved { .. }
            | Self::CurrentRealmDeviceResolved { .. }
            | Self::CurrentDeviceResolved { .. }
            | Self::HistoricalServiceResolved { .. }
            | Self::HistoricalCallServiceResolved { .. }
            | Self::CompensationDeviceResolved { .. }
            | Self::CompensationStationResolved { .. }
            | Self::Unavailable { .. } => None,
        }
    }

    pub fn service_key(&self) -> Option<&ServiceHistoricalSigningKey> {
        if let Self::HistoricalServiceResolved { key, .. } = self {
            Some(key)
        } else {
            None
        }
    }

    /// Effective time of a historical authorization fact.
    pub fn accepted_at(&self) -> Option<Timestamp> {
        match self {
            Self::HistoricalResolved { accepted_at, .. }
            | Self::HistoricalServiceResolved { accepted_at, .. }
            | Self::HistoricalCallServiceResolved { accepted_at, .. }
            | Self::CompensationDeviceResolved { accepted_at, .. }
            | Self::CompensationStationResolved { accepted_at, .. } => Some(*accepted_at),
            Self::HistoricalRealmDeviceResolved { .. }
            | Self::CurrentRealmDeviceResolved { .. }
            | Self::CurrentDeviceResolved { .. }
            | Self::CurrentResolved { .. }
            | Self::Unavailable { .. } => None,
        }
    }

    pub fn validate(&self, realm_id: &RealmId) -> Result<()> {
        self.validate_for_stream(&StreamRef::Realm {
            realm_id: realm_id.clone(),
        })
    }

    pub fn validate_for_stream(&self, stream: &StreamRef) -> Result<()> {
        // The slot budget applies to the compact response. Selectors belong
        // to the frozen request, never to the response byte budget.
        validate_self_signer_bytes(
            &SignerKeyResolutionWire::try_from(self)?,
            SELF_SIGNER_RESULT_MAX_BYTES,
            false,
        )?;
        self.selector().validate_for_stream(stream)?;
        match self {
            Self::HistoricalRealmDeviceResolved {
                selector,
                key,
                authorized_device_generation,
                authorization_event_id,
                applet_admission,
                ghost_binding,
                ..
            } => {
                if !(1..=9_007_199_254_740_991).contains(authorized_device_generation)
                    || applet_admission.as_ref().is_some_and(|a| {
                        a.device_authorize_commit_ref.event_id != *authorization_event_id
                    })
                    || (ghost_binding.is_some()
                        && !applet_admission.as_ref().is_some_and(|a| {
                            a.unique_scope_gateway && a.child_grant_commit_ref.is_some()
                        }))
                {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "invalid historical Realm Device coordinates",
                    ));
                }
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                ) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "Realm historical key requires a Realm historical selector",
                    ));
                }
                key.validate()
            }

            Self::CurrentRealmDeviceResolved { selector, key } => {
                if !matches!(selector, SignerKeyQuerySelector::CurrentRealmDevice { .. }) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "current Realm key requires the current Realm device selector",
                    ));
                }
                key.validate()
            }
            Self::CurrentDeviceResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::CurrentAdmission {
                        sender: CurrentSignerKeyQuerySender::AccountDevice { .. }
                    }
                ) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "human current key requires a current account_device selector",
                    ));
                }
                key.validate()
            }
            Self::CurrentResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::CurrentAdmission {
                        sender: CurrentSignerKeyQuerySender::Agent { .. }
                    }
                ) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "current signer-key result requires a current_admission selector",
                    ));
                }
                key.validate_for_stream_selector(selector, stream)
            }
            Self::HistoricalResolved { selector, key, .. } => {
                if !selector.is_historical()
                    || matches!(
                        selector,
                        SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                    )
                    || matches!(
                        selector,
                        SignerKeyQuerySelector::HistoricalEvent {
                            sender: HistoricalSignerKeyQuerySender::Service { .. }
                        }
                    )
                {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "historical signer-key result requires a historical_event selector",
                    ));
                }
                key.validate_for_stream_selector(selector, stream)
            }
            Self::HistoricalCallServiceResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "Call Service key requires an exact historical Service selector",
                    ));
                }
                key.validate_for_stream(stream)
            }
            Self::HistoricalServiceResolved { selector, key, .. } => {
                key.validate_for_selector(selector, stream.require_realm_id()?)
            }
            Self::CompensationDeviceResolved { selector, key, .. } => {
                key.validate_for_selector(selector, stream.require_realm_id()?)
            }
            Self::CompensationStationResolved { key, .. } => {
                stream.require_realm_id()?;
                key.validate()
            }
            Self::Unavailable { .. } => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SignerKeyQueryStatus {
    Resolved,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerKeyQueryResultWire {
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    authorization_event_id: Option<arkret_wire::EventId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    authorized_device_generation: Option<u64>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    applet_admission: Option<Box<arkret_wire::AppletAdmission>>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    ghost_binding: Option<Box<arkret_wire::GhostBinding>>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    endpoint_auth_bundle_id: Option<arkret_wire::EndpointAuthBundleId>,
    selector: SignerKeyQuerySelector,
    status: SignerKeyQueryStatus,
    #[serde(default)]
    key: WireField<QueryKeyWire>,
    #[serde(default)]
    accepted_at: WireField<CanonicalAcceptedAt>,
    #[serde(default)]
    compensation_basis_digest: WireField<arkret_wire::Hash>,
}

/// Distinguish an absent member from an explicit JSON `null`. Every optional
/// member in the schema is optional-by-absence; `null` is never an alias.
#[derive(Default)]
enum WireField<T> {
    #[default]
    Missing,
    Present(T),
}

impl<'de, T> Deserialize<'de> for WireField<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Self::Present)
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
struct CanonicalAcceptedAt(
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")] Timestamp,
);

#[derive(Serialize)]
struct SignerKeyQueryResultWireRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_event_id: Option<&'a arkret_wire::EventId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorized_device_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    applet_admission: Option<&'a arkret_wire::AppletAdmission>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ghost_binding: Option<&'a arkret_wire::GhostBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint_auth_bundle_id: Option<&'a arkret_wire::EndpointAuthBundleId>,
    selector: &'a SignerKeyQuerySelector,
    status: SignerKeyQueryStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<QueryKeyWireRef<'a>>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp"
    )]
    accepted_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compensation_basis_digest: Option<&'a arkret_wire::Hash>,
}

impl Serialize for SignerKeyResolution {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let wire = match self {
            Self::HistoricalRealmDeviceResolved {
                authorization_event_id,
                authorized_device_generation,
                applet_admission,
                ghost_binding,
                selector,
                key,
                accepted_at,
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                ) {
                    return Err(serde::ser::Error::custom(
                        "Realm historical key has another selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: Some(authorization_event_id),
                    authorized_device_generation: Some(*authorized_device_generation),
                    applet_admission: applet_admission.as_deref(),
                    ghost_binding: ghost_binding.as_deref(),
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Device(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: None,
                }
            }

            Self::CurrentRealmDeviceResolved { selector, key } => {
                if !matches!(selector, SignerKeyQuerySelector::CurrentRealmDevice { .. }) {
                    return Err(serde::ser::Error::custom(
                        "current Realm key requires the current Realm device selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: None,
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Device(key)),
                    accepted_at: None,
                    compensation_basis_digest: None,
                }
            }
            Self::CurrentDeviceResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::CurrentAdmission {
                        sender: CurrentSignerKeyQuerySender::AccountDevice { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "human current key requires a current account_device selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Device(key)),
                    accepted_at: None,
                    compensation_basis_digest: None,
                }
            }
            Self::CurrentResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::CurrentAdmission {
                        sender: CurrentSignerKeyQuerySender::Agent { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "current signer-key result requires a current_admission selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Committed(key)),
                    accepted_at: None,
                    compensation_basis_digest: None,
                }
            }
            Self::HistoricalResolved {
                selector,
                key,
                accepted_at,
                ..
            } => {
                if !selector.is_historical()
                    || matches!(
                        selector,
                        SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                    )
                    || matches!(
                        selector,
                        SignerKeyQuerySelector::HistoricalEvent {
                            sender: HistoricalSignerKeyQuerySender::Service { .. }
                        }
                    )
                {
                    return Err(serde::ser::Error::custom(
                        "historical signer-key result requires a historical_event selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Committed(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: None,
                }
            }
            Self::HistoricalServiceResolved {
                selector,
                key,
                accepted_at,
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "Service key requires historical Service selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Service(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: None,
                }
            }
            Self::HistoricalCallServiceResolved {
                selector,
                key,
                accepted_at,
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "Service key requires historical Service selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::CallService(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: None,
                }
            }
            Self::CompensationStationResolved {
                selector,
                key,
                accepted_at,
                compensation_basis_digest,
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "compensation executor selector differs",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Device(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: Some(compensation_basis_digest),
                }
            }
            Self::CompensationDeviceResolved {
                selector,
                key,
                accepted_at,
                compensation_basis_digest,
                ..
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::AccountDevice { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "compensation executor selector differs",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Committed(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: Some(compensation_basis_digest),
                }
            }
            Self::Unavailable { selector } => SignerKeyQueryResultWireRef {
                authorization_event_id: None,
                authorized_device_generation: None,
                applet_admission: None,
                ghost_binding: None,
                endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                selector,
                status: SignerKeyQueryStatus::Unavailable,
                key: None,
                accepted_at: None,
                compensation_basis_digest: None,
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SignerKeyResolution {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = SignerKeyQueryResultWire::deserialize(deserializer)?;
        if (wire.authorization_event_id.is_some()
            || wire.authorized_device_generation.is_some()
            || wire.applet_admission.is_some()
            || wire.ghost_binding.is_some())
            && (!matches!(wire.status, SignerKeyQueryStatus::Resolved)
                || !matches!(
                    wire.selector,
                    SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                ))
        {
            return Err(serde::de::Error::custom(
                "unexpected historical Applet evidence",
            ));
        }
        if wire.endpoint_auth_bundle_id.is_some()
            && (matches!(wire.status, SignerKeyQueryStatus::Unavailable)
                || !matches!(
                    wire.selector,
                    SignerKeyQuerySelector::CurrentAdmission { .. }
                        | SignerKeyQuerySelector::HistoricalEvent {
                            sender: HistoricalSignerKeyQuerySender::AccountDevice { .. }
                                | HistoricalSignerKeyQuerySender::Agent { .. }
                        }
                ))
        {
            return Err(serde::de::Error::custom(
                "unexpected endpoint authorization bundle ID",
            ));
        }
        if let WireField::Present(compensation_basis_digest) = wire.compensation_basis_digest {
            let WireField::Present(CanonicalAcceptedAt(accepted_at)) = wire.accepted_at else {
                return Err(serde::de::Error::custom(
                    "compensation result needs its historical time",
                ));
            };
            return match (wire.status, wire.key, &wire.selector) {
                (
                    SignerKeyQueryStatus::Resolved,
                    WireField::Present(QueryKeyWire::Committed(key)),
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::AccountDevice { .. },
                    },
                ) => Ok(Self::CompensationDeviceResolved {
                    endpoint_auth_bundle_id: wire.endpoint_auth_bundle_id.ok_or_else(|| {
                        serde::de::Error::custom(
                            "user signer lacks an endpoint authorization bundle ID",
                        )
                    })?,
                    selector: wire.selector,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                }),
                (
                    SignerKeyQueryStatus::Resolved,
                    WireField::Present(QueryKeyWire::Device(key)),
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. },
                    },
                ) => Ok(Self::CompensationStationResolved {
                    selector: wire.selector,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                }),
                _ => Err(serde::de::Error::custom(
                    "invalid historical compensation selector or result",
                )),
            };
        }
        match (wire.status, wire.key, wire.accepted_at) {
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Device(key)),
                WireField::Missing,
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::CurrentRealmDevice { .. }
            ) =>
            {
                Ok(Self::CurrentRealmDeviceResolved {
                    selector: wire.selector,
                    key,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Device(key)),
                WireField::Present(CanonicalAcceptedAt(accepted_at)),
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::HistoricalRealmDevice { .. }
            ) =>
            {
                Ok(Self::HistoricalRealmDeviceResolved {
                    authorization_event_id: wire
                        .authorization_event_id
                        .ok_or_else(|| serde::de::Error::missing_field("authorization_event_id"))?,
                    authorized_device_generation: wire.authorized_device_generation.ok_or_else(
                        || serde::de::Error::missing_field("authorized_device_generation"),
                    )?,
                    applet_admission: wire.applet_admission,
                    ghost_binding: wire.ghost_binding,
                    selector: wire.selector,
                    key,
                    accepted_at,
                })
            }

            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Device(key)),
                WireField::Missing,
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::CurrentAdmission {
                    sender: CurrentSignerKeyQuerySender::AccountDevice { .. }
                }
            ) =>
            {
                Ok(Self::CurrentDeviceResolved {
                    endpoint_auth_bundle_id: wire.endpoint_auth_bundle_id.ok_or_else(|| {
                        serde::de::Error::custom(
                            "user signer lacks an endpoint authorization bundle ID",
                        )
                    })?,
                    selector: wire.selector,
                    key,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Committed(key)),
                WireField::Missing,
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::CurrentAdmission {
                    sender: CurrentSignerKeyQuerySender::Agent { .. }
                }
            ) =>
            {
                Ok(Self::CurrentResolved {
                    endpoint_auth_bundle_id: wire.endpoint_auth_bundle_id.ok_or_else(|| {
                        serde::de::Error::custom(
                            "user signer lacks an endpoint authorization bundle ID",
                        )
                    })?,
                    selector: wire.selector,
                    key,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Committed(key)),
                WireField::Present(CanonicalAcceptedAt(accepted_at)),
            ) if wire.selector.is_historical()
                && !matches!(
                    wire.selector,
                    SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                )
                && !matches!(
                    wire.selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) =>
            {
                Ok(Self::HistoricalResolved {
                    endpoint_auth_bundle_id: wire.endpoint_auth_bundle_id.ok_or_else(|| {
                        serde::de::Error::custom(
                            "user signer lacks an endpoint authorization bundle ID",
                        )
                    })?,
                    selector: wire.selector,
                    key,
                    accepted_at,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Service(key)),
                WireField::Present(CanonicalAcceptedAt(accepted_at)),
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::HistoricalEvent {
                    sender: HistoricalSignerKeyQuerySender::Service { .. }
                }
            ) =>
            {
                Ok(Self::HistoricalServiceResolved {
                    selector: wire.selector,
                    key,
                    accepted_at,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::CallService(key)),
                WireField::Present(CanonicalAcceptedAt(accepted_at)),
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::HistoricalEvent {
                    sender: HistoricalSignerKeyQuerySender::Service { .. }
                }
            ) =>
            {
                Ok(Self::HistoricalCallServiceResolved {
                    selector: wire.selector,
                    key,
                    accepted_at,
                })
            }
            (SignerKeyQueryStatus::Unavailable, WireField::Missing, WireField::Missing) => {
                Ok(Self::Unavailable {
                    selector: wire.selector,
                })
            }
            (SignerKeyQueryStatus::Resolved, ..) => Err(serde::de::Error::custom(
                "resolved signer-key result has fields inconsistent with verification_mode",
            )),
            (SignerKeyQueryStatus::Unavailable, ..) => Err(serde::de::Error::custom(
                "unavailable signer-key result must not carry key or accepted_at",
            )),
        }
    }
}

/// Unbound response rows are meaningful only in the order of one frozen request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignerKeyResolutionWire {
    Unavailable {},
    Resolved(Box<ResolvedKeyWire>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "principal_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResolvedKeyWire {
    CurrentRealmDevice {
        key: CurrentDeviceSigningKey,
    },
    CurrentAgent {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: ResolvedSignerKey,
    },
    CurrentDevice {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: CurrentDeviceSigningKey,
    },
    Account {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: ResolvedSignerKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    Agent {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: ResolvedSignerKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    HistoricalService {
        key: ServiceHistoricalSigningKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    HistoricalCallService {
        key: CallServiceHistoricalSigningKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    HistoricalRealmDevice {
        authorization_event_id: arkret_wire::EventId,
        authorized_device_generation: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        applet_admission: Option<Box<arkret_wire::AppletAdmission>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        ghost_binding: Option<Box<arkret_wire::GhostBinding>>,
        key: CurrentDeviceSigningKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    CompensationAccountDevice {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: ResolvedSignerKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
        compensation_basis_digest: arkret_wire::Hash,
    },
    CompensationService {
        key: CurrentDeviceSigningKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
        compensation_basis_digest: arkret_wire::Hash,
    },
}

impl SignerKeyResolutionWire {
    pub fn bind(self, selector: SignerKeyQuerySelector) -> Result<SignerKeyResolution> {
        let resolution = match self {
            Self::Unavailable {} => SignerKeyResolution::Unavailable { selector },
            Self::Resolved(row) => match *row {
                ResolvedKeyWire::CurrentRealmDevice { key } => {
                    SignerKeyResolution::CurrentRealmDeviceResolved { selector, key }
                }
                ResolvedKeyWire::CurrentAgent {
                    endpoint_auth_bundle_id,
                    key,
                } => SignerKeyResolution::CurrentResolved {
                    endpoint_auth_bundle_id,
                    selector,
                    key,
                },
                ResolvedKeyWire::CurrentDevice {
                    endpoint_auth_bundle_id,
                    key,
                } => SignerKeyResolution::CurrentDeviceResolved {
                    endpoint_auth_bundle_id,
                    selector,
                    key,
                },
                ResolvedKeyWire::Account {
                    endpoint_auth_bundle_id,
                    key,
                    accepted_at,
                } if matches!(
                    &selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::AccountDevice { .. }
                    }
                ) =>
                {
                    SignerKeyResolution::HistoricalResolved {
                        endpoint_auth_bundle_id,
                        selector,
                        key,
                        accepted_at,
                    }
                }
                ResolvedKeyWire::Agent {
                    endpoint_auth_bundle_id,
                    key,
                    accepted_at,
                } if matches!(
                    &selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Agent { .. }
                    }
                ) =>
                {
                    SignerKeyResolution::HistoricalResolved {
                        endpoint_auth_bundle_id,
                        selector,
                        key,
                        accepted_at,
                    }
                }
                ResolvedKeyWire::HistoricalService { key, accepted_at } => {
                    SignerKeyResolution::HistoricalServiceResolved {
                        selector,
                        key,
                        accepted_at,
                    }
                }
                ResolvedKeyWire::HistoricalCallService { key, accepted_at } => {
                    SignerKeyResolution::HistoricalCallServiceResolved {
                        selector,
                        key,
                        accepted_at,
                    }
                }
                ResolvedKeyWire::HistoricalRealmDevice {
                    authorization_event_id,
                    authorized_device_generation,
                    applet_admission,
                    ghost_binding,
                    key,
                    accepted_at,
                } => SignerKeyResolution::HistoricalRealmDeviceResolved {
                    authorization_event_id,
                    authorized_device_generation,
                    applet_admission,
                    ghost_binding,
                    selector,
                    key,
                    accepted_at,
                },
                ResolvedKeyWire::CompensationAccountDevice {
                    endpoint_auth_bundle_id,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                } => SignerKeyResolution::CompensationDeviceResolved {
                    endpoint_auth_bundle_id,
                    selector,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                },
                ResolvedKeyWire::CompensationService {
                    key,
                    accepted_at,
                    compensation_basis_digest,
                } => SignerKeyResolution::CompensationStationResolved {
                    selector,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                },
                _ => {
                    return Err(self_signer_error(
                        ErrorCode::StateMismatch,
                        "signer principal kind does not match its selector",
                    ));
                }
            },
        };
        arkret_canonical::canonical_json_bytes(&resolution)?;
        Ok(resolution)
    }
}

impl TryFrom<&SignerKeyResolution> for SignerKeyResolutionWire {
    type Error = arkret_wire::WireError;

    fn try_from(value: &SignerKeyResolution) -> Result<Self> {
        let resolved = match value {
            SignerKeyResolution::CurrentRealmDeviceResolved { key, .. } => {
                ResolvedKeyWire::CurrentRealmDevice { key: key.clone() }
            }
            SignerKeyResolution::Unavailable { .. } => return Ok(Self::Unavailable {}),
            SignerKeyResolution::CurrentResolved {
                endpoint_auth_bundle_id,
                key,
                ..
            } => ResolvedKeyWire::CurrentAgent {
                endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                key: key.clone(),
            },
            SignerKeyResolution::CurrentDeviceResolved {
                endpoint_auth_bundle_id,
                key,
                ..
            } => ResolvedKeyWire::CurrentDevice {
                endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                key: key.clone(),
            },
            SignerKeyResolution::HistoricalResolved {
                endpoint_auth_bundle_id,
                key,
                accepted_at,
                ..
            } if matches!(
                value.selector(),
                SignerKeyQuerySelector::HistoricalEvent {
                    sender: HistoricalSignerKeyQuerySender::AccountDevice { .. }
                }
            ) =>
            {
                ResolvedKeyWire::Account {
                    endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                    key: key.clone(),
                    accepted_at: *accepted_at,
                }
            }
            SignerKeyResolution::HistoricalResolved {
                endpoint_auth_bundle_id,
                key,
                accepted_at,
                ..
            } if matches!(
                value.selector(),
                SignerKeyQuerySelector::HistoricalEvent {
                    sender: HistoricalSignerKeyQuerySender::Agent { .. }
                }
            ) =>
            {
                ResolvedKeyWire::Agent {
                    endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                    key: key.clone(),
                    accepted_at: *accepted_at,
                }
            }
            SignerKeyResolution::HistoricalServiceResolved {
                key, accepted_at, ..
            } => ResolvedKeyWire::HistoricalService {
                key: key.clone(),
                accepted_at: *accepted_at,
            },
            SignerKeyResolution::HistoricalCallServiceResolved {
                key, accepted_at, ..
            } => ResolvedKeyWire::HistoricalCallService {
                key: key.clone(),
                accepted_at: *accepted_at,
            },
            SignerKeyResolution::HistoricalRealmDeviceResolved {
                key,
                accepted_at,
                authorization_event_id,
                authorized_device_generation,
                applet_admission,
                ghost_binding,
                ..
            } => ResolvedKeyWire::HistoricalRealmDevice {
                authorization_event_id: authorization_event_id.clone(),
                authorized_device_generation: *authorized_device_generation,
                applet_admission: applet_admission.clone(),
                ghost_binding: ghost_binding.clone(),
                key: key.clone(),
                accepted_at: *accepted_at,
            },
            SignerKeyResolution::CompensationDeviceResolved {
                endpoint_auth_bundle_id,
                key,
                accepted_at,
                compensation_basis_digest,
                ..
            } => ResolvedKeyWire::CompensationAccountDevice {
                endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                key: key.clone(),
                accepted_at: *accepted_at,
                compensation_basis_digest: compensation_basis_digest.clone(),
            },
            SignerKeyResolution::CompensationStationResolved {
                key,
                accepted_at,
                compensation_basis_digest,
                ..
            } => ResolvedKeyWire::CompensationService {
                key: key.clone(),
                accepted_at: *accepted_at,
                compensation_basis_digest: compensation_basis_digest.clone(),
            },
            SignerKeyResolution::HistoricalResolved { .. } => {
                return Err(self_signer_error(
                    ErrorCode::SchemaViolation,
                    "no registered successful signer result for this selector",
                ));
            }
        };
        Ok(Self::Resolved(Box::new(resolved)))
    }
}

fn serialize_bound_rows<S: serde::Serializer>(
    rows: &[SignerKeyResolution],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(rows.len()))?;
    for row in rows {
        seq.serialize_element(
            &SignerKeyResolutionWire::try_from(row).map_err(serde::ser::Error::custom)?,
        )?;
    }
    seq.end()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerKeyQueryResponseWire {
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
    pub request_id: RequestId,
    pub stream_ref: StreamRef,
    pub resolutions: Vec<SignerKeyResolutionWire>,
}

impl SignerKeyQueryResponseWire {
    pub fn bind(self, request: &SignerKeysQueryRequestBody) -> Result<SignerKeyQueryResponseBody> {
        request.validate()?;
        if self.request_id != request.request_id
            || self.stream_ref != request.stream_ref
            || self.resolutions.len() != request.queries.len()
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "signer result does not match frozen query",
            ));
        }
        let bound = SignerKeyQueryResponseBody {
            endpoint_auth_bundles: self.endpoint_auth_bundles,
            request_id: self.request_id,
            stream_ref: self.stream_ref,
            recipient_account_id: request.recipient_account_id.clone(),
            recipient_actor_id: request.recipient_actor_id.clone(),
            resolutions: self
                .resolutions
                .into_iter()
                .zip(request.queries.iter().cloned())
                .map(|(result, selector)| result.bind(selector))
                .collect::<Result<Vec<_>>>()?,
        };
        bound.validate_for_request(request)?;
        Ok(bound)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SignerKeyQueryResponseBody {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
    pub request_id: RequestId,
    pub stream_ref: StreamRef,
    /// Supplied by the authenticated invocation, never on the wire.
    #[serde(skip)]
    pub recipient_account_id: Option<AccountId>,
    #[serde(serialize_with = "serialize_bound_rows")]
    pub resolutions: Vec<SignerKeyResolution>,
    /// Supplied by the authenticated invocation, never on the wire.
    #[serde(skip)]
    pub recipient_actor_id: Option<ActorId>,
}

impl SignerKeyQueryResponseBody {
    pub fn validate(&self) -> Result<()> {
        validate_self_signer_bytes(self, SELF_SIGNER_OUTCOME_MAX_BYTES, false)?;
        validate_query_recipient(
            self.recipient_account_id.as_ref(),
            self.recipient_actor_id.as_ref(),
            &self.stream_ref,
        )?;
        if self.resolutions.is_empty() || self.resolutions.len() > MAX_SIGNER_KEY_QUERIES {
            return Err(self_signer_error(
                ErrorCode::SchemaViolation,
                "signer-key outcome requires 1..=64 resolutions",
            ));
        }
        let mut seen = BTreeSet::new();
        for result in &self.resolutions {
            result.validate_for_stream(&self.stream_ref)?;
            if !seen.insert(arkret_canonical::canonical_json_bytes(result.selector())?) {
                return Err(self_signer_error(
                    ErrorCode::SchemaViolation,
                    "duplicate signer-key result",
                ));
            }
        }
        Ok(())
    }

    pub fn validate_for_request(&self, request: &SignerKeysQueryRequestBody) -> Result<()> {
        request.validate()?;
        self.validate()?;
        if self.request_id != request.request_id
            || self.stream_ref != request.stream_ref
            || self.recipient_account_id != request.recipient_account_id
            || self.recipient_actor_id != request.recipient_actor_id
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "signer-key outcome does not match its request",
            ));
        }
        let cached = request
            .known_endpoint_bundle_ids
            .iter()
            .collect::<BTreeSet<_>>();
        arkret_wire::validate_endpoint_auth_dictionary(
            &self.endpoint_auth_bundles,
            self.resolutions
                .iter()
                .filter_map(SignerKeyResolution::endpoint_auth_bundle_id)
                .filter(|id| !cached.contains(*id)),
        )?;
        for resolution in &self.resolutions {
            if let Some(id) = resolution.endpoint_auth_bundle_id()
                && let Ok(index) = self
                    .endpoint_auth_bundles
                    .binary_search_by(|row| row.endpoint_auth_bundle_id.cmp(id))
            {
                resolution.validate_original(&self.endpoint_auth_bundles[index].bundle)?;
            }
        }
        if !self
            .resolutions
            .iter()
            .map(SignerKeyResolution::selector)
            .eq(&request.queries)
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "signer-key outcome must answer every exact selector once",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::{DidCoreId, EventId, StreamCommitId, StreamRef};
    use serde_json::json;

    use super::*;

    const REALM: &str = "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";
    const DEVICE: &str = "ak:device:019a0000-0000-7000-8000-000000000001";
    const METHOD: &str = "did:web:alice.example#device-1";

    fn realm_id() -> RealmId {
        RealmId::new(REALM).unwrap()
    }

    fn account_id() -> AccountId {
        AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )
    }

    fn actor() -> ActorId {
        ActorId::account(account_id())
    }

    fn committed_ref(position: u64, byte: u8) -> CommittedEventRef {
        CommittedEventRef {
            event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32]),
            commit_id: StreamCommitId::from_digest([byte; 32]),
            stream_ref: StreamRef::Realm {
                realm_id: realm_id(),
            },
            stream_position: position,
        }
    }

    fn public_key() -> Base64UrlString {
        Base64UrlString::new(arkret_wire::base64url::base64url_encode([7_u8; 32])).unwrap()
    }

    /// The revision is a later commit of the same stream, so the key is covered
    /// by it without the two coordinates naming one commit twice.
    fn resolved_key(authorization: CommittedEventRef, revision_position: u64) -> ResolvedSignerKey {
        ResolvedSignerKey {
            revision: CurrentRevision {
                commit_id: StreamCommitId::from_digest([0xfe; 32]),
                stream_position: revision_position,
            },
            public_key_base64url: public_key(),
            authorization_ref: authorization,
            governance_generation: 4,
        }
    }

    fn device_selector() -> SignerKeyQuerySelector {
        SignerKeyQuerySelector::CurrentAdmission {
            sender: CurrentSignerKeyQuerySender::AccountDevice {
                actor: actor(),
                device_id: DeviceId::new(DEVICE).unwrap(),
                verification_method: DidUrl::new(METHOD).unwrap(),
            },
        }
    }

    fn historical_agent_selector(reference: CommittedEventRef) -> SignerKeyQuerySelector {
        SignerKeyQuerySelector::HistoricalEvent {
            sender: HistoricalSignerKeyQuerySender::Agent {
                actor: actor(),
                verification_method: DidUrl::new(METHOD).unwrap(),
                committed_event_ref: HistoricalTargetRef::from_committed_ref(&reference),
            },
        }
    }

    fn accepted_at() -> Timestamp {
        "2026-09-20T00:00:00.000Z".parse().unwrap()
    }

    #[test]
    fn historical_service_query_requires_its_closed_key_and_canonical_time() {
        let selector = SignerKeyQuerySelector::HistoricalEvent {
            sender: HistoricalSignerKeyQuerySender::Service {
                actor: ActorId::service(DidCoreId::new("ak:did_core:web:applet.example").unwrap()),
                verification_method: DidUrl::new("did:web:applet.example#producer").unwrap(),
                committed_event_ref: HistoricalTargetRef::from_committed_ref(&committed_ref(5, 5)),
            },
        };
        let key = ServiceHistoricalSigningKey {
            public_key_base64url: public_key(),
            applet_id: arkret_wire::AppletId::new("ak:applet:018f0f51-7b44-7a2e-8c2f-9b1d6e3a4c5d")
                .unwrap(),
            registration_epoch: arkret_wire::Hash::new(format!("sha256:{}", "12".repeat(32)))
                .unwrap(),
            registration_ref: committed_ref(1, 1),
            authorization_ref: committed_ref(2, 2),
            effective_scope: arkret_wire::ScopeRef::Realm {
                realm_id: realm_id(),
            },
        };
        let result = SignerKeyResolution::HistoricalServiceResolved {
            selector: selector.clone(),
            key,
            accepted_at: accepted_at(),
        };
        result.validate(&realm_id()).unwrap();
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(
            serde_json::from_value::<SignerKeyResolution>(value.clone()).unwrap(),
            result
        );
        for member in ["key", "accepted_at"] {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(member);
            assert!(serde_json::from_value::<SignerKeyResolution>(missing).is_err());
            let mut null = value.clone();
            null[member] = json!(null);
            assert!(serde_json::from_value::<SignerKeyResolution>(null).is_err());
        }
        let mut wrong = value;
        wrong["selector"]["sender_kind"] = json!("agent");
        assert!(serde_json::from_value::<SignerKeyResolution>(wrong).is_err());
        let mut current = serde_json::to_value(selector).unwrap();
        current["verification_mode"] = json!("current_admission");
        current
            .as_object_mut()
            .unwrap()
            .remove("committed_event_ref");
        assert!(serde_json::from_value::<SignerKeyQuerySelector>(current).is_err());
    }

    #[test]
    fn a_device_selector_without_its_device_id_is_not_representable() {
        let value = json!({
            "verification_mode": "current_admission",
            "sender_kind": "account_device",
            "actor": actor(),
            "verification_method": METHOD,
        });
        assert!(serde_json::from_value::<SignerKeyQuerySelector>(value).is_err());
    }

    #[test]
    fn an_agent_selector_carrying_a_device_id_is_not_representable() {
        let value = json!({
            "verification_mode": "current_admission",
            "sender_kind": "agent",
            "actor": actor(),
            "device_id": DEVICE,
            "verification_method": METHOD,
        });
        assert!(serde_json::from_value::<SignerKeyQuerySelector>(value).is_err());
    }

    #[test]
    fn a_historical_selector_without_its_commit_coordinate_is_not_representable() {
        let value = json!({
            "verification_mode": "historical_event",
            "sender_kind": "agent",
            "actor": actor(),
            "verification_method": METHOD,
            "event_id": "ak:event:sha256:00",
        });
        assert!(serde_json::from_value::<SignerKeyQuerySelector>(value).is_err());
    }

    #[test]
    fn selector_wire_uses_the_two_registered_axes_and_rejects_the_old_tag() {
        let value = serde_json::to_value(device_selector()).unwrap();
        assert_eq!(value["verification_mode"], "current_admission");
        assert_eq!(value["sender_kind"], "account_device");
        assert!(value.get("selector_kind").is_none());

        let old = json!({
            "selector_kind": "current_account_device",
            "actor": actor(),
            "device_id": DEVICE,
            "verification_method": METHOD,
        });
        assert!(serde_json::from_value::<SignerKeyQuerySelector>(old).is_err());
    }

    #[test]
    fn a_resolved_result_without_a_key_is_not_representable() {
        let value = json!({ "status": "resolved", "selector": device_selector() });
        assert!(serde_json::from_value::<SignerKeyResolution>(value).is_err());

        let value = json!({
            "status": "unavailable",
            "selector": device_selector(),
            "key": resolved_key(committed_ref(4, 0x11), 9),
        });
        assert!(serde_json::from_value::<SignerKeyResolution>(value).is_err());
    }

    #[test]
    fn historical_resolved_result_requires_bundle_id_and_registered_timestamp() {
        let bundle_id = format!("ak:endpoint_bundle:sha256:{}", "ab".repeat(32));
        let selector = historical_agent_selector(committed_ref(12, 0x11));
        let key = resolved_key(committed_ref(7, 0x22), 15);
        let value = json!({
            "selector": selector,
            "status": "resolved",
            "endpoint_auth_bundle_id": bundle_id,
            "key": key,
            "accepted_at": "2026-09-20T00:00:00.000Z",
        });
        let result: SignerKeyResolution = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(result).unwrap(), value);

        let mut unbound = value.clone();
        unbound
            .as_object_mut()
            .unwrap()
            .remove("endpoint_auth_bundle_id");
        assert!(serde_json::from_value::<SignerKeyResolution>(unbound).is_err());

        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove("accepted_at");
        assert!(serde_json::from_value::<SignerKeyResolution>(missing).is_err());

        let mut noncanonical = value;
        noncanonical["accepted_at"] = json!("2026-09-20T00:00:00Z");
        assert!(serde_json::from_value::<SignerKeyResolution>(noncanonical).is_err());

        let explicit_null = json!({
            "selector": historical_agent_selector(committed_ref(12, 0x11)),
            "status": "resolved",
            "endpoint_auth_bundle_id": bundle_id,
            "key": resolved_key(committed_ref(7, 0x22), 15),
            "accepted_at": null,
        });
        assert!(serde_json::from_value::<SignerKeyResolution>(explicit_null).is_err());

        let current_with_timestamp = json!({
            "selector": device_selector(),
            "status": "resolved",
            "endpoint_auth_bundle_id": bundle_id,
            "key": resolved_key(committed_ref(7, 0x22), 15),
            "accepted_at": "2026-09-20T00:00:00.000Z",
        });
        assert!(serde_json::from_value::<SignerKeyResolution>(current_with_timestamp).is_err());

        let unavailable_with_null_key = json!({
            "selector": device_selector(),
            "status": "unavailable",
            "key": null,
        });
        assert!(serde_json::from_value::<SignerKeyResolution>(unavailable_with_null_key).is_err());
    }

    #[test]
    fn a_resolved_key_requires_its_verified_governance_generation() {
        let mut value = serde_json::to_value(resolved_key(committed_ref(7, 0x22), 15)).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("governance_generation");
        assert!(serde_json::from_value::<ResolvedSignerKey>(value).is_err());
    }

    #[test]
    fn historical_target_requires_a_json_safe_position_and_no_repeated_stream() {
        let reference = committed_ref(12, 0x11);
        let mut value =
            serde_json::to_value(HistoricalTargetRef::from_committed_ref(&reference)).unwrap();
        value["stream_position"] = serde_json::json!((1u64 << 53) - 1);
        let mut target: HistoricalTargetRef = serde_json::from_value(value.clone()).unwrap();
        target.stream_position += 1;
        assert!(serde_json::to_value(&target).is_err());
        value["stream_position"] = serde_json::json!(1u64 << 53);
        assert!(serde_json::from_value::<HistoricalTargetRef>(value.clone()).is_err());
        value["stream_position"] = serde_json::json!(12);
        value["stream_ref"] = serde_json::json!(reference.stream_ref);
        assert!(serde_json::from_value::<HistoricalTargetRef>(value).is_err());
    }

    #[test]
    fn historical_target_and_authorization_are_independent_complete_coordinates() {
        let target = committed_ref(12, 0x11);
        let authorization = committed_ref(7, 0x22);
        let result = SignerKeyResolution::HistoricalResolved {
            endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId::new(format!(
                "ak:endpoint_bundle:sha256:{}",
                "ac".repeat(32)
            ))
            .unwrap(),
            selector: historical_agent_selector(target),
            key: resolved_key(authorization, 15),
            accepted_at: accepted_at(),
        };
        result
            .validate(&realm_id())
            .expect("a target Event and its independently verified authorization may differ");
    }

    #[test]
    fn target_and_authorization_coordinates_are_validated_separately() {
        let foreign_realm =
            RealmId::new("ak:realm:AQkDA7LFmM6XXBNpdAmM31bTMIpBgRDpMuNP9JKuT-JB").unwrap();
        let mut foreign_target = committed_ref(12, 0x11);
        foreign_target.stream_ref = StreamRef::Realm {
            realm_id: foreign_realm.clone(),
        };
        // The wire target has no stream. Enforce it at projection time.
        let target_error = HistoricalTargetRef::for_stream(
            &foreign_target,
            &StreamRef::Realm {
                realm_id: realm_id(),
            },
        )
        .expect_err("a target coordinate from another Realm must fail closed");
        assert!(target_error.to_string().contains("historical signer Event"));

        let target = committed_ref(12, 0x11);
        let selector = historical_agent_selector(target.clone());
        assert_eq!(
            selector
                .committed_event_ref()
                .unwrap()
                .with_stream(target.stream_ref.clone()),
            target
        );
        // Only the enclosing stream can scope the target. Even an identical
        // redundant stream is invalid, as is a conflicting Realm.
        for stream in [
            target.stream_ref,
            StreamRef::Realm {
                realm_id: foreign_realm.clone(),
            },
        ] {
            let mut wire = serde_json::to_value(&selector).unwrap();
            wire["committed_event_ref"]["stream_ref"] = json!(stream);
            assert!(serde_json::from_value::<SignerKeyQuerySelector>(wire).is_err());
        }

        let mut foreign_authorization = committed_ref(7, 0x22);
        foreign_authorization.stream_ref = StreamRef::Realm {
            realm_id: foreign_realm,
        };
        SignerKeyResolution::HistoricalResolved {
            endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId::new(format!(
                "ak:endpoint_bundle:sha256:{}",
                "ac".repeat(32)
            ))
            .unwrap(),
            selector: historical_agent_selector(committed_ref(12, 0x11)),
            key: resolved_key(foreign_authorization, 15),
            accepted_at: accepted_at(),
        }
        .validate(&realm_id())
        .expect("Agent PCR authorization may be in another Realm than its target Event");
    }

    /// A Station key names its authorization by bare `event_id`. Lifting it
    /// into a query answer needs the commit coordinate of that same Event, and
    /// a coordinate that names a different Event is refused rather than
    /// silently answering about some other authorization.
    #[test]
    fn a_station_key_is_lifted_only_onto_its_own_committed_event() {
        let station_key = StationSigningKey {
            actor: actor(),
            verification_method: DidUrl::new(METHOD).unwrap(),
            public_key_base64url: public_key(),
            authorization_ref: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x11; 32],
            ),
        };
        let revision = CurrentRevision {
            commit_id: StreamCommitId::from_digest([0xfe; 32]),
            stream_position: 9,
        };

        ResolvedSignerKey::from_station_key(
            station_key.clone(),
            committed_ref(4, 0x11),
            revision.clone(),
            4,
            &device_selector(),
            &realm_id(),
        )
        .unwrap();

        let error = ResolvedSignerKey::from_station_key(
            station_key,
            committed_ref(4, 0x22),
            revision,
            4,
            &device_selector(),
            &realm_id(),
        )
        .expect_err("a foreign committed reference must fail closed");
        assert!(error.to_string().contains("another Event"), "{error}");
    }

    #[test]
    fn a_key_authorized_past_its_revision_is_rejected() {
        let key = resolved_key(committed_ref(11, 0x11), 9);
        let error = key.validate().expect_err("an uncovered key must fail");
        assert!(error.to_string().contains("revision"), "{error}");
    }

    #[test]
    fn an_outcome_answers_every_exact_selector_once() {
        let request = SignerKeysQueryRequestBody {
            known_endpoint_bundle_ids: Vec::new(),
            request_id: RequestId::new("ak:request:01904100-0000-7000-8000-000000000001").unwrap(),
            stream_ref: StreamRef::Realm {
                realm_id: realm_id(),
            },
            recipient_account_id: Some(account_id()),
            recipient_actor_id: None,
            queries: vec![device_selector()],
        };
        request.validate().unwrap();

        let outcome = SignerKeyQueryResponseBody {
            endpoint_auth_bundles: Vec::new(),
            request_id: request.request_id.clone(),
            stream_ref: StreamRef::Realm {
                realm_id: realm_id(),
            },
            recipient_account_id: Some(account_id()),
            recipient_actor_id: None,
            resolutions: vec![SignerKeyResolution::Unavailable {
                selector: device_selector(),
            }],
        };
        outcome.validate_for_request(&request).unwrap();

        let unasked = SignerKeyQueryResponseBody {
            resolutions: vec![SignerKeyResolution::Unavailable {
                selector: historical_agent_selector(committed_ref(4, 0x11)),
            }],
            ..outcome
        };
        assert!(unasked.validate_for_request(&request).is_err());
    }
}
