//! Agent Sidecar: the controller-account-owned private AI workspace.
//!
//! The owner's home Station governs the private group and its signed events.
//! Each owner/source-Realm pair has one Sidecar. Strand bindings select the
//! displayed context. Project reads and publication use the project's authority.

use arkret_wire::{
    AccountId, CommitStreamHead, DeviceId, DidCoreId, EventId, Hash, Hlc, RealmId, Result,
    StrandId, WireError,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Failure reason a controller derives when it closes an exchange that produced
/// no validated user-facing response.
pub const SIDECAR_EXCHANGE_CLOSED_EMPTY_REASON: &str = "controller_closed_empty";
/// Failure reason a controller derives when it cancels an exchange.
pub const SIDECAR_EXCHANGE_CANCELLED_REASON: &str = "controller_cancelled";

/// Accepted participant inputs observed by the owning Station. This internal
/// authority provider result does not introduce a new wire object or operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarParticipantAuthorityCut {
    pub source_realm_id: RealmId,
    pub realm_id: RealmId,
    pub controller_account_id: AccountId,
    pub controller_join_event_ref: EventId,
    pub desired_agents: Vec<SidecarParticipantAuthorityAgent>,
    pub participant_authority_digest: Hash,
    pub visible_stream_heads: Vec<CommitStreamHead>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarState {
    Active,
    Suspended,
    Tombstoned,
}

// Field declaration order is byte-for-byte the properties order of
// sidecar.schema.json#/properties.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sidecar {
    pub id: RealmId,
    pub schema: String,
    pub source_realm_id: RealmId,
    pub controller_account_id: AccountId,
    pub state: SidecarState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::optional_canonical_timestamp"
    )]
    pub state_changed_at: Option<DateTime<Utc>>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::optional_canonical_timestamp"
    )]
    pub updated_at: Option<DateTime<Utc>>,
    pub encryption_mode: SidecarEncryptionMode,
}

pub use arkret_models_kernel::sidecar_types::SidecarEncryptionMode;

impl Sidecar {
    pub fn validate_shape(&self) -> Result<()> {
        if self.schema != arkret_wire::SchemaId::SIDECAR_V1 {
            return Err(WireError::Protocol(
                "agent sidecar schema is invalid".to_owned(),
            ));
        }
        if matches!(
            self.state,
            SidecarState::Suspended | SidecarState::Tombstoned
        ) && self.state_changed_at.is_none()
        {
            return Err(WireError::Protocol(
                "a suspended or tombstoned Sidecar carries state_changed_at".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Bind the signed snapshot definition to a single independently authenticated original.
pub trait SidecarHistorySnapshotExt {
    /// Producer signature verification and current disclosure remain the caller's responsibility.
    fn validate_sidecar_history_create(
        &self,
        original: &arkret_wire::CommittedEventFullView,
    ) -> Result<()>;
}

impl SidecarHistorySnapshotExt for arkret_wire::RealmStateSnapshot {
    fn validate_sidecar_history_create(
        &self,
        original: &arkret_wire::CommittedEventFullView,
    ) -> Result<()> {
        self.validate_purpose()?;
        let reject =
            || WireError::Protocol("Sidecar definition differs from its accepted create".into());
        let basis = self.history_basis.as_ref().ok_or_else(reject)?;
        let (reference, value) = self.sidecar_history_definition()?;
        let definition: Sidecar = serde_json::from_value(value.clone())?;
        definition.validate_shape()?;
        original.validate_shape()?;
        original.commit.validate_content_address()?;
        let event = &original.event;
        event.validate_for_accepted_structural()?;
        let suite = reference.event_id.digest_suite_code().digest_suite();
        let payload = crate::events_payloads::RealmCreatePayload::deserialize(
            serde_json::to_value(&event.payload)?,
        )?;
        event.verify_event_id_matches_content_with_digest_suite(suite)?;
        payload.object.validate()?;
        if !event.is_sidecar_genesis()
            || event.executed_by.is_some()
            || event.applet_id.is_some()
            || event.actor_id.as_account_id() != Some(&definition.controller_account_id)
            || event
                .verify_producer_proof_self_consistency(suite)?
                .is_none()
            || event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
            || payload.object.encryption_mode != Some(definition.encryption_mode)
            || event.created_at != definition.created_at
            || payload.object.source_realm_id.as_ref() != Some(&definition.source_realm_id)
            || event.event_id != reference.event_id
            || original.commit.stream_ref != reference.stream_ref
            || original.commit.commit_id != reference.commit_id
            || original.commit.stream_position != reference.stream_position
            || arkret_wire::detached_signature_service_id(&original.commit.signature)?
                != basis.account_id.station_id
            || original.commit.governance_generation != self.governance_generation
        {
            return Err(reject());
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// sidecar-view-state.schema.json#/$defs/strand_context_ref.

// Controller-private encrypted account-data plaintext for one hosted Sidecar
// context. It changes only private presentation and never mutates a Strand,
// Track, access, read state, notification, search index, or event ownership.
// Field declaration order is byte-for-byte the properties order of
// sidecar-view-state.schema.json#/properties.

impl SidecarViewState {
    pub fn validate_shape(&self) -> Result<()> {
        if self.schema != arkret_wire::SchemaId::SIDECAR_VIEW_STATE_V1 {
            return Err(WireError::Protocol(
                "agent sidecar view state schema is invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarExchangeAction {
    Close,
    Cancel,
    Fail,
    ReassignCoordinator,
}

// Closed plaintext encrypted inside the payload of
// `ak.sidecar.exchange.control`. Only the Sidecar controller may author
// this durable private-Strand Event; it is the sole source of coordinator
// reassignment and terminal exchange state.
// Field declaration order is byte-for-byte the properties order of
// sidecar-exchange-control.schema.json#/properties.

impl SidecarExchangeControl {
    pub fn validate_shape(&self) -> Result<()> {
        validate_exchange_token(&self.exchange_id, 22)?;
        if self
            .basis_event_ids
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
            || self
                .response_event_ids
                .as_ref()
                .is_some_and(|ids| ids.windows(2).any(|pair| pair[0] >= pair[1]))
        {
            return Err(WireError::Protocol(
                "exchange control Event sets must be sorted and unique".to_owned(),
            ));
        }
        if self
            .failure_reason_code
            .as_ref()
            .is_some_and(|reason| !sidecar_code(reason))
        {
            return Err(WireError::Protocol(
                "exchange failure reason is not a registered code shape".to_owned(),
            ));
        }
        if self.schema != arkret_wire::SchemaId::SIDECAR_EXCHANGE_CONTROL_V1 {
            return Err(WireError::Protocol(
                "agent sidecar exchange control schema is invalid".to_owned(),
            ));
        }
        if self.basis_event_ids.is_empty() {
            return Err(WireError::Protocol(
                "exchange control carries at least one basis Event id".to_owned(),
            ));
        }
        let terminal = matches!(
            self.action,
            SidecarExchangeAction::Close
                | SidecarExchangeAction::Cancel
                | SidecarExchangeAction::Fail
        );
        if terminal {
            if self.response_event_ids.is_none() {
                return Err(WireError::Protocol(
                    "a terminal exchange control carries response_event_ids".to_owned(),
                ));
            }
            if self.expected_coordinator_agent_id.is_some() || self.coordinator_agent_id.is_some() {
                return Err(WireError::Protocol(
                    "a terminal exchange control carries no coordinator members".to_owned(),
                ));
            }
        } else {
            if self.response_event_ids.is_some() {
                return Err(WireError::Protocol(
                    "coordinator reassignment carries no response_event_ids".to_owned(),
                ));
            }
            if self.expected_coordinator_agent_id.is_none() || self.coordinator_agent_id.is_none() {
                return Err(WireError::Protocol(
                    "coordinator reassignment carries both coordinator members".to_owned(),
                ));
            }
        }
        if (self.action == SidecarExchangeAction::Fail) != self.failure_reason_code.is_some() {
            return Err(WireError::Protocol(
                "failure_reason_code is carried by action=fail alone".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Closed, canonical assertion set for one native Sidecar source context.
/// Exchange identities remain encrypted inside each carrier, never in this
/// value's selector or an additional plaintext member.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarExchangeControlsValue {
    assertions: Vec<SidecarExchangeControlAssertion>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SidecarExchangeControlsValueWire {
    assertions: Vec<SidecarExchangeControlAssertion>,
}

impl SidecarExchangeControlsValue {
    pub fn new(assertions: Vec<SidecarExchangeControlAssertion>) -> Result<Self> {
        if assertions
            .iter()
            .any(|entry| entry.tag_id.write_index() != 0)
            || assertions
                .windows(2)
                .any(|pair| pair[0].tag_id >= pair[1].tag_id)
        {
            return Err(WireError::Protocol(
                "Sidecar control assertions require sorted unique Event dots at write index 0"
                    .to_owned(),
            ));
        }
        for entry in &assertions {
            entry.value.validate()?;
            if let Some(encrypted) = &entry.value.encrypted_payload {
                encrypted.validate()?;
            }
        }
        if assertions
            .windows(2)
            .any(|pair| pair[0].value.strand_id != pair[1].value.strand_id)
        {
            return Err(WireError::Protocol(
                "Sidecar control assertions cross their native source context".to_owned(),
            ));
        }
        Ok(Self { assertions })
    }

    pub fn assertions(&self) -> &[SidecarExchangeControlAssertion] {
        &self.assertions
    }

    pub fn with_assertion(mut self, entry: SidecarExchangeControlAssertion) -> Result<Self> {
        match self
            .assertions
            .binary_search_by(|current| current.tag_id.cmp(&entry.tag_id))
        {
            Ok(_) => Err(WireError::Protocol(
                "Sidecar control assertion dot already exists".to_owned(),
            )),
            Err(index) => {
                self.assertions.insert(index, entry);
                Self::new(self.assertions)
            }
        }
    }

    pub fn validate_for_context(
        &self,
        source_context_ref: &arkret_wire::SidecarContextRef,
    ) -> Result<()> {
        if self
            .assertions
            .iter()
            .any(|entry| &entry.value.strand_context() != source_context_ref)
        {
            return Err(WireError::Protocol(
                "Sidecar control value differs from its exact selector".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_strand(&self, strand_id: &StrandId) -> Result<()> {
        if self
            .assertions
            .iter()
            .any(|entry| &entry.value.strand_id != strand_id)
        {
            return Err(WireError::Protocol(
                "Sidecar control value differs from its exact selector".to_owned(),
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SidecarExchangeControlsValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = SidecarExchangeControlsValueWire::deserialize(deserializer)?;
        Self::new(wire.assertions).map_err(serde::de::Error::custom)
    }
}

// Track coordinate of the source-routed exchange. The same closed shape backs
// sidecar-exchange-projection.schema.json#/$defs/source_track_ref and
// sidecar-event-exchange-binding.schema.json#/$defs/request_context/
// properties/source_track_ref.
// Field declaration order is byte-for-byte the properties order of
// sidecar-exchange-projection.schema.json#/$defs/source_track_ref.

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarExchangeStatus {
    Delivered,
    Responding,
    Complete,
    Failed,
}

// Local cache coverage. `event_ids` are the canonical sorted maximal causal
// heads of every contributing accepted exchange fact; `event_set_digest`
// commits to the canonical sorted complete contributing Event-id set;
// `max_hlc` is display/cache metadata and never proves causal dominance.
// Field declaration order is byte-for-byte the properties order of
// sidecar-exchange-projection.schema.json#/$defs/folded_checkpoint.

// Disposable controller-device-local cache for one source-routed native
// Sidecar exchange. Every member is a deterministic fold of accepted
// Sidecar-scoped Events: this is not wire truth, not Account Data, never
// merged across devices, and may always be deleted and rebuilt.
// Field declaration order is byte-for-byte the properties order of
// sidecar-exchange-projection.schema.json#/properties.

impl SidecarExchangeProjection {
    pub fn validate_shape(&self) -> Result<()> {
        if self.schema != arkret_wire::SchemaId::SIDECAR_EXCHANGE_PROJECTION_V1 {
            return Err(WireError::Protocol(
                "agent sidecar exchange projection schema is invalid".to_owned(),
            ));
        }
        if self.folded_checkpoint.event_ids.is_empty() {
            return Err(WireError::Protocol(
                "a folded checkpoint carries at least one Event id".to_owned(),
            ));
        }
        match self.status {
            SidecarExchangeStatus::Delivered => {
                if !self.user_facing_response_event_ids.is_empty()
                    || self.failure_reason_code.is_some()
                    || self.terminal_event_id.is_some()
                {
                    return Err(WireError::Protocol(
                        "a delivered exchange carries no responses and no terminal members"
                            .to_owned(),
                    ));
                }
            }
            SidecarExchangeStatus::Responding => {
                if self.user_facing_response_event_ids.is_empty()
                    || self.failure_reason_code.is_some()
                    || self.terminal_event_id.is_some()
                {
                    return Err(WireError::Protocol(
                        "a responding exchange carries responses and no terminal members"
                            .to_owned(),
                    ));
                }
            }
            SidecarExchangeStatus::Complete => {
                if self.user_facing_response_event_ids.is_empty()
                    || self.failure_reason_code.is_some()
                    || self.terminal_event_id.is_none()
                {
                    return Err(WireError::Protocol(
                        "a complete exchange carries responses and its terminal Event".to_owned(),
                    ));
                }
            }
            SidecarExchangeStatus::Failed => {
                if !self.user_facing_response_event_ids.is_empty()
                    || self.failure_reason_code.is_none()
                    || self.terminal_event_id.is_none()
                {
                    return Err(WireError::Protocol(
                        "a failed exchange carries no responses, a reason code and its terminal Event"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Closed disposition of a Sidecar-scoped Message event inside one exchange.
/// Consumers fail closed to non-echo on any value outside this set.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarExchangeRole {
    Request,
    UserFacingResponse,
    Internal,
}

// Write-once exchange identity carried only on `role=request`. Any controller
// device rebuilding the projection copies these values verbatim, so
// cross-device bit-identity is anchored to the accepted request Event instead
// of device-local state.
// Field declaration order is byte-for-byte the properties order of
// sidecar-event-exchange-binding.schema.json#/$defs/request_context.

// Closed typed binding tying one native-Sidecar-scoped Message event to one
// source-routed exchange. It is legal only inside encrypted metadata plaintext
// of an event targeting a private Sidecar Realm scope, and it is the only
// normative way to declare an explicit user-facing response; invalid or absent
// bindings are non-echo.
// Field declaration order is byte-for-byte the properties order of
// sidecar-event-exchange-binding.schema.json#/properties.

impl SidecarEventExchangeBinding {
    pub fn validate_shape(&self) -> Result<()> {
        validate_exchange_token(&self.exchange_id, 22)?;
        if let Some(context) = &self.request_context {
            validate_exchange_token(&context.client_order_key, 1)?;
            if !sidecar_code(&context.source_track_ref.track_name)
                || context.addressed_agent_ids.is_empty()
                || context
                    .addressed_agent_ids
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != context.addressed_agent_ids.len()
                || match &context.coordinator_agent_id {
                    Some(coordinator) => !context.addressed_agent_ids.contains(coordinator),
                    None => context.addressed_agent_ids.len() != 1,
                }
            {
                return Err(WireError::Protocol(
                    "exchange request has an invalid track, addressed set or coordinator"
                        .to_owned(),
                ));
            }
        }
        if self.schema != arkret_wire::SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1 {
            return Err(WireError::Protocol(
                "agent sidecar event exchange binding schema is invalid".to_owned(),
            ));
        }
        if self.completes_exchange.is_some_and(|value| !value) {
            return Err(WireError::Protocol(
                "completes_exchange is present only as true".to_owned(),
            ));
        }
        match self.role {
            SidecarExchangeRole::Request => {
                if self.request_context.is_none()
                    || self.request_event_id.is_some()
                    || self.completes_exchange.is_some()
                {
                    return Err(WireError::Protocol(
                        "a request binding carries its request context alone".to_owned(),
                    ));
                }
            }
            SidecarExchangeRole::Internal => {
                if self.request_event_id.is_none()
                    || self.request_context.is_some()
                    || self.completes_exchange.is_some()
                {
                    return Err(WireError::Protocol(
                        "an internal binding carries its request Event id alone".to_owned(),
                    ));
                }
            }
            SidecarExchangeRole::UserFacingResponse => {
                if self.request_event_id.is_none() || self.request_context.is_some() {
                    return Err(WireError::Protocol(
                        "a user-facing response binding carries its request Event id".to_owned(),
                    ));
                }
            }
        }
        if self.completes_exchange.is_some() != self.coordinator_assignment_event_id.is_some() {
            return Err(WireError::Protocol(
                "coordinator_assignment_event_id is carried by completes_exchange alone".to_owned(),
            ));
        }
        Ok(())
    }
}

fn validate_exchange_token(value: &str, minimum: usize) -> Result<()> {
    if !(minimum..=128).contains(&value.len())
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'=' | b'-')
        })
    {
        return Err(WireError::Protocol(
            "exchange identity or order key has an invalid opaque-token shape".to_owned(),
        ));
    }
    Ok(())
}

fn sidecar_code(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Readiness of the controller device's access to the Sidecar MLS scope.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarAccessReadiness {
    Opening,
    KeyMaterialPending,
    EpochUpdateRequired,
    Ready,
    Failed,
}

/// Domain member for the signed Sidecar participant-authority transcript.
pub const SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN: &str = "ak.sidecar.participant_authority.v1";

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarAudienceMode {
    Project,
    Solo,
}

/// The home Station signs the current audience, never the optional project candidate.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarAudienceState {
    pub realm_id: RealmId,
    pub participant_authority_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub audience_revision: u64,
    pub encryption_mode: SidecarEncryptionMode,
    pub confirmation_pending: bool,
    pub governance_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    pub signature: arkret_wire::KeyOperationSignature,
}

/// Exact private projection signed by the governance Station.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SidecarAudienceUnsigned {
    pub realm_id: RealmId,
    pub participant_authority_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub audience_revision: u64,
    pub encryption_mode: SidecarEncryptionMode,
    pub confirmation_pending: bool,
    pub governance_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
}

impl SidecarAudienceUnsigned {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = b"ak.sidecar.audience_state.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(self)?);
        Ok(bytes)
    }

    pub fn signed(self, signature: arkret_wire::KeyOperationSignature) -> SidecarAudienceState {
        SidecarAudienceState {
            realm_id: self.realm_id,
            participant_authority_digest: self.participant_authority_digest,
            audience_revision: self.audience_revision,
            encryption_mode: self.encryption_mode,
            confirmation_pending: self.confirmation_pending,
            governance_station_id: self.governance_station_id,
            issued_at: self.issued_at,
            signature,
        }
    }
}

impl SidecarAudienceState {
    /// Check the signed identity against independently established stream and home.
    /// This does not authenticate the signature.
    pub fn validate_binding(
        &self,
        stream: &arkret_wire::StreamRef,
        home: &DidCoreId,
    ) -> Result<()> {
        if !matches!(stream, arkret_wire::StreamRef::Realm { realm_id } if realm_id == &self.realm_id)
            || &self.governance_station_id != home
            || self
                .signature
                .signature_algorithm
                .as_ref()
                .is_some_and(|alg| alg.as_str() != "Ed25519")
        {
            return Err(WireError::Protocol(
                "Sidecar audience stream, home or signature algorithm mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Compare authenticated cuts. A full refresh may bridge a gap only after
    /// separately re-establishing current access and history for this stream.
    pub fn validate_refresh_from(&self, previous: &Self) -> Result<()> {
        if self.realm_id != previous.realm_id
            || self.governance_station_id != previous.governance_station_id
            || self.audience_revision < previous.audience_revision
            || (previous.encryption_mode == SidecarEncryptionMode::MlsRequired
                && self.encryption_mode != previous.encryption_mode)
            || (self.audience_revision == previous.audience_revision
                && (self.participant_authority_digest != previous.participant_authority_digest
                    || self.encryption_mode != previous.encryption_mode
                    || (!previous.confirmation_pending && self.confirmation_pending)))
        {
            return Err(WireError::Protocol(
                "Sidecar audience rollback or conflicting cut".into(),
            ));
        }
        Ok(())
    }

    /// A sequential window may only repeat, confirm, or advance one revision.
    pub fn validate_successor_of(&self, previous: &Self) -> Result<()> {
        self.validate_refresh_from(previous)?;
        if self.audience_revision - previous.audience_revision > 1 {
            return Err(WireError::Protocol(
                "Sidecar audience gap requires fresh verified material".into(),
            ));
        }
        Ok(())
    }

    pub fn unsigned(&self) -> SidecarAudienceUnsigned {
        SidecarAudienceUnsigned {
            realm_id: self.realm_id.clone(),
            participant_authority_digest: self.participant_authority_digest.clone(),
            audience_revision: self.audience_revision,
            encryption_mode: self.encryption_mode,
            confirmation_pending: self.confirmation_pending,
            governance_station_id: self.governance_station_id.clone(),
            issued_at: self.issued_at,
        }
    }

    /// The caller verifies this transcript with the home assertion key at issued_at.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.unsigned().signing_bytes()
    }
}

/// Read-only projection of the project roster while solo mode is effective.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarProjectResumeView {
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub expected_audience_revision: u64,
    pub solo_intent_event_ref: EventId,
    pub participant_authority: SidecarParticipantAuthorityPreimage,
    pub participant_authority_digest: Hash,
    pub encryption_mode: SidecarEncryptionMode,
    pub genesis_event_ref: EventId,
}

impl SidecarProjectResumeView {
    /// Check the displayed roster against an already authenticated current cut.
    /// This neither reserves a generation nor replaces the Station's admission CAS.
    pub fn validate_against(
        &self,
        current: &SidecarAudienceState,
        solo: &SidecarParticipantAuthorityPreimage,
        mls: &SidecarMlsContext,
    ) -> Result<()> {
        let target = &self.participant_authority;
        if current.confirmation_pending
            || current.audience_revision != self.expected_audience_revision
            || current.governance_station_id != solo.controller_account_id.station_id
            || current.realm_id != solo.realm_id
            || current.participant_authority_digest != solo.digest()?
            || current.encryption_mode != SidecarEncryptionMode::MlsRequired
            || self.encryption_mode != current.encryption_mode
            || solo.mode != SidecarAudienceMode::Solo
            || solo.solo_intent_event_ref.as_ref() != Some(&self.solo_intent_event_ref)
            || mls.genesis_event_ref != self.genesis_event_ref
            || mls.participant_authority_digest != current.participant_authority_digest
            || mls.mls_group_id
                != (arkret_wire::ScopeRef::Realm {
                    realm_id: current.realm_id.clone(),
                })
                .canonical_mls_group_id()?
            || target.mode != SidecarAudienceMode::Project
            || target.realm_id != current.realm_id
            || target.source_realm_id != solo.source_realm_id
            || target.controller_account_id != solo.controller_account_id
            || self.participant_authority_digest != target.digest()?
        {
            return Err(WireError::Protocol(
                "project resume differs from the active solo cut".into(),
            ));
        }
        Ok(())
    }
}

/// Canonicalize complete accounts before committing the current admissions.
pub fn sidecar_participant_authority_digest(
    realm_id: &RealmId,
    source_realm_id: &RealmId,
    controller_account_id: &AccountId,
    controller_join_event_ref: &EventId,
    desired_agents: &[SidecarParticipantAuthorityAgent],
) -> Result<Hash> {
    let mut keyed = desired_agents
        .iter()
        .map(|agent| {
            Ok((
                arkret_canonical::canonical_json_bytes(&agent.agent_account_id)?,
                agent.clone(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    SidecarParticipantAuthorityPreimage {
        domain: SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN.to_owned(),
        realm_id: realm_id.clone(),
        mode: SidecarAudienceMode::Project,
        solo_intent_event_ref: None,
        source_realm_id: source_realm_id.clone(),
        controller_account_id: controller_account_id.clone(),
        controller_join_event_ref: Some(controller_join_event_ref.clone()),
        desired_agents: Some(keyed.into_iter().map(|(_, a)| a).collect()),
    }
    .digest()
}

impl SidecarParticipantAuthorityPreimage {
    pub fn agents(&self) -> &[SidecarParticipantAuthorityAgent] {
        self.desired_agents.as_deref().unwrap_or_default()
    }
    pub fn digest(&self) -> Result<Hash> {
        self.controller_account_id.validate()?;
        if self.domain != SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN {
            return Err(WireError::Protocol(
                "wrong Sidecar participant authority domain".into(),
            ));
        }
        let valid = match self.mode {
            SidecarAudienceMode::Project => {
                self.controller_join_event_ref.is_some()
                    && self.desired_agents.is_some()
                    && self.solo_intent_event_ref.is_none()
            }
            SidecarAudienceMode::Solo => {
                self.controller_join_event_ref.is_none()
                    && self.desired_agents.is_none()
                    && self.solo_intent_event_ref.is_some()
            }
        };
        if !valid || self.realm_id == self.source_realm_id {
            return Err(WireError::Protocol(
                "invalid private Realm participant authority".into(),
            ));
        }
        let mut previous = None;
        for agent in self.agents() {
            agent.agent_account_id.validate()?;
            let bytes = arkret_canonical::canonical_json_bytes(&agent.agent_account_id)?;
            if previous.as_ref().is_some_and(|p| p >= &bytes) {
                return Err(WireError::Protocol(
                    "Sidecar accounts must be in unique canonical order".into(),
                ));
            }
            previous = Some(bytes);
        }
        Hash::new(arkret_canonical::canonical_sha256(self)?).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests;

include!("generated/sidecar_contracts.rs");

include!("generated/sidecar_participant_authority.rs");
