// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/account-operations.schema.json
// Input: schemas/agent-operations.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/current-state.schema.json
// Input: schemas/decimal-integers.schema.json
// Input: schemas/event-payload.schema.json
// Input: schemas/sidecar-event-exchange-binding.schema.json
// Input: schemas/sidecar-exchange-control.schema.json
// Input: schemas/sidecar-exchange-projection.schema.json
// Input: schemas/sidecar-view-state.schema.json
// Input: schemas/string-profiles.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `sidecar-view-state.schema.json`.
/// Controller-private encrypted account-data plaintext for one hosted Sidecar
/// context. It changes only private presentation and never mutates a Strand,
/// Track, access, read state, notification, search index, or event ownership.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarViewState {
    pub schema: String,
    pub controller_account_id: AccountId,
    pub realm_id: RealmId,
    pub context_ref: SidecarStrandContextRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub pinned: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub collapsed: Option<bool>,
    pub updated_hlc: Hlc,
    pub origin_device_id: DeviceId,
}

/// Counterpart: `sidecar-view-state.schema.json#/$defs/strand_context_ref`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarStrandContextRef {
    pub realm_id: RealmId,
    pub strand_id: StrandId,
}

/// Counterpart: `sidecar-exchange-projection.schema.json#/$defs/folded_checkpoint`.
/// Local cache coverage. `event_ids` are the canonical sorted maximal causal
/// heads of every contributing accepted exchange fact; `event_set_digest`
/// commits to the canonical sorted complete contributing Event-id set;
/// `max_hlc` is display/cache metadata and never proves causal dominance.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarFoldedCheckpoint {
    pub event_ids: Vec<EventId>,
    pub event_set_digest: Hash,
    pub max_hlc: Hlc,
}

/// Counterpart: `sidecar-exchange-projection.schema.json#/$defs/source_track_ref`.
/// Track coordinate of the source-routed exchange. The same closed shape backs
/// sidecar-exchange-projection.schema.json#/$defs/source_track_ref and
/// sidecar-event-exchange-binding.schema.json#/$defs/request_context/
/// properties/source_track_ref.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarSourceTrackRef {
    pub realm_id: RealmId,
    pub strand_id: StrandId,
    pub track_name: String,
}

/// Counterpart:
/// `agent-operations.schema.json#/$defs/sidecar_participant_authority_preimage/properties/
/// desired_agents/items`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarParticipantAuthorityAgent {
    pub agent_account_id: AccountId,
    #[serde(rename = "agent_join_event_id")]
    pub agent_join_event_ref: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub admission_generation: u64,
}

/// Counterpart: `agent-operations.schema.json#/$defs/sidecar_mls_context`.
/// MLS coordinates of one Sidecar scope. The MLS scope is plaintext before its
/// own accepted `ak.mls.genesis` and irreversibly activates to standard
/// RFC 9420 afterwards.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarMlsContext {
    pub participant_authority_digest: Hash,
    pub mls_group_id: arkret_wire::MlsGroupId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub epoch: u64,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: EventId,
    pub current_controller_device_ready: bool,
}

/// Counterpart:
/// `current-state.schema.json#/$defs/sidecar_exchange_controls_value/properties/assertions/items`.
/// One accepted encrypted control carrier, identified by the Event's only
/// registered keyed-set write (`current-state.schema.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarExchangeControlAssertion {
    pub tag_id: arkret_models_kernel::exact_current_state::CanonicalEventDot,
    pub value: crate::events_payloads::sidecar::SidecarExchangeControlPayload,
}

/// Counterpart: `sidecar-exchange-control.schema.json`.
/// Closed plaintext encrypted inside the payload of
/// `ak.sidecar.exchange.control`. Only the Sidecar controller may author
/// this durable private-Strand Event; it is the sole source of coordinator
/// reassignment and terminal exchange state.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarExchangeControl {
    pub schema: String,
    pub exchange_id: String,
    pub request_event_id: EventId,
    pub basis_event_ids: Vec<EventId>,
    pub action: SidecarExchangeAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub response_event_ids: Option<Vec<EventId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub failure_reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub expected_coordinator_agent_id: Option<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub coordinator_agent_id: Option<DidCoreId>,
}

/// Counterpart: `sidecar-exchange-projection.schema.json`.
/// Disposable controller-device-local cache for one source-routed native
/// Sidecar exchange. Every member is a deterministic fold of accepted
/// Sidecar-scoped Events: this is not wire truth, not Account Data, never
/// merged across devices, and may always be deleted and rebuilt.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarExchangeProjection {
    pub schema: String,
    pub controller_account_id: AccountId,
    pub realm_id: RealmId,
    pub exchange_id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub source_track_ref: Option<SidecarSourceTrackRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub source_event_id: Option<EventId>,
    pub source_hlc: Hlc,
    pub client_order_key: String,
    pub addressed_agent_ids: Vec<DidCoreId>,
    pub coordinator_agent_id: DidCoreId,
    pub coordinator_assignment_event_id: EventId,
    pub participating_agent_ids: Vec<DidCoreId>,
    pub private_request_event_id: EventId,
    pub user_facing_response_event_ids: Vec<EventId>,
    pub status: SidecarExchangeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub failure_reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub terminal_event_id: Option<EventId>,
    pub folded_checkpoint: SidecarFoldedCheckpoint,
    pub strand_id: StrandId,
}

/// Counterpart: `sidecar-event-exchange-binding.schema.json`.
/// Closed typed binding tying one native-Sidecar-scoped Message event to one
/// source-routed exchange. It is legal only inside encrypted metadata plaintext
/// of an event whose `scope_ref.kind` is `sidecar`, and it is the only
/// normative way to declare an explicit user-facing response; invalid or absent
/// bindings are non-echo.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarEventExchangeBinding {
    pub schema: String,
    pub exchange_id: String,
    pub role: SidecarExchangeRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub request_event_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "exchange_completed")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub completes_exchange: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub coordinator_assignment_event_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub request_context: Option<SidecarExchangeRequestContext>,
}

/// Counterpart: `sidecar-event-exchange-binding.schema.json#/$defs/request_context`.
/// Write-once exchange identity carried only on `role=request`. Any controller
/// device rebuilding the projection copies these values verbatim, so
/// cross-device bit-identity is anchored to the accepted request Event instead
/// of device-local state.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarExchangeRequestContext {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub source_track_ref: Option<SidecarSourceTrackRef>,
    pub source_hlc: Hlc,
    pub client_order_key: String,
    pub addressed_agent_ids: Vec<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub coordinator_agent_id: Option<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub source_event_id: Option<EventId>,
}

/// Counterpart:
/// `agent-operations.schema.json#/$defs/sidecar_view/properties/effective_endpoints/items`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarEffectiveEndpoint {
    pub agent_account_id: AccountId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub admission_generation: u64,
    pub endpoint: arkret_wire::EndpointId,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: EventId,
    pub history_floor: u64,
}

/// Counterpart: `agent-operations.schema.json#/$defs/sidecar_current_permission`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarCurrentPermission {
    pub agent_account_id: AccountId,
    pub controller_join_event_id: EventId,
    pub agent_join_event_id: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub admission_generation: u64,
    pub permission_commit_id: arkret_wire::StreamCommitId,
    pub reply_allowed: bool,
    pub call_initiate_allowed: bool,
    pub allowed_call_media: crate::call_invitation::CallInvitationMedia,
    pub recording_allowed: bool,
    pub transcription_allowed: bool,
}
