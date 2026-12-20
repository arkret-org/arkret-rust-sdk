// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/common-ids.schema.json
// Input: schemas/consent-operations.schema.json
// Input: schemas/consent-private-operations.schema.json
// Input: schemas/decimal-integers.schema.json
// Input: schemas/holder-quarantine.schema.json
// Input: schemas/invite-delivery-request.schema.json
// Input: schemas/invite-delivery.schema.json
// Input: schemas/invite-receive-policy.schema.json
// Input: schemas/stream-commit.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/holder_session_context/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateHolderSessionContextKind {
    #[serde(rename = "holder_session")]
    HolderSession,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/holder_session_context`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateHolderSessionContext {
    pub kind: ConsentPrivateHolderSessionContextKind,
    pub actor_id: arkret_wire::ActorId,
    pub device_id: arkret_wire::DeviceId,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/station_context/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateStationContextKind {
    #[serde(rename = "station")]
    Station,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/station_context`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateStationContext {
    pub kind: ConsentPrivateStationContextKind,
    pub actor_id: arkret_wire::ActorId,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/proxy_request_body/properties/context`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ConsentPrivateContext {
    HolderSession(ConsentPrivateHolderSessionContext),
    Station(ConsentPrivateStationContext),
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/list_command/properties/body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateListBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub limit: Option<u32>,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/effects_command/properties/body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateEmptyBody {}

/// Counterpart: `consent-private-operations.schema.json#/$defs/list_command/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateListCommandKind {
    #[serde(rename = "list")]
    List,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/list_command`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateListCommand {
    pub kind: ConsentPrivateListCommandKind,
    pub body: ConsentPrivateListBody,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/effects_command/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateEffectsCommandKind {
    #[serde(rename = "effects")]
    Effects,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/effects_command`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateEffectsCommand {
    pub kind: ConsentPrivateEffectsCommandKind,
    pub body: ConsentPrivateEmptyBody,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/invite_policy_command/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateInvitePolicyCommandKind {
    #[serde(rename = "invite_policy")]
    InvitePolicy,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/invite_policy_command`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateInvitePolicyCommand {
    pub kind: ConsentPrivateInvitePolicyCommandKind,
    pub body: arkret_models_kernel::governance::invite_addressing::InviteReceivePolicy,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/invite_delivery_command/properties/body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateInviteDeliveryBody {
    pub notification_source_service_id: arkret_wire::DidCoreId,
    pub delivery: arkret_models_kernel::governance::invite_addressing::InviteDeliveryRequestBody,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/invite_delivery_command/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateInviteDeliveryCommandKind {
    #[serde(rename = "invite_delivery")]
    InviteDelivery,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/invite_delivery_command`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateInviteDeliveryCommand {
    pub kind: ConsentPrivateInviteDeliveryCommandKind,
    pub body: ConsentPrivateInviteDeliveryBody,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/request_command/properties/body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateRequestBody {
    pub requester_actor_id: arkret_wire::ActorId,
    pub request: crate::consent_operations::ConsentRequestRequestBody,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/request_command/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateRequestCommandKind {
    #[serde(rename = "request")]
    Request,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/request_command`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateRequestCommand {
    pub kind: ConsentPrivateRequestCommandKind,
    pub body: ConsentPrivateRequestBody,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/command`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
#[serde(untagged)]
pub enum ConsentPrivateCommand {
    List(ConsentPrivateListCommand),
    Effects(ConsentPrivateEffectsCommand),
    InvitePolicy(ConsentPrivateInvitePolicyCommand),
    InviteDelivery(ConsentPrivateInviteDeliveryCommand),
    Request(ConsentPrivateRequestCommand),
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/effects_response_body/properties/body/properties/
/// holder_quarantine/oneOf/0`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateHolderQuarantineCell {
    #[serde(with = "arkret_canonical::serde_helpers::positive_uint64_decimal")]
    pub revision: u64,
    pub content: arkret_models_kernel::governance::holder_quarantine::HolderQuarantine,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/effects_response_body/properties/body/properties/
/// invite_delivery/oneOf/0`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateInviteDeliveryCell {
    #[serde(with = "arkret_canonical::serde_helpers::positive_uint64_decimal")]
    pub revision: u64,
    pub content: arkret_models_kernel::governance::invite_addressing::InviteDelivery,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/effects_response_body/properties/body/properties/
/// invite_receive_policy/oneOf/0`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateInviteReceivePolicyCell {
    #[serde(with = "arkret_canonical::serde_helpers::positive_uint64_decimal")]
    pub revision: u64,
    pub content: arkret_models_kernel::governance::invite_addressing::InviteReceivePolicy,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/effects_response_body/properties/body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateEffects {
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub holder_quarantine: Option<ConsentPrivateHolderQuarantineCell>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub invite_delivery: Option<ConsentPrivateInviteDeliveryCell>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub invite_receive_policy: Option<ConsentPrivateInviteReceivePolicyCell>,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/list_response_body/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateListOutcomeKind {
    #[serde(rename = "list")]
    List,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/list_response_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateListResponseBody {
    pub kind: ConsentPrivateListOutcomeKind,
    pub body: crate::consent_operations::ConsentPage,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/effects_response_body/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateEffectsOutcomeKind {
    #[serde(rename = "effects")]
    Effects,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/effects_response_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateEffectsResponseBody {
    pub kind: ConsentPrivateEffectsOutcomeKind,
    pub body: ConsentPrivateEffects,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/invite_policy_response_body/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateInvitePolicyOutcomeKind {
    #[serde(rename = "invite_policy")]
    InvitePolicy,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/invite_policy_response_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateInvitePolicyResponseBody {
    pub kind: ConsentPrivateInvitePolicyOutcomeKind,
    pub body: ConsentPrivateInviteReceivePolicyCell,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/invite_delivery_response_body/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateInviteDeliveryOutcomeKind {
    #[serde(rename = "invite_delivery")]
    InviteDelivery,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/invite_delivery_response_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateInviteDeliveryResponseBody {
    pub kind: ConsentPrivateInviteDeliveryOutcomeKind,
    pub body: arkret_models_kernel::governance::invite_addressing::InviteDeliveryResponseBody,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/request_response_body/properties/kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateRequestOutcomeKind {
    #[serde(rename = "request")]
    Request,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/request_response_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateRequestResponseBody {
    pub kind: ConsentPrivateRequestOutcomeKind,
    pub body: crate::consent_operations::ConsentRequestResponseBody,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/command_response_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ConsentPrivateCommandResponseBody {
    List(ConsentPrivateListResponseBody),
    Effects(ConsentPrivateEffectsResponseBody),
    InvitePolicy(ConsentPrivateInvitePolicyResponseBody),
    InviteDelivery(ConsentPrivateInviteDeliveryResponseBody),
    Request(ConsentPrivateRequestResponseBody),
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/proxy_request_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateProxyRequestBody {
    pub holder_account_id: arkret_wire::AccountId,
    pub realm_id: arkret_wire::RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub nonce: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    pub context: ConsentPrivateContext,
    pub command: ConsentPrivateCommand,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/proxy_response_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateProxyResponseBody {
    pub request_digest: String,
    pub realm_id: arkret_wire::RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub effective_stream_head: arkret_wire::CommitStreamHead,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub evaluated_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    pub response_body: ConsentPrivateCommandResponseBody,
}

/// Counterpart:
/// `consent-private-operations.schema.json#/$defs/effects_publish_response_body/properties/status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsentPrivateEffectsPublishStatus {
    #[serde(rename = "applied")]
    Applied,
    #[serde(rename = "duplicate")]
    Duplicate,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/effects_publish_request_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateEffectsPublishRequestBody {
    pub holder_account_id: arkret_wire::AccountId,
    pub realm_id: arkret_wire::RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub nonce: String,
    pub effective_stream_head: arkret_wire::CommitStreamHead,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub evaluated_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    pub effects: ConsentPrivateEffects,
}

/// Counterpart: `consent-private-operations.schema.json#/$defs/effects_publish_response_body`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPrivateEffectsPublishResponseBody {
    pub request_digest: String,
    pub status: ConsentPrivateEffectsPublishStatus,
}
