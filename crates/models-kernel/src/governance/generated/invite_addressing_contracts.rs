// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/authority-commit-operations.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/endpoint-auth-bundle.schema.json
// Input: schemas/event-envelope.schema.json
// Input: schemas/invite-delivery-request.schema.json
// Input: schemas/invite-delivery.schema.json
// Input: schemas/stream-commit.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `invite-delivery.schema.json`.
/// Strong cell value for the `ak.account.invite_delivery` account-data key
/// ([`arkret_wire::AccountDataKey::ACCOUNT_INVITE_DELIVERY`]), whose wire
/// schema is `spec/v1/artifacts/schemas/invite-delivery.schema.json`
/// (`ak.schema.invite_delivery.v1`).
///
/// Actor-private plaintext carrier for delivered directed invites on the
/// notify branch (invite-addressing.md section 7), written by the recipient
/// Station through the delivery path. It carries invite references and
/// untrusted locator hints but no bearer credential. The cell is a bounded CAS register: at most
/// [`InviteDelivery::MAX_ENTRIES`] entries, at most one entry per
/// `invite_id` (a redelivery replaces the previous entry), expired entries
/// are purged on the next write and overflow evicts the oldest entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteDelivery {
    pub schema: String,
    pub delivery_entries: Vec<InviteDeliveryEntry>,
    #[serde(with = "canonical_timestamp")]
    pub updated_at: Timestamp,
}

/// Counterpart: `invite-delivery.schema.json#/$defs/delivery_entry`.
/// One delivered directed invite inside [`InviteDelivery`]
/// (`invite-delivery.schema.json#/$defs/delivery_entry`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteDeliveryEntry {
    pub invite_id: InviteId,
    pub realm_id: RealmId,
    pub inviter_account_id: AccountId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub authority_locator_hints: Vec<RealmJoinCandidate>,
    #[serde(with = "canonical_timestamp")]
    pub received_at: Timestamp,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: Timestamp,
}

/// Counterpart: `invite-delivery-request.schema.json`.
/// Private service-to-service invite delivery request
/// (`invite-delivery-request.schema.json`).
///
/// The current Realm governance Station emits it after committing the invite
/// Event. `invite_commit` is the Realm-stream authority commit of exactly that
/// Event; `authority_locator_hints` are untrusted discovery hints only. Field
/// declaration order is the schema `properties` order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteDeliveryRequestBody {
    pub schema: String,
    pub invite_event: Event,
    pub invite_commit: StreamCommit,
    pub producer_signer_fact: crate::authority_commit::AccountDeviceHistoricalSignerFact,
    pub authority_locator_hints: Vec<RealmJoinCandidate>,
    pub invite_address: InviteAddress,
    pub introduction_evidence: InviteDeliveryEvidence,
    #[serde(deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles")]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}
