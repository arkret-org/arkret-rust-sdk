// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/account-operations.schema.json
// Input: schemas/authenticated-signer-resolution-evidence.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/keys-operations.schema.json
// Input: schemas/recovery-authority.schema.json
// Input: schemas/recovery-session.schema.json
// Input: schemas/string-profiles.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart:
/// `keys-operations.schema.json#/$defs/verified_device_projection/properties/authorization_window`.
/// Exact original device grant window, independent of current-query cache TTL.
/// `keys-operations.schema.json#/$defs/verified_device_projection/properties/
/// authorization_window`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthorizationWindow {
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub not_before: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
}

/// Counterpart: `keys-operations.schema.json#/$defs/endpoint_liveness_attestation`.
/// Closed 6+1 field origin-Station endpoint liveness attestation
/// (`ak.endpoint_liveness_attestation.v1`).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointLivenessAttestation {
    pub endpoint_bundle_id: arkret_wire::EndpointAuthBundleId,
    pub device_authorize_event_id: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub owner_transfer_acceptance_intent_digest: Option<Hash>,
    pub verification_method: DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::signature_64")]
    pub signature: arkret_wire::Base64UrlString,
}

/// Counterpart: `keys-operations.schema.json#/$defs/verified_device_projection`.
/// Restricted device projection a client receives from its *own* authenticated
/// Station on the self `keys/query` surface.
///
/// The values are the ones the returning Station read out of the origin
/// Station's verified [`DeviceProjectionAttestation`]. The row therefore
/// carries no origin proof and no wrapper whose only job was to verify that
/// proof, and a client MUST NOT treat this projection as portable evidence
/// about the origin. `account_id` and `device_id` are deliberately absent:
/// they are the enclosing [`QueryAccountDeviceEntry::account_id`] and the
/// `device_keys` map key, and the returning Station MUST have checked that the
/// verified attestation named exactly that pair before projecting the row.
/// Mirrors `keys-operations.schema.json#/$defs/verified_device_projection`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedDeviceProjection {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub device_signing_key_did: DidKey,
    pub hpke_key: NonEmptyString,
    pub device_authorize_event_id: EventId,
    pub authorized_device_generation: u64,
    #[serde(with = "active_device")]
    pub device_status: DeviceStatus,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub authorization_window: DeviceAuthorizationWindow,
}

/// Counterpart: `keys-operations.schema.json#/$defs/device_key_view`.
/// Per-`(account_id, device_id)` entry in [`KeysQueryResponseBody::device_keys`],
/// the client-facing self surface.
///
/// Every field is required. A device whose generation is fenced or conflicted,
/// or which is revoked, is not degraded into a partial row: it is omitted from
/// `device_keys` or reported through the non-enumerating `failures` shape, so
/// an incomplete row can never be mistaken for a usable one. `account_id` and
/// `device_id` are the map keys, not row fields. This is deliberately a
/// different type from [`PeerDeviceKeyView`]: the client's Station already
/// verified the origin attestation, so the client gets the restricted
/// projection and never the origin proof. Mirrors
/// `keys-operations.schema.json#/$defs/device_key_view`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceKeyView {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "signer_evidence_id")]
    pub signer_evidence_ref: Option<arkret_wire::SignerEvidenceRef>,
    pub trust_algorithms: Vec<NonEmptyString>,
    pub device_projection: VerifiedDeviceProjection,
    pub endpoint_bundle_id: arkret_wire::EndpointAuthBundleId,
}

/// Counterpart: `keys-operations.schema.json#/$defs/peer_device_key_view`.
/// Per-`(account_id, device_id)` entry in
/// [`PeerKeysQueryResponseBody::device_keys`], the Station-to-Station surface.
///
/// Every returned row is complete and attested: the origin Station signs the
/// exact projection, so the requesting Station can verify the row itself. A
/// Station MUST NOT turn an unverified peer row into a client result by
/// dropping its proof. Mirrors
/// `keys-operations.schema.json#/$defs/peer_device_key_view`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerDeviceKeyView {
    #[serde(rename = "signer_evidence_id")]
    pub signer_evidence_ref: arkret_wire::SignerEvidenceRef,
    pub trust_algorithms: Vec<NonEmptyString>,
    pub endpoint_liveness_attestation: EndpointLivenessAttestation,
    pub endpoint_bundle_id: arkret_wire::EndpointAuthBundleId,
}

/// Counterpart: `keys-operations.schema.json#/$defs/query_account_device_entries/items`.
/// One self-surface device-key result group per exact `AccountId`. Item of
/// `keys-operations.schema.json#/$defs/query_account_device_entries/items`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryAccountDeviceEntry {
    pub account_id: AccountId,
    pub device_keys: DeviceKeyViews,
}

/// Counterpart: `keys-operations.schema.json#/$defs/peer_query_account_device_entries/items`.
/// One Station-to-Station device-key result group per exact `AccountId`. Item
/// of `keys-operations.schema.json#/$defs/peer_query_account_device_entries/items`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerQueryAccountDeviceEntry {
    pub account_id: AccountId,
    pub device_keys: PeerDeviceKeyViews,
}
