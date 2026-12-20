// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/account-data-encrypted-value.schema.json
// Input: schemas/account-operations.schema.json
// Input: schemas/decimal-integers.schema.json
// Input: schemas/event-payload.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `event-payload.schema.json#/$defs/account_data_set_payload`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/account_data_set_payload`.
///
/// This is the canonical Event payload for `ak.account_data.set`. The
/// unified actor-private submit operation carries the exact signed Event.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "AccountDataSetPayloadWire")]
#[serde(deny_unknown_fields)]
pub struct AccountDataSetPayload {
    pub key: NonEmptyString,
    #[serde(default, skip_serializing_if = "AccountDataBody::is_absent")]
    pub body: AccountDataBody,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub encrypted_payload: Option<arkret_models_crypto::AccountDataEncryptedValue>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tombstone: bool,
    #[serde(with = "arkret_canonical::serde_helpers::nonnegative_int64_decimal")]
    pub expected_server_revision: u64,
}
