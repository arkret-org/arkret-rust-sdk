// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/current-state.schema.json
// Input: schemas/event-payload.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `event-payload.schema.json#/$defs/realm_settings/properties/read_receipt_policy`.
/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/realm_settings/properties/
/// read_receipt_policy`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadReceiptPolicyPayload {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_optional"
    )]
    pub disclosure: Option<ReadReceiptDisclosure>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_optional"
    )]
    pub visibility: Option<ReadReceiptVisibility>,
}

/// Counterpart: `current-state.schema.json#/$defs/current_realm_settings`.
/// Verified current value of exactly one Realm scope. Call validate before consumption.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentRealmSettings {
    pub selector: CurrentSelector,
    pub revision: CurrentRevision,
    pub value: crate::events_payloads::RealmSettings,
}
