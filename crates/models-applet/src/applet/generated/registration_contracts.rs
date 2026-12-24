// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/account-operations.schema.json
// Input: schemas/applet-registration-epoch-evidence.schema.json
// Input: schemas/applet-registration-epoch-transcript.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/string-profiles.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `applet-registration-epoch-transcript.schema.json#/$defs/did_method_version`.
/// Method-specific version evidence captured with an Applet registration
/// epoch (`applet-registration-epoch-transcript.schema.json#/$defs/did_method_version`).
///
/// Only the versioned `did:webvh` and `did:key` adapters are accepted: a
/// `did:key` carries its synthetic immutable `version_id`, and a `did:webvh`
/// carries `version_id`, `version_created_at`, or both. `unversioned_refetch` is
/// always `false`, because a `did:web` current snapshot cannot support
/// historical producer verification. Deserialization enforces the same
/// closed shape.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AppletDidMethodVersionEvidence {
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub version_id: Option<String>,
    #[serde(
        default,
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_created_at: Option<Timestamp>,
    #[serde(rename = "unversioned_refetch_performed")]
    pub unversioned_refetch: bool,
}

/// Counterpart: `applet-registration-epoch-evidence.schema.json`.
/// Captured DID-document and signing-key evidence for an Applet registration
/// epoch. Reducers expand this snapshot when checking delegated Applet grants
/// and fail closed if the service DID document or accepted signing key set no
/// longer matches the install-time epoch.
///
/// Deserialization enforces the closed
/// `applet-registration-epoch-evidence.schema.json` shape: `did` is a bare
/// `did:webvh` or `did:key` whose method equals
/// `method_version_evidence.method`, and `accepted_signing_keys` is
/// `minItems: 1` / `uniqueItems: true`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AppletRegistrationEpochEvidence {
    pub did: Did,
    pub document_digest: Hash,
    pub method_version_evidence: AppletDidMethodVersionEvidence,
    pub accepted_signing_keys: Vec<AppletAcceptedSigningKeyEvidence>,
}
