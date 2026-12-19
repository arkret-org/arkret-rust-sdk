// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
// Input: schemas/authenticated-signer-resolution-evidence.schema.json
// Input: schemas/common-ids.schema.json
// Input: schemas/time.schema.json
// Bindings: tools/closed-model-bindings.json

/// Counterpart: `authenticated-signer-resolution-evidence.schema.json#/$defs/base`.
/// Content-addressed signer resolution evidence.
///
/// `authority_commit_id` is the single revision coordinate: the evidence
/// asserts the binding as of that committed revision and carries no window,
/// no frontier, and no reusable grant. A consumer that needs a later binding
/// resolves again; it never extrapolates this one forward.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AuthenticatedSignerResolutionEvidence {
    pub signer_kind: AuthenticatedSignerKind,
    pub subject_id: DidCoreId,
    pub verification_method: DidUrl,
    pub public_key_jwk: NonEmptyJsonObject,
    pub authority_commit_id: StreamCommitId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub resolved_at: Timestamp,
}
