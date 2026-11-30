// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/mls-roster-authority.schema.json
// sha256=726e343f84980e05a6c0d0032fd59f662dd6afe032b751a3d20a53899b33f60c
//
// Bindings: tools/closed-model-bindings.json
// sha256=a24aff3c54738ead889e2070bd1a6353cf39d202a75370ac7d7832f90ea74c9b

/// Counterpart: `mls-roster-authority.schema.json#/$defs/roster_recovery_signing_key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsRosterRecoverySigningKey {
    pub record_digest: Hash,
    pub public_key_base64url: Base64UrlString,
}
