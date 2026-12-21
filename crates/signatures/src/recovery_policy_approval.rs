use arkret_wire::recovery_policy_approval::{RecoveryPolicyApproval, RecoveryPolicyApprovalCore};
use ed25519_dalek::SigningKey;

use crate::{PublicKeyMaterial, SignerError, VerifierError};

pub fn sign_recovery_policy_approval(
    core: RecoveryPolicyApprovalCore,
    key: &SigningKey,
) -> Result<RecoveryPolicyApproval, SignerError> {
    let bytes = core
        .signing_bytes()
        .map_err(|error| SignerError::Backend(error.to_string()))?;
    let signature =
        arkret_canonical::base64url_encode(ed25519_dalek::Signer::sign(key, &bytes).to_bytes());
    Ok(RecoveryPolicyApproval { core, signature })
}

pub fn verify_recovery_policy_approval(
    approval: &RecoveryPolicyApproval,
    key: &PublicKeyMaterial,
) -> Result<(), VerifierError> {
    let bytes = approval
        .core
        .signing_bytes()
        .map_err(|error| VerifierError::Binding(error.to_string()))?;
    crate::verify_ed25519_raw_transcript_signature(&bytes, &approval.signature, key)
}
