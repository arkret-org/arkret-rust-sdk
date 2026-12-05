use arkret_wire::recovery_policy_approval::{RecoveryPolicyApproval, RecoveryPolicyApprovalCore};
use ed25519_dalek::SigningKey;

use crate::{PublicKeyMaterial, SignerError, VerifierError, sign_ed25519_detached_jws};

pub fn sign_recovery_policy_approval(
    core: RecoveryPolicyApprovalCore,
    key: &SigningKey,
) -> Result<RecoveryPolicyApproval, SignerError> {
    let bytes = core
        .signing_bytes()
        .map_err(|error| SignerError::Backend(error.to_string()))?;
    let signature = sign_ed25519_detached_jws(key, &bytes)?;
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
    crate::protocol_api::proof::verify_detached_jws_over(&approval.signature, &bytes, key)
}
