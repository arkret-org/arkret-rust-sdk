//! Verify dedicated Ed25519 signatures against the exact two device bindings.
use arkret_models_collaboration::contact_trust::{
    ContactComparison, ContactIntroduction, ContactVerificationDevice,
};
use arkret_wire::Base64UrlString;

use crate::{Error, PublicKeyMaterial, Result};

fn verify(
    device: &ContactVerificationDevice,
    input: &[u8],
    signature: &Base64UrlString,
) -> Result<()> {
    let bytes = arkret_canonical::base64url_decode(device.public_key_base64url.as_str())
        .map_err(|e| Error::Protocol(e.to_string()))?;
    crate::proof::verify_ed25519_raw_transcript_signature(
        input,
        signature.as_str(),
        &PublicKeyMaterial::Ed25519Raw { bytes },
    )
    .map_err(|e| Error::Protocol(e.to_string()))
}
pub fn verify_contact_comparison(value: &ContactComparison) -> Result<()> {
    verify(
        &value.core.request.reader,
        &value.core.reader_signing_bytes()?,
        &value.reader_signature,
    )?;
    verify(
        &value.core.request.peer,
        &value.core.peer_signing_bytes()?,
        &value.peer_signature,
    )
}
pub fn verify_contact_introduction(value: &ContactIntroduction) -> Result<()> {
    verify(
        &value.core.request.peer,
        &value.core.approver_signing_bytes()?,
        &value.approver_signature,
    )?;
    verify(
        &value.core.candidate,
        &value.core.candidate_signing_bytes()?,
        &value.candidate_signature,
    )
}
