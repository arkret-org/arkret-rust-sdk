//! Public Push Gateway installation-receipt verification.

use arkret_push::{PushRegistrationHandoffRequestBody, PushRegistrationInstallationReceipt};
use arkret_wire::{DidCoreId, WireError};
use ed25519_dalek::VerifyingKey;

use crate::PublicKeyMaterial;

/// Verify a Gateway's durable receipt for one exact registration handoff.
///
/// The caller resolves `receipt.proof.verification_method` through the
/// authenticated Gateway DID history effective at `receipt.stored_at` and
/// supplies that exact Ed25519 key. This helper first validates every closed
/// request/receipt/proof binding and only then checks the Ed25519 signature. Keeping
/// that order prevents a valid signature from authenticating a receipt whose
/// echoed request, source Station, destination Gateway, or proof metadata has
/// drifted.
pub fn verify_push_registration_installation_receipt(
    receipt: &PushRegistrationInstallationReceipt,
    request: &PushRegistrationHandoffRequestBody,
    source_station_id: &DidCoreId,
    destination_gateway_id: &DidCoreId,
    verifying_key: &VerifyingKey,
) -> Result<(), WireError> {
    receipt.validate_for_handoff(request, source_station_id, destination_gateway_id)?;
    let binding = receipt.proof_binding_bytes()?;
    crate::verify_ed25519_payload_proof(
        &receipt.proof,
        &binding,
        &PublicKeyMaterial::Ed25519Raw {
            bytes: verifying_key.to_bytes().to_vec(),
        },
    )
    .map_err(|_| {
        WireError::Protocol(
            "push registration installation receipt signature is invalid".to_owned(),
        )
    })
}

#[cfg(test)]
mod tests {
    use arkret_push::{PushRegistrationHandoffState, PushRegistrationId};
    use arkret_wire::{Audience, Did, DidUrl, Hash, PayloadProof, project_did_to_core_id};
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    use super::*;
    use crate::sign_native_ed25519;

    fn fixture() -> (
        PushRegistrationHandoffRequestBody,
        PushRegistrationInstallationReceipt,
        DidCoreId,
        DidCoreId,
        SigningKey,
    ) {
        let request: PushRegistrationHandoffRequestBody = serde_json::from_value(json!({
            "push_registration_handle": "registration_0123456789abcdef",
            "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "state": "active",
            "push_key": "provider-secret",
            "platform": "apns",
            "visible_notification_opted_in": false
        }))
        .unwrap();
        let source_station_id =
            project_did_to_core_id(&Did::new("did:web:source.example").unwrap()).unwrap();
        let destination_gateway_id =
            project_did_to_core_id(&Did::new("did:web:gateway.example").unwrap()).unwrap();
        let stored_at = "2026-09-20T12:34:56Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let mut receipt = PushRegistrationInstallationReceipt {
            push_registration_handle: request.push_registration_handle().clone(),
            push_target_id: request.push_target_id().clone(),
            state: PushRegistrationHandoffState::Active,
            request_digest: request.request_digest().unwrap(),
            source_station_id: source_station_id.clone(),
            destination_gateway_id: destination_gateway_id.clone(),
            stored_at,
            proof: PayloadProof {
                verification_method: DidUrl::new("did:web:gateway.example#push-receipt-key")
                    .unwrap(),
                payload_digest: Some(Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap()),
                created_at: stored_at,
                domain: None,
                audience: Some(Audience::Single(source_station_id.as_str().to_owned())),
                proof_purpose: None,
                signature: Some("A".repeat(86)),
            },
        };
        receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
        let signing_key = SigningKey::from_bytes(&[61; 32]);
        receipt.proof.signature = Some(sign_native_ed25519(
            &signing_key,
            &receipt.proof_binding_bytes().unwrap(),
        ));
        (
            request,
            receipt,
            source_station_id,
            destination_gateway_id,
            signing_key,
        )
    }

    #[test]
    fn verifies_exact_handoff_before_accepting_gateway_signature() {
        let (request, receipt, source, destination, signing_key) = fixture();
        verify_push_registration_installation_receipt(
            &receipt,
            &request,
            &source,
            &destination,
            &signing_key.verifying_key(),
        )
        .unwrap();
    }

    #[test]
    fn rejects_binding_tampering_before_signature_verification() {
        let (request, mut receipt, source, destination, signing_key) = fixture();
        receipt.push_registration_handle =
            PushRegistrationId::new("other_registration_0123456789").unwrap();
        let sig = receipt.proof.signature.as_mut().unwrap();
        let first = sig.remove(0);
        sig.insert(0, if first == 'A' { 'B' } else { 'A' });
        receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
        let error = verify_push_registration_installation_receipt(
            &receipt,
            &request,
            &source,
            &destination,
            &signing_key.verifying_key(),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not bind the exact handoff"),
            "binding validation must fail before JWS verification: {error}"
        );
    }

    #[test]
    fn rejects_signature_tampering_and_wrong_gateway_key() {
        let (request, mut receipt, source, destination, signing_key) = fixture();
        let sig = receipt.proof.signature.as_mut().unwrap();
        let first = sig.remove(0);
        sig.insert(0, if first == 'A' { 'B' } else { 'A' });
        assert!(
            verify_push_registration_installation_receipt(
                &receipt,
                &request,
                &source,
                &destination,
                &signing_key.verifying_key(),
            )
            .is_err()
        );

        let (_, receipt, ..) = fixture();
        let wrong_key = SigningKey::from_bytes(&[62; 32]);
        assert!(
            verify_push_registration_installation_receipt(
                &receipt,
                &request,
                &source,
                &destination,
                &wrong_key.verifying_key(),
            )
            .is_err()
        );
    }
}
