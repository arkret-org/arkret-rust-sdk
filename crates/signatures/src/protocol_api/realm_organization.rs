//! Organization-side statement signing helper (A3).
//!
//! The verifier (coland's `verify_realm_organization_proof_signature`) decodes
//! `authorization.proof` with base64url (no padding) and runs
//! `verify_strict(signing_bytes, signature)` where `signing_bytes` come from
//! [`realm_organization_statement_signing_bytes`]. This
//! helper produces the byte-symmetric counterpart: a detached Ed25519 signature
//! over those same `signing_bytes`, base64url-unpadded encoded, set as the
//! `authorization.proof` `SignatureMaterial::NonEmptyString`.

use arkret_canonical::base64url::base64url_encode;
use arkret_models_kernel::events_payloads::realm::{
    RealmOrganizationPayload, realm_organization_statement_signing_bytes,
};
use arkret_models_kernel::events_payloads::signature::SignatureMaterial;
use arkret_wire::NonEmptyString;
use ed25519_dalek::{Signer, SigningKey};

use crate::{Error, Result};

/// Sign `payload` with `signing_key` and return a clone whose
/// `authorization.proof` carries the detached Ed25519 signature.
///
/// The signature is computed over
/// [`realm_organization_statement_signing_bytes`] and
/// encoded with base64url (no padding), so it round-trips through coland's
/// `verify_realm_organization_proof_signature` (which decodes with
/// `URL_SAFE_NO_PAD` and calls `verify_strict` over the same bytes).
///
/// `signing_key` MUST correspond to the verification method named in
/// `payload.authorization.verification_method` and resolvable from the
/// `organization_id` DID document; this helper does not check that binding —
/// the verifier does.
pub fn realm_organization_statement_sign(
    realm_id: &arkret_wire::RealmId,
    payload: &RealmOrganizationPayload,
    signing_key: &SigningKey,
) -> Result<RealmOrganizationPayload> {
    let signing_bytes = realm_organization_statement_signing_bytes(realm_id, payload)?;
    let signature = signing_key.sign(&signing_bytes);
    let proof = NonEmptyString::new(base64url_encode(signature.to_bytes()))
        .map_err(|reason| Error::Protocol(reason.to_owned()))?;
    let mut signed = payload.clone();
    signed.authorization.proof = SignatureMaterial::NonEmptyString(
        NonEmptyString::new(proof)
            .map_err(|error| Error::Protocol(format!("invalid organization proof: {error}")))?,
    );
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use arkret_canonical::Timestamp;
    use arkret_canonical::base64url::base64url_decode;
    use arkret_models_kernel::events_payloads::realm::{
        RealmOrganizationAuthorization, RealmOrganizationControlScope, RealmOrganizationIssuerRole,
        RealmOrganizationRelationship, RealmOrganizationStatus,
    };
    use arkret_wire::{DidCoreId, RealmId};

    use super::*;

    fn realm_id() -> RealmId {
        RealmId::new("ak:realm:AVFSR4O2uTcP6zGsyewp0OdaGeDZBXQAUZ9VIEKLSXYo").unwrap()
    }

    fn org_principal() -> DidCoreId {
        DidCoreId::new("ak:did_core:webvh:z6mkfixtureorg1").unwrap()
    }

    fn org_actor() -> DidCoreId {
        DidCoreId::new("ak:did_core:webvh:z6mkfixtureorg1").unwrap()
    }

    fn now() -> Timestamp {
        Timestamp::from_utc_calendar(2026, 6, 25, 12, 0, 0).unwrap()
    }

    fn payload() -> RealmOrganizationPayload {
        RealmOrganizationPayload {
            statement_handle: "org-stmt-1".to_owned(),
            organization_id: org_principal(),
            relationship: RealmOrganizationRelationship::Owner,
            status: RealmOrganizationStatus::Active,
            control_scopes: vec![
                RealmOrganizationControlScope::OfficialBadge,
                RealmOrganizationControlScope::RealmAdmin,
            ],
            issued_at: now(),
            not_before: None,
            expires_at: None,
            supersedes_statement_handle: None,
            revokes_statement_handle: None,
            stream_commit_ref: None,
            organization_policy_ref: None,
            authorization: RealmOrganizationAuthorization {
                issuer_id: org_actor(),
                issuer_role: RealmOrganizationIssuerRole::Organization,
                verification_method: arkret_wire::DidUrl::new(
                    "did:webvh:example.test:orgs:org1#k1",
                )
                .unwrap(),
                delegation_ref: None,
                executed_by: None,
                signed_at: now(),
                // Placeholder proof; replaced by the signer.
                proof: SignatureMaterial::NonEmptyString(
                    NonEmptyString::new("placeholder").unwrap(),
                ),
            },
        }
    }

    /// Sign, then re-derive the signing bytes and verify with `verify_strict`
    /// over the verifying key — exactly the path coland's verifier runs.
    #[test]
    fn sign_round_trips_through_coland_verifier_shape() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = signing_key.verifying_key();

        let signed = realm_organization_statement_sign(&realm_id(), &payload(), &signing_key)
            .expect("sign ok");

        let proof_b64 = match &signed.authorization.proof {
            SignatureMaterial::NonEmptyString(value) => value.clone(),
            SignatureMaterial::Variant1(_) => panic!("expected detached signature string"),
        };
        let sig_bytes = base64url_decode(proof_b64.trim()).expect("base64url decode");
        let signature =
            ed25519_dalek::Signature::from_slice(&sig_bytes).expect("64-byte signature");

        let signing_bytes = realm_organization_statement_signing_bytes(&realm_id(), &signed)
            .expect("signing bytes");
        verifying_key
            .verify_strict(&signing_bytes, &signature)
            .expect("verify_strict must pass");
    }

    #[test]
    fn proof_is_unpadded_url_safe_base64() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let signed =
            realm_organization_statement_sign(&realm_id(), &payload(), &signing_key).unwrap();
        let proof = match &signed.authorization.proof {
            SignatureMaterial::NonEmptyString(value) => value.clone(),
            SignatureMaterial::Variant1(_) => unreachable!(),
        };
        assert!(!proof.contains('='), "base64url is unpadded");
        assert!(
            !proof.contains('+') && !proof.contains('/'),
            "URL-safe alphabet"
        );
        // A 64-byte signature encodes to 86 base64url chars (no padding).
        assert_eq!(proof.len(), 86);
    }

    #[test]
    fn signing_does_not_mutate_input_except_proof() {
        let signing_key = SigningKey::from_bytes(&[3u8; 32]);
        let original = payload();
        let signed =
            realm_organization_statement_sign(&realm_id(), &original, &signing_key).unwrap();
        assert_eq!(signed.statement_handle, original.statement_handle);
        assert_eq!(
            signed.authorization.verification_method,
            original.authorization.verification_method
        );
    }
    #[test]
    fn direct_statement_handles_are_validated_before_signing_without_literal_changes() {
        let signing_key = SigningKey::from_bytes(&[23; 32]);
        for field in [
            "statement_handle",
            "supersedes_statement_handle",
            "revokes_statement_handle",
        ] {
            for literal in [
                " ".to_owned(),
                "é".to_owned(),
                "🦀".repeat(256),
                String::new(),
                "ak:statement:invalid".into(),
                "🦀".repeat(257),
            ] {
                let mut input = payload();
                match field {
                    "statement_handle" => input.statement_handle = literal.clone(),
                    "supersedes_statement_handle" => {
                        input.supersedes_statement_handle = Some(literal.clone())
                    }
                    _ => input.revokes_statement_handle = Some(literal.clone()),
                }
                let signed = realm_organization_statement_sign(&realm_id(), &input, &signing_key);
                if arkret_wire::validate_bounded_non_typed_identifier(&literal, 256).is_err() {
                    assert!(signed.is_err());
                    assert!(
                        realm_organization_statement_signing_bytes(&realm_id(), &input).is_err()
                    );
                    continue;
                }
                if !arkret_canonical::canonical::is_nfc(&literal) {
                    input.validate().unwrap();
                    assert_eq!(serde_json::to_value(&input).unwrap()[field], literal);
                    assert!(signed.unwrap_err().to_string().contains("Unicode NFC"));
                    continue;
                }
                let signed = signed.unwrap();
                let bytes =
                    realm_organization_statement_signing_bytes(&realm_id(), &signed).unwrap();
                let transcript: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(transcript[field], literal);
                let SignatureMaterial::NonEmptyString(proof) = &signed.authorization.proof else {
                    panic!("detached signature")
                };
                let signature = ed25519_dalek::Signature::from_slice(
                    &base64url_decode(proof.as_str()).unwrap(),
                )
                .unwrap();
                signing_key
                    .verifying_key()
                    .verify_strict(&bytes, &signature)
                    .unwrap();
            }
        }
    }
}
