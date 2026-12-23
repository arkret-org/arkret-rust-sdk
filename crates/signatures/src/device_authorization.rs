use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;

use crate::proof::PublicKeyMaterial;
use crate::{Error, Result, verify_detached_ed25519_signature};

/// Verify the Ed25519 proof of possession over the SDK-owned device
/// authorization transcript.
pub fn verify_device_authorize_possession(
    payload: &DeviceAuthorizePayload,
    subject_account_id: &arkret_wire::AccountId,
) -> Result<()> {
    payload
        .validate_wire_constraints()
        .map_err(|reason| Error::Protocol(reason.to_owned()))?;
    let signature = device_authorize_signature_value(&payload.device_signature)?;
    let public_key = payload
        .device_public_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| Error::Protocol("device_authorize_device_public_key_invalid".to_owned()))?;
    let key = PublicKeyMaterial::Ed25519Multibase {
        value: public_key.to_owned(),
    };
    let transcript = payload.device_possession_signature_input(subject_account_id)?;
    if !verify_detached_ed25519_signature(&key, &transcript, signature) {
        return Err(Error::Protocol(
            "device_authorize_device_signature_invalid".to_owned(),
        ));
    }
    Ok(())
}

/// Verify the Realm Device proof against the full Realm identity and exact CAS transcript.
pub fn verify_realm_device_authorize_possession(
    payload: &DeviceAuthorizePayload,
    actor_id: &arkret_wire::ActorId,
) -> Result<()> {
    let transcript = payload.realm_device_possession_signature_input(actor_id)?;
    let signature = device_authorize_signature_value(&payload.device_signature)?;
    let key = PublicKeyMaterial::Ed25519Multibase {
        value: payload
            .device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .ok_or_else(|| Error::Protocol("invalid Realm Device public key".into()))?
            .to_owned(),
    };
    if !verify_detached_ed25519_signature(&key, &transcript, signature) {
        return Err(Error::Protocol(
            "Realm Device possession signature is invalid".into(),
        ));
    }
    Ok(())
}

fn device_authorize_signature_value(
    value: &arkret_models_kernel::events_payloads::signature::SignatureMaterial,
) -> Result<&str> {
    match value {
        arkret_models_kernel::events_payloads::signature::SignatureMaterial::NonEmptyString(
            value,
        ) => Some(value.as_str()),
        arkret_models_kernel::events_payloads::signature::SignatureMaterial::Variant1(value) => {
            value.get("signature").and_then(serde_json::Value::as_str)
        }
    }
    .ok_or_else(|| Error::Protocol("device_authorize_device_signature_invalid".to_owned()))
}

#[cfg(all(test, feature = "signer"))]
mod tests {
    use arkret_canonical::{Timestamp, base64url_encode, encode_multibase_base58btc};
    use arkret_wire::{AccountId, Base64UrlString, DeviceId, DidCoreId, EndpointSubject};
    use ed25519_dalek::SigningKey;
    use jiff::SignedDuration;

    use super::*;
    use crate::endpoint_auth::candidate::EndpointCapabilityProposal;
    use crate::endpoint_auth::sign_endpoint_input;

    #[test]
    fn reconfirmation_requires_exact_approved_candidate_and_old_endpoint_key() {
        let account = AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:webvh:z6mkfixture:station.example").unwrap(),
        );
        let device = DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap();
        let issuer = DeviceId::new("ak:device:01904100-0000-7000-8000-000000000002").unwrap();
        let public = |seed| {
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
        };
        let key = |bytes| Base64UrlString::new(base64url_encode(bytes)).unwrap();
        let now: Timestamp = "2026-12-16T08:00:00.000Z".parse().unwrap();
        let frozen = EndpointCapabilityProposal {
            account_id: account.clone(),
            device_generation: 2,
            delegation_depth: 1,
            issuer_device_id: issuer.clone(),
            endpoint_subject: EndpointSubject::HumanDevice {
                device_id: device.clone(),
                signing_key: key(public(3)),
                hpke_key: key([4; 32]),
                algorithms: vec!["Ed25519".to_owned()],
            },
            candidate_issued_at: now,
            not_before: now,
            expires_at: now + SignedDuration::from_hours((10) * 24),
        };
        let input = frozen.signing_input().unwrap();
        let mut different_path = frozen.clone();
        different_path.delegation_depth = 2;
        different_path.not_before = now - SignedDuration::from_secs(30);
        assert_eq!(input, different_path.signing_input().unwrap());
        assert_ne!(frozen.digest().unwrap(), different_path.digest().unwrap());
        assert!(
            frozen
                .validate_exchange(now + SignedDuration::from_secs(900), 2)
                .is_err()
        );
        let pop = sign_endpoint_input(&input, &[3; 32]).unwrap();
        let proof = frozen.clone().with_candidate_pop(pop.clone()).unwrap();
        let mut replaced = frozen.clone();
        replaced.device_generation += 1;
        assert!(proof.issuer_signing_input(&replaced, now).is_err());
        assert!(
            proof
                .issuer_signing_input(&frozen, now + SignedDuration::from_secs(901))
                .is_err()
        );
        let signed =
            sign_endpoint_input(&proof.issuer_signing_input(&frozen, now).unwrap(), &[5; 32])
                .unwrap();
        let cert = proof.finish(&frozen, now, &key(public(5)), signed).unwrap();
        let mut value = serde_json::json!({
            "device_id":device,"device_key_algorithm":"Ed25519","algorithms":["Ed25519"],
            "device_public_key_did":format!("did:key:{}",encode_multibase_base58btc([&[0xed,1][..],&public(3)].concat())),
            "hpke_key":encode_multibase_base58btc([&[0xec,1][..],&[4;32]].concat()),
            "authorized_by":issuer,"authorized_device_generation":2,
            "not_before":"2026-12-16T08:00:00.000Z","expires_at":"2026-12-26T08:00:00.000Z",
            "authorization_binding_kind":"reconfirmation","device_signature":pop,"endpoint_capability_certificate":cert,
        });
        let payload: DeviceAuthorizePayload = serde_json::from_value(value.clone()).unwrap();
        let capability = payload.endpoint_capability_certificate.as_ref().unwrap();
        let admit = |seconds, depth, parent, request| {
            capability.validate_first_acceptance(
                now + SignedDuration::from_secs(seconds),
                depth,
                parent,
                request,
            )
        };
        assert!(admit(899, 0, None, None).is_ok());
        assert!(admit(900, 0, None, None).is_err());
        assert!(admit(-1, 0, None, None).is_err());
        for (lead, ok) in [(60_000, true), (60_001, false)] {
            let cut = now - SignedDuration::from_millis(lead);
            assert_eq!(
                capability
                    .validate_approved_acceptance(cut, 0, None, None, Some(now))
                    .is_ok(),
                ok
            );
            assert!(!capability.effective_at(cut, Some(now - SignedDuration::from_secs(1))));
        }
        assert!(
            capability
                .validate_approved_acceptance(
                    now,
                    0,
                    Some(now + SignedDuration::from_secs(1)),
                    None,
                    Some(now)
                )
                .is_err()
        );
        assert!(admit(0, 1, None, None).is_err());
        assert!(admit(0, 0, Some(now), None).is_err());
        assert!(admit(0, 0, None, Some(now)).is_err());
        assert_eq!(
            payload.device_possession_signature_input(&account).unwrap(),
            input
        );
        verify_device_authorize_possession(&payload, &account).unwrap();
        for (name, wrong) in [
            (
                "pairing_challenge_transcript_digest",
                serde_json::json!(frozen.digest().unwrap()),
            ),
            (
                "device_signature",
                serde_json::json!(base64url_encode([7; 64])),
            ),
            ("authorized_device_generation", serde_json::json!(1)),
            ("expires_at", serde_json::json!(null)),
            (
                "hpke_key",
                serde_json::json!(encode_multibase_base58btc(
                    [&[0xec, 1][..], &[7; 32]].concat()
                )),
            ),
        ] {
            let mut other = value.clone();
            other[name] = wrong;
            assert!(
                serde_json::from_value::<DeviceAuthorizePayload>(other).is_err(),
                "{name}"
            );
        }
        value["endpoint_capability_certificate"]["candidate_pop_signature"] =
            serde_json::json!(base64url_encode([7; 64]));
        value["device_signature"] =
            value["endpoint_capability_certificate"]["candidate_pop_signature"].clone();
        let substituted: DeviceAuthorizePayload = serde_json::from_value(value).unwrap();
        assert!(verify_device_authorize_possession(&substituted, &account).is_err());
    }
}
