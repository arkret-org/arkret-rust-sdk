//! Holder-only reconfirmation after generation change. A valid request never grants a session.
use arkret_canonical::Timestamp;
use arkret_wire::{
    DomainSeparationId, EndpointCapabilityCandidatePopInput,
    EndpointReconfirmationExchangeRequestBody as Exchange,
    EndpointReconfirmationResponseBody as Response, EndpointSubject, Hash, Result,
};

use super::{invalid, key_material, require_signature, transcript};

pub fn verify_exchange(request: &Exchange, now: Timestamp) -> Result<()> {
    request.account_id.validate()?;
    request.endpoint_subject.validate_shape()?;
    if matches!(
        request.endpoint_subject,
        EndpointSubject::EphemeralSession { .. }
    ) || !arkret_wire::protocol_time_tolerance_scenario_descriptor(
        arkret_wire::ProtocolTimeToleranceScenario::Reconfirmation,
    )
    .accepts_signed_offset_ms(request.issued_at.as_millisecond() - now.as_millisecond())
        || request.nonce.len() != 43
        || arkret_canonical::base64url_decode(&request.nonce)?.len() != 32
        || request
            .candidate_digest
            .as_ref()
            .is_some_and(|digest| !digest.as_str().starts_with("sha256:"))
        || request.candidate_pop_signature.as_ref().is_some_and(|pop| {
            arkret_canonical::base64url_decode(pop.as_str()).map_or(true, |bytes| bytes.len() != 64)
        })
        || request.candidate_digest.is_some() != request.candidate_pop_signature.is_some()
    {
        return Err(invalid(
            "invalid holder request identity, freshness, nonce or proof pair",
        ));
    }
    let bytes = transcript(
        DomainSeparationId::ENDPOINT_AUTH_RECONFIRMATION_HOLDER_V1,
        request,
        &["holder_signature"],
        false,
    )?;
    require_signature(
        &bytes,
        &request.holder_signature,
        &key_material(request.endpoint_subject.signing_key())?,
    )
}

#[cfg(feature = "signer")]
pub fn sign_exchange(
    account_id: arkret_wire::AccountId,
    endpoint_subject: EndpointSubject,
    issued_at: Timestamp,
    nonce: String,
    proof: Option<(arkret_wire::Hash, arkret_wire::Base64UrlString)>,
    key: &[u8; 32],
) -> Result<Exchange> {
    let (candidate_digest, candidate_pop_signature) = proof.unzip();
    #[derive(serde::Serialize)]
    struct Projection<'a> {
        account_id: &'a arkret_wire::AccountId,
        endpoint_subject: &'a EndpointSubject,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        issued_at: Timestamp,
        nonce: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        candidate_digest: Option<&'a arkret_wire::Hash>,
        #[serde(skip_serializing_if = "Option::is_none")]
        candidate_pop_signature: Option<&'a arkret_wire::Base64UrlString>,
    }
    let projection = Projection {
        account_id: &account_id,
        endpoint_subject: &endpoint_subject,
        issued_at,
        nonce: &nonce,
        candidate_digest: candidate_digest.as_ref(),
        candidate_pop_signature: candidate_pop_signature.as_ref(),
    };
    let input = transcript(
        DomainSeparationId::ENDPOINT_AUTH_RECONFIRMATION_HOLDER_V1,
        &projection,
        &[],
        false,
    )?;
    let holder_signature = super::sign_endpoint_input(&input, key)?;
    let request = Exchange {
        account_id,
        endpoint_subject,
        issued_at,
        nonce,
        holder_signature,
        candidate_digest,
        candidate_pop_signature,
    };
    verify_exchange(&request, issued_at)?;
    Ok(request)
}

pub fn candidate_pop_digest(candidate: &EndpointCapabilityCandidatePopInput) -> Result<Hash> {
    Ok(Hash::new(arkret_canonical::canonical_sha256(candidate)?)?)
}

pub fn candidate_pop_signing_input(
    candidate: &EndpointCapabilityCandidatePopInput,
) -> Result<Vec<u8>> {
    candidate.account_id.validate()?;
    candidate.endpoint_subject.validate_shape()?;
    if !(1..=9_007_199_254_740_991).contains(&candidate.device_generation) {
        return Err(invalid("invalid endpoint candidate generation"));
    }
    transcript(
        DomainSeparationId::ENDPOINT_AUTH_CAPABILITY_CANDIDATE_POP_V1,
        candidate,
        &[],
        false,
    )
}

/// Checks message bindings only. The consumer must verify the prefix against its own pins.
pub fn verify_response_binding(response: &Response, now: Timestamp) -> Result<()> {
    let candidate = &response.candidate;
    let signing_input = candidate_pop_signing_input(candidate)?;
    if candidate.device_generation < 2
        || !arkret_wire::protocol_time_tolerance_scenario_descriptor(
            arkret_wire::ProtocolTimeToleranceScenario::CandidateIssue,
        )
        .accepts_signed_offset_ms(
            candidate.candidate_issued_at.as_millisecond() - now.as_millisecond(),
        )
        || now - candidate.candidate_issued_at >= jiff::SignedDuration::from_secs(900)
    {
        return Err(invalid("stale or future candidate or rejected generation"));
    }
    let prefix = &response.current_endpoint_auth_bundle;
    prefix.validate_shape()?;
    if matches!(
        candidate.endpoint_subject,
        EndpointSubject::EphemeralSession { .. }
    ) || candidate.account_id != prefix.account_id
        || candidate_pop_digest(candidate)? != response.candidate_digest
        || prefix.generation_entries.len() as u64 != candidate.device_generation
        || !prefix.capability_certificates.is_empty()
    {
        return Err(invalid(
            "invalid survivor, candidate digest or anchor prefix",
        ));
    }
    if let Some(signature) = &response.candidate_pop_signature {
        require_signature(
            &signing_input,
            signature,
            &key_material(candidate.endpoint_subject.signing_key())?,
        )?;
    }
    Ok(())
}

#[cfg(all(test, feature = "signer"))]
mod tests {
    use arkret_wire::{AccountId, Base64UrlString, DeviceId, DidCoreId, EndpointSubject, Hash};

    use super::{sign_exchange, verify_exchange};
    #[test]
    fn holder_signature_binds_fresh_nonce_and_the_complete_proof_pair() {
        let account = AccountId::new(
            DidCoreId::new("ak:did_core:web:owner.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let seed = [37; 32];
        let bytes =
            |raw: &[u8]| Base64UrlString::new(arkret_canonical::base64url_encode(raw)).unwrap();
        let subject = EndpointSubject::HumanDevice {
            device_id: DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d").unwrap(),
            signing_key: bytes(
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .as_bytes(),
            ),
            hpke_key: bytes(&[79; 32]),
            algorithms: vec!["Ed25519".into(), "HPKE-X25519-HKDF-SHA256-AES128GCM".into()],
        };
        let at = "2026-12-16T12:34:56Z".parse().unwrap();
        let nonce = arkret_canonical::base64url_encode([18; 32]);
        let digest = Hash::new(arkret_canonical::sha256_digest(b"candidate")).unwrap();
        let mut read = sign_exchange(
            account.clone(),
            subject.clone(),
            at,
            nonce.clone(),
            None,
            &seed,
        )
        .unwrap();
        for delta in [-60, 60] {
            verify_exchange(&read, at + jiff::SignedDuration::from_secs(delta)).unwrap();
        }
        for delta in [-61, 61] {
            assert!(verify_exchange(&read, at + jiff::SignedDuration::from_secs(delta)).is_err());
        }
        read.nonce = arkret_canonical::base64url_encode([19; 32]);
        assert!(verify_exchange(&read, at).is_err());
        let mut send = sign_exchange(
            account,
            subject,
            at,
            nonce,
            Some((digest, bytes(&[12; 64]))),
            &seed,
        )
        .unwrap();
        send.candidate_pop_signature = Some(bytes(&[13; 64]));
        assert!(verify_exchange(&send, at).is_err());
        send.candidate_pop_signature = None;
        assert!(verify_exchange(&send, at).is_err());
    }
}
