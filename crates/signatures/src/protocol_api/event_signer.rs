//! One-shot producer Event proof construction.

use arkret_canonical::{Timestamp, base64url_encode, canonical};
use arkret_wire::{Audience, AuthoredEvent, ProducerEventProof};

use crate::{Error, EventSigner, Result};

/// Optional producer-proof binding members.
#[derive(Clone, Debug, Default)]
pub struct SignEventOptions {
    pub domain: Option<String>,
    pub audience: Option<Audience>,
    pub created_at: Option<Timestamp>,
}

impl SignEventOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    pub fn with_audience(mut self, audience: Audience) -> Self {
        self.audience = Some(audience);
        self
    }

    pub fn with_created_at(mut self, created_at: Timestamp) -> Self {
        self.created_at = Some(created_at);
        self
    }
}

/// Sign the canonical producer-proof binding for an already finalized Event.
///
/// Event proofs authenticate producer bytes only. Realm acceptance and order
/// are authenticated separately by the governance Station's `StreamCommit`.
pub fn sign_event<S: EventSigner + ?Sized>(
    event: &mut AuthoredEvent,
    signer: &S,
    options: SignEventOptions,
) -> Result<()> {
    if signer.algorithm() != "Ed25519" {
        return Err(Error::Protocol(
            "Arkret v1 producer Event proofs require Ed25519".to_owned(),
        ));
    }
    let (mut proof, binding) = prepare_proof(event, signer.verification_method(), options)?;
    let signature = signer
        .sign_event_binding(&binding)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    proof.signature = Some(base64url_encode(signature));
    proof.validate()?;
    event.attach_proof(proof);
    Ok(())
}

/// Sign a finalized draft using an opaque, possibly asynchronous key.
pub async fn sign_event_with_provider<S: crate::TranscriptSigner + ?Sized>(
    event: &mut AuthoredEvent,
    signer: &S,
    options: SignEventOptions,
) -> Result<()> {
    let (mut proof, binding) = prepare_proof(event, signer.key_id(), options)?;
    let signature = crate::sign_checked(signer, &binding).await?;
    proof.signature = Some(base64url_encode(signature));
    proof.validate()?;
    event.attach_proof(proof);
    Ok(())
}

fn prepare_proof(
    event: &AuthoredEvent,
    method: &str,
    options: SignEventOptions,
) -> Result<(ProducerEventProof, Vec<u8>)> {
    event.verify_identity()?;
    let verification_method = arkret_wire::DidUrl::new(method.to_owned())
        .map_err(|error| Error::Protocol(error.to_owned()))?;
    if let Some(existing) = event
        .producer_proof
        .as_ref()
        .filter(|proof| proof.verification_method != verification_method)
    {
        return Err(Error::Protocol(format!(
            "Event already carries a producer proof for {}",
            existing.verification_method
        )));
    }

    let event_digest = arkret_wire::Hash::new(canonical::digest(
        event.digest_suite(),
        canonical::canonical_json_bytes(&event.digest_payload()?)?,
    ))?;
    let proof = ProducerEventProof {
        verification_method,
        created_at: canonical::normalize_timestamp_canonical(
            options.created_at.unwrap_or_else(Timestamp::now),
        ),
        domain: options.domain,
        audience: options.audience,
        proof_purpose: None,
        signature: None,
        jws: None,
    };
    let binding = proof.canonical_binding_bytes(&event_digest, &event.actor_id)?;
    Ok((proof, binding))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use arkret_wire::{ActorId, DidCoreId, Event, EventId, RealmId, ScopeRef};
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    use super::*;
    use crate::Ed25519DetachedJwsSigner;

    #[test]
    fn signs_current_minimal_event_shape() {
        let event_id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
        let realm_id = RealmId::from_event_id(&event_id);
        let event = Event {
            event_id,
            kind: "ak.message.create".into(),
            scope_ref: ScopeRef::Realm { realm_id },
            actor_id: ActorId::service(DidCoreId::new("ak:did_core:web:alice.example").unwrap()),
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            created_at: Timestamp::from_utc_calendar(2026, 9, 16, 0, 0, 0).unwrap(),
            semantic_refs: Vec::new(),
            payload: BTreeMap::from([("body".to_owned(), json!("hello"))]),
            producer_proof: None,
        };
        let mut authored =
            AuthoredEvent::finalize_with_digest_suite(event, arkret_canonical::DigestSuite::Sha256)
                .unwrap();
        let signer = Ed25519DetachedJwsSigner::new(
            SigningKey::from_bytes(&[9; 32]),
            "did:web:alice.example#key-1",
        );
        let options = SignEventOptions::new().with_created_at(authored.created_at);
        let mut asynchronous = authored.clone();
        sign_event(&mut authored, &signer, options.clone()).unwrap();
        let proof = authored.producer_proof.as_ref().unwrap();
        let digest = arkret_wire::Hash::new(
            canonical::canonical_sha256(&authored.digest_payload().unwrap()).unwrap(),
        )
        .unwrap();
        let binding = proof
            .canonical_binding_bytes(&digest, &authored.actor_id)
            .unwrap();
        assert_eq!(
            proof.ed25519_signature().unwrap(),
            signer.sign_raw_base64url(&binding)
        );
        let public_key = crate::PublicKeyMaterial::Ed25519Raw {
            bytes: signer.verifying_key().to_bytes().to_vec(),
        };
        crate::verify_event_producer_proof(authored.event(), &public_key, authored.digest_suite())
            .unwrap();
        {
            // The in-memory provider completes immediately.
            let mut task = std::pin::pin!(sign_event_with_provider(
                &mut asynchronous,
                &signer,
                options
            ));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(matches!(
                task.as_mut().poll(&mut context),
                std::task::Poll::Ready(Ok(()))
            ));
        }
        assert_eq!(authored.producer_proof, asynchronous.producer_proof);
        authored
            .validate_proof_bindings_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
    }
}
