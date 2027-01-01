//! Signature verification and DID authority resolution — deliberately split
//! (`did-usage-and-verification.md` §1, §4 and §6).
//!
//! # Two independent counters
//!
//! **Per-signature verification** and **per-signature DID resolution** are two
//! separate counts, and only the first one scales with traffic:
//!
//! | counter | grows with | who drives it |
//! | --- | --- | --- |
//! | `signature_verify_count` | every signed object ingested | [`verify_native_with_document`] / [`verify_native_with_binding`] / [`verify_event_proof_with_binding`] |
//! | `authority_network_call_count` | §4 trigger scenarios only | [`resolve_and_verify_binding`] |
//!
//! # Picking the right ordinary entry point
//!
//! | signed object | entry point | what the signature covers |
//! | --- | --- | --- |
//! | Event [`ProducerEventProof`] | [`verify_event_proof_with_binding`] | the canonical **proof binding object** (`encoding.md` §6) |
//! | anything else (auth data, receipts, handle claims) | [`verify_native_with_binding`] | the canonical bytes you pass in |
//!
//! Routing an Event proof through [`verify_native_with_binding`] verifies the wrong
//! transcript *and* silently relaxes two protected-header checks — see
//! [`verify_event_proof_with_binding`] for the comparison table.
//!
//! Verifying N signatures against one accepted binding costs **N** signature
//! verifications and **0** resolver calls. That property is enforced at the type
//! level here, not by convention: [`verify_native_with_document`] and
//! [`verify_native_with_binding`] take no
//! [`DidResolver`] parameter at all, so they physically
//! cannot reach the network. `crates/identity/tests/binding_resolver_spy.rs`
//! proves the same thing with a counting resolver.
//!
//! # Choosing a path
//!
//! Use the **ordinary path** ([`verify_native_with_binding`], or
//! [`verify_native_with_document`] when the caller already pinned a historical
//! document) when the signed object's key comes from an already-accepted
//! authority commit, device authorization, agent signer evidence or a pinned
//! historical binding. §3 lists these explicitly as identity-anchor operations:
//! reading and rendering objects, equality / membership / routing, ordinary
//! Event submission under an accepted key epoch, replay and backfill against
//! pinned material, and cached verification badges. Verifying a signature is
//! **not** re-verifying a DID.
//!
//! Use the **authority path** ([`resolve_and_verify_binding`]) only when the
//! call site can name a row of the §4 closed trigger table:
//!
//! 1. a DID crossing this trust domain's boundary for the first time;
//! 2. account registration / claim / recovery / service-account binding;
//! 3. a new `verification_method`, device generation, agent signer epoch, service signing key or
//!    controller;
//! 4. rotation, recovery, deactivation, method continuity, or service endpoint / delegation change;
//! 5. a new service DID entering a federation / media / push / audit / directory / policy
//!    allowlist;
//! 6. membership / MLS admission of a previously unaccepted principal, pairwise DID or delivery
//!    service binding;
//! 7. an explicitly required freshness that has expired, or a received rotation / deactivation /
//!    witness-fork / policy-change invalidation;
//! 8. verifying a third-party claim / receipt / attestation whose issuer key has no accepted
//!    binding here.
//!
//! §4 closes the list: "outside these triggers, business code MUST NOT add a
//! 'resolve once more to be safe' path." If a call site cannot point at a row,
//! it is an identity-anchor path and belongs on the ordinary API.

use arkret_canonical::Timestamp;
use arkret_signatures::PublicKeyMaterial;
#[cfg(test)]
use arkret_wire::Event;
use arkret_wire::{ActorId, Did, DidUrl, Hash, ProducerEventProof, TrustDomainId};

use crate::binding::{
    BindingError, DidBindingPurpose, DidBindingStatus, FreshnessProfile, FreshnessRequirement,
    LimitedTrust, VerifiedDidBinding, VerifiedDidBindingDocumentInput, VerifiedDidBindingKey,
    document_canonical_digest,
};
use crate::binding_digest::{DidBindingEvidenceReceipt, DigestError};
use crate::binding_store::{
    AcceptedDidBinding, BindingFreshness, BindingInvalidation, BindingStoreError,
    VerifiedDidBindingStore,
};
use crate::test_material::{
    FormalTestMaterialPolicyError, PublicKeyFingerprintInput, enforce_formal_test_material_policy,
};
use crate::{DidResolver, ResolvedDid, W3cDidDocument};

// ============================================================================
// Ordinary (resolver-free) verification
// ============================================================================

/// Typed failures of the resolver-free verify path.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BindingVerifyError {
    /// Empty canonical bytes — nothing to bind the signature to.
    #[error("empty canonical bytes")]
    EmptyCanonicalBytes,
    /// The pinned document is not the issuer's document.
    ///
    /// The removed resolver-driven verifier accepted an `issuer`
    /// argument and never compared it; this path compares it.
    #[error("DID document DID `{document_did}` does not match issuer `{issuer}`")]
    DocumentIssuerMismatch { document_did: Did, issuer: Did },
    /// The verification method is not controlled by the issuer DID.
    #[error("verification_method `{verification_method}` is not controlled by issuer `{issuer}`")]
    VerificationMethodIssuerMismatch {
        verification_method: String,
        issuer: Did,
    },
    /// The authority document does not declare the required verification
    /// relationship.
    #[error("DID document for `{did}` has no `{relationship}` relationship")]
    VerificationRelationshipMissing {
        did: Did,
        relationship: &'static str,
    },
    /// The presented method is not active in the required relationship.
    #[error(
        "verification_method `{verification_method}` is not authorized by `{relationship}` for `{did}`"
    )]
    VerificationMethodRelationshipMismatch {
        verification_method: String,
        did: Did,
        relationship: &'static str,
    },
    /// An externally-named verification method did not carry an explicit
    /// controller binding back to the authority document.
    #[error(
        "verification_method `{verification_method}` is controlled by `{actual_controller}`, not authority `{authority}`"
    )]
    VerificationMethodControllerMismatch {
        verification_method: String,
        authority: Did,
        actual_controller: String,
    },
    /// The DID document has no matching verification-method entry.
    #[error(
        "verification_method `{verification_method}` not found in DID document for `{did}` (have {available:?})"
    )]
    VerificationMethodNotFound {
        verification_method: String,
        did: Did,
        available: Vec<String>,
    },
    /// The stored verification material is not a usable Ed25519 public key.
    #[error("verification method public key material rejected: {reason}")]
    PublicKeyMaterial { reason: String },
    /// Published signing material or a reserved identifier cannot authorize a claim.
    #[error(transparent)]
    TestMaterial(#[from] FormalTestMaterialPolicyError),
    /// Signature shape or content rejected.
    #[error("native signature rejected: {source}")]
    Proof {
        #[source]
        source: arkret_signatures::VerifierError,
    },
    /// The binding's status forbids ordinary verification.
    #[error("binding status `{status}` is not usable for ordinary verification")]
    BindingStatusNotUsable { status: DidBindingStatus },
    /// The presented verification method is not the one the binding accepted.
    #[error(
        "binding accepted verification_method `{accepted}` but the proof presents `{presented}`"
    )]
    BindingVerificationMethodMismatch { accepted: String, presented: String },
    /// The pinned document no longer matches the binding's digest.
    #[error("pinned document digest {actual} does not match the binding digest {expected}")]
    BindingDocumentDigestMismatch { expected: Hash, actual: Hash },
    /// The pinned document could not be digested.
    #[error("pinned document digest could not be computed: {0}")]
    Digest(String),
    /// The Event envelope could not be canonicalized into signing bytes.
    #[error("event envelope canonicalization failed: {0}")]
    EventCanonicalization(String),
    /// An organizational account-binding challenge was malformed or outside its signed window.
    #[error("account binding proof has an invalid issuance or expiry window")]
    AccountProofWindow,
}

/// DID Core verification relationship required by a signed object family.
///
/// This is intentionally typed instead of accepting an arbitrary document
/// property name. New relationships must be added here together with their
/// protocol object-family review and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DidVerificationRelationship {
    Authentication,
    AssertionMethod,
    KeyAgreement,
}

impl DidVerificationRelationship {
    fn property_name(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::AssertionMethod => "assertionMethod",
            Self::KeyAgreement => "keyAgreement",
        }
    }
}

/// Verify a detached Ed25519 assertion against an already pinned DID document.
///
/// Zero network calls by construction: this function has no
/// [`DidResolver`] parameter, so it cannot resolve anything
/// even by mistake.
///
/// Checks, in order:
///
/// 1. `canonical_bytes` is non-empty;
/// 2. `verification_method`'s DID part equals `issuer`;
/// 3. `document.id == issuer` — the argument the removed resolver-driven verifier accepted and
///    silently ignored;
/// 4. `verification_method` is authorized for assertions and resolves inside `document` (absolute
///    DID URL, then fragment-only id, then the fragment-less `did:key` embedded method — the exact
///    lookup order of [`crate::resolve_verification_method_key_from_document`], because DID
///    Document `verificationMethod[].id` entries are commonly relative `#key-1` references);
/// 5. the material decodes to an Ed25519 key (multibase or JWK);
/// 6. the key fingerprint, DID and key id are not registered test material;
/// 7. the native signature verifies over `canonical_bytes`.
pub fn verify_native_with_document(
    canonical_bytes: &[u8],
    signature: &str,
    verification_method: &DidUrl,
    issuer: &Did,
    document: &W3cDidDocument,
) -> Result<(), BindingVerifyError> {
    if canonical_bytes.is_empty() {
        return Err(BindingVerifyError::EmptyCanonicalBytes);
    }

    let method_did = verification_method
        .as_str()
        .split_once('#')
        .map(|(did, _)| did)
        .unwrap_or(verification_method.as_str());
    if method_did != issuer.as_str() {
        return Err(BindingVerifyError::VerificationMethodIssuerMismatch {
            verification_method: verification_method.as_str().to_owned(),
            issuer: issuer.clone(),
        });
    }

    if &document.id != issuer {
        return Err(BindingVerifyError::DocumentIssuerMismatch {
            document_did: document.id.clone(),
            issuer: issuer.clone(),
        });
    }

    verify_native_with_document_relationship(
        canonical_bytes,
        signature,
        verification_method,
        issuer,
        document,
        DidVerificationRelationship::AssertionMethod,
    )
}

/// Verify an exact native Ed25519 transcript against the authorized relationship
/// in a pinned authority document. Callers select the authority and enforce
/// their operation's controller, time and trust requirements before verification.
pub fn verify_native_with_document_relationship(
    canonical_bytes: &[u8],
    signature: &str,
    verification_method: &DidUrl,
    authority: &Did,
    document: &W3cDidDocument,
    relationship: DidVerificationRelationship,
) -> Result<(), BindingVerifyError> {
    let public_key = authorized_signing_material(
        canonical_bytes,
        verification_method,
        authority,
        document,
        relationship,
    )?;
    arkret_signatures::verify_ed25519_raw_transcript_signature(
        canonical_bytes,
        signature,
        &public_key,
    )
    .map_err(|source| BindingVerifyError::Proof { source })
}

fn authorized_signing_material(
    canonical_bytes: &[u8],
    verification_method: &DidUrl,
    authority: &Did,
    document: &W3cDidDocument,
    relationship: DidVerificationRelationship,
) -> Result<PublicKeyMaterial, BindingVerifyError> {
    if canonical_bytes.is_empty() {
        return Err(BindingVerifyError::EmptyCanonicalBytes);
    }
    if &document.id != authority {
        return Err(BindingVerifyError::DocumentIssuerMismatch {
            document_did: document.id.clone(),
            issuer: authority.clone(),
        });
    }
    if relationship == DidVerificationRelationship::KeyAgreement {
        return Err(BindingVerifyError::VerificationRelationshipMissing {
            did: document.id.clone(),
            relationship: "signing relationship",
        });
    }
    validate_verification_method_relationship(
        document,
        verification_method,
        authority,
        relationship,
    )?;
    let material = lookup_verification_method_material(document, verification_method.as_str())?;
    let verifying_key =
        crate::jws::decode_ed25519_public_key_material(material).map_err(|error| {
            BindingVerifyError::PublicKeyMaterial {
                reason: error.to_string(),
            }
        })?;
    enforce_formal_test_material_policy(
        Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(
            verifying_key.as_bytes(),
        )),
        Some(&document.id),
        Some(verification_method),
        None,
    )?;
    Ok(PublicKeyMaterial::Ed25519Raw {
        bytes: verifying_key.to_bytes().to_vec(),
    })
}

/// Validate a method's authority and relationship in an already-verified
/// current DID document without resolving the DID or verifying a signature.
///
/// Callers must separately verify the object-family transcript and resolve the
/// key material. Merely finding a key in `verificationMethod` is not evidence
/// that the authority permits it to issue assertions.
pub fn validate_verification_method_relationship(
    document: &W3cDidDocument,
    verification_method: &DidUrl,
    authority: &Did,
    relationship: DidVerificationRelationship,
) -> Result<(), BindingVerifyError> {
    if &document.id != authority {
        return Err(BindingVerifyError::DocumentIssuerMismatch {
            document_did: document.id.clone(),
            issuer: authority.clone(),
        });
    }
    let property = relationship.property_name();
    let normalized = document.raw_properties.contains_key("did");
    let wire_property = if normalized {
        match relationship {
            DidVerificationRelationship::Authentication => "authentication",
            DidVerificationRelationship::AssertionMethod => "assertion_methods",
            DidVerificationRelationship::KeyAgreement => "key_agreements",
        }
    } else {
        property
    };
    let relationship_value = document.raw_properties.get(wire_property).ok_or_else(|| {
        BindingVerifyError::VerificationRelationshipMissing {
            did: document.id.clone(),
            relationship: property,
        }
    })?;
    let entries = match relationship_value {
        serde_json::Value::Array(entries) => entries.as_slice(),
        entry => std::slice::from_ref(entry),
    };
    let presented = verification_method.as_str();
    let authorized = entries.iter().any(|entry| {
        let reference = entry.as_str().or_else(|| {
            entry
                .as_object()?
                .get(if normalized {
                    "verification_method"
                } else {
                    "id"
                })?
                .as_str()
        });
        reference.is_some_and(|reference| {
            absolutize_document_reference(&document.id, reference) == presented
        })
    });
    if !authorized {
        return Err(BindingVerifyError::VerificationMethodRelationshipMismatch {
            verification_method: presented.to_owned(),
            did: document.id.clone(),
            relationship: property,
        });
    }

    let method_did = verification_method
        .as_str()
        .split_once('#')
        .map(|(did, _)| did)
        .unwrap_or(verification_method.as_str());
    let declared_controller = verification_method_controller(document, presented);
    match declared_controller {
        Some(controller) if controller != authority.as_str() => {
            return Err(BindingVerifyError::VerificationMethodControllerMismatch {
                verification_method: presented.to_owned(),
                authority: authority.clone(),
                actual_controller: controller.to_owned(),
            });
        }
        None if method_did != authority.as_str() => {
            return Err(BindingVerifyError::VerificationMethodControllerMismatch {
                verification_method: presented.to_owned(),
                authority: authority.clone(),
                actual_controller: method_did.to_owned(),
            });
        }
        _ => {}
    }
    Ok(())
}

fn absolutize_document_reference<'a>(did: &Did, reference: &'a str) -> std::borrow::Cow<'a, str> {
    if reference.starts_with('#') {
        std::borrow::Cow::Owned(format!("{}{}", did.as_str(), reference))
    } else {
        std::borrow::Cow::Borrowed(reference)
    }
}

fn verification_method_controller<'a>(
    document: &'a W3cDidDocument,
    verification_method: &str,
) -> Option<&'a str> {
    let normalized = document.raw_properties.contains_key("did");
    let methods = document.raw_properties.get(if normalized {
        "verification_methods"
    } else {
        "verificationMethod"
    })?;
    let entries = methods.as_array()?;
    entries.iter().find_map(|entry| {
        let object = entry.as_object()?;
        let id = object
            .get(if normalized {
                "verification_method"
            } else {
                "id"
            })?
            .as_str()?;
        (absolutize_document_reference(&document.id, id) == verification_method)
            .then(|| {
                object
                    .get(if normalized {
                        "controller_did"
                    } else {
                        "controller"
                    })?
                    .as_str()
            })
            .flatten()
    })
}

/// Verify a native Ed25519 signature against an accepted binding and the DID
/// document that binding pins.
///
/// Also zero network calls by construction. In addition to
/// [`verify_native_with_document`] this checks that:
///
/// 1. the binding's [`DidBindingStatus`] still permits ordinary verification (a `Deactivated` or
///    `Quarantined` binding stops authorizing signatures without any resolver call);
/// 2. the presented `verification_method` is the one the binding accepted, when the binding is
///    key-specific;
/// 3. the pinned document still hashes to the binding's `document_digest`;
/// 4. an organizational account-binding challenge is current at receipt. The caller still binds the
///    challenge to the original request and consumes it exactly once.
pub fn verify_native_with_binding(
    canonical_bytes: &[u8],
    signature: &str,
    verification_method: &DidUrl,
    accepted: &AcceptedDidBinding,
) -> Result<(), BindingVerifyError> {
    let binding = accepted.binding();
    if !binding.is_usable_for_ordinary_verification() {
        return Err(BindingVerifyError::BindingStatusNotUsable {
            status: binding.status(),
        });
    }
    if let Some(bound) = binding.verification_method()
        && bound.as_str() != verification_method.as_str()
    {
        return Err(BindingVerifyError::BindingVerificationMethodMismatch {
            accepted: bound.as_str().to_owned(),
            presented: verification_method.as_str().to_owned(),
        });
    }
    let actual = document_canonical_digest(accepted.document())
        .map_err(|error| BindingVerifyError::Digest(error.to_string()))?;
    if &actual != binding.document_digest() {
        return Err(BindingVerifyError::BindingDocumentDigestMismatch {
            expected: binding.document_digest().clone(),
            actual,
        });
    }

    verify_native_with_document(
        canonical_bytes,
        signature,
        verification_method,
        binding.did(),
        accepted.document(),
    )?;
    if binding.purpose() == DidBindingPurpose::AccountBinding {
        verify_account_proof_window(canonical_bytes, Timestamp::now())?;
    }
    Ok(())
}

// Existing-identity challenges (identity-did §5.1) carry a signed window.
// Identity creation uses a separate lease and never enters this path.
fn verify_account_proof_window(signed: &[u8], now: Timestamp) -> Result<(), BindingVerifyError> {
    #[derive(serde::Deserialize)]
    struct Window {
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        issued_at: Timestamp,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        expires_at: Timestamp,
    }
    let window: Window =
        serde_json::from_slice(signed).map_err(|_| BindingVerifyError::AccountProofWindow)?;
    if !arkret_wire::ProtocolTimeToleranceScenario::AccountProof.accepts_window(
        window.issued_at,
        window.expires_at,
        now,
    ) {
        return Err(BindingVerifyError::AccountProofWindow);
    }
    Ok(())
}

// ============================================================================
// Event proof verification against an accepted binding
// ============================================================================

/// Ed25519 material published by the pinned document of an accepted binding.
///
/// Zero network: the document travels inside the binding. The lookup order is
/// [`crate::resolve_verification_method_key_from_document`]'s — absolute DID
/// URL, bare fragment, `#`-prefixed fragment, then the fragment-less `did:key`
/// embedded method.
///
/// This is a **material lookup only**: it deliberately does not consult
/// [`DidBindingStatus`], because a caller sometimes needs the key of a
/// quarantined binding for diagnostics. Every verification entry point in this
/// module checks the status itself before calling it.
pub fn public_key_material_from_binding(
    accepted: &AcceptedDidBinding,
    verification_method: &DidUrl,
) -> Result<PublicKeyMaterial, BindingVerifyError> {
    let material =
        lookup_verification_method_material(accepted.document(), verification_method.as_str())?;
    let verifying_key =
        crate::jws::decode_ed25519_public_key_material(material).map_err(|error| {
            BindingVerifyError::PublicKeyMaterial {
                reason: error.to_string(),
            }
        })?;
    Ok(PublicKeyMaterial::Ed25519Raw {
        bytes: verifying_key.to_bytes().to_vec(),
    })
}

/// Resolve one Ed25519 verification method from an already authenticated DID
/// document. This performs no network lookup and deliberately carries no
/// freshness policy; callers must authenticate and time-bind the document
/// before invoking it.
pub fn public_key_material_from_document(
    document: &W3cDidDocument,
    verification_method: &DidUrl,
) -> Result<PublicKeyMaterial, BindingVerifyError> {
    let material = lookup_verification_method_material(document, verification_method.as_str())?;
    let verifying_key =
        crate::jws::decode_ed25519_public_key_material(material).map_err(|error| {
            BindingVerifyError::PublicKeyMaterial {
                reason: error.to_string(),
            }
        })?;
    Ok(PublicKeyMaterial::Ed25519Raw {
        bytes: verifying_key.to_bytes().to_vec(),
    })
}

/// Verify an Event [`ProducerEventProof`] against an accepted binding's pinned document.
///
/// Ed25519 signs the canonical Event proof binding directly. The binding
/// selects the pinned document without a new resolver request.
/// Checks, in order:
///
/// 1. the binding's [`DidBindingStatus`] still permits ordinary verification;
/// 2. `proof.verification_method` is controlled by the bound DID;
/// 3. it is the exact method the binding accepted, when the binding is key-specific;
/// 4. the pinned document still hashes to the binding's `document_digest`;
/// 5. the resolved key and bound identifiers are not registered test material;
/// 6. the Event proof verifies under the Event profile.
///
/// `actor_id` is the **Event envelope's** `actor_id` — the value folded into the
/// canonical binding object — which may differ from the signing actor
/// (`executed_by`). Callers that need the signer/actor relationship checked
/// should derive the envelope bytes with
/// [`arkret_signatures::EventProofBuilder::envelope_bytes`] and pass
/// `event.actor_id`, or check `executed_by` themselves.
pub fn verify_event_proof_with_binding(
    proof: &ProducerEventProof,
    envelope_bytes: &[u8],
    actor_id: &ActorId,
    accepted: &AcceptedDidBinding,
) -> Result<(), BindingVerifyError> {
    let binding = accepted.binding();
    if !binding.is_usable_for_ordinary_verification() {
        return Err(BindingVerifyError::BindingStatusNotUsable {
            status: binding.status(),
        });
    }

    let presented = &proof.verification_method;
    let method_did = presented
        .as_str()
        .split_once('#')
        .map(|(did, _)| did)
        .unwrap_or(presented.as_str());
    if method_did != binding.did().as_str() {
        return Err(BindingVerifyError::VerificationMethodIssuerMismatch {
            verification_method: presented.as_str().to_owned(),
            issuer: binding.did().clone(),
        });
    }

    if let Some(bound) = binding.verification_method()
        && bound.as_str() != presented.as_str()
    {
        return Err(BindingVerifyError::BindingVerificationMethodMismatch {
            accepted: bound.as_str().to_owned(),
            presented: presented.as_str().to_owned(),
        });
    }

    let actual = document_canonical_digest(accepted.document())
        .map_err(|error| BindingVerifyError::Digest(error.to_string()))?;
    if &actual != binding.document_digest() {
        return Err(BindingVerifyError::BindingDocumentDigestMismatch {
            expected: binding.document_digest().clone(),
            actual,
        });
    }

    validate_verification_method_relationship(
        accepted.document(),
        presented,
        binding.did(),
        DidVerificationRelationship::AssertionMethod,
    )?;
    let public_key = public_key_material_from_binding(accepted, presented)?;
    let public_key_bytes =
        public_key
            .ed25519_bytes()
            .map_err(|error| BindingVerifyError::PublicKeyMaterial {
                reason: error.to_string(),
            })?;
    enforce_formal_test_material_policy(
        Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(
            &public_key_bytes,
        )),
        Some(binding.did()),
        Some(presented),
        Some(binding.trust_domain()),
    )?;
    arkret_signatures::verify_ed25519_event_proof(proof, envelope_bytes, actor_id, &public_key)
        .map_err(|source| BindingVerifyError::Proof { source })
}

/// Look up a verification method's key material inside a DID document.
///
/// Mirrors [`crate::resolve_verification_method_key_from_document`] exactly:
/// absolute DID URL, then the fragment-only id (DID Documents commonly store
/// relative `#key-1` references), then — only for `did:key` documents holding a
/// canonical embedded method. All entry points share the same lookup.
fn lookup_verification_method_material<'a>(
    document: &'a W3cDidDocument,
    verification_method: &str,
) -> Result<&'a str, BindingVerifyError> {
    if let Some((_, value)) = crate::lookup_verification_method_entry(document, verification_method)
    {
        return Ok(value);
    }
    Err(BindingVerifyError::VerificationMethodNotFound {
        verification_method: verification_method.to_owned(),
        did: document.id.clone(),
        available: document.verification_methods.keys().cloned().collect(),
    })
}

#[cfg(test)]
mod tests;

use crate::binding_digest::DidBindingEvidenceReceiptExt;

mod resolution;
pub use resolution::*;
