use super::*;

// ============================================================================
// Authority path
// ============================================================================

/// A single authority-verification request.
///
/// Every field is required. `did-usage-and-verification.md` §4 permits reusing
/// an earlier result "only when it is bound to the same DID, trust domain,
/// purpose, policy digest and an acceptable freshness", so there is no
/// `Default` and no implicit trust domain, purpose, policy digest or freshness.
///
/// There is deliberately **no** `evidence_digest`, `history_head`, `version_id`
/// or `limited_trust` member: §5.2 makes all four products of the resolution
/// itself. A request that carried them would be the "caller supplies the
/// evidence" shape the spec judges non-conformant — and is exactly how one
/// deployment shipped `evidence_digest = document_digest` and another a
/// hard-coded constant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingResolveRequest {
    /// The bare DID to establish or refresh a binding for.
    pub did: Did,
    /// Local trust domain the acceptance is scoped to.
    pub trust_domain: TrustDomainId,
    /// The single purpose being authorized.
    pub purpose: DidBindingPurpose,
    /// Digest of the resolver policy in force. Compute it with
    /// [`ResolverPolicy::policy_digest`](crate::ResolverPolicy::policy_digest);
    /// a policy revision changes the digest, which changes the store key, so a
    /// stale-policy binding is never reused.
    pub policy_digest: Hash,
    /// The concrete verification method being accepted, when key-specific.
    pub verification_method: Option<DidUrl>,
    /// The registered freshness profile this call site references (§5.4). It is
    /// the single source of the reuse threshold, `refresh_at` and
    /// `expires_at`, so those three can never drift apart.
    pub freshness: FreshnessProfile,
}

impl BindingResolveRequest {
    /// The store key this request reads and writes.
    pub fn key(&self) -> VerifiedDidBindingKey {
        VerifiedDidBindingKey {
            did: self.did.clone(),
            trust_domain: self.trust_domain.clone(),
            purpose: self.purpose,
            policy_digest: self.policy_digest.clone(),
            verification_method: self.verification_method.clone(),
        }
    }
}

pub(super) fn evict_binding_key(store: &dyn VerifiedDidBindingStore, key: &VerifiedDidBindingKey) {
    let mut selector = BindingInvalidation::for_did(key.did.clone())
        .with_trust_domain(key.trust_domain.clone())
        .with_purpose(key.purpose)
        .with_policy_digest(key.policy_digest.clone());
    if let Some(method) = &key.verification_method {
        selector = selector.with_verification_method(method.clone());
    }
    store.invalidate(&selector);
}

pub(super) fn enforce_document_test_material_policy(
    document: &W3cDidDocument,
    trust_domain: &TrustDomainId,
) -> Result<(), BindingResolveError> {
    enforce_formal_test_material_policy(None, Some(&document.id), None, Some(trust_domain))?;
    for (method_id, material) in &document.verification_methods {
        let absolute = if method_id.starts_with("did:") {
            method_id.clone()
        } else {
            format!("{}#{}", document.id, method_id.trim_start_matches('#'))
        };
        let key_id = DidUrl::new(absolute)
            .map_err(|error| BindingResolveError::PublicKeyMaterial(error.to_owned()))?;
        enforce_formal_test_material_policy(
            None,
            Some(&document.id),
            Some(&key_id),
            Some(trust_domain),
        )?;

        let material = material
            .trim()
            .strip_prefix("did:key:")
            .unwrap_or(material.trim());
        if material.starts_with('z') {
            if let Ok(bytes) = arkret_canonical::decode_ed25519_multibase(material) {
                enforce_formal_test_material_policy(
                    Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(&bytes)),
                    Some(&document.id),
                    Some(&key_id),
                    Some(trust_domain),
                )?;
            }
            continue;
        }
        if !material.starts_with('{') {
            continue;
        }
        let jwk: serde_json::Value = serde_json::from_str(material)
            .map_err(|error| BindingResolveError::PublicKeyMaterial(error.to_string()))?;
        match (
            jwk.get("kty").and_then(serde_json::Value::as_str),
            jwk.get("crv").and_then(serde_json::Value::as_str),
        ) {
            (Some("OKP"), Some("Ed25519")) => {
                let bytes = PublicKeyMaterial::Jwk { value: jwk }
                    .ed25519_bytes()
                    .map_err(|error| BindingResolveError::PublicKeyMaterial(error.to_string()))?;
                enforce_formal_test_material_policy(
                    Some(&PublicKeyFingerprintInput::Ed25519Rfc8032(&bytes)),
                    Some(&document.id),
                    Some(&key_id),
                    Some(trust_domain),
                )?;
            }
            (Some("EC"), Some("P-256")) => {
                let decode = |member: &str| -> Result<Vec<u8>, BindingResolveError> {
                    let value = jwk
                        .get(member)
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            BindingResolveError::PublicKeyMaterial(format!(
                                "P-256 JWK missing {member}"
                            ))
                        })?;
                    arkret_canonical::base64url::base64url_decode(value)
                        .map_err(|error| BindingResolveError::PublicKeyMaterial(error.to_string()))
                };
                let x = decode("x")?;
                let y = decode("y")?;
                if x.len() != 32 || y.len() != 32 {
                    return Err(BindingResolveError::PublicKeyMaterial(
                        "P-256 JWK coordinates must each be 32 bytes".to_owned(),
                    ));
                }
                let mut bytes = Vec::with_capacity(65);
                bytes.push(0x04);
                bytes.extend(x);
                bytes.extend(y);
                enforce_formal_test_material_policy(
                    Some(&PublicKeyFingerprintInput::P256Sec1Uncompressed(&bytes)),
                    Some(&document.id),
                    Some(&key_id),
                    Some(trust_domain),
                )?;
            }
            (Some("AKP"), _)
                if jwk.get("alg").and_then(serde_json::Value::as_str) == Some("ML-DSA-65") =>
            {
                let encoded = jwk
                    .get("pub")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        BindingResolveError::PublicKeyMaterial(
                            "ML-DSA-65 JWK missing pub".to_owned(),
                        )
                    })?;
                let bytes = arkret_canonical::base64url::base64url_decode(encoded)
                    .map_err(|error| BindingResolveError::PublicKeyMaterial(error.to_string()))?;
                enforce_formal_test_material_policy(
                    Some(&PublicKeyFingerprintInput::MlDsa65Fips204(&bytes)),
                    Some(&document.id),
                    Some(&key_id),
                    Some(trust_domain),
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Typed failures of the authority path.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BindingResolveError {
    /// The resolver chain could not resolve the DID.
    #[error("DID resolve failed for `{did}`: {source}")]
    Resolve {
        did: Did,
        #[source]
        source: Box<crate::IdentityError>,
    },
    /// The resolved document is for a different DID.
    #[error("resolved document DID `{document_did}` does not match requested DID `{requested}`")]
    DocumentIssuerMismatch { document_did: Did, requested: Did },
    /// The requested verification method is absent from the resolved document.
    #[error(
        "verification_method `{verification_method}` not found in resolved document for `{did}` (have {available:?})"
    )]
    VerificationMethodNotFound {
        verification_method: String,
        did: Did,
        available: Vec<String>,
    },
    /// The selected DID document contains published test signing material or a reserved identifier.
    #[error(transparent)]
    TestMaterial(#[from] FormalTestMaterialPolicyError),
    /// A recognized public-key encoding cannot be decoded to algorithm-defined bytes.
    #[error("DID verification method public key material rejected: {0}")]
    PublicKeyMaterial(String),
    /// The canonical evidence receipt could not be built or digested.
    #[error("evidence receipt failed for `{did}`: {source}")]
    Evidence {
        did: Did,
        #[source]
        source: DigestError,
    },
    /// The binding failed its internal-consistency checks.
    #[error(transparent)]
    Binding(#[from] BindingError),
    /// The binding / document pairing was rejected by the store.
    #[error(transparent)]
    Store(#[from] BindingStoreError),
}

/// Establish or refresh a verified DID binding — **the only API in this module
/// that may touch the network**.
///
/// Order of operations:
///
/// 1. read the binding store under `request.key()`;
/// 2. reject and evict a cached binding whose pinned document contains registered test material;
/// 3. on a remaining hit that satisfies the request's freshness profile, return it **without
///    calling the resolver**;
/// 4. otherwise call `resolver.resolve_did` **exactly once**, verify the document belongs to the
///    requested DID (and carries the requested verification method), reject registered test
///    material before building the §5.2 evidence receipt or calling `accept()`.
///
/// A hard-expired or invalidated entry reads as a miss, so the next authority
/// call resolves again — exactly once.
///
/// The evidence receipt, its digest, the dependency record and the per-pin
/// limited-trust states are all derived here from what the resolver returned.
/// That is the point: there is no caller-facing seam where a placeholder could
/// be substituted for evidence.
pub fn resolve_and_verify_binding<R>(
    resolver: &R,
    store: &dyn VerifiedDidBindingStore,
    request: &BindingResolveRequest,
    now: Timestamp,
) -> Result<AcceptedDidBinding, BindingResolveError>
where
    R: DidResolver + ?Sized,
{
    if let Some(hit) = cached_binding(store, request, now)? {
        return Ok(hit);
    }
    // Authority trigger reached: exactly one upstream resolution.
    let resolved =
        resolver
            .resolve_did(&request.did)
            .map_err(|source| BindingResolveError::Resolve {
                did: request.did.clone(),
                source: Box::new(source),
            })?;
    accept_resolution(store, request, now, resolved)
}

/// Retain the transport's native error alongside offline verification errors.
#[derive(Debug, thiserror::Error)]
pub enum AsyncBindingError<E> {
    #[error("authority DID refresh failed: {0}")]
    Resolve(#[source] E),
    #[error(transparent)]
    Binding(#[from] BindingResolveError),
}

/// Reuse an eligible binding or refresh the underlying method evidence once.
/// The resolver must bypass its document cache when authority refresh is due.
pub async fn resolve_and_verify_binding_async<R: crate::AsyncDidResolver + ?Sized>(
    resolver: &R,
    store: &dyn VerifiedDidBindingStore,
    request: &BindingResolveRequest,
    now: Timestamp,
) -> Result<AcceptedDidBinding, AsyncBindingError<R::Error>> {
    if let Some(hit) = cached_binding(store, request, now)? {
        return Ok(hit);
    }
    let resolved = resolver
        .resolve_fresh(&request.did)
        .await
        .map_err(AsyncBindingError::Resolve)?;
    Ok(accept_resolution(store, request, now, resolved)?)
}

pub(super) fn cached_binding(
    store: &dyn VerifiedDidBindingStore,
    request: &BindingResolveRequest,
    now: Timestamp,
) -> Result<Option<AcceptedDidBinding>, BindingResolveError> {
    let requirement = request.freshness.requirement();
    let key = request.key();
    let (hit, freshness) = store.get_with_freshness(&key, now);
    if let Some(accepted) = &hit
        && let Err(error) =
            enforce_document_test_material_policy(accepted.document(), &request.trust_domain)
    {
        evict_binding_key(store, &key);
        return Err(error);
    }
    if let Some(accepted) = hit
        && freshness_satisfies(&freshness, &requirement)
        && accepted
            .binding()
            .is_usable_for_authority(&requirement, now)
    {
        return Ok(Some(accepted));
    }

    Ok(None)
}

pub(super) fn accept_resolution(
    store: &dyn VerifiedDidBindingStore,
    request: &BindingResolveRequest,
    now: Timestamp,
    resolved: ResolvedDid,
) -> Result<AcceptedDidBinding, BindingResolveError> {
    let key = request.key();
    let ResolvedDid {
        document,
        method_evidence,
    } = resolved;

    if document.id != request.did {
        return Err(BindingResolveError::DocumentIssuerMismatch {
            document_did: document.id,
            requested: request.did.clone(),
        });
    }

    if let Some(verification_method) = &request.verification_method
        && lookup_verification_method_material(&document, verification_method.as_str()).is_err()
    {
        return Err(BindingResolveError::VerificationMethodNotFound {
            verification_method: verification_method.as_str().to_owned(),
            did: request.did.clone(),
            available: document.verification_methods.keys().cloned().collect(),
        });
    }

    if let Err(error) = enforce_document_test_material_policy(&document, &request.trust_domain) {
        evict_binding_key(store, &key);
        return Err(error);
    }

    let evidence = |source| BindingResolveError::Evidence {
        did: request.did.clone(),
        source,
    };
    let document_digest = document_canonical_digest(&document)?;
    let receipt =
        DidBindingEvidenceReceipt::new(document.id.method(), document_digest, &method_evidence);
    let evidence_digest = receipt.digest().map_err(evidence)?;
    let evidence_dependencies = receipt.evidence_dependencies().map_err(evidence)?;

    // §5.5: an absent pin is `method_unsupported` only when the method really
    // publishes nothing. For an evidence-bearing method it is `not_surfaced` —
    // a resolver failure that must stay visible rather than be laundered into a
    // terminal method property.
    let pins = (
        method_evidence.history_head.as_deref(),
        method_evidence.version_id.as_deref(),
    );
    let limited_trust = if method_evidence.is_proofless() {
        LimitedTrust::for_proofless_method(pins.0, pins.1)
    } else {
        LimitedTrust::for_evidence_bearing_method(pins.0, pins.1)
    };

    let binding = VerifiedDidBinding::from_verified_document(
        &document,
        VerifiedDidBindingDocumentInput {
            trust_domain: request.trust_domain.clone(),
            purpose: request.purpose,
            verification_method: request.verification_method.clone(),
            history_head: method_evidence.history_head.clone(),
            version_id: method_evidence.version_id.clone(),
            limited_trust: limited_trust.record_for(),
            evidence_digest,
            evidence_dependencies,
            policy_digest: request.policy_digest.clone(),
            verified_at: now,
            refresh_at: request.freshness.refresh_at(now),
            expires_at: request.freshness.expires_at(now),
            status: DidBindingStatus::Active,
        },
    )?;

    let accepted = AcceptedDidBinding::new(binding, document, receipt)?;
    store.accept(accepted.clone())?;
    Ok(accepted)
}

/// Whether an observed store freshness satisfies the caller's requirement.
pub(super) fn freshness_satisfies(
    observed: &BindingFreshness,
    required: &FreshnessRequirement,
) -> bool {
    match observed {
        BindingFreshness::Fresh => true,
        BindingFreshness::Stale { .. } => !required.require_fresh,
        BindingFreshness::Expired | BindingFreshness::Missing => false,
    }
}
