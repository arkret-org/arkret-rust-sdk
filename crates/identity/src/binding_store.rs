//! Verified-binding store contract, precise invalidation and a reference
//! in-memory implementation (`did-usage-and-verification.md` §5).
//!
//! # What the store holds
//!
//! An [`AcceptedDidBinding`] is a [`VerifiedDidBinding`] **plus the pinned DID
//! document it was accepted against**. Carrying the document is what makes
//! `crate::verifier::verify_native_with_binding` a zero-network operation: the
//! public key comes out of the stored document, not out of a resolver. The
//! pairing is checked — [`AcceptedDidBinding::new`] and
//! [`VerifiedDidBindingStore::accept`] both recompute the document's canonical
//! digest and reject a mismatch.
//!
//! # Stale is not expired
//!
//! `did-usage-and-verification.md` §5: "cache TTL expiry alone MUST NOT turn an
//! ordinary business request into an online DID resolution; it only marks the
//! authority-grade result stale." The store implements exactly that split:
//!
//! - `now > expires_at` (**hard expiry**) — [`VerifiedDidBindingStore::get`] returns `None`; the
//!   entry no longer exists for readers.
//! - `now > refresh_at` (**stale**) — `get` still returns the entry, with its status downgraded to
//!   [`DidBindingStatus::Stale`], and the caller decides by risk level.
//!
//! [`VerifiedDidBindingStore::get_with_freshness`] exposes the distinction
//! directly as a [`BindingFreshness`].

use std::collections::BTreeMap;
use std::sync::Mutex;

use arkret_canonical::Timestamp;
use arkret_wire::{Did, DidUrl, Hash, TrustDomainId};
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::W3cDidDocument;
use crate::binding::{
    DidBindingPurpose, DidBindingStatus, VerifiedDidBinding, VerifiedDidBindingKey,
    document_canonical_digest,
};
use crate::binding_digest::{DidBindingEvidenceReceipt, DidBindingEvidenceReceiptExt};

// ============================================================================
// Errors
// ============================================================================

/// Reasons a store refuses to accept a binding.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BindingStoreError {
    /// The supplied document is not the document the binding was accepted for.
    #[error("pinned document digest {actual} does not match the binding digest {expected}")]
    DocumentDigestMismatch { expected: Hash, actual: Hash },
    /// The supplied document belongs to a different DID than the binding.
    #[error("pinned document DID `{document_did}` does not match the bound DID `{did}`")]
    DocumentIdMismatch { document_did: Did, did: Did },
    /// The retained evidence receipt does not re-digest to the binding's
    /// `evidence_digest`, so the acceptance is not recomputable.
    #[error("retained evidence receipt digests to {actual}, not the binding digest {expected}")]
    EvidenceDigestMismatch { expected: Hash, actual: Hash },
    /// The document or receipt could not be canonicalized / digested.
    #[error("pinned document digest could not be computed: {0}")]
    Digest(String),
}

// ============================================================================
// Accepted binding (binding + pinned document)
// ============================================================================

/// A [`VerifiedDidBinding`] together with the DID document it pins.
///
/// Fields are private and the pairing is validated on construction, so a value
/// of this type is always self-consistent: the document really is the one whose
/// canonical digest the binding recorded.
///
/// `Deserialize` routes through [`AcceptedDidBinding::new`] rather than filling
/// the fields directly, so a persisted pairing is **re-validated on load**: a
/// store row whose document was edited after it was written fails to
/// deserialize instead of coming back as a trusted acceptance. The inner
/// [`VerifiedDidBinding`] independently re-runs its own constructor checks, so
/// both halves and their relationship are checked on every hop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AcceptedDidBinding {
    binding: VerifiedDidBinding,
    document: W3cDidDocument,
    evidence_receipt: DidBindingEvidenceReceipt,
}

/// Wire shape of [`AcceptedDidBinding`]. Kept separate so `Deserialize` is
/// forced through the validating constructor instead of `#[derive]`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedDidBindingWire {
    binding: VerifiedDidBinding,
    document: W3cDidDocument,
    evidence_receipt: DidBindingEvidenceReceipt,
}

impl<'de> Deserialize<'de> for AcceptedDidBinding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = AcceptedDidBindingWire::deserialize(deserializer)?;
        Self::new(wire.binding, wire.document, wire.evidence_receipt)
            .map_err(serde::de::Error::custom)
    }
}

impl AcceptedDidBinding {
    /// Pair a binding with the material it rests on: the pinned document and the
    /// canonical evidence receipt.
    ///
    /// Verifies that the document's canonical digest is exactly
    /// `binding.document_digest()`, that the document belongs to the bound DID,
    /// and that the receipt re-digests to `binding.evidence_digest()`.
    ///
    /// The receipt is retained rather than discarded after digesting because
    /// `did-usage-and-verification.md` §5.2 makes "auditable" mean
    /// "recomputable": a stored acceptance whose evidence digest cannot be
    /// re-derived from retained material is exactly the unfalsifiable claim the
    /// canonical receipt exists to prevent.
    pub fn new(
        binding: VerifiedDidBinding,
        document: W3cDidDocument,
        evidence_receipt: DidBindingEvidenceReceipt,
    ) -> Result<Self, BindingStoreError> {
        if &document.id != binding.did() {
            return Err(BindingStoreError::DocumentIdMismatch {
                document_did: document.id,
                did: binding.did().clone(),
            });
        }
        let actual = document_canonical_digest(&document)
            .map_err(|error| BindingStoreError::Digest(error.to_string()))?;
        if &actual != binding.document_digest() {
            return Err(BindingStoreError::DocumentDigestMismatch {
                expected: binding.document_digest().clone(),
                actual,
            });
        }
        let recomputed = evidence_receipt
            .digest()
            .map_err(|error| BindingStoreError::Digest(error.to_string()))?;
        if &recomputed != binding.evidence_digest() {
            return Err(BindingStoreError::EvidenceDigestMismatch {
                expected: binding.evidence_digest().clone(),
                actual: recomputed,
            });
        }
        Ok(Self {
            binding,
            document,
            evidence_receipt,
        })
    }

    /// The verified binding.
    pub fn binding(&self) -> &VerifiedDidBinding {
        &self.binding
    }

    /// The pinned DID document the binding was accepted against.
    pub fn document(&self) -> &W3cDidDocument {
        &self.document
    }

    /// The retained canonical evidence receipt an auditor recomputes the
    /// binding's `evidence_digest` from.
    pub fn evidence_receipt(&self) -> &DidBindingEvidenceReceipt {
        &self.evidence_receipt
    }

    /// Return a copy whose binding carries `status`. The document and receipt
    /// pairings are unchanged, so both digest invariants still hold.
    pub fn with_binding_status(&self, status: DidBindingStatus) -> Self {
        Self {
            binding: self.binding.with_status(status),
            document: self.document.clone(),
            evidence_receipt: self.evidence_receipt.clone(),
        }
    }
}

// ============================================================================
// Freshness
// ============================================================================

/// Freshness of a stored binding at a given instant.
///
/// `Stale` and `Expired` are deliberately distinct: only `Expired` makes the
/// entry disappear for readers, and neither one may trigger an implicit online
/// resolution on an ordinary path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingFreshness {
    /// Inside the refresh window.
    Fresh,
    /// Past `refresh_at` but not hard-expired; `age` is the time since the
    /// refresh point.
    Stale { age: SignedDuration },
    /// Past `expires_at`. Treated as absent by [`VerifiedDidBindingStore::get`].
    Expired,
    /// No entry under this key.
    Missing,
}

// ============================================================================
// Invalidation selector
// ============================================================================

/// Precise invalidation selector (`did-usage-and-verification.md` §5: the
/// invalidation index must locate entries "at least by DID, verification
/// method, history head, trust domain, purpose and policy digest").
///
/// Every populated dimension is a **conjunctive** constraint: an entry is
/// invalidated only when it matches *all* of them. That is what keeps a
/// rotation in one trust domain (or for one purpose) from wiping an independent
/// acceptance in another — invalidating "this DID **in this trust domain**"
/// never touches the same DID in a different trust domain.
///
/// An empty selector matches nothing and invalidates zero entries; use an
/// explicit dimension (or [`VerifiedDidBindingStore::snapshot`] plus targeted
/// calls) rather than relying on a catch-all wipe.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BindingInvalidation {
    /// Match the bound DID.
    pub did: Option<Did>,
    /// Match the accepted concrete verification method (key rotation).
    pub verification_method: Option<DidUrl>,
    /// Match the pinned history head (witness fork).
    pub history_head: Option<String>,
    /// Match a witness this binding's evidence depends on (§5.6).
    ///
    /// This is the selective-invalidation dimension a digest cannot provide: a
    /// witness revocation arrives as a witness DID, and `evidence_digest` is
    /// one-way, so without this the only safe response is the `for_did` sweep
    /// that also invalidates every unaffected binding of that DID.
    pub evidence_witness_did: Option<Did>,
    /// Match a witness controlling organization the evidence depends on (§5.6).
    pub evidence_witness_organization_did: Option<Did>,
    /// Match the local trust domain.
    pub trust_domain: Option<TrustDomainId>,
    /// Match the acceptance purpose (controller / service delegation change).
    pub purpose: Option<DidBindingPurpose>,
    /// Match the resolver / Realm policy digest (policy revision).
    pub policy_digest: Option<Hash>,
}

impl BindingInvalidation {
    /// Selector constrained to one DID.
    pub fn for_did(did: Did) -> Self {
        Self {
            did: Some(did),
            ..Self::default()
        }
    }

    /// Selector constrained to one policy digest (resolver / Realm policy change).
    pub fn for_policy_digest(policy_digest: Hash) -> Self {
        Self {
            policy_digest: Some(policy_digest),
            ..Self::default()
        }
    }

    /// Narrow the selector to one trust domain.
    pub fn with_trust_domain(mut self, trust_domain: TrustDomainId) -> Self {
        self.trust_domain = Some(trust_domain);
        self
    }

    /// Narrow the selector to one purpose.
    pub fn with_purpose(mut self, purpose: DidBindingPurpose) -> Self {
        self.purpose = Some(purpose);
        self
    }

    /// Narrow the selector to one verification method.
    pub fn with_verification_method(mut self, verification_method: DidUrl) -> Self {
        self.verification_method = Some(verification_method);
        self
    }

    /// Narrow the selector to one history head.
    pub fn with_history_head(mut self, history_head: String) -> Self {
        self.history_head = Some(history_head);
        self
    }

    /// Narrow the selector to one policy digest.
    pub fn with_policy_digest(mut self, policy_digest: Hash) -> Self {
        self.policy_digest = Some(policy_digest);
        self
    }

    /// Narrow the selector to one DID.
    pub fn with_did(mut self, did: Did) -> Self {
        self.did = Some(did);
        self
    }

    /// Whether any dimension is constrained. An unconstrained selector matches
    /// nothing.
    pub fn is_empty(&self) -> bool {
        self.did.is_none()
            && self.verification_method.is_none()
            && self.history_head.is_none()
            && self.evidence_witness_did.is_none()
            && self.evidence_witness_organization_did.is_none()
            && self.trust_domain.is_none()
            && self.purpose.is_none()
            && self.policy_digest.is_none()
    }

    /// Whether `binding` matches every constrained dimension.
    pub fn matches(&self, binding: &VerifiedDidBinding) -> bool {
        if self.is_empty() {
            return false;
        }
        if let Some(did) = &self.did
            && did != binding.did()
        {
            return false;
        }
        if let Some(verification_method) = &self.verification_method
            && binding.verification_method() != Some(verification_method)
        {
            return false;
        }
        if let Some(history_head) = &self.history_head
            && binding.history_head() != Some(history_head)
        {
            return false;
        }
        if let Some(witness) = &self.evidence_witness_did
            && !binding
                .evidence_dependencies()
                .witness_dids
                .contains(witness)
        {
            return false;
        }
        if let Some(organization) = &self.evidence_witness_organization_did
            && !binding
                .evidence_dependencies()
                .witness_controlling_organization_dids
                .contains(organization)
        {
            return false;
        }
        if let Some(trust_domain) = &self.trust_domain
            && trust_domain != binding.trust_domain()
        {
            return false;
        }
        if let Some(purpose) = &self.purpose
            && *purpose != binding.purpose()
        {
            return false;
        }
        if let Some(policy_digest) = &self.policy_digest
            && policy_digest != binding.policy_digest()
        {
            return false;
        }
        true
    }
}

// ============================================================================
// Store contract
// ============================================================================

/// Storage contract for accepted DID bindings.
///
/// Implementations are shared across threads (`Send + Sync`) because a service
/// creates exactly one store at startup and every handler reads it — the
/// opposite of constructing a network resolver per request.
pub trait VerifiedDidBindingStore: Send + Sync {
    /// Look up an entry, honouring hard expiry.
    ///
    /// Returns `None` when the key is unknown **or** when `now` is past the
    /// entry's `expires_at`. A stale-but-not-expired entry is returned with its
    /// status downgraded to [`DidBindingStatus::Stale`].
    fn get(&self, key: &VerifiedDidBindingKey, now: Timestamp) -> Option<AcceptedDidBinding> {
        self.get_with_freshness(key, now).0
    }

    /// Same as [`Self::get`] but also reports why.
    fn get_with_freshness(
        &self,
        key: &VerifiedDidBindingKey,
        now: Timestamp,
    ) -> (Option<AcceptedDidBinding>, BindingFreshness);

    /// Store an accepted binding, re-verifying the binding/document pairing.
    fn accept(&self, accepted: AcceptedDidBinding) -> Result<(), BindingStoreError>;

    /// Invalidate every entry matching `selector`; returns the number removed.
    fn invalidate(&self, selector: &BindingInvalidation) -> usize;

    /// Deterministic snapshot of all stored entries, ordered by key.
    fn snapshot(&self) -> Vec<AcceptedDidBinding>;
}

/// Compute an entry's freshness without consulting a store.
pub fn binding_freshness_at(binding: &VerifiedDidBinding, now: Timestamp) -> BindingFreshness {
    if binding.is_hard_expired(now) {
        return BindingFreshness::Expired;
    }
    match binding.refresh_at() {
        Some(refresh_at) if now > refresh_at => BindingFreshness::Stale {
            age: now - refresh_at,
        },
        _ => BindingFreshness::Fresh,
    }
}

// ============================================================================
// Reference implementation
// ============================================================================

/// Reference in-memory [`VerifiedDidBindingStore`] for SDK tests and service
/// integration.
///
/// Backed by a `Mutex<BTreeMap<..>>`, so iteration order (and therefore
/// [`Self::snapshot`] and eviction) is deterministic. When the capacity bound is
/// reached, the entry with the oldest `verified_at` is evicted, ties broken by
/// key order — never at random.
#[derive(Debug)]
pub struct InMemoryVerifiedDidBindingStore {
    entries: Mutex<BTreeMap<VerifiedDidBindingKey, AcceptedDidBinding>>,
    max_entries: usize,
}

impl InMemoryVerifiedDidBindingStore {
    /// Create a store bounded to `max_entries`. `0` disables storage entirely
    /// (every `get` misses), which is useful for negative tests.
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            max_entries,
        }
    }

    /// Current entry count.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Remove every entry.
    pub fn clear(&self) {
        self.lock().clear();
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<VerifiedDidBindingKey, AcceptedDidBinding>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Default for InMemoryVerifiedDidBindingStore {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl VerifiedDidBindingStore for InMemoryVerifiedDidBindingStore {
    fn get_with_freshness(
        &self,
        key: &VerifiedDidBindingKey,
        now: Timestamp,
    ) -> (Option<AcceptedDidBinding>, BindingFreshness) {
        let entries = self.lock();
        let Some(entry) = entries.get(key) else {
            return (None, BindingFreshness::Missing);
        };
        match binding_freshness_at(entry.binding(), now) {
            BindingFreshness::Fresh => (Some(entry.clone()), BindingFreshness::Fresh),
            BindingFreshness::Stale { age } => {
                // Downgrade `Active` to `Stale` so the caller sees the TTL
                // crossing in the value itself. `Deactivated` / `Quarantined`
                // are terminal and never upgraded back into `Stale`.
                let downgraded = if entry.binding().status() == DidBindingStatus::Active {
                    entry.with_binding_status(DidBindingStatus::Stale)
                } else {
                    entry.clone()
                };
                (Some(downgraded), BindingFreshness::Stale { age })
            }
            // Hard-expired entries are invisible to readers. They are left in
            // place so an explicit `invalidate` still reports them, and so a
            // refresh can overwrite the same key.
            BindingFreshness::Expired => (None, BindingFreshness::Expired),
            BindingFreshness::Missing => (None, BindingFreshness::Missing),
        }
    }

    fn accept(&self, accepted: AcceptedDidBinding) -> Result<(), BindingStoreError> {
        // Re-verify the pairing even though `AcceptedDidBinding::new` already
        // did: `accept` is the trust boundary a service calls, and the value
        // may have crossed a serialization hop since construction.
        let recomputed = document_canonical_digest(accepted.document())
            .map_err(|error| BindingStoreError::Digest(error.to_string()))?;
        if &recomputed != accepted.binding().document_digest() {
            return Err(BindingStoreError::DocumentDigestMismatch {
                expected: accepted.binding().document_digest().clone(),
                actual: recomputed,
            });
        }
        if &accepted.document().id != accepted.binding().did() {
            return Err(BindingStoreError::DocumentIdMismatch {
                document_did: accepted.document().id.clone(),
                did: accepted.binding().did().clone(),
            });
        }

        if self.max_entries == 0 {
            return Ok(());
        }
        let key = accepted.binding().key();
        let mut entries = self.lock();
        if !entries.contains_key(&key) && entries.len() >= self.max_entries {
            // Deterministic eviction: oldest `verified_at`, ties broken by key
            // order (BTreeMap iteration is sorted, and `min_by_key` keeps the
            // first minimum).
            if let Some(victim) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.binding().verified_at())
                .map(|(victim_key, _)| victim_key.clone())
            {
                entries.remove(&victim);
            }
        }
        entries.insert(key, accepted);
        Ok(())
    }

    fn invalidate(&self, selector: &BindingInvalidation) -> usize {
        if selector.is_empty() {
            return 0;
        }
        let mut entries = self.lock();
        let doomed = entries
            .iter()
            .filter(|(_, entry)| selector.matches(entry.binding()))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in &doomed {
            entries.remove(key);
        }
        doomed.len()
    }

    fn snapshot(&self) -> Vec<AcceptedDidBinding> {
        self.lock().values().cloned().collect()
    }
}

#[cfg(test)]
mod tests;
