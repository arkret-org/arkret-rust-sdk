//! Cryptographic genesis-to-current verification of the Realm authority chain.
//!
//! [`arkret_wire::RealmAuthorityBundle::validate_shape`] decides only whether
//! the carried coordinates agree with one another. It says so itself:
//! "Cryptographic verification and freshness are caller responsibilities and
//! must fail closed." This module is that caller responsibility, expressed
//! once, here, so no downstream service re-derives the rule and drifts.
//!
//! What a verified bundle establishes:
//!
//! 1. the genesis `StreamCommit` is signed by the generation-0 governance Station and addresses the
//!    exact genesis Event;
//! 2. every authority transition is a **planned, doubly signed handoff** — the outgoing Station
//!    signs under [`DetachedSignatureContext::RealmAuthorityHandoffOld`] and the incoming Station
//!    signs the same unsigned body under
//!    [`DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance`]. The two domains are
//!    deliberately different: one signature can never stand in for the other, and a single Station
//!    cannot manufacture a transition by signing twice in one domain;
//! 3. the generations form one contiguous chain — `0, 1, ... current_generation` — with no skipped
//!    number and no fork, and each hop starts at the Station the previous hop ended on;
//! 4. `current_route_record` is a method-native authenticated service resolution for
//!    `current_service_id`, and the online assertion is signed by a verification method of *that*
//!    document. Losing a Station does not open an election or a takeover path: there is no
//!    admissible input to this verifier that installs a new authority without the outgoing one's
//!    signature.
//!
//! Freshness is an explicit parameter ([`RealmAuthorityFreshness`]). The
//! library never reads the wall clock, so a caller cannot accidentally accept
//! a replayed bundle because the machine it verified on happened to agree.
//!
//! Key material is supplied through [`RealmAuthorityKeyDirectory`]. Resolving a
//! DID is an I/O act with an egress policy attached; it does not belong inside
//! a pure verifier. A verification method the directory does not know is
//! [`RealmAuthorityChainError::MaterialIncomplete`] — never a pass.

use std::collections::BTreeMap;

use arkret_canonical::{Timestamp, canonical};
use arkret_models_identity::{AuthenticatedServiceResolution, ResolutionMethodHistoryEvidence};
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::detached_object::verify_detached_object_signature;
use arkret_wire::{
    Base64UrlString, CommittedEventFullView, DetachedObjectSignature, DetachedSignatureContext,
    Did, DidCoreId, DidUrl, Event, EventId, EventKind, RealmAuthorityBundle,
    RealmAuthorityHandoffId, RealmId, StreamCommit, StreamCommitAuthorityRef,
    project_did_to_core_id,
};

/// Every way the authority chain can fail to establish its claim.
///
/// The variants are separated because the operator responses differ: missing
/// material can be retried once the resolver has the document, a broken chain
/// or an invalid signature never can.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RealmAuthorityChainError {
    /// A verification method, key, or carrier the verifier needs was not
    /// supplied. This is the one retryable variant; it still fails closed.
    #[error("realm authority material is incomplete: {0}")]
    MaterialIncomplete(String),
    /// The genesis-to-current chain does not connect: a missing hop, a fork, a
    /// Station that does not continue its predecessor, or a coordinate that
    /// contradicts the carried records.
    #[error("realm authority chain is broken: {0}")]
    ChainBroken(String),
    /// A detached signature did not verify, carried the wrong domain context,
    /// or did not address the body it claims to seal.
    #[error("realm authority signature is invalid: {0}")]
    SignatureInvalid(String),
    /// A generation number is not the one the chain requires: a skipped
    /// number, a non-consecutive handoff, or a Commit whose generation the
    /// bundle does not cover.
    #[error("realm authority generation does not match: {0}")]
    GenerationMismatch(String),
    /// A signature was made by a Station other than the authority of its own
    /// generation.
    #[error("realm authority signer Station binding does not hold: {0}")]
    StationMismatch(String),
    /// The DID route dimension does not bind: the route record is not an
    /// authenticated resolution of `current_service_id`, or the online
    /// assertion is signed by a method that document does not carry.
    #[error("realm authority route binding does not match: {0}")]
    RouteMismatch(String),
    /// The bundle is outside the freshness window the caller stated. A cached
    /// valid prefix is not evidence that no later handoff exists.
    #[error("realm authority material is not fresh: {0}")]
    NotFresh(String),
}

impl RealmAuthorityChainError {
    /// The single mapping from a chain failure to the registered protocol
    /// error code it surfaces; `None` where the spec registers no code that
    /// covers every failure the variant carries.
    ///
    /// A non-governance receiver rejects an invalid governance `StreamCommit`
    /// signature, and a Commit whose signer the verified genesis/handoff chain
    /// does not name as the governance Station of that generation, as
    /// `signature_invalid` (`sync/federation.md` section 3,
    /// `ak.vector.federation.non_governance_receiver_trusts_governance_commit.v1`);
    /// invite delivery reports every invalid signature or proof binding the
    /// same way (`sync/invite-addressing.md` section 6 step 4). A generation
    /// that the chain does not install, or a signed `governance_generation` /
    /// `authority_ref` that does not bind to the installing record, is that
    /// signer-authority binding failure.
    ///
    /// `MaterialIncomplete`, `ChainBroken`, `RouteMismatch` and `NotFresh` have
    /// no registered code: they mix structural, resolution, freshness and
    /// verifier-local causes, so the calling operation classifies them.
    #[must_use]
    pub const fn error_code(&self) -> Option<arkret_wire::ErrorCode> {
        match self {
            Self::SignatureInvalid(_) | Self::StationMismatch(_) | Self::GenerationMismatch(_) => {
                Some(arkret_wire::ErrorCode::SignatureInvalid)
            }
            Self::MaterialIncomplete(_)
            | Self::ChainBroken(_)
            | Self::RouteMismatch(_)
            | Self::NotFresh(_) => None,
        }
    }
}

/// Fail-closed outcomes when several untrusted locators have each produced a
/// cryptographically verified authority result.
///
/// A locator is intentionally absent from this API. Only
/// [`VerifiedRealmAuthority`] values returned by
/// [`verify_realm_authority_bundle`] can participate in convergence.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RealmAuthorityConvergenceError {
    /// No locator produced a complete, fresh, nonce-bound verified chain.
    #[error("no verified Realm authority chain is available")]
    NoVerifiedAuthority,
    /// Individually valid results disagree on the authority history or the
    /// current Realm-stream cut. Choosing either would create a split brain.
    #[error("verified Realm authority chains conflict")]
    ConflictingVerifiedAuthorities,
}

type ChainResult<T> = Result<T, RealmAuthorityChainError>;

use RealmAuthorityChainError as E;

/// Public key material for the verification methods an authority chain names.
///
/// Implementations resolve however the deployment resolves DIDs; the verifier
/// only ever asks, and treats a `None` as incomplete material.
pub trait RealmAuthorityKeyDirectory {
    fn public_key(&self, verification_method: &DidUrl) -> Option<PublicKeyMaterial>;

    /// Resolve the method at this signature's own authenticated time. A method
    /// URL may retain its name across a key rotation; its current key cannot
    /// substitute for the key that signed an accepted historical object.
    fn public_key_at(
        &self,
        verification_method: &DidUrl,
        signed_at: Timestamp,
    ) -> Option<PublicKeyMaterial> {
        let _ = signed_at;
        self.public_key(verification_method)
    }
}

/// Pre-resolved key material, keyed by the exact verification-method DID URL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RealmAuthorityKeyMap {
    keys: BTreeMap<String, PublicKeyMaterial>,
    historical_keys: BTreeMap<(String, Timestamp), PublicKeyMaterial>,
}

impl RealmAuthorityKeyMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        verification_method: &DidUrl,
        key: PublicKeyMaterial,
    ) -> Option<PublicKeyMaterial> {
        self.keys
            .insert(verification_method.as_str().to_owned(), key)
    }

    /// Store the verified key for this exact method and signature time.
    pub fn insert_at(
        &mut self,
        verification_method: &DidUrl,
        signed_at: Timestamp,
        key: PublicKeyMaterial,
    ) -> Option<PublicKeyMaterial> {
        self.historical_keys
            .insert((verification_method.as_str().to_owned(), signed_at), key)
    }

    #[must_use]
    pub fn with_key(mut self, verification_method: &DidUrl, key: PublicKeyMaterial) -> Self {
        self.insert(verification_method, key);
        self
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len() + self.historical_keys.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.historical_keys.is_empty()
    }
}

impl RealmAuthorityKeyDirectory for RealmAuthorityKeyMap {
    fn public_key(&self, verification_method: &DidUrl) -> Option<PublicKeyMaterial> {
        self.keys.get(verification_method.as_str()).cloned()
    }

    fn public_key_at(
        &self,
        verification_method: &DidUrl,
        signed_at: Timestamp,
    ) -> Option<PublicKeyMaterial> {
        let method = verification_method.as_str();
        if let Some(key) = self.historical_keys.get(&(method.to_owned(), signed_at)) {
            return Some(key.clone());
        }
        if self
            .historical_keys
            .keys()
            .any(|(known_method, _)| known_method == method)
        {
            return None;
        }
        self.public_key(verification_method)
    }
}

/// Adapt a closure — typically "ask the deployment's DID resolver" — into a
/// [`RealmAuthorityKeyDirectory`].
///
/// A blanket `impl<F: Fn(..)>` would collide with the concrete
/// [`RealmAuthorityKeyMap`] impl under coherence, so the wrapper is explicit.
pub struct RealmAuthorityKeyLookup<F>(pub F);

impl<F> RealmAuthorityKeyDirectory for RealmAuthorityKeyLookup<F>
where
    F: Fn(&DidUrl) -> Option<PublicKeyMaterial>,
{
    fn public_key(&self, verification_method: &DidUrl) -> Option<PublicKeyMaterial> {
        (self.0)(verification_method)
    }
}

/// The caller's own clock and nonce.
///
/// `expected_nonce` must be the nonce the caller put in its own
/// [`arkret_wire::RealmAuthorityBundleRequestBody`]. Accepting a bundle whose assertion
/// answers somebody else's nonce is accepting a replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmAuthorityFreshness {
    pub now: Timestamp,
    pub expected_nonce: Base64UrlString,
}

impl RealmAuthorityFreshness {
    pub fn new(now: Timestamp, expected_nonce: Base64UrlString) -> Self {
        Self {
            now,
            expected_nonce,
        }
    }
}

/// The authority of one generation, and the records that may legitimately be
/// named as having installed it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct GenerationAuthority {
    service_id: DidCoreId,
    effective_from: Timestamp,
    frozen_at: Option<Timestamp>,
    /// Generation 0: the genesis Event. Generation `k > 0`: either the handoff
    /// record or the governance-station change Event it carries — the closed
    /// union `StreamCommitAuthorityRef` admits exactly these two spellings.
    installing_event: EventId,
    installing_handoff: Option<RealmAuthorityHandoffId>,
    final_realm_head: Option<arkret_wire::CommitStreamHead>,
}

impl GenerationAuthority {
    fn admits(&self, authority_ref: &StreamCommitAuthorityRef) -> bool {
        match authority_ref {
            StreamCommitAuthorityRef::GenesisOrChangeEvent(event_id) => {
                *event_id == self.installing_event
            }
            StreamCommitAuthorityRef::Handoff(handoff_id) => {
                self.installing_handoff.as_ref() == Some(handoff_id)
            }
        }
    }
}

/// A fully verified authority chain, and the only thing that may be used to
/// judge an individual `StreamCommit`.
///
/// It is deliberately not constructible except by
/// [`verify_realm_authority_bundle`]: holding one *is* the proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRealmAuthority {
    realm_id: RealmId,
    current_generation: u64,
    current_service_id: DidCoreId,
    generations: BTreeMap<u64, GenerationAuthority>,
    /// Exact canonical bytes of the verified genesis, handoff history, and
    /// current stream cut. This is an internal equality witness, not a wire
    /// digest or a substitute proof. Keeping the complete bytes makes a
    /// same-id handoff equivocation or a same-generation different cut
    /// visible to convergence instead of collapsing both to coordinates.
    chain_and_cut_identity: Vec<u8>,
    current_assertion_expires_at: Option<Timestamp>,
    current_realm_stream_head: Option<arkret_wire::CommitStreamHead>,
}

/// An exact historical Commit verified against a complete current chain.
/// Private fields prevent a storage caller from inventing a lower-tenure allowance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedHistoricalStreamCommit {
    current_generation: u64,
    current_authority: GenerationAuthority,
    commit: StreamCommit,
}

impl VerifiedHistoricalStreamCommit {
    pub fn binds(
        &self,
        realm_id: &RealmId,
        generation: u64,
        service_id: &DidCoreId,
        authority_ref: &StreamCommitAuthorityRef,
        commit: &StreamCommit,
    ) -> bool {
        self.commit.realm_id() == Some(realm_id)
            && self.current_generation == generation
            && &self.current_authority.service_id == service_id
            && self.current_authority.admits(authority_ref)
            && &self.commit == commit
            && commit.governance_generation < generation
    }
}

impl VerifiedRealmAuthority {
    /// Carry the verified historical signature and frozen head checks into
    /// the receiver's locked replica transaction without admitting a new Event.
    pub fn verify_historical_commit(
        &self,
        commit: &StreamCommit,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> ChainResult<VerifiedHistoricalStreamCommit> {
        self.verify_commit(commit, keys)?;
        if commit.governance_generation >= self.current_generation {
            return Err(E::GenerationMismatch("Commit is not historical".into()));
        }
        Ok(VerifiedHistoricalStreamCommit {
            current_generation: self.current_generation,
            current_authority: self
                .generations
                .get(&self.current_generation)
                .ok_or_else(|| E::GenerationMismatch("current generation is absent".into()))?
                .clone(),
            commit: commit.clone(),
        })
    }
    #[must_use]
    pub fn realm_id(&self) -> &RealmId {
        &self.realm_id
    }

    #[must_use]
    pub fn current_generation(&self) -> u64 {
        self.current_generation
    }

    #[must_use]
    pub fn current_service_id(&self) -> &DidCoreId {
        &self.current_service_id
    }

    /// Deadline of the independently verified online assertion. Accepted
    /// historical authority material has no current-tenure lease.
    pub fn current_assertion_expires_at(&self) -> Option<Timestamp> {
        self.current_assertion_expires_at
    }

    /// Independent lower bound authenticated by the online current assertion.
    pub fn current_realm_stream_head(&self) -> Option<&arkret_wire::CommitStreamHead> {
        self.current_realm_stream_head.as_ref()
    }

    /// The governance Station that held authority at `generation`, or `None`
    /// when this bundle does not cover that generation at all.
    #[must_use]
    pub fn authority_service_at(&self, generation: u64) -> Option<&DidCoreId> {
        self.generations
            .get(&generation)
            .map(|authority| &authority.service_id)
    }

    /// Bind an original private artifact to its actual issuing tenure.
    /// The reference, when carried by the artifact, must name that tenure.
    /// This does not verify the artifact signature or grant current access.
    pub fn authorizes_issuer_at(
        &self,
        issuer: &DidCoreId,
        reference: Option<&StreamCommitAuthorityRef>,
        issued_at: Timestamp,
    ) -> bool {
        self.generations.values().any(|authority| {
            &authority.service_id == issuer
                && reference.is_none_or(|reference| authority.admits(reference))
                && issued_at >= authority.effective_from
                && authority.frozen_at.is_none_or(|end| {
                    arkret_wire::ProtocolTimeToleranceScenario::AuthorityTerm
                        .accepts_at(issued_at, end)
                })
        })
    }

    /// Verify the original and signing Stations belong to one continuous chain, in order.
    pub fn authorizes_successor_at(
        &self,
        original: &DidCoreId,
        signer: &DidCoreId,
        at: Timestamp,
    ) -> bool {
        let mut original_seen = false;
        for tenure in self.generations.values() {
            original_seen |= &tenure.service_id == original;
            if original_seen
                && &tenure.service_id == signer
                && at >= tenure.effective_from
                && tenure.frozen_at.is_none_or(|end| {
                    arkret_wire::ProtocolTimeToleranceScenario::AuthorityTerm.accepts_at(at, end)
                })
            {
                return true;
            }
        }
        false
    }

    /// Match an artifact's explicit generation and its own issuing window.
    /// A Station returning in a later generation cannot lend that new window
    /// to a proof which still names an earlier generation.
    #[must_use]
    pub fn authorizes_generation_issuer_at(
        &self,
        issuer: &DidCoreId,
        generation: u64,
        issued_at: Timestamp,
    ) -> bool {
        self.generations.get(&generation).is_some_and(|authority| {
            &authority.service_id == issuer
                && issued_at >= authority.effective_from
                && authority.frozen_at.is_none_or(|end| {
                    arkret_wire::ProtocolTimeToleranceScenario::AuthorityTerm
                        .accepts_at(issued_at, end)
                })
        })
    }

    /// Match an exact current authority reference without accepting an unverified route hint.
    pub fn binds_current_authority(
        &self,
        generation: u64,
        reference: &StreamCommitAuthorityRef,
    ) -> bool {
        generation == self.current_generation
            && self
                .generations
                .get(&generation)
                .is_some_and(|authority| authority.admits(reference))
    }

    /// Verify one `StreamCommit` against the generation that actually held
    /// authority when it was made.
    ///
    /// Structural equality against a `CommittedEventRef` is *not* part of this
    /// and must never substitute for it: matching coordinates prove only that
    /// somebody echoed the coordinates back.
    pub fn verify_commit(
        &self,
        commit: &StreamCommit,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> ChainResult<()> {
        commit
            .validate_shape()
            .map_err(|error| E::ChainBroken(error.to_string()))?;
        if commit.realm_id() != Some(&self.realm_id) {
            return Err(E::ChainBroken(format!(
                "commit belongs to stream {:?} but the verified authority is for {}",
                commit.stream_ref, self.realm_id
            )));
        }
        let authority = self
            .generations
            .get(&commit.governance_generation)
            .ok_or_else(|| {
                E::GenerationMismatch(format!(
                    "commit claims authority generation {} but the bundle only covers 0..={}",
                    commit.governance_generation, self.current_generation
                ))
            })?;
        if !authority.admits(&commit.authority_ref) {
            return Err(E::GenerationMismatch(format!(
                "commit authority_ref does not name the record that installed generation {}",
                commit.governance_generation
            )));
        }
        if let Some(final_head) = &authority.final_realm_head
            && commit.stream_ref == final_head.stream_ref
            && (commit.stream_position > final_head.stream_position
                || (commit.stream_position == final_head.stream_position
                    && commit.commit_id != final_head.commit_id))
        {
            return Err(E::GenerationMismatch(
                "the outgoing Station signed past its frozen Realm head".into(),
            ));
        }
        let signer = signature_service_id(&commit.signature)?;
        if signer != authority.service_id {
            return Err(E::StationMismatch(format!(
                "commit at generation {} is signed by {signer}, not by that generation's \
                 governance Station {}",
                commit.governance_generation, authority.service_id
            )));
        }
        verify_commit_signature(commit, keys)
    }

    /// Verify a resolved `(StreamCommit, Event)` pair: the commit's authority,
    /// and the Event's own content binding.
    pub fn verify_committed_item(
        &self,
        item: &CommittedEventFullView,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> ChainResult<()> {
        item.validate_shape()
            .map_err(|error| E::ChainBroken(error.to_string()))?;
        verify_event_content_binding(&item.event)?;
        self.verify_commit(&item.commit, keys)
    }
}

#[cfg(test)]
mod tests;

mod accepted;
pub use accepted::*;
