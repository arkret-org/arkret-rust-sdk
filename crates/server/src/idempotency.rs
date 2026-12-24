//! Applet transaction idempotency window (`applet-integration.md` §7.3 /
//! §7.3.1).
//!
//! The idempotency identity is the spec 5-tuple `(operation_id, direction,
//! source_id, destination_id, idempotency_key)`
//! (`operation-registry.json` `idempotency_identity_fields`). Each record
//! additionally pins the canonical body digest and the per-delivery
//! `delivery_authentication_record_digest` formed at verification time, so a rotated key
//! or a different signer can never replay an old `Idempotency-Key` as a
//! benign duplicate.
//!
//! The API is claim-based: [`IdempotencyWindow::claim`] atomically performs
//! lookup **and** placeholder insertion inside a single lock acquisition, so
//! the idempotency record is persisted *before* the caller runs any external
//! side effect (the ordering `applet-integration.md` §7.3 requires) and two
//! concurrent deliveries of the same identity can never both observe
//! "fresh". After processing, the caller either
//! [`TransactionIdempotencyStore::record`]s the claim with the outcome to replay to
//! future duplicates, or [`TransactionIdempotencyStore::release`]s it so the peer can
//! retry.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use arkret_wire::{DidCoreId, Hash, WireError};

/// Delivery direction component of the idempotency identity
/// (`applet-integration.md` §7.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdempotencyDirection {
    /// Arkret node pushing a transaction to an Applet service.
    NodeToApplet,
    /// Installed Applet service / bridge pushing an external-network
    /// transaction to the arkret edge inbound endpoint.
    AppletToArkretInbound,
}

impl IdempotencyDirection {
    /// Canonical wire label used inside `delivery_authentication_record_digest` tuples.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NodeToApplet => "node_to_applet",
            Self::AppletToArkretInbound => "applet_to_arkret_inbound",
        }
    }
}

/// Spec 5-tuple idempotency identity
/// (`applet-integration.md` §7.3 requires the idempotency identity to bind at
/// least `(operation_id, direction, Source-Service-ID, Destination-Service-ID,
/// Idempotency-Key)`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdempotencyIdentity {
    pub operation_id: String,
    pub direction: IdempotencyDirection,
    pub source_id: DidCoreId,
    pub destination_id: DidCoreId,
    pub idempotency_key: String,
}

impl IdempotencyIdentity {
    /// Identity for a `ak.edge.applet.transaction.command.submit.v1` delivery.
    pub fn applet_transaction(
        direction: IdempotencyDirection,
        source_id: DidCoreId,
        destination_id: DidCoreId,
        idempotency_key: impl Into<String>,
    ) -> Self {
        Self {
            operation_id:
                arkret_wire::ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1
                    .to_owned(),
            direction,
            source_id,
            destination_id,
            idempotency_key: idempotency_key.into(),
        }
    }
}

/// Storage-neutral decision for an Applet transaction idempotency claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionClaim<T> {
    Claimed(u64),
    Pending,
    Duplicate(T),
    Conflict,
}

/// Persistence contract for Applet transaction idempotency.
///
/// Production services should use a durable implementation so claims and
/// completed outcomes survive restarts for the full retention window.
pub trait TransactionIdempotencyStore<T>: Send + Sync + 'static {
    type Error;

    fn claim(
        &self,
        identity: &IdempotencyIdentity,
        body_digest: &str,
        delivery_authentication_record_digest: &str,
    ) -> Result<TransactionClaim<T>, Self::Error>;

    /// Claim with a cancellation guard. Mark the start of external effects before
    /// calling them; dropping a pre-effect claim releases it, while an unknown
    /// external outcome remains pending for explicit reconciliation.
    fn claim_scoped<'a>(
        &'a self,
        identity: &'a IdempotencyIdentity,
        body_digest: &'a str,
        delivery_authentication_record_digest: &'a str,
    ) -> Result<ScopedTransactionClaim<'a, T, Self>, Self::Error>
    where
        Self: Sized,
    {
        Ok(
            match self.claim(identity, body_digest, delivery_authentication_record_digest)? {
                TransactionClaim::Claimed(lease) => {
                    ScopedTransactionClaim::Claimed(TransactionClaimGuard {
                        store: self,
                        lease,
                        identity,
                        body_digest,
                        delivery_authentication_record_digest,
                        release_on_drop: true,
                        marker: std::marker::PhantomData,
                    })
                }
                TransactionClaim::Pending => ScopedTransactionClaim::Pending,
                TransactionClaim::Duplicate(outcome) => ScopedTransactionClaim::Duplicate(outcome),
                TransactionClaim::Conflict => ScopedTransactionClaim::Conflict,
            },
        )
    }

    /// Atomically fence the transition before dispatching a side effect.
    fn begin_effect(
        &self,
        lease: u64,
        identity: &IdempotencyIdentity,
        body_digest: &str,
        delivery_authentication_record_digest: &str,
    ) -> Result<(), Self::Error>;

    fn record(
        &self,
        lease: u64,
        identity: &IdempotencyIdentity,
        body_digest: &str,
        delivery_authentication_record_digest: &str,
        outcome: &T,
    ) -> Result<(), Self::Error>;

    fn release(
        &self,
        lease: u64,
        identity: &IdempotencyIdentity,
        body_digest: &str,
        delivery_authentication_record_digest: &str,
    ) -> Result<(), Self::Error>;
}

/// Claim result that carries a cancellation guard for a newly reserved identity.
pub enum ScopedTransactionClaim<'a, T, S: TransactionIdempotencyStore<T>> {
    Claimed(TransactionClaimGuard<'a, T, S>),
    Pending,
    Duplicate(T),
    Conflict,
}

/// A claim is released on cancellation only before the external effect starts.
/// After that boundary the caller must reconcile the actual outcome and settle
/// the record, or leave it pending through its retention period.
pub struct TransactionClaimGuard<'a, T, S: TransactionIdempotencyStore<T>> {
    store: &'a S,
    lease: u64,
    identity: &'a IdempotencyIdentity,
    body_digest: &'a str,
    delivery_authentication_record_digest: &'a str,
    release_on_drop: bool,
    marker: std::marker::PhantomData<T>,
}

impl<T, S: TransactionIdempotencyStore<T>> TransactionClaimGuard<'_, T, S> {
    /// Only dispatch after this succeeds. An external sink must still deduplicate
    /// by transaction identity if the outcome is unknown at lease expiry.
    pub fn begin_effect(&mut self) -> Result<(), S::Error> {
        self.store.begin_effect(
            self.lease,
            self.identity,
            self.body_digest,
            self.delivery_authentication_record_digest,
        )?;
        self.release_on_drop = false;
        Ok(())
    }

    pub fn settle(mut self, outcome: &T) -> Result<(), S::Error> {
        self.release_on_drop = false;
        self.store.record(
            self.lease,
            self.identity,
            self.body_digest,
            self.delivery_authentication_record_digest,
            outcome,
        )
    }
}

impl<T, S: TransactionIdempotencyStore<T>> Drop for TransactionClaimGuard<'_, T, S> {
    fn drop(&mut self) {
        if self.release_on_drop {
            let _ = self.store.release(
                self.lease,
                self.identity,
                self.body_digest,
                self.delivery_authentication_record_digest,
            );
        }
    }
}

/// Decision returned by [`IdempotencyWindow::claim`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdempotencyClaim<T> {
    /// First delivery of this identity within the window. The placeholder
    /// record is already persisted; the caller MUST process the request and
    /// then call [`TransactionIdempotencyStore::record`] (or
    /// [`TransactionIdempotencyStore::release`] on failure).
    Fresh(u64),
    /// The same identity + body digest + anchor is currently being
    /// processed by another caller. The caller MUST NOT execute side
    /// effects; answer with a retryable signal.
    InFlight { first_seen: Instant },
    /// Exact duplicate of a completed delivery (identity, body digest and
    /// anchor all match). The caller MUST return the cached outcome and MUST
    /// NOT re-execute side effects (`applet-integration.md` §7.3).
    Duplicate { outcome: T, first_seen: Instant },
    /// Same identity but a different canonical body digest or a different
    /// `delivery_authentication_record_digest`. The caller MUST fail closed with
    /// `duplicate_conflict` (`applet-integration.md` §7.3).
    DuplicateConflict { first_seen: Instant },
    /// The window is full of retained records. Retry after capacity becomes available.
    CapacityExhausted,
}

#[derive(Clone, Debug)]
enum EntryState<T> {
    InFlight,
    Executing,
    Completed(T),
}

#[derive(Clone, Debug)]
struct IdempotencyEntry<T> {
    body_digest: Hash,
    delivery_authentication_record_digest: String,
    first_seen: Instant,
    expiry: (Instant, u64),
    state: EntryState<T>,
}

#[derive(Debug)]
struct WindowState<T> {
    entries: HashMap<IdempotencyIdentity, IdempotencyEntry<T>>,
    deadlines: BTreeMap<(Instant, u64), IdempotencyIdentity>,
    serial: u64,
}
impl<T> WindowState<T> {
    fn expire(&mut self, now: Instant) {
        while self
            .deadlines
            .first_key_value()
            .is_some_and(|((deadline, _), _)| *deadline <= now)
        {
            if let Some((_, identity)) = self.deadlines.pop_first() {
                self.entries.remove(&identity);
            }
        }
    }
}

/// Bounded-time sliding window that dedupes inbound Applet transaction
/// deliveries. `T` is the cached outcome replayed to exact duplicates.
#[derive(Debug)]
pub struct IdempotencyWindow<T> {
    window: Duration,
    max_entries: usize,
    inner: Mutex<WindowState<T>>,
}

impl<T: Clone> IdempotencyWindow<T> {
    /// Construct a window with the given retention duration. Per spec
    /// (`api-conventions.md` §6.1) receivers MUST retain idempotency
    /// records for at least 24 hours from record creation, and the
    /// window MUST be no shorter than the signature replay window plus
    /// the maximum allowed clock skew.
    pub fn new(window: Duration) -> Self {
        Self::with_capacity(window, 100_000)
    }

    /// Set the maximum number of records retained by this in-memory store.
    pub fn with_capacity(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries: max_entries.max(1),
            inner: Mutex::new(WindowState {
                entries: HashMap::new(),
                deadlines: BTreeMap::new(),
                serial: 0,
            }),
        }
    }

    /// Atomically look up the identity and, when unseen (or aged out),
    /// persist an in-flight placeholder — all under a single lock, so the
    /// record exists before the caller runs any external side effect and no
    /// two concurrent claims of the same identity can both be `Fresh`.
    ///
    /// Aged-out entries are overwritten by the new claim (never a no-op), so
    /// a key that idles past the window becomes dedupable again immediately.
    pub fn claim(
        &self,
        identity: &IdempotencyIdentity,
        body_digest: &Hash,
        delivery_authentication_record_digest: &str,
    ) -> IdempotencyClaim<T> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        inner.expire(now);
        if let Some(entry) = inner.entries.get(identity) {
            if &entry.body_digest != body_digest
                || entry.delivery_authentication_record_digest
                    != delivery_authentication_record_digest
            {
                return IdempotencyClaim::DuplicateConflict {
                    first_seen: entry.first_seen,
                };
            }
            return match &entry.state {
                EntryState::InFlight | EntryState::Executing => IdempotencyClaim::InFlight {
                    first_seen: entry.first_seen,
                },
                EntryState::Completed(outcome) => IdempotencyClaim::Duplicate {
                    outcome: outcome.clone(),
                    first_seen: entry.first_seen,
                },
            };
        }
        // Reclaim expired records before rejecting a new identity at capacity.
        // Retained claims and outcomes may not be evicted to admit a new key.
        if inner.entries.len() >= self.max_entries {
            return IdempotencyClaim::CapacityExhausted;
        }
        // Unseen or aged out: (re)claim by overwriting the slot.
        // Keep uncertain effects at least through the retention window.
        // The claim generation fences late settlers after reclamation.
        let Some(deadline) = now.checked_add(self.window.max(Duration::from_secs(300))) else {
            return IdempotencyClaim::CapacityExhausted;
        };
        let Some(lease) = inner.serial.checked_add(1) else {
            return IdempotencyClaim::CapacityExhausted;
        };
        inner.serial = lease;
        let expiry = (deadline, lease);
        inner.deadlines.insert(expiry, identity.clone());
        inner.entries.insert(
            identity.clone(),
            IdempotencyEntry {
                body_digest: body_digest.clone(),
                delivery_authentication_record_digest: delivery_authentication_record_digest
                    .to_owned(),
                first_seen: now,
                expiry,
                state: EntryState::InFlight,
            },
        );
        IdempotencyClaim::Fresh(lease)
    }

    pub fn gc(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.expire(Instant::now());
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn settle(
        &self,
        lease: u64,
        identity: &IdempotencyIdentity,
        body: &Hash,
        anchor: &str,
        outcome: Option<T>,
    ) -> Result<(), WireError> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        inner.expire(now);
        let entry = inner
            .entries
            .get_mut(identity)
            .filter(|e| {
                e.expiry.1 == lease
                    && &e.body_digest == body
                    && e.delivery_authentication_record_digest == anchor
                    && (matches!(e.state, EntryState::InFlight)
                        || outcome.is_some() && matches!(e.state, EntryState::Executing))
            })
            .ok_or_else(|| {
                WireError::Protocol("settlement does not match a pending claim".into())
            })?;
        let old = entry.expiry;
        if let Some(outcome) = outcome {
            let expiry = (
                now.checked_add(self.window)
                    .ok_or_else(|| WireError::Protocol("retention duration overflow".into()))?,
                lease,
            );
            entry.state = EntryState::Completed(outcome);
            entry.expiry = expiry;
            inner.deadlines.insert(expiry, identity.clone());
            if expiry != old {
                inner.deadlines.remove(&old);
            }
        } else {
            inner.entries.remove(identity);
            inner.deadlines.remove(&old);
        }
        Ok(())
    }
}

impl<T: Clone + Send + 'static> TransactionIdempotencyStore<T> for IdempotencyWindow<T> {
    type Error = WireError;

    fn claim(
        &self,
        identity: &IdempotencyIdentity,
        body_digest: &str,
        delivery_authentication_record_digest: &str,
    ) -> Result<TransactionClaim<T>, Self::Error> {
        let body_digest = Hash::new(body_digest)?;
        Ok(
            match self.claim(
                identity,
                &body_digest,
                delivery_authentication_record_digest,
            ) {
                IdempotencyClaim::Fresh(lease) => TransactionClaim::Claimed(lease),
                IdempotencyClaim::InFlight { .. } => TransactionClaim::Pending,
                IdempotencyClaim::Duplicate { outcome, .. } => TransactionClaim::Duplicate(outcome),
                IdempotencyClaim::DuplicateConflict { .. } => TransactionClaim::Conflict,
                IdempotencyClaim::CapacityExhausted => {
                    return Err(WireError::ProtocolCode {
                        code: arkret_wire::ErrorCode::TemporarilyUnavailable,
                        message: "idempotency window capacity exhausted".into(),
                    });
                }
            },
        )
    }

    fn begin_effect(
        &self,
        lease: u64,
        identity: &IdempotencyIdentity,
        body_digest: &str,
        anchor: &str,
    ) -> Result<(), Self::Error> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        inner.expire(now);
        let entry = inner
            .entries
            .get_mut(identity)
            .filter(|e| {
                e.expiry.1 == lease
                    && e.body_digest.as_str() == body_digest
                    && e.delivery_authentication_record_digest == anchor
                    && matches!(e.state, EntryState::InFlight)
            })
            .ok_or_else(|| WireError::Protocol("effect requires a live unstarted claim".into()))?;
        let expiry = (
            now.checked_add(self.window.max(Duration::from_secs(300)))
                .ok_or_else(|| WireError::Protocol("effect lease overflow".into()))?,
            lease,
        );
        let old = entry.expiry;
        entry.expiry = expiry;
        entry.state = EntryState::Executing;
        inner.deadlines.remove(&old);
        inner.deadlines.insert(expiry, identity.clone());
        Ok(())
    }

    fn record(
        &self,
        lease: u64,
        identity: &IdempotencyIdentity,
        body_digest: &str,
        delivery_authentication_record_digest: &str,
        outcome: &T,
    ) -> Result<(), Self::Error> {
        self.settle(
            lease,
            identity,
            &Hash::new(body_digest)?,
            delivery_authentication_record_digest,
            Some(outcome.clone()),
        )
    }

    fn release(
        &self,
        lease: u64,
        identity: &IdempotencyIdentity,
        body_digest: &str,
        delivery_authentication_record_digest: &str,
    ) -> Result<(), Self::Error> {
        self.settle(
            lease,
            identity,
            &Hash::new(body_digest)?,
            delivery_authentication_record_digest,
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use arkret_canonical::canonical;

    use super::*;

    fn hash_of(bytes: &[u8]) -> Hash {
        Hash::new(canonical::sha256_digest(bytes)).unwrap()
    }

    fn identity(key: &str) -> IdempotencyIdentity {
        IdempotencyIdentity::applet_transaction(
            IdempotencyDirection::NodeToApplet,
            DidCoreId::new("ak:did_core:webvh:QmSrc").unwrap(),
            DidCoreId::new("ak:did_core:webvh:QmDst").unwrap(),
            key,
        )
    }

    fn window() -> IdempotencyWindow<u32> {
        IdempotencyWindow::new(Duration::from_secs(5 * 60))
    }

    #[test]
    fn claim_is_fresh_for_unseen_identity_and_persists_placeholder() {
        let win = window();
        let body = hash_of(b"hello");
        let IdempotencyClaim::Fresh(_) = win.claim(&identity("key-1"), &body, "anchor-a") else {
            panic!("expected fresh claim")
        };
        // The placeholder is persisted before any side effect runs: a second
        // concurrent claim observes InFlight, never Fresh.
        assert!(matches!(
            win.claim(&identity("key-1"), &body, "anchor-a"),
            IdempotencyClaim::InFlight { .. }
        ));
    }

    #[test]
    fn completed_claim_replays_outcome_to_exact_duplicates() {
        let win = window();
        let body = hash_of(b"hello");
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("key-1"), &body, "anchor-a")
        else {
            panic!("expected fresh claim")
        };
        assert!(
            win.settle(lease, &identity("key-1"), &body, "anchor-a", Some(7))
                .is_ok()
        );
        match win.claim(&identity("key-1"), &body, "anchor-a") {
            IdempotencyClaim::Duplicate { outcome, .. } => assert_eq!(outcome, 7),
            other => panic!("expected Duplicate, got {other:?}"),
        }
    }

    #[test]
    fn mismatched_body_digest_or_anchor_is_duplicate_conflict() {
        let win = window();
        let body_a = hash_of(b"hello");
        let body_b = hash_of(b"world");
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("key-1"), &body_a, "anchor-a")
        else {
            panic!("expected fresh claim")
        };
        win.settle(lease, &identity("key-1"), &body_a, "anchor-a", Some(7))
            .unwrap();
        // Different canonical body digest.
        assert!(matches!(
            win.claim(&identity("key-1"), &body_b, "anchor-a"),
            IdempotencyClaim::DuplicateConflict { .. }
        ));
        // Same body, different delivery_authentication_record_digest (e.g. rotated key).
        assert!(matches!(
            win.claim(&identity("key-1"), &body_a, "anchor-b"),
            IdempotencyClaim::DuplicateConflict { .. }
        ));
        // Conflicts also apply to in-flight (not yet completed) claims.
        let IdempotencyClaim::Fresh(_) = win.claim(&identity("key-2"), &body_a, "anchor-a") else {
            panic!("expected fresh claim")
        };
        assert!(matches!(
            win.claim(&identity("key-2"), &body_b, "anchor-a"),
            IdempotencyClaim::DuplicateConflict { .. }
        ));
    }

    #[test]
    fn identity_components_are_all_significant() {
        let win = window();
        let body = hash_of(b"hello");
        let IdempotencyClaim::Fresh(_) = win.claim(&identity("key-1"), &body, "anchor-a") else {
            panic!("expected fresh claim")
        };
        // Same key but a different destination service DID is a distinct
        // identity, not a duplicate.
        let other_destination = IdempotencyIdentity::applet_transaction(
            IdempotencyDirection::NodeToApplet,
            DidCoreId::new("ak:did_core:webvh:QmSrc").unwrap(),
            DidCoreId::new("ak:did_core:webvh:QmOther").unwrap(),
            "key-1",
        );
        let IdempotencyClaim::Fresh(_) = win.claim(&other_destination, &body, "anchor-a") else {
            panic!("expected fresh claim")
        };
        // Same key but the opposite direction is also distinct.
        let other_direction = IdempotencyIdentity::applet_transaction(
            IdempotencyDirection::AppletToArkretInbound,
            DidCoreId::new("ak:did_core:webvh:QmSrc").unwrap(),
            DidCoreId::new("ak:did_core:webvh:QmDst").unwrap(),
            "key-1",
        );
        let IdempotencyClaim::Fresh(_) = win.claim(&other_direction, &body, "anchor-a") else {
            panic!("expected fresh claim")
        };
    }

    #[test]
    fn aged_out_entry_is_overwritten_and_dedupes_again() {
        let win: IdempotencyWindow<u32> = IdempotencyWindow::new(Duration::from_millis(1));
        let body = hash_of(b"hello");
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("key-1"), &body, "anchor-a")
        else {
            panic!("expected fresh claim")
        };
        win.settle(lease, &identity("key-1"), &body, "anchor-a", Some(7))
            .unwrap();
        std::thread::sleep(Duration::from_millis(10));
        // Aged out: the claim overwrites the stale entry (never a no-op)...
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("key-1"), &body, "anchor-a")
        else {
            panic!("expected fresh claim")
        };
        win.settle(lease, &identity("key-1"), &body, "anchor-a", Some(8))
            .unwrap();
        // ...so the very next duplicate is served from the NEW record.
        match win.claim(&identity("key-1"), &body, "anchor-a") {
            IdempotencyClaim::Duplicate { outcome, .. } => assert_eq!(outcome, 8),
            other => panic!("expected Duplicate with refreshed outcome, got {other:?}"),
        }
    }

    #[test]
    fn release_drops_in_flight_claim_but_never_completed_records() {
        let win = window();
        let body = hash_of(b"hello");
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("key-1"), &body, "anchor-a")
        else {
            panic!("expected fresh claim")
        };
        assert!(
            win.settle(lease, &identity("key-1"), &body, "anchor-a", None)
                .is_ok()
        );
        // Released: the retry claims fresh again.
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("key-1"), &body, "anchor-a")
        else {
            panic!("expected fresh claim")
        };
        win.settle(lease, &identity("key-1"), &body, "anchor-a", Some(7))
            .unwrap();
        // Completed records are not releasable.
        assert!(
            !win.settle(lease, &identity("key-1"), &body, "anchor-a", None)
                .is_ok()
        );
        assert!(matches!(
            win.claim(&identity("key-1"), &body, "anchor-a"),
            IdempotencyClaim::Duplicate { .. }
        ));
    }

    #[test]
    fn complete_is_a_noop_without_an_in_flight_claim() {
        let win = window();
        let body = hash_of(b"hello");
        let lease = 0;
        assert!(
            !win.settle(lease, &identity("key-1"), &body, "anchor-a", Some(7))
                .is_ok()
        );
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("key-1"), &body, "anchor-a")
        else {
            panic!("expected fresh claim")
        };
        assert!(
            win.settle(lease, &identity("key-1"), &body, "anchor-a", Some(7))
                .is_ok()
        );
        // Double-complete does not overwrite the settled outcome.
        assert!(
            !win.settle(lease, &identity("key-1"), &body, "anchor-a", Some(9))
                .is_ok()
        );
        match win.claim(&identity("key-1"), &body, "anchor-a") {
            IdempotencyClaim::Duplicate { outcome, .. } => assert_eq!(outcome, 7),
            other => panic!("expected Duplicate, got {other:?}"),
        }
    }

    #[test]
    fn gc_drops_aged_out_entries() {
        let win: IdempotencyWindow<u32> = IdempotencyWindow::new(Duration::from_millis(1));
        let body = hash_of(b"hello");
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("key-1"), &body, "anchor-a")
        else {
            panic!()
        };
        win.settle(lease, &identity("key-1"), &body, "anchor-a", Some(7))
            .unwrap();
        std::thread::sleep(Duration::from_millis(10));
        win.gc();
        assert!(win.is_empty());
        assert_eq!(win.len(), 0);
    }

    #[test]
    fn cancellation_releases_only_the_pre_effect_claim_and_pending_survives_retention() {
        let win = IdempotencyWindow::<u32>::new(Duration::from_millis(1));
        let key = identity("cancel");
        let body = hash_of(b"hello");
        let ScopedTransactionClaim::Claimed(pre_effect) =
            win.claim_scoped(&key, body.as_str(), "anchor").unwrap()
        else {
            panic!("fresh claim")
        };
        drop(pre_effect);
        let ScopedTransactionClaim::Claimed(mut started) =
            win.claim_scoped(&key, body.as_str(), "anchor").unwrap()
        else {
            panic!("reclaimed pre-effect claim")
        };
        let lease = started.lease;
        started.begin_effect().unwrap();
        drop(started);
        std::thread::sleep(Duration::from_millis(10));
        win.gc();
        assert!(matches!(
            win.claim_scoped(&key, body.as_str(), "anchor").unwrap(),
            ScopedTransactionClaim::Pending
        ));
        assert!(
            TransactionIdempotencyStore::record(
                &win,
                lease,
                &key,
                body.as_str(),
                "wrong-anchor",
                &9
            )
            .is_err()
        );
        TransactionIdempotencyStore::record(&win, lease, &key, body.as_str(), "anchor", &7)
            .unwrap();
        assert!(matches!(
            win.claim_scoped(&key, body.as_str(), "anchor").unwrap(),
            ScopedTransactionClaim::Duplicate(7)
        ));
    }

    #[test]
    fn capacity_rejects_new_claims_but_preserves_retained_outcomes() {
        let win = IdempotencyWindow::with_capacity(Duration::from_secs(60), 2);
        let body = hash_of(b"hello");
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("done"), &body, "anchor") else {
            panic!("expected fresh claim")
        };
        assert!(
            win.settle(lease, &identity("done"), &body, "anchor", Some(7))
                .is_ok()
        );
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("pending"), &body, "anchor")
        else {
            panic!("expected fresh claim")
        };
        assert_eq!(
            win.claim(&identity("new"), &body, "anchor"),
            IdempotencyClaim::CapacityExhausted
        );
        assert!(matches!(
            win.claim(&identity("done"), &body, "anchor"),
            IdempotencyClaim::Duplicate { outcome: 7, .. }
        ));
        assert!(matches!(
            win.claim(&identity("pending"), &body, "anchor"),
            IdempotencyClaim::InFlight { .. }
        ));
        assert!(
            win.settle(lease, &identity("pending"), &body, "anchor", None)
                .is_ok()
        );
        let IdempotencyClaim::Fresh(_) = win.claim(&identity("new"), &body, "anchor") else {
            panic!("expected fresh claim")
        };
    }

    #[test]
    fn expired_records_are_reclaimed_automatically_at_capacity() {
        let win = IdempotencyWindow::with_capacity(Duration::from_millis(1), 1);
        let body = hash_of(b"hello");
        let IdempotencyClaim::Fresh(lease) = win.claim(&identity("old"), &body, "anchor") else {
            panic!("expected fresh claim")
        };
        assert!(
            win.settle(lease, &identity("old"), &body, "anchor", Some(7))
                .is_ok()
        );
        std::thread::sleep(Duration::from_millis(10));
        let IdempotencyClaim::Fresh(_) = win.claim(&identity("new"), &body, "anchor") else {
            panic!("expected fresh claim")
        };
        assert_eq!(win.len(), 1);
    }

    #[test]
    fn concurrent_claims_of_same_identity_yield_exactly_one_fresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let win = Arc::new(window());
        let body = hash_of(b"hello");
        let fresh = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let mut joins = Vec::new();
        for _ in 0..8 {
            let win = Arc::clone(&win);
            let body = body.clone();
            let fresh = Arc::clone(&fresh);
            let barrier = Arc::clone(&barrier);
            joins.push(std::thread::spawn(move || {
                barrier.wait();
                match win.claim(&identity("key-1"), &body, "anchor-a") {
                    IdempotencyClaim::Fresh(_) => {
                        fresh.fetch_add(1, Ordering::SeqCst);
                    }
                    IdempotencyClaim::InFlight { .. } | IdempotencyClaim::Duplicate { .. } => {}
                    IdempotencyClaim::DuplicateConflict { .. } => {
                        panic!("matching body/anchor must never conflict")
                    }
                    IdempotencyClaim::CapacityExhausted => {
                        panic!("one key cannot exhaust the window")
                    }
                }
            }));
        }
        for join in joins {
            join.join().unwrap();
        }
        // The claim is atomic (lookup + placeholder under one lock): exactly
        // one thread wins the right to execute side effects.
        assert_eq!(fresh.load(Ordering::SeqCst), 1);
    }
}
