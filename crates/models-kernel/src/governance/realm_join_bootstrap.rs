//! Realm join bootstrap is a single authority-bundle plus snapshot response.
//!
//! `realm-join-intake.schema.json#/$defs/peer_bootstrap_response_body`: the verified
//! current governance Station returns one signed
//! [`arkret_wire::RealmStateSnapshot`]. Signed visible stream heads are the
//! only bootstrap cut; subsequent sync discovers newer accepted heads.
//!
//! Realm and each personal Sidecar own independent commit streams. There is
//! no global chain and no global position, so catching up is one contiguity
//! check per stream, never one ordering across streams.

use std::collections::BTreeMap;

use arkret_wire::{
    CommitStreamHead, CommittedEventFullView, Result, StreamCommitId, StreamRef, WireError,
};

pub use super::realm_join_intake::{
    PeerRealmJoinBootstrapRequestBody, PeerRealmJoinBootstrapResponseBody,
};

fn invalid(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}

/// Where one permitted stream's catch-up scan currently stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmJoinBootstrapStreamScan {
    /// First stream position the joiner still has to acquire. It is the
    /// snapshot floor position plus one, or zero for a stream the snapshot does
    /// not cover at all.
    pub next_stream_position: u64,
    /// Commit the next accepted item must name in `previous_commit_ref`.
    /// `None` only while the stream is still at its genesis position.
    pub expected_previous_commit_id: Option<StreamCommitId>,
    /// Advertised head this scan has to reach before the joiner is caught up.
    pub target: CommitStreamHead,
}

impl RealmJoinBootstrapStreamScan {
    /// `true` once every commit up to and including the advertised head has
    /// been accepted by [`RealmJoinBootstrapAssembly::append`].
    pub fn is_complete(&self) -> bool {
        self.next_stream_position == self.target.stream_position.saturating_add(1)
            && self.expected_previous_commit_id.as_ref() == Some(&self.target.commit_id)
    }
}

/// Client-side assembly of one Realm join bootstrap.
///
/// The authority's answer is the trust anchor; this type is the bookkeeping
/// that turns it into a completeness decision. It checks coordinates only:
/// stream membership, per-stream contiguity and the advertised target. It does
/// not verify the snapshot signature, the authority bundle chain, or any
/// Event proof, and its output must still pass those verifications.
#[derive(Clone, Debug)]
pub struct RealmJoinBootstrapAssembly {
    outcome: PeerRealmJoinBootstrapResponseBody,
    scans: BTreeMap<StreamRef, RealmJoinBootstrapStreamScan>,
}

impl RealmJoinBootstrapAssembly {
    /// Freeze one bootstrap answer into a per-stream scan plan.
    ///
    /// The advertised heads must be a non-empty, per-stream unique set inside
    /// the snapshot's Realm, and no snapshot floor may sit ahead of the head
    /// advertised for the same stream â€” an authority that answered that way has
    /// handed the joiner a target it has already passed.
    pub fn new(outcome: PeerRealmJoinBootstrapResponseBody) -> Result<Self> {
        outcome.validate_genesis_producer_fact()?;
        outcome.snapshot.validate_coverage()?;
        let heads = &outcome.snapshot.visible_stream_heads;
        if heads.is_empty() {
            return Err(invalid("realm join bootstrap advertises no visible stream"));
        }
        let realm_id = &outcome.snapshot.realm_id;
        if outcome.authority_bundle.current_assertion.realm_id != *realm_id {
            return Err(invalid(
                "realm join bootstrap snapshot and authority bundle name different Realms",
            ));
        }
        let mut scans = BTreeMap::new();
        for head in heads {
            if head.stream_ref.realm_id() != Some(realm_id) {
                return Err(invalid(
                    "realm join bootstrap advertises a stream outside the snapshot Realm",
                ));
            }
            let scan = RealmJoinBootstrapStreamScan {
                next_stream_position: head.stream_position.saturating_add(1),
                expected_previous_commit_id: Some(head.commit_id.clone()),
                target: head.clone(),
            };
            if scans.insert(head.stream_ref.clone(), scan).is_some() {
                return Err(invalid(
                    "realm join bootstrap repeats a visible stream head",
                ));
            }
        }
        Ok(Self { outcome, scans })
    }

    pub fn outcome(&self) -> &PeerRealmJoinBootstrapResponseBody {
        &self.outcome
    }

    /// Scan state for every advertised stream, keyed by stream.
    pub fn scans(&self) -> &BTreeMap<StreamRef, RealmJoinBootstrapStreamScan> {
        &self.scans
    }

    /// Advertised streams the joiner has not yet scanned to the head.
    pub fn incomplete_streams(&self) -> Vec<&StreamRef> {
        self.scans
            .iter()
            .filter(|(_, scan)| !scan.is_complete())
            .map(|(stream_ref, _)| stream_ref)
            .collect()
    }

    /// Accept the next committed item of one advertised stream.
    ///
    /// Only the StreamCommit carries `previous_commit_ref`, and one stream
    /// advances by exactly one position, so an item is admissible only at the
    /// scan's own next position with the previous commit it names. An item for
    /// an unadvertised stream, a gap, a repeat, or a position past the
    /// advertised head is rejected rather than buffered.
    pub fn append(&mut self, item: &CommittedEventFullView) -> Result<()> {
        item.validate_shape()?;
        if item.commit.realm_id() != Some(&self.outcome.snapshot.realm_id) {
            return Err(invalid(
                "realm join bootstrap item crosses the bootstrapped Realm",
            ));
        }
        let scan = self
            .scans
            .get_mut(&item.commit.stream_ref)
            .ok_or_else(|| invalid("realm join bootstrap item is outside the permitted streams"))?;
        if item.commit.stream_position != scan.next_stream_position {
            return Err(invalid(
                "realm join bootstrap item is not the next position of its stream",
            ));
        }
        if item.commit.stream_position > scan.target.stream_position {
            return Err(invalid(
                "realm join bootstrap item is past the advertised stream head",
            ));
        }
        if item.commit.previous_commit_ref != scan.expected_previous_commit_id {
            return Err(invalid(
                "realm join bootstrap item does not continue its own stream",
            ));
        }
        if item.commit.stream_position == scan.target.stream_position
            && item.commit.commit_id != scan.target.commit_id
        {
            return Err(invalid(
                "realm join bootstrap head position carries another Commit",
            ));
        }
        scan.next_stream_position = item.commit.stream_position.saturating_add(1);
        scan.expected_previous_commit_id = Some(item.commit.commit_id.clone());
        Ok(())
    }

    /// The joiner is caught up only when every advertised stream reached its
    /// advertised head. A partial scan is not a usable bootstrap.
    pub fn finish(&self) -> Result<()> {
        if self
            .scans
            .values()
            .all(RealmJoinBootstrapStreamScan::is_complete)
        {
            Ok(())
        } else {
            Err(invalid(
                "realm join bootstrap is incomplete: an advertised stream head was not reached",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::{
        Base64UrlString, DetachedObjectSignature, DetachedSignatureContext, DidCoreId, DidUrl,
        Event, EventId, EventKind, Hash, HistoryAccess, RealmAuthorityBundle,
        RealmAuthorityCurrentAssertion, RealmId, RealmSnapshotId, RealmStateSnapshot, RequestId,
        RetentionAndHistoryFloor, ScopeRef, StreamCommit, StreamCommitAuthorityRef, StreamCommitId,
    };
    use serde_json::json;

    use super::*;

    fn realm_id() -> RealmId {
        RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x10; 32],
        ))
    }

    fn sidecar_stream() -> StreamRef {
        StreamRef::Realm {
            realm_id: RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x22; 32],
            )),
        }
    }

    fn signature(_context: DetachedSignatureContext) -> DetachedObjectSignature {
        DetachedObjectSignature {
            verification_method: DidUrl::new("did:web:station.example#key-1").unwrap(),
            created_at: arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap(),
            signature: Base64UrlString::new("AQ").unwrap(),
        }
    }

    fn commit_id(seed: u8) -> StreamCommitId {
        StreamCommitId::from_digest([seed; 32])
    }

    fn head(stream_ref: StreamRef, stream_position: u64, seed: u8) -> CommitStreamHead {
        CommitStreamHead {
            stream_ref,
            stream_position,
            commit_id: commit_id(seed),
        }
    }

    fn scope_of(stream_ref: &StreamRef) -> ScopeRef {
        match stream_ref {
            StreamRef::Realm { realm_id } => ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            _ => unreachable!("closed commit stream family"),
        }
    }

    fn fixture_event(stream_ref: &StreamRef) -> Event {
        arkret_wire::test_support::raw_event_at(
            EventKind::MessageCreate.as_str(),
            scope_of(stream_ref),
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            json!({}),
            arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap(),
        )
        .unwrap()
    }

    fn item(
        stream_ref: &StreamRef,
        stream_position: u64,
        previous: Option<u8>,
        seed: u8,
    ) -> CommittedEventFullView {
        let event = fixture_event(stream_ref);
        CommittedEventFullView {
            commit: StreamCommit {
                commit_id: commit_id(seed),
                stream_ref: stream_ref.clone(),
                stream_position,
                previous_commit_ref: previous.map(commit_id),
                event_ref: event.event_id.clone(),
                governance_generation: 0,
                authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x33; 32]),
                ),
                committed_at: arkret_canonical::Timestamp::from_parts(1_800_000_001, 0).unwrap(),
                producer_signer_fact_digest: None,
                signature: signature(DetachedSignatureContext::StreamCommit),
            },
            event,
        }
    }

    fn bundle(realm: &RealmId) -> RealmAuthorityBundle {
        let realm_stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let genesis_event = fixture_event(&realm_stream);
        RealmAuthorityBundle {
            genesis_commit: StreamCommit {
                commit_id: commit_id(0x01),
                stream_ref: realm_stream.clone(),
                stream_position: 0,
                previous_commit_ref: None,
                event_ref: genesis_event.event_id.clone(),
                governance_generation: 0,
                authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    genesis_event.event_id.clone(),
                ),
                committed_at: arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap(),
                producer_signer_fact_digest: None,
                signature: signature(DetachedSignatureContext::StreamCommit),
            },
            producer_signer_fact: None,
            genesis_event,
            authority_transitions: Vec::new(),
            current_route_record: arkret_wire::test_support::structural_service_resolution(),
            current_assertion: RealmAuthorityCurrentAssertion {
                realm_id: realm.clone(),
                current_generation: 0,
                current_service_id: DidCoreId::new("ak:did_core:web:station.example").unwrap(),
                last_handoff_ref: None,
                realm_stream_head: head(realm_stream, 1, 0x02),
                nonce: Base64UrlString::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap(),
                expires_at: arkret_canonical::Timestamp::from_parts(1_800_000_060, 0).unwrap(),
                signature: signature(DetachedSignatureContext::RealmAuthorityCurrentAssertion),
            },
        }
    }

    fn snapshot(realm: &RealmId, floors: Vec<CommitStreamHead>) -> RealmStateSnapshot {
        let mut snapshot = RealmStateSnapshot {
            snapshot_id: RealmSnapshotId::from_digest([0x44; 32]),
            realm_id: realm.clone(),
            governance_generation: 0,
            visible_stream_heads: floors.clone(),
            current_state_entries: Vec::new(),
            retention_and_history_floor: RetentionAndHistoryFloor {
                history_access: HistoryAccess::SinceJoin,
                stream_floors: floors
                    .into_iter()
                    .map(|head| arkret_wire::StreamHistoryFloor {
                        stream_ref: head.stream_ref,
                        oldest_position: 0,
                    })
                    .collect(),
            },
            created_at: arkret_canonical::Timestamp::from_parts(1_800_000_003, 0).unwrap(),
            signature: signature(DetachedSignatureContext::RealmSnapshot),
        };
        let unsigned =
            arkret_canonical::canonical::unsigned_value(&snapshot, &["snapshot_id", "signature"])
                .unwrap();
        snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&unsigned).unwrap(),
        ));
        snapshot
    }

    fn outcome(
        realm: &RealmId,
        heads: Vec<CommitStreamHead>,
    ) -> PeerRealmJoinBootstrapResponseBody {
        PeerRealmJoinBootstrapResponseBody {
            request_id: RequestId::new("ak:request:01964137-0000-7000-8000-000000000001").unwrap(),
            authority_bundle: bundle(realm),
            producer_signer_fact: None,
            endpoint_auth_bundles: Vec::new(),
            snapshot: snapshot(realm, heads),
        }
    }

    #[test]
    fn bootstrap_rejects_missing_committed_fact_and_explicit_null() {
        let realm = realm_id();
        let stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let mut response = outcome(&realm, vec![head(stream, 1, 0x02)]);
        response
            .authority_bundle
            .genesis_commit
            .producer_signer_fact_digest =
            Some(Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap());
        assert!(response.validate_genesis_producer_fact().is_err());
        assert!(RealmJoinBootstrapAssembly::new(response.clone()).is_err());
        let mut value = serde_json::to_value(response).unwrap();
        value["producer_signer_fact"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<PeerRealmJoinBootstrapResponseBody>(value).is_err());
    }

    #[test]
    fn outcome_round_trips_and_rejects_unknown_and_missing_members() {
        let realm = realm_id();
        let stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let source = outcome(&realm, vec![head(stream, 1, 0x02)]);
        let value = serde_json::to_value(&source).unwrap();
        let decoded: PeerRealmJoinBootstrapResponseBody =
            serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded, source);
        assert!(value.get("endpoint_auth_bundles").is_none());
        for invalid in [json!(null), json!([])] {
            let mut malformed = value.clone();
            malformed["endpoint_auth_bundles"] = invalid;
            assert!(
                serde_json::from_value::<PeerRealmJoinBootstrapResponseBody>(malformed).is_err()
            );
        }

        let mut unknown = value.clone();
        unknown["next_cursor"] = json!("more");
        assert!(serde_json::from_value::<PeerRealmJoinBootstrapResponseBody>(unknown).is_err());

        let mut redundant = value.clone();
        redundant["visible_stream_heads"] =
            value["snapshot"]["manifest"]["visible_stream_heads"].clone();
        assert!(serde_json::from_value::<PeerRealmJoinBootstrapResponseBody>(redundant).is_err());
        let mut missing = value;
        missing.as_object_mut().unwrap().remove("snapshot");
        assert!(serde_json::from_value::<PeerRealmJoinBootstrapResponseBody>(missing).is_err());
    }

    #[test]
    fn assembly_uses_only_the_signed_head_and_rejects_later_items() {
        let realm = realm_id();
        let realm_stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let mut assembly = RealmJoinBootstrapAssembly::new(outcome(
            &realm,
            vec![head(realm_stream.clone(), 2, 0x03)],
        ))
        .unwrap();
        assert!(assembly.incomplete_streams().is_empty());
        assembly.finish().unwrap();
        assert!(
            assembly
                .append(&item(&realm_stream, 3, Some(0x03), 0x04))
                .is_err()
        );
        assert!(
            assembly
                .append(&item(&sidecar_stream(), 0, None, 0x09))
                .is_err()
        );
    }

    #[test]
    fn assembly_rejects_empty_duplicate_and_foreign_signed_heads() {
        let realm = realm_id();
        let realm_stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        assert!(RealmJoinBootstrapAssembly::new(outcome(&realm, Vec::new())).is_err());
        assert!(
            RealmJoinBootstrapAssembly::new(outcome(
                &realm,
                vec![
                    head(realm_stream.clone(), 2, 0x03),
                    head(realm_stream, 3, 0x04),
                ]
            ))
            .is_err()
        );
        assert!(
            RealmJoinBootstrapAssembly::new(outcome(&realm, vec![head(sidecar_stream(), 0, 0x09)]))
                .is_err()
        );
    }
}
