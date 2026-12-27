//! Frozen home-Station peer manifest and offline erasure evidence.

use std::collections::{BTreeMap, BTreeSet};

use arkret_wire::{AccountId, ProofContextId};

use super::*;
use crate::account_status::AccountStatusRecord;
use crate::events_payloads::event_wire::ErasureTrigger;
use crate::objects::account_status::AccountStatus;

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
pub const ERASURE_STATUS_MAX_PAGE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountErasureAffectedPeerEntry {
    pub service_id: DidCoreId,
    pub mandatory_storage_boundaries: Vec<ErasureStorageBoundary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountErasureAffectedPeerManifestProof {
    pub payload_digest: Hash,
    pub verification_method: DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountErasureAffectedPeerManifest {
    pub schema: String,
    pub account_status_record_id: AccountStatusRecordId,
    pub record_digest: Hash,
    pub account_authority_id: DidCoreId,
    pub account_id: AccountId,
    pub status_sequence: u64,
    pub total_peer_count: u64,
    pub peers_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    pub proof: AccountErasureAffectedPeerManifestProof,
}

impl AccountErasureAffectedPeerManifest {
    pub const SCHEMA: &'static str = SchemaId::ACCOUNT_ERASURE_AFFECTED_PEER_MANIFEST_V1;

    pub fn payload_digest(&self) -> Result<Hash> {
        let core = canonical::unsigned_value(self, &["proof"])?;
        Ok(Hash::new(canonical::canonical_sha256(&core)?)?)
    }

    /// Verify the returned bytes with the home Station's historical assertion method.
    pub fn canonical_proof_input(&self) -> Result<Vec<u8>> {
        arkret_wire::native_signing_bytes(
            ProofContextId::ACCOUNT_ERASURE_PEER_MANIFEST_PROOF_V1,
            &canonical::unsigned_value(self, &["proof"])?,
        )
    }

    pub fn validate_shape(&self) -> Result<()> {
        self.account_id.validate()?;
        let signature = arkret_canonical::base64url_decode(&self.proof.signature)?;
        if self.schema != Self::SCHEMA
            || !(1..=MAX_SAFE_INTEGER).contains(&self.status_sequence)
            || self.total_peer_count > MAX_SAFE_INTEGER
            || !self.record_digest.as_str().starts_with("sha256:")
            || !self.peers_digest.as_str().starts_with("sha256:")
            || self.proof.created_at != self.issued_at
            || self.proof.payload_digest != self.payload_digest()?
            || signature.len() != 64
            || arkret_canonical::base64url_encode(signature) != self.proof.signature
        {
            return Err(WireError::Protocol("invalid erasure peer manifest".into()));
        }
        Ok(())
    }

    /// Bind the complete original signed record and H's durable acceptance time.
    pub fn validate_for_record(
        &self,
        record: &AccountStatusRecord,
        accepted_at: Timestamp,
    ) -> Result<()> {
        self.validate_shape()?;
        record.validate_shape()?;
        if record.status != AccountStatus::ErasurePending
            || self.account_status_record_id != record.account_status_record_id
            || self.record_digest != record.signed_record_digest()?
            || self.account_authority_id != record.account_authority_id
            || self.account_id != record.account_id
            || self.status_sequence != record.status_sequence
            || self.issued_at != accepted_at
        {
            return Err(WireError::Protocol(
                "erasure peer manifest does not bind the accepted record".into(),
            ));
        }
        Ok(())
    }

    fn validate_entries(&self, peers: &[AccountErasureAffectedPeerEntry]) -> Result<()> {
        if peers
            .windows(2)
            .any(|p| p[0].service_id.as_str() >= p[1].service_id.as_str())
            || peers.iter().any(|p| {
                p.service_id == self.account_authority_id
                    || p.service_id == self.account_id.station_id
                    || p.mandatory_storage_boundaries
                        .windows(2)
                        .any(|w| w[0].as_str() >= w[1].as_str())
            })
        {
            return Err(WireError::Protocol(
                "invalid erasure peer order, membership or mandatory boundaries".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
/// Deployment-private home seal. Never exposed as a peer operation.
pub struct AccountErasureHomeSeal {
    pub manifest: AccountErasureAffectedPeerManifest,
    pub peers: Vec<AccountErasureAffectedPeerEntry>,
}

impl AccountErasureHomeSeal {
    pub fn validate(&self) -> Result<()> {
        self.manifest.validate_shape()?;
        self.manifest.validate_entries(&self.peers)?;
        if self.peers.len() as u64 != self.manifest.total_peer_count
            || evidence_digest(&self.peers)? != self.manifest.peers_digest
        {
            return Err(WireError::Protocol(
                "erasure peer snapshot count or digest mismatch".into(),
            ));
        }
        Ok(())
    }
}

/// Digest an unbounded frozen array one item at a time. Each item is already a
/// complete JCS value, so only the array brackets and commas remain to encode.
pub fn evidence_digest<T: Serialize>(items: &[T]) -> Result<Hash> {
    let mut hash = canonical::ContentHasher::new(arkret_canonical::DigestSuite::Sha256);
    hash.update(b"[");
    for (index, item) in items.iter().enumerate() {
        if index != 0 {
            hash.update(b",");
        }
        hash.update(&canonical::canonical_json_bytes(item)?);
    }
    hash.update(b"]");
    Ok(Hash::new(hash.finish())?)
}

fn receipt_key(receipt: &ErasureReceipt) -> (&str, &'static str) {
    (
        receipt.issuer_id.as_str(),
        receipt
            .scope
            .as_ref()
            .map_or("", |scope| scope.storage_boundary.as_str()),
    )
}

impl AccountErasureStatusResponseBody {
    /// A syntactically complete page is not evidence of physical completion.
    pub fn validate_shape(&self) -> Result<()> {
        self.application.validate()?;
        let manifest = self.affected_peer_manifest.as_ref();
        if let Some(m) = manifest {
            m.validate_shape()?;
            m.validate_entries(&self.peers)?;
            if m.account_id != self.application.account_id {
                return Err(WireError::Protocol(
                    "erasure manifest account mismatch".into(),
                ));
            }
        }
        let total_peers = manifest.map_or(0, |m| m.total_peer_count);
        if self.total_receipt_count > MAX_SAFE_INTEGER
            || !self.receipts_digest.as_str().starts_with("sha256:")
            || self.peers.len() as u64 > total_peers
            || self.receipts.len() as u64 > self.total_receipt_count
            || (matches!(
                self.erasure_state,
                ErasureState::Accepted | ErasureState::Withdrawn
            ) && (manifest.is_some() || self.total_receipt_count != 0))
            || (self.erasure_state == ErasureState::Completed
                && (manifest.is_none() || self.total_receipt_count == 0))
            || self.has_more != self.next_cursor.is_some()
            || (self.has_more
                && (self.peers.is_empty() && self.receipts.is_empty()
                    || self.peers.len() as u64 == total_peers
                        && self.receipts.len() as u64 == self.total_receipt_count))
            || self
                .receipts
                .windows(2)
                .any(|pair| receipt_key(&pair[0]) >= receipt_key(&pair[1]))
            || (self.total_receipt_count == 0
                && self.receipts_digest != evidence_digest(&self.receipts)?)
        {
            return Err(WireError::Protocol("invalid erasure status page".into()));
        }
        for receipt in &self.receipts {
            receipt.validate_minimal()?;
        }
        // Use the remote serializer directly to avoid re-entering validate_shape.
        #[derive(Serialize)]
        #[serde(transparent)]
        struct RawPage<'a>(
            #[serde(with = "AccountErasureStatusResponseBody")]
            &'a AccountErasureStatusResponseBody,
        );
        if canonical::canonical_json_bytes(&RawPage(self))?.len() > ERASURE_STATUS_MAX_PAGE_BYTES {
            return Err(WireError::Protocol(
                "erasure evidence exceeds the 8 MiB response budget".into(),
            ));
        }
        Ok(())
    }

    pub fn assemble(pages: Vec<Self>) -> Result<AccountErasureEvidence> {
        let mut assembler = AccountErasureEvidenceAssembler::default();
        for page in pages {
            assembler.push(page)?;
        }
        assembler.finish()
    }
}

/// Offline verdict for a single evidence cut. Receipt delivery alone cannot
/// establish deletion, and this holder view does not infer a server timeout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountErasureCoverage {
    /// The seal and a current result for every issuer and boundary are present.
    pub feedback_complete: bool,
    /// The authority reports completion and every actual boundary confirms it.
    pub erasure_complete: bool,
}

/// Complete evidence from one cursor chain. This is not a wire page.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct AccountErasureEvidence {
    pub application: arkret_models_identity::ErasureApplication,
    pub erasure_state: ErasureState,
    pub affected_peer_manifest: Option<AccountErasureAffectedPeerManifest>,
    pub peers: Vec<AccountErasureAffectedPeerEntry>,
    pub total_receipt_count: u64,
    pub receipts_digest: Hash,
    pub receipts: Vec<ErasureReceipt>,
}

/// Incremental holder-side assembly. An invalid page poisons the entire chain.
#[derive(Default)]
pub struct AccountErasureEvidenceAssembler {
    evidence: Option<AccountErasureEvidence>,
    cursors: BTreeSet<String>,
    done: bool,
    failed: bool,
}

impl AccountErasureEvidenceAssembler {
    pub fn push(&mut self, page: AccountErasureStatusResponseBody) -> Result<()> {
        if self.done || self.failed {
            self.failed = true;
            return Err(WireError::Protocol("closed erasure evidence chain".into()));
        }
        self.failed = true;
        page.validate_shape()?;
        if let Some(cursor) = &page.next_cursor {
            if !self.cursors.insert(cursor.as_str().to_owned()) {
                return Err(WireError::Protocol(
                    "repeated erasure evidence cursor".into(),
                ));
            }
        }
        let continuation = self.evidence.is_some();
        let cut = self.evidence.get_or_insert_with(|| AccountErasureEvidence {
            application: page.application.clone(),
            erasure_state: page.erasure_state.clone(),
            affected_peer_manifest: page.affected_peer_manifest.clone(),
            peers: Vec::new(),
            total_receipt_count: page.total_receipt_count,
            receipts_digest: page.receipts_digest.clone(),
            receipts: Vec::new(),
        });
        if cut.application != page.application
            || cut.erasure_state != page.erasure_state
            || cut.affected_peer_manifest != page.affected_peer_manifest
            || cut.total_receipt_count != page.total_receipt_count
            || cut.receipts_digest != page.receipts_digest
            || (continuation && page.peers.is_empty() && page.receipts.is_empty())
            || (!cut.receipts.is_empty() && !page.peers.is_empty())
            || cut
                .peers
                .last()
                .zip(page.peers.first())
                .is_some_and(|(a, b)| a.service_id.as_str() >= b.service_id.as_str())
            || cut
                .receipts
                .last()
                .zip(page.receipts.first())
                .is_some_and(|(a, b)| receipt_key(a) >= receipt_key(b))
        {
            return Err(WireError::Protocol(
                "mixed, empty or unordered erasure evidence pages".into(),
            ));
        }
        let total_peers = cut
            .affected_peer_manifest
            .as_ref()
            .map_or(0, |m| m.total_peer_count);
        let peers = cut.peers.len() as u64 + page.peers.len() as u64;
        let receipts = cut.receipts.len() as u64 + page.receipts.len() as u64;
        if peers > total_peers
            || receipts > cut.total_receipt_count
            || (receipts != 0 && peers != total_peers)
            || page.has_more == (peers == total_peers && receipts == cut.total_receipt_count)
        {
            return Err(WireError::Protocol(
                "erasure evidence continuation or count mismatch".into(),
            ));
        }
        cut.peers.extend(page.peers);
        cut.receipts.extend(page.receipts);
        self.done = !page.has_more;
        self.failed = false;
        Ok(())
    }

    pub fn finish(self) -> Result<AccountErasureEvidence> {
        let cut = self
            .evidence
            .filter(|_| self.done && !self.failed)
            .ok_or_else(|| WireError::Protocol("incomplete erasure evidence chain".into()))?;
        cut.check_winners(
            cut.affected_peer_manifest
                .as_ref()
                .map(|m| &m.account_authority_id),
        )?;
        Ok(cut)
    }
}

impl AccountErasureEvidence {
    /// Freeze the complete ordered winner set before applying any page budget.
    /// Callers must authenticate the home seal and every original beforehand.
    pub fn from_winners(
        application: arkret_models_identity::ErasureApplication,
        erasure_state: ErasureState,
        seal: Option<AccountErasureHomeSeal>,
        receipts: Vec<ErasureReceipt>,
        authority: &DidCoreId,
    ) -> Result<Self> {
        let (affected_peer_manifest, peers) = match seal {
            Some(sealed) => (Some(sealed.manifest), sealed.peers),
            None => (None, Vec::new()),
        };
        let evidence = Self {
            application,
            erasure_state,
            affected_peer_manifest,
            peers,
            total_receipt_count: receipts.len() as u64,
            receipts_digest: evidence_digest(&receipts)?,
            receipts,
        };
        evidence.validate_coverage(authority)?;
        Ok(evidence)
    }

    /// Validate offline coverage against the independently authenticated issuer.
    /// Callers must also verify the manifest and receipt signatures with historical keys.
    pub fn validate_coverage(
        &self,
        account_authority_id: &DidCoreId,
    ) -> Result<AccountErasureCoverage> {
        self.check_winners(Some(account_authority_id))
    }

    fn check_winners(&self, authority: Option<&DidCoreId>) -> Result<AccountErasureCoverage> {
        self.application.validate()?;
        let snapshot = self.affected_peer_manifest.as_ref();
        if self.receipts.len() as u64 != self.total_receipt_count
            || evidence_digest(&self.receipts)? != self.receipts_digest
            || (snapshot.is_none() && !self.peers.is_empty())
        {
            return Err(WireError::Protocol(
                "erasure evidence array digest or count mismatch".into(),
            ));
        }
        if matches!(
            self.erasure_state,
            ErasureState::Accepted | ErasureState::Withdrawn
        ) {
            if snapshot.is_some() || !self.receipts.is_empty() {
                return Err(WireError::Protocol(
                    "erasure evidence before activation".into(),
                ));
            }
            return Ok(AccountErasureCoverage::default());
        }

        let account = &self.application.account_id;
        let home = &account.station_id;
        let mut expected = BTreeMap::<&DidCoreId, &[ErasureStorageBoundary]>::new();
        expected.insert(home, &[]);
        if let Some(origin) = authority {
            expected.insert(origin, &[]);
        }
        let mut trigger = None;
        if let Some(sealed) = snapshot {
            sealed.validate_shape()?;
            sealed.validate_entries(&self.peers)?;
            if self.peers.len() as u64 != sealed.total_peer_count
                || evidence_digest(&self.peers)? != sealed.peers_digest
            {
                return Err(WireError::Protocol(
                    "erasure peers digest or count mismatch".into(),
                ));
            }
            if sealed.account_id != *account || Some(&sealed.account_authority_id) != authority {
                return Err(WireError::Protocol(
                    "erasure snapshot identity mismatch".into(),
                ));
            }
            trigger = Some(&sealed.account_status_record_id);
            for peer in &self.peers {
                expected.insert(&peer.service_id, &peer.mandatory_storage_boundaries);
            }
        }
        let mut feedback_complete = snapshot.is_some();
        let mut all_erased = true;
        let mut previous_issuer = None;
        let mut unbound_origin = None;
        for group in self.receipts.chunk_by(|a, b| a.issuer_id == b.issuer_id) {
            let issuer = &group[0].issuer_id;
            if previous_issuer.is_some_and(|prev| prev >= issuer.as_str()) {
                return Err(WireError::Protocol(
                    "unsorted erasure receipt issuers".into(),
                ));
            }
            previous_issuer = Some(issuer.as_str());
            // An unsealed wire response does not carry the authority identifier.
            // At most one non-home issuer can be bound later by validate_coverage.
            let floor = match expected.remove(issuer) {
                Some(boundaries) => boundaries,
                None if authority.is_none() && unbound_origin.is_none() => {
                    unbound_origin = Some(issuer);
                    &[]
                }
                None => {
                    return Err(WireError::Protocol(
                        "unexpected erasure receipt issuer".into(),
                    ));
                }
            };
            let manifest = &group[0].applicable_storage_boundaries;
            if (manifest.is_empty()
                && (snapshot.is_none() || issuer == home || Some(issuer) == authority))
                || floor.iter().any(|boundary| !manifest.contains(boundary))
            {
                return Err(WireError::Protocol(
                    "erasure receipt omits required storage boundaries".into(),
                ));
            }
            let mut previous_boundary = None;
            let mut receipt_ids = BTreeSet::new();
            let mut superseded = BTreeSet::new();
            for receipt in group {
                receipt.validate_minimal()?;
                let ErasureTrigger::AccountStatusRecord {
                    account_status_record_id,
                } = &receipt.trigger
                else {
                    return Err(WireError::Protocol(
                        "expected account erasure trigger".into(),
                    ));
                };
                let boundary = receipt
                    .scope
                    .as_ref()
                    .map_or("", |s| s.storage_boundary.as_str());
                if trigger.is_some_and(|id| id != account_status_record_id)
                    || receipt.subject.kind != ErasureSubjectKind::Principal
                    || receipt.subject.subject_ref != account.principal_id.as_str()
                    || receipt.applicable_storage_boundaries != *manifest
                    || previous_boundary.is_some_and(|prev| prev >= boundary)
                    || !receipt_ids.insert(&receipt.receipt_id)
                    || receipt
                        .supersedes_receipt_id
                        .as_ref()
                        .is_some_and(|id| !superseded.insert(id))
                {
                    return Err(WireError::Protocol(
                        "inconsistent account erasure winners".into(),
                    ));
                }
                trigger = Some(account_status_record_id);
                previous_boundary = Some(boundary);
                all_erased &= matches!(
                    receipt.outcome,
                    ErasureAttemptOutcome::Completed
                        | ErasureAttemptOutcome::NoApplicableBoundaries
                );
            }
            if !receipt_ids.is_disjoint(&superseded) {
                return Err(WireError::Protocol(
                    "superseded receipt returned as a winner".into(),
                ));
            }
            // Each nonempty group is strictly ordered and contains only members
            // of its common manifest. Equal cardinality proves exact coverage.
            feedback_complete &= group.len() == manifest.len().max(1);
        }
        feedback_complete &= expected.is_empty();
        let erasure_complete = self.erasure_state == ErasureState::Completed;
        if erasure_complete && !(feedback_complete && all_erased) {
            return Err(WireError::Protocol("incomplete erasure coverage".into()));
        }
        Ok(AccountErasureCoverage {
            feedback_complete,
            erasure_complete,
        })
    }
}

#[cfg(test)]
mod tests;
