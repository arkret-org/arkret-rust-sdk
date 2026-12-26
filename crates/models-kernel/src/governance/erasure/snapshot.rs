//! Frozen home-Station peer manifest and offline erasure evidence.

use std::collections::{BTreeMap, BTreeSet};

use arkret_wire::{AccountId, Cursor, ProofContextId};

use super::*;
use crate::account_status::AccountStatusRecord;
use crate::events_payloads::event_wire::ErasureTrigger;
use crate::objects::account_status::AccountStatus;

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const PAGE_SIZE: u64 = 256;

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
    pub page_count: u64,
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
            || self.page_count != self.total_peer_count.div_ceil(PAGE_SIZE).max(1)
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
pub struct AccountErasureAffectedPeerSnapshot {
    pub manifest: AccountErasureAffectedPeerManifest,
    pub peers: Vec<AccountErasureAffectedPeerEntry>,
}

impl AccountErasureAffectedPeerSnapshot {
    pub fn validate(&self) -> Result<()> {
        self.manifest.validate_shape()?;
        self.manifest.validate_entries(&self.peers)?;
        if self.peers.len() as u64 != self.manifest.total_peer_count
            || canonical::canonical_sha256(&self.peers)? != self.manifest.peers_digest.as_str()
        {
            return Err(WireError::Protocol(
                "erasure peer snapshot count or digest mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Reassemble in delivery order. Missing, reordered or mixed pages cannot seal a snapshot.
    pub fn from_pages(pages: Vec<AccountErasurePeersResolveResponseBody>) -> Result<Self> {
        let manifest = pages
            .first()
            .ok_or_else(|| WireError::Protocol("missing erasure peer pages".into()))?
            .manifest
            .clone();
        if pages.len() as u64 != manifest.page_count {
            return Err(WireError::Protocol("incomplete erasure peer pages".into()));
        }
        let mut peers = Vec::new();
        for (i, page) in pages.into_iter().enumerate() {
            page.validate_shape()?;
            if page.page_index != i as u64 || page.manifest != manifest {
                return Err(WireError::Protocol(
                    "mixed or reordered erasure peer pages".into(),
                ));
            }
            peers.extend(page.peers);
        }
        let snapshot = Self { manifest, peers };
        snapshot.validate()?;
        Ok(snapshot)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountErasurePeersResolveRequestBody {
    pub account_authority_id: DidCoreId,
    pub account_id: AccountId,
    pub account_status_record_id: AccountStatusRecordId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub cursor: Option<Cursor>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountErasurePeersResolveResponseBody {
    pub manifest: AccountErasureAffectedPeerManifest,
    pub page_index: u64,
    pub peers: Vec<AccountErasureAffectedPeerEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub next_cursor: Option<Cursor>,
    pub has_more: bool,
}

impl AccountErasurePeersResolveResponseBody {
    pub fn validate_shape(&self) -> Result<()> {
        self.manifest.validate_shape()?;
        self.manifest.validate_entries(&self.peers)?;
        if self.page_index >= self.manifest.page_count
            || self.has_more != (self.page_index + 1 < self.manifest.page_count)
            || self.has_more != self.next_cursor.is_some()
            || self.peers.len() as u64
                != (self.manifest.total_peer_count - self.page_index * PAGE_SIZE).min(PAGE_SIZE)
            || (self.manifest.page_count == 1
                && canonical::canonical_sha256(&self.peers)? != self.manifest.peers_digest.as_str())
        {
            return Err(WireError::Protocol(
                "invalid erasure peer page bounds or continuation".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_request(
        &self,
        request: &AccountErasurePeersResolveRequestBody,
    ) -> Result<()> {
        self.validate_shape()?;
        if request.account_authority_id != self.manifest.account_authority_id
            || request.account_id != self.manifest.account_id
            || request.account_status_record_id != self.manifest.account_status_record_id
            || request.cursor.is_some() != (self.page_index != 0)
        {
            return Err(WireError::Protocol(
                "erasure peer page does not match the request".into(),
            ));
        }
        Ok(())
    }
}

impl AccountErasureStatusResponseBody {
    /// Structural checks performed on both wire directions. Trusted origin and
    /// historical signing keys must be supplied separately by the holder.
    pub fn validate_shape(&self) -> Result<()> {
        self.check_winners(
            self.affected_peer_snapshot
                .as_ref()
                .map(|s| &s.manifest.account_authority_id),
        )
        .map(|_| ())
    }

    /// Validate offline coverage against the independently authenticated issuer.
    /// Only a completed response with every winner can return true. Callers must
    /// also verify the manifest and receipt signatures with historical keys.
    pub fn validate_coverage(&self, account_authority_id: &DidCoreId) -> Result<bool> {
        self.check_winners(Some(account_authority_id))
    }

    fn check_winners(&self, authority: Option<&DidCoreId>) -> Result<bool> {
        self.application.validate()?;
        let snapshot = self.affected_peer_snapshot.as_ref();
        if matches!(
            self.erasure_state,
            ErasureState::Accepted | ErasureState::Withdrawn
        ) {
            if snapshot.is_some() || !self.receipts.is_empty() {
                return Err(WireError::Protocol(
                    "erasure evidence before activation".into(),
                ));
            }
            return Ok(false);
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
            sealed.validate()?;
            if sealed.manifest.account_id != *account
                || Some(&sealed.manifest.account_authority_id) != authority
            {
                return Err(WireError::Protocol(
                    "erasure snapshot identity mismatch".into(),
                ));
            }
            trigger = Some(&sealed.manifest.account_status_record_id);
            for peer in &sealed.peers {
                expected.insert(&peer.service_id, &peer.mandatory_storage_boundaries);
            }
        }
        let mut complete = snapshot.is_some();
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
                complete &= matches!(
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
            complete &= group.len() == manifest.len().max(1);
        }
        if self.erasure_state == ErasureState::Completed {
            if !complete || !expected.is_empty() {
                return Err(WireError::Protocol("incomplete erasure coverage".into()));
            }
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests;
