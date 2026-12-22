//! Signature coverage for Self projections. A trace validates transport
//! binding only. Durable admission must check the original tenure key.
use arkret_wire::{DetachedObjectSignature, StreamCommit};

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchoredStreamCommit {
    pub stream_ref: StreamRef,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub stream_position: u64,
    pub commit_id: arkret_wire::StreamCommitId,
    pub signature: DetachedObjectSignature,
}

impl From<&StreamCommit> for AnchoredStreamCommit {
    fn from(c: &StreamCommit) -> Self {
        Self {
            stream_ref: c.stream_ref.clone(),
            governance_generation: c.governance_generation,
            stream_position: c.stream_position,
            commit_id: c.commit_id.clone(),
            signature: c.signature.clone(),
        }
    }
}

impl AnchoredStreamCommit {
    /// Reconstruct the original signed tail only. Its signature must still
    /// be checked against the governing authority at this commit.
    pub fn bind(&self, c: &SelfReadCommit) -> Result<StreamCommit> {
        c.validate_content_address()?;
        if self.stream_ref != c.stream_ref
            || self.governance_generation != c.governance_generation
            || self.stream_position != c.stream_position
            || self.commit_id != c.commit_id
        {
            return Err(protocol_error("anchor does not match delivered commit"));
        }
        let original = StreamCommit {
            event_ref: c.event_id.clone(),
            commit_id: c.commit_id.clone(),
            stream_ref: c.stream_ref.clone(),
            stream_position: c.stream_position,
            previous_commit_ref: c.previous_commit_id.clone(),
            governance_generation: c.governance_generation,
            authority_ref: c.authority_ref.clone(),
            committed_at: c.committed_at,
            producer_signer_fact_digest: c.producer_signer_fact_digest.clone(),
            signature: self.signature.clone(),
        };
        original.validate_content_address()?;
        Ok(original)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SegmentAnchors(Vec<AnchoredStreamCommit>);

impl SegmentAnchors {
    /// The server retains only existing original signatures. Updating an
    /// interleaved stream moves its tail to the last delivery position.
    pub fn observe(&mut self, row: &CommittedEventView) {
        let c = row.commit();
        let prior = self.0.iter().position(|last| {
            c.stream_ref == last.stream_ref
                && c.governance_generation == last.governance_generation
                && c.stream_position == last.stream_position + 1
                && c.previous_commit_ref.as_ref() == Some(&last.commit_id)
        });
        if let Some(index) = prior {
            self.0.remove(index);
        }
        if prior.is_some() || may_omit_signature(row) {
            self.0.push(c.into());
        }
    }

    pub fn take(&mut self) -> Option<Vec<AnchoredStreamCommit>> {
        (!self.0.is_empty()).then(|| std::mem::take(&mut self.0))
    }
}

#[derive(Clone, Debug)]
struct Tail {
    core: SelfReadCommit,
    signed: Option<DetachedObjectSignature>,
    projected: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct SegmentTrace(Vec<Tail>);

impl SegmentTrace {
    pub(super) fn observe(
        &mut self,
        frame: &CommittedEventSubscribeFrame,
        selected: Option<&[StreamRef]>,
        require_originals: bool,
        verify: &mut impl FnMut(&StreamCommit) -> Result<()>,
    ) -> Result<()> {
        use CommittedEventSubscribeFrameKind as Kind;
        if matches!(frame.kind, Kind::Checkpoint | Kind::CatchupComplete) {
            let mut anchors = frame.anchored_stream_commits.iter().flatten();
            for tail in self.0.drain(..).filter(|tail| tail.projected) {
                let anchor = anchors
                    .next()
                    .ok_or_else(|| protocol_error("missing segment signature"))?;
                let original = anchor.bind(&tail.core)?;
                if tail.signed.is_some_and(|s| s != anchor.signature) {
                    return Err(protocol_error("changed segment signature"));
                }
                verify(&original)?;
            }
            if anchors.next().is_some() {
                return Err(protocol_error("unexpected segment signature"));
            }
            return Ok(());
        }
        let (core, signed) = if let Some(view) = frame.read_projection(require_originals)? {
            (view.commit().clone(), None)
        } else if let Some(view) = frame.committed_event() {
            view.commit().validate_content_address()?;
            verify(view.commit())?;
            (view.commit().into(), Some(view.commit().signature.clone()))
        } else {
            return Ok(());
        };
        if selected
            .is_some_and(|streams| !streams.is_empty() && !streams.contains(&core.stream_ref))
        {
            return Err(protocol_error("unselected segment"));
        }
        let mut projected = signed.is_none();
        if let Some(index) = self
            .0
            .iter()
            .rposition(|last| last.core.stream_ref == core.stream_ref)
        {
            let last = &self.0[index];
            if last.core.stream_position + 1 != core.stream_position
                || core.previous_commit_id.as_ref() != Some(&last.core.commit_id)
            {
                return Err(protocol_error("discontinuous subscription segment"));
            }
            if core.governance_generation == last.core.governance_generation {
                projected |= self.0.remove(index).projected;
            }
        }
        self.0.push(Tail {
            core,
            signed,
            projected,
        });
        Ok(())
    }
}

/// Choose the predecessor only when the immediately following commit of
/// that stream extends it in the same tenure. Preserve every sensitive row.
pub fn segment_projection(rows: &[CommittedEventView]) -> Vec<bool> {
    // Before scans descend. Only adjacent deliveries within a stream
    // can prove one another; sorting would conceal a reordered interval.
    let mut previous = std::collections::BTreeMap::new();
    let mut omit = vec![false; rows.len()];
    for (index, row) in rows.iter().enumerate() {
        let c = row.commit();
        let Some(prior): Option<usize> = previous.insert(&c.stream_ref, index) else {
            continue;
        };
        let (first, last) = if rows[prior].commit().stream_position < c.stream_position {
            (prior, index)
        } else {
            (index, prior)
        };
        let lower = rows[first].commit();
        let successor = rows[last].commit();
        if lower.governance_generation == successor.governance_generation
            && lower.stream_position.checked_add(1) == Some(successor.stream_position)
            && successor.previous_commit_ref.as_ref() == Some(&lower.commit_id)
        {
            omit[first] = may_omit_signature(&rows[first]);
        }
    }
    omit
}

fn project_window(value: &mut serde_json::Value, rows: &[CommittedEventView]) -> Result<()> {
    let encoded = value
        .get_mut("committed_events")
        .and_then(serde_json::Value::as_array_mut)
        .filter(|encoded| encoded.len() == rows.len())
        .ok_or_else(|| protocol_error("self window has no matching commit vector"))?;
    for (row, omit) in encoded.iter_mut().zip(segment_projection(rows)) {
        if omit {
            row["commit"]
                .as_object_mut()
                .and_then(|commit| commit.remove("signature"))
                .ok_or_else(|| protocol_error("missing original commit signature"))?;
        }
    }
    Ok(())
}

/// Apply the Self projection only after admission and disclosure checks.
pub fn project_scan(
    page: &arkret_wire::StreamScanResponseBody,
    originals: bool,
) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(page)?;
    if !originals {
        project_window(&mut value, &page.committed_events)?;
    }
    Ok(value)
}

/// Each account delta closes independently, including private windows.
pub fn project_delta(
    frame: &crate::sync_frames::account_subscribe::AccountSubscribeFrame,
) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(frame)?;
    if let Some(realms) = &frame.realms_page {
        for (realm, entry) in &realms.entries {
            if let Some(rows) = &entry.committed_events {
                project_window(&mut value["realms_page"][realm], rows)?;
            }
        }
    }
    for (i, window) in frame.sidecar_windows.iter().flatten().enumerate() {
        project_window(&mut value["sidecar_windows"][i], &window.committed_events)?;
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projected_tail_requires_exact_anchor_before_progress() {
        let mut core: SelfReadCommit = serde_json::from_value(serde_json::json!({
            "authority_ref":"ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD",
            "commit_id":"ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
            "committed_at":"2026-09-20T00:00:00.000Z",
            "event_id":"ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD",
            "governance_generation":"1","previous_commit_id":null,"stream_position":0,
            "stream_ref":{"kind":"realm","realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"}
        })).unwrap();
        let body = arkret_canonical::canonical::unsigned_value(&core, &["commit_id"]).unwrap();
        core.commit_id =
            arkret_wire::StreamCommitId::from_digest(arkret_canonical::canonical::sha256_bytes(
                arkret_canonical::canonical::canonical_json_bytes(&body).unwrap(),
            ));
        let projection: CommittedEventSubscribeFrame = serde_json::from_value(serde_json::json!({
            "kind":"committed_event","payload":{"commit":core,"event_disclosure":{"status":"withheld"}}
        })).unwrap();
        let anchor = AnchoredStreamCommit {
            stream_ref: core.stream_ref.clone(), governance_generation: 1,
            stream_position: 0, commit_id: core.commit_id.clone(),
            signature: serde_json::from_value(serde_json::json!({
                "verification_method":"did:webvh:z6mkfixturestationa:station-a.example#assertion-fixture",
                "created_at":"2026-09-20T00:00:00.000Z",
                "signature":"dFLg-c27jwF0EoehR10EdYhnNJeei9Ejz0saISx6hkzpadsRwWkZ20d-yEUaepHX6eX1ymmMSSQlVbzp7-SrBA"
            })).unwrap(),
        };
        let boundary = |anchors| CommittedEventSubscribeFrame {
            kind: CommittedEventSubscribeFrameKind::Checkpoint,
            cursor: Some("ak:cursor:abc".into()),
            payload: None,
            stream_ref: None,
            stream_heads: None,
            reconnect_after_ms: None,
            anchored_stream_commits: anchors,
        };
        let mut trace = CommittedEventStreamTrace::new(false, None);
        trace.push(&projection).unwrap();
        let mut wrong = anchor.clone();
        wrong.governance_generation += 1;
        for invalid in [
            None,
            Some(vec![wrong]),
            Some(vec![anchor.clone(), anchor.clone()]),
        ] {
            let mut trial = trace.clone();
            assert!(trial.push(&boundary(invalid)).is_err());
            assert!(trial.resume_cursor().is_none());
        }
        trace.push(&boundary(Some(vec![anchor]))).unwrap();
        trace.finish().unwrap();
    }
}
