//! Event submission, stream subscription, resource read, per-stream tail and
//! signed typed snapshot methods on [`Client`].
//!
//! Every coordinate on this surface is per-stream. A producer Event carries no
//! predecessor, order, basis or frontier; ordering and finality come only from
//! the governance Station's `StreamCommit`, and a `StreamCommit` links to the
//! previous Commit of *its own* [`StreamRef`]. So the tail read here is
//! [`Client::scan_commit_stream_tail`], addressed by
//! `(stream_ref, after_position)`, and there is no call that returns
//! "the Realm's position": a Realm and its personal Sidecars are separate streams
//! and a single number could not name a point in all of them.

use arkret_identity::VerifiedSubmission;
use arkret_models_applet::exact_current_state::{
    ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
};
use arkret_models_collaboration::event_query::{
    CommittedEventView, EventDeliveryStatusResponseBody,
};
use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
    CommittedEventStreamTrace, CommittedEventSubscribeFrame,
};
use arkret_models_kernel::authority_commit::{
    SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
};
use arkret_wire::{
    ActorId, ActorPrivateEventSubmitRequestBody, ActorPrivateEventSubmitResponseBody,
    AuthoritySubmitResponseBody, EventAdmissionSubmission, EventId, MlsCommitSubmission,
    RealmSnapshotId, RealmStateSnapshot, ServiceOperationId as Operation, StreamRef,
    StreamScanRequestBody, StreamScanResponseBody,
};
use reqwest::header::CONTENT_TYPE;

use crate::client_internals::Response;
use crate::request::bind;
use crate::{Client, ClientRequestOptions, Error, Result, reject_path_segment};

/// Wire rows hold raw JSON. Validate the complete projection before either
/// the normal fetch or peer bootstrap can expose a snapshot to a consumer.
pub(super) fn validate_snapshot_redactions(snapshot: &RealmStateSnapshot) -> Result<()> {
    validate_redaction_rows(&snapshot.realm_id, &snapshot.current_state_entries)
}

fn validate_redaction_rows(
    realm: &arkret_wire::RealmId,
    rows: &[arkret_wire::CurrentState],
) -> Result<()> {
    use arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue;
    for row in rows {
        let arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::ObjectRedaction { target_ref },
            revision,
            value,
        } = row
        else {
            continue;
        };
        let current: ObjectRedactionCurrentValue = serde_json::from_value(value.clone())
            .map_err(|error| Error::Protocol(format!("invalid snapshot redaction: {error}")))?;
        current.validate_at_revision(target_ref, revision)?;
        current.validate_realm(realm)?;
    }
    Ok(())
}

/// Largest page one stream tail read may request (`stream_scan_request_body.limit`).
pub const STREAM_SCAN_MAX_LIMIT: u16 = 1000;

/// Largest selector cardinality `ak.self.committed_event.stream.subscribe.v1` accepts
/// for either selector array.
pub const COMMITTED_EVENT_SUBSCRIBE_MAX_SELECTOR_ITEMS: usize = 256;

#[cfg(not(target_arch = "wasm32"))]
type BoxCommittedEventSubscribeFrameStream = std::pin::Pin<
    Box<dyn futures_util::Stream<Item = Result<CommittedEventSubscribeFrame>> + Send>,
>;

#[cfg(target_arch = "wasm32")]
type BoxCommittedEventSubscribeFrameStream =
    std::pin::Pin<Box<dyn futures_util::Stream<Item = Result<CommittedEventSubscribeFrame>>>>;

/// Selector and replay options for `ak.self.committed_event.stream.subscribe.v1`.
///
/// `stream_refs` and `actor_ids` union within themselves and intersect with each
/// other; at least one must be non-empty, because an unscoped subscription has
/// no authorization to evaluate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommittedEventSubscribeOptions {
    stream_refs: Vec<StreamRef>,
    actor_ids: Vec<ActorId>,
    after: Option<String>,
    catchup: bool,
    include_authority_signatures: Option<bool>,
}

impl CommittedEventSubscribeOptions {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn stream(mut self, stream_ref: StreamRef) -> Self {
        self.stream_refs.push(stream_ref);
        self
    }

    #[must_use]
    pub fn actor(mut self, actor_id: ActorId) -> Self {
        self.actor_ids.push(actor_id);
        self
    }

    /// Resume exclusively after this subscription cursor.
    #[must_use]
    pub fn after(mut self, after: impl Into<String>) -> Self {
        self.after = Some(after.into());
        self
    }

    /// Replay the bounded range from `after` before going live.
    #[must_use]
    pub const fn catchup(mut self, catchup: bool) -> Self {
        self.catchup = catchup;
        self
    }

    #[must_use]
    pub const fn include_authority_signatures(mut self, include: bool) -> Self {
        self.include_authority_signatures = Some(include);
        self
    }

    pub const fn catchup_requested(&self) -> bool {
        self.catchup
    }

    pub fn resume_cursor(&self) -> Option<&str> {
        self.after.as_deref()
    }

    /// Reject a selector the operation cannot evaluate before the request is
    /// ever sent.
    pub fn validate(&self) -> Result<()> {
        if self.stream_refs.is_empty() && self.actor_ids.is_empty() {
            return Err(Error::Protocol(
                "committed-event subscribe requires at least one stream_refs or actor_ids selector"
                    .to_owned(),
            ));
        }
        for (label, len, max) in [
            ("stream_refs", self.stream_refs.len(), 64),
            (
                "actor_ids",
                self.actor_ids.len(),
                COMMITTED_EVENT_SUBSCRIBE_MAX_SELECTOR_ITEMS,
            ),
        ] {
            if len > max {
                return Err(Error::Protocol(format!(
                    "committed-event subscribe {label} exceeds {max} items"
                )));
            }
        }
        if self
            .stream_refs
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != self.stream_refs.len()
        {
            return Err(Error::Protocol(
                "committed-event subscribe stream_refs must be unique".to_owned(),
            ));
        }
        let encoded_actors = self.encoded_actor_ids()?;
        if unique_count(encoded_actors.iter().map(String::as_str)) != encoded_actors.len() {
            return Err(Error::Protocol(
                "committed-event subscribe actor_ids must be unique".to_owned(),
            ));
        }
        if self.catchup && self.after.is_none() {
            return Err(Error::Protocol(
                "committed-event subscribe catchup requires an after cursor".to_owned(),
            ));
        }
        Ok(())
    }

    /// Each `actor_ids` value is the canonical JSON serialization of one closed
    /// ActorId, never a bare DID: the wire form must keep the Station
    /// coordinate, or two accounts on different Stations would collapse into
    /// one selector entry.
    fn encoded_actor_ids(&self) -> Result<Vec<String>> {
        self.actor_ids
            .iter()
            .map(|actor_id| {
                let bytes = arkret_canonical::canonical_json_bytes(actor_id)?;
                String::from_utf8(bytes).map_err(|error| Error::Protocol(error.to_string()))
            })
            .collect()
    }
}

fn unique_count<'a>(values: impl Iterator<Item = &'a str>) -> usize {
    values.collect::<std::collections::BTreeSet<_>>().len()
}

/// Validated frame stream for `ak.self.committed_event.stream.subscribe.v1`.
///
/// The stream owns an [`CommittedEventStreamTrace`], so frame-order violations (a frame
/// after a terminal one, `catchup_complete` without replayed data, a positional
/// frame without a cursor) are rejected here rather than reaching the caller as
/// silently reordered history.
pub struct CommittedEventSubscribeFrameStream {
    inner: BoxCommittedEventSubscribeFrameStream,
    trace: CommittedEventStreamTrace,
    failed: bool,
}

impl CommittedEventSubscribeFrameStream {
    pub async fn next_frame(&mut self) -> Result<Option<CommittedEventSubscribeFrame>> {
        use futures_util::StreamExt;

        if self.failed {
            return Err(Error::Protocol(
                "committed-event subscribe stream was already rejected".to_owned(),
            ));
        }
        if self.trace.is_terminal() {
            return Ok(None);
        }
        let frame = match self.inner.next().await {
            Some(Ok(frame)) => frame,
            Some(Err(error)) => {
                self.failed = true;
                return Err(error);
            }
            None => {
                self.trace.finish().map_err(|error| {
                    self.failed = true;
                    Error::Protocol(error.to_string())
                })?;
                return Ok(None);
            }
        };
        frame.validate().map_err(|error| {
            self.failed = true;
            Error::Protocol(format!("invalid committed-event subscribe frame: {error}"))
        })?;
        self.trace.push(&frame).map_err(|error| {
            self.failed = true;
            Error::Protocol(error.to_string())
        })?;
        Ok(Some(frame))
    }

    /// Cursor to pass as `after` when reopening this subscription.
    pub fn resume_cursor(&self) -> Option<&str> {
        self.trace.resume_cursor()
    }

    pub const fn is_terminal(&self) -> bool {
        self.trace.is_terminal()
    }
}

impl Client {
    /// Submit one caller-signed actor-private Event of a kind without a
    /// dedicated operation (`ak.self.actor_private_events.command.submit.v1`).
    ///
    /// The write is private to the owning Station and produces no
    /// `StreamCommit`; an exact retry of the same bytes returns the first
    /// stored outcome, so the canonical request bytes are reused on retry.
    pub async fn submit_actor_private_event(
        &self,
        request: &VerifiedSubmission<ActorPrivateEventSubmitRequestBody>,
    ) -> Result<ActorPrivateEventSubmitResponseBody> {
        request.validate()?;
        let outcome: ActorPrivateEventSubmitResponseBody = self
            .post_protocol_replay_safe(Operation::SelfActorPrivateEventsCommandSubmitV1, request)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Submit one producer-signed Event as `EventAdmissionSubmission { event }`.
    ///
    /// The Event itself carries no ordering: the returned outcome's
    /// `StreamCommit` is what places it at one `stream_position` of one stream.
    pub async fn submit_event(
        &self,
        submission: &VerifiedSubmission<EventAdmissionSubmission>,
    ) -> Result<AuthoritySubmitResponseBody> {
        self.submit_event_with_options(submission, &ClientRequestOptions::default())
            .await
    }

    pub async fn submit_event_with_options(
        &self,
        submission: &VerifiedSubmission<EventAdmissionSubmission>,
        options: &ClientRequestOptions,
    ) -> Result<AuthoritySubmitResponseBody> {
        let request = submission.rebind(SelfAuthoritySubmitRequestBody::Event(
            submission.wire().clone(),
        ))?;
        match self.submit_to_realm_authority(&request, options).await? {
            SelfAuthoritySubmitResponseBody::Ordinary(outcome) => Ok(outcome),
            _ => Err(Error::Protocol(
                "ordinary Event submission returned an aggregate outcome".to_owned(),
            )),
        }
    }

    /// Submit one MLS Commit Event with every Welcome its Add proposals need,
    /// together with the signed post-transition public material.
    ///
    /// Commit and Welcomes are one unit on purpose: a Commit accepted without
    /// its Welcomes leaves added members unable to join the epoch they were
    /// added in, and no later message can repair that.
    pub async fn submit_mls_commit(
        &self,
        submission: &VerifiedSubmission<MlsCommitSubmission>,
    ) -> Result<AuthoritySubmitResponseBody> {
        self.submit_mls_commit_with_options(submission, &ClientRequestOptions::default())
            .await
    }

    pub async fn submit_mls_commit_with_options(
        &self,
        submission: &VerifiedSubmission<MlsCommitSubmission>,
        options: &ClientRequestOptions,
    ) -> Result<AuthoritySubmitResponseBody> {
        let request = submission.rebind(SelfAuthoritySubmitRequestBody::MlsCommit(
            submission.wire().clone(),
        ))?;
        match self.submit_to_realm_authority(&request, options).await? {
            SelfAuthoritySubmitResponseBody::Ordinary(outcome) => Ok(outcome),
            _ => Err(Error::Protocol(
                "ordinary MLS submission returned an aggregate outcome".to_owned(),
            )),
        }
    }

    /// Read one authorized stream's tail from `after_position` forward.
    ///
    /// `stream_ref` is the closed [`StreamRef`] — `Realm` or
    /// `Sidecar` — so the caller states which stream it is catching up on.
    /// `after_position` of `None` starts at that stream's retained floor.
    pub async fn scan_commit_stream_tail(
        &self,
        stream_ref: StreamRef,
        after_position: Option<u64>,
        limit: u16,
    ) -> Result<StreamScanResponseBody> {
        if !(1..=STREAM_SCAN_MAX_LIMIT).contains(&limit) {
            return Err(Error::Protocol(format!(
                "stream tail limit must be 1..={STREAM_SCAN_MAX_LIMIT}"
            )));
        }
        let request = StreamScanRequestBody {
            stream_ref,
            direction: arkret_wire::StreamScanDirection::After(after_position),
            limit,
        };
        self.scan_commit_stream(&request).await
    }

    /// Walk one stream's tail to its end, page by page.
    ///
    /// Continuation is by `stream_position` of the last item, never by a
    /// Realm-wide counter: each page's last commit names the exact position the
    /// next page starts after.
    pub async fn scan_commit_stream_to_head(
        &self,
        stream_ref: StreamRef,
        after_position: Option<u64>,
        page_limit: u16,
    ) -> Result<StreamScanResponseBody> {
        let mut cursor = after_position;
        let mut collected = StreamScanResponseBody {
            endpoint_auth_bundles: Vec::new(),
            committed_events: Vec::new(),
            readable_floor: None,
            truncated: false,
        };
        loop {
            let page = self
                .scan_commit_stream_tail(stream_ref.clone(), cursor, page_limit)
                .await?;
            let last_position = page
                .committed_events
                .last()
                .map(|item| item.commit().stream_position);
            if let Some(floor) = page.readable_floor {
                if collected
                    .readable_floor
                    .as_ref()
                    .is_some_and(|previous| previous != &floor)
                {
                    return Err(Error::Protocol(
                        "stream scan readable floor changed across pages".to_owned(),
                    ));
                }
                collected.readable_floor = Some(floor);
            }
            for row in page.endpoint_auth_bundles {
                match collected.endpoint_auth_bundles.binary_search_by(|cached| {
                    cached.endpoint_bundle_ref.cmp(&row.endpoint_bundle_ref)
                }) {
                    Ok(at) if collected.endpoint_auth_bundles[at] != row => {
                        return Err(Error::Protocol(
                            "stream page endpoint bundle conflict".into(),
                        ));
                    }
                    Ok(_) => {}
                    Err(at) => collected.endpoint_auth_bundles.insert(at, row),
                }
            }
            collected.committed_events.extend(page.committed_events);
            match (page.truncated, last_position) {
                (true, Some(position)) => cursor = Some(position),
                (true, None) => {
                    return Err(Error::Protocol(
                        "stream tail reported truncation without advancing a position".to_owned(),
                    ));
                }
                (false, _) => return Ok(collected),
            }
        }
    }

    /// Read the caller-scoped Event/StreamCommit pair through
    /// `ak.self.committed_event.resource.get.v1`.
    pub async fn committed_event_get(&self, event_id: &EventId) -> Result<CommittedEventView> {
        reject_path_segment(event_id.as_str())?;
        let path = bind(
            Operation::SelfCommittedEventResourceGetV1,
            event_id.as_str(),
        )?;
        self.send_json(self.operation_request(path)?.query(&[
            ("include_payload", "true"),
            ("include_authority_signatures", "true"),
        ]))
        .await
    }

    /// Read the durable fanout target set for a caller-visible committed Event.
    pub async fn committed_event_delivery_status(
        &self,
        event_id: &EventId,
    ) -> Result<EventDeliveryStatusResponseBody> {
        reject_path_segment(event_id.as_str())?;
        let path = bind(
            Operation::SelfCommittedEventDeliveryStatusResourceGetV1,
            event_id,
        )?;
        self.send_json(self.operation_request(path)?).await
    }

    /// Fetch the authority-signed typed snapshot manifest for one Realm
    /// (`ak.self.realm_state_snapshot.head.read.resolve.v1`).
    ///
    /// This is the bootstrap materialization: a signed set of typed current
    /// results plus one head per visible stream. It is not a replay container
    /// and proves nothing about streams the requester cannot see — the caller
    /// follows each `visible_stream_heads` entry with
    /// [`Client::scan_commit_stream_tail`] to reach that stream's head.
    pub async fn realm_state_snapshot_head(
        &self,
        stream_ref: &StreamRef,
    ) -> Result<RealmStateSnapshot> {
        let first: arkret_wire::SnapshotFirst = self
            .send_operation(
                Operation::SelfRealmStateSnapshotHeadReadResolveV1,
                &arkret_wire::SnapshotHeadRequestBody {
                    stream_ref: stream_ref.clone(),
                    include_authority_signatures: Some(true),
                },
            )
            .await?;
        let snapshot = self.collect_snapshot(first).await?;
        snapshot.validate_coverage()?;
        if Some(&snapshot.realm_id) != stream_ref.realm_id()
            || !snapshot
                .visible_stream_heads
                .iter()
                .any(|head| &head.stream_ref == stream_ref)
        {
            return Err(Error::Protocol(
                "realm state snapshot head answered for a different stream".to_owned(),
            ));
        }
        if snapshot.visible_stream_heads.is_empty() {
            return Err(Error::Protocol(
                "realm state snapshot head carries no visible stream head".to_owned(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for head in &snapshot.visible_stream_heads {
            if !seen.insert(&head.stream_ref) {
                return Err(Error::Protocol(
                    "realm state snapshot head repeats a commit stream".to_owned(),
                ));
            }
        }
        Ok(snapshot)
    }

    /// Read the original signed Snapshot with its declared purpose named by an Account
    /// window's exact `snapshot_ref`. This read does not authenticate the
    /// signature or install current rows; callers verify it against a fresh
    /// genesis-to-current authority chain before projection.
    pub async fn realm_state_snapshot_by_ref(
        &self,
        stream_ref: &StreamRef,
        snapshot_id: &RealmSnapshotId,
    ) -> Result<RealmStateSnapshot> {
        let first: arkret_wire::SnapshotFirst = self
            .send_json(
                self.realm_state_snapshot_by_ref_request(snapshot_id)?
                    .query(&[("include_authority_signatures", "true")]),
            )
            .await?;
        if &first.manifest.snapshot_id != snapshot_id {
            return Err(Error::Protocol("snapshot reference mismatch".into()));
        }
        let snapshot = self.collect_snapshot(first).await?;
        snapshot
            .validate_coverage()
            .map_err(|e| Error::Protocol(e.to_string()))?;
        if Some(&snapshot.realm_id) != stream_ref.realm_id()
            || !snapshot
                .visible_stream_heads
                .iter()
                .any(|head| &head.stream_ref == stream_ref)
            || &snapshot.snapshot_id != snapshot_id
        {
            return Err(Error::Protocol(
                "exact realm snapshot answered for another stream or reference".to_owned(),
            ));
        }
        if snapshot.visible_stream_heads.is_empty() {
            return Err(Error::Protocol(
                "exact realm snapshot has no visible stream head".to_owned(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        if snapshot
            .visible_stream_heads
            .iter()
            .any(|head| !seen.insert(&head.stream_ref))
        {
            return Err(Error::Protocol(
                "exact realm snapshot repeats a commit stream".to_owned(),
            ));
        }
        Ok(snapshot)
    }

    async fn collect_snapshot(
        &self,
        first: arkret_wire::SnapshotFirst,
    ) -> Result<RealmStateSnapshot> {
        let mut assembly = first.start()?;
        while let Some((id, cursor)) = assembly.continuation()? {
            let request = self
                .realm_state_snapshot_by_ref_request(id)?
                .query(&[("cursor", cursor), ("include_authority_signatures", "true")]);
            let page: arkret_wire::SnapshotPage = self.send_json(request).await?;
            assembly.push(page)?;
        }
        let snapshot = assembly.finish()?;
        validate_snapshot_redactions(&snapshot)?;
        Ok(snapshot)
    }

    fn realm_state_snapshot_by_ref_request(
        &self,
        snapshot_id: &RealmSnapshotId,
    ) -> Result<crate::request::PlannedRequest> {
        reject_path_segment(snapshot_id.as_str())?;
        let path = bind(
            Operation::SelfRealmStateSnapshotResourceGetV1,
            snapshot_id.as_str(),
        )?;
        // The issued snapshot ID identifies the resource. Check the expected
        // stream locally against the response, never send it as a query.
        self.operation_request(path)
    }

    /// Read one exact Relation primary-domain or moderation-target current
    /// result from the governing Station's durable reducer cut.
    pub async fn exact_current_state(
        &self,
        request: &ExactCurrentStateReadRequestBody,
        expected_governance_generation: u64,
    ) -> Result<ExactCurrentStateReadResponseBody> {
        request
            .validate()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let outcome: ExactCurrentStateReadResponseBody = self
            .send_operation(Operation::SelfCurrentStateReadExactV1, request)
            .await?;
        outcome
            .validate_for_request(request, expected_governance_generation)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        Ok(outcome)
    }

    fn committed_event_subscribe_request(
        &self,
        options: &CommittedEventSubscribeOptions,
    ) -> Result<crate::request::PlannedRequest> {
        options.validate()?;
        // `headers` replaces rather than appends, so the client-wide
        // `Accept: application/json` default does not survive alongside it.
        // A request advertising both would let an NDJSON-unaware server answer
        // with a single JSON document this rail cannot parse.
        let mut accept = reqwest::header::HeaderMap::new();
        accept.insert(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static("application/x-ndjson"),
        );
        let parameters =
            arkret_models_collaboration::sync_frames::websocket::WebSocketEventsOpenParameters {
                stream_refs: (!options.stream_refs.is_empty()).then(|| options.stream_refs.clone()),
                actor_ids: (!options.actor_ids.is_empty()).then(|| options.actor_ids.clone()),
                after: options.after.clone(),
                catchup: options.catchup.then_some(true),
                include_authority_signatures: options.include_authority_signatures,
            };
        parameters.validate()?;
        let builder = self
            .request_unbounded(Operation::SelfCommittedEventStreamSubscribeV1)?
            .headers(accept)
            .header("content-type", "application/json")
            .body(arkret_canonical::canonical_json_bytes(&parameters)?);
        crate::client_internals::validate_request_builder(&builder)?;
        Ok(builder)
    }

    async fn committed_event_subscribe_response(
        &self,
        options: &CommittedEventSubscribeOptions,
        request_options: &ClientRequestOptions,
    ) -> Result<Response> {
        let builder = self.committed_event_subscribe_request(options)?;
        let response = self
            .send_response(self.apply_request_options(builder, request_options)?)
            .await?;
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !content_type.contains("application/x-ndjson") {
            return Err(Error::Protocol(
                "committed-event subscribe requires application/x-ndjson".to_owned(),
            ));
        }
        Ok(response)
    }

    /// Open the long-lived NDJSON Event subscription.
    pub async fn committed_event_subscribe_frames(
        &self,
        options: &CommittedEventSubscribeOptions,
    ) -> Result<CommittedEventSubscribeFrameStream> {
        self.committed_event_subscribe_frames_with_options(
            options,
            &ClientRequestOptions::default(),
        )
        .await
    }

    pub async fn committed_event_subscribe_frames_with_options(
        &self,
        options: &CommittedEventSubscribeOptions,
        request_options: &ClientRequestOptions,
    ) -> Result<CommittedEventSubscribeFrameStream> {
        use futures_util::StreamExt;

        let response = self
            .committed_event_subscribe_response(options, request_options)
            .await?;
        let inner: BoxCommittedEventSubscribeFrameStream =
            if crate::subscribe_body::streaming_bodies_available() {
                Box::pin(
                    crate::subscribe_body::ndjson_lines(response.bytes_stream()).map(|line| {
                        line.and_then(|line| {
                            crate::client_internals::decode_json::<CommittedEventSubscribeFrame>(
                                line.as_bytes(),
                            )
                        })
                    }),
                )
            } else {
                let frames = crate::subscribe_body::bounded_response_lines(response)
                    .await?
                    .into_iter()
                    .map(|line| {
                        crate::client_internals::decode_json::<CommittedEventSubscribeFrame>(
                            line.as_bytes(),
                        )
                    })
                    .collect::<Vec<_>>();
                Box::pin(futures_util::stream::iter(frames))
            };
        Ok(CommittedEventSubscribeFrameStream {
            inner,
            trace: CommittedEventStreamTrace::for_selection(
                options.catchup,
                options.after.clone(),
                options.stream_refs.clone(),
            )
            .with_authority_signatures(options.include_authority_signatures.unwrap_or(false)),
            failed: false,
        })
    }
}

impl Client {}

#[cfg(test)]
mod tests {
    use arkret_canonical::DigestSuite;
    use arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrameKind;
    use arkret_wire::{EventId, RealmId};
    use url::Url;

    use super::*;

    fn client() -> Client {
        Client::new(Url::parse("https://alice.example/").unwrap()).unwrap()
    }

    fn realm(seed: u8) -> RealmId {
        RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [seed; 32]))
    }

    #[test]
    fn snapshot_redactions_bind_subject_revision_and_realm() {
        use serde_json::json;
        let target = EventId::from_digest(DigestSuite::Sha256, [11; 32]);
        let source = EventId::from_digest(DigestSuite::Sha256, [12; 32]);
        let revision = arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([13; 32]),
            stream_position: 7,
        };
        let value = json!({
          "assertions":[{"tag_id":format!("{source}:0"),"value":{"target_ref":target}}],
          "redacted_event_stub":{"event_id":target,"kind":"ak.message.create",
            "scope_ref":{"kind":"realm","realm_id":realm(14)},"redaction_revision":revision}
        });
        let check = |value, realm_id| {
            validate_redaction_rows(
                &realm_id,
                &[arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::ObjectRedaction {
                        target_ref: target.to_string(),
                    },
                    revision: revision.clone(),
                    value,
                }],
            )
        };
        check(value.clone(), realm(14)).unwrap();
        assert!(check(value.clone(), realm(15)).is_err());
        let mut wrong = value.clone();
        wrong["redacted_event_stub"]["redaction_revision"]["stream_position"] = json!(6);
        assert!(check(wrong, realm(14)).is_err());
        let mut leak = value.clone();
        leak["redacted_event_stub"]["payload"] = json!({});
        assert!(check(leak, realm(14)).is_err());
        let mut missing = value;
        missing
            .as_object_mut()
            .unwrap()
            .remove("redacted_event_stub");
        assert!(check(missing, realm(14)).is_err());
    }

    #[test]
    fn exact_snapshot_request_uses_only_the_registered_reference() {
        let snapshot_id = RealmSnapshotId::from_digest([0x42; 32]);
        let request = client()
            .realm_state_snapshot_by_ref_request(&snapshot_id)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            request.url().path(),
            format!(
                "/_arkret/self/realm-state-snapshots/{}",
                snapshot_id.as_str()
            )
        );
        assert!(request.url().query().is_none());
    }

    #[test]
    fn subscribe_without_a_selector_is_refused() {
        let error = CommittedEventSubscribeOptions::new()
            .validate()
            .unwrap_err();
        assert!(error.to_string().contains("at least one"));
    }

    #[test]
    fn duplicate_realm_selectors_are_refused() {
        let options = CommittedEventSubscribeOptions::new()
            .stream(StreamRef::Realm { realm_id: realm(1) })
            .stream(StreamRef::Realm { realm_id: realm(1) });
        assert!(
            options
                .validate()
                .unwrap_err()
                .to_string()
                .contains("unique")
        );
    }

    #[test]
    fn catchup_without_a_cursor_is_refused() {
        let options = CommittedEventSubscribeOptions::new()
            .stream(StreamRef::Realm { realm_id: realm(1) })
            .catchup(true);
        assert!(
            options
                .validate()
                .unwrap_err()
                .to_string()
                .contains("catchup requires an after cursor")
        );
    }

    #[test]
    fn subscribe_request_carries_the_ndjson_selector_body() {
        let options = CommittedEventSubscribeOptions::new()
            .stream(StreamRef::Realm { realm_id: realm(1) })
            .stream(StreamRef::Realm { realm_id: realm(2) })
            .after("ak:cursor:abc")
            .catchup(true);
        let request = client()
            .committed_event_subscribe_request(&options)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            request.url().path(),
            "/_arkret/self/committed-events/subscribe"
        );
        assert_eq!(request.method(), reqwest::Method::POST);
        assert!(request.url().query().is_none());
        let body: serde_json::Value =
            serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
        assert_eq!(body["stream_refs"].as_array().unwrap().len(), 2);
        assert_eq!(body["after"], "ak:cursor:abc");
        assert_eq!(body["catchup_requested"], true);
        assert_eq!(
            request.headers().get("accept").unwrap(),
            "application/x-ndjson"
        );
    }

    #[test]
    fn actor_selection_body_preserves_each_complete_identity_as_jcs() {
        let actor = |station: &str| {
            ActorId::account(arkret_wire::AccountId::new(
                "ak:did_core:web:alice.example".parse().unwrap(),
                station.parse().unwrap(),
            ))
        };
        let first = actor("ak:did_core:web:first.example");
        let second = actor("ak:did_core:web:second.example");
        let options = CommittedEventSubscribeOptions::new()
            .actor(first.clone())
            .actor(second.clone());
        let request = client()
            .committed_event_subscribe_request(&options)
            .unwrap()
            .build()
            .unwrap();
        assert!(request.url().query().is_none());
        let body = request.body().unwrap().as_bytes().unwrap();
        assert_eq!(
            body,
            arkret_canonical::canonical_json_bytes(
                &serde_json::json!({"actor_ids":[first,second]})
            )
            .unwrap()
        );
        assert!(
            CommittedEventSubscribeOptions::new()
                .actor(first.clone())
                .actor(first)
                .validate()
                .is_err()
        );
    }

    #[tokio::test]
    async fn stream_tail_limit_is_bounded() {
        // The bound is checked before the request is built, so an
        // out-of-range page size never reaches the network.
        for limit in [0, STREAM_SCAN_MAX_LIMIT + 1] {
            let error = client()
                .scan_commit_stream_tail(StreamRef::Realm { realm_id: realm(1) }, None, limit)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("limit must be 1..=1000"));
        }
    }

    #[tokio::test]
    async fn terminal_frame_stops_local_iteration() {
        let frames = vec![
            Ok(CommittedEventSubscribeFrame {
                stream_heads: None,
                anchored_stream_commits: None,
                kind: CommittedEventSubscribeFrameKind::Heartbeat,
                stream_ref: None,
                cursor: None,
                payload: None,
                reconnect_after_ms: None,
            }),
            Ok(CommittedEventSubscribeFrame {
                stream_heads: None,
                anchored_stream_commits: None,
                kind: CommittedEventSubscribeFrameKind::ResyncRequired,
                stream_ref: None,
                cursor: None,
                payload: None,
                reconnect_after_ms: Some(1_000),
            }),
            Ok(CommittedEventSubscribeFrame {
                stream_heads: None,
                anchored_stream_commits: None,
                kind: CommittedEventSubscribeFrameKind::Heartbeat,
                stream_ref: None,
                cursor: None,
                payload: None,
                reconnect_after_ms: None,
            }),
        ];
        let mut stream = CommittedEventSubscribeFrameStream {
            inner: Box::pin(futures_util::stream::iter(frames)),
            trace: CommittedEventStreamTrace::new(false, None),
            failed: false,
        };
        assert_eq!(
            stream.next_frame().await.unwrap().unwrap().kind,
            CommittedEventSubscribeFrameKind::Heartbeat
        );
        assert_eq!(
            stream.next_frame().await.unwrap().unwrap().kind,
            CommittedEventSubscribeFrameKind::ResyncRequired
        );
        assert!(stream.is_terminal());
        assert!(stream.next_frame().await.unwrap().is_none());
        // resync_required clears the resume cursor: there is nothing to
        // resume from, only a re-bootstrap.
        assert!(stream.resume_cursor().is_none());
    }
}
