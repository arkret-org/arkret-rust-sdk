//! A private stream is signed by H at term zero. Its head is a single-stream
//! disclosure, never a replacement for a full Realm recovery baseline.
use arkret_identity::RealmAuthorityKeyDirectory;
use arkret_models_collaboration::sidecar::SidecarHistorySnapshotExt as _;
use arkret_wire::{
    CommittedEventView, DetachedObjectSignature, DetachedSignatureContext, EventId, ScopeRef,
    StreamCommitAuthorityRef,
};

use super::*;

/// Both pieces are required. The own-Station read alone does not establish
/// the producer signature, and the producer signature alone cannot admit it.
pub struct SidecarCaptureOriginal<'a> {
    pub producer: &'a VerifiedProducerEvent,
    pub accepted: &'a BoundOwnStationResponse<EventId, CommittedEventView>,
}

type SidecarHead = BoundOwnStationResponse<StreamRef, RealmStateSnapshot>;

fn verify_home(
    station: &arkret_wire::DidCoreId,
    signature: &DetachedObjectSignature,
    body: &impl serde::Serialize,
    domain: DetachedSignatureContext,
    keys: &dyn RealmAuthorityKeyDirectory,
) -> Result<(), WireError> {
    if arkret_wire::detached_signature_service_id(signature)? != *station {
        return Err(protocol(
            "private capture authority is not the bound home Station",
        ));
    }
    let key = keys
        .public_key_at(&signature.verification_method, signature.created_at)
        .ok_or_else(|| protocol("missing historical home Station public key"))?;
    let unsigned =
        arkret_canonical::canonical::unsigned_value(body, &["signature"]).map_err(protocol)?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        signature, &unsigned, domain, &key,
    )
    .map_err(protocol)
}

impl<'a> SidecarCaptureOriginal<'a> {
    fn verify(
        &self,
        current: &SidecarHead,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<&'a CommittedEventFullView, WireError> {
        let snapshot = current.value().map_err(protocol)?;
        let basis = snapshot
            .history_basis
            .as_ref()
            .ok_or_else(|| protocol("missing private history basis"))?;
        let (creation, _) = snapshot.sidecar_history_definition()?;
        let CommittedEventView::Full(row) = self.accepted.value().map_err(protocol)? else {
            return Err(protocol("private capture original not disclosed"));
        };
        row.validate_shape()?;
        let commit = &row.commit;
        commit.validate_content_address()?;
        if self.accepted.session() != current.session()
            || self.accepted.request() != &row.event.event_id
            || arkret_canonical::canonical_json_bytes(&row.event).map_err(protocol)?
                != self.producer.canonical_bytes()
            || commit.stream_ref != basis.stream_ref
            || commit.governance_generation != 0
            || commit.authority_ref
                != StreamCommitAuthorityRef::GenesisOrChangeEvent(creation.event_id)
            || commit.stream_position > basis.anchor_position
            || (commit.stream_position == basis.anchor_position
                && commit.commit_id != basis.anchor_commit_ref)
        {
            return Err(protocol(
                "private capture original differs from its signed home cut",
            ));
        }
        verify_home(
            &current.session().account_id().station_id,
            &commit.signature,
            commit,
            DetachedSignatureContext::StreamCommit,
            keys,
        )?;
        Ok(row)
    }
}

impl BoundRecordingSource {
    /// Only the authenticated /head operation constructs the response with
    /// this query type. A by-ref query includes a SnapshotId and is excluded.
    pub fn bind_sidecar(
        group: &ArkretMlsGroup,
        current: BoundOwnStationResponse<StreamRef, RealmStateSnapshot>,
        material: BoundOwnStationResponse<
            MlsMemberGroupStateMaterialReadRequestBody,
            MlsGroupStateMaterialResponseBody,
        >,
        creation: SidecarCaptureOriginal<'_>,
        genesis: SidecarCaptureOriginal<'_>,
        state: SidecarCaptureOriginal<'_>,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<Self, WireError> {
        let snapshot = current.value().map_err(protocol)?;
        snapshot.validate_purpose()?;
        if !matches!(current.request(), StreamRef::Sidecar { .. })
            || snapshot.governance_generation != 0
            || snapshot.history_basis.as_ref().is_none_or(|basis| {
                &basis.account_id != current.session().account_id()
                    || &basis.stream_ref != current.request()
            })
            || group.local_actor_id().as_account_id() != Some(current.session().account_id())
        {
            return Err(protocol(
                "private capture requires the reader's exact Sidecar head",
            ));
        }
        verify_home(
            &current.session().account_id().station_id,
            &snapshot.signature,
            snapshot,
            DetachedSignatureContext::RealmSnapshot,
            keys,
        )?;
        snapshot.validate_sidecar_history_create(creation.verify(&current, keys)?)?;
        let first = genesis.verify(&current, keys)?;
        let winning = state.verify(&current, keys)?;
        Self::from_originals(group, current, material, first, winning)
    }

    fn sidecar_start<'a>(
        &self,
        group: &ArkretMlsGroup,
        start: SidecarCaptureOriginal<'a>,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<&'a arkret_wire::Event, WireError> {
        let row = start.verify(&self.current, keys)?;
        let ScopeRef::Call {
            parent_scope,
            call_id,
        } = group.scope()
        else {
            return Err(protocol("capture requires a Call group"));
        };
        if !matches!(parent_scope.as_ref(), ScopeRef::Sidecar { .. })
            || row.event.scope_ref != **parent_scope
        {
            return Err(protocol("private Start differs from the Call parent"));
        }
        let snapshot = self.current.value().map_err(protocol)?;
        require_active_capture(
            &snapshot.current_state_entries,
            &row.event,
            &arkret_wire::CurrentRevision {
                commit_id: row.commit.commit_id.clone(),
                stream_position: row.commit.stream_position,
            },
        )?;
        let leaf = group.local_content_endpoint().map_err(protocol)?;
        let roster = snapshot
            .current_state_entries
            .iter()
            .find_map(
                |CurrentState::Value {
                     selector, value, ..
                 }| {
                    matches!(selector,CurrentSelector::CallRoster{call_id:id} if id==call_id)
                        .then_some(value)
                },
            )
            .ok_or_else(|| protocol("private capture requires the accepted Call roster"))?;
        let roster: arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue =
            serde_json::from_value(roster.clone())?;
        if !roster.active_participants()?.iter().any(|(leg, join)| {
            leg.actor_id == leaf.actor_id
                && leg.endpoint == leaf.endpoint
                && join.stream_ref == row.commit.stream_ref
                && join.stream_position < row.commit.stream_position
        }) {
            return Err(protocol(
                "private capture producer has no continuous occupied leg",
            ));
        }
        Ok(&row.event)
    }

    pub fn begin_sidecar_recording(
        &self,
        group: &ArkretMlsGroup,
        fence: &RecordingEpochFence,
        start: SidecarCaptureOriginal<'_>,
        keys: &dyn RealmAuthorityKeyDirectory,
        parameters: RecordingStreamParameters,
    ) -> Result<FencedRecordingWriter, WireError> {
        let event = self.sidecar_start(group, start, keys)?;
        fence
            .begin_recording(
                group,
                self.installed_epoch()?,
                event,
                String::new(),
                parameters,
            )
            .map_err(protocol)
    }

    pub fn begin_sidecar_transcript(
        &self,
        group: &ArkretMlsGroup,
        fence: &RecordingEpochFence,
        start: SidecarCaptureOriginal<'_>,
        keys: &dyn RealmAuthorityKeyDirectory,
        parameters: RecordingStreamParameters,
    ) -> Result<FencedTranscriptWriter, WireError> {
        let event = self.sidecar_start(group, start, keys)?;
        fence
            .begin_transcript(
                group,
                self.installed_epoch()?,
                event,
                String::new(),
                parameters,
            )
            .map_err(protocol)
    }
}

/// Starting the local encoder is distinct from finalizing its frozen old tail.
/// The authority must still disclose both current axes at this exact Start.
fn require_active_capture(
    rows: &[CurrentState],
    event: &arkret_wire::Event,
    opening: &arkret_wire::CurrentRevision,
) -> Result<(), WireError> {
    use arkret_models_collaboration::events_payloads::call::{
        CallRecordingStartPayload, RecordingCaptureKind,
    };
    if event.kind != EventKind::CallRecordingStart {
        return Err(protocol("capture requires a signed Start"));
    }
    let start: CallRecordingStartPayload =
        serde_json::from_value(serde_json::to_value(&event.payload)?)?;
    let call_id = start.call_id;
    let recording_id = start.recording_id;
    let (state, artifact, active, reference) = match start.capture_kind {
        RecordingCaptureKind::Recording => (
            CurrentSelector::CallRecordingState {
                call_id: call_id.clone(),
                recording_id: recording_id.clone(),
            },
            CurrentSelector::CallRecordingArtifact {
                call_id,
                recording_id,
            },
            "recording",
            "recording_start_event_id",
        ),
        RecordingCaptureKind::Transcript => (
            CurrentSelector::CallTranscriptState {
                call_id: call_id.clone(),
                recording_id: recording_id.clone(),
            },
            CurrentSelector::CallTranscriptArtifact {
                call_id,
                recording_id,
            },
            "transcribing",
            "transcript_start_event_id",
        ),
    };
    let current = |key: &CurrentSelector| {
        rows.iter().find_map(
            |CurrentState::Value {
                 selector,
                 source_stream_ref,
                 revision,
                 value,
             }| {
                (selector == key
                    && revision == opening
                    && source_stream_ref.scope_ref() == event.scope_ref)
                    .then_some(value)
            },
        )
    };
    let mut details = serde_json::to_value(&start.capture_metadata)?;
    details[reference] = serde_json::to_value(&event.event_id)?;
    if current(&state).is_none_or(|v| v != active)
        || current(&artifact).is_none_or(|v| v["status"] != "pending" || v["details"] != details)
    {
        return Err(protocol(
            "capture no longer has the active permission and pending result of this Start",
        ));
    }
    Ok(())
}

#[test]
fn both_private_capture_permissions_bind_the_signed_start_and_pending_result() {
    use serde_json::json;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let samples = fixture["sidecar_capture_deposits"].as_array().unwrap();
    assert_eq!(samples.len(), 2);
    for sample in samples {
        let wire = &sample["start"];
        let event: arkret_wire::Event = serde_json::from_value(wire.clone()).unwrap();
        let start = &wire["payload"];
        let kind = start["capture_kind"].as_str().unwrap();
        let revision = arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([61; 32]),
            stream_position: 6,
        };
        let current = |axis: &str, value| {
            CurrentState::Value{
            selector:serde_json::from_value(json!({"kind":format!("call_{kind}_{axis}"), "call_id":start["call_id"], "recording_id":start["recording_id"]})).unwrap(),
            source_stream_ref:StreamRef::from_scope(&event.scope_ref,None).unwrap(), revision:revision.clone(), value,
        }
        };
        let mut details = start["capture_metadata"].clone();
        details[format!("{kind}_start_event_id")] = wire["event_id"].clone();
        let state = if kind == "recording" {
            "recording"
        } else {
            "transcribing"
        };
        require_active_capture(
            &[
                current("state", json!(state)),
                current("artifact", json!({"status":"pending","details":details})),
            ],
            &event,
            &revision,
        )
        .unwrap();
    }
}

#[test]
fn private_start_commit_uses_the_home_key_at_its_signature_time() {
    use arkret_identity::RealmAuthorityKeyMap;
    use arkret_signatures::PublicKeyMaterial;
    use arkret_signatures::detached_object::sign_detached_object;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let start: arkret_wire::Event =
        serde_json::from_value(fixture["sidecar_capture_deposits"][0]["start"].clone()).unwrap();
    let method = arkret_wire::DidUrl::new("did:web:home.example#governor").unwrap();
    let station = arkret_wire::DidCoreId::new("ak:did_core:web:home.example").unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&[29; 32]);
    let mut directory = RealmAuthorityKeyMap::new();
    directory.insert_at(
        &method,
        start.created_at,
        PublicKeyMaterial::Ed25519Raw {
            bytes: signing.verifying_key().to_bytes().to_vec(),
        },
    );
    let ScopeRef::Sidecar { sidecar_id } = &start.scope_ref else {
        panic!("private example")
    };
    let create = EventId::from_token_bytes(sidecar_id.token_bytes()).unwrap();
    let mut receipt = arkret_wire::test_support::structural_stream_commit_at(
        &start,
        arkret_wire::RealmId::from_event_id(&create),
        7,
        method.clone(),
        start.created_at,
    );
    receipt.authority_ref = StreamCommitAuthorityRef::GenesisOrChangeEvent(create);
    receipt.stream_ref = start.stream_ref().unwrap();
    receipt.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        receipt.canonical_id_bytes().unwrap(),
    ));
    receipt.signature = sign_detached_object(
        &arkret_canonical::canonical::unsigned_value(&receipt, &["signature"]).unwrap(),
        DetachedSignatureContext::StreamCommit,
        method,
        start.created_at,
        &signing,
    )
    .unwrap();
    receipt.validate_content_address().unwrap();
    verify_home(
        &station,
        &receipt.signature,
        &receipt,
        DetachedSignatureContext::StreamCommit,
        &directory,
    )
    .unwrap();
}
