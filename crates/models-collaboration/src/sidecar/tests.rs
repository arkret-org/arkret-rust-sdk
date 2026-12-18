use serde_json::json;

use super::*;

fn realm_id() -> RealmId {
    RealmId::from_event_id(&event_id(1))
}

fn event_id(byte: u8) -> EventId {
    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32])
}

fn sidecar_realm_id() -> RealmId {
    RealmId::from_event_id(&event_id(2))
}

fn strand_id() -> StrandId {
    StrandId::from_event_id(&event_id(3))
}

fn account_id() -> serde_json::Value {
    json!({
        "principal_id": "ak:did_core:webvh:z6mkfixture:alice.example",
        "station_id": "ak:did_core:web:station.example"
    })
}

const AGENT_ID: &str = "ak:did_core:webvh:z6mkfixture:agent.example";
const EXCHANGE_ID: &str = "exchange-fixture-0000001";
const HLC: &str = "0198ff000000-0001-0a0b0c0d";

#[test]
fn encrypted_control_current_is_closed_sorted_and_context_bound() {
    use arkret_models_kernel::exact_current_state::CanonicalEventDot;
    let entry = |byte| {
        SidecarExchangeControlAssertion {
        tag_id: CanonicalEventDot::new(event_id(byte), 0).unwrap(),
        value: serde_json::from_value(json!({
            "strand_id": strand_id(),
            "encrypted_payload": ({
                let fixture: serde_json::Value = serde_json::from_str(include_str!("../../../../../arkret/spec/v1/artifacts/fixtures/content-history-fixture.json")).unwrap();
                let mut envelope = fixture["kat"]["envelope"].clone();
                envelope["content_type"] = json!("application/vnd.arkret.sidecar-exchange-control+json");
                envelope
            })
        })).unwrap(),
    }
    };
    let mut entries = vec![entry(4), entry(5)];
    entries.sort_by(|a, b| a.tag_id.cmp(&b.tag_id));
    let current = SidecarExchangeControlsValue::new(entries.clone()).unwrap();
    let encoded = serde_json::to_value(&current).unwrap();
    assert_eq!(
        serde_json::from_value::<SidecarExchangeControlsValue>(encoded.clone()).unwrap(),
        current
    );
    let mut unknown = encoded;
    unknown["exchange_id"] = json!(EXCHANGE_ID);
    assert!(serde_json::from_value::<SidecarExchangeControlsValue>(unknown).is_err());
    entries.reverse();
    assert!(SidecarExchangeControlsValue::new(entries).is_err());
    assert!(current.clone().with_assertion(entry(4)).is_err());
    let mut wrong_dot = entry(6);
    wrong_dot.tag_id = CanonicalEventDot::new(event_id(6), 1).unwrap();
    assert!(current.clone().with_assertion(wrong_dot).is_err());
    assert!(
        current
            .validate_for_context(&arkret_wire::SidecarContextRef::Strand {
                strand_id: StrandId::from_event_id(&event_id(8))
            })
            .is_err()
    );
    let selector = arkret_wire::CurrentSelector::SidecarExchangeControls {
        realm_id: sidecar_realm_id(),
        strand_id: strand_id(),
    };
    assert_eq!(
        serde_json::from_value::<arkret_wire::CurrentSelector>(
            serde_json::to_value(&selector).unwrap()
        )
        .unwrap(),
        selector
    );
}

#[test]
fn exchange_control_rejects_noncanonical_sets_and_invalid_tokens() {
    let mut control: SidecarExchangeControl = serde_json::from_value(control_value()).unwrap();
    control.validate_shape().unwrap();
    control
        .basis_event_ids
        .push(control.basis_event_ids[0].clone());
    assert!(control.validate_shape().is_err());
    control.basis_event_ids.pop();
    control.exchange_id = "too-short".to_owned();
    assert!(control.validate_shape().is_err());
    control.exchange_id = "opaque.exchange~=0000000001".to_owned();
    control.validate_shape().unwrap();
}

fn sidecar_value() -> serde_json::Value {
    json!({
        "id": sidecar_realm_id(),
        "schema": "ak.schema.sidecar.v1",
        "encryption_mode":"plaintext_allowed",
        "source_realm_id": RealmId::from_event_id(&event_id(44)),
        "controller_account_id": account_id(),
        "state": "active",
        "created_at": "2026-08-01T00:00:00.000Z"
    })
}

#[test]
fn sidecar_round_trips_and_is_closed() {
    let value = sidecar_value();
    let parsed: Sidecar = serde_json::from_value(value.clone()).expect("closed sidecar");
    parsed.validate_shape().expect("valid sidecar");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("encryption_profile".to_owned(), json!("x"));
    assert!(serde_json::from_value::<Sidecar>(unknown).is_err());

    let mut missing = value;
    missing.as_object_mut().unwrap().remove("source_realm_id");
    assert!(serde_json::from_value::<Sidecar>(missing).is_err());
}

#[test]
fn suspended_sidecar_requires_state_changed_at() {
    let mut value = sidecar_value();
    value["state"] = json!("suspended");
    let parsed: Sidecar = serde_json::from_value(value.clone()).expect("shape parses");
    assert!(parsed.validate_shape().is_err());

    value["state_changed_at"] = json!("2026-08-02T00:00:00.000Z");
    let parsed: Sidecar = serde_json::from_value(value).expect("shape parses");
    parsed.validate_shape().expect("suspended sidecar is valid");
}

#[test]
fn view_state_round_trips_and_is_closed() {
    let value = json!({
        "schema": "ak.schema.sidecar_view_state.v1",
        "controller_account_id": account_id(),
        "realm_id": sidecar_realm_id(),
        "context_ref": {"realm_id": realm_id(), "strand_id": strand_id()},
        "updated_hlc": HLC,
        "origin_device_id": "ak:device:0198ff00-0000-7000-8000-00000000000a"
    });
    let parsed: SidecarViewState =
        serde_json::from_value(value.clone()).expect("closed view state");
    parsed.validate_shape().expect("valid view state");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("sidecar_control_frontier".to_owned(), json!([]));
    assert!(serde_json::from_value::<SidecarViewState>(unknown).is_err());

    for mode in ["context_merged", "sidecar_only"] {
        let mut obsolete = value.clone();
        obsolete["display_mode"] = json!(mode);
        assert!(serde_json::from_value::<SidecarViewState>(obsolete).is_err());
    }

    let mut missing = value;
    missing.as_object_mut().unwrap().remove("updated_hlc");
    assert!(serde_json::from_value::<SidecarViewState>(missing).is_err());
}

fn control_value() -> serde_json::Value {
    json!({
        "schema": "ak.schema.sidecar_exchange_control.v1",
        "exchange_id": EXCHANGE_ID,
        "request_event_id": event_id(4),
        "basis_event_ids": [event_id(4), event_id(5)],
        "action": "close",
        "response_event_ids": [event_id(5)]
    })
}

#[test]
fn exchange_control_round_trips_and_is_closed() {
    let value = control_value();
    let parsed: SidecarExchangeControl =
        serde_json::from_value(value.clone()).expect("closed control");
    parsed.validate_shape().expect("valid control");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("control_proposal".to_owned(), json!({}));
    assert!(serde_json::from_value::<SidecarExchangeControl>(unknown).is_err());

    let mut missing = value;
    missing.as_object_mut().unwrap().remove("action");
    assert!(serde_json::from_value::<SidecarExchangeControl>(missing).is_err());
}

#[test]
fn terminal_and_reassign_controls_carry_disjoint_members() {
    let mut fail = control_value();
    fail["action"] = json!("fail");
    let parsed: SidecarExchangeControl =
        serde_json::from_value(fail.clone()).expect("shape parses");
    assert!(parsed.validate_shape().is_err());
    fail["failure_reason_code"] = json!("agent_unavailable");
    let parsed: SidecarExchangeControl = serde_json::from_value(fail).expect("shape parses");
    parsed.validate_shape().expect("fail control is valid");

    let mut reassign = control_value();
    reassign["action"] = json!("reassign_coordinator");
    let parsed: SidecarExchangeControl =
        serde_json::from_value(reassign.clone()).expect("shape parses");
    assert!(parsed.validate_shape().is_err());

    reassign
        .as_object_mut()
        .unwrap()
        .remove("response_event_ids");
    reassign["expected_coordinator_agent_id"] = json!(AGENT_ID);
    reassign["coordinator_agent_id"] = json!(AGENT_ID);
    let parsed: SidecarExchangeControl = serde_json::from_value(reassign).expect("shape parses");
    parsed.validate_shape().expect("reassign control is valid");
}

fn projection_value() -> serde_json::Value {
    json!({
        "schema": "ak.schema.sidecar_exchange_projection.v1",
        "controller_account_id": account_id(),
        "realm_id": sidecar_realm_id(),
        "strand_id": strand_id(),
        "exchange_id": EXCHANGE_ID,
        "source_track_ref": {
            "realm_id": realm_id(),
            "strand_id": strand_id(),
            "track_name": "main"
        },
        "source_hlc": HLC,
        "client_order_key": "order-1",
        "addressed_agent_ids": [AGENT_ID],
        "coordinator_agent_id": AGENT_ID,
        "coordinator_assignment_event_id": event_id(4),
        "participating_agent_ids": [AGENT_ID],
        "private_request_event_id": event_id(4),
        "user_facing_response_event_ids": [],
        "status": "delivered",
        "folded_checkpoint": {
            "event_ids": [event_id(4)],
            "event_set_digest": format!("sha256:{}", "ab".repeat(32)),
            "max_hlc": HLC
        }
    })
}

#[test]
fn native_exchange_omits_project_source_and_anchor() {
    let mut value = projection_value();
    value.as_object_mut().unwrap().remove("source_track_ref");
    let native: SidecarExchangeProjection = serde_json::from_value(value.clone()).unwrap();
    native.validate_shape().unwrap();
    assert_eq!(serde_json::to_value(native).unwrap(), value);
    value["source_event_id"] = json!(event_id(9));
    let invalid: SidecarExchangeProjection = serde_json::from_value(value.clone()).unwrap();
    assert!(invalid.validate_shape().is_err());
    value["source_track_ref"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<SidecarExchangeProjection>(value).is_err());
}

#[test]
fn exchange_projection_round_trips_and_is_closed() {
    let value = projection_value();
    let parsed: SidecarExchangeProjection =
        serde_json::from_value(value.clone()).expect("closed projection");
    parsed.validate_shape().expect("valid projection");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("cas_revision".to_owned(), json!(2));
    assert!(serde_json::from_value::<SidecarExchangeProjection>(unknown).is_err());

    let mut missing = value;
    missing.as_object_mut().unwrap().remove("folded_checkpoint");
    assert!(serde_json::from_value::<SidecarExchangeProjection>(missing).is_err());
}

#[test]
fn failed_projection_carries_no_responses() {
    let mut value = projection_value();
    value["status"] = json!("failed");
    value["user_facing_response_event_ids"] = json!([event_id(5)]);
    value["failure_reason_code"] = json!("agent_unavailable");
    value["terminal_event_id"] = json!(event_id(6));
    let parsed: SidecarExchangeProjection =
        serde_json::from_value(value.clone()).expect("shape parses");
    assert!(parsed.validate_shape().is_err());

    value["user_facing_response_event_ids"] = json!([]);
    let parsed: SidecarExchangeProjection = serde_json::from_value(value).expect("shape parses");
    parsed.validate_shape().expect("failed projection is valid");
}

#[test]
fn request_binding_carries_only_its_request_context() {
    let value = json!({
        "schema": "ak.schema.sidecar_event_exchange_binding.v1",
        "exchange_id": EXCHANGE_ID,
        "role": "request",
        "request_context": {
            "source_track_ref": {
                "realm_id": realm_id(),
                "strand_id": strand_id(),
                "track_name": "main"
            },
            "source_hlc": HLC,
            "client_order_key": "order-1",
            "addressed_agent_ids": [AGENT_ID]
        }
    });
    let parsed: SidecarEventExchangeBinding =
        serde_json::from_value(value.clone()).expect("closed binding");
    parsed.validate_shape().expect("valid request binding");
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    let mut native = value.clone();
    native["request_context"]
        .as_object_mut()
        .unwrap()
        .remove("source_track_ref");
    let decoded: SidecarEventExchangeBinding = serde_json::from_value(native.clone()).unwrap();
    decoded.validate_shape().unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), native);
    native["request_context"]["source_event_id"] = json!(event_id(9));
    let invalid: SidecarEventExchangeBinding = serde_json::from_value(native.clone()).unwrap();
    assert!(invalid.validate_shape().is_err());
    native["request_context"]["source_track_ref"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<SidecarEventExchangeBinding>(native).is_err());

    let mut with_event = value.clone();
    with_event["request_event_id"] = json!(event_id(4));
    let parsed: SidecarEventExchangeBinding =
        serde_json::from_value(with_event).expect("shape parses");
    assert!(parsed.validate_shape().is_err());

    let mut unknown = value.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("message_id".to_owned(), json!("x"));
    assert!(serde_json::from_value::<SidecarEventExchangeBinding>(unknown).is_err());

    let mut missing = value;
    missing.as_object_mut().unwrap().remove("role");
    assert!(serde_json::from_value::<SidecarEventExchangeBinding>(missing).is_err());
}

#[test]
fn completion_request_needs_its_coordinator_assignment() {
    let mut value = json!({
        "schema": "ak.schema.sidecar_event_exchange_binding.v1",
        "exchange_id": EXCHANGE_ID,
        "role": "user_facing_response",
        "request_event_id": event_id(4),
        "exchange_completed": true
    });
    let parsed: SidecarEventExchangeBinding =
        serde_json::from_value(value.clone()).expect("shape parses");
    assert!(parsed.validate_shape().is_err());

    value["coordinator_assignment_event_id"] = json!(event_id(7));
    let parsed: SidecarEventExchangeBinding = serde_json::from_value(value).expect("shape parses");
    parsed
        .validate_shape()
        .expect("completion binding is valid");
}

#[test]
fn mls_context_round_trips_the_activated_group() {
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: sidecar_realm_id(),
    };
    let context = SidecarMlsContext {
        participant_authority_digest: Hash::new(format!("sha256:{}", "cd".repeat(32))).unwrap(),
        mls_group_id: scope.canonical_mls_group_id().unwrap(),
        genesis_event_ref: event_id(8),
        epoch: 2,
        current_controller_device_ready: true,
    };
    let parsed: SidecarMlsContext =
        serde_json::from_value(serde_json::to_value(&context).unwrap()).unwrap();
    assert_eq!(context, parsed);
}

#[test]
fn participant_authority_digest_sorts_pairs_and_matches_kats() {
    let fixture:serde_json::Value=serde_json::from_str(include_str!("../../../../../arkret/spec/v1/artifacts/fixtures/mls-governance-binding-closure-fixture.json")).unwrap();
    let samples = fixture["participant_authority"]["samples"]
        .as_array()
        .unwrap();
    assert!(!samples.is_empty());
    for sample in samples {
        let mut input: SidecarParticipantAuthorityPreimage =
            serde_json::from_str(sample["preimage_utf8"].as_str().unwrap()).unwrap();
        assert_eq!(
            input.digest().unwrap().as_str(),
            sample["expected"].as_str().unwrap()
        );
        input.desired_agents.as_mut().unwrap().reverse();
        let actual = sidecar_participant_authority_digest(
            &input.realm_id,
            &input.source_realm_id,
            &input.controller_account_id,
            input.controller_join_event_ref.as_ref().unwrap(),
            input.agents(),
        )
        .unwrap();
        assert_eq!(actual.as_str(), sample["expected"].as_str().unwrap());
        input.mode = SidecarAudienceMode::Solo;
        input.solo_intent_event_ref = Some(event_id(31));
        assert!(input.digest().is_err());
        input.controller_join_event_ref = None;
        assert!(input.digest().is_err());
        input.desired_agents = None;
        let solo = input.digest().unwrap();
        let value = serde_json::to_value(&input).unwrap();
        assert!(value.get("desired_agents").is_none());
        assert!(value.get("controller_join_event_id").is_none());
        input.solo_intent_event_ref = Some(event_id(32));
        assert_ne!(solo, input.digest().unwrap());
        input.solo_intent_event_ref = None;
        assert!(input.digest().is_err());
    }
}

mod history {
    use arkret_wire::{test_support, *};
    use chrono::TimeZone;

    use super::*;
    fn signature(_context: DetachedSignatureContext) -> DetachedObjectSignature {
        DetachedObjectSignature {
            verification_method: DidUrl::new("did:web:station.example#key-1").unwrap(),
            created_at: Utc.timestamp_opt(1_800_000_000, 0).unwrap(),
            signature: Base64UrlString::new("AQ").unwrap(),
        }
    }

    fn private_sidecar_history() -> (RealmStateSnapshot, CommittedEventFullView) {
        let home = RealmId::from_event_id(&event_id(61));
        let project = RealmId::from_event_id(&event_id(62));
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let owner = AccountId::new(
            DidCoreId::new("ak:did_core:web:owner.example").unwrap(),
            station.clone(),
        );
        let agent = AccountId::new(
            DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
            station,
        );
        let created_at = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        let mut event = test_support::raw_event_at(
            EventKind::RealmCreate.as_str(),
            ScopeRef::RealmGenesis,
            owner.principal_id.clone(),
            owner.station_id.clone(),
            json!({"object":{"schema":"ak.schema.realm_genesis.v1","purpose":"sidecar","source_realm_id":project,
            "genesis_salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","trust_domain":"ak:trust_domain:station.example",
            "security_class":"standard","governance_station_id":owner.station_id,
            "initial_join_rule":"closed","initial_history_access":"since_join","initial_discoverability":"invite_only",
            "initial_encryption_backup_policy":"ak.encryption_backup.epoch_content_roots.v1","encryption_mode":"plaintext_allowed"}}),
            created_at,
        )
        .unwrap();
        event.producer_proof = Some(ProducerEventProof {
            verification_method: DidUrl::new(
                "did:web:owner.example#ak:device:019a0000-0000-7000-8000-000000000001",
            )
            .unwrap(),
            created_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: None,
            jws: Some("a..b".into()),
        });
        let mut commit = test_support::structural_stream_commit_at(
            &event,
            home,
            0,
            signature(DetachedSignatureContext::StreamCommit).verification_method,
            created_at,
        );
        commit.stream_ref = event.stream_ref().unwrap();
        commit.previous_commit_ref = None;
        commit.authority_ref =
            StreamCommitAuthorityRef::GenesisOrChangeEvent(event.event_id.clone());
        commit.commit_id = StreamCommitId::from_digest(arkret_canonical::canonical::sha256_bytes(
            commit.canonical_id_bytes().unwrap(),
        ));
        let sidecar_realm_id = RealmId::from_event_id(&event.event_id);
        let target = StreamRef::Realm {
            realm_id: sidecar_realm_id.clone(),
        };
        let anchor = StreamCommitId::from_digest([65; 32]);
        let snapshot = RealmStateSnapshot {
            snapshot_id: RealmSnapshotId::from_digest([66; 32]),
            realm_id: sidecar_realm_id.clone(),
            governance_generation: 0,
            purpose: RealmSnapshotPurpose::StreamHistory,
            history_basis: Some(RealmSnapshotHistoryBasis {
                account_id: agent,
                stream_ref: target.clone(),
                anchor_position: 15,
                anchor_commit_ref: anchor.clone(),
                accepted_dependency_refs: vec![],
            }),
            visible_stream_heads: vec![CommitStreamHead {
                stream_ref: target.clone(),
                stream_position: 15,
                commit_id: anchor,
            }],
            current_state_entries: vec![CurrentState::Value {
                selector: CurrentSelector::Sidecar {
                    realm_id: sidecar_realm_id.clone(),
                },
                revision: CurrentRevision {
                    commit_id: commit.commit_id.clone(),
                    stream_position: 0,
                },
                value: json!({"id":sidecar_realm_id,"schema":"ak.schema.sidecar.v1","state":"active","encryption_mode":"plaintext_allowed",
                "source_realm_id":project,"controller_account_id":owner,"created_at":arkret_canonical::canonical::format_timestamp_canonical(created_at)}),
            }],
            retention_and_history_floor: RetentionAndHistoryFloor {
                history_access: HistoryAccess::SinceJoin,
                stream_floors: vec![StreamHistoryFloor {
                    stream_ref: target,
                    oldest_position: 8,
                }],
            },
            created_at,
            signature: signature(DetachedSignatureContext::RealmSnapshot),
        };
        (snapshot, CommittedEventFullView { commit, event })
    }

    #[test]
    fn private_sidecar_history_uses_its_own_creation_anchor() {
        let (snapshot, original) = private_sidecar_history();
        snapshot.validate_sidecar_history_create(&original).unwrap();
        assert!(snapshot.require_full_recovery().is_err());
        let mut owner = snapshot.clone();
        owner.history_basis.as_mut().unwrap().account_id =
            original.event.actor_id.as_account_id().unwrap().clone();
        owner.validate_sidecar_history_create(&original).unwrap();

        let mut wrong = snapshot.clone();
        let member = CurrentSelector::MemberState {
            actor_id: original.event.actor_id.clone(),
        };
        let CurrentState::Value { selector, .. } = &mut wrong.current_state_entries[0];
        *selector = member;
        assert!(wrong.validate_purpose().is_err());
        let mut wrong = snapshot.clone();
        let mut member = wrong.current_state_entries[0].clone();
        let CurrentState::Value { selector, .. } = &mut member;
        *selector = CurrentSelector::MemberState {
            actor_id: original.event.actor_id,
        };
        wrong.current_state_entries.push(member);
        assert!(wrong.validate_purpose().is_err());
        let mut wrong = snapshot;
        wrong.history_basis.as_mut().unwrap().account_id.station_id =
            DidCoreId::new("ak:did_core:web:elsewhere.example").unwrap();
        assert!(wrong.validate_purpose().is_err());
    }

    #[test]
    fn private_sidecar_history_matches_the_full_create_before_admitting_the_definition() {
        let (snapshot, original) = private_sidecar_history();
        for (key, replacement) in [
            (
                "source_realm_id",
                json!(RealmId::from_event_id(&event_id(81))),
            ),
            ("created_at", json!("2026-01-01T00:00:00.000Z")),
            (
                "controller_account_id",
                json!(snapshot.history_basis.as_ref().unwrap().account_id),
            ),
        ] {
            let mut altered = snapshot.clone();
            let CurrentState::Value { value, .. } = &mut altered.current_state_entries[0];
            value[key] = replacement;
            assert!(
                altered.validate_sidecar_history_create(&original).is_err(),
                "{key}"
            );
        }
        let mut wrong = original.clone();
        wrong.event.producer_proof = None;
        assert!(snapshot.validate_sidecar_history_create(&wrong).is_err());
        let mut wrong = original.clone();
        wrong.commit.stream_position += 1;
        assert!(snapshot.validate_sidecar_history_create(&wrong).is_err());
        let mut wrong = original;
        wrong.event.kind = EventKind::MessageCreate;
        assert!(snapshot.validate_sidecar_history_create(&wrong).is_err());
    }
}

#[test]
fn project_resume_binds_current_solo_revision_and_genesis() {
    let owner: AccountId = serde_json::from_value(account_id()).unwrap();
    let solo = SidecarParticipantAuthorityPreimage {
        domain: SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN.into(),
        realm_id: realm_id(),
        source_realm_id: RealmId::from_event_id(&event_id(2)),
        controller_account_id: owner,
        controller_join_event_ref: None,
        desired_agents: None,
        mode: SidecarAudienceMode::Solo,
        solo_intent_event_ref: Some(event_id(3)),
    };
    let project = SidecarParticipantAuthorityPreimage {
        mode: SidecarAudienceMode::Project,
        solo_intent_event_ref: None,
        controller_join_event_ref: Some(event_id(4)),
        desired_agents: Some(vec![]),
        ..solo.clone()
    };
    let state = SidecarAudienceState {
        realm_id: realm_id(),
        participant_authority_digest: solo.digest().unwrap(),
        audience_revision: 7,
        encryption_mode: SidecarEncryptionMode::MlsRequired,
        confirmation_pending: false,
    };
    let mls = SidecarMlsContext {
        participant_authority_digest: state.participant_authority_digest.clone(),
        mls_group_id: arkret_wire::ScopeRef::Realm {
            realm_id: realm_id(),
        }
        .canonical_mls_group_id()
        .unwrap(),
        epoch: 4,
        genesis_event_ref: event_id(5),
        current_controller_device_ready: false,
    };
    let mut candidate = SidecarProjectResumeView {
        expected_audience_revision: 7,
        solo_intent_event_ref: event_id(3),
        participant_authority: project,
        encryption_mode: SidecarEncryptionMode::MlsRequired,
        genesis_event_ref: event_id(5),
    };
    candidate.validate_against(&state, &solo, &mls).unwrap();
    let raw_state = serde_json::to_value(&state).unwrap();
    assert_eq!(raw_state.as_object().unwrap().len(), 5);
    for field in ["governance_station_id", "issued_at", "signature"] {
        let mut stale = raw_state.clone();
        stale[field] = json!("forbidden");
        assert!(serde_json::from_value::<SidecarAudienceState>(stale).is_err());
    }
    let mut raw = serde_json::to_value(&candidate).unwrap();
    assert_eq!(raw["expected_audience_revision"], "7");
    raw["expected_audience_revision"] = json!(7);
    assert!(serde_json::from_value::<SidecarProjectResumeView>(raw).is_err());
    candidate.expected_audience_revision = 6;
    assert!(candidate.validate_against(&state, &solo, &mls).is_err());
    candidate.expected_audience_revision = 7;
    candidate.genesis_event_ref = event_id(6);
    assert!(candidate.validate_against(&state, &solo, &mls).is_err());
}

#[test]
fn private_message_intent_projects_exchange_ref_and_pairs_plaintext_evidence() {
    use crate::events_payloads::message::MessageTrackName;
    use crate::message_authoring::{MessageAuthoringContent, MessageAuthoringIntent};
    use crate::objects::strand::SidecarExchangeRef;

    let mut intent = MessageAuthoringIntent {
        participant_authority_digest: None,
        audience_revision: None,
        sidecar_exchange_ref: Some(SidecarExchangeRef {
            request_event_id: event_id(4),
        }),
        sidecar_exchange_binding: None,
        strand_id: strand_id(),
        track_name: MessageTrackName::Discussion,
        content: MessageAuthoringContent::Plaintext {
            content: crate::events_payloads::ContentBlock::text("private"),
            metadata: None,
        },
        blob_refs: vec![],
        reply_to_id: None,
    };
    let mut payload = intent.payload();
    let wire = payload.to_value().unwrap();
    assert!(wire.get("sidecar_exchange_ref").is_none());
    assert_eq!(
        wire["metadata"]["sidecar_exchange_ref"],
        json!({"request_event_id":event_id(4)})
    );
    intent.audience_revision = Some(u64::MAX);
    assert!(serde_json::to_value(&intent).is_err());
    assert!(intent.payload().to_value().is_err());
    intent.participant_authority_digest =
        Some(Hash::new(arkret_canonical::sha256_digest(b"audience")).unwrap());
    let mut encoded = serde_json::to_value(&intent).unwrap();
    assert_eq!(encoded["audience_revision"], u64::MAX.to_string());
    payload = serde_json::from_value::<MessageAuthoringIntent>(encoded.clone())
        .unwrap()
        .payload();
    encoded["participant_authority_digest"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<MessageAuthoringIntent>(encoded).is_err());
    assert_eq!(
        payload.to_value().unwrap()["audience_revision"],
        u64::MAX.to_string()
    );
    payload.reply_to_id = Some(event_id(5).to_string());
    assert!(payload.to_value().is_err());
}
