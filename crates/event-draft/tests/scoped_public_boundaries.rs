#![cfg(feature = "extension")]

use arkret_event_draft::{EventContentDraft, EventSpec, TypedEventDraft};
use arkret_models_collaboration::events_payloads::agent::{
    AgentActionApprovePayload, AgentActionRejectPayload, AgentActionRequestPayload,
    AgentKeyAuthorizePayload, AgentKeyRevokePayload,
};
use arkret_models_kernel::events_payloads::realm::RealmOrganizationPayload;
use arkret_wire::{AccountId, ActorId, DidCoreId, EventId, RealmId, ScopeRef, event_spec};
use serde_json::{Value, json};

fn scope() -> ScopeRef {
    ScopeRef::Realm {
        realm_id: RealmId::new("ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir").unwrap(),
    }
}
fn actor() -> ActorId {
    ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ))
}
fn now() -> arkret_canonical::Timestamp {
    arkret_canonical::Timestamp::from_utc_calendar(2026, 11, 12, 0, 0, 0).unwrap()
}
fn event() -> EventId {
    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32])
}
fn scoped<K: EventSpec>(payload: K::Payload, mutate: impl Fn(&mut K::Payload, &str))
where
    K::Payload: Clone,
{
    let literals = vec![
        " ".into(),
        "é".into(),
        "🦀".repeat(256),
        String::new(),
        "ak:handle:invalid".into(),
        "🦀".repeat(257),
    ];
    for literal in literals {
        let mut candidate = payload.clone();
        mutate(&mut candidate, &literal);
        let valid = arkret_wire::validate_bounded_non_typed_identifier(&literal, 256).is_ok();
        let expected = serde_json::to_value(&candidate).unwrap();
        let draft = TypedEventDraft::<K>::new(scope(), actor(), candidate.clone());
        assert_eq!(draft.is_ok(), valid, "{} {literal:?}", K::KIND_STR);
        let replacement = EventContentDraft::<K>::new(scope(), actor(), now())
            .unwrap()
            .intent()
            .clone()
            .with_typed_payload::<K>(candidate);
        assert_eq!(replacement.is_ok(), valid, "{} {literal:?}", K::KIND_STR);
        if valid {
            assert_eq!(
                serde_json::to_value(draft.unwrap().into_intent(now()).unwrap()).unwrap()["payload"],
                expected
            );
        }
    }
}
fn base() -> Value {
    json!({"agent_id":"ak:did_core:web:agent.example","controller_account_id":{"principal_id":"ak:did_core:web:controller.example","station_id":"ak:did_core:web:station.example"},"proposed_action":"ak.message.create","target":{"kind":"service_operation","operation":"ak.gate.account.session_grant.command.issue.v1"},"expires_at":"2026-11-13T00:00:00.000Z"})
}
#[test]
fn agent_action_and_draft_handles_cannot_bypass_serde_via_typed_authoring() {
    let hash = format!("sha256:{}", "a".repeat(64));
    let request_id = "ak:request:01904100-0000-7000-8000-000000000001";
    let mut value = base();
    value["request_id"] = json!(request_id);
    value["request_canonical_digest"] = json!(hash);
    let request: AgentActionRequestPayload = serde_json::from_value(value).unwrap();
    scoped::<event_spec::AgentActionRequest>(request, |p, s| p.draft_handle = Some(s.into()));
    let mut value = base();
    value
        .as_object_mut()
        .unwrap()
        .remove("controller_account_id");
    value["approval_handle"] = json!("valid");
    value["approved_event_id"] = json!(event());
    value["approval_nonce"] = json!("nonce");
    let approve: AgentActionApprovePayload = serde_json::from_value(value).unwrap();
    scoped::<event_spec::AgentActionApprove>(approve, |p, s| p.approval_handle = s.into());

    let reject: AgentActionRejectPayload = serde_json::from_value(json!({
        "rejection_handle":"valid",
        "request_id":request_id,
        "agent_id":"ak:did_core:web:agent.example",
        "rejected_at":"2026-11-12T00:00:00.000Z"
    }))
    .unwrap();
    scoped::<event_spec::AgentActionReject>(reject, |p, s| p.rejection_handle = s.into());
}
#[test]
fn agent_key_selectors_cannot_bypass_serde_via_typed_authoring() {
    let authorize:AgentKeyAuthorizePayload=serde_json::from_value(json!({"agent_id":"ak:did_core:web:agent.example","key_id":"valid","public_key":{"kty":"OKP","verification_method":"did:web:agent.example#key","algorithm":"Ed25519","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"accountable_principal_id":"ak:did_core:web:controller.example","agent_key_scope":{"actions":["ak.message.create"],"resources":[{"kind":"realm","realm_id":scope().realm_id()}]},"audience":["ak:did_core:web:station.example"],"issued_at":"2026-11-12T00:00:00.000Z","expected_control_commit_id":arkret_wire::StreamCommitId::from_digest([42;32])})).unwrap();
    let revoke:AgentKeyRevokePayload=serde_json::from_value(json!({"agent_id":"ak:did_core:web:agent.example","key_id":"valid","revoked_by":"ak:did_core:web:controller.example","revoked_at":"2026-11-12T00:00:00.000Z"})).unwrap();
    for raw in ["runtime-key".to_owned(), "a".repeat(128)] {
        let mut authorize = authorize.clone();
        let mut revoke = revoke.clone();
        authorize.key_id = arkret_wire::AgentKeyId::new(&raw).unwrap();
        authorize.public_key.verification_method =
            arkret_wire::DidUrl::new(format!("did:web:agent.example#{raw}")).unwrap();
        revoke.key_id = authorize.key_id.clone();
        macro_rules! assert_authorable {
            ($kind:ty, $body:expr) => {{
                let expected = serde_json::to_value(&$body).unwrap();
                let draft = TypedEventDraft::<$kind>::new(scope(), actor(), $body.clone()).unwrap();
                assert_eq!(
                    serde_json::to_value(draft.into_intent(now()).unwrap()).unwrap()["payload"],
                    expected
                );
                EventContentDraft::<$kind>::new(scope(), actor(), now())
                    .unwrap()
                    .intent()
                    .clone()
                    .with_typed_payload::<$kind>($body)
                    .unwrap();
            }};
        }
        assert_authorable!(event_spec::AgentKeyAuthorize, authorize);
        assert_authorable!(event_spec::AgentKeyRevoke, revoke);
    }
    for raw in [
        String::new(),
        "ak:key:invalid".into(),
        "did:web:agent.example#key".into(),
        "a".repeat(129),
        "runtime\n".into(),
    ] {
        assert!(arkret_wire::AgentKeyId::new(raw).is_err());
    }
}
#[test]
fn organization_statement_handles_cannot_bypass_serde_via_typed_authoring() {
    let payload:RealmOrganizationPayload=serde_json::from_value(json!({"statement_handle":"valid","organization_id":"ak:did_core:web:org.example","relationship":"owner","status":"active","control_scopes":["official_badge"],"issued_at":"2026-11-12T00:00:00.000Z","authorization":{"issuer_id":"ak:did_core:web:org.example","issuer_role":"organization","verification_method":"did:web:org.example#key","signed_at":"2026-11-12T00:00:00.000Z","proof":"placeholder"}})).unwrap();
    scoped::<event_spec::RealmOrganization>(payload.clone(), |p, s| p.statement_handle = s.into());
    scoped::<event_spec::RealmOrganization>(payload.clone(), |p, s| {
        p.supersedes_statement_handle = Some(s.into())
    });
    scoped::<event_spec::RealmOrganization>(payload, |p, s| {
        p.revokes_statement_handle = Some(s.into())
    });
}

fn both_entrypoints<K: EventSpec>(payload: K::Payload, valid: bool)
where
    K::Payload: Clone,
{
    assert_eq!(
        TypedEventDraft::<K>::new(scope(), actor(), payload.clone()).is_ok(),
        valid
    );
    assert_eq!(
        EventContentDraft::<K>::new(scope(), actor(), now())
            .unwrap()
            .intent()
            .clone()
            .with_typed_payload::<K>(payload)
            .is_ok(),
        valid
    );
}
#[test]
fn media_configuration_and_roster_markers_apply_their_existing_validators() {
    use arkret_models_collaboration::events_payloads::call::{CallRosterDelta, CallStatePayload};
    let call_id = arkret_wire::CallId::from_event_id(&event());
    let payload:CallStatePayload=serde_json::from_value(json!({"call_id":call_id,"roster_delta":{"operation":"join","participant":{"actor_id":actor(),"endpoint":{"kind":"device","device_id":"ak:device:01904100-0000-7000-8000-000000000008"},"focus_handle":"valid","participant_id":"ak:rtc_participant:01904100-0000-7000-8000-000000000009","participant_binding":{"expires_at":"2026-11-13T00:00:00.000Z","issuer_kid":"did:web:media.example#key","signature":"placeholder"},"media":{"audio_enabled":true,"video_enabled":true,"screen_share_enabled":false}}}})).unwrap();
    for literal in [
        " ".to_owned(),
        "é".to_owned(),
        "🦀".repeat(64),
        String::new(),
        "ak:focus:invalid".into(),
        "🦀".repeat(65),
    ] {
        let mut value = payload.clone();
        let Some(CallRosterDelta::Join { participant }) = &mut value.roster_delta else {
            panic!("join")
        };
        participant.focus_handle = Some(literal.clone());
        both_entrypoints::<event_spec::CallState>(
            value,
            arkret_wire::validate_bounded_non_typed_identifier(&literal, 64).is_ok(),
        );
    }
}
#[test]
fn capability_grant_marker_validates_all_constraint_identifiers_before_authoring() {
    use arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload;
    let grant:CapabilityGrantPayload=serde_json::from_value(json!({"grant":{"schema":"ak.schema.capability.v1","realm_id":scope().realm_id(),"issuer_actor_id":actor(),"subject":actor(),"actions":["ak.message.create"],"resources":[{"kind":"realm","realm_id":scope().realm_id()}],"constraints":[{"constraint_kind":"temporal","effect":"allow"}],"issued_at":"2026-11-12T00:00:00.000Z","issuer_authority_refs":[{"kind":"realm_root","realm_id":scope().realm_id(),"authority_event_id":event(),"authority_generation":"0"}]}})).unwrap();
    scoped::<event_spec::CapabilityGrant>(grant.clone(), |p, s| {
        p.grant.constraints.make_present()[0].constraint_key = Some(s.into())
    });
    scoped::<event_spec::CapabilityGrant>(grant, |p, s| {
        p.grant.constraints.make_present()[0].allowed_session_chain_handles = vec![s.into()]
    });
}
