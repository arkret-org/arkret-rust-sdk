use arkret_models_collaboration::governance::membership_invite::InviteAcceptPayload;
use arkret_models_collaboration::governance::realm_invite_link::RealmInviteLinkAcceptPayload;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

fn check_payload<T: DeserializeOwned + Serialize>(mut payload: Value) {
    let roundtrip = |payload: &Value| {
        let typed: T = serde_json::from_value(payload.clone()).unwrap();
        assert_eq!(serde_json::to_value(typed).unwrap(), *payload);
    };
    roundtrip(&payload);
    payload.as_object_mut().unwrap().remove("gate_proofs");
    roundtrip(&payload);
    payload["gate_proofs"] = serde_json::json!([]);
    roundtrip(&payload);
    payload["gate_proofs"] = Value::Null;
    assert!(serde_json::from_value::<T>(payload).is_err());
}

#[test]
fn preserves_signed_gate_proofs_for_both_invitation_forms() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/realm-invite-link-proof-kat-fixture.json",
    )
    .unwrap();
    let case = &fixture["restricted_link_acceptance"];
    check_payload::<RealmInviteLinkAcceptPayload>(case["event"]["payload"].clone());
    check_payload::<InviteAcceptPayload>(case["directed_event"]["payload"].clone());
}
