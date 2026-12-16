use arkret_models_collaboration::governance::membership_invite::InviteAcceptPayload;
use arkret_models_collaboration::governance::realm_invite_link::RealmInviteLinkAcceptPayload;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

fn check_payload<T: DeserializeOwned + Serialize>(mut payload: Value) {
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("subject_account_id");
    }
    if let Some(link_proof) = payload.get_mut("link_proof").and_then(Value::as_object_mut) {
        link_proof.remove("transcript_digest");
    }
    if let Some(proofs) = payload.get_mut("gate_proofs").and_then(Value::as_array_mut) {
        for proof in proofs {
            if let Some(obj) = proof.as_object_mut() {
                obj.remove("transcript_digest");
            }
        }
    }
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
