// `DidCoreId` only builds fixtures, so it belongs to the test module rather
// than to the module's own imports.
use arkret_wire::{DidCoreId, OrdinaryNotificationKind};
use serde_json::json;

use super::*;

/// Identity KAT from `id-kind-registry.json`: this recipient, Realm, source
/// Event and `message` kind derive exactly the projection id below.
const KAT_REALM: &str = "ak:realm:AdF_8ICakbYdEH0Cnl-w5o1WFlnh5rXGWqY_-_G6yM7N";
const KAT_EVENT: &str = "ak:event:AT33EWBTXdTx5CjY-ogbIIF2T4vh-v7jCMCQ80Fss2Rq";
const KAT_PROJECTION: &str =
    "ak:notification_projection:ARb9hm0FB-v02RhQsGoivvsiaqDpxXbN1LK_Z7FZ1Kya";

fn kat_recipient() -> AccountId {
    AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:ps.example").unwrap(),
    )
}

fn ordinary_delta(action: &str, data: Value) -> Value {
    json!({"id": KAT_PROJECTION, "action": action, "data": data})
}

fn ordinary_content() -> Value {
    json!({
        "scope_ref":{"kind":"realm","realm_id":KAT_REALM},
        "source_event_id": KAT_EVENT,
        "notification_kind": "message",
        "priority": "normal",
        "created_at": "2026-09-10T10:00:00.000Z"
    })
}

#[test]
fn notification_delta_accepts_upsert_and_rejects_retired_actions() {
    let delta: NotificationDelta =
        serde_json::from_value(ordinary_delta("upsert", ordinary_content())).unwrap();
    assert_eq!(delta.action, NotificationDeltaAction::Upsert);
    assert!(
        serde_json::from_value::<NotificationDelta>(ordinary_delta("add", ordinary_content()))
            .is_err()
    );
    assert!(
        serde_json::from_value::<NotificationDelta>(ordinary_delta("update", ordinary_content()))
            .is_err()
    );
}

#[test]
fn notification_delta_rejects_unknown_members() {
    let mut value = ordinary_delta("upsert", ordinary_content());
    value["unknown_action"] = json!("add");
    assert!(serde_json::from_value::<NotificationDelta>(value).is_err());

    let mut retired_notification_kind = ordinary_delta("upsert", ordinary_content());
    retired_notification_kind["notification_kind"] = json!("agent");
    assert!(serde_json::from_value::<NotificationDelta>(retired_notification_kind).is_err());

    let mut retired_data_kind = ordinary_delta("upsert", ordinary_content());
    retired_data_kind["data"]["kind"] = json!("agent_runtime_approval");
    assert!(serde_json::from_value::<NotificationDelta>(retired_data_kind).is_err());
}

#[test]
fn ordinary_current_row_round_trips_and_binds_its_recipient() {
    let delta: NotificationDelta =
        serde_json::from_value(ordinary_delta("upsert", ordinary_content())).unwrap();
    let content = delta.ordinary_projection().expect("ordinary branch");
    assert_eq!(content.notification_kind, OrdinaryNotificationKind::Message);
    delta.verify_recipient_binding(&kat_recipient()).unwrap();

    let other_station = AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:other.example").unwrap(),
    );
    assert!(delta.verify_recipient_binding(&other_station).is_err());
    assert_eq!(
        serde_json::to_value(&delta).unwrap(),
        ordinary_delta("upsert", ordinary_content())
    );
}

#[test]
fn ordinary_row_refuses_inbox_state_and_identity_members() {
    for forbidden in ["id", "schema", "actor_id", "state"] {
        let mut content = ordinary_content();
        content[forbidden] = json!("unread");
        assert!(
            serde_json::from_value::<NotificationDelta>(ordinary_delta("upsert", content)).is_err(),
            "{forbidden}"
        );
    }
    let mut agent_kind = ordinary_content();
    agent_kind["notification_kind"] = json!("agent");
    assert!(
        serde_json::from_value::<NotificationDelta>(ordinary_delta("upsert", agent_kind)).is_err()
    );
    let mut invite_kind = ordinary_content();
    invite_kind["notification_kind"] = json!("invite");
    assert!(
        serde_json::from_value::<NotificationDelta>(ordinary_delta("upsert", invite_kind)).is_err()
    );
}

#[test]
fn removal_vocabularies_do_not_cross_branches() {
    let delta: NotificationDelta =
        serde_json::from_value(ordinary_delta("remove", json!({"reason_code": "expired"})))
            .unwrap();
    assert_eq!(
        delta.ordinary_removal_reason(),
        Some(OrdinaryNotificationRemovalReason::Expired)
    );

    // `approved` is an Agent-only reason and `access_revoked` an ordinary
    // one; the shared `expired` / `superseded` values are exactly why the
    // branch cannot be chosen by trying both data shapes.
    assert!(
        serde_json::from_value::<NotificationDelta>(ordinary_delta(
            "remove",
            json!({"reason_code": "approved"})
        ))
        .is_err()
    );

    // An ordinary remove carries no optional data: the reason is required.
    let mut bare = ordinary_delta("remove", json!({}));
    bare.as_object_mut().unwrap().remove("data");
    assert!(serde_json::from_value::<NotificationDelta>(bare).is_err());
}
