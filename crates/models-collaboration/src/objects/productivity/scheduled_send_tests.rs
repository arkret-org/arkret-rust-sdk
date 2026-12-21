use super::*;

fn pending() -> Value {
    json!({
        "kind": "scheduled_send",
        "scheduled_send_id": "ak:scheduled_send:01904100-0000-7000-8000-000000000003",
        "send_at": "2026-08-19T08:30:00.000Z",
        "message_payload": {
            "strand_id": "ak:strand:AcsXlJSItqSzy43Swu0nFz2ijj4Yaf0RgjmoTeivRt8M",
            "track_name": "discussion",
            "content": {"kind":"ak.content.text","body":"scheduled hello"}
        },
        "executor_device_id": "ak:device:01904100-0000-7000-8000-000000000001",
        "dispatch_state": "pending",
        "updated_hlc": "01970e589d21-0000-a13f9c2e"
    })
}

fn candidate() -> EventId {
    "ak:event:AXN4ilSmyPDJmzCntSWXY9rV3CsVy5DHUQtFP3pU_-al"
        .parse()
        .unwrap()
}

fn reject(value: Value) {
    assert!(serde_json::from_value::<PersonalProductivityValue>(value).is_err());
}

#[test]
fn pending_and_dispatching_bind_one_executor_and_one_content_token() {
    let input = pending();
    let parsed: PersonalProductivityValue = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), input);
    let PersonalProductivityValue::ScheduledSend(plan) = parsed else {
        panic!()
    };
    let other = "ak:device:01904100-0000-7000-8000-000000000002"
        .parse()
        .unwrap();
    let clock = Hlc::new("01970e589d21-0001-a13f9c2e".to_owned()).unwrap();
    assert!(
        plan.dispatch_proposal(&other, candidate(), clock.clone())
            .is_err()
    );
    let mut sending = plan
        .dispatch_proposal(&plan.executor_device_id, candidate(), clock.clone())
        .unwrap();
    assert!(sending.matches_dispatch(
        &plan.scheduled_send_id,
        &plan.executor_device_id,
        &candidate()
    ));
    assert!(!sending.matches_dispatch(&plan.scheduled_send_id, &other, &candidate()));
    assert!(
        sending
            .dispatch_proposal(&plan.executor_device_id, candidate(), clock)
            .is_err()
    );
    let encoded = serde_json::to_value(PersonalProductivityValue::ScheduledSend(Box::new(
        sending.clone(),
    )))
    .unwrap();
    assert_eq!(
        encoded["candidate_message_id"],
        json!(arkret_wire::MessageId::from_event_id(&candidate()))
    );
    serde_json::from_value::<PersonalProductivityValue>(encoded.clone()).unwrap();
    for field in ["candidate_message_id", "candidate_event_id"] {
        let mut bad = encoded.clone();
        bad.as_object_mut().unwrap().remove(field);
        reject(bad);
        let mut bad = input.clone();
        bad[field] = Value::Null;
        reject(bad);
        let mut bad = input.clone();
        bad[field] = encoded[field].clone();
        reject(bad);
    }
    let mut wrong = encoded;
    wrong["candidate_message_id"] =
        json!("ak:message:AcsXlJSItqSzy43Swu0nFz2ijj4Yaf0RgjmoTeivRt8M");
    reject(wrong);
    sending.candidate_message_id = None;
    assert!(serde_json::to_value(sending).is_err());
}

#[test]
fn plan_cannot_omit_dispatch_authority_or_embed_future_identity() {
    for field in ["executor_device_id", "dispatch_state"] {
        let mut bad = pending();
        bad.as_object_mut().unwrap().remove(field);
        reject(bad);
    }
    for state in ["dispatching", "sent"] {
        let mut bad = pending();
        bad["dispatch_state"] = json!(state);
        reject(bad);
    }
    let mut bad = pending();
    bad["message_payload"]["event_id"] = json!(candidate());
    reject(bad);
}
