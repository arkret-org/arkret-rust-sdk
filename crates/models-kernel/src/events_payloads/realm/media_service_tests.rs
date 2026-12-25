use super::*;

fn focus_json() -> Value {
    serde_json::json!({
        "focus_handle": "focus-eu-1",
        "focus_kind": "livekit",
        "region": "eu-west",
        "token_endpoint": "https://media.example/token",
        "connect_url": "wss://media.example/rtc",
        "capabilities": ["simulcast", "svc"],
        "health_url": "https://media.example/health",
        "cascade_group": "eu"
    })
}

#[test]
fn media_service_focus_round_trips_every_property() {
    let json = focus_json();
    let focus: MediaServiceFocus = serde_json::from_value(json.clone()).unwrap();
    focus.validate().unwrap();
    assert_eq!(focus.focus_kind, MediaBackendKind::Livekit);
    assert_eq!(serde_json::to_value(&focus).unwrap(), json);
}

#[test]
fn media_service_focus_omits_absent_optional_members() {
    let focus: MediaServiceFocus = serde_json::from_value(serde_json::json!({
        "focus_handle": "focus-1",
        "focus_kind": "arkret_native",
        "token_endpoint": "https://media.example/token",
        "connect_url": "https://media.example/rtc"
    }))
    .unwrap();
    focus.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&focus).unwrap(),
        serde_json::json!({
            "focus_handle": "focus-1",
            "focus_kind": "arkret_native",
            "token_endpoint": "https://media.example/token",
            "connect_url": "https://media.example/rtc"
        })
    );
}

#[test]
fn media_service_focus_rejects_unknown_member() {
    let mut json = focus_json();
    json["sfu_endpoint"] = serde_json::json!("https://media.example/sfu");
    serde_json::from_value::<MediaServiceFocus>(json).unwrap_err();
}

#[test]
fn media_service_focus_rejects_missing_required_member() {
    for required in [
        "focus_handle",
        "focus_kind",
        "token_endpoint",
        "connect_url",
    ] {
        let mut json = focus_json();
        json.as_object_mut().unwrap().remove(required);
        serde_json::from_value::<MediaServiceFocus>(json)
            .expect_err("required member omission must be rejected");
    }
}

#[test]
fn media_service_focus_kind_registry_is_closed() {
    for known in [
        "livekit",
        "mediasoup",
        "janus",
        "arkret_native",
        "moq_relay",
    ] {
        let mut json = focus_json();
        json["focus_kind"] = serde_json::json!(known);
        serde_json::from_value::<MediaServiceFocus>(json).unwrap();
    }
    let mut json = focus_json();
    json["focus_kind"] = serde_json::json!("whip");
    serde_json::from_value::<MediaServiceFocus>(json)
        .expect_err("unknown focus_kind must fail closed");
}

#[test]
fn media_service_focus_validate_rejects_bad_profiles() {
    let mut json = focus_json();
    json["focus_handle"] = serde_json::json!("ak:focus");
    assert!(serde_json::from_value::<MediaServiceFocus>(json).is_err());

    let mut json = focus_json();
    json["token_endpoint"] = serde_json::json!("http://media.example/token");
    serde_json::from_value::<MediaServiceFocus>(json)
        .unwrap()
        .validate()
        .unwrap_err();

    let mut json = focus_json();
    json["connect_url"] = serde_json::json!("ws://media.example/rtc");
    serde_json::from_value::<MediaServiceFocus>(json)
        .unwrap()
        .validate()
        .unwrap_err();
}

#[test]
fn realm_media_service_payload_round_trips_and_requires_foci() {
    let json = serde_json::json!({
        "value": {
            "service_id": "ak:did_core:web:media.example",
            "modes": ["sfu"],
            "ice_configuration_url": "https://media.example/ice",
            "foci": [focus_json()],
            "default_call_mode": "sfu",
            "allowed_call_modes": ["p2p", "sfu"],
            "recording_supported": false
        }
    });
    let payload: RealmMediaServiceValue = serde_json::from_value(json["value"].clone()).unwrap();
    payload.validate().unwrap();
    assert_eq!(serde_json::to_value(&payload).unwrap(), json["value"]);

    let mut empty = json;
    empty["value"]["foci"] = serde_json::json!([]);
    let payload: RealmMediaServiceValue = serde_json::from_value(empty["value"].clone()).unwrap();
    let message = payload.validate().unwrap_err().to_string();
    assert!(message.contains(ReasonCode::MEDIA_SERVICE_FOCI_REQUIRED));
}
