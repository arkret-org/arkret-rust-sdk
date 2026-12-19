use arkret_canonical::Timestamp;
use arkret_wire::{DeviceId, EndpointAuthPins};
use serde_json::json;

#[test]
fn revocation_pins_persist_the_earliest_canonical_cut() {
    let device: DeviceId = "ak:device:01904100-0000-7000-8000-000000002301"
        .parse()
        .unwrap();
    let before: Timestamp = "2026-12-19T23:59:59.999Z".parse().unwrap();
    let cut: Timestamp = "2026-12-20T00:00:00.000Z".parse().unwrap();
    let later: Timestamp = "2026-12-20T00:00:00.001Z".parse().unwrap();
    let mut pins = EndpointAuthPins::default();
    for at in [later, cut, later] {
        pins.record_device_revocation(device.clone(), at);
    }
    let mut state = serde_json::to_value(&pins).unwrap();
    assert_eq!(
        state["revoked_devices"][device.as_str()],
        "2026-12-20T00:00:00.000Z"
    );
    let restored: EndpointAuthPins = serde_json::from_value(state.clone()).unwrap();
    assert!(!restored.is_revoked_at(&device, before));
    assert!(restored.is_revoked_at(&device, cut));
    for invalid in [
        json!(null),
        json!("2026-12-20T00:00:00Z"),
        json!("2026-12-20T00:00:00.000+00:00"),
        json!("2026-12-20T00:00:00.0001Z"),
    ] {
        state["revoked_devices"][device.as_str()] = invalid;
        assert!(serde_json::from_value::<EndpointAuthPins>(state.clone()).is_err());
    }
}
