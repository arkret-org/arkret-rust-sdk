//! The in-tree policy model follows the registered discriminator and signed Event.

use arkret_models_collaboration::events_payloads::preview::PreviewPolicyPayloadValue;
use arkret_schema_conformance::{
    default_spec_artifacts_dir, schema_registry_from_spec_artifacts, spec_json_artifact,
};
use serde_json::json;

#[test]
fn preview_policy_round_trips_the_official_signed_event_without_rewriting_it() {
    let fixture = spec_json_artifact("fixtures/event-acceptance-fixture.json").unwrap();
    let case = fixture["event_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "realm_settings_update")
        .unwrap();
    let original = &case["input"];
    let policy: PreviewPolicyPayloadValue =
        serde_json::from_value(original["payload"]["settings"]["preview_policy"].clone()).unwrap();
    assert_eq!(policy.preview_kind, "directory_card");
    let mut round_trip = original.clone();
    round_trip["payload"]["settings"]["preview_policy"] = serde_json::to_value(&policy).unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&round_trip).unwrap(),
        arkret_canonical::canonical_json_bytes(original).unwrap(),
    );
    let event: arkret_wire::Event = serde_json::from_value(round_trip).unwrap();
    event
        .verify_event_id_matches_content_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    assert_eq!(
        event.event_id.as_str(),
        case["expected_event_id"].as_str().unwrap()
    );
}

#[test]
fn realm_preview_policy_uses_one_closed_discriminator_in_every_branch() {
    let artifacts = default_spec_artifacts_dir().unwrap();
    let mut registry = schema_registry_from_spec_artifacts(&artifacts).unwrap();
    let schema = spec_json_artifact("schemas/event-payload.schema.json").unwrap();
    registry
        .register_reference_document(schema.clone())
        .unwrap();
    let label = "test:realm-preview-policy";
    registry
        .register_fragment(
            label,
            schema,
            "#/$defs/realm_settings/properties/preview_policy",
        )
        .unwrap();

    for kind in [
        "none",
        "directory_card",
        "stripped_state",
        "history_stub",
        "history_snippet",
    ] {
        let mut wire = json!({"preview_kind": kind, "audiences": ["invited"], "fields": ["title"]});
        if matches!(kind, "history_stub" | "history_snippet") {
            wire["history"] = json!({"range": "event_stubs", "content": "redacted"});
        }
        registry.validate_value(label, &wire).unwrap();
        let typed: PreviewPolicyPayloadValue = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(typed.preview_kind, kind);
        assert_eq!(serde_json::to_value(typed).unwrap(), wire);

        let mut both = wire.clone();
        both["mode"] = json!(kind);
        let mut old_only = both.clone();
        old_only.as_object_mut().unwrap().remove("preview_kind");
        let mut missing = wire;
        missing.as_object_mut().unwrap().remove("preview_kind");
        for invalid in [both, old_only, missing] {
            assert!(
                registry.validate_value(label, &invalid).is_err(),
                "{invalid}"
            );
            assert!(serde_json::from_value::<PreviewPolicyPayloadValue>(invalid).is_err());
        }
    }
}
