mod support;

use arkret_wire::events::kinds::{EventWireScope, event_wire_scope};
use arkret_wire::generated::{
    DurableEffectKind, DurableEventTarget, SERVICE_OPERATION_DESCRIPTORS,
};

#[test]
fn every_write_operation_has_a_closed_durable_effect_descriptor() {
    let registry = support::artifact("registry/contract-registry.json");
    let operations = registry["operation_registry"]["operations"]
        .as_array()
        .unwrap();
    let writes = SERVICE_OPERATION_DESCRIPTORS
        .iter()
        .filter(|row| row.idempotency_mechanism.is_some() || row.retry_safe.is_some())
        .collect::<Vec<_>>();
    assert!(!writes.is_empty());

    for operation in writes {
        let effect = operation
            .durable_effect
            .unwrap_or_else(|| panic!("{} omits durable_effect", operation.id));
        let row = operations
            .iter()
            .find(|row| row["operation_id"] == operation.id.as_str())
            .unwrap();
        let contract = &row["durable_effect"];
        assert_eq!(
            effect.kind == DurableEffectKind::Branched,
            contract["kind"] == "branched"
        );
        match (effect.kind, effect.target) {
            (DurableEffectKind::EventLog, Some(DurableEventTarget::Static(kinds))) => {
                assert!(!kinds.is_empty());
                for kind in kinds {
                    assert_eq!(
                        event_wire_scope(kind),
                        EventWireScope::DurableEvent,
                        "{} references non-durable Event {kind}",
                        operation.id
                    );
                }
            }
            (DurableEffectKind::EventLog, Some(DurableEventTarget::Dynamic(source))) => {
                assert!(!source.is_empty());
            }
            (DurableEffectKind::EventLog, Some(DurableEventTarget::DynamicMany(sources))) => {
                assert!(!sources.is_empty());
                assert!(sources.iter().all(|source| !source.is_empty()));
            }
            (DurableEffectKind::ActorPrivateEvent, Some(DurableEventTarget::Static([kind]))) => {
                assert_eq!(event_wire_scope(kind), EventWireScope::ActorPrivateEvent);
            }
            (DurableEffectKind::Branched, None) => {
                assert!(contract.pointer("/discriminator/request_path").is_some());
                assert!(
                    contract
                        .get("effect_branches")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|branches| branches.len() >= 2)
                );
            }
            (DurableEffectKind::None, None) => {
                assert!(effect.rationale.is_some_and(|value| !value.is_empty()));
                assert_eq!(effect.rationale, contract["rationale"].as_str());
            }
            other => panic!("{} has malformed durable_effect {other:?}", operation.id),
        }
    }
}
