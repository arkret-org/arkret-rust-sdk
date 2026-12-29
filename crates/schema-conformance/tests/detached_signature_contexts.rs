use std::collections::BTreeSet;

use arkret_schema_conformance::spec_json_artifact;
use arkret_wire::DetachedSignatureContext;

#[test]
fn detached_signature_labels_match_the_current_registry() {
    let registry = spec_json_artifact("registry/proof-context-registry.json").unwrap();
    let mut expected = BTreeSet::new();
    for row in registry["domain_separations"].as_array().unwrap() {
        if row["transcript_schema_refs"]
            .as_array()
            .is_some_and(|refs| {
                refs.iter().any(|target| {
                    target
                        .as_str()
                        .unwrap()
                        .starts_with("schemas/detached-object-signature.schema.json#/$defs/")
                })
            })
        {
            assert_eq!(row["primitive"], "detached_signature");
            assert!(expected.insert(row["domain"].as_str().unwrap()));
        }
    }
    assert!(!expected.is_empty());
    for context in DetachedSignatureContext::ALL {
        let label = context.as_wire_str();
        assert!(
            expected.remove(label),
            "duplicate or unknown context {label}"
        );
        assert_eq!(serde_json::to_value(context).unwrap(), label);
        assert_eq!(
            serde_json::from_value::<DetachedSignatureContext>(label.into()).unwrap(),
            context
        );
    }
    assert!(expected.is_empty(), "missing contexts {expected:?}");
}
