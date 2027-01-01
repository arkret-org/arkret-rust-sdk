use arkret_schema_conformance::{
    ProtocolSchemaRegistry, SchemaError, SchemaValidationReason,
    schema_registry_from_spec_artifacts,
};
use serde_json::{Value, json};

const STRING_PROFILE_FIXTURE: &str = "fixtures/string-profile-fixture.json";
const STRING_PROFILE_SCHEMA: &str = "schemas/string-profiles.schema.json";

fn artifacts_dir() -> std::path::PathBuf {
    let dir = std::env::var_os("ARKRET_SPEC_ARTIFACTS")
        .filter(|dir| !dir.is_empty())
        .expect("set ARKRET_SPEC_ARTIFACTS to the current spec/v1/artifacts");
    std::path::PathBuf::from(dir)
}

fn spec_artifact(relative_path: &str) -> Value {
    let path = artifacts_dir().join(relative_path);
    let raw = std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_slice(&raw).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
fn runtime_enforces_draft_2020_12_keywords_and_standard_formats() {
    let cases = [
        (
            "prefix-items",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "array",
                "prefixItems": [{"const": "v1"}, {"type": "integer"}],
                "items": false
            }),
            json!(["v1", 1]),
            json!(["v2", 1]),
        ),
        (
            "dependent-required",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "dependentRequired": {"credit_card": ["billing_address"]}
            }),
            json!({"credit_card": 1, "billing_address": "somewhere"}),
            json!({"credit_card": 1}),
        ),
        (
            "unevaluated-properties",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "allOf": [
                    {"properties": {"left": {"type": "string"}}},
                    {"properties": {"right": {"type": "integer"}}}
                ],
                "unevaluatedProperties": false
            }),
            json!({"left": "ok", "right": 1}),
            json!({"left": "ok", "right": 1, "extra": true}),
        ),
        (
            "one-of-exactly-one",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "oneOf": [{"type": "integer"}, {"type": "number"}]
            }),
            json!(1.5),
            json!(1),
        ),
        (
            "uri-format",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "string",
                "format": "uri"
            }),
            json!("https://arkret.org/v1"),
            json!("not a uri"),
        ),
    ];

    for (schema_id, schema, valid, invalid) in cases {
        let mut registry = ProtocolSchemaRegistry::new();
        registry.register(schema_id, schema);
        registry.validate_value(schema_id, &valid).unwrap();
        assert!(
            registry.validate_value(schema_id, &invalid).is_err(),
            "{schema_id} must reject {invalid}"
        );
    }
}

/// The eight Arkret string formats are driven by the normative spec fixture.
///
/// `string-profile-fixture.json` is the single positive/negative vector set
/// shared with the spec lint, so this test never restates values locally. Each
/// `profile_validator` negative is additionally replayed against the same
/// definition with `format` stripped: it must pass there, which proves the
/// coarse JSON Schema shape alone cannot reject it and the custom format
/// assertion carries the normative semantics.
#[test]
#[ignore = "requires ARKRET_SPEC_ARTIFACTS (spec-drift job)"]
fn runtime_enforces_arkret_custom_string_formats_from_spec_vectors() {
    let fixture = spec_artifact(STRING_PROFILE_FIXTURE);
    let profiles = spec_artifact(STRING_PROFILE_SCHEMA);
    let common_ids = spec_artifact("schemas/common-ids.schema.json");
    let vectors = fixture["vectors"]
        .as_array()
        .expect("fixture must declare vectors");
    assert_eq!(
        vectors.len(),
        profiles["$defs"]
            .as_object()
            .expect("string profiles schema must declare $defs")
            .values()
            .filter(|node| node.get("format").is_some())
            .count(),
        "every declared custom format needs a vector"
    );

    assert!(!vectors.is_empty());
    let mut formats = std::collections::BTreeSet::new();
    for vector in vectors {
        let format = vector["format"].as_str().expect("vector needs a format");
        assert!(formats.insert(format), "duplicate format {format}");
        let pointer = vector["schema_ref"]
            .as_str()
            .and_then(|schema_ref| schema_ref.split_once('#'))
            .map(|(_, fragment)| format!("#{fragment}"))
            .expect("vector needs a schema_ref fragment");
        let definition = profiles
            .pointer(pointer.trim_start_matches('#'))
            .unwrap_or_else(|| panic!("{pointer} must exist in the string profiles schema"));

        assert_eq!(definition["format"], format, "wrong format for {pointer}");
        for key in ["accepted", "rejected"] {
            assert!(
                vector[key]
                    .as_array()
                    .is_some_and(|values| !values.is_empty()),
                "{format} needs {key} samples"
            );
        }
        let mut registry = ProtocolSchemaRegistry::new();
        registry.register("common-ids", common_ids.clone());
        registry
            .register_fragment(format, profiles.clone(), &pointer)
            .expect("string profile fragment must register");

        let mut shape_registry = ProtocolSchemaRegistry::new();
        shape_registry.register("common-ids", common_ids.clone());
        let mut profiles_without_format = profiles.clone();
        profiles_without_format
            .pointer_mut(pointer.trim_start_matches('#'))
            .and_then(Value::as_object_mut)
            .expect("string profile definition must be an object")
            .remove("format");
        let shape_only_id = format!("{format}-shape-only");
        shape_registry
            .register_fragment(&shape_only_id, profiles_without_format, &pointer)
            .expect("shape-only profile fragment must register");

        for accepted in vector["accepted"]
            .as_array()
            .expect("vector needs accepted values")
        {
            registry
                .validate_value(format, accepted)
                .unwrap_or_else(|error| panic!("{format} must accept {accepted}: {error}"));
            shape_registry
                .validate_value(&shape_only_id, accepted)
                .unwrap_or_else(|error| panic!("{shape_only_id} must accept {accepted}: {error}"));
        }

        for rejected in vector["rejected"]
            .as_array()
            .expect("vector needs rejected values")
        {
            let value = &rejected["value"];
            assert!(
                registry.validate_value(format, value).is_err(),
                "{format} must reject {value}"
            );
            if rejected["rejected_by"] == "profile_validator" {
                shape_registry
                    .validate_value(&shape_only_id, value)
                    .unwrap_or_else(|error| {
                        panic!(
                            "{format} declares {value} as profile-only, but the coarse shape \
                             already rejects it: {error}"
                        )
                    });
            }
        }
    }
    println!("Verified {} string format vectors", formats.len());
}

#[test]
fn validation_errors_are_structured_and_cache_metrics_are_observable() {
    let mut registry = ProtocolSchemaRegistry::new();
    registry.register(
        "structured-error",
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {"name": {"type": "string", "minLength": 2}},
            "required": ["name"]
        }),
    );

    registry
        .validate_value("structured-error", &json!({"name": "ok"}))
        .unwrap();
    registry
        .validate_value("structured-error", &json!({"name": "yes"}))
        .unwrap();
    let error = registry
        .validate_value("structured-error", &json!({"name": "x"}))
        .unwrap_err();
    let SchemaError::Validation(issue) = error else {
        panic!("expected a structured validation issue");
    };
    assert_eq!(issue.schema_id, "structured-error");
    assert_eq!(issue.instance_pointer, "/name");
    assert_eq!(issue.keyword, "minLength");
    assert_eq!(issue.reason, SchemaValidationReason::InstanceInvalid);
    assert!(issue.schema_pointer.ends_with("/minLength"));
    assert!(!issue.message.contains("\"x\""));

    let stats = registry.validator_stats();
    assert_eq!(stats.cache_misses, 1);
    assert_eq!(stats.cache_hits, 2);
    assert_eq!(stats.compiled_validators, 1);
    assert_eq!(stats.cache_hit_ratio(), Some(2.0 / 3.0));
}

#[test]
fn runtime_resolves_external_refs_and_enforces_ref_siblings() {
    let mut registry = ProtocolSchemaRegistry::new();
    registry.register(
        "base",
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/base.schema.json",
            "type": "string"
        }),
    );
    registry.register(
        "root",
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/root.schema.json",
            "$ref": "base.schema.json",
            "maxLength": 3
        }),
    );

    registry.validate_value("root", &json!("ok")).unwrap();
    assert!(registry.validate_value("root", &json!("four")).is_err());
    assert!(registry.validate_value("root", &json!(4)).is_err());

    registry.register(
        "base",
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.test/base.schema.json",
            "type": "integer"
        }),
    );
    registry.validate_value("root", &json!(4)).unwrap();
    assert!(registry.validate_value("root", &json!("ok")).is_err());
}

#[test]
fn registered_fragments_must_select_a_schema_without_falling_back_to_the_root() {
    let mut registry = ProtocolSchemaRegistry::new();
    let document = json!({
        "$id": "https://example.test/pointer.schema.json",
        "description": "not a schema",
        "$defs": { "bad~2": true, "a/b~": false },
        "allOf": [true]
    });
    registry.register("root", document.clone());
    for fragment in [
        "",
        "#/description",
        "#/allOf/-1",
        "#/allOf/00",
        "#/$defs/bad~2",
        "##/allOf/0",
    ] {
        assert!(
            registry
                .register_fragment("invalid", document.clone(), fragment)
                .is_err()
        );
        assert!(registry.schema("invalid").is_none());
        if !fragment.is_empty() {
            let id = format!("root{fragment}");
            assert!(registry.schema(&id).is_none());
            assert!(registry.validate_value(&id, &json!(1)).is_err());
        }
    }
    registry
        .register_fragment("whole", document.clone(), "#")
        .unwrap();
    assert_eq!(registry.schema("whole"), Some(&document));
    registry
        .register_fragment("escaped", document, "#/$defs/a~1b~0")
        .unwrap();
    assert_eq!(registry.schema("escaped"), Some(&json!(false)));
}

#[test]
fn logical_schema_ids_can_target_registered_document_fragments() {
    let mut registry = ProtocolSchemaRegistry::new();
    registry
        .register_fragment(
            "logical-operation",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "https://example.test/operations.schema.json",
                "$defs": {
                    "operation": {
                        "type": "object",
                        "required": ["kind"],
                        "properties": {"kind": {"const": "create"}},
                        "additionalProperties": false
                    }
                }
            }),
            "#/$defs/operation",
        )
        .unwrap();

    assert_eq!(
        registry
            .schema("logical-operation")
            .and_then(|schema| schema.get("type"))
            .and_then(Value::as_str),
        Some("object")
    );
    registry
        .validate_value("logical-operation", &json!({"kind": "create"}))
        .unwrap();
    assert!(
        registry
            .validate_value("logical-operation", &json!({"kind": "delete"}))
            .is_err()
    );
}

#[test]
#[ignore = "requires ARKRET_SPEC_ARTIFACTS (spec-drift job)"]
fn live_spec_catalog_compiles() {
    let registry = schema_registry_from_spec_artifacts(artifacts_dir()).unwrap();
    let count = registry.schema_ids().count();
    assert!(count > 0, "empty live schema catalog");
    registry.ensure_all_schemas_compile().unwrap();
    println!("Compiled {count} live schemas");
}

#[test]
#[ignore = "requires ARKRET_SPEC_ARTIFACTS (spec-drift job)"]
fn directory_resource_kinds_match_the_current_schema() {
    let mut registry = schema_registry_from_spec_artifacts(artifacts_dir()).unwrap();
    registry
        .register_fragment(
            "resource-kinds",
            spec_artifact("schemas/service-describe.schema.json"),
            "#/properties/resource_kinds",
        )
        .unwrap();
    registry
        .validate_value("resource-kinds", &json!(["realm"]))
        .unwrap();
    for bad in [json!([]), json!(["other"]), json!(["realm", "realm"])] {
        assert!(
            registry.validate_value("resource-kinds", &bad).is_err(),
            "{bad}"
        );
    }
}
