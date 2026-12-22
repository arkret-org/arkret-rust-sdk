//! Differential oracle for the fixed production meta-schema checks.
use arkret_schema::validate_schema_definition_payload;
use arkret_schema_conformance::spec_json_artifact;
use serde_json::{Value, json};

#[test]
fn definition_matches_wrapper_and_independent_meta_schema() {
    let event = spec_json_artifact("schemas/event-payload.schema.json").unwrap();
    let wrapper =
        jsonschema::draft202012::new(&event["$defs"]["schema_define_state_payload"]).unwrap();
    let compare = |payload: &Value| {
        let expected = wrapper.is_valid(payload)
            && jsonschema::draft202012::meta::validate(&payload["value"]).is_ok();
        let actual = validate_schema_definition_payload(payload);
        assert_eq!(actual.is_ok(), expected, "{payload}: {actual:?}");
        if let Err(error) = actual {
            assert!(error.to_string().contains("schema_violation"));
        }
        expected
    };

    let fixture = spec_json_artifact("fixtures/schema-definition-validator-kat.json").unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        assert_eq!(
            compare(&case["payload"]),
            case["expected_valid"].as_bool().unwrap()
        );
    }
    let valid = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["expected_valid"] == true)
        .expect("missing positive definition vector");
    let mut payload = valid["payload"].clone();
    for id in [
        "ak.schema..v1",
        "ak.schema.UPPER.v1",
        "ak.schema.foo.v",
        "ak.schema.x_0.y.v10",
        "",
    ] {
        payload["value"]["$id"] = json!(id);
        compare(&payload);
    }

    for malformed in [
        json!(null),
        json!(true),
        json!({"value":false}),
        json!({"value":[]}),
    ] {
        assert!(!compare(&malformed));
    }

    let keywords = "
        $id $schema $ref $dynamicRef $vocabulary $comment $anchor $dynamicAnchor
        $recursiveAnchor $recursiveRef $defs definitions dependencies dependentSchemas
        prefixItems items contains additionalProperties properties patternProperties
        propertyNames if then else allOf anyOf oneOf not unevaluatedItems unevaluatedProperties
        type enum const multipleOf maximum minimum exclusiveMaximum exclusiveMinimum
        minLength maxLength pattern minItems maxItems uniqueItems minContains maxContains
        minProperties maxProperties required dependentRequired title description default
        deprecated readOnly writeOnly examples format contentEncoding contentMediaType
        contentSchema x-extension";
    let samples = json!([null, true, false, -1, 0, 1, 1.5, 2.0, "", "string", "#fragment",
        "_a.b-1","1bad", "[", [], [true], ["null", "string"], ["null", "null"],
        [{}], [{"type":0}], {}, {"a":true}, {"a":[]}, {"a":["x","x"]}, {"a":{"type":0}},
        {"not":{"type":0}}, {"type":"string"}]);
    let mut payload = valid["payload"].clone();
    for keyword in keywords.split_ascii_whitespace() {
        for sample in samples.as_array().unwrap() {
            payload["value"]["$defs"] = json!({"inner": { (keyword): sample }});
            compare(&payload);
        }
    }
}
