#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = arkret_canonical::parse_json_rejecting_duplicate_keys(data) else {
        return;
    };
    let _ = arkret_schema::validate_schema_definition_payload(&value);
    let wrapped = serde_json::json!({"value":{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"ak.schema.test.v1","properties":{"x":value}}});
    let _ = arkret_schema::validate_schema_definition_payload(&wrapped);
});
