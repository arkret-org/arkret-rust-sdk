//! Shared strict metadata decoding, driven by the normative schema and vectors.

use serde_json::{Value, json};

use super::{SessionGrantMetadata, SessionGrantValidationMetadata};

fn fixture() -> Value {
    arkret_schema_conformance::spec_json_artifact("fixtures/session-grant-issuance-fixture.json")
        .unwrap()
}

fn projection(base: &Value, revoked: bool) -> Value {
    let mut value = base.clone();
    value["revocation_ref"] = json!("issuer-ledger:1");
    if revoked {
        value["revoked_at"] = base["not_before"].clone();
    }
    value
}

fn rejects_both(value: Value) {
    assert!(serde_json::from_value::<SessionGrantMetadata>(value.clone()).is_err());
    assert!(
        serde_json::from_value::<SessionGrantValidationMetadata>(projection(&value, false))
            .is_err()
    );
}

fn duplicate(body: &str, key: &str, value: &Value) -> String {
    format!("{{\"{key}\":{value},{}", &body[1..])
}

#[test]
fn every_published_metadata_vector_keeps_its_exact_issuer_projection() {
    for row in fixture()["accepted_vectors"].as_array().unwrap() {
        let base = &row["metadata"];
        let metadata: SessionGrantMetadata = serde_json::from_value(base.clone()).unwrap();
        for revoked in [false, true] {
            let value = projection(base, revoked);
            let decoded: SessionGrantValidationMetadata =
                serde_json::from_value(value.clone()).unwrap();
            assert_eq!(decoded.metadata, metadata);
            assert_eq!(serde_json::to_value(&decoded).unwrap(), value);
            assert_eq!(
                arkret_canonical::canonical_json_bytes(&decoded.metadata).unwrap(),
                row["canonical_metadata_utf8"].as_str().unwrap().as_bytes()
            );
        }
    }
}

#[test]
fn shared_fields_keep_required_null_and_unknown_field_rules() {
    let schema =
        arkret_schema_conformance::spec_json_artifact("schemas/service-operation-dtos.schema.json")
            .unwrap();
    let schema = &schema["$defs"]["SessionGrantMetadata"];
    let required = schema["required"].as_array().unwrap();
    for row in fixture()["accepted_vectors"].as_array().unwrap() {
        let base = &row["metadata"];
        for key in schema["properties"].as_object().unwrap().keys() {
            let mut absent = base.clone();
            absent.as_object_mut().unwrap().remove(key);
            let plain_ok = serde_json::from_value::<SessionGrantMetadata>(absent.clone()).is_ok();
            let projection_ok = serde_json::from_value::<SessionGrantValidationMetadata>(
                projection(&absent, false),
            )
            .is_ok();
            assert_eq!(plain_ok, projection_ok, "omitted {key}");
            if required.iter().any(|field| field.as_str() == Some(key)) {
                assert!(!plain_ok, "required {key}");
            }
            let mut null = base.clone();
            null[key] = Value::Null;
            rejects_both(null);
        }
        for key in ["unknown", "metadata"] {
            let mut unknown = base.clone();
            unknown[key] = json!({});
            rejects_both(unknown);
        }
    }
}

#[test]
fn duplicate_keys_are_rejected_before_any_json_value_roundtrip() {
    for row in fixture()["accepted_vectors"].as_array().unwrap() {
        let base = &row["metadata"];
        let with_revocation = projection(base, true);
        let plain_json = serde_json::to_string(base).unwrap();
        let projection_json = serde_json::to_string(&with_revocation).unwrap();
        for (key, value) in base.as_object().unwrap() {
            assert!(
                serde_json::from_str::<SessionGrantMetadata>(&duplicate(&plain_json, key, value))
                    .is_err(),
                "base duplicate {key}"
            );
            assert!(
                serde_json::from_str::<SessionGrantValidationMetadata>(&duplicate(
                    &projection_json,
                    key,
                    value
                ))
                .is_err(),
                "projection duplicate {key}"
            );
        }
        for key in ["revoked_at", "revocation_ref"] {
            assert!(
                serde_json::from_str::<SessionGrantValidationMetadata>(&duplicate(
                    &projection_json,
                    key,
                    &with_revocation[key]
                ))
                .is_err(),
                "projection duplicate {key}"
            );
        }
    }
}

#[test]
fn noncanonical_times_and_revocation_members_remain_scoped() {
    for row in fixture()["accepted_vectors"].as_array().unwrap() {
        let base = &row["metadata"];
        for key in ["not_before", "expires_at"] {
            let mut invalid = base.clone();
            invalid[key] = json!(base[key].as_str().unwrap().replace('Z', "+00:00"));
            rejects_both(invalid);
        }
        for key in ["revoked_at", "revocation_ref"] {
            let mut extended = base.clone();
            extended[key] = projection(base, true)[key].clone();
            assert!(serde_json::from_value::<SessionGrantMetadata>(extended).is_err());
            let mut null = projection(base, false);
            null[key] = Value::Null;
            assert!(serde_json::from_value::<SessionGrantValidationMetadata>(null).is_err());
        }
        assert!(serde_json::from_value::<SessionGrantValidationMetadata>(base.clone()).is_err());
        let mut invalid = projection(base, true);
        invalid["revoked_at"] = json!(base["not_before"].as_str().unwrap().replace('Z', "+00:00"));
        assert!(serde_json::from_value::<SessionGrantValidationMetadata>(invalid).is_err());
    }
}
