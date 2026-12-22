//! Fixed assertions of https://json-schema.org/draft/2020-12/schema.
//! The dialect uses format-annotation. URI and regex formats are annotations,
//! not assertions. Never compile patterns, follow references or interpret
//! arbitrary annotation data as schemas.

use std::collections::HashSet;

use serde_json::Value;

use super::{Result, profile_violation};

fn unique_strings(value: &Value) -> bool {
    value.as_array().is_some_and(|items| {
        let mut seen = HashSet::new();
        items
            .iter()
            .all(|item| item.as_str().is_some_and(|s| seen.insert(s)))
    })
}

fn simple_type(value: &Value) -> bool {
    matches!(
        value.as_str(),
        Some("array" | "boolean" | "integer" | "null" | "number" | "object" | "string")
    )
}

fn anchor(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        let mut bytes = s.bytes();
        bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    })
}

pub(super) fn validate(document: &Value) -> Result<()> {
    let mut pending = vec![document];
    while let Some(schema) = pending.pop() {
        if schema.is_boolean() {
            continue;
        }
        let fields = schema
            .as_object()
            .ok_or_else(|| profile_violation("expected an object or boolean subschema"))?;
        for (key, value) in fields {
            let valid = match key.as_str() {
                "$id" => value
                    .as_str()
                    .is_some_and(|id| !id.strip_suffix('#').unwrap_or(id).contains('#')),
                "$anchor" | "$dynamicAnchor" | "$recursiveAnchor" => anchor(value),
                "$vocabulary" => value
                    .as_object()
                    .is_some_and(|map| map.values().all(Value::is_boolean)),
                "$schema" | "$ref" | "$dynamicRef" | "$recursiveRef" | "$comment" | "pattern"
                | "format" | "title" | "description" | "contentMediaType" | "contentEncoding" => {
                    value.is_string()
                }

                "$defs" | "definitions" | "properties" | "patternProperties"
                | "dependentSchemas" => value.as_object().is_some_and(|map| {
                    pending.extend(map.values());
                    true
                }),
                "dependencies" => value.as_object().is_some_and(|map| {
                    for dependency in map.values() {
                        if dependency.is_array() {
                            if !unique_strings(dependency) {
                                return false;
                            }
                        } else {
                            pending.push(dependency);
                        }
                    }
                    true
                }),
                "prefixItems" | "allOf" | "anyOf" | "oneOf" => {
                    value.as_array().is_some_and(|items| {
                        pending.extend(items);
                        !items.is_empty()
                    })
                }
                "items"
                | "contains"
                | "additionalProperties"
                | "propertyNames"
                | "if"
                | "then"
                | "else"
                | "not"
                | "unevaluatedProperties"
                | "unevaluatedItems"
                | "contentSchema" => {
                    pending.push(value);
                    true
                }

                "type" => {
                    simple_type(value)
                        || value.as_array().is_some_and(|items| {
                            !items.is_empty()
                                && items.iter().all(simple_type)
                                && unique_strings(value)
                        })
                }
                "enum" | "examples" => value.is_array(),
                "multipleOf" => value.as_f64().is_some_and(|n| n > 0.0),
                "maximum" | "exclusiveMaximum" | "minimum" | "exclusiveMinimum" => {
                    value.is_number()
                }
                "minLength" | "maxLength" | "minItems" | "maxItems" | "minContains"
                | "maxContains" | "minProperties" | "maxProperties" => {
                    value.as_f64().is_some_and(|n| n >= 0.0 && n.fract() == 0.0)
                }
                "uniqueItems" | "deprecated" | "readOnly" | "writeOnly" => value.is_boolean(),
                "required" => unique_strings(value),
                "dependentRequired" => value
                    .as_object()
                    .is_some_and(|map| map.values().all(unique_strings)),
                // const, default and extension keywords have no assertions.
                _ => true,
            };
            if !valid {
                return Err(profile_violation(format!(
                    "invalid Draft 2020-12 keyword {key}"
                )));
            }
        }
    }
    Ok(())
}
