//! Closed `did:webvh:1.0` method-parameter registry.

use serde_json::{Map, Value};

use crate::{Result, WireError};

/// The complete parameter-name allowlist defined by `did:webvh` v1.0.
/// Arkret governance is carried by DID Document overlays and is intentionally
/// absent from this method-native registry.
const DID_WEBVH_V1_PARAMETER_NAMES: [&str; 8] = [
    "method",
    "scid",
    "updateKeys",
    "nextKeyHashes",
    "witness",
    "watchers",
    "portable",
    "deactivated",
];

/// Fail closed on any parameter name outside the v1.0 method registry.
pub fn validate_did_webvh_v1_parameter_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    for name in names {
        if !DID_WEBVH_V1_PARAMETER_NAMES.contains(&name) {
            return Err(WireError::Protocol(format!(
                "param_invalid: unknown did:webvh:1.0 parameter {name:?}"
            )));
        }
    }
    Ok(())
}

/// Apply one entry's `portable` parameter to its predecessor effective state.
///
/// WebVH parameters are state transitions: omission inherits the predecessor,
/// while an explicit boolean replaces it. A verifier must test a relocation
/// against the predecessor value before applying the successor parameters.
pub fn did_webvh_v1_effective_portable(
    predecessor_effective: bool,
    parameters: &Map<String, Value>,
) -> Result<bool> {
    match parameters.get("portable") {
        None => Ok(predecessor_effective),
        Some(Value::Bool(portable)) => Ok(*portable),
        Some(_) => Err(WireError::Protocol(
            "param_invalid: did:webvh:1.0 portable must be a boolean".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_closed_and_excludes_governance() {
        validate_did_webvh_v1_parameter_names(DID_WEBVH_V1_PARAMETER_NAMES).unwrap();
        let error = validate_did_webvh_v1_parameter_names(["governance"]).unwrap_err();
        assert!(error.to_string().contains("param_invalid"));
    }

    #[test]
    fn frozen_witnesses_follow_sparse_numeric_log_order() {
        let record = |id| serde_json::json!({"versionId":id,"proof":[{}]});
        check_witnesses(&[record("2-a"), record("10-b")]).unwrap();
        for pair in [
            ["10-a", "2-b"],
            ["1-a", "1-b"],
            ["0-a", "1-b"],
            ["01-a", "2-b"],
        ] {
            assert!(check_witnesses(&pair.map(record)).is_err());
        }
    }

    #[test]
    fn portable_is_an_effective_transition_value() {
        let absent = Map::new();
        assert!(!did_webvh_v1_effective_portable(false, &absent).unwrap());
        assert!(did_webvh_v1_effective_portable(true, &absent).unwrap());

        let enable = serde_json::from_value::<Map<String, Value>>(serde_json::json!({
            "portable": true
        }))
        .unwrap();
        let disable = serde_json::from_value::<Map<String, Value>>(serde_json::json!({
            "portable": false
        }))
        .unwrap();
        assert!(did_webvh_v1_effective_portable(false, &enable).unwrap());
        assert!(!did_webvh_v1_effective_portable(true, &disable).unwrap());
    }
}

// Native documents keep their original properties for hashing. These projections
// check the method envelope without serializing a normalized replacement.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NativeLogEntry {
    version_id: String,
    version_time: String,
    parameters: Map<String, Value>,
    state: Map<String, Value>,
    proof: Vec<Map<String, Value>>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NativeWitnessRecord {
    version_id: String,
    proof: Vec<Map<String, Value>>,
}

fn check_log<T: serde::Serialize>(entries: &[T]) -> Result<()> {
    if !(1..=4096).contains(&entries.len()) {
        return Err(WireError::Protocol("invalid WebVH log length".into()));
    }
    for (index, raw) in entries.iter().enumerate() {
        let entry: NativeLogEntry = serde_json::from_value(serde_json::to_value(raw)?)?;
        validate_did_webvh_v1_parameter_names(entry.parameters.keys().map(String::as_str))?;
        if (index == 0 || entry.parameters.contains_key("method"))
            && entry.parameters.get("method").and_then(Value::as_str) != Some("did:webvh:1.0")
        {
            return Err(WireError::Protocol("invalid WebVH method".into()));
        }
        if !matches!(entry.version_id.split_once('-'),Some((seq,hash)) if seq==(index+1).to_string()&&!hash.is_empty())
            || entry
                .version_time
                .parse::<arkret_canonical::Timestamp>()
                .is_err()
            || !entry
                .state
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| id.starts_with("did:webvh:"))
            || entry.proof.is_empty()
        {
            return Err(WireError::Protocol("invalid WebVH native log entry".into()));
        }
    }
    Ok(())
}

fn check_witnesses<T: serde::Serialize>(records: &[T]) -> Result<()> {
    if records.len() > 4096 {
        return Err(WireError::Protocol("too many WebVH witness records".into()));
    }
    // Frozen records are a sparse subsequence of the log, ordered numerically.
    let mut previous = 0usize;
    for raw in records {
        let record: NativeWitnessRecord = serde_json::from_value(serde_json::to_value(raw)?)?;
        let version = record.version_id.split_once('-').and_then(|(n, hash)| {
            n.parse::<usize>().ok().filter(|index| {
                !hash.is_empty() && *index > previous && *index <= 4096 && index.to_string() == n
            })
        });
        previous = version
            .filter(|_| !record.proof.is_empty())
            .ok_or_else(|| {
                WireError::Protocol("invalid or unordered frozen WebVH witness record".into())
            })?;
    }
    Ok(())
}

macro_rules! native_history {
    ($module:ident, $check:ident) => {
        pub mod $module {
            pub fn serialize<T: serde::Serialize, S: serde::Serializer>(
                rows: &[T],
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                super::$check(rows).map_err(serde::ser::Error::custom)?;
                serde::Serialize::serialize(rows, s)
            }
            pub fn deserialize<
                'de,
                T: serde::Deserialize<'de> + serde::Serialize,
                D: serde::Deserializer<'de>,
            >(
                d: D,
            ) -> std::result::Result<Vec<T>, D::Error> {
                let rows = <Vec<T> as serde::Deserialize>::deserialize(d)?;
                super::$check(&rows).map_err(serde::de::Error::custom)?;
                Ok(rows)
            }
        }
    };
}
native_history!(log_entries, check_log);
native_history!(witness_records, check_witnesses);
