//! DID Document data shape and did:web helpers.
//!
//! Identity behavior crates (`arkret-identity`) operate directly
//! on this owner-defined model. The `arkret::identity::*` surface remains
//! available to application consumers.
//!
//! Behavior that needs signature verification, DID resolution, or state
//! reduction lives in the behavior crates; this module holds
//! the DID Document serde shape, its type-local helpers, and the pure did:web
//! document-URL derivation only.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Did, DidCoreId, Result, WireError};

pub const DID_WEB_MAX_DOCUMENT_BYTES: usize = 64 * 1024;
pub const DID_WEBVH_V1_METHOD: &str = "did:webvh:1.0";

pub fn validate_did_webvh_v1_method(parameters: &Value) -> Result<()> {
    if parameters.get("method").and_then(Value::as_str) != Some(DID_WEBVH_V1_METHOD) {
        return Err(WireError::Protocol(
            "unsupported_did_method: expected did:webvh:1.0".to_owned(),
        ));
    }
    Ok(())
}

pub fn did_web_document_url(did: &Did) -> Result<String> {
    if did.method() != "web" {
        return Err(WireError::Protocol("DID method is not did:web".to_owned()));
    }
    let method_id = did
        .as_str()
        .strip_prefix("did:web:")
        .ok_or_else(|| WireError::Protocol("invalid did:web identifier".to_owned()))?;
    let mut parts = method_id.split(':');
    let encoded_authority = parts
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| WireError::Protocol("did:web authority is empty".to_owned()))?;
    let authority = encoded_authority.replace("%3A", ":").replace("%3a", ":");
    let path: Vec<&str> = parts.collect();
    if path.iter().any(|segment| {
        segment.is_empty()
            || segment.contains('/')
            || segment.contains("..")
            || segment.contains('?')
            || segment.contains('#')
    }) {
        return Err(WireError::Protocol(
            "did:web contains an invalid path segment".to_owned(),
        ));
    }
    let raw = if path.is_empty() {
        format!("https://{authority}/.well-known/did.json")
    } else {
        format!("https://{authority}/{}/did.json", path.join("/"))
    };
    let parsed =
        url::Url::parse(&raw).map_err(|_| WireError::Protocol("invalid did:web URL".to_owned()))?;
    let host = parsed
        .host_str()
        .filter(|host| host.contains('.'))
        .ok_or_else(|| WireError::Protocol("invalid did:web host".to_owned()))?;
    if !host.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
    }) {
        return Err(WireError::Protocol("invalid did:web host".to_owned()));
    }
    Ok(parsed.to_string())
}

/// Issuer proof attached to a handle-claim challenge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleAttestation {
    pub issuer_id: DidCoreId,
    pub proof: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
}

/// Shared identity wire helper for DID resolution producers/consumers.
///
/// This is intentionally a product/shared contract, not the normative DID
/// data model for the SDK. The protocol response envelope
/// (`IdentityResolveResponseBody`) while this type provides the
/// serde shape and convenience helpers used by identity resolvers.
///
/// Equality is semantic, not representational: two documents are equal when
/// their Arkret v1 normalized DID Document projections
/// ([`normalized_did_document`]) are equal, i.e. exactly when they share the
/// same `document_digest` (arkret `did-usage-and-verification.md` §5.1).
/// `raw_properties` is retained wire input and `updated_at` is resolver
/// convenience metadata; neither participates beyond what the projection binds.
/// A document that has no valid projection is only equal to a document that is
/// field-for-field identical and likewise has no valid projection; it is never
/// equal to a projectable document.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct W3cDidDocument {
    pub id: Did,
    pub verification_methods: BTreeMap<String, String>,
    pub also_known_as: Vec<String>,
    pub updated_at: Option<Timestamp>,
    /// Exact DID Document properties received on the wire. This preserves
    /// standard relationships, services, contexts, controller declarations,
    /// and extension properties that the convenience indexes above do not
    /// interpret.
    pub raw_properties: BTreeMap<String, Value>,
}

const W3C_DOCUMENT_MEMBERS: &[&str] = &[
    "@context",
    "id",
    "controller",
    "alsoKnownAs",
    "verificationMethod",
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
    "service",
    "metadata",
    // `updated` is resolution/convenience metadata, not part of the normalized
    // DID Document projection registered by Arkret v1.
    "updated",
];

const NORMALIZED_DOCUMENT_MEMBERS: &[&str] = &[
    "did",
    "contexts",
    "controller_dids",
    "also_known_as",
    "verification_methods",
    "authentication",
    "assertion_methods",
    "key_agreements",
    "capability_invocations",
    "capability_delegations",
    "services",
    "metadata",
    "extensions",
];

fn protocol_error(detail: impl Into<String>) -> WireError {
    WireError::Protocol(format!(
        "normalized DID document projection failed: {}",
        detail.into()
    ))
}

fn sorted_unique_strings(field: &str, value: Option<&Value>) -> Result<Vec<Value>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let values = match value {
        Value::String(value) => vec![value.clone()],
        Value::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| protocol_error(format!("{field} contains a non-string value")))
            })
            .collect::<Result<Vec<_>>>()?,
        _ => return Err(protocol_error(format!("{field} must be a string or array"))),
    };
    let mut sorted = values;
    sorted.sort();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(protocol_error(format!(
            "{field} contains a duplicate value"
        )));
    }
    Ok(sorted.into_iter().map(Value::String).collect())
}

fn normalized_extensions(source: &serde_json::Map<String, Value>, known: &[&str]) -> Vec<Value> {
    source
        .iter()
        .filter(|(name, _)| !known.contains(&name.as_str()))
        .map(|(name, value)| {
            serde_json::json!({
                "name": name,
                "value": value,
            })
        })
        .collect()
}

fn normalize_extension_rows(field: &str, value: Option<&Value>) -> Result<Vec<Value>> {
    let Some(Value::Array(rows)) = value else {
        return if value.is_none() {
            Ok(Vec::new())
        } else {
            Err(protocol_error(format!("{field} must be an array")))
        };
    };
    let mut normalized = Vec::with_capacity(rows.len());
    for row in rows {
        let object = row
            .as_object()
            .ok_or_else(|| protocol_error(format!("{field} contains a non-object row")))?;
        if object.len() != 2 || !object.contains_key("name") || !object.contains_key("value") {
            return Err(protocol_error(format!(
                "{field} rows must contain exactly name and value"
            )));
        }
        let name = object
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| protocol_error(format!("{field} contains an invalid name")))?;
        normalized.push(serde_json::json!({
            "name": name,
            "value": object.get("value").expect("checked above"),
        }));
    }
    normalized.sort_by(|left, right| {
        left["name"]
            .as_str()
            .expect("normalized extension name")
            .cmp(right["name"].as_str().expect("normalized extension name"))
    });
    if normalized
        .windows(2)
        .any(|pair| pair[0]["name"] == pair[1]["name"])
    {
        return Err(protocol_error(format!(
            "{field} contains a duplicate extension name"
        )));
    }
    Ok(normalized)
}

fn normalize_w3c_verification_method(value: &Value) -> Result<Value> {
    let method = value
        .as_object()
        .ok_or_else(|| protocol_error("verificationMethod contains a non-object entry"))?;
    let verification_method = method
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol_error("verificationMethod entry omits id"))?;
    let controller_did = method
        .get("controller")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol_error("verificationMethod entry omits controller"))?;
    let verification_method_suite = method
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol_error("verificationMethod entry omits type"))?;
    let public_key_material = method
        .iter()
        .filter(|(name, _)| name.starts_with("publicKey"))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect::<serde_json::Map<_, _>>();
    if public_key_material.is_empty() {
        return Err(protocol_error(
            "verificationMethod entry omits registered public-key material",
        ));
    }
    let extensions = method
        .iter()
        .filter(|(name, _)| {
            !["id", "controller", "type"].contains(&name.as_str()) && !name.starts_with("publicKey")
        })
        .map(|(name, value)| serde_json::json!({ "name": name, "value": value }))
        .collect::<Vec<_>>();
    Ok(serde_json::json!({
        "verification_method": verification_method,
        "controller_did": controller_did,
        "verification_method_suite": verification_method_suite,
        "public_key_material": public_key_material,
        "extensions": extensions,
    }))
}

fn normalize_projection_verification_method(value: &Value) -> Result<Value> {
    let method = value
        .as_object()
        .ok_or_else(|| protocol_error("verification_methods contains a non-object entry"))?;
    let verification_method = method
        .get("verification_method")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol_error("verification_methods entry omits verification_method"))?;
    let controller_did = method
        .get("controller_did")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol_error("verification_methods entry omits controller_did"))?;
    let verification_method_suite = method
        .get("verification_method_suite")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            protocol_error("verification_methods entry omits verification_method_suite")
        })?;
    let public_key_material = method
        .get("public_key_material")
        .and_then(Value::as_object)
        .filter(|material| !material.is_empty())
        .ok_or_else(|| protocol_error("verification_methods entry omits public_key_material"))?;
    if method.keys().any(|name| {
        ![
            "verification_method",
            "controller_did",
            "verification_method_suite",
            "public_key_material",
            "extensions",
        ]
        .contains(&name.as_str())
    }) {
        return Err(protocol_error(
            "verification_methods entry contains an unknown member",
        ));
    }
    Ok(serde_json::json!({
        "verification_method": verification_method,
        "controller_did": controller_did,
        "verification_method_suite": verification_method_suite,
        "public_key_material": public_key_material,
        "extensions": normalize_extension_rows(
            "verification_methods.extensions",
            method.get("extensions"),
        )?,
    }))
}

fn insert_verification_method(methods: &mut BTreeMap<String, Value>, method: Value) -> Result<()> {
    let id = method["verification_method"]
        .as_str()
        .expect("normalized verification method id")
        .to_owned();
    if methods.insert(id.clone(), method).is_some() {
        return Err(protocol_error(format!(
            "duplicate verification method {id}"
        )));
    }
    Ok(())
}

fn normalize_relationship(
    subject: &Did,
    field: &str,
    value: Option<&Value>,
    methods: &mut BTreeMap<String, Value>,
) -> Result<Vec<Value>> {
    let Some(Value::Array(entries)) = value else {
        return if value.is_none() {
            Ok(Vec::new())
        } else {
            Err(protocol_error(format!("{field} must be an array")))
        };
    };
    let mut ids = Vec::with_capacity(entries.len());
    for entry in entries {
        let id = if let Some(id) = entry.as_str() {
            id.to_owned()
        } else {
            let method = normalize_w3c_verification_method(entry)?;
            let id = method["verification_method"]
                .as_str()
                .expect("normalized verification method id")
                .to_owned();
            insert_verification_method(methods, method)?;
            id
        };
        // The convenience index expands fragment keys to absolute DID URLs.
        // Resolve relationship references against this document only, before
        // checking duplicates and membership in the verified method set.
        let id = if id.starts_with('#') && !methods.contains_key(&id) {
            format!("{subject}{id}")
        } else {
            id
        };
        ids.push(id);
    }
    ids.sort();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(protocol_error(format!(
            "{field} contains a duplicate entry"
        )));
    }
    for id in &ids {
        if !methods.contains_key(id) {
            return Err(protocol_error(format!(
                "{field} references unknown verification method {id}"
            )));
        }
    }
    Ok(ids
        .into_iter()
        .map(
            |verification_method| serde_json::json!({ "verification_method": verification_method }),
        )
        .collect())
}

fn normalize_projection_relationship(
    field: &str,
    value: Option<&Value>,
    methods: &BTreeMap<String, Value>,
) -> Result<Vec<Value>> {
    let Some(Value::Array(entries)) = value else {
        return if value.is_none() {
            Ok(Vec::new())
        } else {
            Err(protocol_error(format!("{field} must be an array")))
        };
    };
    let mut ids = entries
        .iter()
        .map(|entry| {
            let object = entry
                .as_object()
                .filter(|object| object.len() == 1)
                .ok_or_else(|| protocol_error(format!("{field} contains an invalid entry")))?;
            object
                .get("verification_method")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| protocol_error(format!("{field} entry omits verification_method")))
        })
        .collect::<Result<Vec<_>>>()?;
    ids.sort();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(protocol_error(format!(
            "{field} contains a duplicate entry"
        )));
    }
    for id in &ids {
        if !methods.contains_key(id) {
            return Err(protocol_error(format!(
                "{field} references unknown verification method {id}"
            )));
        }
    }
    Ok(ids
        .into_iter()
        .map(
            |verification_method| serde_json::json!({ "verification_method": verification_method }),
        )
        .collect())
}

fn normalize_w3c_services(value: Option<&Value>) -> Result<Vec<Value>> {
    let Some(Value::Array(services)) = value else {
        return if value.is_none() {
            Ok(Vec::new())
        } else {
            Err(protocol_error("service must be an array"))
        };
    };
    let mut normalized = Vec::with_capacity(services.len());
    for service in services {
        let object = service
            .as_object()
            .ok_or_else(|| protocol_error("service contains a non-object entry"))?;
        let uri = object
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| protocol_error("service entry omits id"))?;
        let protocol_names = sorted_unique_strings("service.type", object.get("type"))?;
        if protocol_names.is_empty() {
            return Err(protocol_error("service entry has no type"));
        }
        let endpoint = object
            .get("serviceEndpoint")
            .ok_or_else(|| protocol_error("service entry omits serviceEndpoint"))?;
        normalized.push(serde_json::json!({
            "uri": uri,
            "protocol_names": protocol_names,
            "endpoint": endpoint,
            "extensions": normalized_extensions(
                object,
                &["id", "type", "serviceEndpoint"],
            ),
        }));
    }
    normalized.sort_by(|left, right| {
        left["uri"]
            .as_str()
            .expect("normalized service uri")
            .cmp(right["uri"].as_str().expect("normalized service uri"))
    });
    if normalized
        .windows(2)
        .any(|pair| pair[0]["uri"] == pair[1]["uri"])
    {
        return Err(protocol_error("service contains a duplicate id"));
    }
    Ok(normalized)
}

fn normalize_projection_services(value: Option<&Value>) -> Result<Vec<Value>> {
    let Some(Value::Array(services)) = value else {
        return if value.is_none() {
            Ok(Vec::new())
        } else {
            Err(protocol_error("services must be an array"))
        };
    };
    let mut normalized = Vec::with_capacity(services.len());
    for service in services {
        let object = service
            .as_object()
            .ok_or_else(|| protocol_error("services contains a non-object entry"))?;
        if object.keys().any(|name| {
            !["uri", "protocol_names", "endpoint", "extensions"].contains(&name.as_str())
        }) {
            return Err(protocol_error("services entry contains an unknown member"));
        }
        let uri = object
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| protocol_error("services entry omits uri"))?;
        let protocol_names =
            sorted_unique_strings("services.protocol_names", object.get("protocol_names"))?;
        if protocol_names.is_empty() {
            return Err(protocol_error("services entry has no protocol_names"));
        }
        let endpoint = object
            .get("endpoint")
            .ok_or_else(|| protocol_error("services entry omits endpoint"))?;
        normalized.push(serde_json::json!({
            "uri": uri,
            "protocol_names": protocol_names,
            "endpoint": endpoint,
            "extensions": normalize_extension_rows("services.extensions", object.get("extensions"))?,
        }));
    }
    normalized.sort_by(|left, right| {
        left["uri"]
            .as_str()
            .expect("normalized service uri")
            .cmp(right["uri"].as_str().expect("normalized service uri"))
    });
    if normalized
        .windows(2)
        .any(|pair| pair[0]["uri"] == pair[1]["uri"])
    {
        return Err(protocol_error("services contains a duplicate uri"));
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests;

mod metadata;
pub use metadata::*;
