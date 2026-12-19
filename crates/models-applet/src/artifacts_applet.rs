//! Applet schema artifact counterparts.
//!
//! Includes the widget declaration shapes (`Widget`, `WidgetTokenScope`),
//! which bind the resource selector now owned by `arkret-wire`
//! (`WireResourceSelector`). The `AppletEdgeOperations` /
//! `AppletInstallOperations` aggregate enums stay in the `arkret` umbrella because
//! their variants span request bodies rehomed across model crates.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_wire::{
    DidUrl, EventId, EventProofAudience, RealmId, ReasonCode, SemanticRef, WebOrigin,
    WireResourceSelector, XExtensionMap,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Counterpart for `spec/v1/artifacts/schemas/applet-package.schema.json#/$defs/delegation_policy`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DelegationPolicy {
    pub enabled: bool,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: XExtensionMap,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AppletPackageE2eePolicy {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mls_join_requested: Option<bool>,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: XExtensionMap,
}

/// Counterpart for `spec/v1/artifacts/schemas/applet-package.schema.json#/$defs/detached_proof`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedProof {
    pub verification_method: DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub domain: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "openapi",
        salvo(schema(value_type = Option<serde_json::Value>))
    )]
    pub audience: Option<EventProofAudience>,
    pub signature: String,
}

impl DetachedProof {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if arkret_canonical::base64url_decode(&self.signature)?.len() != 64 {
            return Err(arkret_wire::WireError::Protocol(
                "expected an Ed25519 signature".into(),
            ));
        }
        if self
            .domain
            .as_deref()
            .is_some_and(|domain| domain.trim().is_empty())
        {
            return Err(arkret_wire::WireError::Protocol(
                "detached proof domain is empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Counterpart for
/// `spec/v1/artifacts/schemas/applet-widget-declaration.schema.json#/properties/token_scope`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WidgetTokenScope {
    pub actions: Vec<String>,
    #[cfg_attr(
        feature = "openapi",
        salvo(schema(value_type = Vec<serde_json::Value>))
    )]
    pub resources: Vec<WireResourceSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub realm_ids: Option<Vec<RealmId>>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_ttl_ms: Option<u64>,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: XExtensionMap,
}

/// Counterpart for `spec/v1/artifacts/schemas/applet-widget-declaration.schema.json`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Widget {
    pub schema: String,
    #[serde(deserialize_with = "deserialize_https_web_origin")]
    pub widget_origin: WebOrigin,
    pub csp: String,
    pub token_scope: WidgetTokenScope,
    pub consent_required: bool,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: XExtensionMap,
}

impl Widget {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if self.widget_origin.as_str().starts_with("https://") {
            Ok(())
        } else {
            Err(arkret_wire::WireError::Protocol(
                "widget_origin must be a canonical HTTPS Web Origin".to_owned(),
            ))
        }
    }
}

fn deserialize_https_web_origin<'de, D>(deserializer: D) -> Result<WebOrigin, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let origin = WebOrigin::deserialize(deserializer)?;
    if origin.as_str().starts_with("https://") {
        Ok(origin)
    } else {
        Err(serde::de::Error::custom(
            "widget_origin must be a canonical HTTPS Web Origin",
        ))
    }
}

include!("generated/artifacts_applet_contracts.rs");
