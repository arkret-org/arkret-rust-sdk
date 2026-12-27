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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppletEventRejectionWire {
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    event_id: Option<EventId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    envelope_digest: Option<arkret_wire::Hash>,
    reason_code: ReasonCode,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    retry_after_ms: Option<u64>,
}

impl AppletEventRejection {
    pub const EVENT_REASON_CODES: &[&str] = &[
        "queue_full",
        "external_rate_limited",
        "invalid_membership_transition",
    ];

    pub const SIGNAL_REASON_CODES: &[&str] = &[
        "queue_full",
        "signal_class_denied",
        "proof_invalid",
        "signal_ttl_out_of_range",
        "param_invalid",
        "signal_plaintext_forbidden",
        "mls_governance_binding_stale",
        "signal_scope_rate_limited",
        "signal_delivery_unavailable",
    ];

    const SIGNAL_ONLY_REASON_CODES: &[&str] = &[
        "signal_class_denied",
        "proof_invalid",
        "signal_ttl_out_of_range",
        "param_invalid",
        "signal_plaintext_forbidden",
        "mls_governance_binding_stale",
        "signal_scope_rate_limited",
        "signal_delivery_unavailable",
    ];

    const TERMINAL_NO_RETRY_REASON_CODES: &[&str] = &[
        "invalid_membership_transition",
        "signal_class_denied",
        "proof_invalid",
        "signal_ttl_out_of_range",
        "param_invalid",
        "signal_plaintext_forbidden",
        "mls_governance_binding_stale",
    ];

    pub fn for_event(
        event_id: EventId,
        reason_code: ReasonCode,
        retry_after_ms: Option<u64>,
    ) -> Self {
        Self {
            event_id: Some(event_id),
            envelope_digest: None,
            reason_code,
            retry_after_ms,
        }
    }

    pub fn for_signal(
        envelope_digest: arkret_wire::Hash,
        reason_code: ReasonCode,
        retry_after_ms: Option<u64>,
    ) -> Self {
        Self {
            event_id: None,
            envelope_digest: Some(envelope_digest),
            reason_code,
            retry_after_ms,
        }
    }

    pub fn validate(&self) -> arkret_wire::Result<()> {
        let code = self.reason_code.as_str();
        if code.trim().is_empty() {
            return Err(arkret_wire::WireError::Protocol(
                "Applet rejection reason_code must be non-empty".into(),
            ));
        }
        match (&self.event_id, &self.envelope_digest) {
            (Some(_), None) => {
                if Self::SIGNAL_ONLY_REASON_CODES.contains(&code) {
                    return Err(arkret_wire::WireError::Protocol(format!(
                        "Applet Event rejection forbids Signal reason_code {code}"
                    )));
                }
            }
            (None, Some(_)) => {
                if !Self::SIGNAL_REASON_CODES.contains(&code) {
                    return Err(arkret_wire::WireError::Protocol(format!(
                        "Applet Signal rejection forbids reason_code {code}"
                    )));
                }
            }
            _ => {
                return Err(arkret_wire::WireError::Protocol(
                    "Applet rejection requires exactly one of event_id or envelope_digest".into(),
                ));
            }
        }
        if let Some(ms) = self.retry_after_ms
            && !(1..=9_007_199_254_740_991).contains(&ms)
        {
            return Err(arkret_wire::WireError::Protocol(
                "Applet rejection retry_after_ms is out of safe integer range".into(),
            ));
        }
        if code == "queue_full" && self.retry_after_ms.is_none() {
            return Err(arkret_wire::WireError::Protocol(
                "Applet queue_full rejection requires retry_after_ms".into(),
            ));
        }
        if Self::TERMINAL_NO_RETRY_REASON_CODES.contains(&code) && self.retry_after_ms.is_some() {
            return Err(arkret_wire::WireError::Protocol(format!(
                "Applet terminal rejection {code} forbids retry_after_ms"
            )));
        }
        Ok(())
    }
}

impl TryFrom<AppletEventRejectionWire> for AppletEventRejection {
    type Error = arkret_wire::WireError;
    fn try_from(wire: AppletEventRejectionWire) -> arkret_wire::Result<Self> {
        let rejection = Self {
            event_id: wire.event_id,
            envelope_digest: wire.envelope_digest,
            reason_code: wire.reason_code,
            retry_after_ms: wire.retry_after_ms,
        };
        rejection.validate()?;
        Ok(rejection)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannedEventWire {
    event_kind: String,
    payload: BTreeMap<String, Value>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    semantic_refs: Option<Vec<SemanticRef>>,
}

impl PlannedEvent {
    fn validate_payload(&self) -> arkret_wire::Result<()> {
        if let Some(refs) = &self.semantic_refs {
            if !(1..=128).contains(&refs.len())
                || refs.iter().enumerate().any(|(i, r)| refs[..i].contains(r))
            {
                return Err(arkret_wire::WireError::Protocol(
                    "invalid planned semantic references".into(),
                ));
            }
        }
        let payload = serde_json::to_value(&self.payload)?;
        match self.event_kind.as_str() {
            crate::AppletRegistrationPayload::KIND => {
                crate::applet::check_registration_projection(payload)
            }
            kind if kind == arkret_wire::EventKind::CapabilityGrant.as_str() => {
                let grant: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload = serde_json::from_value(payload)?;
                grant.validate_identifiers()
            }
            _ => Err(arkret_wire::WireError::Protocol(
                "unknown planned event".into(),
            )),
        }
    }
}

impl TryFrom<PlannedEventWire> for PlannedEvent {
    type Error = arkret_wire::WireError;
    fn try_from(wire: PlannedEventWire) -> arkret_wire::Result<Self> {
        let event = Self {
            event_kind: wire.event_kind,
            payload: wire.payload,
            semantic_refs: wire.semantic_refs,
        };
        event.validate_payload()?;
        Ok(event)
    }
}

impl Serialize for PlannedEvent {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        self.validate_payload().map_err(serde::ser::Error::custom)?;
        let mut event = s.serialize_struct(
            "PlannedEvent",
            2 + usize::from(self.semantic_refs.is_some()),
        )?;
        event.serialize_field("event_kind", &self.event_kind)?;
        event.serialize_field("payload", &self.payload)?;
        if let Some(refs) = &self.semantic_refs {
            event.serialize_field("semantic_refs", refs)?;
        }
        event.end()
    }
}
