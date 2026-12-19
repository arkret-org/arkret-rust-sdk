//! `ak.schema.applet_install_plan.v1` wire object.

use arkret_wire::{AppletId, Hash, PlanId, Result, SchemaId, ScopeRef, WireError, canonical};
use serde::{Deserialize, Serialize};

use crate::artifacts_applet::{
    DeniedScope, E2eeEffect, NamespaceConflict, PlannedEvent, ScopeGrant, WidgetEffect,
};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallPlan {
    pub schema: String,
    pub plan_id: PlanId,
    pub applet_id: AppletId,
    pub service_id: arkret_wire::DidCoreId,
    pub package_digest: Hash,
    pub registration_epoch: Hash,
    pub effective_scope: ScopeRef,
    pub requested_scopes: Vec<String>,
    pub approved_scopes: Vec<ScopeGrant>,
    pub denied_scopes: Vec<DeniedScope>,
    #[serde(with = "planned_events")]
    pub planned_events: Vec<PlannedEvent>,
    pub namespace_conflicts: Vec<NamespaceConflict>,
    pub e2ee_effect: E2eeEffect,
    pub widget_effect: WidgetEffect,
    pub warnings: Vec<String>,
    pub plan_digest: Hash,
}

mod planned_events {
    use super::*;

    fn validate(events: &[PlannedEvent]) -> Result<()> {
        for event in events {
            if event.event_kind == crate::AppletRegistrationPayload::KIND {
                let protocols = event.payload.get("protocols").ok_or_else(|| {
                    WireError::Protocol("missing planned registration protocols".into())
                })?;
                let values = Vec::<String>::deserialize(protocols)?;
                crate::applet::validate_protocols(&values)?;
            }
        }
        Ok(())
    }

    pub fn serialize<S: serde::Serializer>(
        events: &[PlannedEvent],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        validate(events).map_err(serde::ser::Error::custom)?;
        events.serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<PlannedEvent>, D::Error> {
        let events = Vec::<PlannedEvent>::deserialize(deserializer)?;
        validate(&events).map_err(serde::de::Error::custom)?;
        Ok(events)
    }

    #[test]
    fn planned_registration_preserves_original_protocol_order() {
        let mut event = PlannedEvent {
            event_kind: crate::AppletRegistrationPayload::KIND.into(),
            payload: Default::default(),
            semantic_refs: None,
        };
        for (protocols, valid) in [
            (serde_json::json!(["a", "b"]), true),
            (serde_json::json!(["b", "a"]), false),
            (serde_json::json!(["Slack"]), false),
            (serde_json::json!([]), false),
        ] {
            event.payload.insert("protocols".into(), protocols);
            assert_eq!(validate(std::slice::from_ref(&event)).is_ok(), valid);
        }
    }
}

impl AppletInstallPlan {
    pub const SCHEMA: &'static str = SchemaId::APPLET_INSTALL_PLAN_V1;
    /// Compute the canonical plan digest with `plan_digest` omitted.
    pub fn compute_plan_digest(&self) -> Result<Hash> {
        let mut value = serde_json::to_value(self)?;
        let object = value.as_object_mut().ok_or_else(|| {
            WireError::Protocol("applet install plan must serialize as an object".to_owned())
        })?;
        object.remove("plan_digest");
        Hash::new(canonical::canonical_sha256(&value)?).map_err(Into::into)
    }

    /// Recompute and replace the canonical plan digest.
    pub fn stamp_plan_digest(&mut self) -> Result<()> {
        self.plan_digest = self.compute_plan_digest()?;
        Ok(())
    }
}
