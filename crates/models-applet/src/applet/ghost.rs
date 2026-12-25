use arkret_wire::{AppletId, AuthorizationRef, DidCoreId, Result};
use serde::{Deserialize, Serialize};

/// Immutable external identity tuple for one Applet-managed Ghost.
///
/// Display metadata and URLs are deliberately excluded: they may change and
/// therefore cannot participate in provisioning identity or idempotency.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct GhostExternalTuple {
    #[serde(with = "arkret_wire::applet_protocol")]
    pub protocol: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub external_instance_id: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub external_id: String,
}

impl From<&arkret_models_kernel::events_payloads::realm::GhostExternalRef> for GhostExternalTuple {
    fn from(value: &arkret_models_kernel::events_payloads::realm::GhostExternalRef) -> Self {
        Self {
            protocol: value.protocol.clone(),
            external_instance_id: value.external_instance_id.clone(),
            external_id: value.external_user_id.clone(),
        }
    }
}

/// Applet delegation fields required when an applet or delegated agent signs
/// on behalf of another actor.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletDelegatedEventAuthorization {
    pub executed_by: DidCoreId,
    pub authorization_ref: AuthorizationRef,
    pub applet_id: AppletId,
}

impl AppletDelegatedEventAuthorization {
    pub fn new(
        executed_by: DidCoreId,
        authorization_ref: AuthorizationRef,
        applet_id: AppletId,
    ) -> Self {
        Self {
            executed_by,
            authorization_ref,
            applet_id,
        }
    }

    pub fn validate(&self) -> Result<()> {
        Ok(())
    }
}

/// Typed `profile_fields` payload for an Applet-managed Ghost Actor.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GhostActorProfileFields {
    pub managed_by_applet: AppletId,
    pub external_ref: GhostExternalTuple,
}

impl GhostActorProfileFields {
    /// Extract only the reserved identity members from an independently
    /// validated extensible ActorProfile. Other display/interaction members
    /// are not part of this closed identity carrier.
    pub fn from_profile_fields(
        fields: &std::collections::BTreeMap<String, serde_json::Value>,
    ) -> Result<Self> {
        Ok(serde_json::from_value(serde_json::json!({
            "managed_by_applet":fields.get("managed_by_applet"),
            "external_ref":fields.get("external_ref"),
        }))?)
    }

    pub fn new(managed_by_applet: AppletId, external_ref: GhostExternalTuple) -> Self {
        Self {
            managed_by_applet,
            external_ref,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_ghost_identity_allows_other_profile_members_without_widening_its_carrier() {
        let fields = std::collections::BTreeMap::from([
            (
                "managed_by_applet".into(),
                serde_json::json!("ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa"),
            ),
            (
                "external_ref".into(),
                serde_json::json!({"protocol":"slack","external_instance_id":"tenant","external_id":"user"}),
            ),
            ("biography".into(), serde_json::json!("Display biography")),
            (
                "applet_interaction".into(),
                serde_json::json!({"interaction_visibility":"private","effective_scope":{"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"}}),
            ),
        ]);
        let identity = GhostActorProfileFields::from_profile_fields(&fields).unwrap();
        assert_eq!(identity.external_ref.external_id, "user");
        assert!(
            serde_json::from_value::<GhostActorProfileFields>(
                serde_json::to_value(&fields).unwrap()
            )
            .is_err()
        );
        let mut missing = fields.clone();
        missing.remove("external_ref");
        assert!(GhostActorProfileFields::from_profile_fields(&missing).is_err());
        let mut changed = fields;
        changed.insert("external_ref".into(),serde_json::json!({"protocol":"slack","external_instance_id":"tenant","external_id":"user","other":"hidden"}));
        assert!(GhostActorProfileFields::from_profile_fields(&changed).is_err());
    }
}
