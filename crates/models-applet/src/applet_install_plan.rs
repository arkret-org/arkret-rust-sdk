//! `ak.schema.applet_install_plan.v1` wire object.

use arkret_wire::{AppletId, Hash, Result, SchemaId, ScopeRef, canonical};
use serde::{Deserialize, Serialize};

use crate::artifacts_applet::{
    DeniedScope, E2eeEffect, NamespaceConflict, PlannedEvent, ScopeGrant, WidgetEffect,
};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallPlan {
    pub schema: String,
    pub applet_id: AppletId,
    pub service_id: arkret_wire::DidCoreId,
    pub package_digest: Hash,
    pub registration_epoch: Hash,
    pub effective_scope: ScopeRef,
    pub requested_scopes: Vec<String>,
    pub approved_scopes: Vec<ScopeGrant>,
    pub denied_scopes: Vec<DeniedScope>,
    pub planned_events: Vec<PlannedEvent>,
    pub namespace_conflicts: Vec<NamespaceConflict>,
    pub e2ee_effect: E2eeEffect,
    pub widget_effect: WidgetEffect,
    pub warnings: Vec<String>,
}

impl AppletInstallPlan {
    pub const SCHEMA: &'static str = SchemaId::APPLET_INSTALL_PLAN_V1;
    /// Hash the complete closed preview plan for the commit request.
    pub fn compute_plan_digest(&self) -> Result<Hash> {
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }
}
