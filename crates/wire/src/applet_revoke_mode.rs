//! Applet revoke-mode and structured fence-reference closed vocabulary.
//!
//! Relocated from `arkret-models-applet` so collaboration- and wire-owned
//! revoke carriers can name them within the frozen layering.
//! `arkret-models-applet` re-exports them for path stability.

use serde::{Deserialize, Serialize};

use crate::EventId;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeMode {
    RevokeAll,
    RevokeRuntimeOnly,
    RevokeWidgetOnly,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletFenceScope {
    Runtime,
    Widget,
}

impl AppletFenceScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Widget => "widget",
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletFenceRef {
    pub registration_event_id: EventId,
    pub fence_scope: AppletFenceScope,
}

impl AppletFenceRef {
    #[must_use]
    pub const fn new(registration_event_id: EventId, fence_scope: AppletFenceScope) -> Self {
        Self {
            registration_event_id,
            fence_scope,
        }
    }
}
