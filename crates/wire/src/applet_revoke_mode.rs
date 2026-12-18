//! Applet revoke-mode closed vocabulary.
//!
//! Relocated from `arkret-models-applet` so the collaboration-owned
//! `AppletRevokeRequestBody` can
//! name it within the frozen layering. `arkret-models-applet`
//! re-exports it for path stability.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeMode {
    RevokeAll,
    RevokeRuntimeOnly,
    RevokeWidgetOnly,
}
