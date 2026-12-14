//! Kernel-level Sidecar encryption mode wire enum.

use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarEncryptionMode {
    MlsRequired,
    PlaintextAllowed,
}
