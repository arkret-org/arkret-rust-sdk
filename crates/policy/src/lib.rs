//! Arkret v1 authorization and profile semantics.

use arkret_wire::*;

#[cfg(feature = "extension-agent")]
pub mod agent_content_ceiling;
#[cfg(feature = "extension-agent")]
pub mod agent_isolation;
#[cfg(feature = "extension-agent")]
pub mod agent_management;
#[cfg(feature = "extension-agent")]
pub mod agent_policy_support;
#[cfg(feature = "extension-applet")]
pub mod applet_admission;
#[cfg(any(feature = "extension-applet", feature = "extension-signal"))]
pub mod applet_management;
pub mod authz;
pub mod grant_authority;
pub mod grant_evaluation;
pub mod history_access;
pub mod mls_group_state;
pub mod ordinary_agent_mls;
pub mod profile_claim;
pub mod profile_semantics;
pub mod realm_bootstrap;
pub mod realm_organization;
#[cfg(feature = "extension-signal")]
pub mod signal_authorization;

pub mod models {
    pub use arkret_wire::primitives::Facet;
}

pub use authz::*;
pub use mls_group_state::*;
pub use ordinary_agent_mls::*;
pub use profile_claim::{
    ClaimedProfile, ProfileClaim, ProfileClaimError, ProfileClaimKind, ProfileValidator,
};
pub use profile_semantics::*;
pub use realm_organization::*;
