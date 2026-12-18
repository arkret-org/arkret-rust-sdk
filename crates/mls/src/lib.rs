//! Arkret v1 MLS behavior over OpenMLS.
//!
//! The crate owns member-held MLS state, Genesis/Commit processing, live
//! Signal encryption and authority-issued Welcome delivery consumption. It
//! retains only registered content roots for authorized history, separately
//! from current MLS membership. Network recovery orchestration belongs to callers.

#[cfg(all(feature = "extension-call", feature = "bound-call-recording"))]
pub mod bound_call_recording;
#[cfg(feature = "extension-call")]
pub mod call_recording;
mod content_endpoint;
mod error;
pub mod exporter_kdf;
mod governance_binding;
mod group;
mod identity;
mod message;
mod public_group_state;
mod recovery;
#[cfg(feature = "roster-authority")]
pub mod roster_authority;
mod signal;

pub use arkret_policy::{
    AgentMlsLeafBindingError, AgentMlsSignerClaim, AgentMlsSignerView, AuthorGroupStateView,
    AuthorLeaf, AuthorLeafCredential, verify_ordinary_agent_mls_binding,
};
pub use content_endpoint::content_endpoint_from_verified_roster;
pub use error::MlsError;
pub(crate) use error::Result;
pub use exporter_kdf::{
    MLS_HASH_LEN, REACTION_ROUTING_KEY_LEN, RTC_ARTIFACT_KEY_LEN, ReactionRoutingKeyContext,
    derive_attachment_content_key, derive_reaction_routing_key, derive_reaction_routing_root,
    expand_with_label, expand_with_registered_label, export_registered_secret,
    mls_exporter_from_secret,
};
#[cfg(feature = "extension-call")]
pub use exporter_kdf::{
    RtcTranscriptKeyContext, derive_rtc_recording_key, derive_rtc_transcript_key,
};
pub use governance_binding::*;
pub use group::*;
pub use identity::*;
pub use message::*;
pub use public_group_state::*;
pub use recovery::*;
pub use signal::*;

pub const ARKRET_MLS_ALGORITHM: &str = "ak.mls.v1";
