//! Arkret v1 client-side event drafting.
//!
//! Owner of the SDK-local drafting layer that sits *in front of* the wire
//! Event Envelope: typed Event drafts, the local MLS scheduler draft,
//! local reducer projections and MLS scheduler records, the event-draft kind
//! registry, LexoRank-style rank interval arithmetic, and
//! the strand create/tracks-update payload builders. None of these shapes
//! are Arkret v1 wire facts — they materialize into signed [`Event`]s
//! (owned by `arkret-wire`) before touching network, sync, or reducers.
//!
//! [`Event`]: arkret_wire::Event

#[cfg(feature = "extension")]
pub mod bootstrap;

#[cfg(feature = "extension")]
mod accountability;
#[cfg(feature = "extension")]
mod agent;
#[cfg(feature = "extension")]
mod applet;
#[cfg(feature = "extension")]
mod calendar;
mod content_coverage;
mod content_envelopes;
#[cfg(feature = "extension")]
mod content_history;
mod event_admission;
mod event_intent;
mod event_payload;
#[cfg(feature = "extension")]
mod ghost_profile;
#[cfg(feature = "extension")]
mod metadata_send_gate;
mod operation;
#[cfg(feature = "extension")]
mod payloads;
#[cfg(feature = "extension")]
mod rank;
mod registry;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support;
mod typed_event_draft;

#[cfg(feature = "extension")]
pub use accountability::accountability_grant_intent;
#[cfg(feature = "extension")]
pub use agent::{
    AgentLifecycleState, build_agent_deactivate_intent, build_agent_key_authorize_intent,
    build_agent_key_revoke_intent, build_agent_pause_intent, build_agent_resume_intent,
};
#[cfg(feature = "extension")]
pub use applet::AppletBridgeErrorBuilder;
#[cfg(feature = "extension")]
pub use calendar::{RsvpAuthoring, RsvpResponseBranch};
pub use content_coverage::pcr_public_blob_dependencies;
#[cfg(feature = "extension")]
pub use content_envelopes::content_block_plaintext;
pub use content_envelopes::{
    EventContentEnvelope, EventContentEnvelopesExt, validate_cross_station_content_backup_sources,
};
#[cfg(feature = "extension")]
pub use content_history::{
    HistoryContentSelection, event_plain_content_blocks, history_attachment_slots,
    history_content_key_width, select_history_content,
};
pub use event_admission::{decode_event_for_submit, validate_event_for_submit};
pub use event_intent::{EventContentDraft, EventIntent};
#[cfg(feature = "extension")]
pub use event_payload::MessageEventPayload;
pub use event_payload::{
    EVENT_PAYLOAD_BINDINGS, EventPayloadBinding, EventPayloadExt, EventSpec, validate_event_payload,
};
#[cfg(feature = "extension")]
pub use ghost_profile::GhostActorProfileRequest;
#[cfg(feature = "extension")]
pub use metadata_send_gate::{EventMetadataSendGate, EventMetadataSendGateExt};
pub use operation::{
    LocalOperationDraft, LocalOperationSpec, MlsEnvelopeOperationExt, ProjectedEventOperation,
    ProjectionContext, local_operation_spec,
};
#[cfg(feature = "extension")]
pub use payloads::StrandCreateObject;
#[cfg(feature = "extension")]
pub use rank::{
    apply_rank_rebalance, canonical_even_ranks, prepare_rank_rebalance, rank_between,
    rank_exhausted,
};
pub use registry::{
    EventDraftKindConformanceVector, EventDraftKindRegistry, EventDraftKindSpec,
    EventDraftKindValidation, event_draft_kind_conformance_vectors,
};
pub use typed_event_draft::{
    EventAuthoringContext, ExtensionPayloadValidator, TypedEventDraft, ValidatedExtensionPayload,
};

/// Result alias for this crate's fallible drafting operations.
pub type Result<T> = std::result::Result<T, EventDraftError>;

/// Errors surfaced while drafting, validating, or materializing operations.
#[derive(Debug, thiserror::Error)]
pub enum EventDraftError {
    /// Spec-level violation carrying the reason message verbatim.
    #[error("{0}")]
    Protocol(String),

    #[error(transparent)]
    Wire(#[from] arkret_wire::WireError),

    #[error(transparent)]
    Canonical(#[from] arkret_canonical::CanonicalError),

    #[error(transparent)]
    Identifier(#[from] arkret_identifiers::IdentifierError),

    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
