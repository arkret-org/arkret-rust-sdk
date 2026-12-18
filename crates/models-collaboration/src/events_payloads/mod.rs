//! Event payload wire shapes grouped by stable protocol domains.
//!
//! Builder functions that need schema validation or event-draft assembly stay
//! in the `arkret` umbrella.

pub mod account_data;
pub mod agent;
pub mod call;
mod call_current;
pub mod contact;
pub mod direct_conversation;
pub mod event_wire;
pub mod mention;
pub mod message;
pub mod mimi;
pub mod object;
pub mod poll;
pub mod preview;
pub mod profile;
pub mod reaction;
pub mod read_receipt;
pub mod realm;
pub mod redaction;
pub mod relation;
pub mod sidecar;
pub mod space;
pub mod strand;

pub use account_data::*;
pub use arkret_models_kernel::events_payloads::actor_profile::*;
pub use arkret_models_kernel::events_payloads::capability::*;
pub use arkret_models_kernel::events_payloads::consent::*;
pub use arkret_models_kernel::events_payloads::device_identity::*;
pub use arkret_models_kernel::events_payloads::join_policy::*;
pub use arkret_models_kernel::events_payloads::key_backup::*;
pub use arkret_models_kernel::events_payloads::mls::*;
pub use arkret_models_kernel::events_payloads::mls_proposal_admission::*;
pub use arkret_models_kernel::events_payloads::moderation::*;
pub use arkret_models_kernel::events_payloads::registry_state::*;
pub use arkret_models_kernel::events_payloads::signature::*;
pub use contact::*;
pub use direct_conversation::*;
pub use mention::*;
pub use message::*;
pub use mimi::*;
pub use object::*;
pub use poll::*;
pub use preview::*;
pub use profile::*;
pub use reaction::*;
pub use read_receipt::*;
pub use realm::*;
pub use redaction::*;
pub use relation::*;
pub use sidecar::*;
pub use space::*;
pub use strand::*;
