//! Event payload wire shapes grouped by stable protocol domains.
//!
//! Builder functions that need schema validation or event-draft assembly stay
//! in the `arkret` umbrella.

pub mod account_data;
pub mod actor_profile;
pub mod agent;
pub mod audit;
pub mod call;
mod call_current;
pub mod capability;
pub mod consent;
pub mod contact;
pub mod device_identity;
pub mod direct_conversation;
pub mod event_wire;
pub mod join_policy;
pub mod key_backup;
pub mod mention;
pub mod message;
pub mod mimi;
pub mod mls;
pub mod mls_proposal_admission;
pub mod moderation;
pub mod object;
pub mod poll;
pub mod preview;
pub mod profile;
pub mod reaction;
pub mod read_receipt;
pub mod realm;
pub mod redaction;
pub mod registry_state;
pub mod relation;
pub mod sidecar;
pub mod signature;
pub mod space;
pub mod strand;

pub use account_data::*;
pub use actor_profile::*;
pub use capability::*;
pub use consent::*;
pub use contact::*;
pub use device_identity::*;
pub use direct_conversation::*;
pub use join_policy::*;
pub use key_backup::*;
pub use mention::*;
pub use message::*;
pub use mimi::*;
pub use mls::*;
pub use mls_proposal_admission::*;
pub use moderation::*;
pub use object::*;
pub use poll::*;
pub use preview::*;
pub use profile::*;
pub use reaction::*;
pub use read_receipt::*;
pub use realm::*;
pub use redaction::*;
pub use registry_state::*;
pub use relation::*;
pub use sidecar::*;
pub use signature::*;
pub use space::*;
pub use strand::*;
