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
mod object;
pub mod poll;
pub mod preview;
pub mod profile;
pub mod reaction;
pub mod read_receipt;
pub mod realm_settings;
pub mod redaction;
pub mod relation;
pub mod sidecar;
pub mod space;
pub mod strand;

pub use account_data::*;
pub use contact::*;
pub use direct_conversation::*;
pub use mention::*;
pub use message::*;
pub use mimi::*;
pub use poll::*;
pub use preview::*;
pub use profile::*;
pub use reaction::*;
pub use read_receipt::*;
pub use realm_settings::*;
pub use redaction::*;
pub use relation::*;
pub use sidecar::*;
pub use space::*;
pub use strand::*;
