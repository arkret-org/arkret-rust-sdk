//! Applet package, registration, namespace, endpoint, and webhook wire contracts.
//!
//! Includes the package / registration-epoch aggregates (`AppletPackage`,
//! `AppletRegistrationEpochTranscript`, `AppletRegistrationEpochEvidence`),
//! which bind the DID document (`arkret-models-identity`) and the widget
//! declaration (`crate::Widget`). Event materialization belongs to
//! `arkret-event-draft`; this crate owns only the wire contracts and their
//! type-local invariants.

mod command_catalog;
mod configuration;
mod delivery_authentication;
mod ghost;

mod namespace_match;
mod registration;
pub use command_catalog::*;
pub use configuration::*;
pub use delivery_authentication::*;
pub use ghost::*;
pub use namespace_match::*;
pub use registration::*;

mod realm_actor;
pub use realm_actor::*;

mod realm_actor_material;
pub use realm_actor_material::*;
mod realm_ghost_material;
pub use realm_ghost_material::*;
