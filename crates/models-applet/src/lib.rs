//! Arkret v1 Applet registration, installation and managed-actor contracts.
//!
//! This crate owns the Applet wire definitions, webhook and gateway
//! exchanges, and cross-domain exact-current reader aggregates. It depends
//! on the underlying domain models; those data crates do not depend on it.

pub mod applet;
pub mod applet_audit_payload;
pub mod applet_install_plan;
pub mod applet_installation_authority;
pub mod applet_models;
pub mod artifacts_applet;
pub mod exact_current_state;
pub mod managed_actor_resolution_update;
pub mod realm_actor_content_backup;

pub use applet::*;
pub use applet_audit_payload::*;
pub use applet_install_plan::*;
pub use applet_models::*;
pub use artifacts_applet::*;
pub use managed_actor_resolution_update::*;
pub use realm_actor_content_backup::*;
