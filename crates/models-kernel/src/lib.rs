//! Arkret v1 protocol kernel domain models.
//!
//! Kernel data types shared across identity verification, authentication,
//! cryptography, MLS state material, and policy evaluation without pulling in
//! extension collaboration payloads or registry domains.

pub mod account_lifecycle;
pub mod account_operations;
pub mod account_status;
pub mod authority_commit;
pub mod content_history;
pub mod content_slots;
pub mod device_messages;
pub mod device_pairing;
pub mod events_payloads;
pub mod exact_current_state;
pub mod governance;
mod internal_prelude;
pub mod mls_group_state_material;
pub mod mls_roster_authority;
pub mod objects;
pub mod principal_operations;
mod serde_absence;
pub mod session_grant_bodies;
pub mod session_grants;
pub mod sidecar_types;

pub use events_payloads::{
    RealmOrganizationAuthorization, RealmOrganizationControlScope, RealmOrganizationIssuerRole,
    RealmOrganizationPayload, RealmOrganizationRelationship, RealmOrganizationStatus,
    SignatureMaterial, realm_organization_statement_signing_bytes,
};
pub use governance::audit::{AccessKind, AuditPolicyAccessPayload};

macro_rules! string_marker {
    ($name:ident, $variant:ident, $wire:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
        pub enum $name {
            #[serde(rename = $wire)]
            $variant,
        }
    };
}

pub(crate) use string_marker;
