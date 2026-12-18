//! Governance wire shapes: Realm governance payloads, invite addressing and delivery, moderation,
//! grant constraints, and capability wire records. Receive-policy
//! and plaintext-classification shapes live in `arkret-wire`
//! (cross-domain: consumed by governance invite processing and discovery
//! service descriptions).

pub mod accountability;
pub mod peer_contact;
