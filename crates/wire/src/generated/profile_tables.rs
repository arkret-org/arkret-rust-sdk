// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/content-encryption-registry.json
// Input: registry/keypackage-capability-registry.json
// Input: registry/string-profile-registry.json
// Entries: Registered identifiers only. Membership does not imply runtime support or authorization.

pub const CONTENT_ENCRYPTION_SCHEMES: &[&str] = &["ak.encryption.epoch_content_aead.v1"];
pub const CONTENT_BACKUP_STRATEGIES: &[&str] = &["ak.encryption_backup.epoch_content_roots.v1"];
pub const KEYPACKAGE_CAPABILITIES: &[&str] = &["ak.content.v1", "mimi.content.v1"];
pub const STRING_PROFILES: &[&str] = &[
    "arkret_content_text",
    "arkret_external_string",
    "arkret_human_identifier",
    "arkret_protocol_token",
    "arkret_short_text",
    "arkret_single_line_display_text",
];
