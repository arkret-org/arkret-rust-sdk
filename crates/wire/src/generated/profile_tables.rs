// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/content-encryption-registry.json
// Input: registry/keypackage-capability-registry.json
// Input: registry/string-profile-registry.json
// Entries: Registered identifiers only. Membership does not imply runtime support or authorization.

pub const AK_ENCRYPTION_EPOCH_CONTENT_AEAD_V1: &str = "ak.encryption.epoch_content_aead.v1";
pub const CONTENT_ENCRYPTION_SCHEMES: &[&str] = &[AK_ENCRYPTION_EPOCH_CONTENT_AEAD_V1];
pub const AK_ENCRYPTION_BACKUP_EPOCH_CONTENT_ROOTS_V1: &str =
    "ak.encryption_backup.epoch_content_roots.v1";
pub const CONTENT_BACKUP_STRATEGIES: &[&str] = &[AK_ENCRYPTION_BACKUP_EPOCH_CONTENT_ROOTS_V1];
pub const AK_CONTENT_V1: &str = "ak.content.v1";
pub const MIMI_CONTENT_V1: &str = "mimi.content.v1";
pub const KEYPACKAGE_CAPABILITIES: &[&str] = &[AK_CONTENT_V1, MIMI_CONTENT_V1];
pub const STRING_PROFILES: &[&str] = &[
    "arkret_content_text",
    "arkret_external_string",
    "arkret_human_identifier",
    "arkret_protocol_token",
    "arkret_short_text",
    "arkret_single_line_display_text",
];
