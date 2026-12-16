//! Stable HTTP bindings for typed federation service operations.

pub const PATH_PEER_KEYS_QUERY: &str = "/_arkret/peer/keys/lookup";
pub const PATH_PEER_MLS_CLAIM_FINALITY: &str = "/_arkret/peer/mls/claim-finality/resolve";
pub const PATH_PEER_MLS_GROUP_STATE_MATERIAL: &str =
    "/_arkret/peer/mls/group-state-material/resolve";
pub const PATH_PEER_MLS_ROSTER_AUTHORITY: &str = "/_arkret/peer/mls/roster-authority/resolve";
pub const PATH_PEER_MLS_RECOVERY_SCOPE_CLEANUP: &str =
    "/_arkret/peer/mls/recovery-scopes/reconcile";
pub const PATH_SELF_KEYPACKAGE_DISPOSAL: &str = "/_arkret/self/keys/keypackage-disposals/resolve";
pub const PATH_SELF_MLS_GROUP_STATE_MATERIAL: &str =
    "/_arkret/self/mls/group-state-material/resolve";
pub const PATH_SELF_MLS_ROSTER_AUTHORITY: &str = "/_arkret/self/mls/roster-authority/resolve";
pub const PATH_SELF_MLS_RECOVERY_SCOPE_CLEANUP: &str =
    "/_arkret/self/mls/recovery-scopes/reconcile";

#[cfg(test)]
mod tests;
