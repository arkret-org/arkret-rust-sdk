//! Deployment-local source supply; never an Arkret operation or evidence carrier.

use arkret_identifiers::{EventId, Hash, RealmId, StrandId};
use arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope;
use arkret_wire::{AccountId, DidUrl};
use serde::{Deserialize, Serialize};

pub const AGENT_SESSION_AUTHORITY_PATH: &str =
    "/_coland/account-authority/agent-session-authority/read";

/// Issuer-owned anchors for the exact reservation or predecessor being qualified.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIssuanceBudget {
    pub grant_id: arkret_identifiers::SessionGrantId,
    pub audience_id: arkret_identifiers::DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub started_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub checked_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
}

/// Called only after this deployment's Account Authority authenticates the
/// holder and canonical issue/refresh intent. The Station owns source facts;
/// the Authority owns proof verification and the issuer ledger transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSessionAuthorityRequest {
    pub agent_account_id: AccountId,
    pub controller_account_id: AccountId,
    pub agent_key_authorization_ref: EventId,
    pub verification_method: DidUrl,
    pub intent_digest: Hash,
    pub requested_scope: Vec<String>,
    pub resource_scope: RequestedAgentSessionGrantScope,
    pub approval_evidence_refs: Vec<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub issuance_budget: Option<AgentIssuanceBudget>,
}

/// A bounded projection from one current source snapshot. It cannot authorize
/// a later content operation, bypass a profile gate or expand a predecessor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSessionAuthorityView {
    pub binding: AgentSessionAuthorityRequest,
    pub granted_scope: Vec<String>,
    pub approval_required: bool,
    pub realm_ids: Vec<RealmId>,
    pub strand_ids: Vec<StrandId>,
    pub allowed_tracks: Vec<String>,
    pub allowed_data_labels: Vec<String>,
    pub allowed_endpoints: Vec<String>,
    pub capability_grant_refs: Vec<arkret_identifiers::GrantId>,
    pub policy_refs: Vec<String>,
}

impl AgentSessionAuthorityView {
    /// Exact internal binding is additional to authenticated channel ownership.
    pub fn matches_request(&self, request: &AgentSessionAuthorityRequest) -> bool {
        match (
            arkret_canonical::canonical_json_bytes(&self.binding),
            arkret_canonical::canonical_json_bytes(request),
        ) {
            (Ok(actual), Ok(expected)) => actual == expected,
            _ => false,
        }
    }
}
