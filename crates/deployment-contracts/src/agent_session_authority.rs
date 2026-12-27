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

/// Issuer-clock boundary of an exact scope decision. It is not a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentIssuanceBudgetResult {
    NotApplicable,
    MissingEvidence,
    Bounded {
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        recompute_at: arkret_canonical::Timestamp,
    },
}

impl AgentIssuanceBudgetResult {
    /// Apply only to already satisfied, independent paths for one action and resource.
    /// An empty path set cannot justify an unrestricted result.
    pub fn alternatives(
        paths: impl IntoIterator<Item = Option<arkret_canonical::Timestamp>>,
    ) -> Self {
        let mut latest = None;
        for deadline in paths {
            let Some(end) = deadline else {
                return Self::NotApplicable;
            };
            latest = Some(latest.map_or(end, |old: arkret_canonical::Timestamp| old.max(end)));
        }
        latest.map_or(Self::MissingEvidence, |recompute_at| Self::Bounded {
            recompute_at,
        })
    }

    /// Conjoin required scope decisions and parent ceilings.
    #[must_use]
    pub fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::MissingEvidence, _) | (_, Self::MissingEvidence) => Self::MissingEvidence,
            (Self::NotApplicable, result) | (result, Self::NotApplicable) => result,
            (Self::Bounded { recompute_at: a }, Self::Bounded { recompute_at: b }) => {
                Self::Bounded {
                    recompute_at: a.min(b),
                }
            }
        }
    }

    /// Called only while holding the issuer ledger lock, before irreversible acceptance.
    pub fn admits_at(self, issuer_now: arkret_canonical::Timestamp) -> bool {
        match self {
            Self::NotApplicable => true,
            Self::MissingEvidence => false,
            Self::Bounded { recompute_at } => {
                arkret_wire::ProtocolTimeToleranceScenario::AgentIssuanceBudget
                    .before_expiry(issuer_now, recompute_at)
            }
        }
    }
}

/// A bounded projection from one current source snapshot. It cannot authorize
/// a later content operation, bypass a profile gate or expand a predecessor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSessionAuthorityView {
    pub binding: AgentSessionAuthorityRequest,
    pub budget_result: AgentIssuanceBudgetResult,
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
    /// Gate the exact preflight result after waiting for the issuer lock.
    pub fn admits_issuance_at(
        &self,
        request: &AgentSessionAuthorityRequest,
        issuer_now: arkret_canonical::Timestamp,
    ) -> bool {
        self.matches_request(request)
            && self.budget_result.admits_at(issuer_now)
            && request.issuance_budget.as_ref().is_some_and(|budget| {
                budget.started_at <= budget.checked_at
                    && budget.checked_at <= issuer_now
                    && issuer_now < budget.expires_at
            })
    }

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

#[cfg(test)]
mod tests {
    use arkret_canonical::Timestamp;

    use super::AgentIssuanceBudgetResult as Budget;

    fn at(ms: i64) -> Timestamp {
        Timestamp::from_millisecond(ms).unwrap()
    }

    #[test]
    fn bounded_recompute_time_uses_canonical_milliseconds() {
        let bounded = Budget::Bounded {
            recompute_at: at(1000),
        };
        let mut value = serde_json::to_value(bounded).unwrap();
        assert_eq!(value["recompute_at"], "1970-01-01T00:00:01.000Z");
        assert_eq!(
            serde_json::from_value::<Budget>(value.clone()).unwrap(),
            bounded
        );
        value["recompute_at"] = "1970-01-01T00:00:01Z".into();
        assert!(serde_json::from_value::<Budget>(value).is_err());
    }

    #[test]
    fn independent_allows_do_not_extend_other_scopes() {
        let read = Budget::alternatives([Some(at(110000)), Some(at(130000))]);
        let write = Budget::alternatives([Some(at(110000))]);
        assert!(read.admits_at(at(111000)));
        assert!(!write.admits_at(at(111000)));
        let decision = read.intersect(write);
        assert!(decision.admits_at(at(109900)));
        assert!(!decision.admits_at(at(110000)));
        assert!(!decision.admits_at(at(110100)));
        assert!(
            !read
                .intersect(Budget::MissingEvidence)
                .admits_at(at(100000))
        );
        assert_eq!(Budget::alternatives([]), Budget::MissingEvidence);
        assert_eq!(Budget::alternatives([None]), Budget::NotApplicable);
    }
}
