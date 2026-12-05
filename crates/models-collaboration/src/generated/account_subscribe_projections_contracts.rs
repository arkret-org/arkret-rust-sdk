// @generated; do not edit by hand.
// Generator: tools/generate-closed-models.py
//
// Input: schemas/account-subscribe-frame.schema.json
// sha256=7e63865ce7f77068c5655c27f2a8bcaf17ccdedbbc4d3c7cf399840f97fee775
//
// Input: schemas/common-ids.schema.json
// sha256=ae6baf950ed498eca1dd09dead1981d034269b2a6621d17e38826870ecf86bc3
//
// Bindings: tools/closed-model-bindings.json
// sha256=9eaea0878b0b9830c9388a40c86886d508a2dcec27b5d8620fdf8f48f7200333

/// Counterpart: `account-subscribe-frame.schema.json#/$defs/member_roster`.
/// Counterpart for
/// `account-subscribe-frame.schema.json#/$defs/member_roster`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberRoster {
    pub entries: Vec<MemberRosterEntry>,
    pub limited: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub next_cursor: Option<Cursor>,
}

/// Counterpart: `account-subscribe-frame.schema.json#/$defs/member_roster_entry`.
/// Counterpart for
/// `account-subscribe-frame.schema.json#/$defs/member_roster_entry`.
///
/// The schema's `dependentRequired` block is the entry's whole privacy rule:
/// inline identity Events, handle-claim digests, inline handle claims and the
/// truncation flag are all linkable to one member, so each one may appear only
/// when `subject_account_id` is already disclosed. [`Self::validate`] enforces
/// that, so an entry that reaches a caller has never leaked a subject through
/// a side channel the projection itself declined to disclose.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberRosterEntry {
    pub actor_id: ActorId,
    pub membership: MemberRosterMembership,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub subject_account_id: Option<AccountId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_event_ids: Vec<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub member_display_state_digest: Option<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub identity_events: Option<Vec<Event>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub handle_claim_digests: Option<Vec<Hash>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub handle_claims: Option<Vec<HandleClaim>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub handle_claims_limited: Option<bool>,
}

/// Counterpart:
/// `account-subscribe-frame.schema.json#/$defs/agent_runtime_approval_notification_data`.
/// Counterpart for
/// `account-subscribe-frame.schema.json#/$defs/agent_runtime_approval_notification_data`.
///
/// This is the `upsert` payload of the Agent runtime approval branch of one
/// `notification_delta`, selected by an `ak:notification:<uuidv7>` delta id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeApprovalNotificationData {
    pub approval_request_id: AgentRuntimeApprovalRequestId,
    pub agent_id: DidCoreId,
    #[serde(with = "canonical_timestamp")]
    pub requested_at: DateTime<Utc>,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
}
