//! Grant constraint governance family, capability subject / grant wire
//! records, and the approval workflow mode vocabulary
//! (`grant-constraint.schema.json` / `capability.schema.json`).

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_wire::serde_helpers::canonical_timestamp;
use arkret_wire::{
    AccountId, ActorId, AppletId, DidCoreId, EncryptionProfile, EventId, Facet, GrantId, Hash,
    HistoryAccess, RealmId, Result, SchemaId, WireError, WireResourceSelector, XExtensionMap,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events_payloads::realm::GhostExternalNamespace;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CapabilitySubject {
    Actor(ActorId),
    Condition(ConditionSubjectSelector),
}

/// Claim-based subject predicate from `capability-grant.schema.json#/properties/subject/oneOf/1`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConditionSubjectSelector {
    pub kind: ConditionSubjectSelectorKind,
    pub required_claims: Vec<GrantConstraintClaimRequirement>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionSubjectSelectorKind {
    Condition,
}

/// Grant constraint family discriminator from `grant-constraint.schema.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantConstraintKind {
    Temporal,
    FieldAccess,
    KindRestriction,
    ScopeLimitation,
    AuthorityControl,
    Quota,
    ClaimBased,
    Confidentiality,
}

impl GrantConstraintKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Temporal => "temporal",
            Self::FieldAccess => "field_access",
            Self::KindRestriction => "kind_restriction",
            Self::ScopeLimitation => "scope_limitation",
            Self::AuthorityControl => "authority_control",
            Self::Quota => "quota",
            Self::ClaimBased => "claim_based",
            Self::Confidentiality => "confidentiality",
        }
    }
}

/// Grant constraint effect from `grant-constraint.schema.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantConstraintEffect {
    Allow,
    Deny,
    Quarantine,
    RequireReview,
}

/// Optional specialization discriminator inside a grant constraint family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantConstraintSubkind {
    Claim,
    Approval,
    Rate,
    Resource,
    Encryption,
    Visibility,
    Window,
    EditWindow,
    RedactWindow,
    Session,
    AppletAuthority,
}

/// Quota counting scope from `grant-constraint.schema.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantConstraintScope {
    PerActor,
    PerSpace,
    PerRealm,
    Global,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantConstraintRecurrenceFrequency {
    Daily,
    Weekly,
    Monthly,
    Custom,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantConstraintRecurrenceDay {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

/// Recurrence rule for temporal grant constraints.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantConstraintRecurrence {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub frequency: Option<GrantConstraintRecurrenceFrequency>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub days: arkret_canonical::OptionalField<Vec<GrantConstraintRecurrenceDay>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub window_start: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub window_end: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub timezone: Option<String>,
}

/// Named condition predicate for grant constraints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantConstraintConditionKind {
    ObjectIsOwnedByActor,
    ActorIsAssignee,
    ActorIsController,
    ObjectIsUnencrypted,
    ObjectIsEncrypted,
    Always,
    Never,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantConstraintCondition {
    pub kind: GrantConstraintConditionKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantConstraintSensitiveHandling {
    Redact,
    Hash,
    Omit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantApprovalRelation {
    Responsible,
    Controller,
    Guardian,
    RealmAdmin,
    Custom,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum GrantApprovalThreshold {
    Majority,
    #[default]
    Unanimous,
    Count(std::num::NonZeroU64),
}

impl GrantApprovalThreshold {
    pub fn required_votes(self, eligible_approvers: u64) -> Option<u64> {
        if eligible_approvers == 0 {
            return None;
        }
        let required = match self {
            Self::Majority => eligible_approvers / 2 + 1,
            Self::Unanimous => eligible_approvers,
            Self::Count(count) => count.get(),
        };
        (required <= eligible_approvers).then_some(required)
    }
}

impl Serialize for GrantApprovalThreshold {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Majority => serializer.serialize_str("majority"),
            Self::Unanimous => serializer.serialize_str("unanimous"),
            Self::Count(count) => serializer.serialize_u64(count.get()),
        }
    }
}

impl<'de> Deserialize<'de> for GrantApprovalThreshold {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(value) if value == "majority" => Ok(Self::Majority),
            Value::String(value) if value == "unanimous" => Ok(Self::Unanimous),
            Value::Number(value) => value
                .as_u64()
                .and_then(std::num::NonZeroU64::new)
                .map(Self::Count)
                .ok_or_else(|| {
                    serde::de::Error::custom("approval threshold must be a positive integer")
                }),
            _ => Err(serde::de::Error::custom(
                "approval threshold must be majority, unanimous or a positive integer",
            )),
        }
    }
}

/// Conditional claim requirement in a grant constraint.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantConstraintClaimRequirement {
    pub claim_kind: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub issuer_id: Option<DidCoreId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_issuer_ids: Vec<DidCoreId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub subject_matches_actor: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub value_constraints: BTreeMap<String, Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub organization_id: Option<DidCoreId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
}

#[test]
fn predicate_objects_are_closed_and_claim_value_names_remain_open() {
    use serde_json::json;
    assert!(
        serde_json::from_value::<GrantConstraintRecurrence>(
            json!({"frequency":"daily", "other":true})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<GrantConstraintCondition>(json!({"kind":"always", "other":true}))
            .is_err()
    );
    assert!(
        serde_json::from_value::<GrantConstraintClaimRequirement>(
            json!({"claim_kind":"role", "other":true})
        )
        .is_err()
    );
    let claims: GrantConstraintClaimRequirement = serde_json::from_value(
        json!({"claim_kind":"role", "value_constraints":{"custom_name":"member"}}),
    )
    .unwrap();
    assert_eq!(claims.value_constraints["custom_name"], "member");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobPresignPurpose {
    MediaInline,
    Thumbnail,
    Download,
}

/// Scope limiter for blob presign grants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPresignScope {
    pub allowed_purposes: Vec<BlobPresignPurpose>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_ref_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub realm_ids: Vec<RealmId>,
}

/// Schema extension key for grant constraints.
///
/// `grant-constraint.schema.json` only allows top-level extension fields
/// matching `^x_[a-z][a-z0-9_]{0,63}$`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantConstraintExtensionKey(String);

impl GrantConstraintExtensionKey {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if grant_constraint_extension_key_is_valid(&value) {
            Ok(Self(value))
        } else {
            Err(WireError::Protocol(format!(
                "invalid grant constraint extension key '{value}'"
            )))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl Serialize for GrantConstraintExtensionKey {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for GrantConstraintExtensionKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        if grant_constraint_extension_key_is_valid(&value) {
            Ok(Self(value))
        } else {
            Err(serde::de::Error::custom(format!(
                "invalid grant constraint extension key '{value}'"
            )))
        }
    }
}

fn grant_constraint_extension_key_is_valid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 3 || bytes.len() > 66 || bytes[0] != b'x' || bytes[1] != b'_' {
        return false;
    }
    if !bytes[2].is_ascii_lowercase() {
        return false;
    }
    bytes[3..]
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

/// Identify a previously stored grant which v1 retired as a whole.
pub fn has_retired_session_constraint(value: &Value) -> bool {
    value["constraints"].as_array().is_some_and(|rules| {
        rules
            .iter()
            .any(|rule| rule.get("inactivity_timeout").is_some())
    })
}

/// A channel binding is indivisible; independent membership tests would widen a grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GhostChannelBinding {
    #[serde(with = "arkret_wire::applet_protocol")]
    pub protocol: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub instance_id: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub location_id: String,
    pub strand_id: arkret_wire::StrandId,
}

impl GhostChannelBinding {
    pub fn validate(&self) -> Result<()> {
        GhostExternalNamespace {
            protocol: self.protocol.clone(),
            instance_id: self.instance_id.clone(),
        }
        .validate()?;
        arkret_wire::validate_bounded_non_typed_identifier(&self.location_id, 256)
            .map_err(|reason| WireError::Protocol(reason.into()))
    }
}

fn validate_binding_set<T: PartialEq>(
    bindings: &[T],
    validate: fn(&T) -> Result<()>,
) -> Result<()> {
    if !(1..=256).contains(&bindings.len()) {
        return Err(WireError::Protocol("invalid Ghost binding count".into()));
    }
    for (index, binding) in bindings.iter().enumerate() {
        validate(binding)?;
        if bindings[..index].contains(binding) {
            return Err(WireError::Protocol("duplicate Ghost binding".into()));
        }
    }
    Ok(())
}

/// Strong wire DTO for `grant-constraint.schema.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GrantConstraint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_wire::deserialize_optional_bounded_non_typed_identifier")]
    pub constraint_id: Option<String>,
    pub constraint_kind: GrantConstraintKind,
    pub effect: GrantConstraintEffect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub constraint_subkind: Option<GrantConstraintSubkind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applies_to_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub not_before: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub recurrence: Option<GrantConstraintRecurrence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_session_duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub message_edit_window_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub message_redact_window_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub redact_after_window_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub condition: Option<GrantConstraintCondition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_write_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_write_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_read_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_read_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub sensitive_handling: Option<GrantConstraintSensitiveHandling>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_object_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_object_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_space_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_space_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_facets: Vec<Facet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_facets: Vec<Facet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_strand_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_strand_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_space_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_space_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifiers")]
    pub allowed_session_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_relation_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_from_container_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_to_container_refs: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub active_strand_count_override_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_tracks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_tracks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub blob_presign_scope: Option<BlobPresignScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_data_labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_authority_depth: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub authority_regrant_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub applet_id: Option<AppletId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub executed_by: Option<ActorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub registration_epoch: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub ghost_external_namespace: Option<GhostExternalNamespace>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub blob_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub blob_presign_max_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_total_blob_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_artifact_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_operation_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub period_ms: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub burst_operation_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub constraint_scope: Option<GrantConstraintScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_resource_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub resource_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub approval_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_principal_ids: Vec<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub approval_relation: Option<GrantApprovalRelation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub approval_threshold: Option<GrantApprovalThreshold>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_claims: Vec<GrantConstraintClaimRequirement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_claim_issuer_ids: Vec<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub claim_refresh_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub claim_max_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_history_access_values: Vec<HistoryAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub redacted_history_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub encryption_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub min_encryption_level: Option<EncryptionProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub plaintext_fallback_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub audit_trail_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub key_rotation_period_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_key_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub key_backup_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_key_issuer_ids: Vec<DidCoreId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_managed_actor_roles: Vec<ManagedActorRole>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub grantee_join_commit_id: Option<arkret_wire::StreamCommitId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub allowed_channel_bindings: Option<Vec<GhostChannelBinding>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub ghost_lookup_namespaces: Option<Vec<GhostExternalNamespace>>,
    #[serde(default, flatten, skip_serializing_if = "XExtensionMap::is_empty")]
    pub extensions: XExtensionMap,
}

impl GrantConstraint {
    /// Reject grants that would require an approval on an action without
    /// a registered evidence carrier, before persisting the grant.
    pub fn validate_approval_actions(&self, actions: &[String]) -> Result<()> {
        if self.approval_required != Some(true) {
            return Ok(());
        }
        for action in actions {
            if !self.applies_to_actions.is_empty() && !self.applies_to_actions.contains(action) {
                continue;
            }
            if arkret_wire::CapabilityActionId::from_wire(action)
                .and_then(arkret_schema::approval_evidence_carrier_for_action)
                .is_none()
            {
                return Err(WireError::ProtocolCode {
                    code: arkret_wire::ErrorCode::SchemaViolation,
                    message: format!("approval_carrier_unregistered: {action}"),
                });
            }
        }
        Ok(())
    }

    /// Validate the scoped identifiers before using a directly constructed constraint.
    pub fn validate_identifiers(&self) -> Result<()> {
        if self.grantee_join_commit_id.is_some()
            && (self.constraint_kind != GrantConstraintKind::ScopeLimitation
                || self.effect != GrantConstraintEffect::Allow
                || self.constraint_subkind.is_some()
                || !self.applies_to_actions.is_empty())
        {
            return Err(WireError::Protocol(
                "member-origin grant lacks an exact current join constraint".into(),
            ));
        }
        for identifier in self
            .constraint_id
            .as_deref()
            .into_iter()
            .chain(self.allowed_session_ids.iter().map(String::as_str))
        {
            arkret_wire::validate_bounded_non_typed_identifier(identifier, 256)
                .map_err(|reason| WireError::Protocol(reason.into()))?;
        }
        if self.allowed_channel_bindings.is_some() || self.ghost_lookup_namespaces.is_some() {
            if self.constraint_kind != GrantConstraintKind::AuthorityControl
                || self.constraint_subkind != Some(GrantConstraintSubkind::AppletAuthority)
                || self.applet_id.is_none()
                || self.executed_by.is_none()
                || self.registration_epoch.is_none()
            {
                return Err(WireError::Protocol(
                    "Ghost bindings require exact Applet authority".into(),
                ));
            }
            if let Some(channels) = &self.allowed_channel_bindings {
                validate_binding_set(channels, GhostChannelBinding::validate)?;
            }
            if let Some(namespaces) = &self.ghost_lookup_namespaces {
                validate_binding_set(namespaces, GhostExternalNamespace::validate)?;
            }
        }
        if let Some(namespace) = &self.ghost_external_namespace {
            if self.constraint_subkind != Some(GrantConstraintSubkind::AppletAuthority) {
                return Err(WireError::Protocol(
                    "Ghost namespace requires an applet_authority constraint".into(),
                ));
            }
            namespace.validate()?;
        }
        Ok(())
    }

    /// Check the channel ceiling in addition to native parent/child authority checks.
    pub fn permits_gateway_child(&self, child: &Self) -> bool {
        let (Some(parent), Some(requested)) = (
            &self.allowed_channel_bindings,
            &child.allowed_channel_bindings,
        ) else {
            return false;
        };
        self.validate_identifiers().is_ok()
            && child.validate_identifiers().is_ok()
            && self.applet_id == child.applet_id
            && self.registration_epoch == child.registration_epoch
            && child.ghost_lookup_namespaces.is_none()
            && requested.iter().all(|binding| parent.contains(binding))
    }

    pub const SCHEMA: &'static str = SchemaId::GRANT_CONSTRAINT_V1;
    pub fn new(constraint_kind: GrantConstraintKind, effect: GrantConstraintEffect) -> Self {
        Self {
            constraint_id: None,
            grantee_join_commit_id: None,
            constraint_kind,
            effect,
            constraint_subkind: None,
            applies_to_actions: Vec::new(),
            not_before: None,
            expires_at: None,
            recurrence: None,
            max_duration_ms: None,
            max_session_duration_ms: None,
            message_edit_window_ms: None,
            message_redact_window_ms: None,
            redact_after_window_allowed: None,
            condition: None,
            allowed_write_fields: Vec::new(),
            denied_write_fields: Vec::new(),
            allowed_read_fields: Vec::new(),
            denied_read_fields: Vec::new(),
            sensitive_fields: Vec::new(),
            sensitive_handling: None,
            allowed_object_kinds: Vec::new(),
            denied_object_kinds: Vec::new(),
            allowed_space_kinds: Vec::new(),
            denied_space_kinds: Vec::new(),
            allowed_facets: Vec::new(),
            denied_facets: Vec::new(),
            allowed_strand_ids: Vec::new(),
            denied_strand_ids: Vec::new(),
            allowed_space_ids: Vec::new(),
            denied_space_ids: Vec::new(),

            allowed_session_ids: Vec::new(),
            allowed_relation_kinds: Vec::new(),
            allowed_from_container_refs: Vec::new(),
            allowed_to_container_refs: Vec::new(),
            active_strand_count_override_allowed: None,
            allowed_tracks: Vec::new(),
            denied_tracks: Vec::new(),
            blob_presign_scope: None,
            allowed_data_labels: Vec::new(),
            allowed_endpoints: Vec::new(),
            max_authority_depth: None,
            authority_regrant_allowed: None,
            allowed_managed_actor_roles: Vec::new(),
            applet_id: None,
            executed_by: None,
            registration_epoch: None,
            ghost_external_namespace: None,
            allowed_channel_bindings: None,
            ghost_lookup_namespaces: None,
            blob_max_bytes: None,
            blob_presign_max_ttl_ms: None,
            max_total_blob_bytes: None,
            max_artifact_bytes: None,
            max_operation_count: None,
            period_ms: None,
            burst_operation_count: None,
            constraint_scope: None,
            max_resource_count: None,
            resource_kind: None,
            approval_required: None,
            approval_principal_ids: Vec::new(),
            approval_relation: None,
            timeout_ms: None,
            approval_threshold: None,
            required_claims: Vec::new(),
            trusted_claim_issuer_ids: Vec::new(),
            claim_refresh_required: None,
            claim_max_age_ms: None,
            allowed_history_access_values: Vec::new(),
            redacted_history_allowed: None,
            encryption_required: None,
            min_encryption_level: None,
            plaintext_fallback_allowed: None,
            audit_trail_required: None,
            key_rotation_period_ms: None,
            max_key_age_ms: None,
            key_backup_required: None,
            approved_key_issuer_ids: Vec::new(),
            extensions: XExtensionMap::default(),
        }
    }

    pub fn authority_control(max_authority_depth: u64, authority_regrant_allowed: bool) -> Self {
        let mut constraint = Self::new(
            GrantConstraintKind::AuthorityControl,
            GrantConstraintEffect::Allow,
        );
        constraint.max_authority_depth = Some(max_authority_depth);
        constraint.authority_regrant_allowed = Some(authority_regrant_allowed);
        constraint
    }

    /// Build the canonical Applet install grant binding from
    /// `constraint-schema.md` §7.3.
    pub fn applet_authority(
        applet_id: AppletId,
        executed_by: ActorId,
        registration_epoch: Hash,
    ) -> Self {
        let mut constraint = Self::new(
            GrantConstraintKind::AuthorityControl,
            GrantConstraintEffect::Allow,
        );
        constraint.constraint_subkind = Some(GrantConstraintSubkind::AppletAuthority);
        constraint.applet_id = Some(applet_id);
        constraint.executed_by = Some(executed_by);
        constraint.registration_epoch = Some(registration_epoch);
        constraint
    }
}

#[cfg(test)]
mod lookup_tests {
    #[test]
    fn retired_constraint_keys_are_rejected_even_on_valid_grants() {
        let grant = GrantConstraint::authority_control(1, true);
        for (field, value) in [
            ("evaluation_class", serde_json::json!("grant_local")),
            ("approval_mode", serde_json::json!("before_commit")),
            ("expires_after_ms", serde_json::json!(3600)),
            ("authority_path_ids", serde_json::json!([])),
            ("authority_scope", serde_json::json!("same_scope")),
            ("controller_approval_required", serde_json::json!(true)),
            ("guardian_approval_required", serde_json::json!(true)),
            ("accountability_required", serde_json::json!(true)),
        ] {
            let mut wire = serde_json::to_value(&grant).unwrap();
            wire[field] = value;
            assert!(
                serde_json::from_value::<GrantConstraint>(wire).is_err(),
                "{field}"
            );
        }
    }
    use super::*;

    #[test]
    fn ghost_lookup_is_independent_and_non_delegable() {
        let service = ActorId::service(DidCoreId::new("ak:did_core:web:bridge.example").unwrap());
        let mut binding = GrantConstraint::applet_authority(
            AppletId::new("ak:applet:01904100-0000-7000-8000-000000000001").unwrap(),
            service.clone(),
            Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        );
        binding.ghost_lookup_namespaces = Some(vec![GhostExternalNamespace {
            protocol: "slack".into(),
            instance_id: "T123".into(),
        }]);
        let subject = CapabilitySubject::Actor(service);
        let resolve = arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE.to_owned();
        let create = arkret_wire::CapabilityActionId::REALM_GHOST_CREATE.to_owned();
        let check = |actions: &[String], constraints: &[GrantConstraint]| {
            validate_ghost_lookup(actions, &subject, constraints)
        };
        let direct = std::slice::from_ref(&binding);
        assert!(check(std::slice::from_ref(&resolve), direct).is_ok());
        assert!(check(std::slice::from_ref(&create), direct).is_err());
        assert!(check(&[create, resolve.clone()], direct).is_err());
        assert!(check(std::slice::from_ref(&resolve), &[]).is_err());
        let actions = [resolve];
        let mut terminal = GrantConstraint::authority_control(0, false);
        assert!(check(&actions, &[binding.clone(), terminal.clone()]).is_ok());
        terminal.authority_regrant_allowed = None;
        assert!(check(&actions, &[binding.clone(), terminal.clone()]).is_ok());
        assert!(check(&actions, &[binding.clone(), terminal.clone(), terminal]).is_err());
        for bad in [
            GrantConstraint::authority_control(1, false),
            GrantConstraint::authority_control(0, true),
        ] {
            assert!(check(&actions, &[binding.clone(), bad]).is_err());
        }
    }
}

/// One entry of a grant's `issuer_authority_refs[]`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IssuerAuthorityRef {
    /// Controller-bounded execution source. It requires current ownership and
    /// exact join generations and must never be used as a regrant parent.
    OwnedAgent {
        realm_id: RealmId,
        controller_account_id: AccountId,
        controller_join_event_id: EventId,
        agent_join_event_id: EventId,
    },
    /// A grant the issuer holds. The issuer MUST be its subject and the ref
    /// MUST be active when the child is evaluated.
    Grant { grant_id: GrantId },
    /// A Realm authority root accepted by the governing Station. The current
    /// result revision used at acceptance is Station-local state, not wire.
    RealmRoot {
        realm_id: RealmId,
        #[serde(rename = "authority_event_id")]
        authority_event_ref: EventId,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        authority_generation: u64,
    },
}

impl IssuerAuthorityRef {
    /// The grant id this ref names, if it is a grant edge.
    #[must_use]
    pub fn grant_id(&self) -> Option<&str> {
        match self {
            Self::Grant { grant_id } => Some(grant_id.as_str()),
            Self::RealmRoot { .. } | Self::OwnedAgent { .. } => None,
        }
    }

    /// The authority generation this ref is anchored to, if it is a root.
    #[must_use]
    pub fn authority_generation(&self) -> Option<u64> {
        match self {
            Self::RealmRoot {
                authority_generation,
                ..
            } => Some(*authority_generation),
            Self::Grant { .. } | Self::OwnedAgent { .. } => None,
        }
    }
}

/// Identity of one committed authority source reached by a grant.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthorityRootRef {
    OwnedAgent {
        realm_id: RealmId,
        controller_account_id: AccountId,
        controller_join_event_id: EventId,
        agent_join_event_id: EventId,
    },
    RealmRoot {
        realm_id: RealmId,
        #[serde(rename = "authority_event_id")]
        authority_event_ref: EventId,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        authority_generation: u64,
    },
}

/// Reducer-derived lifecycle state of one capability grant current result.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityGrantStatus {
    Active,
    Revoked,
    Relinquished,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityGrant {
    pub id: GrantId,
    pub schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    #[serde(rename = "issuer_actor_id")]
    pub issuer_id: ActorId,
    pub subject: CapabilitySubject,
    pub actions: Vec<String>,
    pub resources: Vec<WireResourceSelector>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub constraints: arkret_canonical::OptionalField<Vec<GrantConstraint>>,
    #[serde(with = "canonical_timestamp")]
    pub issued_at: Timestamp,
    /// Station-derived lifecycle state. Producers cannot author this member;
    /// it is present on the materialized capability-grant current result.
    pub status: CapabilityGrantStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub updated_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub revoked_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub revoked_at: Option<Timestamp>,
    /// The authority this grant was issued under (`capabilities.md` §10).
    /// A `realm_root` entry is a rooted terminal; a `grant` entry is an edge.
    /// v1 has one grant shape, so this is the only thing that distinguishes a
    /// root controller's grant from a member re-granting what it holds.
    // Required by capability-grant.schema.json#/properties/subject/oneOf/1.  Do not add `default`
    // or `skip_serializing_if`: doing so lets a strongly typed grant silently
    // deserialize or serialize without its authority root/parent edge.
    pub issuer_authority_refs: Vec<IssuerAuthorityRef>,
    /// Absolute distance from a committed authority source. An owned Agent
    /// execution source has depth one and grants no Realm root control.
    pub authority_depth: u64,
    /// The single authority source shared by every accepted parent. An owned
    /// Agent source remains distinct from Realm root control and is terminal.
    /// This member is reducer-derived and absent from the create body.
    pub authority_root_ref: AuthorityRootRef,
}

pub(crate) fn validate_ghost_lookup(
    actions: &[String],
    subject: &CapabilitySubject,
    constraints: &[GrantConstraint],
) -> Result<()> {
    let resolve = arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE;
    let mut lookup = constraints
        .iter()
        .filter(|c| c.ghost_lookup_namespaces.is_some());
    let binding = lookup.next();
    if !actions.iter().any(|action| action == resolve) && binding.is_none() {
        return Ok(());
    }
    let invalid = || WireError::Protocol("invalid direct Ghost lookup authority".into());
    let binding = binding.ok_or_else(invalid)?;
    if actions.len() != 1
        || actions[0] != resolve
        || lookup.next().is_some()
        || binding.effect != GrantConstraintEffect::Allow
        || !matches!(subject, CapabilitySubject::Actor(actor @ ActorId::Service { .. }) if Some(actor) == binding.executed_by.as_ref())
        || constraints
            .iter()
            .filter(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority))
            .count()
            != 1
        || {
            let mut controls = constraints.iter().filter(|c| {
                c.constraint_kind == GrantConstraintKind::AuthorityControl
                    && c.constraint_subkind.is_none()
            });
            controls.next().is_some_and(|c| {
                c.effect != GrantConstraintEffect::Allow
                    || c.max_authority_depth != Some(0)
                    || c.authority_regrant_allowed.unwrap_or(false)
                    || !c.allowed_managed_actor_roles.is_empty()
            }) || controls.next().is_some()
        }
    {
        return Err(invalid());
    }
    binding.validate_identifiers()
}

impl CapabilityGrant {
    pub fn validate_ghost_lookup_authority(&self) -> Result<()> {
        validate_ghost_lookup(&self.actions, &self.subject, &self.constraints)
    }

    /// Validate reducer-owned authority metadata without reconstructing old
    /// Events or treating the original accepted source as current permission.
    pub fn validate_authority_shape(&self) -> Result<()> {
        self.validate_ghost_lookup_authority()?;
        for constraint in &self.constraints {
            constraint.validate_approval_actions(&self.actions)?;
        }
        if !(1..=4).contains(&self.authority_depth) || self.issuer_authority_refs.is_empty() {
            return Err(WireError::Protocol(
                "invalid capability authority depth or empty source".into(),
            ));
        }
        let root_realm = match &self.authority_root_ref {
            AuthorityRootRef::RealmRoot { realm_id, .. }
            | AuthorityRootRef::OwnedAgent { realm_id, .. } => realm_id,
        };
        if self.realm_id.as_ref() != Some(root_realm) {
            return Err(WireError::Protocol(
                "capability authority root belongs to another Realm".into(),
            ));
        }
        for reference in &self.issuer_authority_refs {
            match (reference, &self.authority_root_ref) {
                (IssuerAuthorityRef::Grant { .. }, AuthorityRootRef::RealmRoot { .. }) => {}
                (
                    IssuerAuthorityRef::RealmRoot {
                        realm_id,
                        authority_event_ref,
                        authority_generation,
                    },
                    AuthorityRootRef::RealmRoot {
                        realm_id: root_realm,
                        authority_event_ref: root_event,
                        authority_generation: root_generation,
                    },
                ) if realm_id == root_realm
                    && authority_event_ref == root_event
                    && authority_generation == root_generation => {}
                (
                    IssuerAuthorityRef::OwnedAgent {
                        realm_id,
                        controller_account_id,
                        controller_join_event_id,
                        agent_join_event_id,
                    },
                    AuthorityRootRef::OwnedAgent {
                        realm_id: root_realm,
                        controller_account_id: root_controller,
                        controller_join_event_id: root_controller_join,
                        agent_join_event_id: root_agent_join,
                    },
                ) if realm_id == root_realm
                    && controller_account_id == root_controller
                    && controller_join_event_id == root_controller_join
                    && agent_join_event_id == root_agent_join
                    && self.issuer_authority_refs.len() == 1
                    && self.authority_depth == 1 => {}
                _ => {
                    return Err(WireError::Protocol(
                        "capability source disagrees with its unique root".into(),
                    ));
                }
            }
        }
        if matches!(self.authority_root_ref, AuthorityRootRef::OwnedAgent { .. })
            && !self.constraints.iter().any(|constraint| {
                constraint.constraint_kind == GrantConstraintKind::AuthorityControl
                    && constraint.constraint_subkind.is_none()
                    && constraint.max_authority_depth == Some(0)
                    && constraint.authority_regrant_allowed == Some(false)
            })
        {
            return Err(WireError::Protocol(
                "owned Agent authority must remain terminal".into(),
            ));
        }
        Ok(())
    }

    /// Original signer of this dedicated source, independent of current
    /// membership, lifecycle effectiveness or the controller's action rights.
    pub fn owned_agent_issuer(&self) -> Option<&AccountId> {
        self.validate_authority_shape().ok()?;
        let [
            IssuerAuthorityRef::OwnedAgent {
                realm_id,
                controller_account_id,
                ..
            },
        ] = self.issuer_authority_refs.as_slice()
        else {
            return None;
        };
        (self.realm_id.as_ref() == Some(realm_id)
            && self.issuer_id.as_account_id() == Some(controller_account_id))
        .then_some(controller_account_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applet_protocol_tokens_are_checked_before_ghost_authorization() {
        use crate::events_payloads::realm::GhostExternalRef;

        for protocol in [
            "a",
            "s_2.x-y",
            &"a".repeat(64),
            "",
            "Slack",
            "a\n",
            "a/b",
            &"a".repeat(65),
        ] {
            let valid = matches!(protocol, "a" | "s_2.x-y") || protocol == "a".repeat(64);
            let namespace = serde_json::json!({"protocol":protocol,"instance_id":"tenant"});
            let mut identity = namespace.clone();
            identity["external_user_id"] = serde_json::json!("user");
            let mut channel = namespace.clone();
            channel["location_id"] = serde_json::json!("room");
            channel["strand_id"] =
                serde_json::json!("ak:strand:AUOjN8M8xm-W1G1Ve9UR6sHKJh7JPG7bM8ZDnzcGJ2Vh");
            assert_eq!(
                serde_json::from_value::<GhostExternalNamespace>(namespace).is_ok(),
                valid
            );
            assert_eq!(
                serde_json::from_value::<GhostExternalRef>(identity).is_ok(),
                valid
            );
            assert_eq!(
                serde_json::from_value::<GhostChannelBinding>(channel).is_ok(),
                valid
            );
        }
    }

    #[test]
    fn represented_ghost_cannot_receive_a_managed_role_constraint() {
        let control = |roles: Value| {
            serde_json::json!({
                "constraint_kind": "authority_control", "effect": "allow",
                "authority_regrant_allowed": true, "max_authority_depth": 1,
                "allowed_managed_actor_roles": roles,
            })
        };
        assert!(
            serde_json::from_value::<GrantConstraint>(control(serde_json::json!(["bot"]))).is_ok()
        );
        assert!(
            serde_json::from_value::<GrantConstraint>(control(serde_json::json!(["ghost"])))
                .is_err()
        );
        assert!(
            serde_json::from_value::<GrantConstraint>(control(serde_json::json!(["bot", "ghost"])))
                .is_err()
        );
    }

    #[test]
    fn removed_idle_field_is_invalid_even_when_null_or_combined_with_a_hard_limit() {
        for value in [Value::Null, serde_json::json!("PT30M")] {
            assert!(
                serde_json::from_value::<GrantConstraint>(serde_json::json!({
                    "constraint_kind":"temporal", "effect":"allow",
                    "max_session_duration_ms":3_600_000, "inactivity_timeout":value
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn renamed_quota_and_permission_members_are_non_null_without_private_defaults() {
        let rate = serde_json::json!({
            "constraint_kind":"quota", "constraint_subkind":"rate", "effect":"allow",
            "max_operation_count":1, "period_ms":3_600_000, "constraint_scope":"per_actor",
            "burst_operation_count":0
        });
        let constraint: GrantConstraint = serde_json::from_value(rate.clone()).unwrap();
        assert_eq!(constraint.burst_operation_count, Some(0));
        let permission = serde_json::json!({
            "constraint_kind":"scope_limitation", "effect":"allow",
            "active_strand_count_override_allowed":false
        });
        let constraint: GrantConstraint = serde_json::from_value(permission.clone()).unwrap();
        assert_eq!(constraint.active_strand_count_override_allowed, Some(false));
        for (field, mut value) in [
            ("burst_operation_count", rate),
            ("active_strand_count_override_allowed", permission),
        ] {
            value[field] = Value::Null;
            assert!(
                serde_json::from_value::<GrantConstraint>(value).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn approval_carrier_must_exist_for_each_affected_action() {
        use arkret_wire::CapabilityActionId;
        let mut constraint = GrantConstraint::new(
            GrantConstraintKind::ClaimBased,
            GrantConstraintEffect::Allow,
        );
        constraint.constraint_subkind = Some(GrantConstraintSubkind::Approval);
        constraint.approval_required = Some(true);
        let actions = [
            CapabilityActionId::SpaceCreate.as_str().to_owned(),
            CapabilityActionId::RealmNotificationAudit
                .as_str()
                .to_owned(),
        ];
        assert!(constraint.validate_approval_actions(&actions).is_err());
        constraint.applies_to_actions.push(actions[0].clone());
        constraint.validate_approval_actions(&actions).unwrap();
    }

    #[test]
    fn executable_approval_threshold_uses_the_eligible_roster() {
        assert_eq!(GrantApprovalThreshold::default().required_votes(3), Some(3));
        assert_eq!(GrantApprovalThreshold::Majority.required_votes(4), Some(3));
        assert_eq!(GrantApprovalThreshold::Majority.required_votes(0), None);
        let count: GrantApprovalThreshold = serde_json::from_value(serde_json::json!(2)).unwrap();
        assert_eq!(count.required_votes(3), Some(2));
        assert_eq!(count.required_votes(1), None);
        assert_eq!(serde_json::to_value(count).unwrap(), serde_json::json!(2));
        for value in [
            serde_json::json!("quorum"),
            serde_json::json!("custom"),
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            Value::Null,
        ] {
            assert!(serde_json::from_value::<GrantApprovalThreshold>(value).is_err());
        }
    }

    #[test]
    fn producer_moderation_cache_hints_are_not_extension_fields() {
        let mut wire = serde_json::to_value(GrantConstraint::new(
            GrantConstraintKind::AuthorityControl,
            GrantConstraintEffect::Allow,
        ))
        .unwrap();
        wire["depends_on_moderation_state"] = Value::Bool(false);
        assert!(serde_json::from_value::<GrantConstraint>(wire).is_err());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedActorRole {
    Bot,
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for GrantConstraint {
    fn to_schema(
        _components: &mut salvo_oapi::Components,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        salvo_oapi::schema::Ref::new("https://arkret.org/v1/schemas/grant-constraint.schema.json")
            .into()
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ComposeSchema for GrantConstraint {
    fn compose(
        components: &mut salvo_oapi::Components,
        _generics: Vec<salvo_oapi::RefOr<salvo_oapi::schema::Schema>>,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        <Self as salvo_oapi::ToSchema>::to_schema(components)
    }
}
