//! Relation event payloads.

use crate::internal_prelude::*;
use crate::objects::relation::{RelationDefinition, RelationPrimaryConflictDomain};

fn schema_violation<T>(message: impl Into<String>) -> Result<T> {
    Err(WireError::Protocol(format!(
        "schema_violation: {}",
        message.into()
    )))
}

fn relation_update_path_allowed(path: &str) -> bool {
    path == "encrypted_fields"
        || ["rank", "fields"]
            .iter()
            .any(|root| path == *root || path.starts_with(&format!("{root}.")))
}

fn deserialize_required_nullable_commit_id<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<StreamCommitId>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<StreamCommitId>::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationCreatePayloadWire {
    primary_conflict_domain: RelationPrimaryConflictDomain,
    #[serde(deserialize_with = "deserialize_required_nullable_commit_id")]
    expected_commit_id: Option<StreamCommitId>,
    relation: RelationDefinition,
}

impl RelationCreatePayload {
    pub fn try_new(
        primary_conflict_domain: RelationPrimaryConflictDomain,
        expected_commit_id: Option<StreamCommitId>,
        relation: RelationDefinition,
    ) -> Result<Self> {
        let payload = Self {
            primary_conflict_domain,
            expected_commit_id,
            relation,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("relation create payload serialize: {err}")))
    }

    pub fn validate(&self) -> Result<()> {
        self.primary_conflict_domain
            .validate_for_definition(&self.relation)
    }
}

impl<'de> Deserialize<'de> for RelationCreatePayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = RelationCreatePayloadWire::deserialize(deserializer)?;
        let payload = Self {
            primary_conflict_domain: wire.primary_conflict_domain,
            expected_commit_id: wire.expected_commit_id,
            relation: wire.relation,
        };
        payload.validate().map_err(serde::de::Error::custom)?;
        Ok(payload)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationUpdatePayloadWire {
    primary_conflict_domain: RelationPrimaryConflictDomain,
    expected_commit_id: StreamCommitId,
    patch: Patch,
    relation_id: RelationId,
}

impl RelationUpdatePayload {
    pub fn validate(&self) -> Result<()> {
        self.primary_conflict_domain.validate()?;
        self.patch.validate()?;
        let mut sets_fields = false;
        let mut sets_encrypted_fields = false;
        for (path, op) in self.patch.iter() {
            let path = path.as_str();
            if !relation_update_path_allowed(path) {
                return schema_violation(format!(
                    "Relation identity is create-locked; update path '{path}' is not one of rank, fields, or encrypted_fields"
                ));
            }
            if (path == "fields" || path.starts_with("fields."))
                && op.op() != arkret_wire::patch::PatchOpKind::Unset
            {
                sets_fields = true;
            }
            if path == "encrypted_fields" && op.op() != arkret_wire::patch::PatchOpKind::Unset {
                sets_encrypted_fields = true;
            }
        }
        if sets_fields && sets_encrypted_fields {
            return schema_violation(
                "Relation update cannot simultaneously set plaintext fields and encrypted_fields",
            );
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for RelationUpdatePayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = RelationUpdatePayloadWire::deserialize(deserializer)?;
        let payload = Self {
            primary_conflict_domain: wire.primary_conflict_domain,
            expected_commit_id: wire.expected_commit_id,
            patch: wire.patch,
            relation_id: wire.relation_id,
        };
        payload.validate().map_err(serde::de::Error::custom)?;
        Ok(payload)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationTombstonePayloadWire {
    primary_conflict_domain: RelationPrimaryConflictDomain,
    expected_commit_id: StreamCommitId,
    relation_id: RelationId,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    reason: Option<NonEmptyString>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    encrypted_reason: Option<arkret_wire::EncryptedEnvelope>,
}

impl RelationTombstonePayload {
    pub fn validate(&self) -> Result<()> {
        self.primary_conflict_domain.validate()?;
        if self.reason.is_some() && self.encrypted_reason.is_some() {
            return schema_violation(
                "relation tombstone reason and encrypted_reason are mutually exclusive",
            );
        }
        if self
            .reason
            .as_ref()
            .is_some_and(|reason| reason.chars().count() > 4096)
        {
            return schema_violation("relation tombstone reason exceeds 4096 characters");
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for RelationTombstonePayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = RelationTombstonePayloadWire::deserialize(deserializer)?;
        let payload = Self {
            primary_conflict_domain: wire.primary_conflict_domain,
            expected_commit_id: wire.expected_commit_id,
            relation_id: wire.relation_id,
            reason: wire.reason,
            encrypted_reason: wire.encrypted_reason,
        };
        payload.validate().map_err(serde::de::Error::custom)?;
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn domain() -> Value {
        json!({
            "domain_kind": "tuple",
            "relation_kind": "references",
            "from_ref": "ak:strand:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4",
            "to_ref": "ak:strand:AQdknt9AByYY2gb16KB093xeB4J8b02mTEd4Mt8z2rO-"
        })
    }

    fn commit_id() -> Value {
        json!("ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4")
    }

    fn create_payload() -> Value {
        json!({
            "primary_conflict_domain": domain(),
            "expected_commit_id": null,
            "relation": {
                "relation_kind": "references",
                "from_ref": "ak:strand:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4",
                "to_ref": "ak:strand:AQdknt9AByYY2gb16KB093xeB4J8b02mTEd4Mt8z2rO-",
                "rank": "U",
                "fields": {"note": "author supplied"}
            }
        })
    }

    #[test]
    fn replace_keeps_the_original_tuple_and_checks_the_new_definition() {
        let old = domain();
        let mut new = old.clone();
        let mut relation = create_payload()["relation"].clone();
        new["to_ref"] = json!("ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7");
        relation["to_ref"] = new["to_ref"].clone();
        let payload: RelationReplacePayload = serde_json::from_value(json!({
            "old_primary_conflict_domain":old,
            "old_relation_id":"ak:relation:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4",
            "old_expected_commit_id":commit_id(),
            "new_primary_conflict_domain":new,
            "new_expected_commit_id":null,
            "relation":relation
        }))
        .unwrap();
        payload.validate().unwrap();
    }

    #[test]
    fn create_requires_nullable_revision_and_exact_primary_domain() {
        let payload: RelationCreatePayload = serde_json::from_value(create_payload()).unwrap();
        assert!(payload.expected_commit_id.is_none());
        assert!(payload.validate().is_ok());

        let mut legacy = create_payload();
        legacy["expected_revision"] = Value::Null;
        assert!(serde_json::from_value::<RelationCreatePayload>(legacy).is_err());
        let mut compound = create_payload();
        compound["expected_commit_id"] = json!({"commit_id":commit_id(), "stream_position":41});
        assert!(serde_json::from_value::<RelationCreatePayload>(compound).is_err());

        let mut missing_revision = create_payload();
        missing_revision
            .as_object_mut()
            .unwrap()
            .remove("expected_commit_id");
        assert!(serde_json::from_value::<RelationCreatePayload>(missing_revision).is_err());

        let mut mismatched = create_payload();
        mismatched["primary_conflict_domain"]["to_ref"] =
            json!("ak:strand:AYssTU1DU5poM_8XwT7XvjgAOgjLTIDKpPjK0QpjGYeC");
        assert!(serde_json::from_value::<RelationCreatePayload>(mismatched).is_err());

        let mut top_level_rank = create_payload();
        top_level_rank["rank"] = json!("V");
        assert!(serde_json::from_value::<RelationCreatePayload>(top_level_rank).is_err());

        for field in [
            "schema",
            "realm_id",
            "id",
            "effective_scope",
            "state",
            "state_changed_at",
            "created_by",
            "created_at",
            "updated_by",
            "updated_at",
        ] {
            let mut materialized = create_payload();
            materialized["relation"][field] = json!("forbidden");
            assert!(
                serde_json::from_value::<RelationCreatePayload>(materialized).is_err(),
                "materialized Relation field {field} must not be accepted as authoring input"
            );
        }

        for rank in [String::new(), "rank-with-dash".to_owned(), "A".repeat(129)] {
            let mut invalid_rank = create_payload();
            invalid_rank["relation"]["rank"] = json!(&rank);
            assert!(
                serde_json::from_value::<RelationCreatePayload>(invalid_rank).is_err(),
                "rank {rank:?} must fail the formal grammar"
            );
        }

        let mut nested_rank = create_payload();
        nested_rank["relation"]["fields"]["rank"] = json!("V");
        assert!(serde_json::from_value::<RelationCreatePayload>(nested_rank).is_err());
    }

    #[test]
    fn update_accepts_mutable_fields_and_rejects_identity_paths() {
        let valid = json!({
            "primary_conflict_domain": domain(),
            "expected_commit_id": commit_id(),
            "patch": {"fields.note": "updated"},
            "relation_id": "ak:relation:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4"
        });
        assert!(serde_json::from_value::<RelationUpdatePayload>(valid).is_ok());

        for path in ["relation_kind", "from_ref", "to_ref", "effective_scope"] {
            let invalid = json!({
                "primary_conflict_domain": domain(),
                "expected_commit_id": commit_id(),
                "patch": {(path): "forbidden"},
                "relation_id": "ak:relation:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4"
            });
            assert!(
                serde_json::from_value::<RelationUpdatePayload>(invalid).is_err(),
                "{path} must remain create-locked"
            );
        }
    }

    #[test]
    fn tombstone_requires_exact_commit_id() {
        let valid = json!({
            "primary_conflict_domain": domain(),
            "expected_commit_id": commit_id(),
            "relation_id": "ak:relation:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4"
        });
        assert!(serde_json::from_value::<RelationTombstonePayload>(valid).is_ok());

        let invalid = json!({
            "primary_conflict_domain": domain(),
            "relation_id": "ak:relation:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4"
        });
        assert!(serde_json::from_value::<RelationTombstonePayload>(invalid).is_err());
    }
}

include!("generated/relation_contracts.rs");

/// Atomic same-realm same-origin same-kind Relation reassignment payload (`ak.relation.replace`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationReplacePayload {
    pub old_primary_conflict_domain: RelationPrimaryConflictDomain,
    pub old_relation_id: RelationId,
    pub old_expected_commit_id: StreamCommitId,
    pub new_primary_conflict_domain: RelationPrimaryConflictDomain,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub new_expected_commit_id: Option<StreamCommitId>,
    pub relation: RelationDefinition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub encrypted_reason: Option<arkret_wire::EncryptedEnvelope>,
}

impl RelationReplacePayload {
    pub fn validate(&self) -> Result<()> {
        let old = &self.old_primary_conflict_domain;
        let new = &self.new_primary_conflict_domain;
        old.validate()?;
        new.validate_for_definition(&self.relation)?;
        if self.reason.is_some() && self.encrypted_reason.is_some() {
            return schema_violation("reason and encrypted_reason are mutually exclusive");
        }
        if old.domain_kind != new.domain_kind
            || old.relation_kind != new.relation_kind
            || old.from_ref != new.from_ref
        {
            return schema_violation(
                "replacement must preserve domain kind, relation kind and origin",
            );
        }
        if let Some(previous_target) = &old.to_ref {
            if previous_target == &self.relation.to_ref {
                return schema_violation(ReasonCode::RELATION_REPLACE_SAME_TARGET);
            }
        } else if self.new_expected_commit_id.as_ref() != Some(&self.old_expected_commit_id) {
            return schema_violation("a single from domain has one expected Commit");
        }
        if let Some(reason) = &self.reason
            && (reason.is_empty() || reason.chars().count() > 4096)
        {
            return schema_violation("reason must be 1..=4096 characters");
        }
        Ok(())
    }
}
