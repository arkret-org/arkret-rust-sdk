//! Projection read-model wire shapes: the Space / Strand rows a projection list hands back.

use arkret_canonical::Timestamp;
use arkret_wire::{
    ActorId, Cursor, ObjectStage, ObjectState, RealmId, RelationId, Result, SpaceId, SpaceState,
    StrandId, WireError,
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceProjectionState {
    Accessible,
    LazyLink,
    Locked,
}

/// Read-model edge backing a Strand `assigned_to` Relation.
///
/// `relation_id` is what clients tombstone to drop an assignment; `actor_id`
/// mirrors the Relation `to_ref`.
// Field declaration order is byte-for-byte the properties order of
// service-operation-dtos.schema.json#/$defs/ProjectionAssignedToRelation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ProjectionAssignedToRelation {
    pub relation_id: RelationId,
    pub actor_id: ActorId,
}

/// Projected Space read-model row.
// Field declaration order is byte-for-byte the properties order of
// service-operation-dtos.schema.json#/$defs/SpaceView.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SpaceView {
    pub realm_id: RealmId,
    pub space_id: SpaceId,
    /// Space kind such as `board`, `list`, `folder`, or a profile-registered
    /// kind.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub encrypted_metadata: Option<arkret_models_crypto::EncryptedEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub parent_space_id: Option<SpaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub rank: Option<String>,
    pub state: SpaceState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub state_changed_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub created_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub created_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
}

/// Projected Strand read-model row.
// Field declaration order is byte-for-byte the properties order of
// service-operation-dtos.schema.json#/$defs/StrandView.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct StrandView {
    pub realm_id: RealmId,
    pub strand_id: StrandId,
    pub state: ObjectState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub state_changed_at: Option<Timestamp>,
    /// Business-progression stage from the domain current result; `None` when
    /// the object has never been written by `ak.strand.stage.set`. Orthogonal
    /// to the physical lifecycle in `state`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub stage: Option<ObjectStage>,
    /// Reducer-derived timestamp of the most recent `stage` transition; never
    /// present without `stage` (`common-fields.md` 5.3.1).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub stage_changed_at: Option<Timestamp>,
    /// Derived display title from plaintext-visible Strand `metadata.title`;
    /// `None` when metadata is encrypted or hidden from the service profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub title: Option<String>,
    /// Derived display summary from plaintext-visible Strand
    /// `metadata.summary`; `None` when metadata is encrypted or hidden from
    /// the service profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub summary: Option<String>,
    /// Canonical flat Direct Conversation classification, independent of Board placement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub topic: Option<crate::objects::strand::StrandTopic>,
    /// Shared flat Chat default order; never the derived Board position rank.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub chat_rank: Option<String>,
    /// Derived board Space id from `strand_position`; not canonical Strand
    /// object state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub board_space_id: Option<SpaceId>,
    /// Derived list Space id from `strand_position`; not canonical Strand
    /// object state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub list_space_id: Option<SpaceId>,
    /// Derived rank within `list_space_id` from `strand_position`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub rank: Option<String>,
    /// Derived current full ActorIds, Station identity preserved, from visible
    /// active `Relation(relation_kind=assigned_to, from_ref=strand_id)`. Empty
    /// means the Strand is unassigned for this projection caller.
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub assigned_actor_ids: arkret_canonical::OptionalField<Vec<ActorId>>,
    /// Read-only active `assigned_to` Relation edges backing
    /// `assigned_actor_ids`; clients use `relation_id` to tombstone one.
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub assigned_to_relations: arkret_canonical::OptionalField<Vec<ProjectionAssignedToRelation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub created_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub created_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub updated_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
    /// Derived, never independent storage: `true` exactly when `strand_id`
    /// equals the parent Realm projection default_strand_id pointer written by
    /// `ak.realm.set_default_strand`. A stale pointer never resolves to `true`
    /// because the reducer rejects `set_default_strand` against a
    /// non-existent Strand.
    #[serde(rename = "default_strand")]
    pub is_default: bool,
}

impl serde::Serialize for StrandView {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let value = self;
        if value.stage.is_some() != value.stage_changed_at.is_some() {
            return Err(serde::ser::Error::custom(
                "invalid StrandView field combination",
            ));
        }
        Self::serialize(self, serializer)
    }
}

impl<'de> serde::Deserialize<'de> for StrandView {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        if value.stage.is_some() != value.stage_changed_at.is_some() {
            return Err(serde::de::Error::custom(
                "invalid StrandView field combination",
            ));
        }
        Ok(value)
    }
}

impl StrandView {
    /// `common-fields.md` 5.3.1: `stage_changed_at` must not appear without
    /// `stage`.
    pub fn validate(&self) -> Result<()> {
        if self.stage.is_some() != self.stage_changed_at.is_some() {
            return Err(WireError::Protocol(
                "stage and stage_changed_at must occur together".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod projection_row_tests {
    use serde_json::json;

    use super::*;

    const REALM: &str = "ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5";
    const SPACE: &str = "ak:space:ATqrupSFYozzL7O90hPaSlvHmLnxxSRiRUZA4RgeuZpD";
    const STRAND: &str = "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9";
    const RELATION: &str = "ak:relation:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn actor_value() -> Value {
        json!({
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:station.example"
            }
        })
    }

    fn assigned_relation_value() -> Value {
        json!({"relation_id": RELATION, "actor_id": actor_value()})
    }

    fn space_row_value() -> Value {
        json!({
            "space_id": SPACE,
            "realm_id": REALM,
            "kind": "board",
            "title": "Roadmap",
            "parent_space_id": SPACE,
            "rank": "a0",
            "state": "active",
            "state_changed_at": "2026-08-15T00:00:00.000Z",
            "created_by": actor_value(),
            "created_at": "2026-08-14T00:00:00.000Z",
            "updated_at": "2026-08-15T00:00:02.000Z"
        })
    }

    fn strand_row_value() -> Value {
        json!({
            "strand_id": STRAND,
            "realm_id": REALM,
            "state": "active",
            "state_changed_at": "2026-08-15T00:00:00.000Z",
            "stage": "planned",
            "stage_changed_at": "2026-08-15T00:00:01.000Z",
            "title": "Ship the projection rows",
            "summary": "Restore the read-model surface",
            "board_space_id": SPACE,
            "list_space_id": SPACE,
            "rank": "a0",
            "assigned_actor_ids": [actor_value()],
            "assigned_to_relations": [assigned_relation_value()],
            "created_by": actor_value(),
            "created_at": "2026-08-14T00:00:00.000Z",
            "updated_by": actor_value(),
            "updated_at": "2026-08-15T00:00:02.000Z",
            "default_strand": true
        })
    }

    fn assert_round_trips<T>(value: Value)
    where
        T: Serialize + for<'de> Deserialize<'de>,
    {
        let decoded: T = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), value);
    }

    fn assert_rejects_unknown_member<T>(value: Value)
    where
        T: for<'de> Deserialize<'de>,
    {
        let mut unknown = value;
        unknown
            .as_object_mut()
            .unwrap()
            .insert("unregistered_member".to_owned(), json!(1));
        assert!(serde_json::from_value::<T>(unknown).is_err());
    }

    fn assert_rejects_each_omitted_required_member<T>(value: Value, required: &[&str])
    where
        T: for<'de> Deserialize<'de>,
    {
        for member in required {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(*member);
            assert!(
                serde_json::from_value::<T>(missing).is_err(),
                "{member} must be required"
            );
        }
    }

    #[test]
    fn assigned_to_relation_round_trips_and_is_closed() {
        assert_round_trips::<ProjectionAssignedToRelation>(assigned_relation_value());
        assert_rejects_unknown_member::<ProjectionAssignedToRelation>(assigned_relation_value());
        assert_rejects_each_omitted_required_member::<ProjectionAssignedToRelation>(
            assigned_relation_value(),
            &["relation_id", "actor_id"],
        );
    }

    #[test]
    fn space_row_round_trips_and_is_closed() {
        assert_round_trips::<SpaceView>(space_row_value());
        for member in ["state_changed_at", "created_at", "updated_at"] {
            let mut row = space_row_value();
            row[member] = Value::Null;
            assert!(serde_json::from_value::<SpaceView>(row.clone()).is_err());
            row.as_object_mut().unwrap().remove(member);
            assert_round_trips::<SpaceView>(row);
        }
        assert_rejects_unknown_member::<SpaceView>(space_row_value());
        assert_rejects_each_omitted_required_member::<SpaceView>(
            space_row_value(),
            &["space_id", "realm_id", "kind", "state"],
        );
    }

    #[test]
    fn strand_row_round_trips_and_is_closed() {
        assert_round_trips::<StrandView>(strand_row_value());
        for member in [
            "state_changed_at",
            "stage_changed_at",
            "created_at",
            "updated_at",
        ] {
            let mut row = strand_row_value();
            row[member] = Value::Null;
            assert!(serde_json::from_value::<StrandView>(row.clone()).is_err());
            row.as_object_mut().unwrap().remove(member);
            if member == "stage_changed_at" {
                assert!(serde_json::from_value::<StrandView>(row.clone()).is_err());
                row.as_object_mut().unwrap().remove("stage");
            }
            assert_round_trips::<StrandView>(row);
        }
        assert_rejects_unknown_member::<StrandView>(strand_row_value());
        assert_rejects_each_omitted_required_member::<StrandView>(
            strand_row_value(),
            &["strand_id", "realm_id", "state", "default_strand"],
        );
    }

    #[test]
    fn stage_changed_at_never_stands_without_stage() {
        let mut value = strand_row_value();
        value.as_object_mut().unwrap().remove("stage");
        assert!(serde_json::from_value::<StrandView>(value).is_err());

        let paired: StrandView = serde_json::from_value(strand_row_value()).unwrap();
        paired.validate().unwrap();
    }

    #[test]
    fn strand_row_projects_the_derived_default_flag_and_assignment_edges() {
        let row: StrandView = serde_json::from_value(strand_row_value()).unwrap();
        assert!(row.is_default);
        assert_eq!(row.assigned_actor_ids.len(), 1);
        assert_eq!(
            row.assigned_to_relations[0].actor_id,
            row.assigned_actor_ids[0]
        );
        assert_eq!(row.assigned_to_relations[0].relation_id.as_str(), RELATION);
    }
}

/// Bounded projection page of Space rows.
// Field declaration order is byte-for-byte the properties order of
// service-operation-dtos.schema.json#/$defs/SpacePage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SpacePage {
    pub spaces: Vec<SpaceView>,
    pub total_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub next_cursor: Option<Cursor>,
    pub has_more: bool,
}

impl SpacePage {
    pub fn validate(&self, realm_id: &RealmId) -> Result<()> {
        validate_projection_page(
            self.spaces.len(),
            self.total_count,
            self.has_more,
            self.next_cursor.is_some(),
        )?;
        for row in &self.spaces {
            if &row.realm_id != realm_id {
                return Err(WireError::Protocol(
                    "projection space row belongs to another Realm".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Bounded projection page of Strand rows.
// Field declaration order is byte-for-byte the properties order of
// service-operation-dtos.schema.json#/$defs/StrandPage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct StrandPage {
    pub strands: Vec<StrandView>,
    pub total_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub next_cursor: Option<Cursor>,
    pub has_more: bool,
}

impl StrandPage {
    pub fn validate(&self, realm_id: &RealmId) -> Result<()> {
        validate_projection_page(
            self.strands.len(),
            self.total_count,
            self.has_more,
            self.next_cursor.is_some(),
        )?;
        for row in &self.strands {
            row.validate()?;
            if &row.realm_id != realm_id {
                return Err(WireError::Protocol(
                    "projection strand row belongs to another Realm".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Validate the slice and its continuation against the current matching population.
fn validate_projection_page(
    row_count: usize,
    total: u64,
    has_more: bool,
    has_cursor: bool,
) -> Result<()> {
    if row_count > 500 || row_count as u64 > total {
        return Err(WireError::Protocol(
            "projection page carries more rows than it reports in total".to_owned(),
        ));
    }
    if has_more != has_cursor {
        return Err(WireError::Protocol(
            "projection page must carry next_cursor exactly when has_more is set".to_owned(),
        ));
    }
    if has_more && (row_count == 0 || row_count as u64 == total) {
        return Err(WireError::Protocol(
            "a continued projection page must carry a proper nonempty slice".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod projection_list_tests {
    use serde_json::json;

    use super::*;

    fn realm() -> RealmId {
        RealmId::new("ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir").unwrap()
    }
    fn empty_list_value(rows_field: &str) -> Value {
        json!({
            rows_field: [],
            "total_count": 0,
            "has_more": false
        })
    }

    #[test]
    fn projection_lists_round_trip_and_reject_unknown_members() {
        let spaces = empty_list_value("spaces");
        let parsed: SpacePage = serde_json::from_value(spaces.clone()).expect("closed space list");
        parsed.validate(&realm()).expect("terminal empty page");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), spaces);

        let mut unknown = spaces;
        unknown
            .as_object_mut()
            .unwrap()
            .insert("cursor".to_owned(), json!("ak:cursor:AA"));
        assert!(serde_json::from_value::<SpacePage>(unknown).is_err());

        let spaces: SpacePage =
            serde_json::from_value(empty_list_value("spaces")).expect("closed space list");
        spaces.validate(&realm()).expect("terminal empty page");
        let strands: StrandPage =
            serde_json::from_value(empty_list_value("strands")).expect("closed strand list");
        strands.validate(&realm()).expect("terminal empty page");
    }

    #[test]
    fn projection_lists_require_every_schema_member() {
        for required in ["spaces", "total_count", "has_more"] {
            let mut missing = empty_list_value("spaces");
            missing.as_object_mut().unwrap().remove(required);
            assert!(
                serde_json::from_value::<SpacePage>(missing).is_err(),
                "{required} must not become optional"
            );
        }
    }

    #[test]
    fn projection_page_continuation_is_consistent() {
        let mut claims_more = empty_list_value("spaces");
        claims_more
            .as_object_mut()
            .unwrap()
            .insert("has_more".to_owned(), json!(true));
        let parsed: SpacePage = serde_json::from_value(claims_more).expect("closed space list");
        assert!(
            parsed.validate(&realm()).is_err(),
            "has_more without next_cursor names no resume point"
        );

        let mut undercounts = empty_list_value("spaces");
        undercounts
            .as_object_mut()
            .unwrap()
            .insert("total_count".to_owned(), json!(3));
        let parsed: SpacePage = serde_json::from_value(undercounts).expect("closed space list");
        assert!(
            parsed.validate(&realm()).is_ok(),
            "an exhausted continuation can follow previously counted rows"
        );
    }
}
