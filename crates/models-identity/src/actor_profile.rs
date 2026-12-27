//! Actor profile model.

use std::collections::BTreeMap;
use std::ops::Deref;

use arkret_canonical::Timestamp;
use arkret_wire::{
    ActorId, ActorKind, ActorProfileId, BlobRef, DidCoreId, RealmId, SchemaId, WireError,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorProfile {
    /// The object id.
    ///
    /// Absent on a create payload, and absent on a view synthesised from an
    /// account record that has no `ak.actor_profile.create` behind it — an
    /// `event_derived` id exists only where an Event made it (spec
    /// `zh/models/common-fields.md` section 6.0). Present on every projected
    /// snapshot of a real profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub id: Option<ActorProfileId>,
    pub schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub actor_id: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub principal_id: Option<DidCoreId>,
    pub actor_kind: ActorKind,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub agent_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub avatar_blob_ref: Option<BlobRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub accountable_principal_ids: Option<Vec<DidCoreId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub resolution: Option<crate::PrincipalResolutionProjection>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    #[serde(with = "optional_profile_fields")]
    pub profile_fields: arkret_canonical::OptionalField<BTreeMap<String, Value>>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub updated_by: Option<ActorId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub updated_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_active_state",
        serialize_with = "serialize_active_state"
    )]
    pub state: Option<ActorProfileState>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub state_changed_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorProfileState {
    Active,
    Redacted,
}

fn deserialize_active_state<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ActorProfileState>, D::Error> {
    match ActorProfileState::deserialize(deserializer)? {
        ActorProfileState::Active => Ok(Some(ActorProfileState::Active)),
        ActorProfileState::Redacted => Err(de::Error::custom(
            "terminal Actor Profile requires the redacted branch",
        )),
    }
}

fn serialize_active_state<S: serde::Serializer>(
    value: &Option<ActorProfileState>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if *value == Some(ActorProfileState::Redacted) {
        return Err(serde::ser::Error::custom(
            "terminal Actor Profile requires the redacted branch",
        ));
    }
    value.serialize(serializer)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactedProfileState {
    Redacted,
}

/// A terminal record cannot be used where a live profile is required.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedActorProfile {
    pub id: ActorProfileId,
    pub schema: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub actor_id: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub principal_id: Option<DidCoreId>,
    pub actor_kind: ActorKind,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub accountable_principal_ids: Option<Vec<DidCoreId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub created_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub updated_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
    pub state: RedactedProfileState,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub state_changed_at: Timestamp,
}

impl RedactedActorProfile {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if self.schema != ActorProfile::SCHEMA
            || (self.actor_id.is_some() && self.principal_id.is_some())
        {
            return Err(WireError::Protocol("invalid terminal Actor Profile".into()));
        }
        check_principals(self.accountable_principal_ids.as_deref())
    }
}

impl ActorProfile {
    pub const SCHEMA: &'static str = SchemaId::ACTOR_PROFILE_V1;

    /// The `ak.actor_profile.create` result projection: the author's closed
    /// definition plus the registered create-lock derivations
    /// (`object_schema_identifier`, `object_realm_binding`,
    /// `object_create_time`). A create has not been updated, so the update
    /// members stay absent.
    pub fn materialize_create(
        definition: ActorProfileDefinition,
        id: ActorProfileId,
        realm_id: RealmId,
        created_at: Timestamp,
    ) -> arkret_wire::Result<Self> {
        definition.validate()?;
        if definition
            .actor_id
            .as_ref()
            .and_then(ActorId::as_realm_actor_id)
            .is_some_and(|actor| actor.realm_id != realm_id)
        {
            return Err(WireError::Protocol(
                "Realm Profile owner belongs to another Realm".into(),
            ));
        }
        Ok(Self {
            id: Some(id),
            schema: Self::SCHEMA.to_owned(),
            realm_id: Some(realm_id),
            principal_id: definition.principal_id,
            actor_kind: definition.actor_kind,
            display_name: definition.display_name,
            handle: definition.handle,
            agent_slug: definition.agent_slug,
            avatar_blob_ref: definition.avatar_blob_ref,
            accountable_principal_ids: definition.accountable_principal_ids,
            resolution: None,
            profile_fields: definition.profile_fields.into(),
            created_at,
            updated_by: None,
            updated_at: None,
            state: None,
            state_changed_at: None,
            actor_id: definition.actor_id,
        })
    }

    /// Validate the display members every materialized value must satisfy
    /// (`actor-profile.schema.json`).
    pub fn validate_display_members(&self) -> arkret_wire::Result<()> {
        if self.state == Some(ActorProfileState::Redacted) {
            return Err(WireError::Protocol(
                "terminal Actor Profile cannot be active".into(),
            ));
        }
        check_principals(self.accountable_principal_ids.as_deref())?;
        validate_profile_owner(
            self.principal_id.as_ref(),
            self.actor_id.as_ref(),
            self.actor_kind,
            self.handle.as_deref(),
            self.agent_slug.as_deref(),
            self.accountable_principal_ids.is_some(),
            self.realm_id.as_ref(),
        )?;
        if self.schema != Self::SCHEMA {
            return Err(WireError::Protocol(
                "actor profile schema must be ak.schema.actor_profile.v1".to_owned(),
            ));
        }
        validate_display_members(
            self.actor_kind,
            &self.display_name,
            self.handle.as_deref(),
            self.agent_slug.as_deref(),
            &self.profile_fields,
        )
    }
}

impl ActorProfileDefinition {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        check_principals(self.accountable_principal_ids.as_deref())?;
        validate_profile_owner(
            self.principal_id.as_ref(),
            self.actor_id.as_ref(),
            self.actor_kind,
            self.handle.as_deref(),
            self.agent_slug.as_deref(),
            self.accountable_principal_ids.is_some(),
            None,
        )?;
        validate_display_members(
            self.actor_kind,
            &self.display_name,
            self.handle.as_deref(),
            self.agent_slug.as_deref(),
            &self.profile_fields,
        )
    }
}

fn validate_profile_owner(
    principal: Option<&DidCoreId>,
    actor: Option<&ActorId>,
    kind: ActorKind,
    handle: Option<&str>,
    agent_slug: Option<&str>,
    has_accountability: bool,
    realm: Option<&RealmId>,
) -> arkret_wire::Result<()> {
    match (principal, actor) {
        (Some(_), None) => Ok(()),
        (None, Some(ActorId::Realm { realm_actor_id }))
            if matches!(kind, ActorKind::Bot | ActorKind::Integration)
                && handle.is_none()
                && agent_slug.is_none()
                && !has_accountability
                && realm.is_none_or(|realm| realm == &realm_actor_id.realm_id) =>
        {
            realm_actor_id.validate()
        }
        _ => Err(WireError::Protocol(
            "Profile requires exactly one valid ordinary principal or Realm actor owner".into(),
        )),
    }
}

const PROFILE_TEXT_FIELD_MAX: usize = 256;

fn validate_display_members(
    actor_kind: ActorKind,
    display_name: &str,
    handle: Option<&str>,
    agent_slug: Option<&str>,
    profile_fields: &BTreeMap<String, Value>,
) -> arkret_wire::Result<()> {
    arkret_wire::validate_single_line_display_text(display_name, 128)?;
    if let Some(handle) = handle {
        arkret_wire::validate_canonical_handle(handle)?;
    }
    if let Some(agent_slug) = agent_slug {
        if actor_kind != ActorKind::Agent {
            return Err(WireError::Protocol(
                "agent_slug is only valid on an actor_kind=agent profile".to_owned(),
            ));
        }
        crate::claim_presentation::validate_agent_slug(agent_slug)?;
    }
    if let Some(value) = profile_fields.get("applet_interaction") {
        if !matches!(actor_kind, ActorKind::Bot | ActorKind::Integration) {
            return Err(WireError::Protocol(
                "applet_interaction requires a managed Bot or Ghost profile".into(),
            ));
        }
        let intent: AppletInteractionIntent = serde_json::from_value(value.clone())?;
        if intent.effective_scope.realm_id().is_none() {
            return Err(WireError::Protocol(
                "Applet interaction intent needs business scope".into(),
            ));
        }
    }
    validate_public_fields(profile_fields)
}

fn check_principals(ids: Option<&[DidCoreId]>) -> arkret_wire::Result<()> {
    let ids = ids.unwrap_or_default();
    if ids.len() > 32 || ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id)) {
        return Err(WireError::Protocol(
            "invalid accountable principal list".into(),
        ));
    }
    Ok(())
}

mod override_profile_fields {
    use super::*;
    type Fields = BTreeMap<String, Value>;
    pub(super) fn serialize<S: serde::Serializer>(
        value: &Option<Fields>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if let Some(fields) = value {
            validate_public_fields(fields).map_err(serde::ser::Error::custom)?;
        }
        value.serialize(serializer)
    }
    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<Fields>, D::Error> {
        let fields = Fields::deserialize(deserializer)?;
        validate_public_fields(&fields).map_err(serde::de::Error::custom)?;
        Ok(Some(fields))
    }
}

fn validate_public_fields(fields: &BTreeMap<String, Value>) -> arkret_wire::Result<()> {
    validate_profile_text_fields(fields)?;
    if fields.len() > 32 {
        return Err(WireError::Protocol("too many profile fields".into()));
    }
    for (key, value) in fields {
        if matches!(
            key.as_str(),
            "biography" | "status_message" | "applet_interaction"
        ) {
            continue;
        }
        let valid = key.strip_prefix("x_").is_some_and(|name| {
            name.len() <= 64
                && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        });
        if !valid
            || !match value {
                Value::String(s) => arkret_wire::validate_short_text(s, 256).is_ok(),
                Value::Bool(_) => true,
                Value::Number(n) => n
                    .as_i64()
                    .is_some_and(|n| n.unsigned_abs() <= 9_007_199_254_740_991),
                _ => false,
            }
        {
            return Err(WireError::Protocol("invalid profile extension".into()));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorProfileRealmOverrideValue {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub display_name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub handle: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub agent_slug: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub avatar_blob_ref: Option<BlobRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub accountable_principal_ids: Option<Vec<DidCoreId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "override_profile_fields"
    )]
    pub profile_fields: Option<BTreeMap<String, Value>>,
}

impl ActorProfileRealmOverrideValue {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if let Some(s) = &self.display_name {
            arkret_wire::validate_single_line_display_text(s, 128)?;
        }
        if let Some(s) = &self.handle {
            arkret_wire::validate_canonical_handle(s)?;
        }
        if let Some(s) = &self.agent_slug {
            crate::claim_presentation::validate_agent_slug(s)?;
        }
        check_principals(self.accountable_principal_ids.as_deref())?;
        if let Some(fields) = &self.profile_fields {
            validate_public_fields(fields)?;
        }
        Ok(())
    }
}

fn validate_profile_text_fields(
    profile_fields: &BTreeMap<String, Value>,
) -> arkret_wire::Result<()> {
    if let Some(intent) = profile_fields.get("applet_interaction") {
        serde_json::from_value::<AppletInteractionIntent>(intent.clone())
            .map_err(|error| WireError::Protocol(error.to_string()))?;
    }
    for member in ["biography", "status_message"] {
        match profile_fields.get(member) {
            None => {}
            Some(Value::String(text)) if text.chars().count() <= PROFILE_TEXT_FIELD_MAX => {}
            Some(_) => {
                return Err(WireError::Protocol(format!(
                    "profile_fields.{member} must be a string of at most \
                     {PROFILE_TEXT_FIELD_MAX} code points"
                )));
            }
        }
    }
    Ok(())
}

/// Actor Profile materialized from an accepted `ak.actor_profile.create` lineage.
///
/// Create authoring deliberately uses [`ActorProfile`] because `id` is absent
/// until the Event ID is known. Account read/write outcomes use this wrapper so
/// an omitted create-derived ID or PCR Realm fails during deserialization
/// instead of leaking an authoring shape into an accepted projection.
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct AccountMaterializedProfile(ActorProfile);

impl AccountMaterializedProfile {
    pub fn new(profile: ActorProfile) -> arkret_wire::Result<Self> {
        profile.validate_display_members()?;
        if profile.id.is_none()
            || profile.realm_id.is_none()
            || profile.principal_id.is_none()
            || profile.actor_id.is_some()
        {
            return Err(WireError::Protocol(
                "materialized account profile requires id and realm_id".to_owned(),
            ));
        }
        Ok(Self(profile))
    }

    pub fn into_inner(self) -> ActorProfile {
        self.0
    }
}

impl Deref for AccountMaterializedProfile {
    type Target = ActorProfile;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TryFrom<ActorProfile> for AccountMaterializedProfile {
    type Error = WireError;

    fn try_from(profile: ActorProfile) -> Result<Self, Self::Error> {
        Self::new(profile)
    }
}

impl From<AccountMaterializedProfile> for ActorProfile {
    fn from(profile: AccountMaterializedProfile) -> Self {
        profile.into_inner()
    }
}

impl<'de> Deserialize<'de> for AccountMaterializedProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let profile = ActorProfile::deserialize(deserializer)?;
        Self::new(profile).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::AccountMaterializedProfile;

    fn profile_value() -> serde_json::Value {
        json!({
            "id": "ak:actor_profile:AQsHmGu_9sPOyJ4aG8VlWQBp8wGGhdC-BjfAaXqrIbk-",
            "schema": "ak.schema.actor_profile.v1",
            "realm_id": "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD",
            "principal_id": "ak:did_core:webvh:z6mkfixture",
            "actor_kind": "user",
            "display_name": "Fixture User",
            "created_at": "2026-08-11T00:00:00.000Z"
        })
    }

    #[test]
    fn terminal_profile_cannot_be_used_as_a_live_profile() {
        let mut value = profile_value();
        value["state"] = json!("active");
        serde_json::from_value::<super::ActorProfile>(value.clone())
            .unwrap()
            .validate_display_members()
            .unwrap();
        value["state"] = json!("redacted");
        value["state_changed_at"] = value["created_at"].clone();
        assert!(serde_json::from_value::<super::ActorProfile>(value.clone()).is_err());
        assert!(serde_json::from_value::<super::RedactedActorProfile>(value.clone()).is_err());
        value.as_object_mut().unwrap().remove("display_name");
        value.as_object_mut().unwrap().remove("created_at");
        serde_json::from_value::<super::RedactedActorProfile>(value.clone())
            .unwrap()
            .validate()
            .unwrap();
        assert!(serde_json::from_value::<AccountMaterializedProfile>(value).is_err());
    }

    #[test]
    fn definition_is_the_closed_author_region() {
        let definition: super::ActorProfileDefinition = serde_json::from_value(json!({
            "principal_id": "ak:did_core:webvh:z6mkfixture",
            "actor_kind": "user",
            "display_name": "Fixture User"
        }))
        .expect("author region");
        definition.validate().unwrap();
        for member in [
            ("schema", json!("ak.schema.actor_profile.v1")),
            (
                "realm_id",
                json!("ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD"),
            ),
            ("created_at", json!("2026-08-11T00:00:00.000Z")),
            (
                "id",
                json!("ak:actor_profile:AQsHmGu_9sPOyJ4aG8VlWQBp8wGGhdC-BjfAaXqrIbk-"),
            ),
            ("status", json!("active")),
        ] {
            let mut value = serde_json::to_value(&definition).unwrap();
            value[member.0] = member.1;
            assert!(
                serde_json::from_value::<super::ActorProfileDefinition>(value).is_err(),
                "{} is not author input",
                member.0
            );
        }
        let mut slug = definition;
        slug.agent_slug = Some("summary".to_owned());
        assert!(
            slug.validate().is_err(),
            "agent_slug requires actor_kind=agent"
        );
        assert!(
            serde_json::from_value::<super::ActorProfile>(json!({
                "schema": "ak.schema.actor_profile.v1",
                "principal_id": "ak:did_core:webvh:z6mkfixture",
                "actor_kind": "user",
                "display_name": "Fixture User",
                "status": "active",
                "created_at": "2026-08-11T00:00:00.000Z"
            }))
            .is_err()
        );
    }

    #[test]
    fn materialized_account_profile_requires_create_id_and_realm() {
        let profile: AccountMaterializedProfile =
            serde_json::from_value(profile_value()).expect("materialized profile");
        assert!(profile.id.is_some());
        assert!(profile.realm_id.is_some());

        let mut missing_id = profile_value();
        missing_id.as_object_mut().unwrap().remove("id");
        assert!(serde_json::from_value::<AccountMaterializedProfile>(missing_id).is_err());

        let mut missing_realm = profile_value();
        missing_realm.as_object_mut().unwrap().remove("realm_id");
        assert!(serde_json::from_value::<AccountMaterializedProfile>(missing_realm).is_err());
    }
}

/// Subject-original public/private intent. Management policy is evaluated separately.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInteractionIntent {
    pub effective_scope: arkret_wire::ScopeRef,
    #[serde(rename = "interaction_visibility")]
    pub mode: AppletInteractionMode,
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletInteractionMode {
    Private,
    Public,
}

include!("generated/actor_profile_contracts.rs");

arkret_wire::checked_wire_field!(
    optional_profile_fields,
    arkret_canonical::OptionalField<std::collections::BTreeMap<String, serde_json::Value>>,
    super::validate_public_fields
);
