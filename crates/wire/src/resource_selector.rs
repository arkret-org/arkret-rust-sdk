//! Closed selector used by capability and widget token scopes.

use serde::{Deserialize, Serialize, de};

use crate::{
    ActorId, BlobRef, EventId, InviteId, MessageId, PolicyId, RealmGhostId, RealmId, RelationId,
    Result, ScopeRef, SpaceId, StrandId, WireError,
};

/// Opaque object reference wire scalar (`ak:object:...` and friends).
pub type ObjectRef = String;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceSelectorKind {
    Realm,
    Space,
    Strand,
    Message,
    Object,
    Relation,
    Event,
    Actor,
    RealmActor,
    RealmGhost,
    Schema,
    Policy,
    Invite,
    ReadCursor,
    Blob,
    #[serde(rename = "*")]
    All,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum SpaceSelectorId {
    Exact(SpaceId),
    All,
}

impl SpaceSelectorId {
    pub fn exact(&self) -> Option<&SpaceId> {
        match self {
            Self::Exact(id) => Some(id),
            Self::All => None,
        }
    }
    pub fn as_str(&self) -> &str {
        self.exact().map_or("*", SpaceId::as_str)
    }
}

impl std::fmt::Display for SpaceSelectorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for SpaceSelectorId {
    type Err = WireError;
    fn from_str(value: &str) -> Result<Self> {
        if value == "*" {
            Ok(Self::All)
        } else {
            Ok(Self::Exact(value.parse()?))
        }
    }
}

impl TryFrom<String> for SpaceSelectorId {
    type Error = WireError;
    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<SpaceSelectorId> for String {
    fn from(value: SpaceSelectorId) -> Self {
        value.to_string()
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WireResourceSelector {
    pub kind: ResourceSelectorKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_id: Option<RealmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_id: Option<SpaceSelectorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_ref: Option<ObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strand_id: Option<StrandId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<MessageId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation_id: Option<RelationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<ActorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_ghost_id: Option<RealmGhostId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<PolicyId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_id: Option<InviteId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_ref: Option<BlobRef>,
}

impl WireResourceSelector {
    fn for_kind(kind: ResourceSelectorKind, realm_id: Option<RealmId>) -> Self {
        Self {
            kind,
            realm_id,
            space_id: None,
            object_kind: None,
            object_ref: None,
            strand_id: None,
            message_id: None,
            relation_kind: None,
            relation_id: None,
            event_id: None,
            actor_id: None,
            realm_ghost_id: None,
            schema_ref: None,
            policy_id: None,
            invite_id: None,
            blob_ref: None,
        }
    }

    pub fn realm(realm_id: RealmId) -> Self {
        Self::for_kind(ResourceSelectorKind::Realm, Some(realm_id))
    }

    pub fn realm_actor(actor: ActorId) -> Result<Self> {
        let mut selector = Self::for_kind(ResourceSelectorKind::RealmActor, None);
        selector.actor_id = Some(actor);
        selector.validate()?;
        Ok(selector)
    }

    pub fn realm_actor_id(&self) -> Option<&ActorId> {
        match (&self.kind, &self.actor_id) {
            (ResourceSelectorKind::RealmActor, Some(actor))
                if actor.as_realm_actor_id().is_some() =>
            {
                Some(actor)
            }
            _ => None,
        }
    }

    pub fn realm_ghost(realm_ghost_id: RealmGhostId) -> Self {
        let mut selector = Self::for_kind(ResourceSelectorKind::RealmGhost, None);
        selector.realm_ghost_id = Some(realm_ghost_id);
        selector
    }

    pub fn space(realm_id: RealmId, space_id: SpaceId) -> Self {
        let mut selector = Self::for_kind(ResourceSelectorKind::Space, Some(realm_id));
        selector.space_id = Some(SpaceSelectorId::Exact(space_id));
        selector
    }

    pub fn all_spaces(realm_id: RealmId) -> Self {
        let mut selector = Self::for_kind(ResourceSelectorKind::Space, Some(realm_id));
        selector.space_id = Some(SpaceSelectorId::All);
        selector
    }

    pub fn strand(realm_id: RealmId, strand_id: StrandId) -> Self {
        let mut selector = Self::for_kind(ResourceSelectorKind::Strand, Some(realm_id));
        selector.strand_id = Some(strand_id);
        selector
    }

    /// Name exactly one Realm installation scope.
    pub fn is_exact_scope(&self, scope: &ScopeRef) -> bool {
        matches!(scope, ScopeRef::Realm { realm_id } if self == &Self::realm(realm_id.clone()))
    }

    pub fn validate(&self) -> Result<()> {
        match (&self.kind, &self.realm_ghost_id) {
            (ResourceSelectorKind::RealmGhost, Some(ghost))
                if self == &Self::realm_ghost(ghost.clone()) => {}
            (ResourceSelectorKind::RealmGhost, _) | (_, Some(_)) => {
                return Err(WireError::Protocol(
                    "realm_ghost resource requires only kind and complete realm_ghost_id".into(),
                ));
            }
            _ => {}
        }
        if self.kind == ResourceSelectorKind::Space && self.space_id.is_none() {
            return Err(WireError::Protocol(
                "space selector requires an exact ID or explicit wildcard".into(),
            ));
        }
        if self.kind != ResourceSelectorKind::Space
            && matches!(self.space_id, Some(SpaceSelectorId::All))
        {
            return Err(WireError::Protocol(
                "space wildcard requires a space selector".into(),
            ));
        }
        let realm_scoped = matches!(
            self.kind,
            ResourceSelectorKind::Space
                | ResourceSelectorKind::Strand
                | ResourceSelectorKind::Message
                | ResourceSelectorKind::Object
                | ResourceSelectorKind::Relation
                | ResourceSelectorKind::Event
                | ResourceSelectorKind::Policy
                | ResourceSelectorKind::Invite
                | ResourceSelectorKind::ReadCursor
        );
        if realm_scoped && self.realm_id.is_none() {
            return Err(WireError::Protocol(
                "realm-scoped resource selector requires realm_id".to_owned(),
            ));
        }
        if self.kind == ResourceSelectorKind::RealmActor {
            let actor = self.realm_actor_id().ok_or_else(|| {
                WireError::Protocol("realm_actor resource requires a complete Realm actor".into())
            })?;
            actor.validate()?;
            let mut exact = Self::for_kind(ResourceSelectorKind::RealmActor, None);
            exact.actor_id = Some(actor.clone());
            if self != &exact {
                return Err(WireError::Protocol(
                    "realm_actor resource permits only kind and actor_id".into(),
                ));
            }
        } else if self.kind == ResourceSelectorKind::Actor {
            self.actor_id
                .as_ref()
                .ok_or_else(|| WireError::Protocol("actor resource requires an ActorId".into()))?
                .validate()?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceSelectorWire {
    kind: ResourceSelectorKind,
    #[serde(default)]
    realm_id: Option<RealmId>,
    #[serde(default)]
    space_id: Option<SpaceSelectorId>,
    #[serde(default)]
    object_kind: Option<String>,
    #[serde(default)]
    object_ref: Option<ObjectRef>,
    #[serde(default)]
    strand_id: Option<StrandId>,
    #[serde(default)]
    message_id: Option<MessageId>,
    #[serde(default)]
    relation_kind: Option<String>,
    #[serde(default)]
    relation_id: Option<RelationId>,
    #[serde(default)]
    event_id: Option<EventId>,
    #[serde(default)]
    actor_id: Option<ActorId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    realm_ghost_id: Option<RealmGhostId>,
    #[serde(default)]
    schema_ref: Option<String>,
    #[serde(default)]
    policy_id: Option<PolicyId>,
    #[serde(default)]
    invite_id: Option<InviteId>,
    #[serde(default)]
    blob_ref: Option<BlobRef>,
}

impl<'de> Deserialize<'de> for WireResourceSelector {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = ResourceSelectorWire::deserialize(deserializer)?;
        let selector = Self {
            kind: wire.kind,
            realm_id: wire.realm_id,
            space_id: wire.space_id,
            object_kind: wire.object_kind,
            object_ref: wire.object_ref,
            strand_id: wire.strand_id,
            message_id: wire.message_id,
            relation_kind: wire.relation_kind,
            relation_id: wire.relation_id,
            event_id: wire.event_id,
            actor_id: wire.actor_id,
            realm_ghost_id: wire.realm_ghost_id,
            schema_ref: wire.schema_ref,
            policy_id: wire.policy_id,
            invite_id: wire.invite_id,
            blob_ref: wire.blob_ref,
        };
        selector.validate().map_err(de::Error::custom)?;
        Ok(selector)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realm_actor_resource_is_closed_and_binds_the_complete_subject() {
        let realm = RealmId::from_event_id(&EventId::from_digest(
            crate::canonical::DigestSuite::Sha256,
            [201; 32],
        ));
        let actor = ActorId::realm(
            crate::RealmActorId::new(
                realm.clone(),
                crate::BotId::from_event_id(&crate::EventId::from_digest(
                    crate::canonical::DigestSuite::Sha256,
                    [17; 32],
                )),
            )
            .unwrap(),
        );
        let selector = WireResourceSelector::realm_actor(actor.clone()).unwrap();
        let value = serde_json::json!({"kind":"realm_actor","actor_id":actor});
        assert_eq!(serde_json::to_value(&selector).unwrap(), value);
        assert_eq!(
            serde_json::from_value::<WireResourceSelector>(value.clone()).unwrap(),
            selector
        );
        for (key, field) in [
            ("realm_id", serde_json::json!(realm)),
            ("match_scope", serde_json::json!("realm_wide")),
        ] {
            let mut widened = value.clone();
            widened[key] = field;
            assert!(serde_json::from_value::<WireResourceSelector>(widened).is_err());
        }
        assert!(
            serde_json::from_value::<WireResourceSelector>(
                serde_json::json!({"kind":"realm_actor","actor_id":"ak:did_core:web:ghost.example"})
            )
            .is_err()
        );
        let service = ActorId::service("ak:did_core:web:ghost.example".parse().unwrap());
        assert!(WireResourceSelector::realm_actor(service).is_err());
    }

    #[test]
    fn exact_scope_preserves_default_exact_and_refuses_wide_or_other_identifiers() {
        let event = EventId::from_digest(crate::canonical::DigestSuite::Sha256, [231; 32]);
        let realm = RealmId::from_event_id(&event);
        let scope = ScopeRef::realm(realm.clone());
        let mut selector = WireResourceSelector::realm(realm.clone());
        assert!(selector.is_exact_scope(&scope));
        let mut invalid = serde_json::to_value(&selector).unwrap();
        for retired in ["exact", "realm_wide", "children", "subtree"] {
            invalid["match_scope"] = serde_json::json!(retired);
            assert!(serde_json::from_value::<WireResourceSelector>(invalid.clone()).is_err());
        }
        let mut wire = serde_json::json!({"kind":"space","realm_id":realm});
        assert!(serde_json::from_value::<WireResourceSelector>(wire.clone()).is_err());
        wire["space_id"] = serde_json::json!("*");
        assert_eq!(
            serde_json::from_value::<WireResourceSelector>(wire.clone()).unwrap(),
            WireResourceSelector::all_spaces(realm.clone())
        );
        wire["match_scope"] = serde_json::json!("realm_wide");
        assert!(serde_json::from_value::<WireResourceSelector>(wire).is_err());
        selector.strand_id = Some(StrandId::from_event_id(&event));
        assert!(!selector.is_exact_scope(&scope));
        let scope = ScopeRef::RealmControl {
            realm_id: realm.clone(),
        };
        assert!(!WireResourceSelector::realm(realm).is_exact_scope(&scope));
    }

    #[test]
    fn selector_rejects_missing_conditional_fields_and_unknown_fields() {
        assert!(serde_json::from_str::<WireResourceSelector>(r#"{"kind":"message"}"#).is_err());
        assert!(serde_json::from_str::<WireResourceSelector>(r#"{"kind":"actor"}"#).is_err());
        assert!(
            serde_json::from_str::<WireResourceSelector>(r#"{"kind":"*","unknown":true}"#).is_err()
        );
    }

    #[test]
    fn notification_is_not_a_grant_resource() {
        let realm = RealmId::from_event_id(&EventId::from_digest(
            crate::canonical::DigestSuite::Sha256,
            [42; 32],
        ));
        let mut selector = serde_json::json!({"kind": "read_cursor", "realm_id": realm});
        assert!(serde_json::from_value::<WireResourceSelector>(selector.clone()).is_ok());
        selector["kind"] = serde_json::json!("notification");
        assert!(serde_json::from_value::<WireResourceSelector>(selector).is_err());
    }
}
