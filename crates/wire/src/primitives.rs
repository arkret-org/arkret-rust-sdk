use std::fmt;
use std::str::FromStr;

use super::*;
use crate::{DidCoreId, ProofContextId};

/// Complete protocol identity for one principal at one Station, including
/// human accounts and personal Agents. This identity does
/// not select a credential class, provisioning workflow or authorization.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AccountId {
    pub principal_id: DidCoreId,
    pub station_id: DidCoreId,
}

impl AccountId {
    pub fn new(principal_id: DidCoreId, station_id: DidCoreId) -> Self {
        Self {
            principal_id,
            station_id,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.principal_id.as_str().is_empty() || self.station_id.as_str().is_empty() {
            return Err(WireError::Protocol(
                "account id components must be non-empty".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(arkret_canonical::canonical::canonical_json_bytes(self)?)
    }

    pub fn canonical_key(&self) -> Result<String> {
        String::from_utf8(self.canonical_bytes()?)
            .map_err(|error| WireError::Protocol(format!("account id canonical UTF-8: {error}")))
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let canonical = self.canonical_key().map_err(|_| fmt::Error)?;
        formatter.write_str(&canonical)
    }
}

/// Identity of a lightweight Ghost derived from its accepted creation Event.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct RealmGhostId {
    pub realm_id: RealmId,
    pub ghost_id: GhostId,
}

impl RealmGhostId {
    pub fn from_creation(realm_id: RealmId, event_id: &EventId) -> Self {
        Self {
            realm_id,
            ghost_id: GhostId::from_event_id(event_id),
        }
    }
}

/// A keyless represented actor. This identity never supplies a signing principal.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum GhostActorId {
    Ghost { realm_ghost_id: RealmGhostId },
}

impl GhostActorId {
    pub fn new(realm_ghost_id: RealmGhostId) -> Self {
        Self::Ghost { realm_ghost_id }
    }

    pub fn realm_ghost_id(&self) -> &RealmGhostId {
        let Self::Ghost { realm_ghost_id } = self;
        realm_ghost_id
    }
}

/// Permanent identity of a managed Realm Actor inside one Realm.
/// Governance changes never change either component of this identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct RealmActorId(RealmActorComponents);

/// Read-only component projection. Only a validated identity can be used as an actor.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct RealmActorComponents {
    pub realm_id: RealmId,
    #[serde(deserialize_with = "deserialize_realm_actor_principal")]
    pub principal_id: DidCoreId,
}

impl std::ops::Deref for RealmActorId {
    type Target = RealmActorComponents;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

fn deserialize_realm_actor_principal<'de, D>(
    deserializer: D,
) -> std::result::Result<DidCoreId, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let principal = DidCoreId::deserialize(deserializer)?;
    validate_realm_actor_principal(&principal).map_err(serde::de::Error::custom)?;
    Ok(principal)
}

fn validate_realm_actor_principal(principal: &DidCoreId) -> Result<()> {
    if !principal.as_str().starts_with("ak:did_core:webvh:") {
        return Err(WireError::Protocol(
            "Realm actors require an independent did:webvh identity".into(),
        ));
    }
    Ok(())
}

impl RealmActorId {
    pub fn new(realm_id: RealmId, principal_id: DidCoreId) -> Result<Self> {
        validate_realm_actor_principal(&principal_id)?;
        Ok(Self(RealmActorComponents {
            realm_id,
            principal_id,
        }))
    }

    pub fn validate(&self) -> Result<()> {
        validate_realm_actor_principal(&self.principal_id)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(arkret_canonical::canonical::canonical_json_bytes(self)?)
    }

    pub fn canonical_key(&self) -> Result<String> {
        String::from_utf8(self.canonical_bytes()?).map_err(|error| {
            WireError::Protocol(format!("Realm actor id canonical UTF-8: {error}"))
        })
    }
}

impl fmt::Display for RealmActorId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.canonical_key().map_err(|_| fmt::Error)?)
    }
}

/// An entry whose identity, rather than its complete value, defines set membership.
pub trait CanonicalIdentityEntry {
    type Identity: Serialize;
    fn identity(&self) -> &Self::Identity;
    fn validate_entry(&self) -> Result<()> {
        Ok(())
    }
}

/// Validate the unsigned UTF-8 JCS identity order, rejecting repeated identities
/// even when the associated values differ.
pub fn validate_identity_entries<T: CanonicalIdentityEntry>(entries: &[T]) -> Result<()> {
    let mut previous: Option<Vec<u8>> = None;
    for entry in entries {
        entry.validate_entry()?;
        let key = arkret_canonical::canonical_json_bytes(entry.identity())?;
        if previous.as_ref().is_some_and(|previous| previous >= &key) {
            return Err(WireError::Protocol(
                "identity entries must be unique and sorted by JCS identity bytes".to_owned(),
            ));
        }
        previous = Some(key);
    }
    Ok(())
}

pub fn deserialize_identity_entries<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + CanonicalIdentityEntry,
{
    let entries = Vec::<T>::deserialize(deserializer)?;
    validate_identity_entries(&entries).map_err(serde::de::Error::custom)?;
    Ok(entries)
}

pub fn serialize_identity_entries<S, T>(
    entries: &[T],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
    T: Serialize + CanonicalIdentityEntry,
{
    validate_identity_entries(entries).map_err(serde::ser::Error::custom)?;
    entries.serialize(serializer)
}

impl CanonicalIdentityEntry for ActorId {
    type Identity = Self;

    fn identity(&self) -> &Self {
        self
    }
}

/// Complete identity for an Event author, Realm member, or durable byline.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ActorId {
    Account { account_id: AccountId },
    Service { service_id: DidCoreId },
    Realm { realm_actor_id: RealmActorId },
    Ghost { realm_ghost_id: RealmGhostId },
}

impl ActorId {
    pub fn account(account_id: AccountId) -> Self {
        Self::Account { account_id }
    }

    pub fn service(service_id: DidCoreId) -> Self {
        Self::Service { service_id }
    }

    pub fn realm(realm_actor_id: RealmActorId) -> Self {
        Self::Realm { realm_actor_id }
    }

    pub fn ghost(realm_ghost_id: RealmGhostId) -> Self {
        Self::Ghost { realm_ghost_id }
    }

    /// Ghosts are represented by an authorized gateway and have no signing key.
    pub fn signing_principal_id(&self) -> Option<&DidCoreId> {
        match self {
            Self::Account { account_id } => Some(&account_id.principal_id),
            Self::Service { service_id } => Some(service_id),
            Self::Realm { realm_actor_id } => Some(&realm_actor_id.principal_id),
            Self::Ghost { .. } => None,
        }
    }

    pub fn require_signing_principal_id(&self) -> Result<&DidCoreId> {
        self.signing_principal_id()
            .ok_or_else(|| WireError::Protocol("keyless Ghost has no signing principal".to_owned()))
    }

    /// A fixed identity route, if the identity carries one. Realm actors must
    /// resolve their Realm's authenticated current governance separately.
    pub fn fixed_route_service_id(&self) -> Option<&DidCoreId> {
        match self {
            Self::Account { account_id } => Some(&account_id.station_id),
            Self::Service { service_id } => Some(service_id),
            Self::Realm { .. } | Self::Ghost { .. } => None,
        }
    }

    pub fn as_account_id(&self) -> Option<&AccountId> {
        match self {
            Self::Account { account_id } => Some(account_id),
            _ => None,
        }
    }

    pub fn as_realm_actor_id(&self) -> Option<&RealmActorId> {
        match self {
            Self::Realm { realm_actor_id } => Some(realm_actor_id),
            _ => None,
        }
    }

    pub fn as_realm_ghost_id(&self) -> Option<&RealmGhostId> {
        match self {
            Self::Ghost { realm_ghost_id } => Some(realm_ghost_id),
            _ => None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Account { account_id } => account_id.validate(),
            Self::Realm { realm_actor_id } => realm_actor_id.validate(),
            Self::Service { service_id } if service_id.as_str().is_empty() => Err(
                WireError::Protocol("service actor id must be non-empty".to_owned()),
            ),
            Self::Service { .. } | Self::Ghost { .. } => Ok(()),
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(arkret_canonical::canonical::canonical_json_bytes(self)?)
    }

    pub fn canonical_key(&self) -> Result<String> {
        String::from_utf8(self.canonical_bytes()?)
            .map_err(|error| WireError::Protocol(format!("actor id canonical UTF-8: {error}")))
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let canonical = self.canonical_key().map_err(|_| fmt::Error)?;
        formatter.write_str(&canonical)
    }
}

pub use crate::generated::relation_kinds::{
    RELATION_KIND_DESCRIPTORS, RelationKind, RelationKindDescriptor, RelationTruthSourceClass,
};

/// Canonical proof kind constants.
pub mod proof_kind {
    /// Standard actor / device / service detached JWS. Per `encoding.md` §6
    /// the signed bytes are the canonical **proof binding object**
    /// (`{event_digest, actor_id, verification_method, created_at, domain?,
    /// audience?}`), NOT the raw canonical event bytes — see
    /// [`super::ProducerEventProof::canonical_binding_bytes`].
    pub const DETACHED_JWS: &str = "detached_jws";
}

#[cfg(test)]
mod tests;

mod producer_purpose {
    use super::PayloadProofPurpose;
    fn check(value: &PayloadProofPurpose) -> std::result::Result<(), &'static str> {
        match value {
            PayloadProofPurpose::IssuerAttestation | PayloadProofPurpose::HolderAcceptance => {
                Ok(())
            }
            _ => Err("invalid producer proof purpose"),
        }
    }
    pub fn serialize<S: serde::Serializer>(
        value: &Option<PayloadProofPurpose>,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if let Some(value) = value {
            check(value).map_err(serde::ser::Error::custom)?;
        }
        serde::Serialize::serialize(value, s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<PayloadProofPurpose>, D::Error> {
        let value = <PayloadProofPurpose as serde::Deserialize>::deserialize(d)?;
        check(&value).map_err(serde::de::Error::custom)?;
        Ok(Some(value))
    }
}

mod governance;
pub use governance::*;
mod read_scope;
pub use read_scope::*;
mod proofs;
pub use proofs::*;
