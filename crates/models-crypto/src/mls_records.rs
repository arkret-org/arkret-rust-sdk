//! MLS record wire shapes: KeyPackage lifecycle + published-KeyPackage record,
//! and the provider-opaque MLS group-state snapshot record.
//!
//! This crate owns these record shapes so the MLS behavior layer can consume
//! them without depending on the higher crates: `MlsKeyPackageState`,
//! `MlsKeyPackageRecord`, and `MlsGroupStateRecord`.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_wire::{
    ActorId, DeviceId, Did, DidCoreId, DidUrl, EventId, Hash, MlsGroupId, project_did_to_core_id,
};
use serde::{Deserialize, Serialize};

/// Encode the only Arkret v1 RFC 9420 BasicCredential identity.
///
/// The credential is the UTF-8 RFC 8785/JCS serialization of the complete
/// closed [`ActorId`]. Callers must not substitute an endpoint selector,
/// display string, DID projection, or digest.
pub fn mls_basic_credential_identity(actor_id: &ActorId) -> arkret_wire::Result<Vec<u8>> {
    actor_id.validate()?;
    arkret_canonical::canonical_json_bytes(actor_id)
        .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))
}

/// Decode and validate an Arkret v1 RFC 9420 BasicCredential identity.
///
/// Besides requiring a closed [`ActorId`], this rejects any byte sequence that
/// is valid JSON but is not already its RFC 8785/JCS representation. A
/// receiver must validate the exact credential bytes, not normalize an
/// alternate spelling and then accept it.
pub fn decode_mls_basic_credential_identity(bytes: &[u8]) -> arkret_wire::Result<ActorId> {
    let actor_id: ActorId = serde_json::from_slice(bytes)
        .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))?;
    actor_id.validate()?;
    if mls_basic_credential_identity(&actor_id)?.as_slice() != bytes {
        return Err(arkret_wire::WireError::Protocol(
            "MLS BasicCredential identity is not canonical ActorId JCS".to_owned(),
        ));
    }
    Ok(actor_id)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MlsEndpointIdentity {
    RealmDevice {
        realm_actor_id: arkret_wire::RealmActorId,
        device_id: DeviceId,
    },
    HumanDevice {
        principal_id: DidCoreId,
        device_id: DeviceId,
    },
    AgentRuntime {
        agent_id: DidCoreId,
        verification_method: DidUrl,
        agent_key_authorize_event_id: EventId,
    },
}

impl MlsEndpointIdentity {
    pub fn human_device(principal_id: DidCoreId, device_id: DeviceId) -> Self {
        Self::HumanDevice {
            principal_id,
            device_id,
        }
    }

    pub fn agent_runtime(
        agent_id: DidCoreId,
        verification_method: DidUrl,
        agent_key_authorize_event_id: EventId,
    ) -> arkret_wire::Result<Self> {
        let (controller, fragment) =
            verification_method
                .as_str()
                .split_once('#')
                .ok_or_else(|| {
                    arkret_wire::WireError::Protocol(
                        "Agent MLS verification method has no fragment".to_owned(),
                    )
                })?;
        if fragment.is_empty() {
            return Err(arkret_wire::WireError::Protocol(
                "Agent MLS verification method has an empty fragment".to_owned(),
            ));
        }
        let controller = Did::new(controller.to_owned())?;
        if project_did_to_core_id(&controller)?.as_str() != agent_id.as_str() {
            return Err(arkret_wire::WireError::Protocol(
                "Agent MLS verification method controller mismatch".to_owned(),
            ));
        }
        Ok(Self::AgentRuntime {
            agent_id,
            verification_method,
            agent_key_authorize_event_id,
        })
    }

    pub fn matches_actor(&self, actor: &ActorId) -> bool {
        match self {
            Self::HumanDevice { principal_id, .. } => actor
                .as_account_id()
                .is_some_and(|account| &account.principal_id == principal_id),
            Self::AgentRuntime { agent_id, .. } => actor
                .as_account_id()
                .is_some_and(|account| &account.principal_id == agent_id),
            Self::RealmDevice { realm_actor_id, .. } => {
                actor.as_realm_actor_id() == Some(realm_actor_id)
            }
        }
    }

    pub fn validate(&self) -> arkret_wire::Result<()> {
        match self {
            Self::HumanDevice { .. } => Ok(()),
            Self::RealmDevice { realm_actor_id, .. } => realm_actor_id.validate(),
            Self::AgentRuntime {
                agent_id,
                verification_method,
                agent_key_authorize_event_id,
            } => Self::agent_runtime(
                agent_id.clone(),
                verification_method.clone(),
                agent_key_authorize_event_id.clone(),
            )
            .map(|_| ()),
        }
    }
}

/// Lifecycle of a published KeyPackage per `device-lifecycle.md` §2 /
/// `encryption-and-audit.md` §2.6. Once a KeyPackage is `claimed` it
/// MUST NOT be re-claimed; once `consumed` it MUST NOT return to
/// `published`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MlsKeyPackageState {
    #[default]
    Published,
    Claimed,
    Consumed,
    Revoked,
    Retired,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsKeyPackageRecord {
    /// Globally unique typed identifier (`ak:mls:kp:<uuid>`, RFC 9562 UUIDv7).
    pub keypackage_id: String,
    /// Complete holder identity carried byte-for-byte by the BasicCredential.
    pub actor_id: ActorId,
    /// Exact MLS endpoint that owns the BasicCredential and LeafNode key.
    /// Human devices and Agent runtimes are mutually exclusive; callers
    /// must not infer one from the other or synthesize a placeholder device.
    pub endpoint: MlsEndpointIdentity,
    /// MLS KeyPackage material (base64url).
    pub keypackage: String,
    /// Canonical hash of `keypackage`.
    pub keypackage_ref: Hash,
    pub cipher_suites: Vec<String>,
    /// Content / MLS profile capabilities (e.g. `mimi.content.v1`).
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Lifecycle state.
    #[serde(default)]
    pub state: MlsKeyPackageState,
    /// Bound `claim_id` once `state = claimed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<String>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
    /// Whether this is a reusable last-resort KeyPackage. Last-resort
    /// KeyPackages are NOT consumed on claim (the server keeps them
    /// claimable), so a member is always (re-)addable even after its
    /// single-use KeyPackages are exhausted. The init-key forward-secrecy
    /// trade-off is the standard MLS last-resort guarantee. The KeyPackage
    /// material MUST itself carry the OpenMLS `last_resort` extension (built
    /// via `mark_as_last_resort`) so the holder retains the init private key
    /// across repeated Welcome processing.
    #[serde(default)]
    pub last_resort: bool,
}

impl MlsKeyPackageRecord {
    /// Whether the record is currently usable for a Welcome.
    pub fn is_usable(&self) -> bool {
        !matches!(
            self.state,
            MlsKeyPackageState::Revoked
                | MlsKeyPackageState::Consumed
                | MlsKeyPackageState::Retired
        )
    }
}

/// Endpoint-scoped client-private KeyPackage inventory. This is local
/// maintenance state, not an HTTP DTO and not evidence of server inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalMlsKeyPackageInventory {
    pub endpoint: MlsEndpointIdentity,
    pub entries: BTreeMap<String, LocalMlsKeyPackageInventoryEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalMlsKeyPackageInventoryEntry {
    /// Original publication authority for verifying H's durable disposal decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_owner: Option<arkret_wire::MlsJoinSigner>,
    pub keypackage_id: String,
    pub keypackage_ref: Hash,
    pub state: MlsKeyPackageState,
    pub has_private_state: bool,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub last_resort: bool,
}

impl LocalMlsKeyPackageInventory {
    pub fn usable_single_use_count(&self, now: Timestamp) -> usize {
        self.entries
            .values()
            .filter(|entry| {
                entry.has_private_state
                    && !entry.last_resort
                    && entry.expires_at > now
                    && matches!(entry.state, MlsKeyPackageState::Published)
            })
            .count()
    }

    /// One automatic maintenance cycle produces at most this many fresh
    /// packages and never uses an upload response as a follow-up probe.
    pub fn maintenance_deficit(&self, now: Timestamp, low_water: usize) -> usize {
        low_water.saturating_sub(self.usable_single_use_count(now))
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::{ActorId, DeviceId, DidCoreId, Hash};

    use super::{
        MlsEndpointIdentity, MlsGroupStateRecord, MlsKeyPackageRecord, MlsKeyPackageState,
        decode_mls_basic_credential_identity, mls_basic_credential_identity,
    };

    fn fixture_actor() -> ActorId {
        ActorId::account(arkret_wire::AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkkatordinary".to_owned()).unwrap(),
            DidCoreId::new("ak:did_core:webvh:z6mkfixturestationa".to_owned()).unwrap(),
        ))
    }

    #[test]
    fn basic_credential_is_exact_complete_actor_jcs() {
        let actor = fixture_actor();
        let expected = br#"{"account_id":{"principal_id":"ak:did_core:webvh:z6mkkatordinary","station_id":"ak:did_core:webvh:z6mkfixturestationa"},"kind":"account"}"#;
        assert_eq!(mls_basic_credential_identity(&actor).unwrap(), expected);
        assert_eq!(
            decode_mls_basic_credential_identity(expected).unwrap(),
            actor
        );
    }

    #[test]
    fn basic_credential_rejects_noncanonical_and_projected_identities() {
        let reordered = br#"{"kind":"account","account_id":{"principal_id":"ak:did_core:webvh:z6mkkatordinary","station_id":"ak:did_core:webvh:z6mkfixturestationa"}}"#;
        let padded = br#" {"account_id":{"principal_id":"ak:did_core:webvh:z6mkkatordinary","station_id":"ak:did_core:webvh:z6mkfixturestationa"},"kind":"account"}"#;
        for rejected in [
            reordered.as_slice(),
            padded.as_slice(),
            b"ak:did_core:webvh:z6mkkatordinary".as_slice(),
            b"ak:device:01904100-0000-7000-8000-00000000aa11".as_slice(),
            b"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".as_slice(),
        ] {
            assert!(decode_mls_basic_credential_identity(rejected).is_err());
        }
    }

    #[test]
    fn keypackage_wire_state_accepts_retired_and_rejects_expired() {
        let retired: MlsKeyPackageState = serde_json::from_str("\"retired\"").unwrap();
        assert_eq!(retired, MlsKeyPackageState::Retired);
        assert_eq!(serde_json::to_string(&retired).unwrap(), "\"retired\"");
        assert!(serde_json::from_str::<MlsKeyPackageState>("\"expired\"").is_err());
    }

    #[test]
    fn local_mls_records_reject_unknown_fields() {
        let principal_id = DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap();
        let device_id =
            DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001".to_owned()).unwrap();
        let updated_at = "2026-08-25T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let actor_id = ActorId::account(arkret_wire::AccountId::new(
            principal_id.clone(),
            DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap(),
        ));
        let key_package = MlsKeyPackageRecord {
            keypackage_id: "ak:mls:kp:01904100-0000-7000-8000-000000000001".to_owned(),
            actor_id: actor_id.clone(),
            endpoint: MlsEndpointIdentity::human_device(principal_id.clone(), device_id.clone()),
            keypackage: "AQ".to_owned(),
            keypackage_ref: Hash::new(format!("sha256:{}", "1".repeat(64))).unwrap(),
            cipher_suites: vec!["MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".to_owned()],
            capabilities: vec!["mimi.content.v1".to_owned()],
            state: MlsKeyPackageState::Published,
            claim_id: None,
            created_at: updated_at.to_owned(),
            expires_at: None,
            last_resort: false,
        };
        let group = MlsGroupStateRecord {
            group_id: arkret_wire::MlsGroupId::new("QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4")
                .unwrap(),
            actor_id,
            endpoint: MlsEndpointIdentity::human_device(principal_id, device_id),
            epoch: 1,
            serialized_state: vec![1, 2, 3].into(),
            updated_at,
        };

        let mut key_package_value = serde_json::to_value(key_package).unwrap();
        assert!(serde_json::from_value::<MlsKeyPackageRecord>(key_package_value.clone()).is_ok());
        key_package_value
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".to_owned(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<MlsKeyPackageRecord>(key_package_value).is_err());

        let mut group_value = serde_json::to_value(group).unwrap();
        assert!(serde_json::from_value::<MlsGroupStateRecord>(group_value.clone()).is_ok());
        group_value
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".to_owned(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<MlsGroupStateRecord>(group_value).is_err());
    }
}

/// Provider-opaque MLS group-state snapshot record.
///
/// Applications serialize provider-specific MLS state into
/// `serialized_state` while using the typed Arkret envelopes for KeyPackages,
/// Welcomes and Commits. The SDK crypto store keeps this layer independent
/// from OpenMLS internals.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsGroupStateRecord {
    pub group_id: MlsGroupId,
    pub actor_id: ActorId,
    pub endpoint: MlsEndpointIdentity,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub epoch: u64,
    #[cfg_attr(feature="openapi",salvo(schema(value_type=Vec<u8>)))]
    pub serialized_state: zeroize::Zeroizing<Vec<u8>>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub updated_at: Timestamp,
}

impl zeroize::Zeroize for MlsGroupStateRecord {
    fn zeroize(&mut self) {
        self.serialized_state.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for MlsGroupStateRecord {}
// `serialized_state` is the full OpenMLS group snapshot (ratchet secrets +
// retained history secrets): render it redacted so a stray `{record:?}` in a
// log line can never leak decryptable key material.
impl std::fmt::Debug for MlsGroupStateRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsGroupStateRecord")
            .field("group_id", &self.group_id)
            .field("actor_id", &self.actor_id)
            .field("endpoint", &self.endpoint)
            .field("epoch", &self.epoch)
            .field(
                "serialized_state",
                &format_args!("<redacted {} bytes>", self.serialized_state.len()),
            )
            .field("updated_at", &self.updated_at)
            .finish()
    }
}
