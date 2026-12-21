//! Key-package HTTP request/outcome DTO counterparts for the
//! `ak.self.keys.*` key-package operations
//! (`service-operation-dtos.schema.json`). Pure wire shapes; upload,
//! claim, and consumption behavior lives with the transport and server
//! crates.

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, ActorId, AuditReasonText, Base64UrlString, DeviceId, DidCoreId, DidUrl,
    DomainSeparationId, EventId, Hash, KeyPackageRef, KeypackageClaimId, MlsGroupId,
    MlsWelcomeDeliveryId, NonEmptyString, ScopeRef, StrandId,
};
use serde::{Deserialize, Serialize};

use crate::artifacts_keys::{
    Failure, KeyOperationSignature, KeyPackageClaimRecord, KeyPackageUploadEntry,
};
use crate::key_backup::KeyBackup;
use crate::keypackage_capabilities::{
    validate_advertised_keypackage_capabilities, validate_required_keypackage_capabilities,
};
use crate::mls_records::MlsKeyPackageRecord;

/// Counterpart for `keypackage-operations.schema.json#/$defs/keypackages_upload_request_body`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "UploadBodyWire")]
pub struct KeyPackagesUploadRequestBody {
    pub actor_id: ActorId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub device_id: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub agent_verification_method: Option<DidUrl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub agent_key_authorize_event_id: Option<EventId>,
    #[serde(deserialize_with = "deserialize_keypackage_nonempty")]
    pub keypackages: Vec<KeyPackageUploadEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub expires_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub strand_id: Option<StrandId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub mls_group_id: Option<MlsGroupId>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadBodyWire {
    actor_id: ActorId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    device_id: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    agent_verification_method: Option<DidUrl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    agent_key_authorize_event_id: Option<EventId>,
    #[serde(deserialize_with = "deserialize_keypackage_nonempty")]
    keypackages: Vec<KeyPackageUploadEntry>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    expires_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    strand_id: Option<StrandId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    mls_group_id: Option<MlsGroupId>,
}
impl TryFrom<UploadBodyWire> for KeyPackagesUploadRequestBody {
    type Error = &'static str;
    fn try_from(wire: UploadBodyWire) -> Result<Self, Self::Error> {
        let body = Self {
            actor_id: wire.actor_id,
            device_id: wire.device_id,
            agent_verification_method: wire.agent_verification_method,
            agent_key_authorize_event_id: wire.agent_key_authorize_event_id,
            keypackages: wire.keypackages,
            endpoint_auth_bundles: wire.endpoint_auth_bundles,
            expires_at: wire.expires_at,
            strand_id: wire.strand_id,
            mls_group_id: wire.mls_group_id,
        };
        body.validate_shape()?;
        Ok(body)
    }
}

// A missing Agent device selector defaults to an empty vector. A present
// selector must satisfy the schema before deserialization can erase presence.
pub(crate) fn deserialize_keypackage_unique_nonempty<'de, D, T>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Ord,
{
    let values = Vec::<T>::deserialize(deserializer)?;
    if values.is_empty() || values.iter().collect::<BTreeSet<_>>().len() != values.len() {
        return Err(serde::de::Error::custom(
            "KeyPackage array must be non-empty and unique",
        ));
    }
    Ok(values)
}

pub(crate) fn deserialize_keypackage_positive_millis<'de, D>(
    deserializer: D,
) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let timeout = u64::deserialize(deserializer)?;
    if timeout == 0 {
        return Err(serde::de::Error::custom(
            "millisecond value must be positive when present",
        ));
    }
    Ok(Some(timeout))
}

fn deserialize_keypackage_nonempty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let values = Vec::<T>::deserialize(deserializer)?;
    if values.is_empty() {
        return Err(serde::de::Error::custom(
            "KeyPackage array must be non-empty",
        ));
    }
    Ok(values)
}

pub(crate) fn deserialize_keypackage_string_list<'de, D>(
    deserializer: D,
) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let values = deserialize_keypackage_unique_nonempty::<D, NonEmptyString>(deserializer)?;
    Ok(values
        .into_iter()
        .map(|value| value.as_str().to_owned())
        .collect())
}

fn deserialize_keypackage_optional_string_list<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_keypackage_string_list(deserializer).map(Some)
}

impl KeyPackagesUploadRequestBody {
    pub fn validate_shape(&self) -> Result<(), &'static str> {
        validate_keypackage_account_actor(&self.actor_id)?;
        if self.keypackages.is_empty() {
            return Err("KeyPackage upload requires at least one entry");
        }
        let mut identities = BTreeSet::new();
        for entry in &self.keypackages {
            crate::artifacts_keys::validate_mls_keypackage_identity(&entry.keypackage_id)?;
            KeyPackageRef::new(&entry.keypackage_ref)?;
            if !identities.insert(entry.keypackage_id.as_str()) {
                return Err("KeyPackage upload requires unique KeyPackage identities");
            }
        }
        match (
            &self.device_id,
            &self.agent_verification_method,
            &self.agent_key_authorize_event_id,
        ) {
            (Some(_), None, None) | (None, Some(_), Some(_)) => Ok(()),
            _ => Err("KeyPackage upload must select exactly one Human-device or Agent endpoint"),
        }
    }
}

/// Convert a persisted MLS KeyPackage record into the canonical typed upload
/// entry shared by ordinary devices and Agent runtimes.
///
/// Request ownership and signing-key authorization remain caller concerns;
/// this helper owns only the record-to-wire projection so digest, expiry, and
/// last-resort semantics cannot drift between clients.
pub fn mls_key_package_record_upload_entry(
    record: &MlsKeyPackageRecord,
) -> Result<KeyPackageUploadEntry, &'static str> {
    Ok(KeyPackageUploadEntry {
        keypackage_id: record.keypackage_id.clone(),
        keypackage_ref: record.keypackage_ref.as_str().to_owned(),
        keypackage: Base64UrlString::new(record.keypackage.clone())?,
        cipher_suites: record.cipher_suites.clone(),
        capabilities: record.capabilities.clone(),
        expires_at: record
            .expires_at
            .unwrap_or(record.created_at + jiff::SignedDuration::from_hours((7) * 24)),
        created_at: record.created_at,
        last_resort: record.last_resort.then_some(true),
    })
}

fn keypackage_signing_input<T: Serialize>(
    domain: &str,
    unsigned: &T,
) -> arkret_canonical::Result<Vec<u8>> {
    let canonical = arkret_canonical::canonical_json_bytes(unsigned)?;
    let mut input = Vec::with_capacity(domain.len() + canonical.len());
    input.extend_from_slice(domain.as_bytes());
    input.extend_from_slice(&canonical);
    Ok(input)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackagesUploadResponseBody {
    pub accepted_count: u32,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub rejections: arkret_canonical::OptionalField<Vec<Failure>>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_keypackage_string_list"
    )]
    pub keypackage_refs: Vec<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerKeyPackageClaimPurpose {
    /// For a personal Sidecar, the owner claims locally at H for the exact
    /// private group and enrolled Agent under the owner's Human PCR.
    RealmMembership,
    DirectConversation,
    CallParticipation,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PeerKeyPackageRequesterAuthorization {
    Device {
        verification_method: DidUrl,
        requester_device_id: DeviceId,
        device_authorize_event_id: EventId,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        signed_at: Timestamp,
        signature: KeyOperationSignature,
    },
    RealmDevice {
        verification_method: DidUrl,
        requester_device_id: DeviceId,
        device_authorize_event_id: EventId,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        signed_at: Timestamp,
        signature: KeyOperationSignature,
    },
    Agent {
        verification_method: DidUrl,
        requester_agent_id: DidCoreId,
        agent_key_authorize_event_id: EventId,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        signed_at: Timestamp,
        signature: KeyOperationSignature,
    },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerKeyPackagesClaimFields {
    #[serde(with = "arkret_wire::claim_request_token")]
    pub claim_request_token: Base64UrlString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_account_id: Option<AccountId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_actor_id: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub requester_account_id: Option<AccountId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub requester_actor_id: Option<ActorId>,
    pub intended_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_membership_commit_id: Option<arkret_wire::StreamCommitId>,
    #[serde(rename = "claim_kind")]
    pub claim_purpose: PeerKeyPackageClaimPurpose,
    #[serde(deserialize_with = "deserialize_keypackage_unique_nonempty")]
    pub required_capabilities: Vec<NonEmptyString>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_keypackage_unique_nonempty"
    )]
    pub target_device_ids: Vec<DeviceId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_keypackage_ref: Option<KeyPackageRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_agent_id: Option<DidCoreId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_agent_verification_method: Option<DidUrl>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_agent_key_authorize_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_keypackage_positive_millis"
    )]
    pub timeout_ms: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub strand_id: Option<StrandId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub pair_key: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub last_resort_allowed: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub mls_join_admission_receipt: Option<Box<arkret_wire::MlsJoinAdmissionReceipt>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub leaf_allocation: Option<Box<arkret_wire::MlsLeafAllocation>>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackagesClaimServiceBinding {
    pub source_id: DidCoreId,
    pub destination_id: DidCoreId,
}

// Only endpoint writes and the station acknowledgement use the closed
// two-member signature. Shared claim and authorization signatures are unchanged.

mod claim;
pub use claim::*;
mod peer_claim;
pub use peer_claim::*;
mod delivery;
pub use delivery::*;
