//! Key claim and distribution DTO counterparts for `keys-operations.schema.json`.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use arkret_wire::{
    AccountId, DeviceId, DidKey, EventId, Hash, NonEmptyString, ProtocolSignature, ReasonCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::artifacts_keys::{
    AccountDeviceAlgorithmEntry, AccountDeviceKeyEntry, AlgorithmCounts, AlgorithmPrekeys,
    KeyOperationSignature, QueryAccountDeviceSelector,
};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysUploadRequestBody {
    pub device_id: DeviceId,
    pub device_signature: KeyOperationSignature,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub one_time_keys: AlgorithmPrekeys,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fallback_keys: AlgorithmPrekeys,
}

/// Canonical unsigned projection for `keys/upload`.
///
/// Both key maps are always serialized, including as `{}`, because the
/// signature transcript in `device-lifecycle.md` §8.1 fixes that exact shape.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysUploadFields {
    pub device_id: DeviceId,
    pub one_time_keys: AlgorithmPrekeys,
    pub fallback_keys: AlgorithmPrekeys,
}

fn validate_prekey_identifiers(
    one_time: &AlgorithmPrekeys,
    fallback: &AlgorithmPrekeys,
) -> arkret_wire::Result<()> {
    for prekey in one_time.values().chain(fallback.values()) {
        prekey.validate_key_id()?;
    }
    Ok(())
}

impl KeysUploadRequestBody {
    pub fn validate_key_ids(&self) -> arkret_wire::Result<()> {
        validate_prekey_identifiers(&self.one_time_keys, &self.fallback_keys)
    }

    #[must_use]
    pub fn unsigned(&self) -> KeysUploadFields {
        KeysUploadFields {
            device_id: self.device_id.clone(),
            one_time_keys: self.one_time_keys.clone(),
            fallback_keys: self.fallback_keys.clone(),
        }
    }
}

impl KeysUploadFields {
    pub fn validate_key_ids(&self) -> arkret_wire::Result<()> {
        validate_prekey_identifiers(&self.one_time_keys, &self.fallback_keys)
    }

    #[must_use]
    pub fn into_signed(self, device_signature: KeyOperationSignature) -> KeysUploadRequestBody {
        KeysUploadRequestBody {
            device_id: self.device_id,
            device_signature,
            one_time_keys: self.one_time_keys,
            fallback_keys: self.fallback_keys,
        }
    }
}

pub const KEYS_UPLOAD_SIGNATURE_DOMAIN: &str = "ak.keys-upload-v1\n";

/// Build the one SDK-owned `keys/upload` signing transcript.
pub fn keys_upload_signing_input(unsigned: &KeysUploadFields) -> arkret_canonical::Result<Vec<u8>> {
    unsigned
        .validate_key_ids()
        .map_err(|error| arkret_canonical::CanonicalError::Protocol(error.to_string()))?;
    let canonical = arkret_canonical::canonical_json_bytes(unsigned)?;
    let mut input = Vec::with_capacity(KEYS_UPLOAD_SIGNATURE_DOMAIN.len() + canonical.len());
    input.extend_from_slice(KEYS_UPLOAD_SIGNATURE_DOMAIN.as_bytes());
    input.extend_from_slice(&canonical);
    Ok(input)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysUploadResponseBody {
    pub one_time_key_counts: AlgorithmCounts,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fallback_keys: AlgorithmPrekeys,
}

/// At most 16 accounts per directory read, local and cross-Station alike
/// (`device-lifecycle.md` §8). An over-limit request fails whole; it is never
/// truncated.
pub const MAX_KEYS_QUERY_ACCOUNTS: usize = 16;
/// At most 32 devices per selected account.
pub const MAX_KEYS_QUERY_DEVICES_PER_ACCOUNT: usize = 32;
/// Canonical byte budget of either direction of both keys query operations.
pub const KEYS_QUERY_MAX_BYTES: usize = 65_536;

fn validate_device_key_selectors(
    selectors: &[QueryAccountDeviceSelector],
) -> arkret_wire::Result<()> {
    if selectors.is_empty() || selectors.len() > MAX_KEYS_QUERY_ACCOUNTS {
        return Err(arkret_wire::WireError::Protocol(
            "keys query selects 1..16 accounts and is never truncated".to_owned(),
        ));
    }
    arkret_wire::validate_identity_entries(selectors)
}

fn validate_keys_query_bytes(value: &impl Serialize, request: bool) -> arkret_wire::Result<()> {
    if arkret_canonical::canonical_json_bytes(value)?.len() > KEYS_QUERY_MAX_BYTES {
        return Err(arkret_wire::WireError::ProtocolCode {
            code: if request {
                arkret_wire::ErrorCode::PayloadTooLarge
            } else {
                arkret_wire::ErrorCode::LimitExceeded
            },
            message: "keys query exceeds its canonical byte budget".to_owned(),
        });
    }
    Ok(())
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysQueryRequestBody {
    #[serde(
        deserialize_with = "arkret_wire::deserialize_identity_entries",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub device_keys: Vec<QueryAccountDeviceSelector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<u64>)))]
    pub timeout_ms: Option<NonZeroU64>,
}

impl KeysQueryRequestBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        validate_device_key_selectors(&self.device_keys)?;
        validate_keys_query_bytes(self, true)
    }
}

/// Directory status of a `(principal_id, device_id)` pair at query time.
///
/// `active` = a `ak.device.authorize` is in effect and the device is not
/// revoked; `revoked` = a `ak.device.revoke` is in effect. Servers MUST omit
/// non-active devices from the rows of [`KeysQueryResponseBody::device_keys`].
/// Shared device lifecycle status. Individual wire surfaces narrow the allowed
/// variants in their own schema; for example, a keys-query attestation pins
/// `keys-operations.schema.json#/$defs/device_projection_attestation_core/properties/device_status`
/// to `active`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Active,
    Revoked,
}

impl DeviceStatus {
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceGenerationState {
    pub current_device_generation_ref: u64,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProjectionAttestation {
    pub attestation: DeviceProjectionAttestationCore,
    pub proof: ProtocolSignature,
}

/// Proof context of [`DeviceProjectionAttestation`]. It is its own registered
/// context and deliberately not the resolution attestation's: a signature made
/// about an account's public resolution projection must never be
/// reinterpretable as a statement about one of its devices.
pub const DEVICE_PROJECTION_ATTESTATION_CONTEXT: &str =
    arkret_wire::ProofContextId::DEVICE_PROJECTION_ATTESTATION_PROOF_V1;

impl DeviceProjectionAttestation {
    pub fn proof_signing_bytes(&self) -> arkret_wire::Result<Vec<u8>> {
        let core = &self.attestation;
        let payload_digest = Hash::new(arkret_canonical::canonical_sha256(
            &serde_json::json!({"attestation": core}),
        )?)?;
        let mut binding = serde_json::json!({
            "context": DEVICE_PROJECTION_ATTESTATION_CONTEXT,
            "payload_digest": payload_digest,
            "account_id": core.account_id,
            "device_id": core.device_id,
            "device_signing_key_did": core.device_signing_key_did,
            "hpke_key": core.hpke_key,
            "device_authorize_event_id": core.device_authorize_event_id,
            "authorized_generation_ref": core.authorized_generation_ref,
            "device_status": core.device_status,
            "attested_at": arkret_canonical::format_timestamp_canonical(core.attested_at),
            "expires_at": arkret_canonical::format_timestamp_canonical(core.expires_at),
            "verification_method": self.proof.verification_method,
            "created_at": arkret_canonical::format_timestamp_canonical(self.proof.created_at),
        });
        if let Some(digest) = &core.owner_transfer_acceptance_intent_digest {
            binding["owner_transfer_acceptance_intent_digest"] = serde_json::to_value(digest)?;
        }
        arkret_canonical::canonical_json_bytes(&binding)
            .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))
    }
}

impl ForwardDeviceProjectionAttestation {
    pub fn proof_signing_bytes(&self) -> arkret_wire::Result<Vec<u8>> {
        let core = &self.attestation;
        let payload_digest = Hash::new(arkret_canonical::canonical_sha256(
            &serde_json::json!({"attestation": core}),
        )?)?;
        arkret_canonical::canonical_json_bytes(&serde_json::json!({
            "context": DEVICE_PROJECTION_ATTESTATION_CONTEXT,
            "payload_digest": payload_digest,
            "account_id": core.account_id,
            "device_id": core.device_id,
            "device_signing_key_did": core.device_signing_key_did,
            "hpke_key": core.hpke_key,
            "device_authorize_event_id": core.device_authorize_event_id,
            "authorized_generation_ref": core.authorized_generation_ref,
            "device_status": core.device_status,
            "attested_at": arkret_canonical::format_timestamp_canonical(core.attested_at),
            "expires_at": arkret_canonical::format_timestamp_canonical(core.expires_at),
            "verification_method": self.proof.verification_method,
            "created_at": arkret_canonical::format_timestamp_canonical(self.proof.created_at),
        }))
        .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))
    }
}

impl DeviceKeyView {
    /// Return whether this device is usable in the reducer's current accepted
    /// generation.
    ///
    /// This is the generation half of the §8.2 gate only. The proof half was
    /// already discharged by the client's own Station before this row existed;
    /// the client has no origin proof here and MUST NOT try to reconstruct one.
    pub fn is_usable_in_generation(&self, generation: Option<&DeviceGenerationState>) -> bool {
        if self.device_projection.device_status != DeviceStatus::Active {
            return false;
        }
        match generation {
            Some(state) => {
                self.device_projection.authorized_generation_ref
                    == state.current_device_generation_ref
            }
            None => false,
        }
    }

    /// Row-local invariants of a self-surface projection.
    ///
    /// There is no `(account_id, device_id)` to cross-check here — those live
    /// only in the enclosing entry and map key — and deliberately no path from
    /// this pruned projection back to `signer_evidence_ref` or to an origin
    /// attestation.
    pub fn validate_projection(&self) -> arkret_wire::Result<()> {
        self.signer_evidence_ref.content_digest()?;
        if self.device_projection.device_status != DeviceStatus::Active {
            return Err(arkret_wire::WireError::Protocol(
                "verified device projection does not project a usable device".to_owned(),
            ));
        }
        if self.device_projection.attested_at >= self.device_projection.expires_at {
            return Err(arkret_wire::WireError::Protocol(
                "verified device projection is not a positive validity window".to_owned(),
            ));
        }
        Ok(())
    }
}

impl PeerDeviceKeyView {
    /// Return whether this device is usable in the reducer's current accepted
    /// generation.
    ///
    /// This is the generation half of the §8.2 gate only. A caller MUST also
    /// verify the attestation proof before treating the attested keys as usable;
    /// `arkret-signatures` owns that half because it needs the serving Station's DID Document.
    pub fn is_usable_in_generation(&self, generation: Option<&DeviceGenerationState>) -> bool {
        let attested = &self.device_projection_attestation.attestation;
        if attested.device_status != DeviceStatus::Active {
            return false;
        }
        match generation {
            Some(state) => {
                attested.authorized_generation_ref == state.current_device_generation_ref
            }
            None => false,
        }
    }

    /// Bind the attestation to the `(account_id, device_id)` map keys it travels under.
    ///
    /// This does not verify the detached proof; it rejects a swapped or edited
    /// row before a caller spends a signature check on it.
    pub fn validate_attestation_binding(
        &self,
        account_id: &AccountId,
        device_id: &DeviceId,
    ) -> arkret_wire::Result<()> {
        self.signer_evidence_ref.content_digest()?;
        let core = &self.device_projection_attestation.attestation;
        if &core.account_id != account_id || &core.device_id != device_id {
            return Err(arkret_wire::WireError::Protocol(
                "device projection attestation addresses a different (account, device)".to_owned(),
            ));
        }
        if core.device_status != DeviceStatus::Active {
            return Err(arkret_wire::WireError::Protocol(
                "device projection attestation does not attest a usable device".to_owned(),
            ));
        }
        if core.attested_at >= core.expires_at {
            return Err(arkret_wire::WireError::Protocol(
                "device projection attestation is not a positive validity window".to_owned(),
            ));
        }
        Ok(())
    }

    /// Project the verified peer row onto the restricted client-facing shape.
    ///
    /// The caller MUST have verified `device_projection_attestation` against
    /// the origin Station's DID Document first; this only prunes what the
    /// client is allowed to see.
    pub fn project_verified_row(
        &self,
        account_id: &AccountId,
        device_id: &DeviceId,
    ) -> arkret_wire::Result<DeviceKeyView> {
        self.validate_attestation_binding(account_id, device_id)?;
        let core = &self.device_projection_attestation.attestation;
        if core.owner_transfer_acceptance_intent_digest.is_some() {
            return Err(arkret_wire::WireError::Protocol(
                "finite owner transfer source cannot be projected as an ordinary client directory row".into(),
            ));
        }
        Ok(DeviceKeyView {
            signer_evidence_ref: self.signer_evidence_ref.clone(),
            algorithms: self.algorithms.clone(),
            trust_algorithms: self.trust_algorithms.clone(),
            device_projection: VerifiedDeviceProjection {
                device_signing_key_did: core.device_signing_key_did.clone(),
                hpke_key: core.hpke_key.clone(),
                device_authorize_event_id: core.device_authorize_event_id.clone(),
                authorized_generation_ref: core.authorized_generation_ref,
                device_status: core.device_status,
                attested_at: core.attested_at,
                expires_at: core.expires_at,
                authorization_window: core.authorization_window.clone(),
            },
        })
    }
}

/// Closed non-enumerating reason space of the device directory read surfaces.
///
/// `device_result_unavailable` covers absent, invisible, unrelated, revoked,
/// fenced and policy-denied targets with one indistinguishable value.
/// `device_directory_unavailable` states only that the requester's own Station
/// could not obtain or verify a current attested projection this time; it never
/// depends on target state.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryFailureReason {
    DeviceResultUnavailable,
    DeviceDirectoryUnavailable,
}

/// Closed failure row of `self/keys/query` and `peer/keys/query`.
///
/// A missing row and an empty `device_keys` map are *not* substitutes for this
/// value: a caller that cannot fetch the directory must be able to tell that
/// apart from a target that has no usable device.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryFailure {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<DeviceId>,
    pub reason_code: QueryFailureReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<u64>)))]
    pub retry_after_ms: Option<NonZeroU64>,
}

impl QueryFailure {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if self.retry_after_ms.is_some()
            && self.reason_code != QueryFailureReason::DeviceDirectoryUnavailable
        {
            return Err(arkret_wire::WireError::Protocol(
                "a target-private device query failure must not carry retry_after_ms".to_owned(),
            ));
        }
        Ok(())
    }
}

fn validate_query_failures(failures: &[QueryFailure]) -> arkret_wire::Result<()> {
    if failures.len() > 512 {
        return Err(arkret_wire::WireError::Protocol(
            "device query failures exceed the registered bound".to_owned(),
        ));
    }
    failures.iter().try_for_each(QueryFailure::validate)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysQueryResponseBody {
    #[serde(
        deserialize_with = "arkret_wire::deserialize_identity_entries",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub device_keys: Vec<QueryAccountDeviceEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<QueryFailure>,
    /// Reducer-managed B-model device generation fence by complete account.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_identity_entries",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub device_generations: Vec<AccountDeviceGenerationEntry>,
}

/// `keys-operations.schema.json#/$defs/query_device_keys`.
pub type DeviceKeyViews = BTreeMap<DeviceId, DeviceKeyView>;

/// `keys-operations.schema.json#/$defs/peer_query_device_keys`.
pub type PeerDeviceKeyViews = BTreeMap<DeviceId, PeerDeviceKeyView>;

impl arkret_wire::CanonicalIdentityEntry for QueryAccountDeviceEntry {
    type Identity = AccountId;
    fn identity(&self) -> &AccountId {
        &self.account_id
    }
    fn validate_entry(&self) -> arkret_wire::Result<()> {
        for record in self.device_keys.values() {
            record.validate_projection()?;
        }
        Ok(())
    }
}

impl arkret_wire::CanonicalIdentityEntry for PeerQueryAccountDeviceEntry {
    type Identity = AccountId;
    fn identity(&self) -> &AccountId {
        &self.account_id
    }
    fn validate_entry(&self) -> arkret_wire::Result<()> {
        for (device_id, record) in &self.device_keys {
            record.validate_attestation_binding(&self.account_id, device_id)?;
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeviceGenerationEntry {
    pub account_id: AccountId,
    pub generation_state: DeviceGenerationState,
}

impl arkret_wire::CanonicalIdentityEntry for AccountDeviceGenerationEntry {
    type Identity = AccountId;
    fn identity(&self) -> &AccountId {
        &self.account_id
    }
}

impl KeysQueryResponseBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        validate_query_failures(&self.failures)?;
        validate_keys_query_bytes(self, false)
    }

    pub fn devices_for(&self, account_id: &AccountId) -> Option<&DeviceKeyViews> {
        self.device_keys
            .iter()
            .find(|entry| &entry.account_id == account_id)
            .map(|entry| &entry.device_keys)
    }

    pub fn generation_for(&self, account_id: &AccountId) -> Option<&DeviceGenerationState> {
        self.device_generations
            .iter()
            .find(|entry| &entry.account_id == account_id)
            .map(|entry| &entry.generation_state)
    }
}

/// Declared use of the requested directory rows. The destination authorizes
/// each purpose independently and never clears the broadest one once.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerKeysQueryPurpose {
    E2eeMessageEncryption,
    MlsGroupAdmission,
    CallMedia,
    RealmOwnerTransferAcceptance,
}

/// Closed relationship the requesting Station asserts. The destination
/// re-derives it from its own accepted state; the assertion never authorizes by
/// itself. The `contact` branch deliberately carries no `realm_id` because a
/// legitimate Contact needs no shared Realm.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PeerKeysRelationshipBasis {
    MlsJoinReservation {
        reservation: Box<arkret_wire::MlsJoinReservation>,
    },
    RealmMembership {
        realm_id: arkret_wire::RealmId,
    },
    /// Declared as an empty struct variant so `deny_unknown_fields` actually
    /// applies: a unit variant of an internally tagged enum silently accepts a
    /// smuggled `realm_id`, which is exactly the shape the closed contact branch
    /// forbids.
    Contact {},
}

/// Body of `ak.peer.keys.read.lookup.v1` (`POST /_arkret/peer/keys/query`).
///
/// This is the only registered carrier for a cross-Station `keys/query` target:
/// the client asks its own Station, which authenticates itself with its own
/// RFC 9421 service signature. No client SessionGrant, DPoP or local bearer is
/// ever forwarded, and the client never connects to the origin Station itself.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerKeysQueryRequestBody {
    pub request_id: arkret_wire::RequestId,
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
    pub requester_actor_id: Option<arkret_wire::ActorId>,
    pub purpose: PeerKeysQueryPurpose,
    pub relationship_basis: PeerKeysRelationshipBasis,
    #[serde(
        deserialize_with = "arkret_wire::deserialize_identity_entries",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub device_keys: Vec<QueryAccountDeviceSelector>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub owner_transfer_acceptance:
        Option<crate::realm_owner_transfer::RealmOwnerTransferAcceptance>,
}

impl PeerKeysQueryRequestBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        let requester = self.requester()?;
        if let PeerKeysRelationshipBasis::MlsJoinReservation { reservation } =
            &self.relationship_basis
        {
            let arkret_wire::MlsWelcomeRecipientEndpoint::Device { device_id } =
                &reservation.target.endpoint
            else {
                return Err(arkret_wire::WireError::Protocol(
                    "reservation target needs a device".into(),
                ));
            };
            if self.purpose != PeerKeysQueryPurpose::MlsGroupAdmission
                || self.requester_account_id.is_none()
                || requester != reservation.committer.actor_id
                || self.requester_account_id.as_ref().map(|a| &a.station_id)
                    != Some(&reservation.issuer_station_id)
                || self.device_keys.len() != 1
                || self.device_keys[0].device_ids.as_slice() != std::slice::from_ref(device_id)
                || reservation.target.actor_id.as_account_id()
                    != Some(&self.device_keys[0].account_id)
            {
                return Err(arkret_wire::WireError::Protocol(
                    "lookup differs from the signed reservation".into(),
                ));
            }
        }
        if let Some(actor) = requester.as_realm_actor_id()
            && (self.purpose != PeerKeysQueryPurpose::MlsGroupAdmission
                || !matches!(&self.relationship_basis,
                    PeerKeysRelationshipBasis::RealmMembership { realm_id } if realm_id == &actor.realm_id))
        {
            return Err(arkret_wire::WireError::Protocol(
                "Realm device lookup requires MLS admission in the requester's Realm".into(),
            ));
        }
        validate_device_key_selectors(&self.device_keys)?;
        for selector in &self.device_keys {
            selector.account_id.validate()?;
        }
        match (&self.purpose, &self.owner_transfer_acceptance) {
            (PeerKeysQueryPurpose::RealmOwnerTransferAcceptance, Some(source)) => {
                source.validate()?;
                let device = source.intent.successor_device(&source.acceptance)?;
                if requester != source.intent.actor_id
                    || self.requester_account_id.is_none()
                    || !matches!(&self.relationship_basis,
                        PeerKeysRelationshipBasis::RealmMembership {realm_id}
                        if realm_id==&source.intent.payload_without_successor_acceptance.realm_id)
                    || self.device_keys.len() != 1
                    || self.device_keys[0].account_id != *source.intent.successor_account()?
                    || self.device_keys[0].device_ids.as_slice() != [device]
                {
                    return Err(arkret_wire::WireError::Protocol(
                        "owner transfer key lookup does not bind its exact author/Realm/successor Device".into(),
                    ));
                }
            }
            (PeerKeysQueryPurpose::RealmOwnerTransferAcceptance, None) | (_, Some(_)) => {
                return Err(arkret_wire::WireError::Protocol(
                    "finite owner transfer source is required only for its registered purpose"
                        .into(),
                ));
            }
            _ => {}
        }
        validate_keys_query_bytes(self, true)
    }

    pub fn requester(&self) -> arkret_wire::Result<arkret_wire::ActorId> {
        peer_keys_requester(&self.requester_account_id, &self.requester_actor_id)
    }

    /// Every selected target belongs to one destination Station, which the
    /// caller MUST have authenticated as `Destination-Service-ID`.
    pub fn destination_station_id(&self) -> arkret_wire::Result<&arkret_wire::DidCoreId> {
        let first = self
            .device_keys
            .first()
            .map(|selector| &selector.account_id.station_id)
            .ok_or_else(|| {
                arkret_wire::WireError::Protocol(
                    "peer keys query selects no destination account".to_owned(),
                )
            })?;
        if self
            .device_keys
            .iter()
            .any(|selector| &selector.account_id.station_id != first)
        {
            return Err(arkret_wire::WireError::Protocol(
                "peer keys query targets more than one destination Station".to_owned(),
            ));
        }
        Ok(first)
    }
}

/// Success body of `ak.peer.keys.read.lookup.v1`.
///
/// The destination adds no response signature layer: every row carries the
/// origin's own `device_projection_attestation`, which the requesting Station
/// verifies before handing the client a restricted typed result.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerKeysQueryResponseBody {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reservation_check: Option<arkret_wire::MlsJoinDeviceCheck>,
    pub request_id: arkret_wire::RequestId,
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
    pub requester_actor_id: Option<arkret_wire::ActorId>,
    #[serde(
        deserialize_with = "arkret_wire::deserialize_identity_entries",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub device_keys: Vec<PeerQueryAccountDeviceEntry>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_identity_entries",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub device_generations: Vec<AccountDeviceGenerationEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<QueryFailure>,
}

impl PeerKeysQueryResponseBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        peer_keys_requester(&self.requester_account_id, &self.requester_actor_id)?;
        validate_query_failures(&self.failures)?;
        validate_keys_query_bytes(self, false)
    }

    /// Reject a response that answers a different request or requester before
    /// any row is installed.
    pub fn validate_for_request(
        &self,
        request: &PeerKeysQueryRequestBody,
    ) -> arkret_wire::Result<()> {
        request.validate()?;
        self.validate()?;
        if self.request_id != request.request_id
            || self.requester_account_id != request.requester_account_id
            || self.requester_actor_id != request.requester_actor_id
        {
            return Err(arkret_wire::WireError::ProtocolCode {
                code: arkret_wire::ErrorCode::StateMismatch,
                message: "peer keys query result answers a different request or requester"
                    .to_owned(),
            });
        }
        if let PeerKeysRelationshipBasis::MlsJoinReservation { .. } = &request.relationship_basis {
            let check = self.reservation_check.as_ref().ok_or_else(|| {
                arkret_wire::WireError::Protocol("reservation check is missing".into())
            })?;
            if !self.device_keys.is_empty()
                || !self.device_generations.is_empty()
                || !self.failures.is_empty()
                || &check.issuer_station_id != request.destination_station_id()?
                || arkret_canonical::canonical_sha256(request)? != check.request_digest.as_str()
            {
                return Err(arkret_wire::WireError::Protocol(
                    "reservation check differs from requested device".into(),
                ));
            }
            return Ok(());
        }
        if self.reservation_check.is_some() {
            return Err(arkret_wire::WireError::Protocol(
                "unexpected reservation check".into(),
            ));
        }
        let selected: std::collections::BTreeSet<_> = request
            .device_keys
            .iter()
            .map(|selector| &selector.account_id)
            .collect();
        if self
            .device_keys
            .iter()
            .any(|entry| !selected.contains(&entry.account_id))
            || self
                .device_generations
                .iter()
                .any(|entry| !selected.contains(&entry.account_id))
        {
            return Err(arkret_wire::WireError::ProtocolCode {
                code: arkret_wire::ErrorCode::StateMismatch,
                message: "peer keys query result carries an unselected account".to_owned(),
            });
        }
        let expected_intent_digest = request
            .owner_transfer_acceptance
            .as_ref()
            .map(|source| source.intent.digest())
            .transpose()?;
        for account in &self.device_keys {
            for (device_id, row) in &account.device_keys {
                let core = &row.device_projection_attestation.attestation;
                if core.owner_transfer_acceptance_intent_digest != expected_intent_digest {
                    return Err(arkret_wire::WireError::Protocol(
                        "peer key row does not bind its requested finite purpose".into(),
                    ));
                }
                if expected_intent_digest.is_some()
                    && (core.account_id != account.account_id
                        || &core.device_id != device_id
                        || !request.device_keys.iter().any(|selection| {
                            selection.account_id == account.account_id
                                && selection.device_ids.contains(device_id)
                        }))
                {
                    return Err(arkret_wire::WireError::Protocol(
                        "owner transfer peer row is not the exact selected Account/Device".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn peer_keys_requester(
    account: &Option<AccountId>,
    actor: &Option<arkret_wire::ActorId>,
) -> arkret_wire::Result<arkret_wire::ActorId> {
    match (account, actor) {
        (Some(account), None) => {
            account.validate()?;
            Ok(arkret_wire::ActorId::account(account.clone()))
        }
        (None, Some(actor)) if actor.as_realm_actor_id().is_some() => {
            actor.validate()?;
            Ok(actor.clone())
        }
        _ => Err(arkret_wire::WireError::Protocol(
            "peer device lookup requires exactly one Account or Realm requester".into(),
        )),
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysClaimRequestBody {
    #[serde(
        deserialize_with = "arkret_wire::deserialize_identity_entries",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub one_time_keys: Vec<AccountDeviceAlgorithmEntry>,
}

/// Per-target failure returned by the keys *claim* operations only.
///
/// The directory read surfaces (`self/keys/query`, `peer/keys/query`) use the
/// closed [`QueryFailure`] instead: an open `reason_code` there would leak
/// target state and let a caller distinguish an absent account from a revoked
/// one.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysOperationFailure {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<NonEmptyString>,
    pub reason_code: ReasonCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<u64>)))]
    pub retry_after_ms: Option<NonZeroU64>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysClaimResponseBody {
    #[serde(
        deserialize_with = "arkret_wire::deserialize_identity_entries",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub one_time_keys: Vec<AccountDeviceKeyEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<KeysOperationFailure>,
}

#[cfg(test)]
mod device_generation_tests {
    use arkret_wire::Base64UrlString;
    use serde_json::json;

    use super::*;

    #[test]
    fn keys_upload_transcript_is_sdk_owned_and_keeps_empty_maps() {
        let unsigned = KeysUploadFields {
            device_id: DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap(),
            one_time_keys: BTreeMap::new(),
            fallback_keys: BTreeMap::new(),
        };

        assert_eq!(
            String::from_utf8(keys_upload_signing_input(&unsigned).unwrap()).unwrap(),
            concat!(
                "ak.keys-upload-v1\n",
                "{\"device_id\":\"ak:device:0196419b-0000-7000-8000-000000000001\",",
                "\"fallback_keys\":{},\"one_time_keys\":{}}"
            )
        );

        let signed = unsigned.into_signed(KeyOperationSignature {
            kid: NonEmptyString::new("did:web:alice.example#device").unwrap(),
            signature_algorithm: Some(NonEmptyString::new("Ed25519").unwrap()),
            signature: Base64UrlString::new("c2ln").unwrap(),
        });
        assert_eq!(
            signed
                .device_signature
                .signature_algorithm
                .unwrap()
                .as_str(),
            "Ed25519"
        );
    }

    #[test]
    fn upload_prekey_handles_are_checked_in_both_maps_before_transcript_output() {
        for fallback in [false, true] {
            for literal in [
                " ".to_owned(),
                "é".to_owned(),
                "🦀".repeat(256),
                String::new(),
                "ak:key:invalid".into(),
                "🦀".repeat(257),
            ] {
                let mut prekey: crate::artifacts_keys::SignedPrekey = serde_json::from_value(json!({
                    "key":"YWJj", "algorithm":"Ed25519", "signature":{"kid":"did:web:alice.example#device","signature":"c2ln"}, "key_id":"valid"
                })).unwrap();
                // Assignment intentionally bypasses the serde adapter.
                prekey.key_id = Some(
                    NonEmptyString::new(if literal.is_empty() {
                        "valid"
                    } else {
                        &literal
                    })
                    .unwrap(),
                );
                if literal.is_empty() {
                    assert!(serde_json::from_value::<crate::artifacts_keys::SignedPrekey>(json!({"key":"YWJj","algorithm":"Ed25519","signature":{"kid":"k","signature":"c2ln"},"key_id":""})).is_err());
                    continue;
                }
                let mut unsigned = KeysUploadFields {
                    device_id: DeviceId::new(DEVICE_ID).unwrap(),
                    one_time_keys: BTreeMap::new(),
                    fallback_keys: BTreeMap::new(),
                };
                let map = if fallback {
                    &mut unsigned.fallback_keys
                } else {
                    &mut unsigned.one_time_keys
                };
                map.insert(NonEmptyString::new("test").unwrap(), prekey);
                let valid =
                    arkret_wire::validate_bounded_non_typed_identifier(&literal, 256).is_ok();
                let input = keys_upload_signing_input(&unsigned);
                let canonical_valid = valid && arkret_canonical::canonical::is_nfc(&literal);
                assert_eq!(input.is_ok(), canonical_valid);
                if valid && !canonical_valid {
                    assert!(
                        input
                            .as_ref()
                            .unwrap_err()
                            .to_string()
                            .contains("Unicode NFC")
                    );
                    assert_eq!(
                        serde_json::to_value(&unsigned).unwrap()[if fallback {
                            "fallback_keys"
                        } else {
                            "one_time_keys"
                        }]["test"]["key_id"],
                        literal
                    );
                }
                if canonical_valid {
                    let mut expected = KEYS_UPLOAD_SIGNATURE_DOMAIN.as_bytes().to_vec();
                    expected.extend(arkret_canonical::canonical_json_bytes(&unsigned).unwrap());
                    assert_eq!(input.unwrap(), expected);
                    let value = serde_json::to_value(&unsigned).unwrap();
                    assert_eq!(
                        value[if fallback {
                            "fallback_keys"
                        } else {
                            "one_time_keys"
                        }]["test"]["key_id"],
                        literal
                    );
                }
                let signature = KeyOperationSignature {
                    kid: NonEmptyString::new("did:web:alice.example#device").unwrap(),
                    signature_algorithm: None,
                    signature: Base64UrlString::new("c2ln").unwrap(),
                };
                assert_eq!(
                    unsigned.into_signed(signature).validate_key_ids().is_ok(),
                    valid
                );
            }
        }
    }

    const DEVICE_SIGNING_KEY: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuVkhY7g94pVQyG98x";
    const DEVICE_AUTHORIZE_EVENT: &str = "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e";
    const PRINCIPAL_ID: &str = "ak:did_core:webvh:z6mkfixture";
    const STATION_ID: &str = "ak:did_core:webvh:z6mkfixtureps";
    const DEVICE_ID: &str = "ak:device:0196419b-0000-7000-8000-000000000001";

    fn peer_row(generation: u64) -> serde_json::Value {
        let trust_algorithm = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
        json!({
            "signer_evidence_ref": format!("ak:signer_evidence:sha256:{}", "a".repeat(64)),
            "algorithms": {},
            "trust_algorithms": [trust_algorithm],
            "device_projection_attestation": {
                "attestation": {
                    "account_id": {"principal_id": PRINCIPAL_ID, "station_id": STATION_ID},
                    "device_id": DEVICE_ID,
                    "device_signing_key_did": DEVICE_SIGNING_KEY,
                    "hpke_key": "hpke-1",
                    "device_authorize_event_id": DEVICE_AUTHORIZE_EVENT,
                    "authorized_generation_ref": generation,
                    "authorization_window": {"not_before": "2026-08-01T00:00:00.000Z", "expires_at": null},
                    "device_status": "active",
                    "attested_at": "2026-08-15T00:00:00.000Z",
                    "expires_at": "2026-08-15T00:10:00.000Z"
                },
                "proof": {
                    "verification_method": "did:webvh:z6mkfixtureps:ps.example#signing-1",
                    "created_at": "2026-08-15T00:00:00.000Z",
                    "jws": "eyJhbGciOiJFZDI1NTE5In0..c2ln"
                }
            }
        })
    }

    fn self_row(generation: u64) -> serde_json::Value {
        let trust_algorithm = arkret_wire::generated::HPKE_SUITES[2].canonical_id;
        json!({
            "signer_evidence_ref": format!("ak:signer_evidence:sha256:{}", "a".repeat(64)),
            "algorithms": {},
            "trust_algorithms": [trust_algorithm],
            "device_projection": {
                "device_signing_key_did": DEVICE_SIGNING_KEY,
                "hpke_key": "hpke-1",
                "device_authorize_event_id": DEVICE_AUTHORIZE_EVENT,
                "authorized_generation_ref": generation,
                "device_status": "active",
                "attested_at": "2026-08-15T00:00:00.000Z",
                "expires_at": "2026-08-15T00:10:00.000Z",
                "authorization_window": {"not_before": "2026-08-01T00:00:00.000Z", "expires_at": null}
            }
        })
    }

    #[test]
    fn device_generation_must_be_current_and_fully_anchored() {
        let generation = DeviceGenerationState {
            current_device_generation_ref: 7,
        };
        let record: DeviceKeyView = serde_json::from_value(self_row(7)).unwrap();
        assert!(record.is_usable_in_generation(Some(&generation)));
        assert!(!record.is_usable_in_generation(None));

        let stale: DeviceKeyView = serde_json::from_value(self_row(6)).unwrap();
        assert!(!stale.is_usable_in_generation(Some(&generation)));

        let peer: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
        assert!(peer.is_usable_in_generation(Some(&generation)));
    }

    #[test]
    fn a_device_row_requires_its_own_projection_member() {
        let mut without_attestation = peer_row(7);
        without_attestation
            .as_object_mut()
            .unwrap()
            .remove("device_projection_attestation");
        assert!(serde_json::from_value::<PeerDeviceKeyView>(without_attestation).is_err());

        let mut without_projection = self_row(7);
        without_projection
            .as_object_mut()
            .unwrap()
            .remove("device_projection");
        assert!(serde_json::from_value::<DeviceKeyView>(without_projection).is_err());
    }

    /// The two surfaces are different types on purpose. A client row can never
    /// smuggle in an origin proof, and a peer row can never be read as a client
    /// row by dropping one.
    #[test]
    fn self_and_peer_rows_are_not_interchangeable() {
        assert!(serde_json::from_value::<DeviceKeyView>(peer_row(7)).is_err());
        assert!(serde_json::from_value::<PeerDeviceKeyView>(self_row(7)).is_err());

        let mut smuggled = self_row(7);
        smuggled["device_projection_attestation"] =
            peer_row(7)["device_projection_attestation"].clone();
        assert!(
            serde_json::from_value::<DeviceKeyView>(smuggled).is_err(),
            "the self row is closed: it carries no origin attestation"
        );

        // The projection itself names no (account, device): it is positioned by
        // the enclosing entry and map key, so it cannot be replayed as a
        // free-standing statement about some other device.
        let projection = self_row(7)["device_projection"].clone();
        assert!(projection.get("account_id").is_none());
        assert!(projection.get("device_id").is_none());
    }

    /// A self row exposes no material from which a caller could assemble an
    /// `AccountDeviceSignerEvidence`, which requires a complete signed
    /// `DeviceProjectionAttestation`.
    #[test]
    fn a_self_row_offers_no_signed_evidence_to_reconstruct() {
        let record: DeviceKeyView = serde_json::from_value(self_row(7)).unwrap();
        record.validate_projection().unwrap();
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(
            value.as_object().unwrap().keys().collect::<Vec<_>>(),
            vec![
                "algorithms",
                "device_projection",
                "signer_evidence_ref",
                "trust_algorithms"
            ]
        );
        assert!(value.get("device_projection_attestation").is_none());
        assert!(value["device_projection"].get("proof").is_none());
    }

    #[test]
    fn attestation_binding_rejects_a_swapped_or_edited_row() {
        let principal = AccountId::new(
            arkret_wire::DidCoreId::new(PRINCIPAL_ID).unwrap(),
            arkret_wire::DidCoreId::new(STATION_ID).unwrap(),
        );
        let device = DeviceId::new(DEVICE_ID).unwrap();
        let record: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
        record
            .validate_attestation_binding(&principal, &device)
            .expect("attestation covers this row");

        let other_device = DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
        assert!(
            record
                .validate_attestation_binding(&principal, &other_device)
                .is_err()
        );
        assert!(
            record
                .project_verified_row(&principal, &other_device)
                .is_err()
        );

        let projected = record.project_verified_row(&principal, &device).unwrap();
        assert_eq!(projected.device_projection.authorized_generation_ref, 7);

        let mut edited: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
        edited.device_projection_attestation.attestation.device_id = other_device;
        assert!(
            edited
                .validate_attestation_binding(&principal, &device)
                .is_err(),
            "an attestation moved under another row key must be rejected"
        );
    }

    /// The transcript is context-separated from the resolution attestation, so
    /// a signature about an account can never be replayed as a statement about
    /// one of its devices.
    #[test]
    fn attestation_transcript_carries_its_own_context() {
        let record: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
        let bytes = record
            .device_projection_attestation
            .proof_signing_bytes()
            .unwrap();
        let transcript = String::from_utf8(bytes).unwrap();
        assert!(
            transcript.contains(DEVICE_PROJECTION_ATTESTATION_CONTEXT),
            "{transcript}"
        );
        assert!(transcript.contains(DEVICE_ID), "{transcript}");
    }

    fn account(station: &str) -> AccountId {
        AccountId::new(
            arkret_wire::DidCoreId::new(PRINCIPAL_ID).unwrap(),
            arkret_wire::DidCoreId::new(station).unwrap(),
        )
    }

    #[test]
    fn account_selectors_preserve_same_principal_at_distinct_stations() {
        let a = account("ak:did_core:web:a.example");
        let b = account("ak:did_core:web:b.example");
        let body = json!({"device_keys": [
            {"account_id": a, "device_ids": [DEVICE_ID]},
            {"account_id": b, "device_ids": [DEVICE_ID]}
        ]});
        let parsed: KeysQueryRequestBody = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(parsed.device_keys.len(), 2);
        assert_eq!(serde_json::to_value(parsed).unwrap(), body);
        let mut reversed = body;
        reversed["device_keys"].as_array_mut().unwrap().reverse();
        assert!(serde_json::from_value::<KeysQueryRequestBody>(reversed).is_err());
    }

    #[test]
    fn account_collections_reject_duplicate_identities_with_different_values() {
        let id = account(STATION_ID);
        let query = json!({"device_keys": [
            {"account_id": id, "device_ids": [DEVICE_ID]},
            {"account_id": id, "device_ids": ["ak:device:0196419b-0000-7000-8000-000000000002"]}
        ]});
        assert!(serde_json::from_value::<KeysQueryRequestBody>(query).is_err());
        let duplicate = json!({"device_keys": [], "device_generations": [
            {"account_id": id, "generation_state": {"current_device_generation_ref": 1}},
            {"account_id": id, "generation_state": {"current_device_generation_ref": 2}}
        ]});
        assert!(serde_json::from_value::<KeysQueryResponseBody>(duplicate).is_err());
        for ids in [json!([]), json!([DEVICE_ID, DEVICE_ID])] {
            assert!(
                serde_json::from_value::<KeysQueryRequestBody>(json!({
                    "device_keys": [{"account_id": id, "device_ids": ids}]
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn self_outcome_addresses_rows_by_entry_account_only() {
        let own = account(STATION_ID);
        let other = account("ak:did_core:web:other.example");
        let value = json!({"device_keys": [{
            "account_id": own, "device_keys": {DEVICE_ID: self_row(7)}
        }]});
        let outcome: KeysQueryResponseBody = serde_json::from_value(value).unwrap();
        assert!(outcome.devices_for(&own).is_some());
        assert!(outcome.devices_for(&other).is_none());
    }

    /// The peer surface still binds every signed row to its entry account, so a
    /// row moved under another Station's account is rejected on deserialization.
    #[test]
    fn peer_outcome_rejects_cross_station_attestation_row_swaps() {
        let own = account(STATION_ID);
        let other = account("ak:did_core:web:other.example");
        let mut value = json!({
            "request_id": "ak:request:01970000-0000-7000-8000-000000000061",
            "requester_account_id": own,
            "device_keys": [{"account_id": own, "device_keys": {DEVICE_ID: peer_row(7)}}]
        });
        serde_json::from_value::<PeerKeysQueryResponseBody>(value.clone()).unwrap();
        value["device_keys"][0]["account_id"] = serde_json::to_value(other).unwrap();
        assert!(serde_json::from_value::<PeerKeysQueryResponseBody>(value).is_err());
    }

    #[test]
    fn attestation_transcript_uses_one_complete_account_id() {
        let record: PeerDeviceKeyView = serde_json::from_value(peer_row(7)).unwrap();
        let bytes = record
            .device_projection_attestation
            .proof_signing_bytes()
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value["account_id"],
            serde_json::to_value(account(STATION_ID)).unwrap()
        );
        assert!(value.get("principal_id").is_none());
        assert!(value.get("station_id").is_none());
    }
}

#[cfg(test)]
mod peer_keys_query_tests {
    use arkret_wire::{DidCoreId, RealmId, RequestId};

    use super::*;
    use crate::artifacts_keys::QueryAccountDeviceSelector;

    fn account(principal: &str, station: &str) -> AccountId {
        AccountId::new(
            DidCoreId::new(principal).unwrap(),
            DidCoreId::new(station).unwrap(),
        )
    }

    fn device(index: u32) -> DeviceId {
        DeviceId::new(format!("ak:device:0196419b-0000-7000-8000-{index:012}")).unwrap()
    }

    fn selector(account_id: AccountId, devices: usize) -> QueryAccountDeviceSelector {
        QueryAccountDeviceSelector {
            account_id,
            device_ids: (0..devices).map(|index| device(index as u32 + 1)).collect(),
        }
    }

    fn request() -> PeerKeysQueryRequestBody {
        PeerKeysQueryRequestBody {
            request_id: RequestId::new("ak:request:01970000-0000-7000-8000-000000000061").unwrap(),
            requester_account_id: Some(account(
                "ak:did_core:web:alice.example",
                "ak:did_core:web:home.example",
            )),
            requester_actor_id: None,
            purpose: PeerKeysQueryPurpose::E2eeMessageEncryption,
            relationship_basis: PeerKeysRelationshipBasis::Contact {},
            device_keys: vec![selector(
                account(
                    "ak:did_core:web:bob.example",
                    "ak:did_core:web:remote.example",
                ),
                2,
            )],
            owner_transfer_acceptance: None,
        }
    }

    #[test]
    fn peer_request_pins_one_destination_station() {
        let request = request();
        request.validate().unwrap();
        assert_eq!(
            request.destination_station_id().unwrap().as_str(),
            "ak:did_core:web:remote.example"
        );

        let mut split = request;
        split.device_keys.push(selector(
            account(
                "ak:did_core:web:carol.example",
                "ak:did_core:web:other.example",
            ),
            1,
        ));
        split.device_keys.sort_by_key(|entry| {
            arkret_canonical::canonical_json_bytes(&entry.account_id).unwrap()
        });
        assert!(split.destination_station_id().is_err());
    }

    #[test]
    fn realm_peer_request_is_closed_and_only_for_same_realm_mls() {
        let mut request = request();
        let realm = RealmId::new("ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5").unwrap();
        request.requester_actor_id = Some(arkret_wire::ActorId::realm(arkret_wire::RealmActorId {
            realm_id: realm.clone(),
            principal_id: DidCoreId::new("ak:did_core:webvh:zRealmRequesterFixture").unwrap(),
        }));
        request.requester_account_id = None;
        request.purpose = PeerKeysQueryPurpose::MlsGroupAdmission;
        request.relationship_basis = PeerKeysRelationshipBasis::RealmMembership { realm_id: realm };
        request.validate().unwrap();
        let value = serde_json::to_value(&request).unwrap();
        assert!(value.get("requester_account_id").is_none());
        for field in ["requester_account_id", "requester_actor_id"] {
            let mut bad = value.clone();
            bad[field] = serde_json::Value::Null;
            assert!(serde_json::from_value::<PeerKeysQueryRequestBody>(bad).is_err());
        }
        let mut wrong = request.clone();
        wrong.purpose = PeerKeysQueryPurpose::CallMedia;
        assert!(wrong.validate().is_err());
        wrong = request.clone();
        wrong.relationship_basis = PeerKeysRelationshipBasis::Contact {};
        assert!(wrong.validate().is_err());
        wrong = request.clone();
        if let PeerKeysRelationshipBasis::RealmMembership { realm_id } =
            &mut wrong.relationship_basis
        {
            *realm_id =
                RealmId::new("ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj6").unwrap();
        }
        assert!(wrong.validate().is_err());
        wrong = request.clone();
        wrong.requester_account_id = Some(account(
            "ak:did_core:web:alice.example",
            "ak:did_core:web:home.example",
        ));
        assert!(wrong.validate().is_err());
        wrong = request.clone();
        wrong.requester_actor_id = None;
        assert!(wrong.validate().is_err());
        wrong = request.clone();
        wrong.requester_actor_id = Some(arkret_wire::ActorId::account(account(
            "ak:did_core:web:alice.example",
            "ak:did_core:web:home.example",
        )));
        assert!(wrong.validate().is_err());
        let mut outcome = PeerKeysQueryResponseBody {
            reservation_check: None,
            request_id: request.request_id.clone(),
            requester_account_id: None,
            requester_actor_id: request.requester_actor_id.clone(),
            device_keys: vec![],
            device_generations: vec![],
            failures: vec![],
        };
        outcome.validate_for_request(&request).unwrap();
        outcome.requester_actor_id = None;
        assert!(outcome.validate().is_err());
        outcome.requester_account_id = Some(account(
            "ak:did_core:web:alice.example",
            "ak:did_core:web:home.example",
        ));
        assert!(outcome.validate_for_request(&request).is_err());
    }

    #[test]
    fn contact_basis_carries_no_realm_and_realm_basis_does() {
        let contact = serde_json::to_value(PeerKeysRelationshipBasis::Contact {}).unwrap();
        assert_eq!(contact, serde_json::json!({"kind": "contact"}));
        let realm = serde_json::to_value(PeerKeysRelationshipBasis::RealmMembership {
            realm_id: RealmId::new("ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5")
                .unwrap(),
        })
        .unwrap();
        assert_eq!(realm["kind"], "realm_membership");
        assert!(realm.get("realm_id").is_some());
        // A contact branch that smuggles a realm_id is not a valid wire shape.
        assert!(
            serde_json::from_value::<PeerKeysRelationshipBasis>(serde_json::json!({
                "kind": "contact",
                "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
            }))
            .is_err()
        );
    }

    #[test]
    fn selector_bounds_fail_whole_rather_than_truncate() {
        let mut too_many_accounts = request();
        too_many_accounts.device_keys = (0..17)
            .map(|index| {
                selector(
                    account(
                        &format!("ak:did_core:web:p{index:02}.example"),
                        "ak:did_core:web:remote.example",
                    ),
                    1,
                )
            })
            .collect();
        too_many_accounts.device_keys.sort_by_key(|entry| {
            arkret_canonical::canonical_json_bytes(&entry.account_id).unwrap()
        });
        assert!(too_many_accounts.validate().is_err());

        let mut empty = request();
        empty.device_keys.clear();
        assert!(empty.validate().is_err());

        let mut too_many_devices = request();
        too_many_devices.device_keys = vec![selector(
            account(
                "ak:did_core:web:bob.example",
                "ak:did_core:web:remote.example",
            ),
            33,
        )];
        assert!(too_many_devices.validate().is_err());

        let local = KeysQueryRequestBody {
            device_keys: vec![selector(
                account(
                    "ak:did_core:web:bob.example",
                    "ak:did_core:web:home.example",
                ),
                32,
            )],
            timeout_ms: None,
        };
        local.validate().unwrap();
    }

    #[test]
    fn directory_failures_are_a_closed_two_value_reason_space() {
        let unavailable = QueryFailure {
            account_id: None,
            device_id: None,
            reason_code: QueryFailureReason::DeviceDirectoryUnavailable,
            retry_after_ms: Some(NonZeroU64::new(500).unwrap()),
        };
        unavailable.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&unavailable).unwrap()["reason_code"],
            "device_directory_unavailable"
        );

        // A target-private failure must not leak timing through retry_after_ms.
        let private = QueryFailure {
            retry_after_ms: Some(NonZeroU64::new(500).unwrap()),
            reason_code: QueryFailureReason::DeviceResultUnavailable,
            ..unavailable
        };
        assert!(private.validate().is_err());

        // The free-form claim reason space is no longer reachable from a
        // directory read.
        assert!(
            serde_json::from_value::<QueryFailure>(serde_json::json!({
                "reason_code": "device_unknown"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<QueryFailure>(serde_json::json!({
                "reason_code": "device_result_unavailable",
                "algorithm": "ed25519"
            }))
            .is_err()
        );
    }

    #[test]
    fn peer_outcome_must_answer_the_exact_request_and_selected_accounts() {
        let request = request();
        let outcome = PeerKeysQueryResponseBody {
            reservation_check: None,
            request_id: request.request_id.clone(),
            requester_account_id: request.requester_account_id.clone(),
            requester_actor_id: request.requester_actor_id.clone(),
            device_keys: Vec::new(),
            device_generations: Vec::new(),
            failures: vec![QueryFailure {
                account_id: None,
                device_id: None,
                reason_code: QueryFailureReason::DeviceResultUnavailable,
                retry_after_ms: None,
            }],
        };
        outcome.validate_for_request(&request).unwrap();

        let mut other_request = outcome.clone();
        other_request.request_id =
            RequestId::new("ak:request:01970000-0000-7000-8000-000000000062").unwrap();
        assert!(other_request.validate_for_request(&request).is_err());

        let mut other_requester = outcome;
        other_requester.requester_account_id = Some(account(
            "ak:did_core:web:mallory.example",
            "ak:did_core:web:home.example",
        ));
        assert!(other_requester.validate_for_request(&request).is_err());
    }

    #[test]
    fn peer_outcome_rejects_an_unselected_account_row() {
        let request = request();
        let outcome = PeerKeysQueryResponseBody {
            reservation_check: None,
            request_id: request.request_id.clone(),
            requester_account_id: request.requester_account_id.clone(),
            requester_actor_id: request.requester_actor_id.clone(),
            device_keys: Vec::new(),
            device_generations: vec![AccountDeviceGenerationEntry {
                account_id: account(
                    "ak:did_core:web:carol.example",
                    "ak:did_core:web:remote.example",
                ),
                generation_state: DeviceGenerationState {
                    current_device_generation_ref: 1,
                },
            }],
            failures: Vec::new(),
        };
        assert!(outcome.validate_for_request(&request).is_err());
    }
}

impl ForwardDeviceProjectionAttestationCore {
    pub fn validate_event_authorization(&self) -> arkret_wire::Result<()> {
        let source = &self.event_authorization;
        if !source.forward_body_digest.as_str().starts_with("sha256:")
            || source.authorization_ref.event_id != self.device_authorize_event_id
            || !matches!(
                &source.authorization_ref.stream_ref,
                arkret_wire::CommitStreamRef::Realm { .. }
            )
            || source.authorization_ref.stream_position > source.revision.stream_position
            || (source.authorization_ref.commit_id == source.revision.commit_id
                && source.authorization_ref.stream_position != source.revision.stream_position)
        {
            return Err(arkret_wire::WireError::Protocol("forward device attestation does not bind an exact covering original authorization source".into()));
        }
        Ok(())
    }
}

include!("generated/keys_contracts.rs");
