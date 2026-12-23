//! Key claim and distribution DTO counterparts for `keys-operations.schema.json`.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, Base64UrlString, DeviceId, Did, DidCoreId, DidKey, DidUrl, EndpointSubject, EventId,
    Hash, NonEmptyString,
};
use serde::{Deserialize, Serialize};

use crate::artifacts_keys::QueryAccountDeviceSelector;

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
    pub device_key_selectors: Vec<QueryAccountDeviceSelector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<u64>)))]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub timeout_ms: Option<NonZeroU64>,
}

impl KeysQueryRequestBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        validate_device_key_selectors(&self.device_key_selectors)?;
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
/// `keys-operations.schema.json#/$defs/verified_device_projection/properties/device_status`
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
    pub current_device_generation: u64,
}

/// Domain-separation prefix bytes of [`EndpointLivenessAttestation`]
/// (`ak.endpoint_liveness_attestation.v1\n`).
pub const ENDPOINT_LIVENESS_ATTESTATION_DOMAIN: &[u8] =
    arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_ENDPOINT_LIVENESS_ATTESTATION_V1;

/// Full 7-field endpoint projection deterministically recovered from a verified
/// [`arkret_wire::EndpointAuthBundleEntry`] and [`EndpointLivenessAttestation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredEndpointDeviceProjection {
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub signing_key_base64url: Base64UrlString,
    pub trust_algorithms: Vec<NonEmptyString>,
    pub min_chain_cert_expires_at: Option<Timestamp>,
    pub projection: VerifiedDeviceProjection,
}

fn liveness_verifier_station(verification_method: &DidUrl) -> arkret_wire::Result<DidCoreId> {
    let (bare, fragment) = verification_method
        .as_str()
        .rsplit_once('#')
        .ok_or_else(|| {
            arkret_wire::WireError::Protocol(
                "endpoint liveness attestation verification method has no fragment".to_owned(),
            )
        })?;
    if fragment.is_empty() {
        return Err(arkret_wire::WireError::Protocol(
            "endpoint liveness attestation verification method has an empty fragment".to_owned(),
        ));
    }
    let did = Did::new(bare.to_owned())?;
    Ok(arkret_wire::project_did_to_core_id(&did)?)
}

impl EndpointLivenessAttestation {
    pub fn signing_bytes(&self) -> arkret_wire::Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Unsigned<'a> {
            endpoint_bundle_id: &'a arkret_wire::EndpointAuthBundleId,
            device_authorize_event_id: &'a EventId,
            #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
            attested_at: Timestamp,
            #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
            expires_at: Timestamp,
            #[serde(skip_serializing_if = "Option::is_none")]
            owner_transfer_acceptance_intent_digest: &'a Option<Hash>,
            verification_method: &'a DidUrl,
        }
        let jcs = arkret_canonical::canonical_json_bytes(&Unsigned {
            endpoint_bundle_id: &self.endpoint_bundle_id,
            device_authorize_event_id: &self.device_authorize_event_id,
            attested_at: self.attested_at,
            expires_at: self.expires_at,
            owner_transfer_acceptance_intent_digest: &self.owner_transfer_acceptance_intent_digest,
            verification_method: &self.verification_method,
        })?;
        let prefix = ENDPOINT_LIVENESS_ATTESTATION_DOMAIN;
        let mut out = Vec::with_capacity(prefix.len() + jcs.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&jcs);
        Ok(out)
    }

    pub fn validate_liveness_window(
        &self,
        min_chain_cert_expires_at: Option<Timestamp>,
    ) -> arkret_wire::Result<()> {
        if !arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation
            .accepts_lifetime(self.attested_at, self.expires_at)
        {
            return Err(arkret_wire::WireError::Protocol(
                "endpoint liveness attestation must satisfy 0 < expires_at - attested_at <= 30000ms"
                    .to_owned(),
            ));
        }
        if let Some(cap) = min_chain_cert_expires_at
            && self.expires_at > cap
        {
            return Err(arkret_wire::WireError::Protocol(
                "endpoint liveness attestation expires_at exceeds min_chain_cert_expires_at"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub fn validate_admission_clock(
        &self,
        min_chain_cert_expires_at: Option<Timestamp>,
        now: Timestamp,
    ) -> arkret_wire::Result<()> {
        self.validate_liveness_window(min_chain_cert_expires_at)?;
        if !arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation
            .accepts_at(self.attested_at, now)
        {
            return Err(arkret_wire::WireError::Protocol(
                "endpoint liveness attestation attested_at exceeds the registered clock skew"
                    .to_owned(),
            ));
        }
        if now >= self.expires_at {
            return Err(arkret_wire::WireError::Protocol(
                "endpoint liveness attestation is expired".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn recover_device_projection(
        &self,
        entry: &arkret_wire::EndpointAuthBundleEntry,
    ) -> arkret_wire::Result<RecoveredEndpointDeviceProjection> {
        if entry.endpoint_bundle_id != self.endpoint_bundle_id {
            return Err(arkret_wire::WireError::Protocol(
                "endpoint auth bundle entry ID differs from signed endpoint_bundle_id".to_owned(),
            ));
        }
        entry.validate_content_address()?;
        let bundle = &entry.bundle;
        let station = liveness_verifier_station(&self.verification_method)?;
        if station != bundle.account_id.station_id {
            return Err(arkret_wire::WireError::Protocol(
                "endpoint liveness attestation signer does not project onto account_id.station_id"
                    .to_owned(),
            ));
        }
        let anchor = &bundle
            .generation_entries
            .last()
            .ok_or_else(|| {
                arkret_wire::WireError::Protocol("endpoint auth bundle has no generation".into())
            })?
            .certificate;
        let (device_id, signing_key, hpke_raw, algorithms, min_chain_cert_expires_at, window) =
            if let Some(leaf) = bundle.capability_certificates.last() {
                let EndpointSubject::HumanDevice {
                    device_id,
                    signing_key,
                    hpke_key,
                    algorithms,
                } = &leaf.endpoint_subject
                else {
                    return Err(arkret_wire::WireError::Protocol(
                        "endpoint liveness attestation requires a HumanDevice capability subject"
                            .to_owned(),
                    ));
                };
                let min_cap = bundle
                    .capability_certificates
                    .iter()
                    .map(|cert| cert.expires_at)
                    .min();
                (
                    device_id.clone(),
                    signing_key.clone(),
                    hpke_key.clone(),
                    algorithms.as_slice(),
                    min_cap,
                    DeviceAuthorizationWindow {
                        not_before: leaf.not_before,
                        expires_at: min_cap,
                    },
                )
            } else {
                (
                    anchor.anchor_device_id.clone(),
                    anchor.anchor_signing_key.clone(),
                    anchor.anchor_hpke_key.clone(),
                    anchor.anchor_algorithms.as_slice(),
                    None,
                    DeviceAuthorizationWindow {
                        not_before: anchor.issued_at,
                        expires_at: None,
                    },
                )
            };
        self.validate_liveness_window(min_chain_cert_expires_at)?;
        if self.attested_at < window.not_before
            && (min_chain_cert_expires_at.is_some()
                || !arkret_wire::ProtocolTimeToleranceScenario::DeviceWindow
                    .accepts_at(window.not_before, self.attested_at))
        {
            return Err(arkret_wire::WireError::Protocol(
                "endpoint liveness attestation predates the authorization window".to_owned(),
            ));
        }
        let raw_ed = arkret_canonical::base64url_decode(signing_key.as_str())?;
        let raw_ed: [u8; 32] = raw_ed.try_into().map_err(|_| {
            arkret_wire::WireError::Protocol("device signing key must be 32 bytes".to_owned())
        })?;
        let device_signing_key_did = DidKey::new(format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(&raw_ed)
        ))
        .map_err(|reason| arkret_wire::WireError::Protocol(reason.to_owned()))?;
        let raw_hpke = arkret_canonical::base64url_decode(hpke_raw.as_str())?;
        if raw_hpke.len() != 32 {
            return Err(arkret_wire::WireError::Protocol(
                "device HPKE key must be 32 bytes".to_owned(),
            ));
        }
        let mut x25519_multicodec = Vec::with_capacity(34);
        x25519_multicodec.extend_from_slice(&[0xec, 0x01]);
        x25519_multicodec.extend_from_slice(&raw_hpke);
        let hpke_key = NonEmptyString::new(arkret_canonical::encode_multibase_base58btc(
            &x25519_multicodec,
        ))
        .map_err(|reason| arkret_wire::WireError::Protocol(reason.to_owned()))?;
        let trust_algorithms = algorithms
            .iter()
            .cloned()
            .map(|alg| {
                NonEmptyString::new(alg)
                    .map_err(|reason| arkret_wire::WireError::Protocol(reason.to_owned()))
            })
            .collect::<arkret_wire::Result<Vec<_>>>()?;
        Ok(RecoveredEndpointDeviceProjection {
            account_id: bundle.account_id.clone(),
            device_id,
            signing_key_base64url: signing_key,
            trust_algorithms,
            min_chain_cert_expires_at,
            projection: VerifiedDeviceProjection {
                device_signing_key_did,
                hpke_key,
                device_authorize_event_id: self.device_authorize_event_id.clone(),
                authorized_device_generation: anchor.device_generation,
                device_status: DeviceStatus::Active,
                attested_at: self.attested_at,
                expires_at: self.expires_at,
                authorization_window: window,
            },
        })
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
                self.device_projection.authorized_device_generation
                    == state.current_device_generation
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
    /// generation after recovering its projection from the bundle entry.
    pub fn is_usable_in_generation(
        &self,
        entry: &arkret_wire::EndpointAuthBundleEntry,
        generation: Option<&DeviceGenerationState>,
    ) -> bool {
        let Ok(recovered) = self
            .endpoint_liveness_attestation
            .recover_device_projection(entry)
        else {
            return false;
        };
        if recovered.projection.device_status != DeviceStatus::Active {
            return false;
        }
        match generation {
            Some(state) => {
                recovered.projection.authorized_device_generation == state.current_device_generation
            }
            None => false,
        }
    }

    /// Bind the row's outer bundle coordinate and origin-Station proof DID to
    /// the enclosing `account_id` before consulting bundle dictionaries.
    pub fn validate_attestation_binding(
        &self,
        account_id: &AccountId,
        _device_id: &DeviceId,
    ) -> arkret_wire::Result<()> {
        self.signer_evidence_ref.content_digest()?;
        let attestation = &self.endpoint_liveness_attestation;
        if self.endpoint_bundle_id != attestation.endpoint_bundle_id {
            return Err(arkret_wire::WireError::Protocol(
                "peer device key row endpoint_bundle_id differs from signed attestation".to_owned(),
            ));
        }
        if liveness_verifier_station(&attestation.verification_method)? != account_id.station_id {
            return Err(arkret_wire::WireError::Protocol(
                "endpoint liveness attestation signer does not project onto account_id.station_id"
                    .to_owned(),
            ));
        }
        attestation.validate_liveness_window(None)
    }

    /// Recover and verify all 7 endpoint projection fields against `(account_id, device_id)`.
    pub fn validate_bundle_binding(
        &self,
        entry: &arkret_wire::EndpointAuthBundleEntry,
        account_id: &AccountId,
        device_id: &DeviceId,
    ) -> arkret_wire::Result<RecoveredEndpointDeviceProjection> {
        self.validate_attestation_binding(account_id, device_id)?;
        let recovered = self
            .endpoint_liveness_attestation
            .recover_device_projection(entry)?;
        if &recovered.account_id != account_id
            || &recovered.device_id != device_id
            || recovered.trust_algorithms != self.trust_algorithms
        {
            return Err(arkret_wire::WireError::Protocol(
                "recovered endpoint bundle projection differs from enclosing (account, device, algorithms)"
                    .to_owned(),
            ));
        }
        Ok(recovered)
    }

    /// Project the verified peer row onto the restricted client-facing shape.
    pub fn project_verified_row(
        &self,
        entry: &arkret_wire::EndpointAuthBundleEntry,
        account_id: &AccountId,
        device_id: &DeviceId,
    ) -> arkret_wire::Result<DeviceKeyView> {
        let recovered = self.validate_bundle_binding(entry, account_id, device_id)?;
        if self
            .endpoint_liveness_attestation
            .owner_transfer_acceptance_intent_digest
            .is_some()
        {
            return Err(arkret_wire::WireError::Protocol(
                "finite owner transfer source cannot be projected as an ordinary client directory row"
                    .into(),
            ));
        }
        Ok(DeviceKeyView {
            endpoint_bundle_id: self.endpoint_bundle_id.clone(),
            signer_evidence_ref: self.signer_evidence_ref.clone(),
            trust_algorithms: self.trust_algorithms.clone(),
            device_projection: recovered.projection,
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
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub account_id: Option<AccountId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub device_id: Option<DeviceId>,
    pub reason_code: QueryFailureReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<u64>)))]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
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
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub failures: arkret_canonical::OptionalField<Vec<QueryFailure>>,
    /// Reducer-managed B-model device generation fence by complete account.
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent",
        deserialize_with = "deserialize_device_generations",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub device_generations: arkret_canonical::OptionalField<Vec<AccountDeviceGenerationEntry>>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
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
    pub device_key_selectors: Vec<QueryAccountDeviceSelector>,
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
            let arkret_wire::EndpointId::Device { device_id } = &reservation.target.endpoint else {
                return Err(arkret_wire::WireError::Protocol(
                    "reservation target needs a device".into(),
                ));
            };
            if self.purpose != PeerKeysQueryPurpose::MlsGroupAdmission
                || self.requester_account_id.is_none()
                || requester != reservation.committer.actor_id
                || self.requester_account_id.as_ref().map(|a| &a.station_id)
                    != Some(&reservation.issuer_station_id)
                || self.device_key_selectors.len() != 1
                || self.device_key_selectors[0].device_ids.as_slice()
                    != std::slice::from_ref(device_id)
                || reservation.target.actor_id.as_account_id()
                    != Some(&self.device_key_selectors[0].account_id)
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
        validate_device_key_selectors(&self.device_key_selectors)?;
        self.destination_station_id()?;
        for selector in &self.device_key_selectors {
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
                        if Some(realm_id)==source.intent.scope_ref.realm_id())
                    || self.device_key_selectors.len() != 1
                    || self.device_key_selectors[0].account_id
                        != *source.intent.successor_account()?
                    || self.device_key_selectors[0].device_ids.as_slice() != [device]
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
    pub fn destination_station_id(&self) -> arkret_wire::Result<&DidCoreId> {
        let first = self
            .device_key_selectors
            .first()
            .map(|selector| &selector.account_id.station_id)
            .ok_or_else(|| {
                arkret_wire::WireError::Protocol(
                    "peer keys query selects no destination account".to_owned(),
                )
            })?;
        if self
            .device_key_selectors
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
/// origin's own `endpoint_liveness_attestation`, which the requesting Station
/// verifies before handing the client a restricted typed result.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerKeysQueryResponseBody {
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
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent",
        deserialize_with = "deserialize_device_generations",
        serialize_with = "arkret_wire::serialize_identity_entries"
    )]
    pub device_generations: arkret_canonical::OptionalField<Vec<AccountDeviceGenerationEntry>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub failures: arkret_canonical::OptionalField<Vec<QueryFailure>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reservation_check: Option<arkret_wire::MlsJoinDeviceCheck>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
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
            .device_key_selectors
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
                let attestation = &row.endpoint_liveness_attestation;
                if attestation.owner_transfer_acceptance_intent_digest != expected_intent_digest {
                    return Err(arkret_wire::WireError::Protocol(
                        "peer key row does not bind its requested finite purpose".into(),
                    ));
                }
                if !self.endpoint_auth_bundles.is_empty() {
                    let entry = self
                        .endpoint_auth_bundles
                        .iter()
                        .find(|entry| entry.endpoint_bundle_id == row.endpoint_bundle_id)
                        .ok_or_else(|| {
                            arkret_wire::WireError::Protocol(
                                "peer keys query response omits required endpoint_auth_bundle"
                                    .into(),
                            )
                        })?;
                    row.validate_bundle_binding(entry, &account.account_id, device_id)?;
                } else {
                    row.validate_attestation_binding(&account.account_id, device_id)?;
                }
                if expected_intent_digest.is_some()
                    && !request.device_key_selectors.iter().any(|selection| {
                        selection.account_id == account.account_id
                            && selection.device_ids.contains(device_id)
                    })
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

#[cfg(test)]
mod device_generation_tests;

#[cfg(test)]
mod peer_keys_query_tests;

include!("generated/keys_contracts.rs");

fn deserialize_device_generations<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<arkret_canonical::OptionalField<Vec<AccountDeviceGenerationEntry>>, D::Error>
{
    arkret_wire::deserialize_identity_entries(d).map(Into::into)
}

arkret_wire::wire_enum_subset!(active_device, super::DeviceStatus, Active);
