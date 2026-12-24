//! Device-pairing challenge and target-possession DTOs.

use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountId, Base64UrlString, DeviceId, DidKey, EventAdmissionSubmission, EventId,
    NonEmptyString, Result, WireError, canonical,
};
use serde::{Deserialize, Serialize};

use crate::events_payloads::SignatureMaterial;
use crate::governance::agent_artifacts::{AgentGrantView, PublicKey};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct DeviceMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub platform: Option<NonEmptyString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub app_id: Option<NonEmptyString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub app_version: Option<NonEmptyString>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DevicePairingRequestId(String);

impl DevicePairingRequestId {
    pub fn new(value: String) -> Result<Self> {
        static PATTERN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"^device_pairing_request:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
                .expect("device pairing request id regex")
        });
        if !PATTERN.is_match(&value) {
            return Err(WireError::Protocol(
                "device pairing request id must contain a canonical UUIDv7".into(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for DevicePairingRequestId {
    type Error = WireError;
    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<DevicePairingRequestId> for String {
    fn from(value: DevicePairingRequestId) -> Self {
        value.0
    }
}

impl std::fmt::Display for DevicePairingRequestId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DevicePairingCode(String);

impl DevicePairingCode {
    pub fn new(value: String) -> Result<Self> {
        if value.len() != 8
            || !value
                .bytes()
                .all(|byte| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&byte))
        {
            return Err(WireError::Protocol(
                "device pairing code must be 8 Crockford-style characters".into(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for DevicePairingCode {
    type Error = WireError;
    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<DevicePairingCode> for String {
    fn from(value: DevicePairingCode) -> Self {
        value.0
    }
}

impl std::fmt::Display for DevicePairingCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DevicePairingNonce(Base64UrlString);

impl DevicePairingNonce {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !(22..=86).contains(&value.len()) {
            return Err(WireError::Protocol(
                "device pairing nonce must contain 22..=86 base64url characters".into(),
            ));
        }
        Ok(Self(
            Base64UrlString::new(value).map_err(|reason| WireError::Protocol(reason.into()))?,
        ))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for DevicePairingNonce {
    type Error = WireError;
    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<DevicePairingNonce> for String {
    fn from(value: DevicePairingNonce) -> Self {
        value.0.into_string()
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingProofContext {
    pub gate_audience_uri: String,
    pub client_nonce: DevicePairingNonce,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingTargetProof {
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub device_public_key_did: DidKey,
    pub hpke_key: NonEmptyString,
    pub algorithms: Vec<NonEmptyString>,
    pub gate_audience_uri: String,
    pub client_nonce: DevicePairingNonce,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    pub device_signature: SignatureMaterial,
}

#[derive(Clone, Debug)]
pub struct UnsignedDevicePairingTargetProof {
    account_id: AccountId,
    device_id: DeviceId,
    device_public_key_did: DidKey,
    hpke_key: NonEmptyString,
    algorithms: Vec<NonEmptyString>,
    context: PairingProofContext,
}

impl UnsignedDevicePairingTargetProof {
    pub fn new(
        account_id: AccountId,
        device_id: DeviceId,
        device_public_key_did: DidKey,
        hpke_key: NonEmptyString,
        algorithms: Vec<NonEmptyString>,
        context: PairingProofContext,
    ) -> Result<Self> {
        account_id.validate()?;
        if algorithms.is_empty()
            || algorithms
                .windows(2)
                .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
        {
            return Err(WireError::Protocol(
                "pairing target algorithms must be non-empty, sorted and unique".into(),
            ));
        }
        Ok(Self {
            account_id,
            device_id,
            device_public_key_did,
            hpke_key,
            algorithms,
            context,
        })
    }

    pub fn signing_input(&self) -> Result<Vec<u8>> {
        device_pairing_target_proof_signing_input(
            &self.account_id,
            &self.algorithms,
            self.device_id.as_str(),
            self.device_public_key_did.as_str(),
            self.hpke_key.as_str(),
            &self.context,
        )
    }

    pub fn attach_signature(self, device_signature: SignatureMaterial) -> DevicePairingTargetProof {
        DevicePairingTargetProof {
            account_id: self.account_id,
            device_id: self.device_id,
            device_public_key_did: self.device_public_key_did,
            hpke_key: self.hpke_key,
            algorithms: self.algorithms,
            gate_audience_uri: self.context.gate_audience_uri,
            client_nonce: self.context.client_nonce,
            issued_at: self.context.issued_at,
            device_signature,
        }
    }
}

impl DevicePairingTargetProof {
    pub fn context(&self) -> PairingProofContext {
        PairingProofContext {
            gate_audience_uri: self.gate_audience_uri.clone(),
            client_nonce: self.client_nonce.clone(),
            issued_at: self.issued_at,
        }
    }

    pub fn signing_input(&self) -> Result<Vec<u8>> {
        UnsignedDevicePairingTargetProof::new(
            self.account_id.clone(),
            self.device_id.clone(),
            self.device_public_key_did.clone(),
            self.hpke_key.clone(),
            self.algorithms.clone(),
            self.context(),
        )?
        .signing_input()
    }
}

pub(crate) fn device_pairing_target_proof_signing_input(
    account_id: &AccountId,
    algorithms: &[NonEmptyString],
    device_id: &str,
    device_public_key_did: &str,
    hpke_key: &str,
    context: &PairingProofContext,
) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct SigningObject<'a> {
        account_id: &'a AccountId,
        algorithms: &'a [NonEmptyString],
        device_id: &'a str,
        device_public_key_did: &'a str,
        hpke_key: &'a str,
        #[serde(flatten)]
        context: &'a PairingProofContext,
    }
    let object = SigningObject {
        account_id,
        algorithms,
        device_id,
        device_public_key_did,
        hpke_key,
        context,
    };
    let mut bytes = b"ak.device_authorize_accepted_device_possession_proof.v1\n".to_vec();
    bytes.extend(canonical::canonical_json_bytes(&object)?);
    Ok(bytes)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingCandidatePop {
    pub account_id: AccountId,
    pub device_generation: u64,
    pub endpoint_subject: arkret_wire::EndpointSubject,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub candidate_issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::signature_64")]
    pub candidate_pop_signature: Base64UrlString,
}

impl DevicePairingCandidatePop {
    /// Canonical signing bytes over `UTF8("ak.endpoint_auth.capability_candidate_pop.v1\n") ||
    /// JCS(unsigned)` without re-sorting or rewriting `endpoint_subject.algorithms`.
    pub fn signing_input(&self) -> Result<Vec<u8>> {
        self.account_id.validate()?;
        self.endpoint_subject.validate_shape()?;
        if !(1..=9_007_199_254_740_991).contains(&self.device_generation)
            || !matches!(
                self.endpoint_subject,
                arkret_wire::EndpointSubject::HumanDevice { .. }
            )
        {
            return Err(WireError::Protocol(
                "pairing candidate_pop requires a HumanDevice subject and valid device_generation"
                    .into(),
            ));
        }
        #[derive(Serialize)]
        struct Unsigned<'a> {
            account_id: &'a AccountId,
            device_generation: u64,
            endpoint_subject: &'a arkret_wire::EndpointSubject,
            #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
            candidate_issued_at: Timestamp,
        }
        let mut bytes = b"ak.endpoint_auth.capability_candidate_pop.v1\n".to_vec();
        bytes.extend(canonical::canonical_json_bytes(&Unsigned {
            account_id: &self.account_id,
            device_generation: self.device_generation,
            endpoint_subject: &self.endpoint_subject,
            candidate_issued_at: self.candidate_issued_at,
        })?);
        Ok(bytes)
    }

    pub fn into_input(self) -> arkret_wire::EndpointCapabilityCandidatePopInput {
        arkret_wire::EndpointCapabilityCandidatePopInput {
            account_id: self.account_id,
            device_generation: self.device_generation,
            endpoint_subject: self.endpoint_subject,
            candidate_issued_at: self.candidate_issued_at,
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingCreateRequestBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub display_name: Option<NonEmptyString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub device_metadata: Option<DeviceMetadata>,
    pub target_proof: DevicePairingTargetProof,
    pub candidate_pop: DevicePairingCandidatePop,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingCreateResponseBody {
    pub device_pairing_request_id: DevicePairingRequestId,
    pub pairing_code: DevicePairingCode,
    pub gate_audience_uri: String,
    pub server_nonce: DevicePairingNonce,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingBootstrap {
    #[serde(with = "pairing_key")]
    pub new_device_public_key: PublicKey,
    pub station_base_url: String,
    pub device_pairing_request_id: DevicePairingRequestId,
    pub pairing_code: DevicePairingCode,
    pub client_nonce: DevicePairingNonce,
    pub gate_audience_uri: String,
    pub server_nonce: DevicePairingNonce,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub display_name: Option<NonEmptyString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub device_metadata: Option<DeviceMetadata>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePairingState {
    ReadyForClaim,
    Authorized,
    Expired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingResolveRequestBody {
    pub pairing_token: NonEmptyString,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum DevicePairingResolveResponseBody {
    Preview {
        bootstrap: DevicePairingBootstrap,
        target_proof: DevicePairingTargetProof,
        candidate_pop: DevicePairingCandidatePop,
    },
    Bootstrap(DevicePairingBootstrap),
}

impl DevicePairingResolveResponseBody {
    pub fn bootstrap(&self) -> &DevicePairingBootstrap {
        match self {
            Self::Preview { bootstrap, .. } | Self::Bootstrap(bootstrap) => bootstrap,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingCodeClaimRequestBody {
    pub pairing_code: DevicePairingCode,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingCodeClaimResponseBody {
    pub bootstrap: DevicePairingBootstrap,
    pub target_proof: DevicePairingTargetProof,
    pub candidate_pop: DevicePairingCandidatePop,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingStatusRequestBody {
    pub device_pairing_request_id: DevicePairingRequestId,
    pub pairing_code: DevicePairingCode,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePairingStatusResponseBody {
    pub state: DevicePairingState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub device_id: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "authorized_event_id")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub authorized_event_ref: Option<EventId>,
}

impl DevicePairingStatusResponseBody {
    pub fn validate(&self) -> Result<()> {
        let authorized = self.state == DevicePairingState::Authorized;
        if authorized != self.device_id.is_some()
            || authorized != self.authorized_event_ref.is_some()
        {
            return Err(WireError::Protocol(
                "authorized device pairing status requires device and EventId semantic refs".into(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDevicePairRequestBody {
    pub pairing_code: DevicePairingCode,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub authorize_event: EventAdmissionSubmission,
    pub device_pairing_request_id: DevicePairingRequestId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub claim_request_id: Option<arkret_wire::RequestId>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDevicePairResponseBody {
    pub device_id: DeviceId,
    #[serde(rename = "authorized_event_id")]
    pub authorized_event_ref: EventId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub device_grant: Option<AgentGrantView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub key_backup_hint: Option<serde_json::Map<String, serde_json::Value>>,
}

/// The pairing transcript has exactly one encoding of the candidate Ed25519 key.
pub fn validate_pairing_key(key: &PublicKey) -> Result<()> {
    if key.kty.as_str() != "OKP"
        || key.algorithm.as_str() != "Ed25519"
        || key.key_digest.is_some()
        || arkret_canonical::base64url_decode(key.key.as_str())?.len() != 32
    {
        return Err(WireError::Protocol("invalid device pairing key".into()));
    }
    Ok(())
}

mod pairing_key {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        key: &PublicKey,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        validate_pairing_key(key).map_err(serde::ser::Error::custom)?;
        key.serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<PublicKey, D::Error> {
        let key = PublicKey::deserialize(deserializer)?;
        validate_pairing_key(&key).map_err(serde::de::Error::custom)?;
        Ok(key)
    }
}
