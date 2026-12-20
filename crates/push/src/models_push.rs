use std::collections::HashSet;
use std::fmt;
use std::ops::Deref;

use arkret_canonical::Timestamp;
use arkret_wire::{
    Audience, DeviceId, Did, DidCoreId, DidUrl, EventId, Hash, MessageId, OpaqueLocalId,
    PayloadProof, PushTargetId, RealmId, ReasonCode, Result as WireResult, SchemaId, StrandId,
    WireError, canonical, project_did_to_core_id,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

/// Opaque service-generated routing token.
///
/// Counterpart for
/// `spec/v1/artifacts/schemas/push-operations.schema.json#/$defs/push_route_token`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PushRouteToken(String);

impl PushRouteToken {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if !(22..=512).contains(&value.len())
            || !value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-')
            })
        {
            return Err("push route token must match ^[A-Za-z0-9._~-]{22,512}$");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for PushRouteToken {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for PushRouteToken {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for PushRouteToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<String> for PushRouteToken {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PushRouteToken> for String {
    fn from(value: PushRouteToken) -> Self {
        value.into_string()
    }
}

impl<'de> Deserialize<'de> for PushRouteToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// Provider registration token bounded by the push operation contract.
///
/// Counterpart for `spec/v1/artifacts/schemas/push-operations.schema.json#/$defs/push_key`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PushKey(String);

impl PushKey {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if !(1..=4096).contains(&value.chars().count()) {
            return Err("push key must contain between 1 and 4096 Unicode code points");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for PushKey {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for PushKey {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for PushKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<String> for PushKey {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PushKey> for String {
    fn from(value: PushKey) -> Self {
        value.into_string()
    }
}

impl<'de> Deserialize<'de> for PushKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// Pairwise Station-generated registration identity used by the public
/// Station-to-Gateway handoff contract.
///
/// Unlike the more general deployment-local identifier, this wire type is
/// deliberately restricted to `^(?!ak:)[A-Za-z0-9._~-]{22,128}$`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PushRegistrationId(String);

impl PushRegistrationId {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if !(22..=128).contains(&value.len())
            || !value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-')
            })
        {
            return Err("push registration id must match ^(?!ak:)[A-Za-z0-9._~-]{22,128}$");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for PushRegistrationId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for PushRegistrationId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for PushRegistrationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<String> for PushRegistrationId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PushRegistrationId> for String {
    fn from(value: PushRegistrationId) -> Self {
        value.into_string()
    }
}

impl From<PushRegistrationId> for OpaqueLocalId {
    fn from(value: PushRegistrationId) -> Self {
        // The registration alphabet and 22..=128 bound are a strict subset.
        Self::new(value.into_string()).expect("validated registration id is an opaque local id")
    }
}

impl<'de> Deserialize<'de> for PushRegistrationId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRegisterDeviceIntent {
    pub request_id: arkret_wire::RequestId,
    pub device_id: DeviceId,
    pub push_gateway_url: String,
    pub push_key: PushKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(
        default,
        rename = "visible_notification_opted_in",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub visible_notification_opt_in: Option<bool>,
}
impl PushRegisterDeviceIntent {
    /// Stable channel shared by the registering device and Station.
    pub fn push_route_id(&self, gateway_id: &DidCoreId) -> WireResult<String> {
        let bytes = canonical::canonical_json_bytes(&serde_json::json!({
            "destination_gateway_id": gateway_id,
            "platform": self.platform,
            "app_id": self.app_id,
        }))?;
        Ok(format!("gateway:{}", canonical::sha256_hex(&bytes)))
    }

    pub fn registration_intent_digest(&self) -> WireResult<Hash> {
        let operation =
            arkret_wire::ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1;
        Ok(Hash::new(arkret_canonical::canonical_sha256(
            &serde_json::json!({
                "operation_id": operation.as_str(), "body": self
            }),
        )?)?)
    }
    pub fn with_event(self, event: arkret_wire::Event) -> PushRegisterDeviceRequestBody {
        PushRegisterDeviceRequestBody {
            event,
            request_id: self.request_id,
            device_id: self.device_id,
            push_gateway_url: self.push_gateway_url,
            push_key: self.push_key,
            platform: self.platform,
            app_id: self.app_id,
            display_name: self.display_name,
            visible_notification_opt_in: self.visible_notification_opt_in,
        }
    }
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRegisterDeviceRequestBody {
    pub device_id: DeviceId,
    pub push_gateway_url: String,
    pub push_key: PushKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub display_name: Option<String>,
    #[serde(
        default,
        rename = "visible_notification_opted_in",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub visible_notification_opt_in: Option<bool>,
    pub request_id: arkret_wire::RequestId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type=serde_json::Value)))]
    pub event: arkret_wire::Event,
}
fn signed_push_payload(
    event: &arkret_wire::Event,
    digest: Hash,
    device: Option<&DeviceId>,
) -> WireResult<u64> {
    use arkret_models_identity::device_push_route::DevicePushRoutePayload;
    let rejected = || {
        WireError::Protocol(
            "push event must bind the device, account and exact operation intent".into(),
        )
    };
    let suite = event.event_id.digest_suite_code().digest_suite();
    event.verify_event_id_matches_content_with_digest_suite(suite)?;
    let producer = event
        .verify_producer_proof_self_consistency(suite)?
        .ok_or_else(rejected)?;
    let payload: DevicePushRoutePayload =
        serde_json::from_value(serde_json::json!(&event.payload)).map_err(|_| rejected())?;
    let scope = payload.scope();
    if event.kind != arkret_wire::EventKind::DevicePushRoute
        || scope.account_id != producer.account_id
        || scope.device_id != producer.device_id
        || event.actor_id.as_account_id() != Some(&scope.account_id)
        || scope.push_route.trim().is_empty()
        || match &payload {
            DevicePushRoutePayload::Active(p) => {
                device != Some(&p.device_id) || p.registration_intent_digest != digest
            }
            DevicePushRoutePayload::Revoked(p) => {
                device.is_some() || p.registration_intent_digest != digest
            }
        }
    {
        return Err(rejected());
    }
    payload
        .expected_server_revision()
        .checked_add(1)
        .filter(|v| *v <= 9_007_199_254_740_991)
        .ok_or_else(rejected)
}
impl PushRegisterDeviceRequestBody {
    pub fn expected_response_revision(&self) -> WireResult<u64> {
        signed_push_payload(
            &self.event,
            self.registration_intent_digest()?,
            Some(&self.device_id),
        )
    }
    pub fn intent(&self) -> PushRegisterDeviceIntent {
        PushRegisterDeviceIntent {
            request_id: self.request_id.clone(),
            device_id: self.device_id.clone(),
            push_gateway_url: self.push_gateway_url.clone(),
            push_key: self.push_key.clone(),
            platform: self.platform.clone(),
            app_id: self.app_id.clone(),
            display_name: self.display_name.clone(),
            visible_notification_opt_in: self.visible_notification_opt_in,
        }
    }
    pub fn registration_intent_digest(&self) -> WireResult<Hash> {
        self.intent().registration_intent_digest()
    }
}

/// Authenticated registration persisted by a Station and read within its trusted
/// deployment boundary. This is storage state, never a notify wire envelope.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRegistrationRecord {
    pub registration_id: OpaqueLocalId,
    pub account_id: arkret_wire::AccountId,
    pub device_id: DeviceId,
    pub push_gateway: String,
    pub push_key: PushKey,
    pub platform: Option<String>,
    pub app_id: Option<String>,
    pub visible_notification_opt_in: bool,
    pub push_route_id: String,
    pub push_target_id: PushTargetId,
    pub salt_epoch_id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::optional_canonical_timestamp"
    )]
    pub expires_at: Option<Timestamp>,
    pub retained_push_targets: Vec<RetainedPushTarget>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedPushTarget {
    pub push_target_id: PushTargetId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub retained_until: Timestamp,
}

impl PushRegistrationRecord {
    pub fn accepts_target(&self, target: &PushTargetId, at: Timestamp) -> bool {
        self.expires_at.is_none_or(|expires| at < expires)
            && (&self.push_target_id == target
                || self
                    .retained_push_targets
                    .iter()
                    .any(|old| &old.push_target_id == target && at < old.retained_until))
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRegisterDeviceResponseBody {
    /// Server-derived pairwise pseudonym for this registration
    /// (`common-ids.schema.json#/$defs/push_target_id`); the caller and the
    /// device MUST use this exact value as the notify target and MUST NOT mint
    /// their own.
    pub push_target_id: PushTargetId,

    pub registration_id: PushRegistrationId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub expires_at: Option<Timestamp>,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub revision: u64,
    pub accepted_event_id: EventId,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushUnregisterDeviceIntent {
    pub registration_id: PushRegistrationId,
}
impl PushUnregisterDeviceIntent {
    pub fn registration_intent_digest(&self) -> WireResult<Hash> {
        let operation =
            arkret_wire::ServiceOperationId::EdgePushDeviceRegistrationCommandUnregisterV1;
        Ok(Hash::new(arkret_canonical::canonical_sha256(
            &serde_json::json!({
                "operation_id": operation.as_str(), "body": self
            }),
        )?)?)
    }
    pub fn with_event(self, event: arkret_wire::Event) -> PushUnregisterDeviceRequestBody {
        PushUnregisterDeviceRequestBody {
            event,
            registration_id: self.registration_id,
        }
    }
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushUnregisterDeviceRequestBody {
    pub registration_id: PushRegistrationId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type=serde_json::Value)))]
    pub event: arkret_wire::Event,
}
impl PushUnregisterDeviceRequestBody {
    pub fn validate(&self) -> WireResult<()> {
        signed_push_payload(&self.event, self.registration_intent_digest()?, None).map(|_| ())
    }
    pub fn registration_intent_digest(&self) -> WireResult<Hash> {
        PushUnregisterDeviceIntent {
            registration_id: self.registration_id.clone(),
        }
        .registration_intent_digest()
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PushUnregisterDeviceResponseBody;

/// Closed desired state submitted by a Station to one trusted public Push
/// Gateway. Source and destination identities remain in the authenticated HTTP
/// signature and are intentionally absent from this body.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum PushRegistrationHandoffRequestBody {
    Active {
        registration_id: PushRegistrationId,
        push_target_id: PushTargetId,
        device_id: DeviceId,
        push_key: PushKey,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        platform: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app_id: Option<String>,
        #[serde(rename = "visible_notification_opted_in")]
        visible_notification_opt_in: bool,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "arkret_canonical::serde_helpers::optional_canonical_timestamp"
        )]
        expires_at: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        supersedes_registration_id: Option<PushRegistrationId>,
    },
    Revoked {
        registration_id: PushRegistrationId,
        push_target_id: PushTargetId,
        device_id: DeviceId,
    },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushRegistrationHandoffState {
    Active,
    Revoked,
}

impl PushRegistrationHandoffState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

impl PushRegistrationHandoffRequestBody {
    pub fn registration_id(&self) -> &PushRegistrationId {
        match self {
            Self::Active {
                registration_id, ..
            }
            | Self::Revoked {
                registration_id, ..
            } => registration_id,
        }
    }

    pub fn push_target_id(&self) -> &PushTargetId {
        match self {
            Self::Active { push_target_id, .. } | Self::Revoked { push_target_id, .. } => {
                push_target_id
            }
        }
    }

    pub fn device_id(&self) -> &DeviceId {
        match self {
            Self::Active { device_id, .. } | Self::Revoked { device_id, .. } => device_id,
        }
    }

    pub const fn state(&self) -> PushRegistrationHandoffState {
        match self {
            Self::Active { .. } => PushRegistrationHandoffState::Active,
            Self::Revoked { .. } => PushRegistrationHandoffState::Revoked,
        }
    }

    pub fn validate(&self) -> WireResult<()> {
        if let Self::Active {
            registration_id,
            platform,
            app_id,
            supersedes_registration_id,
            ..
        } = self
        {
            if platform.as_deref().is_some_and(str::is_empty) {
                return Err(WireError::Protocol(
                    "push handoff platform must not be empty".to_owned(),
                ));
            }
            if app_id
                .as_deref()
                .is_some_and(|value| value.is_empty() || value.starts_with("ak:"))
            {
                return Err(WireError::Protocol(
                    "push handoff app_id must be non-empty and outside the ak: namespace"
                        .to_owned(),
                ));
            }
            if supersedes_registration_id.as_ref() == Some(registration_id) {
                return Err(WireError::Protocol(
                    "push handoff cannot supersede the registration being installed".to_owned(),
                ));
            }
        }
        Ok(())
    }

    pub fn request_digest(&self) -> WireResult<Hash> {
        self.validate()?;
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }
}

/// Gateway-signed durable confirmation for an exact active installation or
/// terminal revocation tombstone.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRegistrationInstallationReceipt {
    pub registration_id: PushRegistrationId,
    pub push_target_id: PushTargetId,
    pub device_id: DeviceId,
    pub state: PushRegistrationHandoffState,
    pub request_digest: Hash,
    pub source_station_id: DidCoreId,
    pub destination_gateway_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub stored_at: Timestamp,
    pub proof: PayloadProof,
}

impl PushRegistrationInstallationReceipt {
    pub fn expected_payload_digest(&self) -> WireResult<Hash> {
        let value = canonical::unsigned_value(self, &["proof"])?;
        Hash::new(canonical::canonical_sha256(&value)?).map_err(Into::into)
    }

    pub fn proof_binding_bytes(&self) -> WireResult<Vec<u8>> {
        canonical::canonical_json_bytes(&serde_json::json!({
            "context": arkret_wire::ProofContextId::PUSH_REGISTRATION_INSTALLATION_RECEIPT_PROOF_V1,
            "payload_digest": self.proof.payload_digest,
            "registration_id": self.registration_id,
            "push_target_id": self.push_target_id,
            "device_id": self.device_id,
            "state": self.state,
            "request_digest": self.request_digest,
            "source_station_id": self.source_station_id,
            "destination_gateway_id": self.destination_gateway_id,
            "verification_method": self.proof.verification_method,
            "created_at": arkret_canonical::format_timestamp_canonical(self.proof.created_at),
            "audience": self.proof.audience,
        }))
        .map_err(Into::into)
    }

    /// Validate every receipt/proof binding that does not require resolving the
    /// Gateway verification method or checking its detached JWS bytes.
    pub fn validate_proof_binding(&self) -> WireResult<()> {
        self.proof.validate_production()?;
        let expected_digest = self.expected_payload_digest()?;
        if self
            .proof
            .payload_digest
            .as_ref()
            .is_some_and(|digest| digest != &expected_digest)
        {
            return Err(WireError::Protocol(
                "push registration receipt payload digest mismatch".to_owned(),
            ));
        }
        if self.proof.created_at != self.stored_at
            || self.proof.domain.is_some()
            || self.proof.proof_purpose.is_some()
        {
            return Err(WireError::Protocol(
                "push registration receipt proof metadata mismatch".to_owned(),
            ));
        }
        let expected_audience = Audience::Single(self.source_station_id.as_str().to_owned());
        if self.proof.audience.as_ref() != Some(&expected_audience) {
            return Err(WireError::Protocol(
                "push registration receipt audience must equal source_station_id".to_owned(),
            ));
        }
        if proof_controller(&self.proof.verification_method).as_ref()
            != Some(&self.destination_gateway_id)
        {
            return Err(WireError::Protocol(
                "push registration receipt signer must be the destination Gateway".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_handoff(
        &self,
        request: &PushRegistrationHandoffRequestBody,
        source_station_id: &DidCoreId,
        destination_gateway_id: &DidCoreId,
    ) -> WireResult<()> {
        request.validate()?;
        self.validate_proof_binding()?;
        if self.registration_id != *request.registration_id()
            || self.push_target_id != *request.push_target_id()
            || self.device_id != *request.device_id()
            || self.state != request.state()
            || self.request_digest != request.request_digest()?
            || self.source_station_id != *source_station_id
            || self.destination_gateway_id != *destination_gateway_id
        {
            return Err(WireError::Protocol(
                "push registration receipt does not bind the exact handoff".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRegistrationHandoffResponseBody {
    pub receipt: PushRegistrationInstallationReceipt,
}

fn proof_controller(method: &DidUrl) -> Option<DidCoreId> {
    method
        .as_str()
        .rsplit_once('#')
        .map(|(controller, _)| controller)
        .and_then(|controller| Did::new(controller.to_owned()).ok())
        .and_then(|controller| project_did_to_core_id(&controller).ok())
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgementResponseBody {
    pub ok: bool,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct PushCounts {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub badge: Option<PushCountIndicator>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub unread_increment_count: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub missed_call: Option<PushCountIndicator>,
}

#[cfg(test)]
mod tests;

include!("generated/models_push_contracts.rs");

#[cfg(test)]
mod registration_response_contract_tests;

mod notification;
pub use notification::*;
