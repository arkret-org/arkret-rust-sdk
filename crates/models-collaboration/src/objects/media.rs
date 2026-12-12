//! ICE configuration and call media token wire shapes.

use arkret_wire::{ActorId, CallId, DidUrl, EndpointId, GrantId, ScopeRef, XExtensionMap};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Domain separator for the canonical ICE configuration signature transcript.
pub const MEDIA_ICE_CONFIG_SIGNING_LABEL: &str = "ak.media.ice_config.v1";
pub const MEDIA_ICE_BUCKET_SECONDS: i64 = 300;

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum MediaIceMode {
    P2p,
    Sfu,
    Turn,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MediaIceConfigurationRequestBody {
    pub scope_ref: ScopeRef,
    pub call_id: CallId,
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
    pub mode: MediaIceMode,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MediaIceConfigurationResponseBody {
    pub scope_ref: ScopeRef,
    pub call_id: CallId,
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
    pub ice_servers: Vec<MediaIceServer>,
    pub ttl_ms: u64,
    pub refresh_lead_ms: u64,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub turn_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constraints: Option<MediaIceConstraints>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub next_retry_at: Option<DateTime<Utc>>,
    pub signature: MediaIceConfigurationSignature,
    #[serde(default, flatten)]
    pub extensions: XExtensionMap,
}

impl MediaIceConfigurationResponseBody {
    pub const fn bucket_seconds(&self) -> i64 {
        MEDIA_ICE_BUCKET_SECONDS
    }

    pub fn expires_at(&self) -> arkret_wire::Result<DateTime<Utc>> {
        let ttl = i64::try_from(self.ttl_ms)
            .ok()
            .and_then(chrono::Duration::try_milliseconds)
            .ok_or_else(|| {
                arkret_wire::WireError::Protocol("ICE configuration expiry overflows".to_owned())
            })?;
        self.issued_at.checked_add_signed(ttl).ok_or_else(|| {
            arkret_wire::WireError::Protocol("ICE configuration expiry overflows".to_owned())
        })
    }

    /// Canonicalize the signed response payload after removing the detached
    /// signature container. Timestamp spelling is enforced by this model's
    /// canonical serializers before JCS encoding.
    pub fn canonical_signature_payload(&self) -> arkret_canonical::Result<Vec<u8>> {
        let mut value = serde_json::to_value(self)?;
        let object = value.as_object_mut().ok_or_else(|| {
            arkret_canonical::CanonicalError::Protocol(
                "ICE configuration must serialize as an object".to_owned(),
            )
        })?;
        object.remove("signature");
        arkret_canonical::canonical_json_bytes(&value)
    }

    /// Build the single protocol-defined signature transcript.
    pub fn signature_input(&self) -> arkret_canonical::Result<Vec<u8>> {
        let payload = self.canonical_signature_payload()?;
        let mut input =
            Vec::with_capacity(MEDIA_ICE_CONFIG_SIGNING_LABEL.len() + payload.len() + 1);
        input.extend_from_slice(MEDIA_ICE_CONFIG_SIGNING_LABEL.as_bytes());
        input.push(0x00);
        input.extend_from_slice(&payload);
        Ok(input)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum MediaIceCredentialType {
    Password,
    OAuth,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MediaIceServer {
    #[serde(
        deserialize_with = "deserialize_ice_server_urls",
        serialize_with = "serialize_ice_server_urls"
    )]
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_type: Option<MediaIceCredentialType>,
}

impl MediaIceServer {
    pub fn is_turn(&self) -> bool {
        self.urls
            .iter()
            .any(|url| url.starts_with("turn:") || url.starts_with("turns:"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MediaIceConstraints {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_allowed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_allowed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_allowed: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum MediaIceSignatureAlgorithm {
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "Ed25519")]
    Ed25519,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MediaIceConfigurationSignature {
    pub kid: String,
    pub signature_algorithm: MediaIceSignatureAlgorithm,
    #[serde(with = "arkret_canonical::serde_helpers::signature_64")]
    pub signature: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MediaIceServerUrls {
    One(String),
    Many(Vec<String>),
}

fn deserialize_ice_server_urls<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match MediaIceServerUrls::deserialize(deserializer)? {
        MediaIceServerUrls::One(url) => Ok(vec![url]),
        MediaIceServerUrls::Many(urls) if !urls.is_empty() => Ok(urls),
        MediaIceServerUrls::Many(_) => Err(serde::de::Error::custom(
            "ice server urls must not be empty",
        )),
    }
}

fn serialize_ice_server_urls<S>(urls: &[String], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    urls.serialize(serializer)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CallMediaDesiredMedia {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub audio: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub video: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub screen: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CallMediaTokenExchangeRequestBody {
    pub scope_ref: ScopeRef,
    pub call_id: CallId,
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
    #[serde(deserialize_with = "arkret_wire::deserialize_focus_identifier")]
    pub focus_id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub capability_refs: Option<Vec<GrantId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub desired_media: Option<CallMediaDesiredMedia>,
    pub join_context: crate::call_invitation::CallMediaJoinContext,
}

pub use arkret_models_identity::ServiceSigningKey as MediaEndpointSigner;

/// Authenticated home Station attestation for a single SFU credential exchange.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCallMediaTokenRequestBody {
    pub nonce: String,
    pub endpoint_signer: MediaEndpointSigner,
    pub request: CallMediaTokenExchangeRequestBody,
}

pub use crate::events_payloads::call::ParticipantBinding as CallMediaParticipantBinding;

/// Closed media backend registry used by both focus selection and token exchange.
///
/// Mirrors the wire enum `ak.realm.media_service.foci[].focus_kind`. The registry is
/// closed, so successful deserialization *is* the known-backend check: an
/// unrecognized label fails to deserialize rather than surviving as a
/// catch-all variant, and receivers MUST fail closed with
/// [`ReasonCode::UNKNOWN_FOCUS_TYPE`](arkret_wire::ReasonCode::UNKNOWN_FOCUS_TYPE).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum MediaBackendKind {
    Livekit,
    Mediasoup,
    Janus,
    ArkretNative,
    MoqRelay,
}

/// Media permissions carried by an Arkret-native backend token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ArkretNativeMediaPermissions {
    pub audio: bool,
    pub video: bool,
    pub screen: bool,
}

/// Signed Arkret-native token payload. Other backend bindings deliberately keep
/// their token string opaque to the Arkret protocol layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ArkretNativeMediaTokenPayload {
    pub call_id: CallId,
    #[serde(deserialize_with = "arkret_wire::deserialize_focus_identifier")]
    pub focus_id: String,
    pub participant_id: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub media: ArkretNativeMediaPermissions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ArkretNativeMediaSignatureAlgorithm {
    #[serde(rename = "Ed25519")]
    Ed25519,
}

/// Closed object token used only by the `arkret_native` backend binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ArkretNativeMediaBackendToken {
    pub kid: DidUrl,
    pub payload: ArkretNativeMediaTokenPayload,
    pub signature: String,
    pub signature_algorithm: ArkretNativeMediaSignatureAlgorithm,
}

/// Wire token shape. The containing outcome validates this structural branch
/// against its sibling `backend_kind`; no JSON-string wrapper or open `Value`
/// fallback exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum MediaBackendToken {
    ArkretNative(ArkretNativeMediaBackendToken),
    Opaque(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallMediaTokenExchangeOutcomeWire {
    #[serde(deserialize_with = "arkret_wire::deserialize_focus_identifier")]
    focus_id: String,
    connect_url: String,
    backend_token: MediaBackendToken,
    participant_id: String,
    participant_binding: CallMediaParticipantBinding,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    expires_at: DateTime<Utc>,
    backend_kind: MediaBackendKind,
    scope_ref: ScopeRef,
    call_id: CallId,
    actor_id: ActorId,
    endpoint: EndpointId,
    media: crate::call_invitation::CallInvitationMedia,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CallMediaTokenExchangeOutcomeWire")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct CallMediaTokenExchangeResponseBody {
    #[serde(deserialize_with = "arkret_wire::deserialize_focus_identifier")]
    pub focus_id: String,
    pub connect_url: String,
    pub backend_token: MediaBackendToken,
    pub participant_id: String,
    pub participant_binding: CallMediaParticipantBinding,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub backend_kind: MediaBackendKind,
    pub scope_ref: ScopeRef,
    pub call_id: CallId,
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
    pub media: crate::call_invitation::CallInvitationMedia,
}

impl TryFrom<CallMediaTokenExchangeOutcomeWire> for CallMediaTokenExchangeResponseBody {
    type Error = &'static str;

    fn try_from(value: CallMediaTokenExchangeOutcomeWire) -> Result<Self, Self::Error> {
        match (&value.backend_kind, &value.backend_token) {
            (MediaBackendKind::ArkretNative, MediaBackendToken::ArkretNative(_)) => {}
            (MediaBackendKind::ArkretNative, MediaBackendToken::Opaque(_)) => {
                return Err("arkret_native backend_token must be the typed object branch");
            }
            (_, MediaBackendToken::ArkretNative(_)) => {
                return Err("non-arkret-native backend_token must be an opaque string");
            }
            (_, MediaBackendToken::Opaque(token)) if token.trim().is_empty() => {
                return Err("opaque backend_token must not be empty");
            }
            (_, MediaBackendToken::Opaque(_)) => {}
        }
        Ok(Self {
            focus_id: value.focus_id,
            connect_url: value.connect_url,
            backend_token: value.backend_token,
            participant_id: value.participant_id,
            participant_binding: value.participant_binding,
            expires_at: value.expires_at,
            backend_kind: value.backend_kind,
            scope_ref: value.scope_ref,
            call_id: value.call_id,
            actor_id: value.actor_id,
            endpoint: value.endpoint,
            media: value.media,
        })
    }
}

impl CallMediaTokenExchangeRequestBody {
    pub fn voluntary_join_signing_bytes(&self) -> arkret_wire::Result<Vec<u8>> {
        self.validate()?;
        crate::call_invitation::voluntary_join_signing_input_from_value(&serde_json::to_value(
            self,
        )?)
    }
    pub fn invitation_media(&self) -> crate::call_invitation::CallInvitationMedia {
        crate::call_invitation::CallInvitationMedia {
            audio: self
                .desired_media
                .as_ref()
                .and_then(|m| m.audio)
                .unwrap_or(true),
            video: self
                .desired_media
                .as_ref()
                .and_then(|m| m.video)
                .unwrap_or(true),
            screen: self
                .desired_media
                .as_ref()
                .and_then(|m| m.screen)
                .unwrap_or(false),
        }
    }

    pub fn validate_join_context_at(&self, now: DateTime<Utc>) -> arkret_wire::Result<()> {
        use crate::call_invitation::CallMediaJoinContext;
        self.validate()?;
        match &self.join_context {
            CallMediaJoinContext::Invitation(context) => {
                context
                    .invitation
                    .validate_for_envelope(&context.envelope)?;
                if context.invitation.expires_at <= now || context.envelope.expires_at <= now {
                    return Err(arkret_wire::WireError::Protocol(
                        "invitation expired".into(),
                    ));
                }
                if context.invitation.holder_account_id
                    != *self.actor_id.as_account_id().ok_or_else(|| {
                        arkret_wire::WireError::Protocol(
                            "invited token subject is not a holder Account".into(),
                        )
                    })?
                    || context.invitation.call_id != self.call_id
                    || context.invitation.scope_ref != self.scope_ref
                    || !context.invitation.media.permits(&self.invitation_media())
                {
                    return Err(arkret_wire::WireError::Protocol(
                        "token request differs from its first-contact invitation".into(),
                    ));
                }
            }
            CallMediaJoinContext::Voluntary(context) => {
                if context.created_at > now
                    || context.expires_at <= now
                    || context.expires_at <= context.created_at
                    || context.expires_at > context.created_at + chrono::Duration::seconds(60)
                    || !crate::call_invitation::valid_nonce(&context.nonce)
                    || !context
                        .nonce
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(arkret_wire::WireError::Protocol(
                        "voluntary join intent is expired or malformed".into(),
                    ));
                }
            }
            CallMediaJoinContext::Refresh(_) => {}
        }
        Ok(())
    }
}

impl CallMediaTokenExchangeRequestBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.scope_ref.validate_chat()?;
        arkret_wire::validate_bounded_non_typed_identifier(&self.focus_id, 64)
            .map_err(|error| arkret_wire::WireError::Protocol(error.into()))
    }
}

impl CallMediaTokenExchangeResponseBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.scope_ref.validate_chat()?;
        arkret_wire::validate_bounded_non_typed_identifier(&self.focus_id, 64)
            .map_err(|error| arkret_wire::WireError::Protocol(error.into()))?;
        if let MediaBackendToken::ArkretNative(token) = &self.backend_token {
            arkret_wire::validate_bounded_non_typed_identifier(&token.payload.focus_id, 64)
                .map_err(|error| arkret_wire::WireError::Protocol(error.into()))?;
        }
        Ok(())
    }
}
