//! ICE configuration and call media token wire shapes.

use arkret_canonical::Timestamp;
use arkret_wire::{ActorId, CallId, DidUrl, EndpointId, GrantId, ScopeRef, XExtensionMap};
use serde::{Deserialize, Serialize};

pub const MEDIA_ICE_BUCKET_SECONDS: i64 = 300;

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
    #[serde(rename = "ice_transport_kind")]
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
    pub issued_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub turn_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub constraints: Option<MediaIceConstraints>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub next_retry_at: Option<Timestamp>,
    #[serde(default, flatten)]
    pub extensions: XExtensionMap,
}

impl MediaIceConfigurationResponseBody {
    pub fn validate_for_request(
        &self,
        request: &MediaIceConfigurationRequestBody,
        now: Timestamp,
    ) -> arkret_wire::Result<()> {
        if self.actor_id != request.actor_id
            || self.endpoint != request.endpoint
            || self.scope_ref != request.scope_ref
            || self.call_id != request.call_id
        {
            return Err(arkret_wire::WireError::Protocol(
                "ICE response binding mismatch".into(),
            ));
        }
        self.validate_time_at(now)
    }

    pub fn validate_time_at(&self, now: Timestamp) -> arkret_wire::Result<()> {
        if !arkret_wire::ProtocolTimeToleranceScenario::IceConfig.accepts_window(
            self.issued_at,
            self.expires_at()?,
            now,
        ) {
            return Err(arkret_wire::WireError::Protocol(
                "ICE configuration is outside its lifetime".into(),
            ));
        }
        Ok(())
    }

    pub const fn bucket_seconds(&self) -> i64 {
        MEDIA_ICE_BUCKET_SECONDS
    }

    pub fn expires_at(&self) -> arkret_wire::Result<Timestamp> {
        let ttl = i64::try_from(self.ttl_ms)
            .ok()
            .map(jiff::SignedDuration::from_millis)
            .ok_or_else(|| {
                arkret_wire::WireError::Protocol("ICE configuration expiry overflows".to_owned())
            })?;
        self.issued_at.checked_add(ttl).ok_or_else(|| {
            arkret_wire::WireError::Protocol("ICE configuration expiry overflows".to_owned())
        })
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
    #[serde(default, flatten)]
    pub extensions: arkret_wire::XExtensionMap,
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
    #[serde(rename = "audio_enabled")]
    pub audio: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "video_enabled")]
    pub video: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "screen_share_enabled")]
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
    pub focus_handle: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "delegated_grant_ids")]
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub consent_admission_cut: Option<ConsentAdmissionCut>,
}

/// A caller Station's bounded decision for one signed peer invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentAdmissionCut {
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub evaluated_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

impl ConsentAdmissionCut {
    pub fn validate(
        &self,
        now: Timestamp,
        invitation_expires_at: Timestamp,
    ) -> arkret_wire::Result<()> {
        if !arkret_wire::ProtocolTimeToleranceScenario::ConsentAdmissionCut.accepts_window(
            self.evaluated_at,
            self.expires_at,
            now,
        ) || self.expires_at > invitation_expires_at
        {
            return Err(arkret_wire::WireError::Protocol(
                "media consent cut is outside its invitation or admission window".into(),
            ));
        }
        Ok(())
    }
}

/// Closed media backend registry used by both focus selection and token exchange.
use arkret_models_kernel::objects::media_types::MediaBackendKind;

pub use crate::events_payloads::call::ParticipantBinding as CallMediaParticipantBinding;

/// Media permissions carried by an Arkret-native backend token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ArkretNativeMediaPermissions {
    #[serde(rename = "audio_enabled")]
    pub audio: bool,
    #[serde(rename = "video_enabled")]
    pub video: bool,
    #[serde(rename = "screen_share_enabled")]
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
    pub focus_handle: String,
    pub participant_id: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub media: ArkretNativeMediaPermissions,
}

/// Closed object token used only by the `arkret_native` backend binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ArkretNativeMediaBackendToken {
    #[serde(rename = "verification_method")]
    pub kid: DidUrl,
    pub payload: ArkretNativeMediaTokenPayload,
    pub signature: String,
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
    focus_handle: String,
    connect_url: String,
    backend_token: MediaBackendToken,
    participant_id: String,
    participant_binding: CallMediaParticipantBinding,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    expires_at: Timestamp,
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
    pub scope_ref: ScopeRef,
    pub call_id: CallId,
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
    #[serde(deserialize_with = "arkret_wire::deserialize_focus_identifier")]
    pub focus_handle: String,
    pub connect_url: String,
    pub backend_token: MediaBackendToken,
    pub participant_id: String,
    pub participant_binding: CallMediaParticipantBinding,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub backend_kind: MediaBackendKind,
    pub media: crate::call_invitation::CallInvitationMedia,
}

impl TryFrom<CallMediaTokenExchangeOutcomeWire> for CallMediaTokenExchangeResponseBody {
    type Error = &'static str;

    fn try_from(value: CallMediaTokenExchangeOutcomeWire) -> Result<Self, Self::Error> {
        match (&value.backend_kind, &value.backend_token) {
            (MediaBackendKind::ArkretNative, MediaBackendToken::ArkretNative(token)) => {
                let payload = &token.payload;
                if payload.call_id != value.call_id
                    || payload.focus_handle != value.focus_handle
                    || payload.participant_id != value.participant_id
                    || payload.expires_at != value.expires_at
                    || !arkret_wire::ProtocolTimeToleranceScenario::MediaToken
                        .accepts_lifetime(payload.issued_at, payload.expires_at)
                    || payload.media.audio != value.media.audio
                    || payload.media.video != value.media.video
                    || payload.media.screen != value.media.screen
                    || !arkret_canonical::base64url_decode(&token.signature).is_ok_and(|bytes| {
                        bytes.len() == 64
                            && arkret_canonical::base64url_encode(bytes) == token.signature
                    })
                {
                    return Err("native media token does not bind the exchange result");
                }
            }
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
            focus_handle: value.focus_handle,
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

    pub fn validate_join_context_at(&self, now: Timestamp) -> arkret_wire::Result<()> {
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
                if !arkret_wire::ProtocolTimeToleranceScenario::CallVoluntary.accepts_window(
                    context.created_at,
                    context.expires_at,
                    now,
                ) || !crate::call_invitation::valid_nonce(&context.nonce)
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
    /// Independent intent proofs are omitted on the authenticated home issuer
    /// or on a current, unexpired exact leg that retains its original media scope.
    pub fn requires_voluntary_proof<'a>(
        &self,
        issuer: &arkret_wire::DidCoreId,
        participants: impl IntoIterator<Item = &'a crate::events_payloads::call::CallParticipant>,
        now: Timestamp,
    ) -> bool {
        if self
            .actor_id
            .as_account_id()
            .is_some_and(|account| &account.station_id == issuer)
        {
            return false;
        }
        !participants.into_iter().any(|participant| {
            participant.actor_id == self.actor_id
                && participant.endpoint == self.endpoint
                && participant.focus_handle.as_deref() == Some(self.focus_handle.as_str())
                && participant.participant_id.is_some()
                && participant
                    .participant_binding
                    .as_ref()
                    .is_some_and(|binding| binding.expires_at > now)
                && participant
                    .signed_media()
                    .is_ok_and(|media| self.invitation_media().is_subset_of(&media))
        })
    }

    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.scope_ref.validate_chat()?;
        arkret_wire::validate_bounded_non_typed_identifier(&self.focus_handle, 64)
            .map_err(|error| arkret_wire::WireError::Protocol(error.into()))
    }
}

impl CallMediaTokenExchangeResponseBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.scope_ref.validate_chat()?;
        arkret_wire::validate_bounded_non_typed_identifier(&self.focus_handle, 64)
            .map_err(|error| arkret_wire::WireError::Protocol(error.into()))?;
        if let MediaBackendToken::ArkretNative(token) = &self.backend_token {
            arkret_wire::validate_bounded_non_typed_identifier(&token.payload.focus_handle, 64)
                .map_err(|error| arkret_wire::WireError::Protocol(error.into()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    #[test]
    fn consent_cut_is_bounded_by_invitation_and_ten_seconds() {
        let at = Timestamp::from_parts(1_800_000_000, 0).unwrap();
        let expires = at + jiff::SignedDuration::from_secs(10);
        let mut cut = ConsentAdmissionCut {
            evaluated_at: at,
            expires_at: expires,
        };
        cut.validate(at, expires).unwrap();
        assert!(cut.validate(expires, expires).is_err());
        assert!(
            cut.validate(at, expires - jiff::SignedDuration::from_millis(1))
                .is_err()
        );
        cut.validate(at - jiff::SignedDuration::from_millis(30000), expires)
            .unwrap();
        assert!(
            cut.validate(at - jiff::SignedDuration::from_millis(30001), expires)
                .is_err()
        );
        let empty = ConsentAdmissionCut {
            evaluated_at: at,
            expires_at: at,
        };
        assert!(
            empty
                .validate(at - jiff::SignedDuration::from_millis(1), expires)
                .is_err()
        );
        cut.expires_at += jiff::SignedDuration::from_millis(1);
        assert!(cut.validate(at, cut.expires_at).is_err());
    }
}
