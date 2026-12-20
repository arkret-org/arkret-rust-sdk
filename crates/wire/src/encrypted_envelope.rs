//! Encrypted event envelope counterpart for `encrypted-envelope.schema.json`
//! and closed recoverable-content context shapes (`content-encryption.schema.json`).
//!
//! The wire envelope is intentionally minimal. Cryptographic code reconstructs
//! the closed pre-encryption header from the signed outer Event, the exact
//! winning MLS group state, and the envelope's small encryption context.

#![allow(unused_qualifications)]

use std::collections::BTreeSet;

use arkret_canonical::{base64url_decode, base64url_encode, canonical};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate as arkret_wire;
use crate::{
    EncryptedPayloadScheme, EventId, Hash, MessageId, MlsGroupId, Result, SchemaId, ScopeRef,
    WireError, event_kind_str,
};

include!("generated/encrypted_envelope_contracts.rs");

/// Purpose fixed by `encryption-and-audit.md` §2.3 for RFC 9420 content.
pub const EVENT_CONTENT_ENCRYPTION_PURPOSE: &str = "event_body";

fn protocol<T>(message: &str) -> Result<T> {
    Err(WireError::Protocol(message.to_owned()))
}

fn bytes32(encoded: &str) -> Result<[u8; 32]> {
    let bytes =
        base64url_decode(encoded).map_err(|error| WireError::Protocol(error.to_string()))?;
    if base64url_encode(&bytes) != encoded {
        return protocol("noncanonical 32-byte content field");
    }
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| WireError::Protocol("content field must be exactly 32 bytes".to_owned()))
}

fn sha256_ref(value: &Hash) -> Result<()> {
    if !value.as_str().starts_with("sha256:") {
        return protocol("content commitment must use SHA-256");
    }
    Ok(())
}

fn unique<T: Ord>(values: &[T]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() == values.len()
}

impl ContentRootContext {
    pub fn validate(&self) -> Result<()> {
        if self.cipher_suite != "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519" {
            return protocol("unsupported content-root MLS ciphersuite");
        }
        self.effective_scope.validate_chat()?;
        Ok(())
    }
}

impl ContentEndpoint {
    pub fn validate(&self) -> Result<()> {
        bytes32(&self.signature_key_base64url)?;
        if let crate::EndpointId::AgentRuntime {
            verification_method,
        } = &self.endpoint
            && verification_method.as_str().is_empty()
        {
            return protocol("Agent content endpoint requires its native method");
        }
        Ok(())
    }
}

/// Local storage material after independently resolving the epoch root.
/// The signed compact context cannot supply its own authority root.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedContentContext {
    pub root_context: ContentRootContext,
    compact: ContentKdfContext,
}

/// Resolved local material for the crypto provider. The wire contract is
/// [ContentKdfContext], whose fields enter the KDF. The AAD binds the outer Event and envelope.
pub type ContentContext = ResolvedContentContext;

impl std::ops::Deref for ResolvedContentContext {
    type Target = ContentKdfContext;
    fn deref(&self) -> &Self::Target {
        &self.compact
    }
}

impl std::ops::DerefMut for ResolvedContentContext {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.compact
    }
}

impl ContentKdfContext {
    /// Bind compact inputs to the independent authority-verified epoch root.
    pub fn resolve(self, root_context: ContentRootContext) -> Result<ResolvedContentContext> {
        let context = ResolvedContentContext {
            root_context,
            compact: self,
        };
        context.validate()?;
        Ok(context)
    }
}

impl ResolvedContentContext {
    pub fn kdf_context(&self) -> ContentKdfContext {
        self.compact.clone()
    }

    pub fn validate(&self) -> Result<()> {
        self.root_context.validate()?;
        self.producer.validate()?;
        sha256_ref(&self.root_ref)?;
        bytes32(&self.content_key_salt)?;
        Ok(())
    }
}

impl ContentProtection {
    /// Verify the producer's backup obligation after authenticating the Event and its effective
    /// scope. When `is_sidecar` is `None` (no accepted Realm genesis purpose is bound in this
    /// context), non-agent producers must still carry `backup_refs`, while `AgentRuntime`
    /// producers in a `Realm` scope defer the Sidecar vs ordinary/Direct distinction to the
    /// verified admission caller.
    pub fn validate_for_content(&self, content: &ContentContext) -> Result<()> {
        self.validate_for_producer_with_scope_kind(
            &content.producer,
            &content.root_context.effective_scope,
            None,
        )
    }

    pub fn validate_for_producer(
        &self,
        producer: &ContentEndpoint,
        scope: &ScopeRef,
    ) -> Result<()> {
        self.validate_for_producer_with_scope_kind(producer, scope, Some(false))
    }

    pub fn validate_for_producer_with_scope_kind(
        &self,
        producer: &ContentEndpoint,
        scope: &ScopeRef,
        is_sidecar: Option<bool>,
    ) -> Result<()> {
        self.validate()?;
        scope.validate_chat()?;
        let agent = matches!(producer.endpoint, crate::EndpointId::AgentRuntime { .. });
        if (!agent && self.backup_refs.is_empty())
            || (agent
                && is_sidecar == Some(false)
                && scope.as_realm_scope().is_some()
                && !self.backup_refs.is_empty())
        {
            return protocol(
                "backup dependencies disagree with the verified content producer and scope",
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.root_refs.is_empty()
            || self.root_refs.len() > 256
            || self.blob_refs.len() > 256
            || self.backup_refs.len() > 256
            || !unique(&self.root_refs)
            || !unique(&self.blob_refs)
            || !unique(&self.backup_refs)
        {
            return protocol("content protection dependencies must be bounded and unique");
        }
        for root in &self.root_refs {
            sha256_ref(root)?;
        }
        Ok(())
    }
}

/// Required, pre-frozen inputs resolved from original accepted authority.
/// This local staging carrier is never accepted as independent source evidence.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventContentMaterial {
    pub content_context: ContentContext,
    pub outer_event: Value,
    pub protection: ContentProtection,
    pub key_commitment: Hash,
}

impl EventContentMaterial {
    /// Reconstruct material only after the caller verifies the original Event,
    /// its accepted epoch and the original producer's native roster binding.
    pub fn from_original(
        event: &crate::Event,
        envelope: &EncryptedEnvelope,
        root_context: ContentRootContext,
        producer: ContentEndpoint,
    ) -> Result<Self> {
        let EncryptedEnvelopeEncryptionContext::EpochContent {
            epoch,
            group_state_ref,
            content_key_salt,
            root_ref,
            key_commitment,
            protection,
            ..
        } = &envelope.encryption_context;
        if root_context.effective_scope != event.scope_ref
            || root_context.epoch != *epoch
            || root_context.group_state_ref != *group_state_ref
            || &producer.actor_id != event.actual_signer()
        {
            return Err(WireError::Protocol(
                "original content material coordinates differ".into(),
            ));
        }
        Ok(Self {
            content_context: ContentKdfContext {
                root_ref: root_ref.clone(),
                purpose: ContentPurpose::EventBody,
                encryption_scheme: EncryptedPayloadScheme::EpochContentAead,
                encryption_algorithm: ContentEncryptionAlgorithm::Aes128Gcm,
                producer,
                content_key_salt: content_key_salt.clone(),
            }
            .resolve(root_context)?,
            outer_event: Self::outer_event_for(event)?,
            protection: protection.clone(),
            key_commitment: key_commitment.clone(),
        })
    }

    /// Project every present outer Event member through the owning serializer.
    /// Native source validation and freezing participant authority precede this
    /// pure operation; it neither derives an Event ID nor grants authorization.
    pub fn outer_event_for(event: &crate::Event) -> Result<Value> {
        event.scope_ref.validate_chat()?;
        let mut value = serde_json::to_value(event)?;
        let outer = value.as_object_mut().ok_or_else(|| {
            WireError::Protocol("content outer Event must serialize as an object".to_owned())
        })?;
        for key in ["event_id", "payload", "producer_proof", "unsigned"] {
            outer.remove(key);
        }
        Ok(value)
    }
}

/// Reaction-only routing fields carried by the minimal encrypted envelope.
///
/// The reaction kind and hourly routing window are derived from the signed
/// outer Event and therefore are deliberately absent here.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedEnvelopeRoutingContext {
    pub target_ref: MessageId,
    pub routing_tag: String,
}

/// Routing branch reconstructed into the authenticated pre-encryption header.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventContentRoutingContext {
    None,
    Reaction {
        target_ref: MessageId,
        routing_window: u64,
        routing_tag: String,
    },
}

/// Closed authenticated-data object reconstructed before both seal and open.
///
/// None of these fields, other than the minimal encryption context, is copied
/// into the encrypted-envelope wire object.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventContentPreEncryptionHeader {
    pub purpose: String,
    pub envelope_version: String,
    pub content_type: String,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub scheme: EncryptedPayloadScheme,
    pub effective_scope: ScopeRef,
    pub event_kind: String,
    pub mls_group_id: MlsGroupId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub epoch: u64,
    pub group_state_ref: EventId,
    pub sender_domain: String,
    pub routing_context: EventContentRoutingContext,
    pub material: EventContentMaterial,
}

impl EventContentPreEncryptionHeader {
    #[allow(clippy::too_many_arguments)]
    pub fn reconstruct(
        envelope_version: impl Into<String>,
        content_type: impl Into<String>,
        scheme: EncryptedPayloadScheme,
        effective_scope: ScopeRef,
        event_kind: impl Into<String>,
        epoch: u64,
        group_state_ref: EventId,
        sender_domain: impl Into<String>,
        routing_context: EventContentRoutingContext,
        material: EventContentMaterial,
    ) -> Result<Self> {
        let header = Self {
            purpose: EVENT_CONTENT_ENCRYPTION_PURPOSE.to_owned(),
            envelope_version: envelope_version.into(),
            content_type: content_type.into(),
            mls_group_id: effective_scope.canonical_mls_group_id()?,
            scheme,
            effective_scope,
            event_kind: event_kind.into(),
            epoch,
            group_state_ref,
            sender_domain: sender_domain.into(),
            routing_context,
            material,
        };
        header.validate()?;
        Ok(header)
    }

    pub fn validate(&self) -> Result<()> {
        self.material.content_context.validate()?;
        self.material
            .protection
            .validate_for_content(&self.material.content_context)?;
        let content = &self.material.content_context;
        let root = &content.root_context;
        let outer = self.material.outer_event.as_object().ok_or_else(|| {
            WireError::Protocol("content outer header must be an object".to_owned())
        })?;
        if root.effective_scope != self.effective_scope
            || root.epoch != self.epoch
            || root.group_state_ref != self.group_state_ref
            || content.encryption_scheme != self.scheme
            || !self
                .material
                .protection
                .root_refs
                .contains(&content.root_ref)
            || outer.get("executed_by").or_else(|| outer.get("actor_id"))
                != Some(&serde_json::to_value(&content.producer.actor_id)?)
            || outer.get("scope_ref") != Some(&serde_json::to_value(&self.effective_scope)?)
            || outer.get("kind").and_then(Value::as_str) != Some(self.event_kind.as_str())
            || serde_json::from_str::<Value>(&self.sender_domain).ok()
                != Some(serde_json::to_value(&content.producer.actor_id)?)
            || ["event_id", "payload", "producer_proof", "unsigned"]
                .iter()
                .any(|key| outer.contains_key(*key))
        {
            return Err(WireError::Protocol(
                "content material differs from its frozen original coordinates".to_owned(),
            ));
        }
        if self.purpose != EVENT_CONTENT_ENCRYPTION_PURPOSE {
            return Err(WireError::Protocol(
                "event-content pre-encryption purpose mismatch".to_owned(),
            ));
        }
        if self.envelope_version != "1.0" || !content_type_token(&self.content_type) {
            return Err(WireError::Protocol(
                "event-content pre-encryption envelope metadata is invalid".to_owned(),
            ));
        }
        if self.mls_group_id != self.effective_scope.canonical_mls_group_id()? {
            return Err(WireError::Protocol(
                "event-content pre-encryption mls_group_id does not match effective_scope"
                    .to_owned(),
            ));
        }
        if self.event_kind.trim().is_empty() || self.sender_domain.trim().is_empty() {
            return Err(WireError::Protocol(
                "event-content pre-encryption Event kind and sender domain are required".to_owned(),
            ));
        }
        let reaction_kind = matches!(
            self.event_kind.as_str(),
            event_kind_str::REACTION_ADD | event_kind_str::REACTION_REMOVE
        );
        match (&self.routing_context, reaction_kind) {
            (EventContentRoutingContext::None, false) => {}
            (EventContentRoutingContext::Reaction { routing_tag, .. }, true)
                if fixed_base64url_token(routing_tag, 43) => {}
            _ => {
                return Err(WireError::Protocol(
                    "event-content routing context does not match the outer Event kind".to_owned(),
                ));
            }
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let envelope = EncryptedPayload::envelope_from_parts(self, String::new())?;
        let metadata = arkret_canonical::unsigned_value(&envelope, &["ciphertext"])?;
        Ok(canonical::canonical_json_bytes(&serde_json::json!({
            "outer_event": self.material.outer_event,
            "envelope": metadata
        }))?)
    }
}

/// Closed recoverable application context selected by the registered scheme.
/// Coordinates and producer material come from the original accepted state.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum EncryptedEnvelopeEncryptionContext {
    EpochContent {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        epoch: u64,
        #[serde(rename = "group_state_event_id")]
        group_state_ref: EventId,
        content_key_salt: String,
        root_ref: Hash,
        key_commitment: Hash,
        protection: ContentProtection,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_routing_context"
        )]
        routing_context: Option<EncryptedEnvelopeRoutingContext>,
    },
}

fn present_routing_context<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<EncryptedEnvelopeRoutingContext>, D::Error> {
    EncryptedEnvelopeRoutingContext::deserialize(deserializer).map(Some)
}

impl EncryptedEnvelopeEncryptionContext {
    pub fn epoch(&self) -> u64 {
        match self {
            Self::EpochContent { epoch, .. } => *epoch,
        }
    }

    pub fn group_state_ref(&self) -> &EventId {
        match self {
            Self::EpochContent {
                group_state_ref, ..
            } => group_state_ref,
        }
    }

    pub fn routing_context(&self) -> Option<&EncryptedEnvelopeRoutingContext> {
        match self {
            Self::EpochContent {
                routing_context, ..
            } => routing_context.as_ref(),
        }
    }
}

impl EncryptedEnvelope {
    pub const SCHEMA: &'static str = SchemaId::ENCRYPTED_ENVELOPE_V1;

    pub fn validate_pin_note(&self) -> Result<()> {
        self.validate()?;
        if self.content_type != "text/plain" || self.encryption_context.routing_context().is_some()
        {
            return Err(WireError::Protocol(
                "pin note requires text/plain without routing context".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        let EncryptedEnvelopeEncryptionContext::EpochContent {
            content_key_salt,
            root_ref,
            key_commitment,
            protection,
            ..
        } = &self.encryption_context;
        bytes32(content_key_salt)?;
        sha256_ref(root_ref)?;
        sha256_ref(key_commitment)?;
        protection.validate()?;
        if !protection.root_refs.contains(root_ref) {
            return Err(WireError::Protocol(
                "envelope root is absent from protection".to_owned(),
            ));
        }
        if self.version != "1.0" {
            return Err(WireError::Protocol(
                "encrypted envelope version must equal 1.0".to_owned(),
            ));
        }
        if !content_type_token(&self.content_type) {
            return Err(WireError::Protocol(
                "encrypted envelope content_type is invalid".to_owned(),
            ));
        }
        if !base64url_token(&self.ciphertext) {
            return Err(WireError::Protocol(
                "encrypted envelope ciphertext is invalid".to_owned(),
            ));
        }
        if let Some(routing) = self.encryption_context.routing_context()
            && !fixed_base64url_token(&routing.routing_tag, 43)
        {
            return Err(WireError::Protocol(
                "encrypted envelope routing_tag must be 43 base64url characters".to_owned(),
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reconstruct_pre_encryption_header(
        &self,
        scheme: EncryptedPayloadScheme,
        effective_scope: ScopeRef,
        event_kind: impl Into<String>,
        sender_domain: impl Into<String>,
        reaction_routing_window: Option<u64>,
        material: EventContentMaterial,
    ) -> Result<EventContentPreEncryptionHeader> {
        self.validate()?;
        let event_kind = event_kind.into();
        let routing_context = match (
            self.encryption_context.routing_context(),
            reaction_routing_window,
        ) {
            (None, None) => EventContentRoutingContext::None,
            (Some(wire), Some(routing_window)) => EventContentRoutingContext::Reaction {
                target_ref: wire.target_ref.clone(),
                routing_window,
                routing_tag: wire.routing_tag.clone(),
            },
            _ => {
                return Err(WireError::Protocol(
                    "encrypted envelope routing context is incomplete or unexpected".to_owned(),
                ));
            }
        };
        EventContentPreEncryptionHeader::reconstruct(
            self.version.clone(),
            self.content_type.clone(),
            scheme,
            effective_scope,
            event_kind,
            self.encryption_context.epoch(),
            self.encryption_context.group_state_ref().clone(),
            sender_domain,
            routing_context,
            material,
        )
    }

    /// Digest used only for local ciphertext caching and content-addressed
    /// references. It is not a field of the minimal wire envelope.
    pub fn payload_digest(&self) -> Result<Hash> {
        #[derive(Serialize)]
        struct Metadata<'a> {
            version: &'a str,
            content_type: &'a str,
            #[serde(rename = "encryption_profile")]
            encryption_scheme: &'a EncryptedPayloadScheme,
            encryption_context: &'a EncryptedEnvelopeEncryptionContext,
        }

        self.validate()?;
        let mut preimage = canonical::canonical_json_bytes(&Metadata {
            version: &self.version,
            content_type: &self.content_type,
            encryption_scheme: &self.encryption_scheme,
            encryption_context: &self.encryption_context,
        })?;
        let ciphertext = base64url_decode(&self.ciphertext)
            .map_err(|error| WireError::Protocol(error.to_string()))?;
        preimage.extend_from_slice(&ciphertext);
        Ok(Hash::new(canonical::sha256_digest(&preimage))?)
    }
}

/// Decode and validate an encrypted envelope without initializing an MLS group machine.
pub fn parse_and_validate_encrypted_envelope(value: Value) -> Result<EncryptedEnvelope> {
    let envelope: EncryptedEnvelope = serde_json::from_value(value)
        .map_err(|error| WireError::Protocol(format!("encrypted envelope schema: {error}")))?;
    envelope.validate()?;
    Ok(envelope)
}

/// `major.minor` numeric version token (e.g. `1.0`); both parts non-empty and
/// ASCII-digit only. Shared wire-token validator (reused by `arkret-sdk`).
pub fn major_minor_version(value: &str) -> bool {
    let Some((major, minor)) = value.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|byte| byte.is_ascii_digit())
        && minor.bytes().all(|byte| byte.is_ascii_digit())
}

/// Non-empty base64url token (`[A-Za-z0-9_-]+`, no padding). Shared wire-token
/// validator (reused by `arkret-sdk`).
pub fn base64url_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

pub fn fixed_base64url_token(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len && base64url_token(value)
}

/// `type/subtype` content-type token with restricted byte alphabet. Shared
/// wire-token validator (reused by `arkret-sdk`).
pub fn content_type_token(value: &str) -> bool {
    let Some((ty, subtype)) = value.split_once('/') else {
        return false;
    };
    !ty.is_empty()
        && !subtype.is_empty()
        && ty.bytes().all(content_type_byte)
        && subtype.bytes().all(content_type_byte)
}

/// Admissible byte inside a [`content_type_token`] segment. Shared wire-token
/// validator (reused by `arkret-sdk`).
pub fn content_type_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'+' | b'-')
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedPayload {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub scheme: EncryptedPayloadScheme,
    pub group_id: MlsGroupId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub epoch: u64,
    pub content_type: String,
    pub ciphertext: String,
    pub pre_encryption_header: EventContentPreEncryptionHeader,
    pub payload_digest: Hash,
}

impl EncryptedPayload {
    fn envelope_from_parts(
        header: &EventContentPreEncryptionHeader,
        ciphertext: String,
    ) -> Result<EncryptedEnvelope> {
        header.validate()?;
        let routing_context = match &header.routing_context {
            EventContentRoutingContext::None => None,
            EventContentRoutingContext::Reaction {
                target_ref,
                routing_tag,
                ..
            } => Some(EncryptedEnvelopeRoutingContext {
                target_ref: target_ref.clone(),
                routing_tag: routing_tag.clone(),
            }),
        };
        let encryption_context = EncryptedEnvelopeEncryptionContext::EpochContent {
            epoch: header.epoch,
            group_state_ref: header.group_state_ref.clone(),
            content_key_salt: header.material.content_context.content_key_salt.clone(),
            root_ref: header.material.content_context.root_ref.clone(),
            key_commitment: header.material.key_commitment.clone(),
            protection: header.material.protection.clone(),
            routing_context,
        };
        let envelope = EncryptedEnvelope {
            version: header.envelope_version.clone(),
            content_type: header.content_type.clone(),
            encryption_scheme: header.scheme.clone(),
            encryption_context,
            ciphertext,
        };
        Ok(envelope)
    }

    pub fn to_envelope(&self) -> Result<EncryptedEnvelope> {
        if self.scheme != self.pre_encryption_header.scheme
            || self.group_id != self.pre_encryption_header.mls_group_id
            || self.epoch != self.pre_encryption_header.epoch
            || self.content_type != self.pre_encryption_header.content_type
        {
            return Err(WireError::Protocol(
                "internal encrypted payload does not match its pre-encryption header".to_owned(),
            ));
        }
        let envelope =
            Self::envelope_from_parts(&self.pre_encryption_header, self.ciphertext.clone())?;
        envelope.validate()?;
        Ok(envelope)
    }

    pub fn payload_digest_for_header(
        header: &EventContentPreEncryptionHeader,
        ciphertext: String,
    ) -> Result<Hash> {
        Self::envelope_from_parts(header, ciphertext)?.payload_digest()
    }

    pub fn verify_payload_digest(&self) -> Result<()> {
        let expected = self.to_envelope()?.payload_digest()?;
        if expected == self.payload_digest {
            Ok(())
        } else {
            Err(WireError::Protocol(
                "encrypted payload digest mismatch".to_owned(),
            ))
        }
    }
}
