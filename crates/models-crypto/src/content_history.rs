//! Closed recoverable-content models and local shape invariants.
//! Native authority, accepted history and durable custody are caller obligations.

use std::collections::BTreeSet;

use arkret_canonical::{base64url_decode, base64url_encode};
use arkret_wire::{Result, WireError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

include!("generated/content_history_contracts.rs");

mod scope_cleanup;

/// Only rekeyed entries carry their own coordinates. A retired scope is
/// identified and authenticated by the original governor proof alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(untagged, deny_unknown_fields)]
pub enum ContentScopeCleanup {
    Rekeyed {
        state: RekeyedState,
        effective_scope: arkret_wire::ScopeRef,
        #[serde(rename = "genesis_event_id")]
        genesis_event_ref: arkret_wire::EventId,
        winning_commit: arkret_wire::CommittedEventRef,
        remaining_old_leaf_count: u32,
        root_refs: Vec<arkret_wire::Hash>,
        #[serde(rename = "backup_ids")]
        backup_refs: Vec<arkret_wire::BackupId>,
    },
    Retired(Box<ContentRetiredScopeCleanup>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RekeyedState {
    Rekeyed,
}

pub use scope_cleanup::ContentRecoveryScopeCleanupAuthorizationUnsigned;

/// Local unsigned signing input, never a wire authorization or storage proof.
#[derive(Clone, Debug)]
pub struct ContentBackupSourceDraft {
    pub event_ref: arkret_wire::EventId,
    pub producer_verification_method: arkret_wire::DidUrl,
    pub producer_signature: String,
    pub producer: ContentEndpoint,
    pub effective_scope: arkret_wire::ScopeRef,
    pub destination_service_id: arkret_wire::DidCoreId,
    pub protections_digest: arkret_wire::Hash,
    pub verification_method: arkret_wire::DidUrl,
    pub attested_at: arkret_canonical::Timestamp,
    pub expires_at: arkret_canonical::Timestamp,
}

#[derive(Serialize)]
struct UnsignedContentBackupSource<'a> {
    #[serde(rename = "event_id")]
    event_ref: &'a arkret_wire::EventId,
    producer_verification_method: &'a arkret_wire::DidUrl,
    producer_signature: &'a str,
    producer: &'a ContentEndpoint,
    effective_scope: &'a arkret_wire::ScopeRef,
    destination_service_id: &'a arkret_wire::DidCoreId,
    protections_digest: &'a arkret_wire::Hash,
    verification_method: &'a arkret_wire::DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    attested_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    expires_at: arkret_canonical::Timestamp,
}

impl From<&ContentBackupSourceAttestation> for ContentBackupSourceDraft {
    fn from(source: &ContentBackupSourceAttestation) -> Self {
        Self {
            event_ref: source.event_ref.clone(),
            producer_verification_method: source.producer_verification_method.clone(),
            producer_signature: source.producer_signature.clone(),
            producer: source.producer.clone(),
            effective_scope: source.effective_scope.clone(),
            destination_service_id: source.destination_service_id.clone(),
            protections_digest: source.protections_digest.clone(),
            verification_method: source.verification_method.clone(),
            attested_at: source.attested_at,
            expires_at: source.expires_at,
        }
    }
}

impl ContentBackupSourceDraft {
    pub fn validate(&self) -> Result<()> {
        self.producer.validate()?;
        self.effective_scope.require_realm_id()?;
        if !arkret_wire::is_raw_ed25519_signature(&self.producer_signature) {
            return protocol("invalid producer signature encoding");
        }
        sha256_ref(&self.protections_digest)?;
        if !matches!(
            &self.producer.endpoint,
            arkret_wire::EndpointId::Device { .. }
        ) || self.producer.actor_id.as_account_id().is_none()
            || self.expires_at <= self.attested_at
            || self.expires_at - self.attested_at > jiff::SignedDuration::from_secs(300)
        {
            return protocol("invalid unsigned backup-source binding or observation window");
        }
        Ok(())
    }

    pub fn signing_payload_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let unsigned = UnsignedContentBackupSource {
            event_ref: &self.event_ref,
            producer_verification_method: &self.producer_verification_method,
            producer_signature: &self.producer_signature,
            producer: &self.producer,
            effective_scope: &self.effective_scope,
            destination_service_id: &self.destination_service_id,
            protections_digest: &self.protections_digest,
            verification_method: &self.verification_method,
            attested_at: self.attested_at,
            expires_at: self.expires_at,
        };
        let mut bytes = b"ak.content.backup_source.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&unsigned)?);
        Ok(bytes)
    }

    /// Attach the actual Service signer result after signing the exact draft.
    /// Native issuer role and durable first-PUT custody are caller obligations.
    pub fn into_attestation(
        self,
        signature: crate::KeyOperationSignature,
    ) -> Result<ContentBackupSourceAttestation> {
        let source = ContentBackupSourceAttestation {
            event_ref: self.event_ref,
            producer_verification_method: self.producer_verification_method,
            producer_signature: self.producer_signature,
            producer: self.producer,
            effective_scope: self.effective_scope,
            destination_service_id: self.destination_service_id,
            protections_digest: self.protections_digest,
            verification_method: self.verification_method,
            attested_at: self.attested_at,
            expires_at: self.expires_at,
            signature,
        };
        source.validate()?;
        Ok(source)
    }
}

impl ContentBackupSourceAttestation {
    /// Closed byte invariants; native storage and owning-Service role are separate.
    pub fn validate(&self) -> Result<()> {
        ContentBackupSourceDraft::from(self).validate()?;
        if self.signature.kid.as_str() != self.verification_method.as_str()
            || self
                .signature
                .signature_algorithm
                .as_ref()
                .is_some_and(|a| a.as_str() != "Ed25519")
        {
            return protocol("invalid original backup-source binding or observation window");
        }
        Ok(())
    }

    pub fn signing_payload_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        ContentBackupSourceDraft::from(self).signing_payload_bytes()
    }

    pub fn validate_at(&self, now: arkret_canonical::Timestamp) -> Result<()> {
        self.validate()?;
        if now < self.attested_at || now >= self.expires_at {
            return protocol("backup source is outside its observation window");
        }
        Ok(())
    }

    pub fn matches_producer_proof(&self, event: &arkret_wire::Event) -> Result<bool> {
        let Some(proof) = &event.producer_proof else {
            return Ok(false);
        };
        Ok(
            proof.verification_method == self.producer_verification_method
                && proof.effective_detached_jws()?.rsplit('.').next()
                    == Some(self.producer_signature.as_str()),
        )
    }

    /// Original-byte integrity only; each supplied fact is independently qualified.
    pub fn validate_original_binding(
        &self,
        event: &arkret_wire::Event,
        actual_producer: &ContentEndpoint,
        destination: &arkret_wire::DidCoreId,
        registered_protections_digest: &arkret_wire::Hash,
    ) -> Result<()> {
        // The slot projection binds encryption policy, not ciphertext bytes.
        // Check the content address before trusting the attested Event ID.
        event.verify_event_id_matches_content_with_digest_suite(
            event.event_id.digest_suite_code().digest_suite(),
        )?;
        self.validate()?;
        if self.producer != *actual_producer
            || &actual_producer.actor_id != event.executed_by.as_ref().unwrap_or(&event.actor_id)
            || self.event_ref != event.event_id
            || !self.matches_producer_proof(event)?
            || self.effective_scope != event.scope_ref
            || &self.destination_service_id != destination
            || &self.protections_digest != registered_protections_digest
        {
            return protocol(
                "backup source differs from its complete original Event or actual producer",
            );
        }
        Ok(())
    }
}

/// Public coordinates of one owner-deposited recording or transcript key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CallCaptureSegmentCoordinates {
    pub realm_id: arkret_wire::RealmId,
    pub call_id: arkret_wire::CallId,
    pub recording_id: arkret_wire::CallRecordingId,
    pub capture_kind: RecordingCaptureKind,
    #[serde(rename = "start_event_id")]
    pub start_event_ref: arkret_wire::EventId,
    pub call_group_state_ref: crate::EncryptedAttachmentGroupStateRef,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RecordingCaptureKind {
    Recording,
    Transcript,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum CallCaptureSegmentKeyKind {
    CallCaptureSegmentKey,
}

/// The 32-byte DEK is secret even after decrypting a backup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CallCaptureSegmentDek(ContentRootSecret);
impl CallCaptureSegmentDek {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(ContentRootSecret::new(bytes))
    }
    pub fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }
}

/// HPKE plaintext of one authorized capture. Never use the DEK as a chat root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CallCaptureSegmentKey {
    pub item_kind: CallCaptureSegmentKeyKind,
    pub realm_id: arkret_wire::RealmId,
    pub call_id: arkret_wire::CallId,
    pub recording_id: arkret_wire::CallRecordingId,
    pub capture_kind: RecordingCaptureKind,
    #[serde(rename = "start_event_id")]
    pub start_event_ref: arkret_wire::EventId,
    pub call_group_state_ref: crate::EncryptedAttachmentGroupStateRef,
    #[cfg_attr(feature="openapi",salvo(schema(value_type=String)))]
    pub sealed_dek_base64url: CallCaptureSegmentDek,
}
impl CallCaptureSegmentKey {
    pub fn coordinates(&self) -> CallCaptureSegmentCoordinates {
        CallCaptureSegmentCoordinates {
            realm_id: self.realm_id.clone(),
            call_id: self.call_id.clone(),
            recording_id: self.recording_id.clone(),
            capture_kind: self.capture_kind,
            start_event_ref: self.start_event_ref.clone(),
            call_group_state_ref: self.call_group_state_ref.clone(),
        }
    }
}

/// A serialized recovery root is secret material, including in a decrypted keybag.
#[derive(Clone, PartialEq, Eq)]
pub struct ContentRootSecret(Zeroizing<[u8; 32]>);

impl zeroize::Zeroize for ContentRootSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for ContentRootSecret {}
impl zeroize::Zeroize for CallCaptureSegmentDek {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for CallCaptureSegmentDek {}
impl ContentRootSecret {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for ContentRootSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ContentRootSecret(<redacted>)")
    }
}

impl Serialize for ContentRootSecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64url_encode(self.0.as_ref()))
    }
}

impl<'de> Deserialize<'de> for ContentRootSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let encoded = Zeroizing::new(String::deserialize(deserializer)?);
        let decoded = Zeroizing::new(base64url_decode(&encoded).map_err(serde::de::Error::custom)?);
        let bytes = decoded
            .as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("content root must be exactly 32 bytes"))?;
        if base64url_encode(decoded.as_slice()) != *encoded {
            return Err(serde::de::Error::custom("noncanonical content root"));
        }
        Ok(Self::new(bytes))
    }
}

fn protocol<T>(message: &str) -> Result<T> {
    Err(WireError::Protocol(message.to_owned()))
}

pub(crate) fn bytes32(encoded: &str) -> Result<[u8; 32]> {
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

pub(crate) fn sha256_ref(value: &arkret_wire::Hash) -> Result<()> {
    if !value.as_str().starts_with("sha256:") {
        return protocol("content commitment must use SHA-256");
    }
    Ok(())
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
        if let arkret_wire::EndpointId::AgentRuntime {
            verification_method,
        } = &self.endpoint
            && verification_method.as_str().is_empty()
        {
            return protocol("Agent content endpoint requires its native method");
        }
        Ok(())
    }
}

impl CurrentListTitle {
    pub fn validate_batch(rows: &[Self], request: &HistoryRequest) -> Result<()> {
        let requested = request
            .current_list_space_ids
            .as_deref()
            .unwrap_or_default();
        let mut seen = BTreeSet::new();
        if rows.is_empty() || rows.len() > requested.len() {
            return protocol("unexpected current List title batch size");
        }
        for row in rows {
            sha256_ref(&row.metadata_digest)?;
            arkret_wire::validate_single_line_display_text(&row.title, 256)?;
            if !requested.contains(&row.space_id)
                || !seen.insert(&row.space_id)
                || row.space_id == row.board_space_id
            {
                return protocol("invalid current List title selection");
            }
        }
        Ok(())
    }
}

impl HistoryRequest {
    pub fn validate(&self) -> Result<()> {
        if let Some(ids) = &self.current_list_space_ids
            && (ids.is_empty()
                || ids.len() > 64
                || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
                || !matches!(
                    self.history_cut.stream_ref,
                    arkret_wire::StreamRef::Realm { .. }
                ))
        {
            return protocol("invalid current List title request");
        }
        self.recipient.validate()?;
        bytes32(&self.recipient_hpke_key_base64url)?;
        Ok(())
    }

    /// Validate the signed request window for new issuance or delivery.
    /// Native signer/leaf binding and current read permission are checked separately.
    pub fn validate_at(
        &self,
        created_at: arkret_canonical::Timestamp,
        evaluated_at: arkret_canonical::Timestamp,
    ) -> Result<()> {
        self.validate()?;
        let ttl = self.expires_at - created_at;
        if ttl <= jiff::SignedDuration::ZERO
            || ttl > jiff::SignedDuration::from_secs(900)
            || evaluated_at < created_at
            || evaluated_at >= self.expires_at
        {
            return protocol("history request is outside its bounded validity window");
        }
        Ok(())
    }
}

impl HistoryKeySelector {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::ContentKey { content_path, .. } => {
                if !content_path.starts_with('/') || content_path.chars().count() > 1024 {
                    return protocol("history content selector requires a bounded JSON pointer");
                }
                let mut chars = content_path.chars();
                while let Some(c) = chars.next() {
                    if c == '~' && !matches!(chars.next(), Some('0' | '1')) {
                        return protocol(
                            "history content selector has an invalid JSON pointer escape",
                        );
                    }
                }
                Ok(())
            }
            Self::EpochRoot {
                root_context,
                root_ref,
                ..
            } => {
                root_context.validate()?;
                sha256_ref(root_ref)
            }
        }
    }
}

impl HistoryGrant {
    /// Match the exact independently accepted request, without asserting native authority.
    /// Current read/disclosure, selection and request freshness remain caller obligations.
    pub fn validate_for_request(
        &self,
        request_event_ref: &arkret_wire::EventId,
        request: &HistoryRequest,
    ) -> Result<()> {
        self.validate()?;
        request.validate()?;
        if self.sealed_list_titles_base64url.is_some() != request.current_list_space_ids.is_some()
            || self.recipient_key_event_ref != *request_event_ref
            || self.recipient != request.recipient
            || self.recipient_hpke_key_base64url != request.recipient_hpke_key_base64url
            || self.history_cut != request.history_cut
            || self.expires_at != request.expires_at
        {
            return protocol("history grant differs from its exact accepted request");
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.recipient.validate()?;
        bytes32(&self.recipient_hpke_key_base64url)?;
        if let Some(sealed) = &self.sealed_list_titles_base64url {
            if !self.entries.is_empty()
                || !(67..=87382).contains(&sealed.len())
                || !matches!(
                    self.history_cut.stream_ref,
                    arkret_wire::StreamRef::Realm { .. }
                )
            {
                return protocol("invalid current List title grant");
            }
            let bytes = base64url_decode(sealed).map_err(|e| WireError::Protocol(e.to_string()))?;
            if !(50..=65536).contains(&bytes.len()) || base64url_encode(&bytes) != *sealed {
                return protocol("invalid current List title ciphertext");
            }
            return Ok(());
        }
        if self.entries.is_empty() || self.entries.len() > 256 {
            return protocol("history grant requires one to 256 entries");
        }
        let mut entries = BTreeSet::new();
        for entry in &self.entries {
            entry.selector.validate()?;
            if !matches!(entry.sealed_key_base64url.len(), 86 | 107) {
                return protocol("history grant has an invalid packed HPKE width");
            }
            let encoded = base64url_decode(&entry.sealed_key_base64url)
                .map_err(|error| WireError::Protocol(error.to_string()))?;
            if !matches!(encoded.len(), 64 | 80)
                || base64url_encode(&encoded) != entry.sealed_key_base64url
                || matches!(entry.selector, HistoryKeySelector::EpochRoot { .. })
                    && encoded.len() != 80
                || !entries.insert(arkret_canonical::canonical_json_bytes(entry)?)
            {
                return protocol(
                    "history grant contains a duplicate, noncanonical or wrong-width secret entry",
                );
            }
        }
        Ok(())
    }
}

/// Local storage material after independently resolving the epoch root.
/// The signed compact context cannot supply its own authority root.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

fn unique<T: Ord>(values: &[T]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() == values.len()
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
        scope: &arkret_wire::ScopeRef,
    ) -> Result<()> {
        self.validate_for_producer_with_scope_kind(producer, scope, Some(false))
    }

    pub fn validate_for_producer_with_scope_kind(
        &self,
        producer: &ContentEndpoint,
        scope: &arkret_wire::ScopeRef,
        is_sidecar: Option<bool>,
    ) -> Result<()> {
        self.validate()?;
        scope.validate_chat()?;
        let agent = matches!(
            producer.endpoint,
            arkret_wire::EndpointId::AgentRuntime { .. }
        );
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

impl ContentRecoveryBinding {
    pub fn validate(&self) -> Result<()> {
        self.replacement.validate()?;
        sha256_ref(&self.inventory_digest)?;
        if self.authorization_event_ref != self.replacement.authorization_event_ref {
            return protocol("recovery binding differs from replacement authorization");
        }
        Ok(())
    }
}

impl ContentHistoryBackupAccess {
    pub fn validate(&self) -> Result<()> {
        if self.root_refs.is_empty() || self.root_refs.len() > 256 || !unique(&self.root_refs) {
            return protocol("history access roots must be nonempty, bounded and unique");
        }
        for root in &self.root_refs {
            sha256_ref(root)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HistoryRecoveryProgress {
    Endpoint(ContentRecoveryCheckpoint),
}

impl HistoryRecoveryProgress {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Endpoint(checkpoint) => checkpoint.validate(),
        }
    }
}

impl ContentRecoveryCheckpoint {
    pub fn validate(&self) -> Result<()> {
        self.replacement.validate()?;
        match (&self.state, self.cleanup_blob_ref.as_ref()) {
            (ContentRecoveryState::Pending, None) | (ContentRecoveryState::Ready, Some(_)) => {
                Ok(())
            }
            _ => protocol("recovery checkpoint state and cleanup_blob_ref disagree"),
        }
    }
}

impl ContentRecoveryInventoryEntry {
    /// Validate one original frozen entry without inventing a full inventory
    /// or its private PCR cut. Native completeness remains a separate gate.
    pub fn validate_for_replacement(&self, replacement: &ContentEndpoint) -> Result<()> {
        replacement.validate()?;
        self.effective_scope.validate_chat()
    }
}

impl ContentRecoveryInventory {
    pub fn validate(&self) -> Result<()> {
        self.replacement.validate()?;
        if self.actor_id != self.replacement.actor_id
            || self.authorization_event_ref != self.replacement.authorization_event_ref
        {
            return protocol("recovery inventory subject and replacement differ");
        }
        let mut previous: Option<Vec<u8>> = None;
        for entry in &self.entries {
            #[derive(Serialize)]
            struct Key<'a> {
                effective_scope: &'a arkret_wire::ScopeRef,
                #[serde(rename = "genesis_event_id")]
                genesis_event_ref: &'a arkret_wire::EventId,
            }
            let key = arkret_canonical::canonical_json_bytes(&Key {
                effective_scope: &entry.effective_scope,
                genesis_event_ref: &entry.genesis_event_ref,
            })?;
            if previous.as_ref().is_some_and(|value| value >= &key) {
                return protocol("recovery inventory is not unique canonical scope order");
            }
            previous = Some(key);
            entry.validate_for_replacement(&self.replacement)?;
        }
        Ok(())
    }
}

impl ContentRecoveryPreparation {
    /// Validate the closed progress shape, not native authority or history readiness.
    pub fn validate(&self) -> Result<()> {
        self.replacement.validate()?;
        if !matches!(
            self.replacement.actor_id,
            arkret_wire::ActorId::Account { .. }
        ) {
            return protocol("recovery preparation requires an Account replacement");
        }
        match self.state {
            ContentRecoveryPreparationState::Pending if self.inventory_blob_ref.is_none() => Ok(()),
            ContentRecoveryPreparationState::Prepared if self.inventory_blob_ref.is_some() => {
                Ok(())
            }
            _ => protocol("recovery preparation state and inventory reference disagree"),
        }
    }

    pub fn validate_for_authorization(&self, authorization: &arkret_wire::EventId) -> Result<()> {
        self.validate()?;
        if &self.replacement.authorization_event_ref != authorization {
            return protocol("recovery preparation differs from the requested authorization");
        }
        Ok(())
    }

    /// Bind progress to independently qualified native source coordinates.
    /// This does not prove complete census, current holder, Blob contents or decryption.
    pub fn validate_for_episode(
        &self,
        authorization: &arkret_wire::EventId,
        replacement: &ContentEndpoint,
        pcr_cut: &arkret_wire::CommittedEventRef,
        previous: Option<&Self>,
    ) -> Result<()> {
        self.validate_for_authorization(authorization)?;
        if &self.replacement != replacement || &self.pcr_cut != pcr_cut {
            return protocol("recovery preparation differs from the original episode");
        }
        if let Some(previous) = previous {
            previous.validate_for_episode(authorization, replacement, pcr_cut, None)?;
            if previous.state == ContentRecoveryPreparationState::Prepared
                && (self.state != ContentRecoveryPreparationState::Prepared
                    || self.inventory_blob_ref != previous.inventory_blob_ref)
            {
                return protocol("prepared recovery inventory cannot roll back or rebind");
            }
        }
        Ok(())
    }
}

impl ContentCleanupInventory {
    /// Compare every result to an independently frozen inventory, including empty census.
    /// Native completeness, retirement signatures, first qualification and
    /// current delivery authority remain independent caller obligations.
    pub fn validate_for_inventory(
        &self,
        inventory: &ContentRecoveryInventory,
        inventory_digest: &arkret_wire::Hash,
    ) -> Result<()> {
        inventory.validate()?;
        sha256_ref(inventory_digest)?;
        if &self.inventory_digest != inventory_digest
            || self.scope_cleanups.len() != inventory.entries.len()
        {
            return protocol("cleanup differs from its frozen inventory");
        }
        for (cleanup, entry) in self.scope_cleanups.iter().zip(&inventory.entries) {
            match cleanup {
                ContentScopeCleanup::Rekeyed {
                    effective_scope: scope,
                    genesis_event_ref,
                    winning_commit,
                    remaining_old_leaf_count,
                    root_refs,
                    backup_refs,
                    ..
                } => {
                    if scope != &entry.effective_scope
                        || genesis_event_ref != &entry.genesis_event_ref
                    {
                        return protocol("missing, reordered or unfinished scope cleanup");
                    }
                    if *remaining_old_leaf_count != 0
                        || !(1..=256).contains(&root_refs.len())
                        || backup_refs.len() > 256
                        || !unique(root_refs)
                        || !unique(backup_refs)
                        || winning_commit.stream_ref
                            != arkret_wire::StreamRef::from_scope(scope, None)?
                    {
                        return protocol(
                            "rekeyed cleanup lacks its exact scope or sufficient unique references",
                        );
                    }
                    for root in root_refs {
                        sha256_ref(root)?;
                    }
                }
                ContentScopeCleanup::Retired(retired) => {
                    retired.retirement_proof.validate_binding(
                        &inventory.replacement,
                        entry,
                        inventory_digest,
                    )?;
                }
            }
        }
        Ok(())
    }
}

impl ContentScopeRetirementProof {
    /// Local shape and byte binding only; this does not qualify a governor,
    /// grant migration rights or verify a native terminal/fence transaction.
    pub fn validate_binding(
        &self,
        replacement_endpoint: &ContentEndpoint,
        entry: &ContentRecoveryInventoryEntry,
        expected_digest: &arkret_wire::Hash,
    ) -> Result<()> {
        self.validate_shape()?;
        match self {
            Self::Removed {
                remaining_old_leaf_count,
                ..
            } if *remaining_old_leaf_count != 0 => {
                return protocol("removed proof retains a displaced endpoint");
            }
            Self::Terminated {
                terminal_source_digest,
                ..
            } => sha256_ref(terminal_source_digest)?,
            _ => {}
        }
        let (Self::Removed {
            replacement,
            inventory_digest,
            inventory_entry_digest,
            request_digest,
            effective_scope,
            genesis_event_ref,
            scope_cut,
            nonce_base64url,
            ..
        }
        | Self::Terminated {
            replacement,
            inventory_digest,
            inventory_entry_digest,
            request_digest,
            effective_scope,
            genesis_event_ref,
            scope_cut,
            nonce_base64url,
            ..
        }) = self;
        sha256_ref(inventory_entry_digest)?;
        sha256_ref(request_digest)?;
        bytes32(nonce_base64url)?;
        if replacement != replacement_endpoint
            || inventory_digest != expected_digest
            || inventory_entry_digest.as_str() != arkret_canonical::canonical_sha256(entry)?
            || effective_scope != &entry.effective_scope
            || genesis_event_ref != &entry.genesis_event_ref
            || scope_cut.stream_ref != arkret_wire::StreamRef::from_scope(effective_scope, None)?
        {
            return protocol("retirement proof differs from the frozen subject or scope inventory");
        }
        Ok(())
    }
}
