//! User-anchored endpoint credentials and content-addressed evidence.
//!
//! Shape and linkage checks cannot establish current authority. Signatures,
//! pinning, replay fences and liveness are verified at the admission boundary.
use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    AccountId, AgentKeyId, Base64UrlString, DeviceId, Did, DidBindingEvidenceReceipt,
    DidBindingMethodProofKind, DidCoreId, DidUrl, Hash, Result, WireError,
};

/// A policy carries at most one entry per recovery method kind.
pub const RECOVERY_POLICY_MAX_METHODS: usize = 4;
/// Maximum recovery signing keys inside one `recovery_unlock` entry.
pub const RECOVERY_UNLOCK_MAX_KEYS: usize = 4;
/// Maximum trusted recovery services inside one `trusted_recovery_service` entry.
pub const TRUSTED_RECOVERY_SERVICE_MAX_ENTRIES: usize = 32;

/// Signature algorithms a recovery policy or recovery proof may name.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecoverySignatureAlgorithm {
    #[serde(rename = "Ed25519")]
    Ed25519,
}

/// The only key-agreement algorithm a backup-only HPKE recipient may name.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecoveryKeyAgreementAlgorithm {
    #[serde(rename = "X25519")]
    X25519,
}

/// The only `use` value a recovery key-agreement entry may carry.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryKeyAgreementUse {
    BackupHpke,
}

/// HPKE suites a backup-only recovery recipient may accept.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecoveryBackupHpkeSuite {
    #[serde(rename = "ak.hpke_x25519_aead_chacha20poly1305.v1")]
    X25519AeadChacha20Poly1305V1,
    #[serde(rename = "ak.hpke_x25519_aead_aes256gcm.v1")]
    X25519AeadAes256GcmV1,
}

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/recovery_key_agreement_entry.

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/recovery_key_entry.

// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/recovery_method (fourth branch) items.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedRecoveryServiceEntry {
    pub service_id: DidCoreId,
    pub audience: String,
    pub authorization_verification_method: DidUrl,
}

/// The accepted recovery factors. Entries are independent OR alternatives and
/// each kind occurs at most once. An empty `methods` array is explicit policy
/// revocation; `DidRoot` is an opt-in to validated DID history authority and is
/// never an accepted device key.
// Field declaration order is byte-for-byte the properties order of
// recovery-policy.schema.json#/$defs/recovery_method.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryMethod {
    DidRoot,
    RecoveryUnlock {
        keys: Vec<RecoveryKeyEntry>,
    },
    DeviceQuorum {
        min_device_count: u32,
        member_ids: Vec<DeviceId>,
    },
    TrustedRecoveryService {
        services: Vec<TrustedRecoveryServiceEntry>,
    },
}

impl RecoveryMethod {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::DidRoot => "did_root",
            Self::RecoveryUnlock { .. } => "recovery_unlock",
            Self::DeviceQuorum { .. } => "device_quorum",
            Self::TrustedRecoveryService { .. } => "trusted_recovery_service",
        }
    }

    pub fn validate_shape(&self) -> Result<()> {
        match self {
            Self::DidRoot => Ok(()),
            Self::RecoveryUnlock { keys } => {
                if keys.is_empty() || keys.len() > RECOVERY_UNLOCK_MAX_KEYS {
                    return Err(WireError::Protocol(
                        "recovery_unlock carries 1..=4 recovery keys".to_owned(),
                    ));
                }
                let mut ids = BTreeSet::new();
                for key in keys {
                    let agreement = &key.backup_hpke;
                    let signing =
                        arkret_canonical::decode_ed25519_multibase(&key.public_key_multibase)
                            .map_err(|_| invalid("invalid recovery signing key"))?;
                    let encryption = arkret_canonical::decode_multibase_base58btc(
                        &agreement.public_key_multibase,
                    )
                    .map_err(|_| invalid("invalid recovery agreement key"))?;
                    if !ids.insert(key.verification_method.as_str())
                        || !ids.insert(agreement.key_agreement_ref.as_str())
                        || key.not_before >= key.expires_at
                        || agreement.not_before >= agreement.expires_at
                        || encryption.len() != 34
                        || !encryption.starts_with(&[0xec, 0x01])
                        || encryption[2..] == signing
                        || agreement.hpke_suites.is_empty()
                        || agreement
                            .hpke_suites
                            .iter()
                            .collect::<std::collections::HashSet<_>>()
                            .len()
                            != agreement.hpke_suites.len()
                    {
                        return Err(invalid("invalid or duplicate recovery key binding"));
                    }
                }
                Ok(())
            }
            Self::DeviceQuorum {
                min_device_count,
                member_ids,
            } => {
                if *min_device_count < 2 || member_ids.len() < 2 {
                    return Err(WireError::Protocol(
                        "device_quorum requires min_device_count>=2 over at least two member devices".to_owned(),
                    ));
                }
                if member_ids.iter().collect::<BTreeSet<_>>().len() != member_ids.len() {
                    return Err(invalid("duplicate recovery quorum member"));
                }
                if *min_device_count as usize > member_ids.len() {
                    return Err(WireError::Protocol(
                        "device_quorum min_device_count must not exceed its member count"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            Self::TrustedRecoveryService { services } => {
                let mut methods = BTreeSet::new();
                for service in services {
                    if service.audience.is_empty()
                        || !methods.insert(service.authorization_verification_method.as_str())
                        || recovery_service_id(&service.authorization_verification_method)?
                            != service.service_id
                    {
                        return Err(invalid(
                            "duplicate recovery method or mismatched recovery service",
                        ));
                    }
                }
                if services.is_empty() || services.len() > TRUSTED_RECOVERY_SERVICE_MAX_ENTRIES {
                    return Err(WireError::Protocol(
                        "trusted_recovery_service carries 1..=32 services".to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ResolutionMethodEvidenceBoundary {
    pub from_method_history_head: String,
    pub from_version_id: String,
    pub to_method_history_head: String,
    pub to_version_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "evidence_kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
/// `evidence_kind` is the only adapter selector on the wire.
///
/// Review 2026-09-02-1951 A8 deleted `adapter_version` from all three carriers:
/// `did-method-adapter-registry.json` fixes exactly one adapter version per
/// evidence kind, so echoing it let a producer state a pair the registry does
/// not contain. Read it through [`Self::adapter_version`] instead.
pub enum ResolutionMethodHistoryEvidence {
    WebvhLog {
        boundary: ResolutionMethodEvidenceBoundary,
        evidence: DidBindingEvidenceReceipt,
        #[serde(with = "crate::webvh_parameters::log_entries")]
        log_entries: Vec<serde_json::Value>,
        #[serde(with = "crate::webvh_parameters::witness_records")]
        witness_records: Vec<serde_json::Value>,
    },
    DidWebDocument {
        boundary: ResolutionMethodEvidenceBoundary,
        evidence: DidBindingEvidenceReceipt,
    },
    DidKeyExpansion {
        boundary: ResolutionMethodEvidenceBoundary,
        evidence: DidBindingEvidenceReceipt,
    },
}

impl ResolutionMethodHistoryEvidence {
    #[must_use]
    pub const fn evidence_kind(&self) -> crate::DidMethodEvidenceKind {
        match self {
            Self::WebvhLog { .. } => crate::DidMethodEvidenceKind::WebvhLog,
            Self::DidWebDocument { .. } => crate::DidMethodEvidenceKind::DidWebDocument,
            Self::DidKeyExpansion { .. } => crate::DidMethodEvidenceKind::DidKeyExpansion,
        }
    }

    /// The registered adapter version for this evidence kind.
    ///
    /// Signing transcripts that bind `adapter_version` recompute it here; it is
    /// never read back from the carrier.
    #[must_use]
    pub const fn adapter_version(&self) -> &'static str {
        self.evidence_kind().adapter_version()
    }

    #[must_use]
    pub fn boundary(&self) -> &ResolutionMethodEvidenceBoundary {
        match self {
            Self::WebvhLog { boundary, .. }
            | Self::DidWebDocument { boundary, .. }
            | Self::DidKeyExpansion { boundary, .. } => boundary,
        }
    }

    #[must_use]
    pub fn evidence(&self) -> &DidBindingEvidenceReceipt {
        match self {
            Self::WebvhLog { evidence, .. }
            | Self::DidWebDocument { evidence, .. }
            | Self::DidKeyExpansion { evidence, .. } => evidence,
        }
    }

    pub fn validate_shape(&self) -> Result<()> {
        let (expected_method, proof_count, log_entries_empty) = match self {
            Self::WebvhLog {
                evidence,
                log_entries,
                witness_records,
                ..
            } => (
                "webvh",
                evidence.method_proofs.len(),
                log_entries.is_empty()
                    || log_entries.len() > 4_096
                    || witness_records.len() > 4_096,
            ),
            Self::DidWebDocument { evidence, .. } => ("web", evidence.method_proofs.len(), false),
            Self::DidKeyExpansion { evidence, .. } => ("key", evidence.method_proofs.len(), false),
        };
        if self.evidence().method != expected_method
            || (expected_method == "webvh" && proof_count != 1)
            || (expected_method != "webvh" && proof_count != 0)
            || self.evidence().method_proofs.iter().any(|proof| {
                proof.kind != DidBindingMethodProofKind::WebvhLog
                    || proof.history_head.is_empty()
                    || proof
                        .witnesses
                        .windows(2)
                        .any(|pair| pair[0].witness_did.as_str() >= pair[1].witness_did.as_str())
            })
            || log_entries_empty
            || self.boundary().from_method_history_head.is_empty()
            || self.boundary().from_version_id.is_empty()
            || self.boundary().to_method_history_head.is_empty()
            || self.boundary().to_version_id.is_empty()
        {
            return Err(WireError::Protocol(
                "invalid method-history evidence shape".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct EndpointAuthBundleId(String);

impl EndpointAuthBundleId {
    pub const ID_KIND: &'static str = "endpoint_bundle";
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !value
            .strip_prefix("ak:endpoint_bundle:sha256:")
            .is_some_and(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
        {
            return Err(invalid("invalid endpoint_auth_bundle_id"));
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for EndpointAuthBundleId {
    type Error = WireError;
    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl std::str::FromStr for EndpointAuthBundleId {
    type Err = WireError;
    fn from_str(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl std::fmt::Display for EndpointAuthBundleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum EndpointSubject {
    HumanDevice {
        device_id: DeviceId,
        signing_key: Base64UrlString,
        hpke_key: Base64UrlString,
        algorithms: Vec<String>,
    },
    OwnedAgentRuntime {
        agent_id: DidCoreId,
        #[cfg_attr(feature="openapi",salvo(schema(value_type=String)))]
        key_id: AgentKeyId,
        verification_method: DidUrl,
        signing_key: Base64UrlString,
        agent_key_scope_digest: Hash,
    },
    EphemeralSession {
        session_endpoint_digest: Hash,
        signing_key: Base64UrlString,
        allowed_scopes: Vec<String>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum EndpointCustodyMode {
    SelfCustodial,
    EnterpriseCustodial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum EndpointAuthorityMethod {
    DidRoot,
    RecoveryUnlock,
    DeviceQuorum,
    TrustedRecoveryService,
}

include!("generated/endpoint_auth_contracts.rs");

fn invalid(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}

fn fixed_bytes(input: &Base64UrlString, length: usize) -> bool {
    crate::base64url::base64url_decode(input.as_str()).is_ok_and(|bytes| bytes.len() == length)
}

fn valid_names(names: &[String]) -> bool {
    !names.is_empty()
        && names.windows(2).all(|w| w[0] < w[1])
        && names
            .iter()
            .all(|s| !s.is_empty() && s.chars().count() <= 512)
}

impl EndpointSubject {
    pub fn signing_key(&self) -> &Base64UrlString {
        match self {
            Self::HumanDevice { signing_key, .. }
            | Self::OwnedAgentRuntime { signing_key, .. }
            | Self::EphemeralSession { signing_key, .. } => signing_key,
        }
    }

    pub fn validate_shape(&self) -> Result<()> {
        if !fixed_bytes(self.signing_key(), 32) {
            return Err(invalid("invalid endpoint signing key"));
        }
        match self {
            Self::HumanDevice {
                hpke_key,
                algorithms,
                ..
            } if !fixed_bytes(hpke_key, 32) || !valid_names(algorithms) => {
                Err(invalid("invalid device HPKE key or algorithms"))
            }
            Self::OwnedAgentRuntime {
                agent_key_scope_digest,
                ..
            } if !agent_key_scope_digest.as_str().starts_with("sha256:") => {
                Err(invalid("invalid Agent scope digest"))
            }
            Self::EphemeralSession {
                session_endpoint_digest,
                allowed_scopes,
                ..
            } if !session_endpoint_digest.as_str().starts_with("sha256:")
                || !valid_names(allowed_scopes) =>
            {
                Err(invalid("invalid ephemeral session endpoints"))
            }
            _ => Ok(()),
        }
    }
}

impl EndpointCapabilityCert {
    pub fn validate_shape(&self) -> Result<()> {
        self.endpoint_subject.validate_shape()?;
        let max_days = if matches!(
            self.endpoint_subject,
            EndpointSubject::EphemeralSession { .. }
        ) {
            1
        } else {
            90
        };
        if !(1..=2).contains(&self.delegation_depth)
            || !(1..=9_007_199_254_740_991).contains(&self.device_generation)
            || self.not_before >= self.expires_at
            || self.expires_at - self.not_before > jiff::SignedDuration::from_hours((max_days) * 24)
            || !fixed_bytes(&self.candidate_pop_signature, 64)
            || !fixed_bytes(&self.issuer_signature, 64)
        {
            return Err(invalid("invalid endpoint capability certificate"));
        }
        Ok(())
    }
}

impl EndpointAuthorityProof {
    pub fn validate_shape(&self) -> Result<()> {
        if (self.method == EndpointAuthorityMethod::TrustedRecoveryService)
            != self.recovery_service_audience.is_some()
            || self
                .recovery_service_audience
                .as_ref()
                .is_some_and(String::is_empty)
            || self.signer_kids.is_empty()
            || self.signer_kids.len() != self.signatures.len()
            || self
                .signer_kids
                .windows(2)
                .any(|w| w[0].as_str() >= w[1].as_str())
            || self.signatures.iter().any(|sig| !fixed_bytes(sig, 64))
            || self
                .signatures
                .iter()
                .map(|sig| sig.as_str())
                .collect::<BTreeSet<_>>()
                .len()
                != self.signatures.len()
            || (if self.method == EndpointAuthorityMethod::DeviceQuorum {
                self.device_witnesses.len() != self.signatures.len()
            } else {
                !self.device_witnesses.is_empty()
            })
        {
            return Err(invalid("invalid endpoint authorization signer roster"));
        }
        Ok(())
    }
}

impl EndpointRecoveryPolicyCore {
    pub fn validate_shape(&self) -> Result<()> {
        let enterprise = self
            .methods
            .iter()
            .any(|m| matches!(m, RecoveryMethod::TrustedRecoveryService { .. }));
        if self.methods.len() > RECOVERY_POLICY_MAX_METHODS
            || self
                .methods
                .iter()
                .map(RecoveryMethod::kind_str)
                .collect::<BTreeSet<_>>()
                .len()
                != self.methods.len()
            || self.cooldown_ms >= 900_000
            || self.expires_at.is_some_and(|end| end <= self.not_before)
            || !self.policy_digest.as_str().starts_with("sha256:")
            || !(1..=9_007_199_254_740_991).contains(&self.policy_revision)
            || enterprise != (self.custody_mode == EndpointCustodyMode::EnterpriseCustodial)
        {
            return Err(invalid("invalid endpoint recovery policy core"));
        }
        for method in &self.methods {
            method.validate_shape()?;
        }
        Ok(())
    }
}

/// Checks exact ordered dictionary closure against uncached references.
/// The caller selects the authenticated cache at the same authority cut.
pub fn validate_endpoint_auth_dictionary<'a>(
    rows: &[EndpointAuthBundleEntry],
    required: impl IntoIterator<Item = &'a EndpointAuthBundleId>,
) -> Result<()> {
    let expected = required.into_iter().collect::<BTreeSet<_>>();
    if rows
        .iter()
        .map(|entry| &entry.endpoint_auth_bundle_id)
        .ne(expected)
    {
        return Err(invalid(
            "endpoint bundle dictionary differs from required uncached IDs",
        ));
    }
    for row in rows {
        row.validate_content_address()?;
    }
    Ok(())
}

pub fn deserialize_endpoint_auth_bundles<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<EndpointAuthBundleEntry>, D::Error> {
    let rows = Vec::<EndpointAuthBundleEntry>::deserialize(d)?;
    if rows.is_empty()
        || rows
            .windows(2)
            .any(|w| w[0].endpoint_auth_bundle_id >= w[1].endpoint_auth_bundle_id)
    {
        return Err(serde::de::Error::custom(
            "endpoint_auth_bundles must be nonempty and strictly ordered",
        ));
    }
    for row in &rows {
        row.validate_content_address()
            .map_err(serde::de::Error::custom)?;
    }
    Ok(rows)
}

impl EndpointAuthBundleEntry {
    pub fn validate_content_address(&self) -> Result<()> {
        if self.endpoint_auth_bundle_id != self.bundle.content_id()? {
            return Err(invalid("endpoint bundle digest mismatch"));
        }
        self.bundle.validate_shape()
    }
}

fn canonical_digest<T: Serialize>(value: &T) -> Result<Hash> {
    Ok(Hash::new(crate::canonical::canonical_sha256(value)?)?)
}

impl AccountGenerationCert {
    /// Validate a bounded chain rooted in the exact generation anchor.
    /// A leaf key or an issuer is never inferred from a directory response.
    pub fn validate_path(&self, path: &[EndpointCapabilityCert]) -> Result<()> {
        if path.len() > 2 {
            return Err(invalid("invalid endpoint delegation depth"));
        }
        let mut seen = BTreeSet::from([self.anchor_device_id.as_str()]);
        let mut issuer = Some(&self.anchor_device_id);
        let mut start = self.issued_at;
        let mut end = None;
        for (i, cert) in path.iter().enumerate() {
            cert.validate_shape()?;
            if issuer != Some(&cert.issuer_device_id)
                || cert.account_id != self.account_id
                || cert.delegation_depth != i as u64 + 1
                || cert.device_generation != self.device_generation
                || cert.not_before < start
                || end.is_some_and(|until| cert.expires_at > until)
            {
                return Err(invalid("endpoint delegation path is discontinuous"));
            }
            start = cert.not_before;
            end = Some(cert.expires_at);
            issuer = match &cert.endpoint_subject {
                EndpointSubject::HumanDevice { device_id, .. } => {
                    if !seen.insert(device_id.as_str()) {
                        return Err(invalid("endpoint authorization cycle"));
                    }
                    Some(device_id)
                }
                _ => None,
            };
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AuthenticatedServiceResolution {
    pub service_id: DidCoreId,
    pub service_kind: String,
    pub method_history_evidence: ResolutionMethodHistoryEvidence,
    pub normalized_did_document: crate::NormalizedDidDocument,
}

impl ServiceResolutionProjection {
    /// Closed shape check for a projection that arrives over the wire.
    ///
    /// It proves the projection is internally consistent - the DID projects
    /// onto `service_id`, the adapter coordinate is a registered method-state
    /// position, and `base_url` is the canonical HTTPS entry - without
    /// resolving anything. Whether the *content* is current is the issuing
    /// Station's responsibility.
    pub fn validate(&self) -> Result<()> {
        let projection_error = |message: &str| WireError::ProtocolCode {
            code: crate::ErrorCode::SchemaViolation,
            message: message.to_owned(),
        };
        if !crate::ServiceKind::ALL
            .iter()
            .any(|kind| kind.as_str() == self.service_kind)
        {
            return Err(projection_error(
                "service route projection carries an unregistered service_kind",
            ));
        }
        if crate::project_did_to_core_id(&self.did)? != self.service_id {
            return Err(projection_error(
                "service route projection DID does not project onto its service_id",
            ));
        }
        if self.method_history_head.is_empty()
            || self.method_history_head.chars().count() > 512
            || self.version_id.is_empty()
            || self.version_id.chars().count() > 512
            || self.version_id.starts_with("ak:")
        {
            return Err(projection_error(
                "service route projection method state coordinates are out of bounds",
            ));
        }
        let Some((adapter, digest)) = self.resolution_event_ref.split_once(':') else {
            return Err(projection_error(
                "service route projection resolution_event_ref is not an adapter coordinate",
            ));
        };
        if !matches!(
            adapter,
            "did-webvh-entry-sha256" | "did-web-document-sha256" | "did-key-did-sha256"
        ) || digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(projection_error(
                "service route projection resolution_event_ref is not a registered adapter coordinate",
            ));
        }
        let canonical = crate::CanonicalServiceUrl::new(&self.base_url)?;
        canonical.require_https()?;
        if !self.base_url.ends_with('/') {
            return Err(projection_error(
                "service route projection base_url must carry exactly one trailing slash",
            ));
        }
        Ok(())
    }
}
impl AuthenticatedServiceResolution {
    pub fn validate_shape(&self, expected_service_id: &DidCoreId, _now: Timestamp) -> Result<()> {
        self.method_history_evidence.validate_shape()?;
        self.normalized_did_document.validate()?;
        if !crate::ServiceKind::ALL
            .iter()
            .any(|kind| kind.as_str() == self.service_kind)
            || arkret_canonical::canonical_json_bytes(self)?.len() > 1024 * 1024
            || &self.service_id != expected_service_id
            || crate::project_did_to_core_id(&self.normalized_did_document.id)? != self.service_id
            || self.method_history_evidence.evidence().document_digest
                != crate::did_document::normalized_did_document_digest(
                    &self.normalized_did_document,
                )?
        {
            return Err(WireError::Protocol(
                "invalid authenticated service resolution binding".to_owned(),
            ));
        }
        Ok(())
    }
    /// Derive the route only after method-native verification by the caller.
    pub fn projection(&self) -> Result<ServiceResolutionProjection> {
        self.validate_shape(&self.service_id, Timestamp::now())?;
        let did = &self.normalized_did_document.id;
        let normalized = crate::normalized_did_document(&self.normalized_did_document)?;
        let entries = normalized["services"].as_array().ok_or_else(|| {
            WireError::Protocol("service DID document omits service endpoints".to_owned())
        })?;
        let matches: Vec<_> = entries
            .iter()
            .filter(|entry| {
                entry["protocol_names"]
                    .as_array()
                    .is_some_and(|types| types.len() == 1 && types[0] == "ArkretService")
                    && entry["extensions"].as_array().is_some_and(|extensions| {
                        extensions.iter().any(|row| {
                            row["name"] == "service_kind" && row["value"] == self.service_kind
                        })
                    })
            })
            .collect();
        if matches.len() != 1 {
            return Err(WireError::Protocol(
                "service DID endpoint is missing or ambiguous".to_owned(),
            ));
        }
        let endpoint = matches[0];
        let id = endpoint
            .get("uri")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !id.starts_with(&format!("{did}#")) || id.ends_with('#') {
            return Err(WireError::Protocol(
                "service endpoint id is not bound to its DID".to_owned(),
            ));
        }
        let base_url = endpoint
            .get("endpoint")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| WireError::Protocol("service endpoint must be a URL".to_owned()))?;
        let canonical = crate::CanonicalServiceUrl::new(base_url)?;
        canonical.require_https()?;
        if canonical.as_str() != base_url {
            return Err(WireError::Protocol(
                "service endpoint is not canonical".to_owned(),
            ));
        }
        let boundary = self.method_history_evidence.boundary();
        Ok(ServiceResolutionProjection {
            service_id: self.service_id.clone(),
            service_kind: self.service_kind.clone(),
            did: did.clone(),
            method_history_head: boundary.to_method_history_head.clone(),
            version_id: boundary.to_version_id.clone(),
            resolution_event_ref: format!(
                "{}:{}",
                match did.method() {
                    "webvh" => "did-webvh-entry-sha256",
                    "web" => "did-web-document-sha256",
                    _ => "did-key-did-sha256",
                },
                boundary
                    .to_method_history_head
                    .strip_prefix("sha256:")
                    .unwrap_or(&boundary.to_method_history_head)
            ),
            base_url: base_url.to_owned(),
        })
    }
}

include!("generated/identity_resolution_contracts.rs");

fn recovery_service_id(method: &DidUrl) -> Result<DidCoreId> {
    let (did, fragment) = method
        .as_str()
        .split_once('#')
        .ok_or_else(|| invalid("missing recovery service key fragment"))?;
    if fragment.is_empty() {
        return Err(invalid("empty recovery service key fragment"));
    }
    Ok(crate::project_did_to_core_id(&Did::new(did)?)?)
}

fn deserialize_service_histories<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Vec<AuthenticatedServiceResolution>, D::Error> {
    let rows = Vec::<AuthenticatedServiceResolution>::deserialize(de)?;
    if rows.is_empty() {
        return Err(serde::de::Error::custom("empty recovery service histories"));
    }
    Ok(rows)
}

impl EndpointAuthBundle {
    pub fn content_id(&self) -> Result<EndpointAuthBundleId> {
        EndpointAuthBundleId::new(format!(
            "ak:endpoint_bundle:{}",
            crate::canonical::canonical_sha256(self)?
        ))
    }

    pub fn validate_shape(&self) -> Result<()> {
        if !matches!(
            self.did_webvh_control_proof,
            ResolutionMethodHistoryEvidence::WebvhLog { .. }
        ) {
            return Err(invalid("endpoint authority requires did:webvh history"));
        }
        self.did_webvh_control_proof.validate_shape()?;
        let mut expected = BTreeSet::new();
        for generation in &self.generation_entries {
            for proof in std::iter::once(&generation.certificate.authority_proof).chain(
                generation
                    .policy_updates
                    .iter()
                    .map(|update| &update.authority_proof),
            ) {
                if proof.method == EndpointAuthorityMethod::TrustedRecoveryService {
                    proof.validate_shape()?;
                    expected.insert(recovery_service_id(&proof.signer_kids[0])?.to_string());
                }
            }
        }
        if !expected.iter().map(String::as_str).eq(self
            .service_resolutions
            .iter()
            .map(|row| row.service_id.as_str()))
        {
            return Err(invalid(
                "missing, unsorted or extraneous recovery service history",
            ));
        }
        let mut prev: Option<&AccountGenerationCert> = None;
        let mut policy: Option<&EndpointRecoveryPolicyCore> = None;
        for (i, entry) in self.generation_entries.iter().enumerate() {
            let cert = &entry.certificate;
            cert.initial_recovery_policy.validate_shape()?;
            cert.authority_proof.validate_shape()?;
            if cert.device_generation != i as u64 + 1
                || cert.account_id != self.account_id
                || !fixed_bytes(&cert.anchor_signing_key, 32)
                || !fixed_bytes(&cert.anchor_hpke_key, 32)
                || !fixed_bytes(&cert.anchor_device_pop_signature, 64)
                || !valid_names(&cert.anchor_algorithms)
                || prev.map(canonical_digest).transpose()? != cert.previous_generation_cert_digest
                || policy.map(canonical_digest).transpose()? != cert.previous_policy_digest
                || prev.is_none()
                    && (cert.authority_proof.method != EndpointAuthorityMethod::DidRoot
                        || cert.initial_recovery_policy.policy_revision != 1)
                || prev.is_some_and(|old| old.issued_at > cert.issued_at)
                || policy.is_some_and(|old| {
                    old.not_before > cert.issued_at
                        || old.not_before > cert.initial_recovery_policy.not_before
                })
                || policy.is_some_and(|old| {
                    old != &cert.initial_recovery_policy
                        && old.policy_revision.checked_add(1)
                            != Some(cert.initial_recovery_policy.policy_revision)
                })
            {
                return Err(invalid(
                    "endpoint authority generation or predecessor mismatch",
                ));
            }
            if let Some(old) = prev {
                for path in &cert.authority_proof.device_witnesses {
                    old.validate_path(path)?;
                }
            }
            let mut current = &cert.initial_recovery_policy;
            for update in &entry.policy_updates {
                update.policy.validate_shape()?;
                update.authority_proof.validate_shape()?;
                if update.account_id != self.account_id
                    || update.device_generation != cert.device_generation
                    || update.policy.not_before < cert.issued_at
                    || update.policy.not_before < current.not_before
                    || update.previous_policy_digest != canonical_digest(current)?
                    || current.policy_revision.checked_add(1) != Some(update.policy.policy_revision)
                {
                    return Err(invalid("endpoint policy update predecessor mismatch"));
                }
                for path in &update.authority_proof.device_witnesses {
                    cert.validate_path(path)?;
                }
                match (
                    current.methods.is_empty(),
                    update.policy.methods.is_empty(),
                    &update.republication_device_approval,
                ) {
                    (true, true, _) => {
                        return Err(invalid("empty policy cannot supersede an empty policy"));
                    }
                    (true, false, Some(approval)) => {
                        cert.validate_path(&approval.capability_path)?;
                        let expected = match approval
                            .capability_path
                            .last()
                            .map(|hop| &hop.endpoint_subject)
                        {
                            None => &cert.anchor_device_id,
                            Some(EndpointSubject::HumanDevice { device_id, .. }) => device_id,
                            _ => return Err(invalid("republication approver is not human")),
                        };
                        if expected != &approval.approver_device_id {
                            return Err(invalid("wrong republication approver device"));
                        }
                    }
                    (true, false, None) => {
                        return Err(invalid("missing independent republication approval"));
                    }
                    (false, _, Some(_)) => {
                        return Err(invalid("unexpected independent republication approval"));
                    }
                    (false, _, None) => {}
                }
                current = &update.policy;
            }
            policy = Some(current);
            prev = Some(cert);
        }
        prev.ok_or_else(|| invalid("missing account generation"))?
            .validate_path(&self.capability_certificates)
    }
}

/// Durable per-account anti-rollback state. Persist only in the same
/// transaction as successful verification. Historical reads do not advance it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointAuthPins {
    account_id: Option<AccountId>,
    control_history: Vec<Hash>,
    generation_certificates: Vec<Hash>,
    policies: std::collections::BTreeMap<u64, Hash>,
    revoked_devices: std::collections::BTreeMap<DeviceId, Timestamp>,
}

impl EndpointAuthPins {
    /// Highest independently accepted generation, or zero before enrollment.
    pub fn current_generation(&self) -> u64 {
        self.generation_certificates.len() as u64
    }

    /// Compare independently authenticated histories only up to their common
    /// cut. The caller must check device liveness at the original event cut.
    /// No current authority or revocations are transferred to historical state.
    pub fn verify_historical_prefix(&self, entry: &EndpointAuthBundleEntry) -> Result<()> {
        let mut old = Self::default();
        old.advance(entry)?;
        self.verify_common_prefix(&old)
    }

    /// Collect the longest independently authenticated prefix in each
    /// dimension. Historical cuts may arrive out of order and WebVH updates
    /// need not coincide with a new generation or a policy change. Use only
    /// on a separate history accumulator, never to advance live authority.
    pub fn observe_authenticated_history(&mut self, entry: &EndpointAuthBundleEntry) -> Result<()> {
        let mut incoming = Self::default();
        incoming.advance(entry)?;
        self.verify_common_prefix(&incoming)?;
        self.account_id = incoming.account_id;
        if incoming.control_history.len() > self.control_history.len() {
            self.control_history = incoming.control_history;
        }
        if incoming.generation_certificates.len() > self.generation_certificates.len() {
            self.generation_certificates = incoming.generation_certificates;
        }
        if incoming.policies.len() > self.policies.len() {
            self.policies = incoming.policies;
        }
        Ok(())
    }

    fn verify_common_prefix(&self, old: &Self) -> Result<()> {
        if self.account_id.is_some() && self.account_id != old.account_id {
            return Err(invalid(
                "historical endpoint pins belong to another account",
            ));
        }
        if self
            .control_history
            .iter()
            .zip(&old.control_history)
            .any(|(a, b)| a != b)
        {
            return Err(invalid("historical endpoint control fork"));
        }
        if self
            .generation_certificates
            .iter()
            .zip(&old.generation_certificates)
            .any(|(a, b)| a != b)
        {
            return Err(invalid("account_generation_equivocation"));
        }
        if self.policies.iter().zip(&old.policies).any(|(a, b)| a != b) {
            return Err(invalid("recovery_policy_equivocation"));
        }
        Ok(())
    }

    /// Device IDs cannot be reused. Retain the first authenticated effective
    /// cut, including when the same decision arrives again through a later sync.
    pub fn record_device_revocation(&mut self, device: DeviceId, effective_at: Timestamp) {
        self.revoked_devices
            .entry(device)
            .and_modify(|t| *t = (*t).min(effective_at))
            .or_insert(effective_at);
    }
    pub fn is_revoked_at(&self, device: &DeviceId, at: Timestamp) -> bool {
        self.revoked_devices
            .get(device)
            .is_some_and(|effective| *effective <= at)
    }

    pub fn is_revoked(&self, device: &DeviceId) -> bool {
        self.revoked_devices.contains_key(device)
    }

    /// Advance an already authenticated live history. No partial changes are
    /// applied on conflict or rollback. Revocations survive updates.
    pub fn advance(&mut self, entry: &EndpointAuthBundleEntry) -> Result<()> {
        entry.validate_content_address()?;
        let bundle = &entry.bundle;
        if self
            .account_id
            .as_ref()
            .is_some_and(|account| account != &bundle.account_id)
        {
            return Err(invalid("endpoint pins belong to another account"));
        }
        let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
            &bundle.did_webvh_control_proof
        else {
            return Err(invalid("missing control log"));
        };
        let history = log_entries
            .iter()
            .map(canonical_digest)
            .collect::<Result<Vec<_>>>()?;
        if !history.starts_with(&self.control_history) {
            return Err(invalid("endpoint control history fork or rollback"));
        }
        let anchors = bundle
            .generation_entries
            .iter()
            .map(|g| canonical_digest(&g.certificate))
            .collect::<Result<Vec<_>>>()?;
        if !anchors.starts_with(&self.generation_certificates) {
            return Err(invalid(
                "account_generation_equivocation or generation rollback",
            ));
        }
        let mut policies = std::collections::BTreeMap::new();
        for generation in &bundle.generation_entries {
            for policy in std::iter::once(&generation.certificate.initial_recovery_policy).chain(
                generation
                    .policy_updates
                    .iter()
                    .map(|update| &update.policy),
            ) {
                let digest = canonical_digest(policy)?;
                if policies
                    .insert(policy.policy_revision, digest.clone())
                    .is_some_and(|old| old != digest)
                {
                    return Err(invalid("recovery_policy_equivocation"));
                }
            }
        }
        if self
            .policies
            .iter()
            .any(|(revision, digest)| policies.get(revision) != Some(digest))
        {
            return Err(invalid("recovery_policy_equivocation or policy rollback"));
        }
        let anchor = &bundle
            .generation_entries
            .last()
            .ok_or_else(|| invalid("empty generation chain"))?
            .certificate;
        if self.is_revoked(&anchor.anchor_device_id)||bundle.capability_certificates.iter().any(|c|matches!(&c.endpoint_subject,EndpointSubject::HumanDevice{device_id,..} if self.is_revoked(device_id))) {
            return Err(invalid("endpoint path includes revoked device"));
        }
        self.account_id = Some(bundle.account_id.clone());
        self.control_history = history;
        self.generation_certificates = anchors;
        self.policies = policies;
        Ok(())
    }
}
