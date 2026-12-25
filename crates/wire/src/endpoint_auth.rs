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
/// [`Self::adapter_version`] resolves the version registered for the evidence kind.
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
        if matches!(self, Self::WebvhLog { .. })
            && arkret_canonical::canonical_json_bytes(self)?.len() > 1_048_576
        {
            return Err(WireError::Protocol(
                "webvh history exceeds the canonical byte limit".into(),
            ));
        }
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
pub struct EndpointBundleRef(String);

impl EndpointBundleRef {
    pub const ID_KIND: &'static str = "endpoint_bundle";
    pub const KIND_PREFIX: &'static str = "ak:endpoint_bundle:";

    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !matches!(
            arkret_identifiers::decode_digest_token(&value, Self::KIND_PREFIX),
            Some(bytes) if bytes[0] == arkret_identifiers::DigestSuiteCode::Sha256 as u8
        ) {
            return Err(invalid("invalid endpoint_bundle_ref"));
        }
        Ok(Self(value))
    }

    pub fn from_digest(digest: [u8; 32]) -> Self {
        let mut tagged = [0u8; 33];
        tagged[0] = arkret_identifiers::DigestSuiteCode::Sha256 as u8;
        tagged[1..].copy_from_slice(&digest);
        Self(arkret_identifiers::encode_digest_token(
            Self::KIND_PREFIX,
            tagged,
        ))
    }

    pub fn from_sha256_bytes(bytes: &[u8]) -> Self {
        Self::from_digest(arkret_canonical::sha256_bytes(bytes))
    }

    pub fn digest_bytes(&self) -> [u8; 32] {
        let bytes = arkret_identifiers::decode_digest_token(&self.0, Self::KIND_PREFIX)
            .expect("validated endpoint_bundle_ref");
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[1..]);
        digest
    }

    pub fn content_digest(&self) -> Result<Hash> {
        let mut hex = String::with_capacity("sha256:".len() + 64);
        hex.push_str("sha256:");
        for byte in self.digest_bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Ok(Hash::new(hex)?)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for EndpointBundleRef {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl TryFrom<String> for EndpointBundleRef {
    type Error = WireError;
    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl std::str::FromStr for EndpointBundleRef {
    type Err = WireError;
    fn from_str(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl std::fmt::Display for EndpointBundleRef {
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
    /// Admission only. Historical verification uses the recorded acceptance cut.
    pub fn validate_first_acceptance(
        &self,
        accepted_at: Timestamp,
        parent_depth: usize,
        parent_expiry: Option<Timestamp>,
        request_expiry: Option<Timestamp>,
    ) -> Result<()> {
        self.validate_approved_acceptance(
            accepted_at,
            parent_depth,
            parent_expiry,
            request_expiry,
            None,
        )
    }

    /// The time must come from an authenticated approval covering this exact
    /// certificate and window. A candidate PoP does not establish issuance.
    pub fn validate_approved_acceptance(
        &self,
        accepted_at: Timestamp,
        parent_depth: usize,
        parent_expiry: Option<Timestamp>,
        request_expiry: Option<Timestamp>,
        approval_issued_at: Option<Timestamp>,
    ) -> Result<()> {
        self.validate_shape()?;
        if parent_depth >= 2
            || self.delegation_depth != parent_depth as u64 + 1
            || !self.effective_at(accepted_at, approval_issued_at)
            || parent_expiry.is_some_and(|end| self.expires_at > end)
            || !crate::ProtocolTimeToleranceScenario::CandidateExchange
                .accepts_at(self.candidate_issued_at, accepted_at)
            || parent_expiry.is_some_and(|end| accepted_at >= end)
            || request_expiry.is_some_and(|end| accepted_at >= end)
        {
            return Err(invalid(
                "endpoint is outside its first acceptance window or path",
            ));
        }
        Ok(())
    }

    /// A bare certificate has no authenticated issuance time.
    pub fn effective_at(&self, cut: Timestamp, approval_issued_at: Option<Timestamp>) -> bool {
        use crate::ProtocolTimeToleranceScenario as Clock;
        let rule = if approval_issued_at == Some(self.not_before) {
            Clock::EndpointCert
        } else {
            Clock::ScheduledAuthorization
        };
        rule.accepts_window(self.not_before, self.expires_at, cut)
    }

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
    required: impl IntoIterator<Item = &'a EndpointBundleRef>,
) -> Result<()> {
    let expected = required.into_iter().collect::<BTreeSet<_>>();
    if rows
        .iter()
        .map(|entry| &entry.endpoint_bundle_ref)
        .ne(expected)
    {
        return Err(invalid(
            "endpoint bundle dictionary differs from required uncached refs",
        ));
    }
    for row in rows {
        row.validate_content_address()?;
    }
    Ok(())
}

include!("generated/identity_resolution_contracts.rs");

mod evidence;
pub use evidence::*;
