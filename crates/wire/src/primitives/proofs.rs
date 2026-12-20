use super::*;

/// The only registered Event content encryption scheme in v1.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptedPayloadScheme {
    #[serde(rename = "ak.encryption.epoch_content_aead.v1")]
    EpochContentAead,
}

impl EncryptedPayloadScheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EpochContentAead => "ak.encryption.epoch_content_aead.v1",
        }
    }
}

/// Create-locked Realm content-backup strategy, independent of the message codec.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionBackupStrategy {
    #[serde(rename = "ak.encryption_backup.epoch_content_roots.v1")]
    EpochContentRoots,
}

impl EncryptionBackupStrategy {
    pub const fn as_str(self) -> &'static str {
        "ak.encryption_backup.epoch_content_roots.v1"
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(untagged)]
pub enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

impl Audience {
    pub(super) fn covers(&self, required: &Self) -> bool {
        match (self, required) {
            (Self::Single(actual), Self::Single(expected)) => actual == expected,
            (Self::Multiple(actual), Self::Single(expected)) => actual.contains(expected),
            (Self::Single(actual), Self::Multiple(expected)) => {
                expected.len() == 1 && expected.first() == Some(actual)
            }
            (Self::Multiple(actual), Self::Multiple(expected)) => {
                expected.iter().all(|value| actual.contains(value))
            }
        }
    }

    pub(super) fn validate_binding_value(&self) -> Result<()> {
        match self {
            Self::Single(value) => {
                if value.trim().is_empty() {
                    return Err(WireError::Protocol(
                        "proof audience must not be empty".to_owned(),
                    ));
                }
            }
            Self::Multiple(values) => {
                if values.is_empty() {
                    return Err(WireError::Protocol(
                        "proof audience list must not be empty".to_owned(),
                    ));
                }
                let mut seen = BTreeSet::new();
                for value in values {
                    if value.trim().is_empty() {
                        return Err(WireError::Protocol(
                            "proof audience entries must not be empty".to_owned(),
                        ));
                    }
                    if !seen.insert(value) {
                        return Err(WireError::Protocol(
                            "proof audience entries must be unique".to_owned(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofBindingRequirements {
    pub require_domain: bool,
    pub require_audience: bool,
}

impl ProofBindingRequirements {
    pub const fn local() -> Self {
        Self {
            require_domain: false,
            require_audience: false,
        }
    }

    pub const fn cross_domain() -> Self {
        Self {
            require_domain: true,
            require_audience: true,
        }
    }
}

pub(super) fn proof_binding_missing(field: &str) -> WireError {
    WireError::ProtocolCode {
        code: ErrorCode::SchemaViolation,
        message: format!("proof {field} is required"),
    }
}

pub(super) fn require_proof_domain(proof: Option<&str>, expected: Option<&str>) -> Result<()> {
    if proof.map(str::trim).map(str::is_empty).unwrap_or(true) {
        return Err(proof_binding_missing("domain"));
    }
    if expected.map(str::trim).map(str::is_empty).unwrap_or(true) {
        return Err(WireError::ProtocolCode {
            code: ErrorCode::SchemaViolation,
            message: "expected domain is required".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn require_proof_audience(
    proof: Option<&Audience>,
    expected: Option<&Audience>,
) -> Result<()> {
    if proof.is_none() {
        return Err(proof_binding_missing("audience"));
    }
    if expected.is_none() {
        return Err(WireError::ProtocolCode {
            code: ErrorCode::SchemaViolation,
            message: "expected audience is required".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn proof_audience_covers_expected(
    proof: Option<&Audience>,
    expected: Option<&Audience>,
) -> bool {
    match (proof, expected) {
        (_, None) => true,
        (Some(proof), Some(expected)) => proof.covers(expected),
        _ => false,
    }
}

/// Fixed Base64URL protected header for default Ed25519 bare signatures (`{"alg":"Ed25519"}`).
pub const ED25519_DETACHED_JWS_HEADER: &str = "eyJhbGciOiJFZDI1NTE5In0";

pub fn is_raw_ed25519_signature(value: &str) -> bool {
    value.len() == 86
        && matches!(value.as_bytes()[85], b'A' | b'Q' | b'g' | b'w')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

pub fn reconstruct_effective_detached_jws(
    signature: Option<&str>,
    jws: Option<&str>,
) -> Result<String> {
    match (signature, jws) {
        (Some(sig), None) => {
            if !is_raw_ed25519_signature(sig) {
                return Err(WireError::Protocol(
                    "proof signature must be 86-char unpadded base64url Ed25519 bytes".to_owned(),
                ));
            }
            Ok(format!("{ED25519_DETACHED_JWS_HEADER}..{sig}"))
        }
        (None, Some(detached)) => {
            if !is_compact_detached_jws(detached) {
                return Err(WireError::Protocol(
                    "proof JWS is not compact detached JWS".to_owned(),
                ));
            }
            if detached.starts_with("eyJhbGciOiJFZDI1NTE5")
                || detached.starts_with("eyJhbGciOiJFZERTQ")
            {
                return Err(WireError::Protocol(
                    "signature_carrier_mismatch: Ed25519 proofs must use bare signature and omit jws".to_owned(),
                ));
            }
            Ok(detached.to_owned())
        }
        (Some(_), Some(_)) => Err(WireError::Protocol(
            "proof must not carry both signature and jws".to_owned(),
        )),
        (None, None) => Err(WireError::Protocol(
            "proof requires either signature or jws".to_owned(),
        )),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ProducerEventProof {
    pub verification_method: DidUrl,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub audience: Option<Audience>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default, with = "producer_purpose")]
    pub proof_purpose: Option<PayloadProofPurpose>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub jws: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub signature: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum PayloadProofPurpose {
    IssuerAttestation,
    HolderAcceptance,
    StatusAttestation,
    RevocationAuthorization,
    /// Resource-governance authorization for an object-family contract that
    /// explicitly makes this purpose load-bearing.
    GovernanceAuthorization,
}

/// Fully typed proof metadata before a detached JWS exists.
///
/// Signing code must use this type instead of manufacturing an invalid
/// [`PayloadProof`] with an empty `jws`. [`UnsignedPayloadProof::finalize`]
/// is the only transition to the wire type and validates the completed proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedPayloadProof {
    pub kind: String,
    pub verification_method: DidUrl,
    pub payload_digest: Hash,
    pub created_at: Timestamp,
    pub domain: Option<String>,
    pub audience: Option<Audience>,
    pub proof_purpose: Option<PayloadProofPurpose>,
}

impl UnsignedPayloadProof {
    pub fn validate_production(&self) -> Result<()> {
        if self.kind != proof_kind::DETACHED_JWS {
            return Err(WireError::Protocol(format!(
                "unsupported production proof kind: {}",
                self.kind
            )));
        }
        if self
            .domain
            .as_deref()
            .is_some_and(|domain| domain.trim().is_empty())
        {
            return Err(WireError::Protocol(
                "proof domain must not be empty".to_owned(),
            ));
        }
        if let Some(audience) = &self.audience {
            audience.validate_binding_value()?;
        }
        Ok(())
    }

    pub fn finalize(self, jws_or_signature: impl Into<String>) -> Result<PayloadProof> {
        self.validate_production()?;
        let value = jws_or_signature.into();
        let (signature, jws) = if let Some(sig) = value.strip_prefix("eyJhbGciOiJFZDI1NTE5In0..") {
            (Some(sig.to_owned()), None)
        } else if is_raw_ed25519_signature(&value) {
            (Some(value), None)
        } else {
            (None, Some(value))
        };
        let proof = PayloadProof {
            verification_method: self.verification_method,
            payload_digest: Some(self.payload_digest),
            created_at: self.created_at,
            domain: self.domain,
            audience: self.audience,
            proof_purpose: self.proof_purpose,
            signature,
            jws,
        };
        proof.validate_production()?;
        Ok(proof)
    }

    pub fn finalize_signature(self, signature: impl Into<String>) -> Result<PayloadProof> {
        self.validate_production()?;
        let proof = PayloadProof {
            verification_method: self.verification_method,
            payload_digest: Some(self.payload_digest),
            created_at: self.created_at,
            domain: self.domain,
            audience: self.audience,
            proof_purpose: self.proof_purpose,
            signature: Some(signature.into()),
            jws: None,
        };
        proof.validate_production()?;
        Ok(proof)
    }
}

/// Shared leading members of a service-operation requester-proof binding
/// object.
///
/// `discovery-directory.md` §9.0.1 and `mimi-interop.md` §5.1 register the same
/// opening sequence: the family's own `context`, the unsigned `payload_digest`,
/// the originator `issuer` when the family's wire shape defines one, the
/// `operation_id`, the family's verbatim target members in
/// `proof-context-registry.json` `binding_fields` order, and then the signer's
/// `verification_method` and `created_at`.
///
/// The two families diverge only in the trailer — MIMI appends `domain` plus
/// `audience`, the Directory read surface appends `audience_id` — so this
/// returns the partially built map for the caller to close out rather than the
/// canonical bytes. Keeping the shared opening in one place stops the two
/// registered orders from drifting apart in independent edits.
pub fn service_operation_proof_binding_prefix(
    context: &str,
    operation_id: &str,
    issuer: Option<Value>,
    targets: Vec<(&'static str, Value)>,
    payload_digest: &Hash,
    verification_method: &DidUrl,
    created_at: Timestamp,
) -> Result<serde_json::Map<String, Value>> {
    let mut binding = serde_json::Map::new();
    binding.insert("context".to_owned(), Value::String(context.to_owned()));
    binding.insert(
        "payload_digest".to_owned(),
        serde_json::to_value(payload_digest)?,
    );
    if let Some(issuer) = issuer {
        binding.insert("issuer".to_owned(), issuer);
    }
    binding.insert(
        "operation_id".to_owned(),
        Value::String(operation_id.to_owned()),
    );
    for (name, value) in targets {
        binding.insert(name.to_owned(), value);
    }
    binding.insert(
        "verification_method".to_owned(),
        serde_json::to_value(verification_method)?,
    );
    binding.insert(
        "created_at".to_owned(),
        Value::String(canonical::format_timestamp_canonical(created_at)),
    );
    Ok(binding)
}

/// Complete canonical detached-JWS binding bytes for one registered
/// service-operation proof context (`conformance/encoding.md` §6 (b)-(d)).
///
/// The `context` constant is written by the verifier from the registry row, is
/// carried as a binding-object member, and never appears as a JWS header
/// parameter or a wire field of the signed object. The returned bytes are the
/// detached JWS payload segment; there is no additional domain-tag prefix.
pub fn service_operation_proof_binding_bytes(
    context: &str,
    operation_id: &str,
    issuer: Option<Value>,
    targets: Vec<(&'static str, Value)>,
    payload_digest: &Hash,
    proof: &UnsignedPayloadProof,
) -> Result<Vec<u8>> {
    proof.validate_production()?;
    if proof.proof_purpose.is_some() {
        return Err(WireError::Protocol(format!(
            "{context} proof must not carry proof_purpose"
        )));
    }
    if &proof.payload_digest != payload_digest {
        return Err(WireError::Protocol(format!(
            "{context} proof payload_digest mismatch"
        )));
    }
    let domain = proof
        .domain
        .as_ref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| WireError::Protocol(format!("{context} proof requires domain")))?;
    let audience = proof
        .audience
        .as_ref()
        .ok_or_else(|| WireError::Protocol(format!("{context} proof requires audience")))?;
    let mut binding = service_operation_proof_binding_prefix(
        context,
        operation_id,
        issuer,
        targets,
        payload_digest,
        &proof.verification_method,
        proof.created_at,
    )?;
    binding.insert("domain".to_owned(), Value::String(domain.clone()));
    binding.insert("audience".to_owned(), serde_json::to_value(audience)?);
    canonical::canonical_json_bytes(&Value::Object(binding)).map_err(Into::into)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct PayloadProof {
    pub verification_method: DidUrl,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_digest: Option<Hash>,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<Audience>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_purpose: Option<PayloadProofPurpose>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jws: Option<String>,
}

impl PayloadProof {
    pub fn effective_detached_jws(&self) -> Result<String> {
        reconstruct_effective_detached_jws(self.signature.as_deref(), self.jws.as_deref())
    }

    pub fn unsigned_with_digest(&self, payload_digest: Hash) -> UnsignedPayloadProof {
        UnsignedPayloadProof {
            kind: proof_kind::DETACHED_JWS.to_owned(),
            verification_method: self.verification_method.clone(),
            payload_digest,
            created_at: self.created_at,
            domain: self.domain.clone(),
            audience: self.audience.clone(),
            proof_purpose: self.proof_purpose.clone(),
        }
    }

    pub fn unsigned(&self) -> UnsignedPayloadProof {
        self.unsigned_with_digest(
            self.payload_digest
                .clone()
                .unwrap_or_else(|| Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap()),
        )
    }

    pub fn validate(&self) -> Result<()> {
        let _ = self.effective_detached_jws()?;
        if self
            .domain
            .as_deref()
            .is_some_and(|domain| domain.trim().is_empty())
        {
            return Err(WireError::Protocol(
                "proof domain must not be empty".to_owned(),
            ));
        }
        if let Some(audience) = &self.audience {
            audience.validate_binding_value()?;
        }
        Ok(())
    }

    pub fn validate_production(&self) -> Result<()> {
        self.validate()
    }
}

/// Fixed signing-context domain tag for Event proof bindings (`encoding.md`
/// §2). Included in every [`ProducerEventProof::binding_object`] so an Event proof
/// signature is domain-separated from other proof families (receipts,
/// snapshot witnesses, handle claims, which carry their own context values).
pub const EVENT_PROOF_BINDING_CONTEXT: &str = ProofContextId::EVENT_PROOF_V1;

/// Allowed proof algorithms for production use — the single source of truth
/// for the SDK's proof-algorithm gate (`arkret-signatures` re-exports it).
///
/// This is the intersection of the `active` rows of
/// `artifacts/registry/signature-alg-registry.json` (`jose_algorithm` values, per
/// `encoding.md` §6.1) with what this SDK can actually verify: only `Ed25519`
/// (Ed25519, default-MUST). `ES256` and `ML-DSA-65` are registered active rows
/// but ship no signer/verifier here — admitting them in `validate_production`
/// would let an `alg` the SDK cannot check pass a gate that callers may treat
/// as authoritative (alg-confusion foot-gun), so they are fail-closed excluded
/// until an implementation lands. Matching is exact and case-sensitive, in
/// line with the verifiers (`alg == "Ed25519"`).
pub const PRODUCTION_ALGORITHMS: &[&str] = &["Ed25519"];

/// Hard replay/freshness tolerance for matching a proof to its expected
/// binding payload. This is the same hard ceiling as the default HLC future
/// skew guard in encoding.md §7.2, but proof binding only has a binary
/// accept/reject result, not the HLC soft-fail layer.
pub(super) const PROOF_CREATED_AT_HARD_SKEW_MINUTES: i64 = 5;

/// ES256 Event carrier shape only. Verification still requires a P-256 verifier.
fn is_es256_event_jws(value: &str) -> bool {
    let Some((protected, signature)) = value.split_once("..") else {
        return false;
    };
    // RFC 7518 ES256 signatures are exactly 64 bytes (R || S).
    if signature.len() != 86
        || !arkret_canonical::base64url_decode(signature).is_ok_and(|bytes| bytes.len() == 64)
    {
        return false;
    }
    let Ok(bytes) = arkret_canonical::base64url_decode(protected) else {
        return false;
    };
    let Ok(Value::Object(header)) = canonical::parse_canonical_json(&bytes) else {
        return false;
    };
    header.get("alg").and_then(Value::as_str) == Some("ES256")
        && header.get("b64").and_then(Value::as_bool) == Some(false)
        && matches!(header.get("crit"), Some(Value::Array(names)) if matches!(names.as_slice(), [Value::String(name)] if name == "b64"))
        && header.iter().all(|(key, value)| match key.as_str() {
            "alg" | "b64" | "crit" => true,
            "kid" | "typ" => value.as_str().is_some_and(|text| !text.trim().is_empty()),
            _ => false,
        })
}

impl ProducerEventProof {
    /// Deserialize an inbound Proof after canonical JSON ingress checks
    /// (NFC strings, duplicate keys, number profile).
    pub fn from_canonical_json_slice(bytes: &[u8]) -> Result<Self> {
        Ok(canonical::from_canonical_json_slice(bytes)?)
    }

    /// Ed25519 Event proofs carry the unwrapped signature over the JCS binding.
    pub fn ed25519_signature(&self) -> Result<&str> {
        match (self.signature.as_deref(), self.jws.as_ref()) {
            (Some(value), None) if is_raw_ed25519_signature(value) => Ok(value),
            _ => Err(WireError::Protocol(
                "Ed25519 Event proof requires a single raw 64-byte signature".into(),
            )),
        }
    }

    pub fn binding_payload(
        &self,
        event_digest: &Hash,
        actor_id: &ActorId,
    ) -> SignatureBindingPayload {
        SignatureBindingPayload {
            payload_digest: event_digest.clone(),
            actor_id: actor_id.clone(),
            verification_method: self.verification_method.clone(),
            created_at: self.created_at,
            domain: self.domain.clone(),
            audience: self.audience.clone(),
        }
    }

    /// Build the canonical proof binding signed directly by Ed25519.
    /// The Event transcript is a canonical-JSON
    /// object over `{context, event_digest, actor_id, verification_method,
    /// created_at, domain?, audience?}`.
    pub fn canonical_binding_bytes(
        &self,
        event_digest: &Hash,
        actor_id: &ActorId,
    ) -> Result<Vec<u8>> {
        self.canonical_binding_bytes_with_context(
            event_digest,
            actor_id,
            EVENT_PROOF_BINDING_CONTEXT,
        )
    }

    pub(super) fn canonical_binding_bytes_with_context(
        &self,
        event_digest: &Hash,
        actor_id: &ActorId,
        context: &str,
    ) -> Result<Vec<u8>> {
        Ok(canonical::canonical_json_bytes(
            &self.binding_object_with_context(event_digest, actor_id, context)?,
        )?)
    }

    /// The proof binding object as a [`serde_json::Value`] (key order is
    /// irrelevant — canonical JSON re-sorts by JCS). Shared by signer and
    /// verifier so both derive identical transcripts.
    pub fn binding_object(&self, event_digest: &Hash, actor_id: &ActorId) -> Value {
        self.binding_object_with_context(event_digest, actor_id, EVENT_PROOF_BINDING_CONTEXT)
            .expect("the fixed event proof context is non-empty")
    }

    pub(super) fn binding_object_with_context(
        &self,
        event_digest: &Hash,
        actor_id: &ActorId,
        context: &str,
    ) -> Result<Value> {
        if context.trim().is_empty() {
            return Err(WireError::Protocol(
                "proof binding context must not be empty".to_owned(),
            ));
        }
        let mut obj = serde_json::Map::new();
        obj.insert("context".to_owned(), Value::String(context.to_owned()));
        obj.insert(
            "event_digest".to_owned(),
            Value::String(event_digest.as_str().to_owned()),
        );
        obj.insert("actor_id".to_owned(), serde_json::to_value(actor_id)?);
        obj.insert(
            "verification_method".to_owned(),
            Value::String(self.verification_method.as_str().to_owned()),
        );
        obj.insert(
            "created_at".to_owned(),
            Value::String(canonical::format_timestamp_canonical(self.created_at)),
        );
        if let Some(domain) = &self.domain {
            obj.insert("domain".to_owned(), Value::String(domain.clone()));
        }
        if let Some(audience) = &self.audience {
            obj.insert(
                "audience".to_owned(),
                serde_json::to_value(audience).unwrap_or(Value::Null),
            );
        }
        Ok(Value::Object(obj))
    }

    /// Validate proof structural requirements.
    pub fn validate(&self) -> Result<()> {
        match self.jws.as_deref() {
            None => {
                self.ed25519_signature()?;
            }
            Some(value) if self.signature.is_none() && is_es256_event_jws(value) => {}
            _ => {
                return Err(WireError::Protocol(
                    "invalid Event proof signature carrier".into(),
                ));
            }
        }
        self.validate_metadata()
    }

    pub(crate) fn validate_metadata(&self) -> Result<()> {
        if self
            .domain
            .as_deref()
            .is_some_and(|domain| domain.trim().is_empty())
        {
            return Err(WireError::Protocol(
                "proof domain must not be empty".to_owned(),
            ));
        }
        if let Some(audience) = &self.audience {
            audience.validate_binding_value()?;
        }
        if self.proof_purpose == Some(PayloadProofPurpose::GovernanceAuthorization) {
            return Err(WireError::Protocol(
                "producer proof purpose is not registered for Event proofs".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validate that this proof uses a production-grade shape.
    pub fn validate_production(&self) -> Result<()> {
        self.validate()
    }

    /// Validate that the proof's structural fields match the expected binding.
    pub fn validate_binding(&self, expected: &SignatureBindingPayload) -> Result<()> {
        self.validate_binding_with_requirements(expected, ProofBindingRequirements::local())
    }

    pub fn validate_binding_with_requirements(
        &self,
        expected: &SignatureBindingPayload,
        requirements: ProofBindingRequirements,
    ) -> Result<()> {
        self.validate()?;
        if self.verification_method != expected.verification_method {
            return Err(WireError::Protocol(format!(
                "proof verification_method '{}' does not match expected '{}'",
                self.verification_method, expected.verification_method
            )));
        }
        let diff = if self.created_at > expected.created_at {
            self.created_at - expected.created_at
        } else {
            expected.created_at - self.created_at
        };
        if diff > jiff::SignedDuration::from_mins(PROOF_CREATED_AT_HARD_SKEW_MINUTES) {
            return Err(WireError::Protocol(format!(
                "proof created_at differs from expected by {} seconds (max {} seconds)",
                diff.as_secs(),
                PROOF_CREATED_AT_HARD_SKEW_MINUTES
                    .checked_mul(60)
                    .expect("proof skew constant fits seconds")
            )));
        }
        if requirements.require_domain {
            require_proof_domain(self.domain.as_deref(), expected.domain.as_deref())?;
        } else if expected.domain.is_some() && self.domain.is_none() {
            return Err(proof_binding_missing("domain"));
        }
        if requirements.require_audience {
            require_proof_audience(self.audience.as_ref(), expected.audience.as_ref())?;
        } else if expected.audience.is_some() && self.audience.is_none() {
            return Err(proof_binding_missing("audience"));
        }
        if expected.domain.is_some() && self.domain != expected.domain {
            return Err(WireError::Protocol(format!(
                "proof domain {:?} does not match expected {:?}",
                self.domain, expected.domain
            )));
        }
        if !proof_audience_covers_expected(self.audience.as_ref(), expected.audience.as_ref()) {
            return Err(WireError::Protocol(format!(
                "proof audience {:?} does not match expected {:?}",
                self.audience, expected.audience
            )));
        }
        Ok(())
    }
}

/// Return whether `value` has the protocol's compact detached-JWS carrier
/// shape: exactly `protected..signature`, with unpadded base64url segments.
///
/// This is deliberately only the wire-shape gate. Cryptographic consumers
/// must still decode the protected header, require the active `Ed25519`
/// algorithm, and verify the signature over the registered transcript.
pub fn is_compact_detached_jws(value: &str) -> bool {
    let mut segments = value.split('.');
    let protected = segments.next().unwrap_or_default();
    let payload = segments.next().unwrap_or_default();
    let signature = segments.next().unwrap_or_default();
    !protected.is_empty()
        && payload.is_empty()
        && !signature.is_empty()
        && segments.next().is_none()
        && value
            .bytes()
            .all(|byte| byte == b'.' || byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignatureBindingPayload {
    pub payload_digest: Hash,
    pub actor_id: ActorId,
    pub verification_method: DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<Audience>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementOperation {
    Join,
    Publish,
    CreateBot,
    MapGhost,
}

/// Registered per-strand watch preference shared by push and collaboration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum StrandWatchLevel {
    MentionsOnly,
    Participating,
    All,
    Muted,
}
