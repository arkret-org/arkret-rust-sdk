use arkret_wire::Did;

use super::basics::*;
use crate::helpers::*;
use crate::*;

/// `did:webvh` resolver. Mirrors the offline-friendly shape of
/// [`DidWebResolver`]: callers fetch `did.json` / `did.jsonl` over
/// HTTPS using whatever HTTP client they already use, then hand the
/// bytes to the SDK for validation. The SDK enforces:
///
/// - the `did:webvh:<scid>:<host[:port]>[:path]` shape
/// - that the fetched document `id` equals the requested DID
/// - the SCID present on every log entry matches the DID
/// - the `versionId` hash chain is contiguous
/// - the document size is bounded by [`DID_WEB_MAX_DOCUMENT_BYTES`]
/// - **full `did:webvh` v1.0 cryptographic verification** — SCID derivation from the initial entry,
///   the per-entry hash chain, every entry's `eddsa-jcs-2022` Data Integrity proof, and the
///   key-rotation authorization chain (see [`verify_did_webvh_v1_chain`]). Any failure is fatal:
///   the whole log is rejected (fail-closed).
#[derive(Clone, Debug, Default)]
pub struct DidWebvhResolver {
    accepted: BTreeMap<Did, WebvhObservation>,
    conflicted: std::collections::BTreeSet<Did>,
    terminal: std::collections::BTreeSet<Did>,
}

/// Immutable cache unit for an online observation. The timestamp belongs to
/// the pair, never to a later delivery of the cached result.
#[derive(Clone, Debug)]
pub struct WebvhObservation {
    pub resolved: ResolvedDid,
    pub history: VerifiedDidWebvhWitnessLog,
    pub observed_at: Timestamp,
}

impl WebvhObservation {
    /// Use only for current authority, never for immutable offline replay.
    pub fn require_fresh(&self, now: Timestamp, max_age: jiff::SignedDuration) -> Result<()> {
        if now < self.observed_at || now - self.observed_at > max_age {
            return Err(IdentityError::Protocol(
                "webvh_witness_evidence_stale".into(),
            ));
        }
        Ok(())
    }
}

/// A native WebVH entry with v1 parameter names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DidWebvhLogEntry {
    #[serde(rename = "versionId")]
    pub version_id: String,
    #[serde(
        rename = "versionTime",
        with = "arkret_canonical::serde_helpers::did_timestamp"
    )]
    pub version_created_at: Timestamp,
    #[serde(with = "native_parameters")]
    pub parameters: Value,
    pub state: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proof: Vec<Value>,
}

fn check_native_parameters(parameters: &Value) -> arkret_wire::Result<()> {
    let parameters = parameters.as_object().ok_or_else(|| {
        arkret_wire::WireError::Protocol("did:webvh parameters must be an object".into())
    })?;
    arkret_wire::validate_did_webvh_v1_parameter_names(parameters.keys().map(String::as_str))
}
arkret_wire::checked_wire_field!(
    native_parameters,
    serde_json::Value,
    super::check_native_parameters
);

/// Bytes returned from fetching `did.json` over HTTPS, mirroring
/// [`DidWebDocumentHttpResponse`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidWebvhDocumentHttpResponse {
    pub url: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Bytes returned from fetching `did.jsonl` over HTTPS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidWebvhLogHttpResponse {
    pub url: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Result of fail-closed verification of a complete WebVH history. Raw entries
/// and head state are retained so callers can preserve fork evidence and
/// compare a separately fetched `did.json` without discarding DID Core fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDidWebvhLog {
    pub raw_entries: Vec<Value>,
    pub entries: Vec<DidWebvhLogEntry>,
    pub head_version_id: String,
    pub head_state: Value,
    pub active_update_keys: Vec<String>,
}

use arkret_models_identity::DidWebvhWitnessPolicy;

/// One successfully verified method-native witness set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDidWebvhWitnessSet {
    pub version_id: String,
    pub threshold: usize,
    pub verified_witnesses: Vec<String>,
}

impl VerifiedDidWebvhWitnessSet {
    /// Apply local trust only after cumulative method verification. The caller
    /// supplies independently verified organization bindings, never self-claims.
    pub fn require_overlay(
        &self,
        minimum: usize,
        min_organizations: usize,
        trusted: impl Fn(&str) -> bool,
        verified_organization: impl Fn(&str) -> Option<String>,
    ) -> Result<()> {
        let approved = self
            .verified_witnesses
            .iter()
            .map(String::as_str)
            .filter(|id| trusted(id))
            .collect::<std::collections::BTreeSet<_>>();
        if approved.len() < minimum.max(self.threshold) {
            return Err(IdentityError::Protocol(
                "webvh_witness_threshold_not_met".into(),
            ));
        }
        if min_organizations > 0
            && approved
                .into_iter()
                .filter_map(verified_organization)
                .filter(|org| !org.trim().is_empty())
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                < min_organizations
        {
            return Err(IdentityError::Protocol(
                "webvh_witness_controlling_organization_unverified".into(),
            ));
        }
        Ok(())
    }
}

/// Result of verifying a complete did:webvh history together with the
/// separately published `did-witness.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDidWebvhWitnessLog {
    pub log: VerifiedDidWebvhLog,
    pub witness_sets: Vec<VerifiedDidWebvhWitnessSet>,
    /// Original proof records in verified publication order, never relabelled.
    pub matched_witness_records: Vec<Value>,
}

/// Fail-closed errors specific to the method-native witness rail.
#[derive(Debug, thiserror::Error)]
pub enum DidWebvhWitnessValidationError {
    #[error("webvh_witness_parameter_malformed: {0}")]
    ParameterMalformed(String),
    #[error("webvh_witness_proofs_unavailable: no witness proof record for {version_id}")]
    ProofsUnavailable { version_id: String },
    #[error("webvh_witness_proof_invalid: {0}")]
    ProofInvalid(String),
    #[error(
        "webvh_witness_threshold_not_met: version {version_id} requires {required}, verified {verified}"
    )]
    ThresholdNotMet {
        version_id: String,
        required: usize,
        verified: usize,
    },
    #[error(transparent)]
    Log(#[from] IdentityError),
}

impl DidWebvhWitnessValidationError {
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::ParameterMalformed(_) => "webvh_witness_parameter_malformed",
            Self::ProofsUnavailable { .. } => "webvh_witness_proofs_unavailable",
            Self::ProofInvalid(_) => "webvh_witness_proof_invalid",
            Self::ThresholdNotMet { .. } => "webvh_witness_threshold_not_met",
            Self::Log(_) => "signature_invalid",
        }
    }
}

impl DidWebvhResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// HTTPS URL where the current `did.json` is hosted.
    pub fn document_url(did: &Did) -> Result<String> {
        Self::artifact_url(did, "did.json")
    }

    /// HTTPS URL of the append-only history.
    pub fn log_url(did: &Did) -> Result<String> {
        Self::artifact_url(did, "did.jsonl")
    }

    /// HTTPS URL of the separate method-native witness proofs file.
    pub fn witness_url(did: &Did) -> Result<String> {
        Self::artifact_url(did, "did-witness.json")
    }

    /// Derive one `did:webvh` artifact URL, reporting the specific reason on
    /// failure instead of a single "unsupported did:webvh form" for every cause.
    ///
    /// The failure reasons are all properties of the DID itself (wrong method,
    /// malformed syntax, an authority that cannot host a log). Whether this
    /// deployment may connect to the derived authority is decided later, at
    /// the caller's request layer, by the shared egress lock — never here.
    fn artifact_url(did: &Did, leaf: &str) -> Result<String> {
        try_did_webvh_url(did, leaf).map_err(|error| {
            IdentityError::Protocol(format!("{}: {}", error.as_message(), did.as_str()))
        })
    }

    /// Verify a complete response before publishing its document or evidence.
    /// Returns the exact accepted log entries and witness records for provenance.
    pub fn insert_verified(
        &mut self,
        did: &Did,
        document: DidWebvhDocumentHttpResponse,
        log: DidWebvhLogHttpResponse,
        witness_bytes: Option<&[u8]>,
    ) -> Result<(Vec<Value>, Vec<Value>)> {
        if self.conflicted.contains(did) {
            return Err(IdentityError::Protocol(
                "did:webvh history is conflicted".into(),
            ));
        }
        self.check_current_terminal(did)?;
        if log.url != Self::log_url(did)?
            || !is_allowed_did_webvh_log_content_type(&log.content_type)
        {
            return Err(IdentityError::Protocol(
                "invalid did:webvh log response".into(),
            ));
        }
        let raw = parse_did_webvh_json_lines(&log.body)?;
        let log = verify_did_webvh_v1_internal(did, &raw, false, None, true)?;
        let verified = online_witness_bytes(log, witness_bytes)
            .map_err(|e| IdentityError::Protocol(e.to_string()))?;
        if let Some(cached) = self.accepted.get(did) {
            let existing = &cached.history.log.raw_entries;
            let shared = existing.len().min(raw.len());
            if existing[..shared] != raw[..shared] {
                self.mark_conflicted(did);
                return Err(IdentityError::Protocol(
                    "did:webvh sibling history detected".into(),
                ));
            }
            if raw.len() < existing.len() {
                return Err(IdentityError::Protocol(
                    "did:webvh log rolls back to an earlier version".into(),
                ));
            }
        }
        if verified.log.entries.last().is_some_and(webvh_is_terminal) {
            self.terminal.insert(did.clone());
            self.accepted.remove(did);
            return Err(webvh_revoked());
        }
        if document.url != Self::document_url(did)?
            || !is_allowed_did_web_content_type(&document.content_type)
        {
            return Err(IdentityError::Protocol(
                "invalid did:webvh document response".into(),
            ));
        }
        let document = verified_document(did, &document.body, &verified.log.head_state)?;
        let evidence = Self::method_evidence(&verified, &verified.matched_witness_records)?;
        let records = verified.matched_witness_records.clone();
        self.accepted.insert(
            did.clone(),
            WebvhObservation {
                resolved: ResolvedDid::new(document, evidence),
                history: verified,
                observed_at: Timestamp::now(),
            },
        );
        Ok((raw, records))
    }

    /// Return the complete cached pair, including its original observation time.
    pub fn observation(&self, did: &Did) -> Option<&WebvhObservation> {
        self.accepted.get(did)
    }

    /// The §5.2 method evidence this resolver can surface for `did`.
    ///
    /// `history_head` and `version_id` are both the head `versionId`: in
    /// did:webvh the log head *is* the document version, so surfacing one and
    /// leaving the other `not_surfaced` would record a resolver failure that did
    /// not happen.
    ///
    /// A witness whose controlling organization is not separately attributed is
    /// recorded as controlling itself. The organization coordinate exists so an
    /// "these witnesses turned out to be one organization" determination can
    /// invalidate selectively (§5.6); recording an unattributed witness as its
    /// own organization states exactly what is known, and a later merge
    /// determination updates the attribution.
    fn method_evidence(
        verified: &VerifiedDidWebvhWitnessLog,
        records: &[Value],
    ) -> Result<MethodEvidence> {
        let head = &verified.log.head_version_id;
        let mut witnesses = Vec::new();
        for id in verified
            .witness_sets
            .iter()
            .filter(|set| &set.version_id == head)
            .flat_map(|set| set.verified_witnesses.iter().cloned())
        {
            let witness_did =
                Did::new(id).map_err(|error| IdentityError::Protocol(error.to_string()))?;
            witnesses.push(DidBindingWitness {
                controlling_organization_did: witness_did.clone(),
                witness_did,
            });
        }
        let witness_proofs_digest = Hash::new(arkret_canonical::canonical::sha256_digest(
            arkret_canonical::canonical::canonical_json_bytes(&records)
                .map_err(|error| IdentityError::Protocol(error.to_string()))?,
        ))
        .map_err(|error| IdentityError::Protocol(error.to_string()))?;
        Ok(MethodEvidence {
            proofs: vec![DidBindingMethodProof {
                kind: DidBindingMethodProofKind::WebvhLog,
                history_head: head.clone(),
                witnesses,
                witness_proofs_digest,
            }],
            history_head: Some(head.clone()),
            version_id: Some(head.clone()),
        })
    }

    fn check_current_terminal(&self, did: &Did) -> Result<()> {
        if self.terminal.contains(did) {
            Err(webvh_revoked())
        } else {
            Ok(())
        }
    }

    pub fn is_conflicted(&self, did: &Did) -> bool {
        self.conflicted.contains(did)
    }

    fn mark_conflicted(&mut self, did: &Did) {
        self.conflicted.insert(did.clone());
        self.accepted.remove(did);
    }
}

impl DidResolver for DidWebvhResolver {
    fn supports(&self, did: &Did) -> bool {
        did.method() == "webvh" && did_webvh_document_url(did).is_some()
    }

    fn resolve_did(&self, did: &Did) -> Result<ResolvedDid> {
        if !self.supports(did) {
            return Err(IdentityError::Protocol(
                "unsupported DID method for did:webvh resolver".to_owned(),
            ));
        }
        if self.conflicted.contains(did) {
            return Err(IdentityError::Protocol(
                "did:webvh history is conflicted; current state is unavailable".to_owned(),
            ));
        }
        self.check_current_terminal(did)?;
        self.accepted
            .get(did)
            .map(|cached| cached.resolved.clone())
            .ok_or_else(|| IdentityError::Protocol("did:webvh document not cached".to_owned()))
    }
}

/// Parse and verify a complete JSON-lines Arkret principal WebVH history.
pub fn verify_did_webvh_v1_log_bytes(did: &Did, bytes: &[u8]) -> Result<VerifiedDidWebvhLog> {
    let raw_entries = parse_did_webvh_json_lines(bytes)?;
    verify_did_webvh_v1_log(did, &raw_entries)
}

/// Parse and verify the generic WebVH integrity/current-key profile.
pub fn verify_did_webvh_v1_chain_bytes(did: &Did, bytes: &[u8]) -> Result<VerifiedDidWebvhLog> {
    let raw_entries = parse_did_webvh_json_lines(bytes)?;
    verify_did_webvh_v1_chain(did, &raw_entries)
}

/// Parse the only method-native witness policy shape accepted by Arkret.
///
/// A missing `parameters.witness` means that no method witness is declared.
/// A present but malformed object is never rounded down to an empty policy.
pub fn parse_did_webvh_witness_policy(
    parameters: &Value,
) -> std::result::Result<Option<DidWebvhWitnessPolicy>, DidWebvhWitnessValidationError> {
    const FORBIDDEN_ALIASES: &[&str] = &[
        "witness_threshold",
        "witnessThreshold",
        "witnesses",
        "trusted_witnesses",
        "profileMinThreshold",
        "structuredWitnesses",
        "watcherEvidence",
        "maxAgeSeconds",
        "trustedWitnesses",
        "require_witness",
        "requireWitness",
        "max_age_seconds",
        "distinct_controlling_organization",
        "distinctControllingOrganization",
        "profile_min_threshold",
        "structured_witnesses",
        "watcher_evidence",
    ];
    if !parameters.is_object() {
        return Err(DidWebvhWitnessValidationError::ParameterMalformed(
            "parameters must be an object".into(),
        ));
    }
    for alias in FORBIDDEN_ALIASES {
        if parameters.get(*alias).is_some() {
            return Err(DidWebvhWitnessValidationError::ParameterMalformed(format!(
                "parameters.{alias} is not a did:webvh 1.0 witness parameter"
            )));
        }
    }

    let Some(witness) = parameters.get("witness") else {
        return Ok(None);
    };
    let witness = witness.as_object().ok_or_else(|| {
        DidWebvhWitnessValidationError::ParameterMalformed(
            "parameters.witness must be an object".to_owned(),
        )
    })?;
    if witness.is_empty() {
        return Ok(None);
    }
    if witness.len() != 2
        || !witness.contains_key("threshold")
        || !witness.contains_key("witnesses")
    {
        return Err(DidWebvhWitnessValidationError::ParameterMalformed(
            "parameters.witness is closed and requires only threshold and witnesses".to_owned(),
        ));
    }
    let threshold = witness
        .get("threshold")
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            DidWebvhWitnessValidationError::ParameterMalformed(
                "parameters.witness.threshold must be a positive integer".to_owned(),
            )
        })?;
    let entries = witness
        .get("witnesses")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            DidWebvhWitnessValidationError::ParameterMalformed(
                "parameters.witness.witnesses must be an array".to_owned(),
            )
        })?;
    if entries.is_empty() || threshold > entries.len() {
        return Err(DidWebvhWitnessValidationError::ParameterMalformed(
            "witness threshold must be within 1..=witnesses.length".to_owned(),
        ));
    }

    let mut witnesses = Vec::with_capacity(entries.len());
    let mut unique = std::collections::BTreeSet::new();
    for entry in entries {
        let entry = entry.as_object().ok_or_else(|| {
            DidWebvhWitnessValidationError::ParameterMalformed(
                "each witness must be an object containing only id".to_owned(),
            )
        })?;
        if entry.len() != 1 || !entry.contains_key("id") {
            return Err(DidWebvhWitnessValidationError::ParameterMalformed(
                "each witness object is closed and requires only id".to_owned(),
            ));
        }
        let id = entry.get("id").and_then(Value::as_str).ok_or_else(|| {
            DidWebvhWitnessValidationError::ParameterMalformed(
                "witness id must be a string".to_owned(),
            )
        })?;
        let key = id.strip_prefix("did:key:").ok_or_else(|| {
            DidWebvhWitnessValidationError::ParameterMalformed(
                "witness id must be a did:key".to_owned(),
            )
        })?;
        if key.is_empty() || key.contains('#') || key.contains(':') {
            return Err(DidWebvhWitnessValidationError::ParameterMalformed(
                "witness id must be a canonical did:key without a fragment".to_owned(),
            ));
        }
        let bytes = arkret_canonical::decode_ed25519_multibase(key).map_err(|error| {
            DidWebvhWitnessValidationError::ParameterMalformed(format!(
                "witness did:key is not a decodable Ed25519 key: {error}"
            ))
        })?;
        if ed25519_dalek::VerifyingKey::from_bytes(&bytes).is_err() {
            return Err(DidWebvhWitnessValidationError::ParameterMalformed(
                "witness is not a valid Ed25519 public key".into(),
            ));
        }
        if !unique.insert(id) {
            return Err(DidWebvhWitnessValidationError::ParameterMalformed(
                "witness ids must be unique".to_owned(),
            ));
        }
        witnesses.push(id.to_owned());
    }

    Ok(Some(DidWebvhWitnessPolicy {
        threshold,
        witnesses,
    }))
}

/// Verify signers of one original record. The threshold is checked only
/// against the cumulative approval set of the verified published log.
pub fn verify_did_webvh_witness_record(
    version_id: &str,
    policy: &DidWebvhWitnessPolicy,
    record: &Value,
) -> std::result::Result<VerifiedDidWebvhWitnessSet, DidWebvhWitnessValidationError> {
    if record.get("versionId").and_then(Value::as_str) != Some(version_id) {
        return Err(DidWebvhWitnessValidationError::ProofInvalid(
            "record version mismatch".into(),
        ));
    }
    let record_object = record.as_object().ok_or_else(|| {
        DidWebvhWitnessValidationError::ProofInvalid(
            "witness proof record must be an object".to_owned(),
        )
    })?;
    if record_object.len() != 2
        || !record_object.contains_key("versionId")
        || !record_object.contains_key("proof")
    {
        return Err(DidWebvhWitnessValidationError::ProofInvalid(
            "witness proof record is closed and requires only versionId and proof".to_owned(),
        ));
    }
    let proofs = record
        .get("proof")
        .and_then(Value::as_array)
        .filter(|proofs| !proofs.is_empty())
        .ok_or_else(|| {
            DidWebvhWitnessValidationError::ProofInvalid("missing or empty proof".into())
        })?;
    if proofs.len() > policy.witnesses.len() {
        return Err(DidWebvhWitnessValidationError::ProofInvalid(
            "more proofs than authorized witnesses".into(),
        ));
    }
    let mut verified = std::collections::BTreeSet::new();
    for proof in proofs {
        let verification_method = proof
            .get("verificationMethod")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                DidWebvhWitnessValidationError::ProofInvalid(
                    "witness proof is missing verificationMethod".to_owned(),
                )
            })?;
        let (method, fragment) = verification_method.split_once('#').ok_or_else(|| {
            DidWebvhWitnessValidationError::ProofInvalid(
                "witness verificationMethod must use did:key:<key>#<key>".to_owned(),
            )
        })?;
        let key = method.strip_prefix("did:key:").ok_or_else(|| {
            DidWebvhWitnessValidationError::ProofInvalid(
                "witness verificationMethod must be a did:key".to_owned(),
            )
        })?;
        if key != fragment {
            return Err(DidWebvhWitnessValidationError::ProofInvalid(
                "witness verificationMethod fragment must equal its did:key material".to_owned(),
            ));
        }
        if !policy.witnesses.iter().any(|witness| witness == method) {
            return Err(DidWebvhWitnessValidationError::ProofInvalid(format!(
                "unlisted witness signer {method}"
            )));
        }
        if verified.contains(method) {
            return Err(DidWebvhWitnessValidationError::ProofInvalid(format!(
                "duplicate witness proof signer {method}"
            )));
        }
        verify_webvh_proof(record, proof, key)
            .map_err(|error| DidWebvhWitnessValidationError::ProofInvalid(error.to_string()))?;
        verified.insert(method.to_owned());
    }
    Ok(VerifiedDidWebvhWitnessSet {
        version_id: version_id.to_owned(),
        threshold: policy.threshold,
        verified_witnesses: verified.into_iter().collect(),
    })
}

/// Verify controller history and all applicable method-native witness proofs.
///
/// `did-witness.json` is a JSON array. Each item binds one `versionId` and
/// carries Data Integrity proofs over that item with `proof` removed.
pub fn verify_did_webvh_v1_chain_and_witness_bytes(
    did: &Did,
    log_bytes: &[u8],
    witness_bytes: Option<&[u8]>,
) -> std::result::Result<VerifiedDidWebvhWitnessLog, DidWebvhWitnessValidationError> {
    let verified = verify_did_webvh_v1_online_history_bytes(did, log_bytes, witness_bytes)?;
    if verified.log.entries.last().is_some_and(webvh_is_terminal) {
        return Err(webvh_revoked().into());
    }
    Ok(verified)
}

/// Verify the entire online publication including a terminal entry. The
/// caller must still project the requested time and reject a revoked cut.
pub fn verify_did_webvh_v1_online_history_bytes(
    did: &Did,
    log_bytes: &[u8],
    witness_bytes: Option<&[u8]>,
) -> std::result::Result<VerifiedDidWebvhWitnessLog, DidWebvhWitnessValidationError> {
    let raw = parse_did_webvh_json_lines(log_bytes)?;
    let log = verified_native_log(did, &raw, false, true)?;
    online_witness_bytes(log, witness_bytes)
}

fn online_witness_bytes(
    log: VerifiedDidWebvhLog,
    bytes: Option<&[u8]>,
) -> WitnessResult<VerifiedDidWebvhWitnessLog> {
    let records = match bytes {
        None => Vec::new(),
        Some(bytes) => {
            let parsed = arkret_canonical::parse_json_rejecting_duplicate_keys_within(
                bytes,
                DID_WEB_MAX_DOCUMENT_BYTES * 32,
            )
            .map_err(|_| DidWebvhWitnessValidationError::ProofsUnavailable {
                version_id: log.head_version_id.clone(),
            })?;
            let Value::Array(records) = parsed else {
                return Err(DidWebvhWitnessValidationError::ProofInvalid(
                    "expected witness array".into(),
                ));
            };
            records
        }
    };
    verify_witness_sets_for_log(log, &records, WitnessSource::Online)
}

/// Validate online observations, discarding unpublished candidate records only.
pub fn verify_did_webvh_v1_online_witness_records(
    did: &Did,
    raw_entries: &[Value],
    witness_records: &[Value],
) -> WitnessResult<VerifiedDidWebvhWitnessLog> {
    let log = verified_native_log(did, raw_entries, false, false)?;
    verify_witness_sets_for_log(log, witness_records, WitnessSource::Online)
}

/// Frozen service evidence cannot rely on records outside its own prefix.
pub fn verify_did_webvh_v1_chain_and_witness_records(
    did: &Did,
    raw_entries: &[Value],
    witness_records: &[Value],
) -> WitnessResult<VerifiedDidWebvhWitnessLog> {
    let log = verified_native_log(did, raw_entries, false, false)?;
    verify_witness_sets_for_log(log, witness_records, WitnessSource::Frozen)
}

/// Verify a complete principal-profile WebVH history together with the exact
/// `did-witness.json` records an immutable evidence object already carries.
///
/// This is the in-memory sibling of
/// [`verify_did_webvh_v1_chain_and_witness_bytes`]: the caller holds decoded
/// entries and records rather than fetched bytes, so no transport is involved
/// and the whole check is offline. Pre-rotation commitments are required, which
/// is what separates a human principal anchor from a single-head service DID.
pub fn verify_did_webvh_v1_log_and_witness_records(
    did: &Did,
    raw_entries: &[Value],
    witness_records: &[Value],
) -> std::result::Result<VerifiedDidWebvhWitnessLog, DidWebvhWitnessValidationError> {
    let log = verified_native_log(did, raw_entries, true, true)?;
    let verified = verify_witness_sets_for_log(log, witness_records, WitnessSource::Frozen)?;
    if verified.log.entries.last().is_some_and(webvh_is_terminal) {
        return Err(webvh_revoked().into());
    }
    Ok(verified)
}

/// Select historical state only after verifying the full original controller
/// and applicable witness histories, including any signed terminal entry.
pub fn verify_did_webvh_v1_history_and_witness_records_at(
    did: &Did,
    raw_entries: &[Value],
    witness_records: &[Value],
    at: Timestamp,
    principal_profile: bool,
) -> std::result::Result<VerifiedDidWebvhWitnessLog, DidWebvhWitnessValidationError> {
    let native = verified_native_log(did, raw_entries, principal_profile, true)?;
    let mut verified = verify_witness_sets_for_log(native, witness_records, WitnessSource::Frozen)?;
    verified.log = project_webvh_history(verified.log, at)?;
    verified.witness_sets.retain(|proof| {
        verified
            .log
            .entries
            .iter()
            .any(|entry| entry.version_id == proof.version_id)
    });
    Ok(verified)
}

type WitnessResult<T> = std::result::Result<T, DidWebvhWitnessValidationError>;

#[derive(Clone, Copy)]
enum WitnessSource {
    Online,
    Frozen,
    #[cfg(any(feature = "extension-realm-actor", test))]
    Plan(usize),
}

impl VerifiedDidWebvhLog {
    fn witness_policies(
        &self,
    ) -> WitnessResult<Vec<Option<std::sync::Arc<DidWebvhWitnessPolicy>>>> {
        let mut policies = Vec::with_capacity(self.entries.len());
        let mut active = None;
        for (index, entry) in self.entries.iter().enumerate() {
            let declared =
                parse_did_webvh_witness_policy(&entry.parameters)?.map(std::sync::Arc::new);
            policies.push(if index == 0 {
                declared.clone()
            } else {
                active.clone()
            });
            if entry.parameters.get("witness").is_some() {
                // An explicit empty object disables witnesses only for the next entry.
                active = declared;
            }
        }
        Ok(policies)
    }

    /// True if any entry in this published chain requires witness evidence.
    pub fn requires_witnesses(&self) -> WitnessResult<bool> {
        Ok(self.witness_policies()?.iter().any(Option::is_some))
    }
}

#[cfg(any(feature = "extension-realm-actor", test))]
pub(crate) fn verify_recovery_witnesses(
    log: VerifiedDidWebvhLog,
    records: &[Value],
    accepted_len: usize,
) -> WitnessResult<()> {
    verify_witness_sets_for_log(log, records, WitnessSource::Plan(accepted_len)).map(|_| ())
}

fn verify_witness_sets_for_log(
    log: VerifiedDidWebvhLog,
    records: &[Value],
    source: WitnessSource,
) -> WitnessResult<VerifiedDidWebvhWitnessLog> {
    use DidWebvhWitnessValidationError::{ProofInvalid, ProofsUnavailable, ThresholdNotMet};
    let policies = log.witness_policies()?;
    let cutoff = match source {
        #[cfg(any(feature = "extension-realm-actor", test))]
        WitnessSource::Plan(n) if n == 0 || n > policies.len() => {
            return Err(ProofInvalid("invalid recovery cutoff".into()));
        }
        #[cfg(any(feature = "extension-realm-actor", test))]
        WitnessSource::Plan(n) => n,
        _ => policies.len(),
    };
    let mut by_version = BTreeMap::new();
    for (position, record) in records.iter().enumerate() {
        let id = record
            .get("versionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProofInvalid("missing witness versionId".into()))?;
        if record.as_object().is_none_or(|o| o.len() != 2)
            || record
                .get("proof")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
            || by_version.insert(id, (position, record)).is_some()
        {
            return Err(ProofInvalid(format!(
                "malformed or repeated witness record for {id}"
            )));
        }
    }

    // Authenticate each original at its own version before considering any votes.
    let mut matched_witness_records = Vec::new();
    let mut direct = BTreeMap::new();
    let mut expected_index = 0;
    for (i, entry) in log.entries.iter().enumerate() {
        let Some((position, record)) = by_version.remove(entry.version_id.as_str()) else {
            continue;
        };
        if !matches!(source, WitnessSource::Online) && expected_index != position {
            return Err(ProofInvalid(
                "frozen witness records must follow publication order".into(),
            ));
        }
        expected_index += 1;
        let Some(policy) = &policies[i] else {
            return Err(ProofInvalid(
                "record for a version with no effective witnesses".into(),
            ));
        };
        let signed = verify_did_webvh_witness_record(&entry.version_id, policy, record)?;
        if i < cutoff {
            direct.insert(i, signed.verified_witnesses);
            matched_witness_records.push(record.clone());
        }
    }
    if !matches!(source, WitnessSource::Online) && !by_version.is_empty() {
        return Err(ProofInvalid("witness record outside frozen log".into()));
    }

    // A reverse suffix union deduplicates signers across versions. Never add
    // votes from a planned successor, or count keys outside this entry's list.
    let mut suffix = std::collections::BTreeSet::new();
    let mut witness_sets = Vec::new();
    for i in (0..cutoff).rev() {
        let Some(policy) = &policies[i] else { continue };
        if let Some(signers) = direct.remove(&i) {
            suffix.extend(signers);
        }
        let version_id = log.entries[i].version_id.clone();
        if suffix.is_empty() {
            return Err(ProofsUnavailable { version_id });
        }
        let mut verified_witnesses: Vec<_> = policy
            .witnesses
            .iter()
            .filter(|id| suffix.contains(*id))
            .cloned()
            .collect();
        verified_witnesses.sort();
        if verified_witnesses.len() < policy.threshold {
            return Err(ThresholdNotMet {
                version_id,
                required: policy.threshold,
                verified: verified_witnesses.len(),
            });
        }
        witness_sets.push(VerifiedDidWebvhWitnessSet {
            version_id,
            threshold: policy.threshold,
            verified_witnesses,
        });
    }
    witness_sets.reverse();
    Ok(VerifiedDidWebvhWitnessLog {
        log,
        witness_sets,
        matched_witness_records,
    })
}

/// Verify a fetched current DID document against a complete WebVH log without
/// imposing a transport or host policy. Callers that already trust a
/// configured same-origin service can use this after applying their own URL,
/// SSRF, content-type, and response-size checks. The document id, WebVH SCID,
/// proofs, hash chain, and exact canonical equality with the verified log head
/// are still enforced here.
pub fn verify_did_webvh_document_and_log_bytes(
    did: &Did,
    document_bytes: &[u8],
    log_bytes: &[u8],
) -> Result<W3cDidDocument> {
    let verified = verify_did_webvh_v1_chain_and_witness_bytes(did, log_bytes, None)
        .map_err(|e| IdentityError::Protocol(e.to_string()))?;
    verified_document(did, document_bytes, &verified.log.head_state)
}

fn verified_document(did: &Did, document_bytes: &[u8], head: &Value) -> Result<W3cDidDocument> {
    let document: W3cDidDocument = serde_json::from_value(
        arkret_canonical::parse_json_rejecting_duplicate_keys_within(
            document_bytes,
            DID_WEB_MAX_DOCUMENT_BYTES,
        )?,
    )?;
    if document.id != *did {
        return Err(IdentityError::Protocol(
            "did:webvh document id mismatch".to_owned(),
        ));
    }
    document.validate()?;
    verify_document_matches_webvh_head(&document, head)?;
    Ok(document)
}

fn parse_did_webvh_json_lines(bytes: &[u8]) -> Result<Vec<Value>> {
    if bytes.len() > DID_WEB_MAX_DOCUMENT_BYTES * 32 {
        return Err(IdentityError::Protocol(
            "did:webvh log exceeds maximum size".into(),
        ));
    }
    let mut raw_entries = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        raw_entries
            .push(arkret_canonical::parse_json_rejecting_duplicate_keys_within(line, bytes.len())?);
    }
    Ok(raw_entries)
}

/// Fail-closed verification of the entire current-entry/pre-rotation/spent-key
/// model. Every entry explicitly declares and is signed by its current root
/// key; after inception that key must match the previous entry's commitment,
/// and a previously activated root key can never become active again.
pub fn verify_did_webvh_v1_log(did: &Did, raw_entries: &[Value]) -> Result<VerifiedDidWebvhLog> {
    verify_did_webvh_v1_internal(did, raw_entries, true, None, false)
}

/// Verify generic WebVH SCID/hash-chain/proof/current-key integrity. Rotation
/// requires the previous entry's pre-rotation commitment, while a single-head
/// service or organization DID need not advertise a future key.
pub fn verify_did_webvh_v1_chain(did: &Did, raw_entries: &[Value]) -> Result<VerifiedDidWebvhLog> {
    verify_did_webvh_v1_internal(did, raw_entries, false, None, false)
}

/// Resolve the verified native log state at an explicit historical cut. Callers
/// must still validate all applicable witness material for their role.
pub fn verify_did_webvh_v1_history_at(
    did: &Did,
    raw_entries: &[Value],
    at: Timestamp,
    principal_profile: bool,
) -> Result<VerifiedDidWebvhLog> {
    verify_did_webvh_v1_internal(did, raw_entries, principal_profile, Some(at), false)
}

fn webvh_is_terminal(entry: &DidWebvhLogEntry) -> bool {
    entry.parameters.get("deactivated").and_then(Value::as_bool) == Some(true)
}

fn webvh_revoked() -> IdentityError {
    arkret_wire::WireError::ProtocolCode {
        code: arkret_wire::ErrorCode::DidRevoked,
        message: "did:webvh is deactivated".into(),
    }
    .into()
}

fn verify_did_webvh_v1_internal(
    did: &Did,
    raw_entries: &[Value],
    principal_profile: bool,
    historical_at: Option<Timestamp>,
    allow_terminal_result: bool,
) -> Result<VerifiedDidWebvhLog> {
    verify_witness_parameters(raw_entries).map_err(|e| IdentityError::Protocol(e.to_string()))?;
    verify_controller_history(
        did,
        raw_entries,
        principal_profile,
        historical_at,
        allow_terminal_result,
    )
}

fn verify_witness_parameters(raw_entries: &[Value]) -> WitnessResult<()> {
    for entry in raw_entries {
        if let Some(params) = entry.get("parameters") {
            parse_did_webvh_witness_policy(params)?;
        }
    }
    Ok(())
}

fn verified_native_log(
    did: &Did,
    entries: &[Value],
    principal: bool,
    allow_terminal: bool,
) -> WitnessResult<VerifiedDidWebvhLog> {
    verify_witness_parameters(entries)?;
    Ok(verify_controller_history(
        did,
        entries,
        principal,
        None,
        allow_terminal,
    )?)
}

fn verify_controller_history(
    did: &Did,
    raw_entries: &[Value],
    principal_profile: bool,
    historical_at: Option<Timestamp>,
    allow_terminal_result: bool,
) -> Result<VerifiedDidWebvhLog> {
    if did.method() != "webvh" {
        return Err(IdentityError::Protocol("DID is not did:webvh".to_owned()));
    }
    let scid = did_webvh_scid(did)
        .ok_or_else(|| IdentityError::Protocol("did:webvh DID has no SCID".to_owned()))?;
    if raw_entries.is_empty() {
        return Err(IdentityError::Protocol("did:webvh log is empty".to_owned()));
    }

    let entries = raw_entries
        .iter()
        .cloned()
        .map(serde_json::from_value)
        .collect::<std::result::Result<Vec<DidWebvhLogEntry>, _>>()?;
    if derive_webvh_scid(&scid, &raw_entries[0])? != scid {
        return Err(IdentityError::Protocol(
            "did:webvh SCID does not derive from initial entry".to_owned(),
        ));
    }

    let mut spent_keys = std::collections::BTreeSet::new();
    let mut previous_version_id: Option<&str> = None;
    let mut previous_next_hashes: Option<Vec<String>> = None;
    let mut active_update_keys = Vec::new();
    let mut effective_portable = false;
    let mut previous_state_id: Option<String> = None;

    for (index, (entry, raw)) in entries.iter().zip(raw_entries).enumerate() {
        let expected_sequence = index as u64 + 1;
        let (sequence, _) = entry.version_id.split_once('-').ok_or_else(|| {
            IdentityError::Protocol("did:webvh entry has malformed versionId".to_owned())
        })?;
        if sequence.parse::<u64>().ok() != Some(expected_sequence)
            || (sequence.len() > 1 && sequence.starts_with('0'))
        {
            return Err(IdentityError::Protocol(
                "did:webvh entry versions are not sequential".to_owned(),
            ));
        }
        if (index == 0 || entry.parameters.get("scid").is_some())
            && entry.parameters.get("scid").and_then(Value::as_str) != Some(scid.as_str())
        {
            return Err(IdentityError::Protocol(
                "did:webvh log entry SCID does not match DID".to_owned(),
            ));
        }
        if (index == 0 || entry.parameters.get("method").is_some())
            && entry.parameters.get("method").and_then(Value::as_str) != Some("did:webvh:1.0")
        {
            return Err(IdentityError::Protocol(
                "did:webvh log entry method must be did:webvh:1.0".to_owned(),
            ));
        }
        if index > 0 && entry.version_created_at < entries[index - 1].version_created_at {
            return Err(IdentityError::Protocol(
                "did:webvh versionTime regresses".to_owned(),
            ));
        }
        let parameters = entry.parameters.as_object().expect("validated above");
        let successor_effective_portable =
            arkret_wire::did_webvh_v1_effective_portable(effective_portable, parameters)?;
        let state_id = entry
            .state
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| IdentityError::Protocol("did:webvh log state omits id".to_owned()))?;
        let typed_state_id = Did::new(state_id.to_owned())?;
        if typed_state_id.method() != "webvh"
            || did_webvh_scid(&typed_state_id).as_deref() != Some(scid.as_str())
        {
            return Err(IdentityError::Protocol(
                "did:webvh portable state id changes method or SCID".to_owned(),
            ));
        }
        if let Some(previous_state_id) = previous_state_id.as_deref()
            && state_id != previous_state_id
        {
            if !effective_portable {
                return Err(arkret_wire::WireError::ProtocolCode {
                    code: arkret_wire::ErrorCode::DidMethodSuccessorInvalid,
                    message:
                        "did:webvh rename requires portable=true in its predecessor effective state"
                            .to_owned(),
                }
                .into());
            }
            let links_predecessor = entry
                .state
                .get("alsoKnownAs")
                .and_then(Value::as_array)
                .is_some_and(|aliases| {
                    aliases
                        .iter()
                        .any(|alias| alias.as_str() == Some(previous_state_id))
                });
            if !links_predecessor {
                return Err(arkret_wire::WireError::ProtocolCode {
                    code: arkret_wire::ErrorCode::DidMethodSuccessorInvalid,
                    message:
                        "did:webvh renamed state must include its direct predecessor in alsoKnownAs"
                            .to_owned(),
                }
                .into());
            }
        }
        let previous_anchor = previous_version_id.unwrap_or(scid.as_str());
        verify_webvh_entry_hash(&entry.version_id, previous_anchor, raw)?;

        let deactivated = match parameters.get("deactivated") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) => true,
            _ => {
                return Err(IdentityError::Protocol(
                    "param_invalid: WebVH deactivated must be boolean".into(),
                ));
            }
        };
        if deactivated {
            if index == 0
                || index + 1 != entries.len()
                || entry.version_created_at <= entries[index - 1].version_created_at
            {
                return Err(IdentityError::Protocol(
                    "invalid terminal WebVH deactivation entry".into(),
                ));
            }
        }
        let prerotation = previous_next_hashes
            .as_ref()
            .is_some_and(|keys| !keys.is_empty());
        let current_keys = if deactivated && !prerotation && !parameters.contains_key("updateKeys")
        {
            active_update_keys.clone()
        } else {
            webvh_update_keys(&entry.parameters)?
        };
        if prerotation
            && deactivated
            && (current_keys.is_empty() || !parameters.contains_key("nextKeyHashes"))
        {
            return Err(IdentityError::Protocol(
                "terminal WebVH entry requires explicit committed update keys while pre-rotation is active".into(),
            ));
        }
        if current_keys.is_empty() && !deactivated {
            return Err(IdentityError::Protocol(
                "did:webvh entry must explicitly declare updateKeys".to_owned(),
            ));
        }
        ensure_unique_webvh_values("updateKeys", &current_keys)?;
        for key in &current_keys {
            arkret_canonical::decode_ed25519_multibase(key).map_err(|error| {
                IdentityError::Protocol(format!("did:webvh update key is not Ed25519: {error}"))
            })?;
            if spent_keys.contains(key)
                && !(deactivated && !prerotation && active_update_keys.contains(key))
            {
                return Err(IdentityError::Protocol(
                    "did:webvh spent update key cannot become active again".to_owned(),
                ));
            }
        }
        if index > 0 && previous_next_hashes.is_none() {
            return Err(IdentityError::Protocol(
                "did:webvh rotation has no previous nextKeyHashes authorization".to_owned(),
            ));
        }
        if let Some(committed_hashes) = &previous_next_hashes
            && (!deactivated || prerotation)
        {
            for key in &current_keys {
                let commitment = webvh_multihash_base58(key.as_bytes());
                if !committed_hashes.contains(&commitment) {
                    return Err(IdentityError::Protocol(
                        "did:webvh current update key was not committed by the previous entry"
                            .to_owned(),
                    ));
                }
            }
        }
        if principal_profile && !deactivated {
            let forbidden_roots = spent_keys
                .iter()
                .chain(current_keys.iter())
                .map(String::as_str)
                .collect::<Vec<_>>();
            arkret_signatures::webvh::validate_principal_did_document_profile(
                state_id,
                &entry.state,
                &forbidden_roots,
            )
            .map_err(|error| {
                IdentityError::Protocol(format!("invalid principal DID profile: {error}"))
            })?;
        }

        if entry.proof.is_empty() {
            return Err(IdentityError::Protocol(
                "did:webvh entry is missing its proof".to_owned(),
            ));
        }
        let signing_keys = if deactivated && !prerotation {
            &active_update_keys
        } else {
            &current_keys
        };
        if entry.proof.len() > signing_keys.len() {
            return Err(IdentityError::Protocol(
                "more proofs than authorized keys".into(),
            ));
        }
        let mut methods = std::collections::BTreeSet::new();
        for proof in &entry.proof {
            let verification_method = proof
                .get("verificationMethod")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    IdentityError::Protocol("did:webvh proof missing verificationMethod".to_owned())
                })?;
            let key_multibase = webvh_verification_method_key(verification_method);
            let exact_method = format!("did:key:{key_multibase}#{key_multibase}");
            if verification_method != exact_method || !methods.insert(verification_method) {
                return Err(IdentityError::Protocol(
                    "did:webvh proof verificationMethod is not canonical did:key form".to_owned(),
                ));
            }
            if !signing_keys.contains(&key_multibase) {
                return Err(IdentityError::Protocol(
                    "did:webvh proof key is not active in the current entry".to_owned(),
                ));
            }
            verify_webvh_proof(raw, proof, &key_multibase)?;
        }

        let next_hashes = webvh_next_key_hashes(&entry.parameters)?;
        let prerotation_exit_for_terminal = prerotation
            && parameters
                .get("nextKeyHashes")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
            && index + 2 == entries.len()
            && entries[index + 1]
                .parameters
                .get("deactivated")
                .and_then(Value::as_bool)
                == Some(true);
        if principal_profile
            && !deactivated
            && next_hashes.is_empty()
            && !prerotation_exit_for_terminal
        {
            return Err(IdentityError::Protocol(
                "did:webvh principal entry must declare nextKeyHashes".to_owned(),
            ));
        }
        ensure_unique_webvh_values("nextKeyHashes", &next_hashes)?;
        for activated_key in spent_keys.iter().chain(current_keys.iter()) {
            let activated_commitment = webvh_multihash_base58(activated_key.as_bytes());
            if next_hashes.contains(&activated_commitment) {
                return Err(IdentityError::Protocol(
                    "did:webvh nextKeyHashes cannot recommit an activated or spent update key"
                        .to_owned(),
                ));
            }
        }

        spent_keys.extend(current_keys.iter().cloned());
        active_update_keys = current_keys;
        previous_next_hashes = Some(next_hashes);
        previous_version_id = Some(&entry.version_id);
        previous_state_id = Some(state_id.to_owned());
        effective_portable = successor_effective_portable;
    }

    let head = entries.last().expect("non-empty checked above");
    if previous_state_id.as_deref() != Some(did.as_str()) {
        return Err(IdentityError::Protocol(
            "did:webvh resolved DID does not match the current log head id".to_owned(),
        ));
    }
    if webvh_is_terminal(head)
        && !allow_terminal_result
        && historical_at.is_none_or(|at| at >= head.version_created_at)
    {
        return Err(webvh_revoked());
    }
    let log = VerifiedDidWebvhLog {
        raw_entries: raw_entries.to_vec(),
        entries: entries.clone(),
        head_version_id: head.version_id.clone(),
        head_state: head.state.clone(),
        active_update_keys,
    };
    match historical_at {
        Some(at) => project_webvh_history(log, at),
        None => Ok(log),
    }
}

fn project_webvh_history(
    mut log: VerifiedDidWebvhLog,
    at: Timestamp,
) -> Result<VerifiedDidWebvhLog> {
    if log
        .entries
        .last()
        .is_some_and(|head| webvh_is_terminal(head) && at >= head.version_created_at)
    {
        return Err(webvh_revoked());
    }
    let index = log
        .entries
        .iter()
        .rposition(|entry| entry.version_created_at <= at)
        .ok_or_else(|| {
            IdentityError::Protocol("no accepted WebVH history at requested time".into())
        })?;
    let selected = &log.entries[index];
    log.head_version_id = selected.version_id.clone();
    log.head_state = selected.state.clone();
    log.active_update_keys = webvh_update_keys(&selected.parameters)?;
    log.raw_entries.truncate(index + 1);
    log.entries.truncate(index + 1);
    Ok(log)
}

fn verify_document_matches_webvh_head(document: &W3cDidDocument, head_state: &Value) -> Result<()> {
    let document_value = serde_json::to_value(document)?;
    let document_bytes = arkret_canonical::canonical::canonical_json_bytes(&document_value)
        .map_err(|error| {
            IdentityError::Protocol(format!("did:webvh document canonicalization: {error}"))
        })?;
    let head_bytes =
        arkret_canonical::canonical::canonical_json_bytes(head_state).map_err(|error| {
            IdentityError::Protocol(format!("did:webvh head canonicalization: {error}"))
        })?;
    if document_bytes != head_bytes {
        return Err(IdentityError::Protocol(
            "did:webvh did.json does not match the verified log head state".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_unique_webvh_values(field: &str, values: &[String]) -> Result<()> {
    let unique = values.iter().collect::<std::collections::BTreeSet<_>>();
    if unique.len() != values.len() {
        return Err(IdentityError::Protocol(format!(
            "did:webvh {field} contains duplicate values"
        )));
    }
    Ok(())
}

/// Recursively replace every string occurrence of `scid` with the
/// `{SCID}` placeholder inside `value`. `did:webvh` derives the SCID over
/// the initial entry with all SCID references blanked to this placeholder.
/// Derive the SCID from the initial log entry: replace SCID references
/// with `{SCID}`, also blank the `versionId` to the placeholder, drop the
/// `proof`, JCS-canonicalize, and take the multihash/multibase digest.
///
/// The pre-image construction is the SDK's single implementation
/// (`identity-did.md` §3.4.4) so the reverse substitution here is exactly the
/// inverse of what every producer applied.
fn derive_webvh_scid(scid: &str, raw_first: &Value) -> Result<String> {
    let preliminary = arkret_signatures::webvh::skeleton::webvh_scid_preimage(raw_first, scid);
    let bytes = arkret_canonical::canonical::canonical_json_bytes(&preliminary).map_err(|e| {
        IdentityError::Protocol(format!("did:webvh SCID canonicalization failed: {e}"))
    })?;
    Ok(webvh_multihash_base58(&bytes))
}

/// Derive the did:webvh SCID from either a placeholder skeleton or a realized
/// genesis entry.
///
/// A realized entry MUST NOT retain a literal `{SCID}` (`identity-did.md`
/// §3.4.4): a producer that substituted only its skeleton-owned members leaves
/// one behind, and that entry still re-derives its own SCID successfully, so
/// the residue is the only detector of the split.
pub fn derive_did_webvh_scid(raw_first: &Value) -> Result<String> {
    let scid = raw_first
        .pointer("/parameters/scid")
        .and_then(Value::as_str)
        .unwrap_or("{SCID}");
    if scid != "{SCID}"
        && arkret_signatures::webvh::skeleton::webvh_scid_placeholder_present(raw_first)
    {
        return Err(IdentityError::Protocol(
            "did:webvh entry retains a literal {SCID} placeholder after SCID substitution"
                .to_owned(),
        ));
    }
    derive_webvh_scid(scid, raw_first)
}

/// Compute the entry-hash component for a did:webvh log entry.
pub fn did_webvh_entry_hash(raw: &Value, previous_anchor: &str) -> Result<String> {
    let mut preimage = raw.clone();
    let object = preimage
        .as_object_mut()
        .ok_or_else(|| IdentityError::Protocol("did:webvh entry must be an object".to_owned()))?;
    object.remove("proof");
    object.insert(
        "versionId".to_owned(),
        Value::String(previous_anchor.to_owned()),
    );
    let bytes = arkret_canonical::canonical::canonical_json_bytes(&preimage).map_err(|error| {
        IdentityError::Protocol(format!("did:webvh entry canonicalization failed: {error}"))
    })?;
    Ok(webvh_multihash_base58(&bytes))
}

/// Verify the `versionId`'s entry-hash component. `version_id` is
/// `<sequence>-<hash>`; `prev_anchor` is the predecessor `versionId` (or the
/// SCID for the first entry). The hash MUST equal the multihash of the
/// entry canonicalized with `versionId = prev_anchor` and `proof` removed.
fn verify_webvh_entry_hash(version_id: &str, prev_anchor: &str, raw: &Value) -> Result<()> {
    let (_, declared_hash) = version_id.split_once('-').ok_or_else(|| {
        IdentityError::Protocol("did:webvh entry has malformed versionId".to_owned())
    })?;
    let mut preimage = raw.clone();
    if let Some(obj) = preimage.as_object_mut() {
        obj.remove("proof");
        obj.insert(
            "versionId".to_owned(),
            Value::String(prev_anchor.to_owned()),
        );
    }
    let bytes = arkret_canonical::canonical::canonical_json_bytes(&preimage).map_err(|e| {
        IdentityError::Protocol(format!("did:webvh entry canonicalization failed: {e}"))
    })?;
    let computed = webvh_multihash_base58(&bytes);
    if computed != declared_hash {
        return Err(IdentityError::Protocol(
            "did:webvh entry hash does not match versionId".to_owned(),
        ));
    }
    Ok(())
}

/// Verify one `eddsa-jcs-2022` Data Integrity proof over `raw_entry`.
///
/// The signing input is `SHA-256(JCS(proofConfig)) || SHA-256(JCS(doc))`,
/// where `proofConfig` is the proof object without `proofValue` and `doc`
/// is the entry without its `proof` field. `key_multibase` is the
/// `z6Mk…` Ed25519 public key the proof's `verificationMethod` names.
fn verify_webvh_proof(raw_entry: &Value, proof: &Value, key_multibase: &str) -> Result<()> {
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof")
        || proof.get("cryptosuite").and_then(Value::as_str) != Some("eddsa-jcs-2022")
        || proof.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod")
    {
        return Err(IdentityError::Protocol(
            "did:webvh proof must be an eddsa-jcs-2022 assertionMethod proof".to_owned(),
        ));
    }
    arkret_signatures::verify_eddsa_jcs_2022_proof(raw_entry, proof, key_multibase)
        .map_err(|error| IdentityError::Protocol(format!("did:webvh proof rejected: {error}")))
}

/// Verify every controller proof on one entry against its declared active
/// `updateKeys`.
pub fn verify_did_webvh_entry_controller_proofs(raw_entry: &Value) -> Result<()> {
    let parameters = raw_entry.get("parameters").ok_or_else(|| {
        IdentityError::Protocol("did:webvh entry is missing parameters".to_owned())
    })?;
    let active_keys = webvh_update_keys(parameters)?;
    if active_keys.is_empty() {
        return Err(IdentityError::Protocol(
            "did:webvh entry must explicitly declare updateKeys".to_owned(),
        ));
    }
    let proofs = raw_entry
        .get("proof")
        .and_then(Value::as_array)
        .filter(|proofs| !proofs.is_empty())
        .ok_or_else(|| {
            IdentityError::Protocol("did:webvh entry is missing its proof".to_owned())
        })?;
    if proofs.len() > active_keys.len() {
        return Err(IdentityError::Protocol(
            "more proofs than authorized keys".into(),
        ));
    }
    let mut methods = std::collections::BTreeSet::new();
    for proof in proofs {
        let verification_method = proof
            .get("verificationMethod")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                IdentityError::Protocol("did:webvh proof missing verificationMethod".to_owned())
            })?;
        let key = webvh_verification_method_key(verification_method);
        let exact_method = format!("did:key:{key}#{key}");
        if verification_method != exact_method
            || !active_keys.contains(&key)
            || !methods.insert(verification_method)
        {
            return Err(IdentityError::Protocol(
                "did:webvh proof verificationMethod is not an active canonical did:key".to_owned(),
            ));
        }
        verify_webvh_proof(raw_entry, proof, &key)?;
    }
    Ok(())
}

/// Extract a `verificationMethod`'s key portion. did:webvh uses
/// `did:key:z6Mk…#z6Mk…` form; both halves carry the same multibase key,
/// so we take the fragment when present and otherwise the method id.
fn webvh_verification_method_key(vm: &str) -> String {
    let after_fragment = vm.rsplit('#').next().unwrap_or(vm);
    // Strip a leading `did:key:` if the key sits in the method id.
    after_fragment
        .strip_prefix("did:key:")
        .unwrap_or(after_fragment)
        .to_owned()
}

/// Read the `updateKeys` multibase strings from an entry's `parameters`.
fn webvh_update_keys(parameters: &Value) -> Result<Vec<String>> {
    let Some(keys) = parameters.get("updateKeys") else {
        return Ok(Vec::new());
    };
    let array = keys.as_array().ok_or_else(|| {
        IdentityError::Protocol("did:webvh updateKeys is not an array".to_owned())
    })?;
    let mut out = Vec::with_capacity(array.len());
    for key in array {
        let s = key.as_str().ok_or_else(|| {
            IdentityError::Protocol("did:webvh updateKeys entry is not a string".to_owned())
        })?;
        arkret_canonical::decode_ed25519_multibase(s)
            .map_err(|e| IdentityError::Protocol(e.to_string()))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn webvh_next_key_hashes(parameters: &Value) -> Result<Vec<String>> {
    let Some(hashes) = parameters.get("nextKeyHashes") else {
        return Ok(Vec::new());
    };
    let hashes = hashes.as_array().ok_or_else(|| {
        IdentityError::Protocol("did:webvh nextKeyHashes is not an array".to_owned())
    })?;
    hashes
        .iter()
        .map(|hash| {
            let hash = hash.as_str().ok_or_else(|| {
                IdentityError::Protocol("did:webvh nextKeyHashes entry is not a string".to_owned())
            })?;
            let decoded = arkret_canonical::decode_base58btc(hash).map_err(|_| {
                IdentityError::Protocol("did:webvh nextKeyHashes entry is not base58btc".to_owned())
            })?;
            if decoded.len() != 34 || decoded[..2] != [0x12, 0x20] {
                return Err(IdentityError::Protocol(
                    "did:webvh nextKeyHashes entry is not a sha2-256 multihash".to_owned(),
                ));
            }
            if arkret_canonical::encode_base58btc(&decoded) != hash {
                return Err(IdentityError::Protocol(
                    "did:webvh nextKeyHashes entry is not canonical base58btc".to_owned(),
                ));
            }
            Ok(hash.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod deactivation_contract_tests {
    use super::*;

    #[test]
    fn native_webvh_deactivation_contract_cases() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/did-webvh-v1-fixture.json")
                .unwrap();
        let cases = fixture["deactivation_kats"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let did = Did::new(case["did"].as_str().unwrap().to_owned()).unwrap();
            let entries = case["entries"].as_array().unwrap();
            let error = verify_did_webvh_v1_chain(&did, entries).unwrap_err();
            match case["expected"].as_str().unwrap() {
                "deactivated" => {
                    assert_eq!(
                        error.error_code(),
                        Some(arkret_wire::ErrorCode::DidRevoked),
                        "{name}"
                    );
                    let before: Timestamp =
                        serde_json::from_value(case["historical_before"].clone()).unwrap();
                    let prefix =
                        verify_did_webvh_v1_history_at(&did, entries, before, false).unwrap();
                    assert_eq!(prefix.entries.len(), entries.len() - 1, "{name}");
                    let witnessed = verify_did_webvh_v1_history_and_witness_records_at(
                        &did,
                        entries,
                        &[],
                        before,
                        false,
                    )
                    .unwrap();
                    assert_eq!(witnessed.log, prefix, "{name}");
                    let bytes = |rows: &[Value]| {
                        rows.iter()
                            .map(Value::to_string)
                            .collect::<Vec<_>>()
                            .join("\n")
                            .into_bytes()
                    };
                    let log_url = DidWebvhResolver::log_url(&did).unwrap();
                    let response = |rows: &[Value]| DidWebvhLogHttpResponse {
                        url: log_url.clone(),
                        content_type: "application/jsonl".into(),
                        body: bytes(rows),
                    };
                    let document = || DidWebvhDocumentHttpResponse {
                        url: DidWebvhResolver::document_url(&did).unwrap(),
                        content_type: "application/did+json".into(),
                        body: serde_json::to_vec(&entries[0]["state"]).unwrap(),
                    };
                    let mut resolver = DidWebvhResolver::new();
                    resolver
                        .insert_verified(&did, document(), response(&entries[..1]), None)
                        .unwrap();
                    assert_eq!(
                        resolver
                            .insert_verified(&did, document(), response(entries), None)
                            .unwrap_err()
                            .error_code(),
                        Some(arkret_wire::ErrorCode::DidRevoked),
                        "{name}"
                    );
                    assert!(
                        resolver
                            .insert_verified(&did, document(), response(&entries[..1]), None)
                            .is_err(),
                        "{name}"
                    );
                    assert_eq!(
                        resolver.resolve_did(&did).unwrap_err().error_code(),
                        Some(arkret_wire::ErrorCode::DidRevoked),
                        "{name}"
                    );
                    assert_eq!(
                        Some(prefix.head_version_id.as_str()),
                        entries[entries.len() - 2]["versionId"].as_str(),
                        "{name}"
                    );
                    for boundary in ["terminal_at", "historical_after"] {
                        let at: Timestamp = serde_json::from_value(case[boundary].clone()).unwrap();
                        assert_eq!(
                            verify_did_webvh_v1_history_at(&did, entries, at, false)
                                .unwrap_err()
                                .error_code(),
                            Some(arkret_wire::ErrorCode::DidRevoked),
                            "{name}: {boundary}"
                        );
                    }
                }
                "invalid_under_arkret_active_key_profile" => {
                    assert_ne!(
                        error.error_code(),
                        Some(arkret_wire::ErrorCode::DidRevoked),
                        "{name}"
                    );
                    assert!(
                        error
                            .to_string()
                            .contains("entry must explicitly declare updateKeys"),
                        "{error}"
                    );
                }
                "terminal_not_final" => {
                    assert_ne!(
                        error.error_code(),
                        Some(arkret_wire::ErrorCode::DidRevoked),
                        "{name}"
                    );
                    assert!(
                        error
                            .to_string()
                            .contains("invalid terminal WebVH deactivation entry"),
                        "{error}"
                    );
                }
                other => panic!("unknown WebVH conformance case {other}"),
            }
        }
    }
}
