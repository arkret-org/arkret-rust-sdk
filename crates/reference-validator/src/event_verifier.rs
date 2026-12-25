//! Three-stage canonical Event Envelope, Schema, test-material, and Ed25519 verifier.

use std::collections::BTreeSet;
use std::path::Path;

use arkret_canonical::{
    DigestSuite, canonical_json_value_bytes, decode_ed25519_multibase, parse_canonical_json,
    sha256_bytes,
};
use arkret_event_draft::{decode_event_for_submit, validate_event_for_submit};
use arkret_identifiers::{Did, DidCoreId, EventId, TrustDomainId};
use arkret_identity::test_material::{
    PublicKeyFingerprintInput, enforce_formal_test_material_policy, is_reserved_test_did,
    public_key_fingerprint,
};
use arkret_schema_conformance::{
    EventPayloadValidatorCatalog, ProtocolSchemaRegistry, SpecArtifactBundle,
    event_payload_validator_catalog_from_spec_artifacts, schema_registry_from_spec_artifacts,
};
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::proof::verify_ed25519_event_proof_with_digest_suite;
use arkret_wire::{ActorId, Event, SchemaId, event_digest_preimage, events};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, parse_strict_json_document};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventTrustBoundary {
    FormalProduction,
    FixtureTestInputOnly,
    FormalRejected,
    Unverified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventVerificationStage {
    JcsInbound,
    SchemaAndStructural,
    CryptographicAndIdentity,
}

#[derive(Clone, Debug, Default)]
pub struct EventVerificationOptions {
    pub public_key: Option<PublicKeyMaterial>,
    pub allow_published_fixture_material: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventVerificationVerdict {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recomputed_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_kind: Option<String>,
    pub trust_boundary: EventTrustBoundary,
    pub jcs_canonical: bool,
    pub schema_valid: bool,
    pub event_id_matches_preimage: bool,
    pub signature_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_stage: Option<EventVerificationStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// Reusable three-stage Event verifier backed by an explicit spec artifacts directory.
#[derive(Clone)]
pub struct ReferenceEventVerifier {
    schema_registry: ProtocolSchemaRegistry,
    payload_catalog: EventPayloadValidatorCatalog,
    extra_denied_key_fingerprints: BTreeSet<String>,
}

impl ReferenceEventVerifier {
    pub fn from_spec_artifacts(spec_artifacts_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = spec_artifacts_dir.as_ref();
        let _bundle = SpecArtifactBundle::load(dir)?;
        let schema_registry = schema_registry_from_spec_artifacts(dir)?;
        let payload_catalog = event_payload_validator_catalog_from_spec_artifacts(dir)?;
        let extra_denied_key_fingerprints = load_registry_denied_fingerprints(dir)?;
        Ok(Self {
            schema_registry,
            payload_catalog,
            extra_denied_key_fingerprints,
        })
    }

    pub fn schema_registry(&self) -> &ProtocolSchemaRegistry {
        &self.schema_registry
    }

    pub fn payload_catalog(&self) -> &EventPayloadValidatorCatalog {
        &self.payload_catalog
    }

    pub fn is_registry_denied_key_bytes(&self, ed25519_bytes: &[u8; 32]) -> bool {
        let input = PublicKeyFingerprintInput::Ed25519Rfc8032(ed25519_bytes);
        if enforce_formal_test_material_policy(Some(&input), None, None, None).is_err() {
            return true;
        }
        public_key_fingerprint(&input)
            .ok()
            .is_some_and(|fp| self.extra_denied_key_fingerprints.contains(&fp))
    }

    /// Verify raw wire bytes through the mandatory three-stage pipeline:
    /// 1. Strict RFC 8785 JCS inbound parsing (`parse_canonical_json`).
    /// 2. Draft 2020-12 Event Envelope + kind-selected Payload Schema + typed
    ///    `decode_event_for_submit`.
    /// 3. Content-addressed `EventId` recomputation (`event_digest_preimage`), producer proof
    ///    self-consistency, `test-material-registry.json` (`AK-SDK-014`) guard, and Ed25519
    ///    verification.
    pub fn verify_event_bytes(
        &self,
        raw_bytes: &[u8],
        options: &EventVerificationOptions,
    ) -> EventVerificationVerdict {
        let parsed = match parse_canonical_json(raw_bytes) {
            Ok(parsed) => parsed,
            Err(error) => {
                return EventVerificationVerdict {
                    valid: false,
                    event_id: None,
                    recomputed_event_id: None,
                    event_kind: None,
                    trust_boundary: EventTrustBoundary::Unverified,
                    jcs_canonical: false,
                    schema_valid: false,
                    event_id_matches_preimage: false,
                    signature_valid: false,
                    failed_stage: Some(EventVerificationStage::JcsInbound),
                    reason_code: Some(reason_code_for_jcs_error(&error).to_owned()),
                    error_message: Some(error.to_string()),
                };
            }
        };
        let (_, verdict) = self.verify_parsed_canonical_document(parsed, options);
        verdict
    }

    /// Verify an already-JCS-validated Event JSON document and return the decoded `Event`
    /// alongside the structured verdict when all three stages succeed.
    pub(crate) fn verify_parsed_canonical_document(
        &self,
        envelope_doc: Value,
        options: &EventVerificationOptions,
    ) -> (Option<Event>, EventVerificationVerdict) {
        let raw_event_id = envelope_doc
            .get("event_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let raw_kind = envelope_doc
            .get("kind")
            .and_then(Value::as_str)
            .map(str::to_owned);

        // Stage 2(a): Draft 2020-12 Event Envelope schema validation.
        if let Err(error) = self
            .schema_registry
            .validate_value(SchemaId::EVENT_V1, &envelope_doc)
        {
            return (
                None,
                stage2_failure(
                    raw_event_id,
                    raw_kind,
                    "schema_violation",
                    error.to_string(),
                ),
            );
        }

        // Stage 2(b): Kind-selected Payload Schema validation.
        let Some(kind_str) = raw_kind.as_deref() else {
            return (
                None,
                stage2_failure(
                    raw_event_id,
                    raw_kind,
                    "schema_violation",
                    "Event root member 'kind' is missing or non-string".to_owned(),
                ),
            );
        };
        let Some(payload_node) = envelope_doc.get("payload") else {
            return (
                None,
                stage2_failure(
                    raw_event_id,
                    raw_kind,
                    "schema_violation",
                    "Event root member 'payload' is missing".to_owned(),
                ),
            );
        };
        if events::is_standard_event_kind(kind_str) {
            if !self.payload_catalog.has_payload_validator(kind_str) {
                let err_msg =
                    format!("standard Event kind '{kind_str}' has no active payload schema");
                return (
                    None,
                    stage2_failure(raw_event_id, raw_kind, "schema_violation", err_msg),
                );
            }
            if let Err(error) = self
                .payload_catalog
                .validate_payload(kind_str, payload_node)
            {
                return (
                    None,
                    stage2_failure(
                        raw_event_id,
                        raw_kind,
                        "schema_violation",
                        error.to_string(),
                    ),
                );
            }
        }

        // Stage 2(c): Complete typed Event root + payload admission gate.
        let event = match decode_event_for_submit(envelope_doc.clone()) {
            Ok(event) => event,
            Err(error) => {
                return (
                    None,
                    stage2_failure(
                        raw_event_id,
                        raw_kind,
                        "schema_violation",
                        error.to_string(),
                    ),
                );
            }
        };
        if let Err(error) = validate_event_for_submit(&event) {
            return (
                None,
                stage2_failure(
                    Some(event.event_id.to_string()),
                    Some(event.kind.as_str().to_owned()),
                    "schema_violation",
                    error.to_string(),
                ),
            );
        }

        // Stage 3(a): Content-addressed EventId recomputation via
        // arkret_wire::event_digest_preimage.
        let preimage = match event_digest_preimage(&envelope_doc) {
            Ok(preimage) => preimage,
            Err(error) => {
                return (
                    None,
                    stage3_failure(
                        &event,
                        None,
                        EventTrustBoundary::Unverified,
                        false,
                        false,
                        "event_digest_mismatch",
                        error.to_string(),
                    ),
                );
            }
        };
        let preimage_jcs = match canonical_json_value_bytes(&preimage) {
            Ok(bytes) => bytes,
            Err(error) => {
                return (
                    None,
                    stage3_failure(
                        &event,
                        None,
                        EventTrustBoundary::Unverified,
                        false,
                        false,
                        "event_digest_mismatch",
                        error.to_string(),
                    ),
                );
            }
        };
        let recomputed_id = EventId::from_digest(DigestSuite::Sha256, sha256_bytes(&preimage_jcs));
        let recomputed_str = recomputed_id.to_string();
        if recomputed_id != event.event_id
            || event
                .verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)
                .is_err()
        {
            return (
                None,
                stage3_failure(
                    &event,
                    Some(recomputed_str),
                    EventTrustBoundary::Unverified,
                    false,
                    false,
                    "event_digest_mismatch",
                    "EventId does not match SHA-256 over RFC 8785 JCS(event_digest_preimage)"
                        .to_owned(),
                ),
            );
        }

        if let Err(error) = event.verify_producer_proof_self_consistency(DigestSuite::Sha256) {
            return (
                None,
                stage3_failure(
                    &event,
                    Some(recomputed_str),
                    EventTrustBoundary::Unverified,
                    true,
                    false,
                    "signature_invalid",
                    error.to_string(),
                ),
            );
        }

        let Some(proof) = event.producer_proof.as_ref() else {
            return (
                None,
                stage3_failure(
                    &event,
                    Some(recomputed_str),
                    EventTrustBoundary::Unverified,
                    true,
                    false,
                    "schema_violation",
                    "Event is missing required producer_proof".to_owned(),
                ),
            );
        };
        if let Err(error) = proof.validate_production() {
            return (
                None,
                stage3_failure(
                    &event,
                    Some(recomputed_str),
                    EventTrustBoundary::Unverified,
                    true,
                    false,
                    "unsupported_signature_algorithm",
                    error.to_string(),
                ),
            );
        }

        // Stage 3(b): Resolve public key material.
        let resolved_key = match resolve_producer_public_key(proof, options.public_key.as_ref()) {
            Ok(key) => key,
            Err(message) => {
                return (
                    None,
                    stage3_failure(
                        &event,
                        Some(recomputed_str),
                        EventTrustBoundary::Unverified,
                        true,
                        false,
                        "verification_key_unavailable",
                        message,
                    ),
                );
            }
        };
        let key_bytes = match resolved_key.ed25519_bytes() {
            Ok(bytes) => bytes,
            Err(error) => {
                return (
                    None,
                    stage3_failure(
                        &event,
                        Some(recomputed_str),
                        EventTrustBoundary::Unverified,
                        true,
                        false,
                        "signature_invalid",
                        error.to_string(),
                    ),
                );
            }
        };

        // Stage 3(c): Ed25519 cryptographic signature verification.
        if let Err(error) = verify_ed25519_event_proof_with_digest_suite(
            proof,
            &preimage_jcs,
            &event.actor_id,
            &resolved_key,
            DigestSuite::Sha256,
        ) {
            return (
                None,
                stage3_failure(
                    &event,
                    Some(recomputed_str),
                    EventTrustBoundary::Unverified,
                    true,
                    false,
                    "signature_invalid",
                    error.to_string(),
                ),
            );
        }

        // Stage 3(d): Public test signing material & reserved identifier guard (AK-SDK-014).
        let matched_test_material = self.detect_test_material(&event, proof, &key_bytes);
        if matched_test_material && !options.allow_published_fixture_material {
            return (
                None,
                stage3_failure(
                    &event,
                    Some(recomputed_str),
                    EventTrustBoundary::FormalRejected,
                    true,
                    true,
                    "test_signing_material_denied",
                    "published conformance test key or reserved test identifier rejected on formal verification path".to_owned(),
                ),
            );
        }

        let trust_boundary = if matched_test_material {
            EventTrustBoundary::FixtureTestInputOnly
        } else {
            EventTrustBoundary::FormalProduction
        };

        let verdict = EventVerificationVerdict {
            valid: true,
            event_id: Some(event.event_id.to_string()),
            recomputed_event_id: Some(recomputed_str),
            event_kind: Some(event.kind.as_str().to_owned()),
            trust_boundary,
            jcs_canonical: true,
            schema_valid: true,
            event_id_matches_preimage: true,
            signature_valid: true,
            failed_stage: None,
            reason_code: None,
            error_message: None,
        };
        (Some(event), verdict)
    }

    fn detect_test_material(
        &self,
        event: &Event,
        proof: &arkret_wire::ProducerEventProof,
        key_bytes: &[u8; 32],
    ) -> bool {
        let did = proof
            .verification_method
            .as_str()
            .split_once('#')
            .and_then(|(base, _)| Did::new(base.to_owned()).ok());
        let domain_trust = proof
            .domain
            .as_deref()
            .and_then(|dom| TrustDomainId::new(dom.to_owned()).ok())
            .or_else(|| extract_realm_create_trust_domain(event));

        let fp_input = PublicKeyFingerprintInput::Ed25519Rfc8032(key_bytes);
        if enforce_formal_test_material_policy(
            Some(&fp_input),
            did.as_ref(),
            Some(&proof.verification_method),
            domain_trust.as_ref(),
        )
        .is_err()
        {
            return true;
        }
        if let Ok(fp) = public_key_fingerprint(&fp_input)
            && self.extra_denied_key_fingerprints.contains(&fp)
        {
            return true;
        }
        actor_uses_reserved_test_core(&event.actor_id)
            || event
                .executed_by
                .as_ref()
                .is_some_and(actor_uses_reserved_test_core)
    }
}

fn actor_uses_reserved_test_core(actor: &ActorId) -> bool {
    let check_core = |core: &DidCoreId| -> bool {
        if let Some(scid) = core.as_str().strip_prefix("ak:did_core:webvh:") {
            let synthetic = format!("did:webvh:{scid}:probe.invalid");
            if let Ok(did) = Did::new(synthetic) {
                return is_reserved_test_did(&did);
            }
        }
        false
    };
    match actor {
        ActorId::Account { account_id } => {
            check_core(&account_id.principal_id) || check_core(&account_id.station_id)
        }
        ActorId::Service { service_id } => check_core(service_id),
        _ => actor.signing_principal_id().is_some_and(check_core),
    }
}

fn extract_realm_create_trust_domain(event: &Event) -> Option<TrustDomainId> {
    let object = event.payload.get("object")?.as_object()?;
    let raw = object.get("trust_domain")?.as_str()?;
    TrustDomainId::new(raw.to_owned()).ok()
}

fn resolve_producer_public_key(
    proof: &arkret_wire::ProducerEventProof,
    supplied: Option<&PublicKeyMaterial>,
) -> std::result::Result<PublicKeyMaterial, String> {
    let did_key_material = proof
        .verification_method
        .as_str()
        .strip_prefix("did:key:")
        .map(|rest| {
            let multibase = rest.split('#').next().unwrap_or(rest);
            decode_ed25519_multibase(multibase)
                .map(|_| PublicKeyMaterial::Ed25519Multibase {
                    value: multibase.to_owned(),
                })
                .map_err(|err| format!("invalid did:key verification_method: {err}"))
        })
        .transpose()?;

    match (supplied, did_key_material) {
        (Some(explicit), Some(from_did_key)) => {
            let left = explicit
                .ed25519_bytes()
                .map_err(|err| format!("invalid supplied public key: {err}"))?;
            let right = from_did_key
                .ed25519_bytes()
                .map_err(|err| format!("invalid did:key public key: {err}"))?;
            if left != right {
                return Err(
                    "supplied --public-key conflicts with did:key verification_method".to_owned(),
                );
            }
            Ok(explicit.clone())
        }
        (Some(explicit), None) => Ok(explicit.clone()),
        (None, Some(from_did_key)) => Ok(from_did_key),
        (None, None) => Err(format!(
            "public key is required to verify non-did:key verification_method '{}'",
            proof.verification_method
        )),
    }
}

fn load_registry_denied_fingerprints(spec_artifacts_dir: &Path) -> Result<BTreeSet<String>> {
    let registry_path = spec_artifacts_dir
        .join("registry")
        .join("test-material-registry.json");
    let bytes = std::fs::read(&registry_path)?;
    let doc = parse_strict_json_document(&bytes)?;
    let mut fingerprints = BTreeSet::new();
    for section in ["published_signing_material", "public_fixture_keys"] {
        if let Some(items) = doc.get(section).and_then(Value::as_array) {
            for item in items {
                if let Some(fp) = item.get("fingerprint").and_then(Value::as_str) {
                    fingerprints.insert(fp.to_owned());
                }
            }
        }
    }
    Ok(fingerprints)
}

fn reason_code_for_jcs_error(error: &arkret_canonical::CanonicalError) -> &'static str {
    let text = error.to_string();
    if text.contains("structure_depth_exceeded") {
        "structure_depth_exceeded"
    } else if text.contains("exceeding the v1 ingress maximum") {
        "payload_too_large"
    } else {
        "schema_violation"
    }
}

fn stage2_failure(
    event_id: Option<String>,
    event_kind: Option<String>,
    reason_code: &str,
    message: String,
) -> EventVerificationVerdict {
    EventVerificationVerdict {
        valid: false,
        event_id,
        recomputed_event_id: None,
        event_kind,
        trust_boundary: EventTrustBoundary::Unverified,
        jcs_canonical: true,
        schema_valid: false,
        event_id_matches_preimage: false,
        signature_valid: false,
        failed_stage: Some(EventVerificationStage::SchemaAndStructural),
        reason_code: Some(reason_code.to_owned()),
        error_message: Some(message),
    }
}

fn stage3_failure(
    event: &Event,
    recomputed_event_id: Option<String>,
    trust_boundary: EventTrustBoundary,
    event_id_matches_preimage: bool,
    signature_valid: bool,
    reason_code: &str,
    message: String,
) -> EventVerificationVerdict {
    EventVerificationVerdict {
        valid: false,
        event_id: Some(event.event_id.to_string()),
        recomputed_event_id,
        event_kind: Some(event.kind.as_str().to_owned()),
        trust_boundary,
        jcs_canonical: true,
        schema_valid: true,
        event_id_matches_preimage,
        signature_valid,
        failed_stage: Some(EventVerificationStage::CryptographicAndIdentity),
        reason_code: Some(reason_code.to_owned()),
        error_message: Some(message),
    }
}
