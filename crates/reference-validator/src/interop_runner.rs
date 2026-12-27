//! Tier 0 Core Interop live Station runner (`run-core-interop`).
//!
//! Executes the five mandatory Tier 0 behavioral suites (`core_event_store`,
//! `sync`, `state`, `capability`, `security_negative`) against a live Station
//! over `arkret-http-client` and RFC 9449 `DPoP` (`client_session_authentication =
//! "rfc9449_dpop"`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use arkret_canonical::{
    DigestSuite, Timestamp, base64url_decode, base64url_encode, canonical_json_bytes,
    canonical_json_value_bytes, sha256_digest, unsigned_value,
};
use arkret_event_draft::TypedEventDraft;
use arkret_http_client::{
    Auth, Client, ClientBuilder, ClientRequestOptions, DpopAuth, DpopProofRequest,
    HEADER_IDEMPOTENCY_KEY,
};
use arkret_identifiers::{
    DeviceId, DidCoreId, GrantId, MessageId, RealmId, SpaceId, StrandId, TrustDomainId,
};
use arkret_identity::{
    ProducerVerificationContext, PublicationRequest, RealmAuthorityFreshness,
    RealmAuthorityKeyDirectory, RealmAuthorityKeyMap, VerifiedProducerEvent, VerifiedSubmission,
    public_key_material_from_document, verify_realm_authority_bundle,
};
use arkret_models_collaboration::events_payloads::{
    ContentBlock, MessageCreatePayload, MessageRevisePayload, PreviewPolicyPayloadValue,
    ReactionPayload, ReadReceiptPolicyPayload, RealmSettings, RealmSettingsUpdatePayload,
    SpaceCreatePayload, SpacePatchPayload, StrandCreatePayload, StrandPatchPayload,
};
use arkret_models_collaboration::object_lifecycle::SpaceStateTransitionPayload;
use arkret_models_collaboration::objects::productivity::SearchPolicy;
use arkret_models_collaboration::objects::read_receipts::ReadReceiptDisclosure;
use arkret_models_collaboration::objects::space::Space;
use arkret_models_collaboration::objects::strand::Strand;
use arkret_models_kernel::authority_commit::{
    AggregateAcceptanceStatus, OrdinaryRealmBootstrapUnitKind,
    OrdinaryRealmBootstrapUnitSubmission, SelfAuthoritySubmitRequestBody,
    SelfAuthoritySubmitResponseBody,
};
use arkret_models_kernel::events_payloads::realm::{
    RealmCreatePayload, RealmGenesis, RealmPolicyBundlePayload, RealmProfile, RealmProfilePayload,
    RealmPurpose,
};
use arkret_models_kernel::events_payloads::{
    CapabilityGrantCreateBody, CapabilityGrantPayload, CapabilityRevokePayload,
};
use arkret_models_kernel::governance::grant_constraint::{CapabilitySubject, IssuerAuthorityRef};
use arkret_models_kernel::governance::membership_invite::MembershipPayload;
use arkret_models_kernel::governance::plaintext_visibility::{
    PlaintextServiceVisibility, PlaintextVisibleService, PlaintextVisibleServiceKind,
};
use arkret_models_kernel::governance::realm_lifecycle::{
    AssetDownloadMode, RealmAssetPrivacyPolicyValue, RealmDiscoverability, RealmDiscoveryValue,
    RealmJoinRuleValue, StrandStateTransitionPayload,
};
use arkret_signatures::detached_object::verify_detached_object_signature;
use arkret_signatures::{
    Ed25519DetachedJwsSigner, PublicKeyMaterial, SignEventOptions, build_dpop_proof, sign_event,
};
use arkret_wire::{
    AccountId, ActorId, AuthoredEvent, AuthorityCommitStatus, AuthoritySubmitResponseBody,
    AuthorizationRef, Base64UrlString, CommittedEventView, DetachedSignatureContext, DidUrl,
    Discoverability, Event, EventAdmissionSubmission, GenesisSalt, HistoryAccess, JoinRule,
    MessageCreationContext, Patch, PatchOp, PlaintextDataClassKind,
    RealmAuthorityBundleRequestBody, SEMANTIC_REF_ROLE_AUTHORIZED_BY, SchemaId, ScopeRef,
    SecurityClass, SemanticRef, ServiceKind, ServiceProtocolVersion, StreamCommit, StreamRef,
    UuidV7, WireResourceSelector, event_spec, uuid_v7_at,
};
use ed25519_dalek::SigningKey;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::authz_evaluator::{AuthzEvaluationInput, AuthzFactsInput, evaluate_authorization};
use crate::core_reducer::{ReducerStepStatus, ReferenceCoreReducer};
use crate::error::{
    Result, ValidatorError, ensure_closed_object, is_non_zero_sha256_digest,
    parse_public_key_argument, parse_signing_key_argument, parse_strict_json_document,
};
use crate::event_verifier::ReferenceEventVerifier;
use crate::evidence::{
    ImplementationInteropReport, REQUIRED_TIER_0_SUITES, SuiteExecutionReport,
    load_tier_0_contract_node,
};
use crate::stream_observer::{ReferenceStreamCommitObserver, resolve_detached_key};

/// Configuration for one `run-core-interop` execution against a live Station.
#[derive(Clone, Debug)]
pub struct CoreInteropRunConfig {
    pub station_url: String,
    pub spec_artifacts_dir: PathBuf,
    pub implementation_id: String,
    pub implementation_version: String,
    pub artifact_digest: String,
    pub dpop_session_file: Option<PathBuf>,
    pub tls_ca_pem: Option<PathBuf>,
    pub allow_insecure_localhost: bool,
    pub transcript_output_dir: Option<PathBuf>,
}

/// DPoP session credential and device signing material for one live test actor.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DpopActorSessionConfig {
    pub account_id: AccountId,
    pub actor_did: String,
    pub device_id: DeviceId,
    pub verification_method: DidUrl,
    pub dpop_access_token: String,
    pub dpop_signing_seed_hex: String,
    pub event_signing_seed_hex: String,
}

/// Closed JSON schema for `--dpop-session-file`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DpopSessionFileConfig {
    pub primary_actor: DpopActorSessionConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_actor: Option<DpopActorSessionConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub station_public_keys: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct CaseTranscriptRecord {
    case_id: String,
    passed: bool,
    detail: String,
}

#[derive(Clone)]
struct LiveActorHandle {
    config: DpopActorSessionConfig,
    actor_id: ActorId,
    dpop_key: SigningKey,
    event_key: SigningKey,
    event_pub_material: PublicKeyMaterial,
    client: Client,
    raw_http: reqwest::Client,
    base_url: Url,
}

struct SharedInteropState {
    station_service_id: DidCoreId,
    station_keys: RealmAuthorityKeyMap,
    realm_id: RealmId,
    genesis_commit: StreamCommit,
    last_realm_commit: StreamCommit,
    founder_grant_id: Option<GrantId>,
    primary_strand_id: Option<StrandId>,
    primary_strand_commit: Option<StreamCommit>,
}

#[derive(Clone, Debug)]
enum EventAuthStamp {
    None,
    RealmOwnerRoot(RealmId),
    Grant(GrantId),
}

struct KeyDirAdapter<'a>(&'a RealmAuthorityKeyMap);

impl RealmAuthorityKeyDirectory for KeyDirAdapter<'_> {
    fn public_key(&self, verification_method: &DidUrl) -> Option<PublicKeyMaterial> {
        self.0.public_key(verification_method)
    }

    fn public_key_at(
        &self,
        verification_method: &DidUrl,
        signed_at: Timestamp,
    ) -> Option<PublicKeyMaterial> {
        self.0.public_key_at(verification_method, signed_at)
    }
}

/// Execute all five Tier 0 behavioral suites against `--station-url`.
///
/// Fails closed (`runner_result: "fail"`, never fabricating `"pass"`) whenever
/// `--dpop-session-file` is omitted, unreadable, or any required suite case fails.
pub async fn run_tier_0_core_interop(
    config: &CoreInteropRunConfig,
) -> Result<ImplementationInteropReport> {
    if !is_non_zero_sha256_digest(&config.artifact_digest) {
        return Err(ValidatorError::CliUsage(format!(
            "--artifact-digest '{}' must be a non-zero sha256:<64-lowercase-hex> digest",
            config.artifact_digest
        )));
    }
    let base_url = Url::parse(&config.station_url).map_err(|err| {
        ValidatorError::CliUsage(format!(
            "invalid --station-url '{}': {err}",
            config.station_url
        ))
    })?;

    let (tier_0_profiles, _) = load_tier_0_contract_node(&config.spec_artifacts_dir)?;
    let verifier = ReferenceEventVerifier::from_spec_artifacts(&config.spec_artifacts_dir)?;

    let fallback_describe_digest = sha256_digest(
        format!(
            "unavailable_describe:{}:{}",
            config.implementation_id, config.station_url
        )
        .as_bytes(),
    );

    // Fail-closed immediately if --dpop-session-file is missing or invalid.
    let Some(session_path) = config.dpop_session_file.as_ref() else {
        return Ok(build_failed_prereq_report(
            config,
            fallback_describe_digest,
            "missing_dpop_session_file: Tier 0 requires RFC 9449 DPoP credentials (--dpop-session-file)",
        ));
    };
    let session_bytes = match std::fs::read(session_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Ok(build_failed_prereq_report(
                config,
                fallback_describe_digest,
                &format!(
                    "unreadable_dpop_session_file '{}': {err}",
                    session_path.display()
                ),
            ));
        }
    };
    let session_cfg = match parse_dpop_session_file(&session_bytes) {
        Ok(cfg) => cfg,
        Err(err) => {
            return Ok(build_failed_prereq_report(
                config,
                fallback_describe_digest,
                &format!("invalid_dpop_session_file: {err}"),
            ));
        }
    };

    let ca_certs = load_optional_ca_certs(config.tls_ca_pem.as_deref())?;
    let unauthenticated_client =
        build_arkret_client(&base_url, None, &ca_certs, config.allow_insecure_localhost)?;
    let primary = build_actor_handle(
        &base_url,
        &session_cfg.primary_actor,
        &ca_certs,
        config.allow_insecure_localhost,
    )?;
    let secondary = match &session_cfg.secondary_actor {
        Some(sec) => Some(build_actor_handle(
            &base_url,
            sec,
            &ca_certs,
            config.allow_insecure_localhost,
        )?),
        None => None,
    };

    let mut suite_results = Vec::with_capacity(REQUIRED_TIER_0_SUITES.len());
    let mut service_describe_digest = fallback_describe_digest;

    // Suite 1: core_event_store
    let (s1_report, s1_describe_digest, claimed_tier_0_profiles, mut shared_state) =
        execute_core_event_store_suite(
            config,
            &verifier,
            &tier_0_profiles,
            &unauthenticated_client,
            &primary,
            &session_cfg,
        )
        .await;
    if let Some(d) = s1_describe_digest {
        service_describe_digest = d;
    }
    suite_results.push(s1_report);

    // Suite 2: sync
    let s2_report = execute_sync_suite(
        config,
        &unauthenticated_client,
        &primary,
        shared_state.as_mut(),
    )
    .await;
    suite_results.push(s2_report);

    // Suite 3: state
    let s3_report = execute_state_suite(config, &verifier, &primary, shared_state.as_mut()).await;
    suite_results.push(s3_report);

    // Suite 4: capability
    let s4_report =
        execute_capability_suite(config, &primary, secondary.as_ref(), shared_state.as_mut()).await;
    suite_results.push(s4_report);

    // Suite 5: security_negative
    let s5_report = execute_security_negative_suite(config, &primary, shared_state.as_ref()).await;
    suite_results.push(s5_report);

    let passed_suites: Vec<String> = suite_results
        .iter()
        .filter(|s| s.verdict == "pass")
        .map(|s| s.suite.clone())
        .collect();
    let all_passed = REQUIRED_TIER_0_SUITES
        .iter()
        .all(|req| passed_suites.iter().any(|p| p == req));

    Ok(ImplementationInteropReport {
        implementation_id: config.implementation_id.clone(),
        implementation_version: config.implementation_version.clone(),
        artifact_digest: config.artifact_digest.clone(),
        service_describe_digest,
        client_session_authentication: "rfc9449_dpop".to_owned(),
        claimed_tier_0_profiles,
        runner_result: if all_passed {
            "pass".to_owned()
        } else {
            "fail".to_owned()
        },
        passed_suites,
        suite_results,
    })
}

async fn execute_core_event_store_suite(
    config: &CoreInteropRunConfig,
    verifier: &ReferenceEventVerifier,
    tier_0_profiles: &BTreeSet<String>,
    unauth_client: &Client,
    primary: &LiveActorHandle,
    session_cfg: &DpopSessionFileConfig,
) -> (
    SuiteExecutionReport,
    Option<String>,
    Vec<String>,
    Option<SharedInteropState>,
) {
    let mut records = Vec::new();
    let mut describe_digest_opt: Option<String> = None;
    let mut claimed_tier_0 = Vec::new();

    // Case 1: GET /_arkret/describe?service_kind=station schema + Tier 0 profile closure + no Tier
    // 2 bridge lock.
    let describe = match unauth_client.describe_for_role(ServiceKind::Station).await {
        Ok(desc) => {
            let desc_val = serde_json::to_value(&desc).unwrap_or(Value::Null);
            let schema_ok = verifier
                .schema_registry()
                .validate_value(SchemaId::SERVICE_DESCRIBE_V1, &desc_val)
                .is_ok();
            let proto_ok = desc.protocol_version == ServiceProtocolVersion::V1;
            if let Ok(jcs) = canonical_json_bytes(&desc) {
                describe_digest_opt = Some(sha256_digest(&jcs));
            }
            for prof in &desc.supported_profiles {
                let s = prof.as_str();
                if tier_0_profiles.contains(s) {
                    claimed_tier_0.push(s.to_owned());
                }
            }
            claimed_tier_0.sort();
            claimed_tier_0.dedup();
            let has_core_profile = claimed_tier_0
                .iter()
                .any(|p| p == arkret_wire::ProfileId::STATION_V1);
            if schema_ok && proto_ok && has_core_profile {
                records.push(CaseTranscriptRecord {
                    case_id: "service_describe_station_tier_0_contract".to_owned(),
                    passed: true,
                    detail: format!(
                        "protocol_version=1.0, service_id={}, tier_0_profiles={}",
                        desc.service_id,
                        claimed_tier_0.len()
                    ),
                });
                Some(desc)
            } else {
                records.push(CaseTranscriptRecord {
                    case_id: "service_describe_station_tier_0_contract".to_owned(),
                    passed: false,
                    detail: format!(
                        "describe failed Tier 0 check: schema_ok={schema_ok}, proto_ok={proto_ok}, has_core_profile={has_core_profile}"
                    ),
                });
                None
            }
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "service_describe_station_tier_0_contract".to_owned(),
                passed: false,
                detail: format!("GET /_arkret/describe?service_kind=station failed: {err}"),
            });
            None
        }
    };

    let Some(describe) = describe else {
        let report = finalize_suite_report("core_event_store", &records, config);
        return (report, describe_digest_opt, claimed_tier_0, None);
    };

    // Resolve Station authority signing keys via open_service_resolution + session overrides.
    let mut station_keys = RealmAuthorityKeyMap::new();
    for (did_url_str, raw_key) in &session_cfg.station_public_keys {
        if let (Ok(did_url), Ok(mat)) = (
            DidUrl::new(did_url_str.clone()),
            parse_public_key_argument(raw_key),
        ) {
            station_keys.insert(&did_url, mat);
        }
    }
    if let Ok(resolution) = unauth_client
        .open_service_resolution(&describe.service_id)
        .await
    {
        for key_id in resolution
            .normalized_did_document
            .verification_methods
            .keys()
        {
            let full_id = if key_id.starts_with("did:") {
                key_id.clone()
            } else {
                format!(
                    "{}#{}",
                    resolution.normalized_did_document.id,
                    key_id.trim_start_matches('#')
                )
            };
            if let Ok(did_url) = DidUrl::new(full_id)
                && let Ok(mat) =
                    public_key_material_from_document(&resolution.normalized_did_document, &did_url)
            {
                station_keys.insert(&did_url, mat);
            }
        }
    }

    // Case 2: DPoP ordinary Realm bootstrap (ak.realm.create at stream_position 0) + StreamCommit
    // cryptographic verification.
    let trust_domain_raw = session_cfg
        .trust_domain
        .as_deref()
        .unwrap_or("ak:trust_domain:coland.local");
    let bootstrap_res = build_signed_ordinary_realm_bootstrap(
        primary,
        &describe.service_id,
        trust_domain_raw,
        "Tier 0 Core Interop Realm",
    );
    let (realm_id, create_event, bootstrap_unit, verified_req) = match bootstrap_res {
        Ok(tuple) => tuple,
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "dpop_realm_create_and_pos0_commit_verify".to_owned(),
                passed: false,
                detail: format!("failed to build signed realm bootstrap: {err}"),
            });
            let report = finalize_suite_report("core_event_store", &records, config);
            return (report, describe_digest_opt, claimed_tier_0, None);
        }
    };

    let first_submit = primary
        .client
        .submit_to_realm_authority(&verified_req, &ClientRequestOptions::default())
        .await;
    let commits = match first_submit {
        Ok(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(outcome)) => {
            let pos0_ok = outcome.commits.first().is_some_and(|c| {
                c.stream_position == 0
                    && c.previous_commit_ref.is_none()
                    && c.event_ref == create_event.event_id
                    && verify_station_commit(c, &station_keys).is_ok()
            });
            let chain_ok = outcome.commits.windows(2).all(|pair| {
                pair[1].validate_successor_of(&pair[0]).is_ok()
                    && verify_station_commit(&pair[1], &station_keys).is_ok()
            });
            let status_ok = matches!(
                outcome.status,
                AggregateAcceptanceStatus::Committed | AggregateAcceptanceStatus::Duplicate
            );
            records.push(CaseTranscriptRecord {
                case_id: "dpop_realm_create_and_pos0_commit_verify".to_owned(),
                passed: pos0_ok && chain_ok && status_ok,
                detail: format!(
                    "realm_id={realm_id}, commits={}, pos0_ok={pos0_ok}, chain_ok={chain_ok}",
                    outcome.commits.len()
                ),
            });
            if pos0_ok && chain_ok && status_ok {
                Some(outcome.commits)
            } else {
                None
            }
        }
        Ok(other) => {
            records.push(CaseTranscriptRecord {
                case_id: "dpop_realm_create_and_pos0_commit_verify".to_owned(),
                passed: false,
                detail: format!("unexpected submit response variant: {other:?}"),
            });
            None
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "dpop_realm_create_and_pos0_commit_verify".to_owned(),
                passed: false,
                detail: format!("submit_to_realm_authority failed: {err}"),
            });
            None
        }
    };

    let Some(commits) = commits else {
        let report = finalize_suite_report("core_event_store", &records, config);
        return (report, describe_digest_opt, claimed_tier_0, None);
    };
    let genesis_commit = commits[0].clone();
    let last_bootstrap_commit = commits
        .last()
        .cloned()
        .unwrap_or_else(|| genesis_commit.clone());

    // Case 3: Exact idempotent retry returns identical StreamCommit commit_ids without advancing
    // position.
    let retry_res = primary
        .client
        .submit_to_realm_authority(&verified_req, &ClientRequestOptions::default())
        .await;
    match retry_res {
        Ok(SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(retry_outcome)) => {
            let same_ids = retry_outcome.commits.len() == commits.len()
                && retry_outcome.commits.iter().zip(&commits).all(|(a, b)| {
                    a.commit_id == b.commit_id && a.stream_position == b.stream_position
                });
            records.push(CaseTranscriptRecord {
                case_id: "idempotent_retry_preserves_commit_id".to_owned(),
                passed: same_ids && retry_outcome.status == AggregateAcceptanceStatus::Duplicate,
                detail: format!(
                    "status={:?}, same_commit_ids={same_ids}, idempotency_key={}",
                    retry_outcome.status,
                    bootstrap_unit.idempotency_key.as_uuid()
                ),
            });
        }
        other => {
            records.push(CaseTranscriptRecord {
                case_id: "idempotent_retry_preserves_commit_id".to_owned(),
                passed: false,
                detail: format!("idempotent retry failed: {other:?}"),
            });
        }
    }

    // Case 4: committed_event_get returns full verified Event + StreamCommit at pos 0.
    match primary
        .client
        .committed_event_get(&create_event.event_id)
        .await
    {
        Ok(view) => {
            let view_commit = view.commit();
            let matches = view_commit.commit_id == genesis_commit.commit_id
                && view_commit.stream_position == 0
                && verify_station_commit(view_commit, &station_keys).is_ok();
            records.push(CaseTranscriptRecord {
                case_id: "committed_event_get_verifies_original".to_owned(),
                passed: matches,
                detail: format!("commit_id={}, matches={matches}", view_commit.commit_id),
            });
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "committed_event_get_verifies_original".to_owned(),
                passed: false,
                detail: format!("committed_event_get failed: {err}"),
            });
        }
    }

    // Case 5: scan_commit_stream_tail from beginning verifies contiguous chain 0..=last.
    let realm_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    match primary
        .client
        .scan_commit_stream_tail(realm_stream, None, 50)
        .await
    {
        Ok(scan) => {
            let mut observer = ReferenceStreamCommitObserver::new(station_keys.clone(), None);
            let mut all_ok = !scan.committed_events.is_empty();
            for (idx, item) in scan.committed_events.iter().enumerate() {
                if let CommittedEventView::Full(full) = item {
                    if full
                        .event
                        .verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)
                        .is_err()
                    {
                        all_ok = false;
                    }
                }
                let obs = observer.observe_commit(idx, item.commit());
                if obs.status != crate::stream_observer::StreamObservationStatus::Accepted {
                    all_ok = false;
                }
            }
            records.push(CaseTranscriptRecord {
                case_id: "committed_event_scan_verifies_contiguous_chain".to_owned(),
                passed: all_ok,
                detail: format!(
                    "scanned_items={}, contiguous_verified={all_ok}",
                    scan.committed_events.len()
                ),
            });
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "committed_event_scan_verifies_contiguous_chain".to_owned(),
                passed: false,
                detail: format!("scan_commit_stream_tail failed: {err}"),
            });
        }
    }

    let shared = SharedInteropState {
        station_service_id: describe.service_id,
        station_keys,
        realm_id,
        genesis_commit,
        last_realm_commit: last_bootstrap_commit,
        founder_grant_id: None,
        primary_strand_id: None,
        primary_strand_commit: None,
    };

    let report = finalize_suite_report("core_event_store", &records, config);
    (report, describe_digest_opt, claimed_tier_0, Some(shared))
}

async fn execute_sync_suite(
    config: &CoreInteropRunConfig,
    unauth_client: &Client,
    primary: &LiveActorHandle,
    shared: Option<&mut SharedInteropState>,
) -> SuiteExecutionReport {
    let mut records = Vec::new();
    let Some(shared) = shared else {
        records.push(CaseTranscriptRecord {
            case_id: "sync_prerequisite_realm".to_owned(),
            passed: false,
            detail: "core_event_store did not produce an initialized Realm".to_owned(),
        });
        return finalize_suite_report("sync", &records, config);
    };

    // Case 1: realm_authority_bundle cryptographic verification.
    let mut nonce_bytes = [0u8; 16];
    let _ = getrandom::fill(&mut nonce_bytes);
    let nonce = Base64UrlString::new(base64url_encode(nonce_bytes))
        .expect("16 random bytes encode to valid Base64UrlString");
    let bundle_req = RealmAuthorityBundleRequestBody {
        realm_id: shared.realm_id.clone(),
        nonce: nonce.clone(),
    };
    match unauth_client.realm_authority_bundle(&bundle_req).await {
        Ok(bundle) => {
            // Merge any keys from current_route_record DID document.
            for key_id in bundle
                .current_route_record
                .normalized_did_document
                .verification_methods
                .keys()
            {
                let full_id = if key_id.starts_with("did:") {
                    key_id.clone()
                } else {
                    format!(
                        "{}#{}",
                        bundle.current_route_record.normalized_did_document.id,
                        key_id.trim_start_matches('#')
                    )
                };
                if let Ok(did_url) = DidUrl::new(full_id)
                    && let Ok(mat) = public_key_material_from_document(
                        &bundle.current_route_record.normalized_did_document,
                        &did_url,
                    )
                {
                    shared.station_keys.insert(&did_url, mat);
                }
            }
            let freshness =
                RealmAuthorityFreshness::new(bundle.current_assertion.signature.created_at, nonce);
            let adapter = KeyDirAdapter(&shared.station_keys);
            match verify_realm_authority_bundle(&bundle, &freshness, &adapter) {
                Ok(verified_auth) => {
                    let ok = verified_auth.realm_id() == &shared.realm_id
                        && verified_auth.current_service_id() == &shared.station_service_id;
                    records.push(CaseTranscriptRecord {
                        case_id: "realm_authority_bundle_chain_verified".to_owned(),
                        passed: ok,
                        detail: format!(
                            "generation={}, service_id={}",
                            verified_auth.current_generation(),
                            verified_auth.current_service_id()
                        ),
                    });
                }
                Err(err) => {
                    records.push(CaseTranscriptRecord {
                        case_id: "realm_authority_bundle_chain_verified".to_owned(),
                        passed: false,
                        detail: format!("verify_realm_authority_bundle failed: {err}"),
                    });
                }
            }
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "realm_authority_bundle_chain_verified".to_owned(),
                passed: false,
                detail: format!("realm_authority_bundle request failed: {err}"),
            });
        }
    }

    // Case 2: realm_state_snapshot_head verification + incremental scan tail continuity.
    let realm_stream = StreamRef::Realm {
        realm_id: shared.realm_id.clone(),
    };
    match primary
        .client
        .realm_state_snapshot_head(&realm_stream)
        .await
    {
        Ok(snapshot) => {
            let manifest_res = snapshot.manifest();
            let sig_ok = manifest_res.as_ref().ok().is_some_and(|manifest| {
                resolve_detached_key(
                    &manifest.signature.verification_method,
                    manifest.signature.created_at,
                    &shared.station_keys,
                    None,
                )
                .and_then(|pk| {
                    let unsigned = unsigned_value(manifest, &["signature"]).ok()?;
                    verify_detached_object_signature(
                        &manifest.signature,
                        &unsigned,
                        DetachedSignatureContext::RealmSnapshot,
                        &pk,
                    )
                    .ok()
                })
                .is_some()
            });
            let head_pos = snapshot
                .visible_stream_heads
                .iter()
                .find(|h| h.stream_ref == realm_stream)
                .map(|h| h.stream_position);
            records.push(CaseTranscriptRecord {
                case_id: "realm_state_snapshot_head_signature_and_coverage".to_owned(),
                passed: sig_ok && head_pos.is_some(),
                detail: format!(
                    "snapshot_id={}, entries={}, head_pos={head_pos:?}",
                    snapshot.snapshot_id,
                    snapshot.current_state_entries.len()
                ),
            });
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "realm_state_snapshot_head_signature_and_coverage".to_owned(),
                passed: false,
                detail: format!("realm_state_snapshot_head failed: {err}"),
            });
        }
    }

    // Case 3: Incremental scan after genesis position 0 continues cleanly at position 1.
    match primary
        .client
        .scan_commit_stream_tail(realm_stream, Some(0), 50)
        .await
    {
        Ok(tail) => {
            let first_ok = tail.committed_events.first().is_some_and(|item| {
                let c = item.commit();
                c.stream_position == 1
                    && c.previous_commit_ref.as_ref() == Some(&shared.genesis_commit.commit_id)
            });
            records.push(CaseTranscriptRecord {
                case_id: "incremental_scan_tail_continuity_after_pos0".to_owned(),
                passed: first_ok,
                detail: format!(
                    "tail_items={}, first_continues_pos0={first_ok}",
                    tail.committed_events.len()
                ),
            });
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "incremental_scan_tail_continuity_after_pos0".to_owned(),
                passed: false,
                detail: format!("incremental scan_commit_stream_tail failed: {err}"),
            });
        }
    }

    // Case 4: Tampered opaque cursor rejected fail-closed on realm_streams_page.
    let tampered_cursor = "ak:cursor:tampered_invalid_opaque_cursor_probe_0001";
    let cursor_res = primary
        .client
        .realm_streams_page(&shared.realm_id, Some(tampered_cursor), 10)
        .await;
    records.push(CaseTranscriptRecord {
        case_id: "tampered_opaque_cursor_rejected".to_owned(),
        passed: cursor_res.is_err(),
        detail: match cursor_res {
            Err(err) => format!("tampered cursor cleanly rejected: {err}"),
            Ok(_) => "tampered cursor was unexpectedly accepted".to_owned(),
        },
    });

    finalize_suite_report("sync", &records, config)
}

async fn execute_state_suite(
    config: &CoreInteropRunConfig,
    verifier: &ReferenceEventVerifier,
    primary: &LiveActorHandle,
    shared: Option<&mut SharedInteropState>,
) -> SuiteExecutionReport {
    let mut records = Vec::new();
    let Some(shared) = shared else {
        records.push(CaseTranscriptRecord {
            case_id: "state_prerequisite_realm".to_owned(),
            passed: false,
            detail: "core_event_store did not produce an initialized Realm".to_owned(),
        });
        return finalize_suite_report("state", &records, config);
    };

    let scope = ScopeRef::Realm {
        realm_id: shared.realm_id.clone(),
    };

    // Issue self-grant to founder for collaboration object actions not directly covered by
    // ak.realm.owner.
    let needed_kinds = [
        "ak.space.create",
        "ak.space.update",
        "ak.space.archive",
        "ak.space.restore",
        "ak.strand.create",
        "ak.strand.update",
        "ak.strand.archive",
        "ak.strand.restore",
        "ak.message.create",
        "ak.message.revise",
        "ak.reaction.add",
    ];
    let mut self_actions = Vec::new();
    for kind in needed_kinds {
        if !owner_directly_authors(kind)
            && let Some(act) = registered_grant_action_for_kind(kind)
            && !self_actions.contains(&act)
        {
            self_actions.push(act);
        }
    }
    if !self_actions.is_empty() && shared.founder_grant_id.is_none() {
        let self_grant_body = CapabilityGrantCreateBody {
            schema: SchemaId::CAPABILITY_V1.to_owned(),
            realm_id: Some(shared.realm_id.clone()),
            issuer_id: primary.actor_id.clone(),
            subject: CapabilitySubject::Actor(primary.actor_id.clone()),
            actions: self_actions,
            resources: vec![WireResourceSelector::realm(shared.realm_id.clone())],
            constraints: arkret_canonical::OptionalField::default(),
            issued_at: Timestamp::now(),
            issuer_authority_refs: vec![IssuerAuthorityRef::RealmRoot {
                realm_id: shared.realm_id.clone(),
                authority_event_ref: shared.realm_id.event_id(),
                authority_generation: 0,
            }],
        };
        if let Ok((g_ev, g_commit)) = submit_typed_event_stamped::<event_spec::CapabilityGrant>(
            primary,
            scope.clone(),
            CapabilityGrantPayload {
                grant: self_grant_body,
            },
            EventAuthStamp::RealmOwnerRoot(shared.realm_id.clone()),
            &shared.station_keys,
        )
        .await
        {
            shared.last_realm_commit = g_commit;
            shared.founder_grant_id = Some(GrantId::from_event_id(&g_ev.event_id));
        }
    }

    let founder_stamp_for = |kind: &str, realm_id: &RealmId, grant_opt: Option<&GrantId>| {
        if owner_directly_authors(kind) {
            EventAuthStamp::RealmOwnerRoot(realm_id.clone())
        } else if let Some(gid) = grant_opt {
            EventAuthStamp::Grant(gid.clone())
        } else {
            EventAuthStamp::RealmOwnerRoot(realm_id.clone())
        }
    };

    let mut reducer_observer =
        ReferenceStreamCommitObserver::new(shared.station_keys.clone(), None);
    let _ = reducer_observer.install_initial_anchor(crate::stream_observer::InitialStreamAnchor {
        head: arkret_wire::CommitStreamHead {
            stream_ref: StreamRef::Realm {
                realm_id: shared.realm_id.clone(),
            },
            stream_position: shared.last_realm_commit.stream_position,
            commit_id: shared.last_realm_commit.commit_id.clone(),
        },
        governance_generation: shared.last_realm_commit.governance_generation,
        committed_at: Some(shared.last_realm_commit.committed_at),
    });
    let mut reducer = ReferenceCoreReducer::new(verifier.clone(), reducer_observer)
        .with_event_keys(
            BTreeMap::from([(
                primary.config.verification_method.to_string(),
                primary.event_pub_material.clone(),
            )]),
            Some(primary.event_pub_material.clone()),
        );

    // 1. Space create + Space update with CAS expected_commit_id.
    let space_obj = Space::create_object(
        shared.realm_id.clone(),
        "group",
        "Interop Space",
        primary.actor_id.clone(),
    );
    let space_create_res = submit_typed_event_stamped::<event_spec::SpaceCreate>(
        primary,
        scope.clone(),
        SpaceCreatePayload::new(space_obj),
        founder_stamp_for(
            "ak.space.create",
            &shared.realm_id,
            shared.founder_grant_id.as_ref(),
        ),
        &shared.station_keys,
    )
    .await;

    if let Ok((space_ev, space_commit)) = space_create_res {
        shared.last_realm_commit = space_commit.clone();
        let space_id = SpaceId::from_event_id(&space_ev.event_id);
        let step_ok = apply_to_local_reducer(&mut reducer, 0, &space_ev, &space_commit);

        let mut space_patch = Patch::new();
        let _ = space_patch.insert_op(
            "title",
            PatchOp::set(Value::String("Interop Space Updated".to_owned())),
        );
        let space_upd_payload = SpacePatchPayload {
            space_id: space_id.clone(),
            expected_commit_id: space_commit.commit_id.clone(),
            patch: space_patch,
        };
        match submit_typed_event_stamped::<event_spec::SpaceUpdate>(
            primary,
            scope.clone(),
            space_upd_payload,
            founder_stamp_for(
                "ak.space.update",
                &shared.realm_id,
                shared.founder_grant_id.as_ref(),
            ),
            &shared.station_keys,
        )
        .await
        {
            Ok((upd_ev, upd_commit)) => {
                shared.last_realm_commit = upd_commit.clone();
                let upd_ok = apply_to_local_reducer(&mut reducer, 1, &upd_ev, &upd_commit);
                // Also test Space archive + restore with CAS
                let arch_res = submit_typed_event_stamped::<event_spec::SpaceArchive>(
                    primary,
                    scope.clone(),
                    SpaceStateTransitionPayload {
                        space_id: space_id.clone(),
                        expected_commit_id: upd_commit.commit_id.clone(),
                        reason: Some("archive probe".to_owned()),
                        effective_at: None,
                    },
                    founder_stamp_for(
                        "ak.space.archive",
                        &shared.realm_id,
                        shared.founder_grant_id.as_ref(),
                    ),
                    &shared.station_keys,
                )
                .await;
                let rest_ok = if let Ok((arch_ev, arch_commit)) = arch_res {
                    shared.last_realm_commit = arch_commit.clone();
                    let _ = apply_to_local_reducer(&mut reducer, 2, &arch_ev, &arch_commit);
                    if let Ok((rest_ev, rest_commit)) =
                        submit_typed_event_stamped::<event_spec::SpaceRestore>(
                            primary,
                            scope.clone(),
                            SpaceStateTransitionPayload {
                                space_id: space_id.clone(),
                                expected_commit_id: arch_commit.commit_id.clone(),
                                reason: Some("restore probe".to_owned()),
                                effective_at: None,
                            },
                            founder_stamp_for(
                                "ak.space.restore",
                                &shared.realm_id,
                                shared.founder_grant_id.as_ref(),
                            ),
                            &shared.station_keys,
                        )
                        .await
                    {
                        shared.last_realm_commit = rest_commit.clone();
                        apply_to_local_reducer(&mut reducer, 3, &rest_ev, &rest_commit)
                    } else {
                        false
                    }
                } else {
                    false
                };
                records.push(CaseTranscriptRecord {
                    case_id: "space_create_update_archive_restore_cas".to_owned(),
                    passed: step_ok && upd_ok && rest_ok,
                    detail: format!("space_id={space_id}, all_transitions_verified={rest_ok}"),
                });
            }
            Err(err) => {
                records.push(CaseTranscriptRecord {
                    case_id: "space_create_update_archive_restore_cas".to_owned(),
                    passed: false,
                    detail: format!("ak.space.update failed: {err}"),
                });
            }
        }
    } else if let Err(err) = space_create_res {
        records.push(CaseTranscriptRecord {
            case_id: "space_create_update_archive_restore_cas".to_owned(),
            passed: false,
            detail: format!("ak.space.create failed: {err}"),
        });
    }

    // 2. Strand create -> update -> archive -> restore + stale CAS conflict rejection.
    let strand_payload = build_chat_strand_create_payload(
        shared.realm_id.clone(),
        primary.actor_id.clone(),
        "Interop Strand",
    );
    match submit_typed_event_stamped::<event_spec::StrandCreate>(
        primary,
        scope.clone(),
        strand_payload,
        founder_stamp_for(
            "ak.strand.create",
            &shared.realm_id,
            shared.founder_grant_id.as_ref(),
        ),
        &shared.station_keys,
    )
    .await
    {
        Ok((strand_ev, strand_create_commit)) => {
            shared.last_realm_commit = strand_create_commit.clone();
            let strand_id = StrandId::from_event_id(&strand_ev.event_id);
            let _ = apply_to_local_reducer(&mut reducer, 4, &strand_ev, &strand_create_commit);

            let mut strand_patch = Patch::new();
            let _ = strand_patch.insert_op(
                "metadata.title",
                PatchOp::set(Value::String("Interop Strand Renamed".to_owned())),
            );
            let strand_upd = StrandPatchPayload {
                strand_id: strand_id.clone(),
                patch: strand_patch,
                expected_synthesis_commit_id: None,
                expected_commit_id: Some(strand_create_commit.commit_id.clone()),
            };
            match submit_typed_event_stamped::<event_spec::StrandUpdate>(
                primary,
                scope.clone(),
                strand_upd,
                founder_stamp_for(
                    "ak.strand.update",
                    &shared.realm_id,
                    shared.founder_grant_id.as_ref(),
                ),
                &shared.station_keys,
            )
            .await
            {
                Ok((upd_ev, strand_upd_commit)) => {
                    shared.last_realm_commit = strand_upd_commit.clone();
                    let _ = apply_to_local_reducer(&mut reducer, 5, &upd_ev, &strand_upd_commit);

                    // Archive and restore Strand with exact expected_commit_id
                    let archive_res = submit_typed_event_stamped::<event_spec::StrandArchive>(
                        primary,
                        scope.clone(),
                        StrandStateTransitionPayload {
                            strand_id: strand_id.clone(),
                            expected_commit_id: strand_upd_commit.commit_id.clone(),
                            reason: Some("archive strand".to_owned()),
                        },
                        founder_stamp_for(
                            "ak.strand.archive",
                            &shared.realm_id,
                            shared.founder_grant_id.as_ref(),
                        ),
                        &shared.station_keys,
                    )
                    .await;
                    let mut final_strand_commit = strand_upd_commit.clone();
                    let lifecycle_ok = if let Ok((arch_ev, arch_commit)) = archive_res {
                        let _ = apply_to_local_reducer(&mut reducer, 6, &arch_ev, &arch_commit);
                        if let Ok((rest_ev, rest_commit)) =
                            submit_typed_event_stamped::<event_spec::StrandRestore>(
                                primary,
                                scope.clone(),
                                StrandStateTransitionPayload {
                                    strand_id: strand_id.clone(),
                                    expected_commit_id: arch_commit.commit_id.clone(),
                                    reason: Some("restore strand".to_owned()),
                                },
                                founder_stamp_for(
                                    "ak.strand.restore",
                                    &shared.realm_id,
                                    shared.founder_grant_id.as_ref(),
                                ),
                                &shared.station_keys,
                            )
                            .await
                        {
                            let ok =
                                apply_to_local_reducer(&mut reducer, 7, &rest_ev, &rest_commit);
                            final_strand_commit = rest_commit;
                            ok
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    shared.last_realm_commit = final_strand_commit.clone();
                    shared.primary_strand_id = Some(strand_id.clone());
                    shared.primary_strand_commit = Some(final_strand_commit);

                    records.push(CaseTranscriptRecord {
                        case_id: "strand_create_update_archive_restore_cas".to_owned(),
                        passed: lifecycle_ok,
                        detail: format!("strand_id={strand_id}, lifecycle_ok={lifecycle_ok}"),
                    });

                    // Stale expected_commit_id (using superseded strand_create_commit) MUST fail
                    // closed!
                    let mut stale_patch = Patch::new();
                    let _ = stale_patch.insert_op(
                        "metadata.title",
                        PatchOp::set(Value::String("Stale Overwrite Attempt".to_owned())),
                    );
                    let stale_upd = StrandPatchPayload {
                        strand_id: strand_id.clone(),
                        patch: stale_patch,
                        expected_synthesis_commit_id: None,
                        expected_commit_id: Some(strand_create_commit.commit_id),
                    };
                    let stale_res = submit_typed_event_stamped::<event_spec::StrandUpdate>(
                        primary,
                        scope.clone(),
                        stale_upd,
                        founder_stamp_for(
                            "ak.strand.update",
                            &shared.realm_id,
                            shared.founder_grant_id.as_ref(),
                        ),
                        &shared.station_keys,
                    )
                    .await;
                    records.push(CaseTranscriptRecord {
                        case_id: "stale_expected_commit_id_cas_rejected_zero_write".to_owned(),
                        passed: stale_res.is_err(),
                        detail: match stale_res {
                            Err(err) => format!("stale CAS cleanly rejected: {err}"),
                            Ok(_) => "stale expected_commit_id was unexpectedly accepted".into(),
                        },
                    });
                }
                Err(err) => {
                    records.push(CaseTranscriptRecord {
                        case_id: "strand_create_update_archive_restore_cas".to_owned(),
                        passed: false,
                        detail: format!("ak.strand.update failed: {err}"),
                    });
                }
            }
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "strand_create_update_archive_restore_cas".to_owned(),
                passed: false,
                detail: format!("ak.strand.create failed: {err}"),
            });
        }
    }

    // 3. Message create -> Message revise (CAS) -> Reaction add.
    if let Some(strand_id) = shared.primary_strand_id.clone() {
        let msg_payload = MessageCreatePayload::with_content(
            strand_id.clone(),
            "discussion",
            ContentBlock::text("hello from Tier 0 reference validator"),
        );
        match submit_typed_event_stamped::<event_spec::MessageCreate>(
            primary,
            scope.clone(),
            msg_payload,
            founder_stamp_for(
                "ak.message.create",
                &shared.realm_id,
                shared.founder_grant_id.as_ref(),
            ),
            &shared.station_keys,
        )
        .await
        {
            Ok((msg_ev, msg_commit)) => {
                shared.last_realm_commit = msg_commit.clone();
                let _ = apply_to_local_reducer(&mut reducer, 8, &msg_ev, &msg_commit);
                let message_id = MessageId::from_event_id(&msg_ev.event_id);

                let revise_payload = MessageRevisePayload {
                    message_id: message_id.clone(),
                    expected_commit_id: msg_commit.commit_id.clone(),
                    creation_context: MessageCreationContext {
                        strand_id: strand_id.clone(),
                        created_by: msg_ev.actor_id.clone(),
                        created_at: msg_ev.created_at,
                    },
                    track_name: None,
                    content: Some(ContentBlock::text(
                        "revised hello from Tier 0 reference validator",
                    )),
                    encrypted_content: None,
                    metadata: None,
                    encrypted_metadata: None,
                    reason: Some("typo fix".to_owned()),
                };
                let rev_ok = match submit_typed_event_stamped::<event_spec::MessageRevise>(
                    primary,
                    scope.clone(),
                    revise_payload,
                    founder_stamp_for(
                        "ak.message.revise",
                        &shared.realm_id,
                        shared.founder_grant_id.as_ref(),
                    ),
                    &shared.station_keys,
                )
                .await
                {
                    Ok((rev_ev, rev_commit)) => {
                        shared.last_realm_commit = rev_commit.clone();
                        apply_to_local_reducer(&mut reducer, 9, &rev_ev, &rev_commit)
                    }
                    Err(_) => false,
                };

                let reaction_payload = ReactionPayload {
                    target_ref: message_id.to_string(),
                    key: "+1".to_owned(),
                    annotation: None,
                    encrypted_payload: None,
                };
                let reaction_ok = match submit_typed_event_stamped::<event_spec::ReactionAdd>(
                    primary,
                    scope,
                    reaction_payload,
                    founder_stamp_for(
                        "ak.reaction.add",
                        &shared.realm_id,
                        shared.founder_grant_id.as_ref(),
                    ),
                    &shared.station_keys,
                )
                .await
                {
                    Ok((react_ev, react_commit)) => {
                        shared.last_realm_commit = react_commit.clone();
                        apply_to_local_reducer(&mut reducer, 10, &react_ev, &react_commit)
                    }
                    Err(_) => false,
                };

                records.push(CaseTranscriptRecord {
                    case_id: "message_create_revise_and_reaction_add".to_owned(),
                    passed: rev_ok && reaction_ok,
                    detail: format!(
                        "message_id={message_id}, revise_ok={rev_ok}, reaction_ok={reaction_ok}"
                    ),
                });
            }
            Err(err) => {
                records.push(CaseTranscriptRecord {
                    case_id: "message_create_revise_and_reaction_add".to_owned(),
                    passed: false,
                    detail: format!("ak.message.create failed: {err}"),
                });
            }
        }
    }

    finalize_suite_report("state", &records, config)
}

async fn execute_capability_suite(
    config: &CoreInteropRunConfig,
    primary: &LiveActorHandle,
    secondary: Option<&LiveActorHandle>,
    shared: Option<&mut SharedInteropState>,
) -> SuiteExecutionReport {
    let mut records = Vec::new();
    let Some(shared) = shared else {
        records.push(CaseTranscriptRecord {
            case_id: "capability_prerequisite_realm".to_owned(),
            passed: false,
            detail: "core_event_store did not produce an initialized Realm".to_owned(),
        });
        return finalize_suite_report("capability", &records, config);
    };
    let Some(secondary) = secondary else {
        records.push(CaseTranscriptRecord {
            case_id: "secondary_dpop_actor_required".to_owned(),
            passed: false,
            detail: "dpop_session_file.secondary_actor is required to verify multi-actor capability grant/revoke".to_owned(),
        });
        return finalize_suite_report("capability", &records, config);
    };
    let Some(strand_id) = shared.primary_strand_id.clone() else {
        records.push(CaseTranscriptRecord {
            case_id: "capability_prerequisite_strand".to_owned(),
            passed: false,
            detail: "state suite did not produce an active Strand".to_owned(),
        });
        return finalize_suite_report("capability", &records, config);
    };

    let scope = ScopeRef::Realm {
        realm_id: shared.realm_id.clone(),
    };

    // Case 1: Unauthorized second actor write BEFORE membership & grant fails closed.
    let unauth_msg = MessageCreatePayload::with_content(
        strand_id.clone(),
        "discussion",
        ContentBlock::text("unauthorized before join/grant"),
    );
    let unauth_res = submit_typed_event_stamped::<event_spec::MessageCreate>(
        secondary,
        scope.clone(),
        unauth_msg,
        EventAuthStamp::None,
        &shared.station_keys,
    )
    .await;
    records.push(CaseTranscriptRecord {
        case_id: "unauthorized_second_actor_denied_before_grant".to_owned(),
        passed: unauth_res.is_err(),
        detail: match unauth_res {
            Err(err) => format!("unauthorized write denied fail-closed: {err}"),
            Ok(_) => "unauthorized second actor write was unexpectedly admitted".to_owned(),
        },
    });

    // Case 2: Admit second actor via self-signed ak.member.state{join} in Public Realm,
    // verify write still denied before grant, then issue ak.capability.grant -> effective_grants
    // cross-check + authorized write.
    let join_payload = MembershipPayload::join(
        shared.realm_id.clone(),
        secondary.actor_id.clone(),
        "Tier 0 capability suite member join",
    );
    let join_res = submit_typed_event_stamped::<event_spec::MemberState>(
        secondary,
        scope.clone(),
        join_payload,
        EventAuthStamp::None,
        &shared.station_keys,
    )
    .await;
    if let Err(err) = join_res {
        records.push(CaseTranscriptRecord {
            case_id: "capability_grant_effective_resolve_and_authorized_write".to_owned(),
            passed: false,
            detail: format!("ak.member.state join failed: {err}"),
        });
        return finalize_suite_report("capability", &records, config);
    }

    let msg_action = registered_grant_action_for_kind("ak.message.create")
        .unwrap_or_else(|| "ak.message.create".to_owned());
    let target_selector = WireResourceSelector::strand(shared.realm_id.clone(), strand_id.clone());
    let grant_body = CapabilityGrantCreateBody {
        schema: SchemaId::CAPABILITY_V1.to_owned(),
        realm_id: Some(shared.realm_id.clone()),
        issuer_id: primary.actor_id.clone(),
        subject: CapabilitySubject::Actor(secondary.actor_id.clone()),
        actions: vec![msg_action.clone()],
        resources: vec![target_selector.clone()],
        constraints: arkret_canonical::OptionalField::default(),
        issued_at: Timestamp::now(),
        issuer_authority_refs: vec![IssuerAuthorityRef::RealmRoot {
            realm_id: shared.realm_id.clone(),
            authority_event_ref: shared.realm_id.event_id(),
            authority_generation: 0,
        }],
    };
    let grant_res = submit_typed_event_stamped::<event_spec::CapabilityGrant>(
        primary,
        scope.clone(),
        CapabilityGrantPayload { grant: grant_body },
        EventAuthStamp::RealmOwnerRoot(shared.realm_id.clone()),
        &shared.station_keys,
    )
    .await;

    let grant_outcome = match grant_res {
        Ok((grant_ev, grant_commit)) => {
            shared.last_realm_commit = grant_commit.clone();
            let gid = GrantId::from_event_id(&grant_ev.event_id);

            // Resolve effective grants and cross-check with ReferenceAuthzEvaluator!
            let eff_res = secondary
                .client
                .effective_grants(&shared.realm_id, &secondary.actor_id)
                .await;
            let eval_ok = match eff_res {
                Ok(snapshot) => {
                    let grants: Vec<_> = snapshot.grants.into_iter().map(|g| g.grant).collect();
                    let has_gid = grants.iter().any(|g| g.id == gid);
                    let authz_verdict = evaluate_authorization(&AuthzEvaluationInput {
                        actor: secondary.actor_id.clone(),
                        actions: vec![msg_action],
                        target: target_selector.clone(),
                        at: Timestamp::now(),
                        grants,
                        facts: AuthzFactsInput::default(),
                        verified_approvals: Vec::new(),
                        controller_context: None,
                    });
                    has_gid && authz_verdict.is_ok_and(|v| v.allowed)
                }
                Err(_) => false,
            };

            // Authorized write by secondary actor referencing the accepted GrantId
            let auth_msg = MessageCreatePayload::with_content(
                strand_id.clone(),
                "discussion",
                ContentBlock::text("authorized message by second actor"),
            );
            let write_ok = submit_typed_event_stamped::<event_spec::MessageCreate>(
                secondary,
                scope.clone(),
                auth_msg,
                EventAuthStamp::Grant(gid.clone()),
                &shared.station_keys,
            )
            .await
            .is_ok();

            records.push(CaseTranscriptRecord {
                case_id: "capability_grant_effective_resolve_and_authorized_write".to_owned(),
                passed: eval_ok && write_ok,
                detail: format!(
                    "grant_id={gid}, effective_eval_ok={eval_ok}, authorized_write_ok={write_ok}"
                ),
            });
            Some((gid, grant_commit.commit_id))
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "capability_grant_effective_resolve_and_authorized_write".to_owned(),
                passed: false,
                detail: format!("ak.capability.grant failed: {err}"),
            });
            None
        }
    };

    // Case 3: ak.capability.revoke immediately denies subsequent writes by second actor.
    if let Some((gid, grant_commit_id)) = grant_outcome {
        let revoke_payload = CapabilityRevokePayload {
            grant_id: gid.clone(),
            expected_commit_id: grant_commit_id,
            reason: Some("Tier 0 capability revocation test".to_owned()),
        };
        match submit_typed_event_stamped::<event_spec::CapabilityRevoke>(
            primary,
            scope.clone(),
            revoke_payload,
            EventAuthStamp::RealmOwnerRoot(shared.realm_id.clone()),
            &shared.station_keys,
        )
        .await
        {
            Ok((_, rev_commit)) => {
                shared.last_realm_commit = rev_commit;
                let post_revoke_msg = MessageCreatePayload::with_content(
                    strand_id,
                    "discussion",
                    ContentBlock::text("must fail after capability revoke"),
                );
                let post_res = submit_typed_event_stamped::<event_spec::MessageCreate>(
                    secondary,
                    scope,
                    post_revoke_msg,
                    EventAuthStamp::Grant(gid),
                    &shared.station_keys,
                )
                .await;
                records.push(CaseTranscriptRecord {
                    case_id: "capability_revoke_enforces_immediate_denial".to_owned(),
                    passed: post_res.is_err(),
                    detail: match post_res {
                        Err(err) => format!("post-revoke write denied fail-closed: {err}"),
                        Ok(_) => "post-revoke write was unexpectedly admitted".to_owned(),
                    },
                });
            }
            Err(err) => {
                records.push(CaseTranscriptRecord {
                    case_id: "capability_revoke_enforces_immediate_denial".to_owned(),
                    passed: false,
                    detail: format!("ak.capability.revoke failed: {err}"),
                });
            }
        }
    }

    finalize_suite_report("capability", &records, config)
}

async fn execute_security_negative_suite(
    config: &CoreInteropRunConfig,
    primary: &LiveActorHandle,
    shared: Option<&SharedInteropState>,
) -> SuiteExecutionReport {
    let mut records = Vec::new();
    let viewer_url = primary
        .base_url
        .join("/_arkret/self/account/viewer")
        .expect("valid viewer path");
    let submit_url = primary
        .base_url
        .join("/_arkret/self/events")
        .expect("valid events submit path");

    // Case 1: Missing DPoP proof header -> HTTP 401.
    match primary
        .raw_http
        .get(viewer_url.clone())
        .header(
            AUTHORIZATION,
            format!("DPoP {}", primary.config.dpop_access_token),
        )
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            records.push(CaseTranscriptRecord {
                case_id: "missing_dpop_proof_rejected_401".to_owned(),
                passed: status == 401,
                detail: format!("HTTP status={status}"),
            });
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "missing_dpop_proof_rejected_401".to_owned(),
                passed: false,
                detail: format!("request failed: {err}"),
            });
        }
    }

    // Case 2: Malformed / wrong-key DPoP proof -> HTTP 401.
    let rogue_dpop_key = SigningKey::from_bytes(&[0x99; 32]);
    let rogue_proof = build_dpop_proof(
        &DpopProofRequest::new("GET", dpop_htu_string(&viewer_url))
            .access_token(primary.config.dpop_access_token.clone()),
        &rogue_dpop_key,
    )
    .map(|p| p.proof_jwt)
    .unwrap_or_else(|_| "malformed.dpop.jwt".to_owned());
    match primary
        .raw_http
        .get(viewer_url.clone())
        .header(
            AUTHORIZATION,
            format!("DPoP {}", primary.config.dpop_access_token),
        )
        .header("DPoP", rogue_proof)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            records.push(CaseTranscriptRecord {
                case_id: "wrong_holder_dpop_proof_rejected_401".to_owned(),
                passed: status == 401,
                detail: format!("HTTP status={status}"),
            });
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "wrong_holder_dpop_proof_rejected_401".to_owned(),
                passed: false,
                detail: format!("request failed: {err}"),
            });
        }
    }

    // Case 3: Query-string ?access_token= credential leakage rejected (400 or 401).
    let mut query_token_url = viewer_url.clone();
    query_token_url.set_query(Some(&format!(
        "access_token={}",
        primary.config.dpop_access_token
    )));
    match primary.raw_http.get(query_token_url).send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            records.push(CaseTranscriptRecord {
                case_id: "query_string_access_token_rejected".to_owned(),
                passed: matches!(status, 400 | 401 | 403),
                detail: format!("HTTP status={status}"),
            });
        }
        Err(err) => {
            records.push(CaseTranscriptRecord {
                case_id: "query_string_access_token_rejected".to_owned(),
                passed: false,
                detail: format!("request failed: {err}"),
            });
        }
    }

    if let Some(shared) = shared {
        let scope = ScopeRef::Realm {
            realm_id: shared.realm_id.clone(),
        };
        let valid_strand_payload = build_chat_strand_create_payload(
            shared.realm_id.clone(),
            primary.actor_id.clone(),
            "Probe Strand",
        );
        if let Ok(valid_event) = author_and_sign_event::<event_spec::StrandCreate>(
            primary,
            scope.clone(),
            valid_strand_payload,
        ) {
            // Case 4: Undeclared field / empty payload schema_violation rejection.
            let mut unknown_field_doc =
                serde_json::to_value(EventAdmissionSubmission::new(valid_event.clone()))
                    .unwrap_or(Value::Null);
            if let Some(obj) = unknown_field_doc.as_object_mut() {
                obj.insert(
                    "unexpected_interop_probe_member".to_owned(),
                    Value::Bool(true),
                );
            }
            let unknown_bytes = canonical_json_value_bytes(&unknown_field_doc).unwrap_or_default();
            let (unk_rejected, unk_detail) =
                post_raw_dpop_submit(primary, &submit_url, unknown_bytes).await;
            records.push(CaseTranscriptRecord {
                case_id: "unknown_field_schema_violation_rejected".to_owned(),
                passed: unk_rejected,
                detail: unk_detail,
            });

            // Case 5: 1-bit Event producer_proof signature tamper -> signature_invalid rejection.
            let mut tampered_event = valid_event.clone();
            if let Some(proof) = tampered_event.producer_proof.as_mut()
                && let Some(sig_str) = proof.signature.as_ref()
                && let Ok(mut sig_bytes) = base64url_decode(sig_str)
                && !sig_bytes.is_empty()
            {
                sig_bytes[0] ^= 0x01;
                proof.signature = Some(base64url_encode(&sig_bytes));
            }
            let tampered_bytes =
                canonical_json_bytes(&EventAdmissionSubmission::new(tampered_event))
                    .unwrap_or_default();
            let (sig_rejected, sig_detail) =
                post_raw_dpop_submit(primary, &submit_url, tampered_bytes).await;
            records.push(CaseTranscriptRecord {
                case_id: "one_bit_event_signature_tamper_rejected".to_owned(),
                passed: sig_rejected,
                detail: sig_detail,
            });

            // Case 6: Published test-material-registry.json private seed rejected.
            let published_seed: [u8; 32] = std::array::from_fn(|idx| idx as u8);
            let published_key = SigningKey::from_bytes(&published_seed);
            let mut test_mat_raw = valid_event;
            test_mat_raw.producer_proof = None;
            if let Ok(mut authored) =
                AuthoredEvent::finalize_with_digest_suite(test_mat_raw, DigestSuite::Sha256)
            {
                let signer = Ed25519DetachedJwsSigner::new(
                    published_key,
                    primary.config.verification_method.as_str(),
                );
                let _ = sign_event(
                    &mut authored,
                    &signer,
                    SignEventOptions::new().with_created_at(Timestamp::now()),
                );
                let body =
                    canonical_json_bytes(&EventAdmissionSubmission::new(authored.into_event()))
                        .unwrap_or_default();
                let (tm_rejected, tm_detail) =
                    post_raw_dpop_submit(primary, &submit_url, body).await;
                records.push(CaseTranscriptRecord {
                    case_id: "published_test_material_key_rejected".to_owned(),
                    passed: tm_rejected,
                    detail: tm_detail,
                });
            }
        }
    } else {
        records.push(CaseTranscriptRecord {
            case_id: "security_negative_event_probes_prerequisite".to_owned(),
            passed: false,
            detail: "core_event_store did not initialize a Realm for signed Event negative probes"
                .to_owned(),
        });
    }

    finalize_suite_report("security_negative", &records, config)
}

async fn post_raw_dpop_submit(
    actor: &LiveActorHandle,
    submit_url: &Url,
    body_bytes: Vec<u8>,
) -> (bool, String) {
    let proof = match build_dpop_proof(
        &DpopProofRequest::new("POST", dpop_htu_string(submit_url))
            .access_token(actor.config.dpop_access_token.clone()),
        &actor.dpop_key,
    ) {
        Ok(p) => p.proof_jwt,
        Err(err) => return (false, format!("failed to mint DPoP proof: {err}")),
    };
    let idem = uuid_v7_at(Timestamp::now().as_millisecond().max(0) as u64).to_string();
    match actor
        .raw_http
        .post(submit_url.clone())
        .header(
            AUTHORIZATION,
            format!("DPoP {}", actor.config.dpop_access_token),
        )
        .header("DPoP", proof)
        .header(HEADER_IDEMPOTENCY_KEY, idem)
        .header(CONTENT_TYPE, "application/json")
        .body(body_bytes)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            if status >= 400 {
                return (true, format!("HTTP {status}: {text}"));
            }
            if let Ok(AuthoritySubmitResponseBody::Rejected { reason_code, .. }) =
                serde_json::from_str::<AuthoritySubmitResponseBody>(&text)
            {
                return (true, format!("Rejected with reason_code={reason_code}"));
            }
            (
                false,
                format!("unexpectedly accepted (HTTP {status}): {text}"),
            )
        }
        Err(err) => (false, format!("transport error: {err}")),
    }
}

fn build_signed_ordinary_realm_bootstrap(
    founder: &LiveActorHandle,
    station_service_id: &DidCoreId,
    trust_domain_raw: &str,
    title: &str,
) -> Result<(
    RealmId,
    Event,
    OrdinaryRealmBootstrapUnitSubmission,
    VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
)> {
    let genesis = RealmGenesis::new(
        RealmPurpose::Collaboration,
        GenesisSalt::generate()?,
        TrustDomainId::new(trust_domain_raw.to_owned())?,
        SecurityClass::Standard,
        station_service_id.clone(),
        JoinRule::Public,
        HistoryAccess::SinceJoin,
        Discoverability::Public,
        None,
        None,
    )?;
    let create_event = author_and_sign_event_stamped::<event_spec::RealmCreate>(
        founder,
        ScopeRef::RealmGenesis,
        RealmCreatePayload::new(genesis),
        EventAuthStamp::None,
    )?;
    let realm_id = RealmId::from_event_id(&create_event.event_id);
    let realm_scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };

    let mut profile = RealmProfile::new(title)?;
    profile.summary = Some(title.to_owned());
    let profile_event = author_and_sign_event_stamped::<event_spec::RealmProfile>(
        founder,
        realm_scope.clone(),
        RealmProfilePayload::new(None, profile),
        EventAuthStamp::RealmOwnerRoot(realm_id.clone()),
    )?;

    let policy_bundle = RealmPolicyBundlePayload::new(1);
    let visible_station = PlaintextVisibleService::new(
        station_service_id.clone(),
        PlaintextVisibleServiceKind::Station,
        vec![
            PlaintextDataClassKind::MessageContent,
            PlaintextDataClassKind::StrandContent,
            PlaintextDataClassKind::AttachmentPlaintext,
            PlaintextDataClassKind::AttachmentPreview,
            PlaintextDataClassKind::Thumbnail,
            PlaintextDataClassKind::FullTextIndex,
            PlaintextDataClassKind::SearchSnippet,
            PlaintextDataClassKind::NotificationSummary,
            PlaintextDataClassKind::InboxPreview,
            PlaintextDataClassKind::HistoryPreview,
        ],
        vec!["tier-0-core-interop".to_owned()],
        PlaintextServiceVisibility::PrivatePlaintext,
    );
    let settings = RealmSettings {
        join_rule: RealmJoinRuleValue::Public,
        discoverability: RealmDiscoveryValue {
            discoverability: RealmDiscoverability::Public,
            directory_visibility: None,
            allowed_discoverers: Vec::new(),
            directory_ids: Vec::new(),
            anti_enumeration: None,
        },
        history_access: HistoryAccess::SinceJoin,
        schema_refs: Vec::new(),
        default_strand_id: None,
        preview_policy: PreviewPolicyPayloadValue {
            preview_kind: "public_card".to_owned(),
            audiences: vec!["invited".to_owned()],
            fields: vec!["title".to_owned()],
            history: None,
            token: None,
        },
        asset_privacy_policy: RealmAssetPrivacyPolicyValue {
            download_mode: Some(AssetDownloadMode::ProviderProxy),
            allowed_modes: vec![AssetDownloadMode::ProviderProxy],
            routing_unlinkability_required: None,
            direct_download_allowed: Some(false),
            upload_ids: None,
            download_proxy_ids: None,
            ohttp_gateway_ids: None,
            max_plaintext_metadata: None,
            client_digest_check_required: Some(true),
        },
        read_receipt_policy: ReadReceiptPolicyPayload {
            disclosure: Some(ReadReceiptDisclosure::Required),
            visibility: None,
        },
        search_policy: SearchPolicy {
            enabled_profile_refs: Vec::new(),
            allowed_service_ids: Vec::new(),
            data_classes: Vec::new(),
            index_retention_ms: None,
            revocation_behavior: None,
        },
        plaintext_visible_services: vec![visible_station],
        media_service: None,
        policy_components: policy_bundle,
    };
    let settings_event = author_and_sign_event_stamped::<event_spec::RealmSettingsUpdate>(
        founder,
        realm_scope.clone(),
        RealmSettingsUpdatePayload {
            expected_commit_id: None,
            settings,
        },
        EventAuthStamp::RealmOwnerRoot(realm_id.clone()),
    )?;

    let join_event = author_and_sign_event_stamped::<event_spec::MemberState>(
        founder,
        realm_scope,
        MembershipPayload::join(
            realm_id.clone(),
            founder.actor_id.clone(),
            "founder bootstrap join",
        ),
        EventAuthStamp::None,
    )?;

    let idem_uuid = UuidV7::new(uuid_v7_at(Timestamp::now().as_millisecond().max(0) as u64))?;
    let unit = OrdinaryRealmBootstrapUnitSubmission {
        unit_kind: OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
        idempotency_key: idem_uuid,
        events: vec![
            EventAdmissionSubmission::new(create_event.clone()),
            EventAdmissionSubmission::new(profile_event),
            EventAdmissionSubmission::new(settings_event),
            EventAdmissionSubmission::new(join_event),
        ],
    };
    let body = SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit.clone());
    let ctx = founder.verification_context();
    let verified_events: Vec<VerifiedProducerEvent> = body
        .producer_events()
        .into_iter()
        .map(|ev| VerifiedProducerEvent::verify(ev.clone(), &ctx))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let verified = VerifiedSubmission::from_verified_events(body, &verified_events)?;
    Ok((realm_id, create_event, unit, verified))
}

fn build_chat_strand_create_payload(
    realm_id: RealmId,
    created_by: ActorId,
    title: &str,
) -> StrandCreatePayload {
    StrandCreatePayload {
        object: Strand::new_create(realm_id, title, created_by),
        initial_placement: None,
    }
}

fn owner_directly_authors(event_kind: &str) -> bool {
    arkret_policy::authz::owner_may_author_event_kind(event_kind).unwrap_or(false)
}

fn registered_grant_action_for_kind(event_kind: &str) -> Option<String> {
    arkret_schema::REGISTERED_CAPABILITY_ACTIONS
        .iter()
        .filter(|descriptor| descriptor.target_event_kinds.contains(&event_kind))
        .filter(|descriptor| {
            arkret_policy::authz::owner_may_grant(descriptor.action.as_str()).unwrap_or(false)
        })
        .min_by_key(|descriptor| descriptor.target_event_kinds.len())
        .map(|descriptor| descriptor.action.as_str().to_owned())
}

async fn submit_typed_event_stamped<K: arkret_event_draft::EventSpec>(
    actor: &LiveActorHandle,
    scope: ScopeRef,
    payload: K::Payload,
    stamp: EventAuthStamp,
    station_keys: &RealmAuthorityKeyMap,
) -> Result<(Event, StreamCommit)> {
    let event = author_and_sign_event_stamped::<K>(actor, scope, payload, stamp)?;
    let ctx = actor.verification_context();
    let verified_event = VerifiedProducerEvent::verify(event.clone(), &ctx)?;
    let submission = EventAdmissionSubmission::new(event.clone());
    let verified_sub = VerifiedSubmission::from_verified_events(
        submission,
        std::slice::from_ref(&verified_event),
    )?;
    let outcome = actor.client.submit_event(&verified_sub).await?;
    match outcome {
        AuthoritySubmitResponseBody::Accepted { status, commit } => {
            if !matches!(
                status,
                AuthorityCommitStatus::Committed | AuthorityCommitStatus::Duplicate
            ) {
                return Err(ValidatorError::Protocol(
                    "unexpected commit status".to_owned(),
                ));
            }
            verify_station_commit(&commit, station_keys)?;
            Ok((event, commit))
        }
        AuthoritySubmitResponseBody::Rejected { reason_code, .. } => Err(ValidatorError::Protocol(
            format!("Event rejected with reason_code={reason_code}"),
        )),
    }
}

fn author_and_sign_event<K: arkret_event_draft::EventSpec>(
    actor: &LiveActorHandle,
    scope: ScopeRef,
    payload: K::Payload,
) -> Result<Event> {
    author_and_sign_event_stamped::<K>(actor, scope, payload, EventAuthStamp::None)
}

fn author_and_sign_event_stamped<K: arkret_event_draft::EventSpec>(
    actor: &LiveActorHandle,
    scope: ScopeRef,
    payload: K::Payload,
    stamp: EventAuthStamp,
) -> Result<Event> {
    let now = Timestamp::now();
    let mut draft = TypedEventDraft::<K>::new(scope, actor.actor_id.clone(), payload)?;
    match stamp {
        EventAuthStamp::None => {}
        EventAuthStamp::RealmOwnerRoot(realm_id) => {
            draft = draft.with_authorization_ref(AuthorizationRef::from(realm_id.event_id()));
        }
        EventAuthStamp::Grant(grant_id) => {
            draft = draft.with_semantic_ref(SemanticRef::new(
                grant_id.to_string(),
                SEMANTIC_REF_ROLE_AUTHORIZED_BY,
            ));
        }
    }
    let mut authored = draft.author_with_digest_suite(now, DigestSuite::Sha256)?;
    let signer = Ed25519DetachedJwsSigner::new(
        actor.event_key.clone(),
        actor.config.verification_method.as_str(),
    );
    sign_event(
        &mut authored,
        &signer,
        SignEventOptions::new().with_created_at(now),
    )?;
    Ok(authored.into_event())
}

fn verify_station_commit(commit: &StreamCommit, keys: &RealmAuthorityKeyMap) -> Result<()> {
    commit.validate_content_address()?;
    let pk = resolve_detached_key(
        &commit.signature.verification_method,
        commit.signature.created_at,
        keys,
        None,
    )
    .ok_or_else(|| {
        ValidatorError::Protocol(format!(
            "missing Station public key for StreamCommit verification_method '{}'",
            commit.signature.verification_method
        ))
    })?;
    let unsigned = unsigned_value(commit, &["signature"])?;
    verify_detached_object_signature(
        &commit.signature,
        &unsigned,
        DetachedSignatureContext::StreamCommit,
        &pk,
    )?;
    Ok(())
}

fn apply_to_local_reducer(
    reducer: &mut ReferenceCoreReducer,
    index: usize,
    event: &Event,
    commit: &StreamCommit,
) -> bool {
    let Ok(ev_val) = serde_json::to_value(event) else {
        return false;
    };
    let Ok(cm_val) = serde_json::to_value(commit) else {
        return false;
    };
    reducer
        .apply_step(index, &ev_val, Some(&cm_val))
        .is_ok_and(|out| out.status == ReducerStepStatus::Applied)
}

impl LiveActorHandle {
    fn verification_context(&self) -> ProducerVerificationContext {
        ProducerVerificationContext {
            actor: self.actor_id.clone(),
            verification_method: self.config.verification_method.clone(),
            public_key: self.event_pub_material.clone(),
            digest_suite: DigestSuite::Sha256,
        }
    }
}

fn build_actor_handle(
    base_url: &Url,
    cfg: &DpopActorSessionConfig,
    ca_certs: &[arkret_http_client::TlsCertificate],
    allow_insecure_localhost: bool,
) -> Result<LiveActorHandle> {
    cfg.account_id.validate()?;
    let dpop_key = parse_signing_key_argument(&cfg.dpop_signing_seed_hex)?;
    let event_key = parse_signing_key_argument(&cfg.event_signing_seed_hex)?;
    let event_pub_material = PublicKeyMaterial::Ed25519Raw {
        bytes: event_key.verifying_key().to_bytes().to_vec(),
    };
    let dpop_key_for_cb = dpop_key.clone();
    let dpop_auth = DpopAuth::with_dpop_token(cfg.dpop_access_token.clone(), move |req| {
        build_dpop_proof(&req, &dpop_key_for_cb)
            .map(|proof| proof.proof_jwt)
            .map_err(|err| arkret_http_client::Error::Protocol(err.to_string()))
    });
    let client = build_arkret_client(
        base_url,
        Some(Auth::Dpop(dpop_auth)),
        ca_certs,
        allow_insecure_localhost,
    )?;

    let mut raw_builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    for cert in ca_certs {
        raw_builder = raw_builder.add_root_certificate(
            reqwest::Certificate::from_der(cert)
                .map_err(|err| ValidatorError::Protocol(format!("invalid TLS root: {err}")))?,
        );
    }
    let raw_http = raw_builder.build().map_err(|err| {
        ValidatorError::Protocol(format!("failed to build raw HTTP client: {err}"))
    })?;

    Ok(LiveActorHandle {
        config: cfg.clone(),
        actor_id: ActorId::account(cfg.account_id.clone()),
        dpop_key,
        event_key,
        event_pub_material,
        client,
        raw_http,
        base_url: base_url.clone(),
    })
}

fn build_arkret_client(
    base_url: &Url,
    auth: Option<Auth>,
    ca_certs: &[arkret_http_client::TlsCertificate],
    allow_insecure_localhost: bool,
) -> Result<Client> {
    let mut builder = ClientBuilder::new(base_url.clone());
    if let Some(auth) = auth {
        builder = builder.auth(auth);
    }
    if !ca_certs.is_empty() {
        builder = builder.tls_certs_merge(ca_certs.to_vec());
    }
    if allow_insecure_localhost {
        builder = builder.allow_insecure_localhost();
    }
    if let Some(host) = base_url.host_str()
        && matches!(host, "localhost" | "127.0.0.1")
        && let Some(port) = base_url.port_or_known_default()
    {
        builder = builder.loopback_service_discovery(host, port)?;
    }
    Ok(builder.build()?)
}

fn load_optional_ca_certs(
    ca_path: Option<&Path>,
) -> Result<Vec<arkret_http_client::TlsCertificate>> {
    let Some(path) = ca_path else {
        return Ok(Vec::new());
    };
    let pem = std::fs::read(path)?;
    let certs = arkret_http_client::tls_certificates_from_pem(&pem).map_err(|err| {
        ValidatorError::CliUsage(format!("invalid TLS CA PEM '{}': {err}", path.display()))
    })?;
    Ok(certs)
}

fn parse_dpop_session_file(raw_bytes: &[u8]) -> Result<DpopSessionFileConfig> {
    let doc = parse_strict_json_document(raw_bytes)?;
    let top = ensure_closed_object(
        &doc,
        "dpop_session_file",
        &[
            "primary_actor",
            "secondary_actor",
            "station_public_keys",
            "trust_domain",
        ],
    )?;
    for actor_field in ["primary_actor", "secondary_actor"] {
        if let Some(actor_doc) = top.get(actor_field) {
            ensure_closed_object(
                actor_doc,
                actor_field,
                &[
                    "account_id",
                    "actor_did",
                    "device_id",
                    "verification_method",
                    "dpop_access_token",
                    "dpop_signing_seed_hex",
                    "event_signing_seed_hex",
                ],
            )?;
        }
    }
    Ok(serde_json::from_value(doc)?)
}

fn dpop_htu_string(url: &Url) -> String {
    let mut clean = url.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    clean.to_string()
}

fn finalize_suite_report(
    suite_name: &str,
    records: &[CaseTranscriptRecord],
    config: &CoreInteropRunConfig,
) -> SuiteExecutionReport {
    let executed = records.len() as u64;
    let passed = records.iter().filter(|r| r.passed).count() as u64;
    let failed = executed.saturating_sub(passed);
    let verdict = if executed > 0 && failed == 0 {
        "pass"
    } else {
        "fail"
    };

    let jcs_transcript =
        canonical_json_bytes(&records).unwrap_or_else(|_| suite_name.as_bytes().to_vec());
    let transcript_digest = sha256_digest(&jcs_transcript);

    if let Some(dir) = &config.transcript_output_dir
        && std::fs::create_dir_all(dir).is_ok()
    {
        let out_path = dir.join(format!(
            "{}-{suite_name}-transcript.json",
            config.implementation_id
        ));
        if let Ok(pretty) = serde_json::to_vec_pretty(&records) {
            let _ = std::fs::write(out_path, pretty);
        }
    }

    SuiteExecutionReport {
        suite: suite_name.to_owned(),
        verdict: verdict.to_owned(),
        executed_cases: executed,
        passed_cases: passed,
        failed_cases: failed,
        transcript_digest,
    }
}

fn build_failed_prereq_report(
    config: &CoreInteropRunConfig,
    describe_digest: String,
    diagnostic: &str,
) -> ImplementationInteropReport {
    let suite_results: Vec<SuiteExecutionReport> = REQUIRED_TIER_0_SUITES
        .iter()
        .map(|suite| {
            let rec = vec![CaseTranscriptRecord {
                case_id: format!("{suite}_prerequisite"),
                passed: false,
                detail: diagnostic.to_owned(),
            }];
            finalize_suite_report(suite, &rec, config)
        })
        .collect();

    ImplementationInteropReport {
        implementation_id: config.implementation_id.clone(),
        implementation_version: config.implementation_version.clone(),
        artifact_digest: config.artifact_digest.clone(),
        service_describe_digest: describe_digest,
        client_session_authentication: "rfc9449_dpop".to_owned(),
        claimed_tier_0_profiles: Vec::new(),
        runner_result: "fail".to_owned(),
        passed_suites: Vec::new(),
        suite_results,
    }
}
