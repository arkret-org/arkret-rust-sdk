//! Standalone Arkret v1 reference validator, stream observer, snapshot
//! verifier, authorization evaluator, core reducer, fixture verifier, and
//! Tier 0 black-box interop runner.

pub mod authz_evaluator;
pub mod cli;
pub mod core_reducer;
pub mod error;
pub mod event_verifier;
pub mod evidence;
pub mod fixture_verifier;
pub mod interop_runner;
pub mod jcs;
pub mod snapshot_verifier;
pub mod stream_observer;
pub mod typed_id;

pub use authz_evaluator::{
    AuthzApprovalInput, AuthzControllerContextInput, AuthzEvaluationInput, AuthzEvaluationVerdict,
    AuthzFactsInput, AuthzQuotaReservationReport, evaluate_authorization,
    evaluate_authorization_json,
};
pub use core_reducer::{
    ProjectedCapabilityState, ProjectedMemberState, ProjectedMessageState, ProjectedRealmState,
    ProjectedRelationState, ProjectedSpaceState, ProjectedStrandState, ReducerReplaySummary,
    ReducerStepOutcome, ReducerStepStatus, ReducerTranscriptStep, ReferenceCoreReducer,
    replay_reducer_transcript_json,
};
pub use error::{Result, ValidatorError, parse_public_key_argument, parse_signing_key_argument};
pub use event_verifier::{
    EventTrustBoundary, EventVerificationOptions, EventVerificationStage, EventVerificationVerdict,
    ReferenceEventVerifier,
};
pub use evidence::{
    CERTIFICATION_TIER_0, CORE_INTEROP_EVIDENCE_DOMAIN_PREFIX,
    CORE_INTEROP_EVIDENCE_SCHEMA_VERSION, CoreInteropEvidence, EvidenceIssuer, EvidenceProof,
    EvidenceRunnerInfo, EvidenceVerificationVerdict, ImplementationInteropReport,
    REQUIRED_TIER_0_SUITES, SuiteExecutionReport, compute_tier_0_contract_digest,
    merge_implementation_reports, sign_core_interop_evidence, verify_core_interop_evidence,
};
pub use fixture_verifier::{
    FixtureCaseOutcome, FixtureFileReport, FixtureVerificationSummary, verify_core_fixtures,
    verify_single_fixture,
};
pub use interop_runner::{
    CoreInteropRunConfig, DpopActorSessionConfig, DpopSessionFileConfig, run_tier_0_core_interop,
};
pub use jcs::{JcsVerdict, evaluate_jcs};
pub use snapshot_verifier::{
    SnapshotTailStreamReport, SnapshotVerificationOptions, SnapshotVerificationVerdict,
    verify_snapshot_bundle_json,
};
pub use stream_observer::{
    InitialStreamAnchor, ObservedStreamEntry, ObservedStreamState, ReferenceStreamCommitObserver,
    StreamBundleVerificationVerdict, StreamCommitObservation, StreamObservationStatus,
    verify_stream_bundle_json,
};
pub use typed_id::{TypedIdVerdict, validate_typed_id};
