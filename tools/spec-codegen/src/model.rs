use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Clone, Debug)]
pub struct LoadedArtifact {
    pub relative_path: &'static str,
}

impl LoadedArtifact {
    pub(crate) fn read<T: DeserializeOwned>(
        artifacts_dir: &Path,
        relative_path: &'static str,
    ) -> Result<(Self, T)> {
        let path = artifacts_dir.join(relative_path);
        let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        let typed =
            serde_json::from_value(value).with_context(|| format!("decode {}", path.display()))?;
        Ok((Self { relative_path }, typed))
    }
}

#[derive(Debug)]
pub struct SpecInputs {
    pub id_kinds_source: LoadedArtifact,
    pub id_kinds: IdKindRegistry,
    pub capability_actions_source: LoadedArtifact,
    pub capability_actions: CapabilityActionRegistry,
    pub schemas_source: LoadedArtifact,
    pub schemas: SchemaRegistry,
    pub account_data_source: LoadedArtifact,
    pub account_data: AccountDataRegistry,
    pub agent_runtime_source: LoadedArtifact,
    pub agent_runtime: AgentRuntimeRegistry,
    pub contracts_source: LoadedArtifact,
    pub contracts: ContractRegistry,
    pub operations_source: LoadedArtifact,
    pub operations: OperationRegistry,
    pub event_kinds_source: LoadedArtifact,
    pub event_kinds: EventKindRegistry,
    pub deployment_probes_source: LoadedArtifact,
    pub deployment_probes: DeploymentProbeRegistry,
}

impl SpecInputs {
    pub fn load(artifacts_dir: &Path) -> Result<Self> {
        let (account_data_source, account_data) =
            LoadedArtifact::read(artifacts_dir, "registry/account-data-key-registry.json")?;
        let (agent_runtime_source, agent_runtime) =
            LoadedArtifact::read(artifacts_dir, "registry/agent-runtime-scope-registry.json")?;
        let (contracts_source, contracts): (LoadedArtifact, ContractRegistry) =
            LoadedArtifact::read(artifacts_dir, "registry/contract-registry.json")?;
        let capability_actions_source = contracts_source.clone();
        let capability_actions = contracts.capability_action_registry.clone();
        let id_kinds_source = contracts_source.clone();
        let id_kinds = contracts.id_kind_registry.clone();
        let schemas_source = contracts_source.clone();
        let schemas = contracts.schema_registry.clone();
        let operations_source = contracts_source.clone();
        let operations = contracts.operation_registry.clone();
        let event_kinds_source = contracts_source.clone();
        let event_kinds = contracts.event_kind_registry.clone();
        let (deployment_probes_source, deployment_probes) =
            LoadedArtifact::read(artifacts_dir, "deployment-probes.json")?;
        Ok(Self {
            id_kinds_source,
            id_kinds,
            capability_actions_source,
            capability_actions,
            schemas_source,
            schemas,
            account_data_source,
            account_data,
            agent_runtime_source,
            agent_runtime,
            contracts_source,
            contracts,
            operations_source,
            operations,
            event_kinds_source,
            event_kinds,
            deployment_probes_source,
            deployment_probes,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct IdKindRegistry {
    pub id_kinds: Vec<IdKind>,
    pub special_forms: Vec<SpecialIdForm>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct IdKind {
    pub kind: String,
    pub id_form: String,
    pub identity_authority: String,
    pub category: String,
    pub wire_form: String,
    pub status: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SpecialIdForm {
    pub kind: String,
    pub wire_form: String,
    pub payload_pattern: String,
    pub status: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CapabilityActionRegistry {
    pub event_mapping_kind_definitions: BTreeMap<String, String>,
    pub approval_requirement_eligibility: ApprovalRequirementEligibilityRegistry,
    pub actions: Vec<CapabilityAction>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ApprovalRequirementEligibilityRegistry {
    pub actor_private_event_eligibility: Option<String>,
    pub eligibility_kind_definitions: BTreeMap<String, String>,
    pub event_mapping_defaults: BTreeMap<String, String>,
    pub carriers: Vec<ApprovalEvidenceCarrier>,
    pub default_carrier_by_eligibility_kind: BTreeMap<String, String>,
    pub action_overrides: Vec<ApprovalEligibilityOverride>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ApprovalEvidenceCarrier {
    pub carrier_id: String,
    pub carrier_class: String,
    pub operation: String,
    pub request_schema_ref: String,
    pub carrier_schema_ref: String,
    pub carrier_field: String,
    pub evidence_schema_ref: String,
    pub allowed_target_kinds: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ApprovalEligibilityOverride {
    pub action: String,
    pub eligibility_kind: String,
    pub carrier_id: String,
    pub approver_capability_action: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CapabilityAction {
    pub action: String,
    pub category: String,
    #[serde(rename = "action_risk_tier")]
    pub risk_tier: String,
    #[serde(default)]
    pub required_constraints: Vec<String>,
    #[serde(default)]
    pub required_evaluator_checks: Vec<String>,
    #[serde(default)]
    pub target_event_kinds: Vec<String>,
    #[serde(default)]
    pub grant_authority_actions: Vec<String>,
    pub profile: Option<String>,
    #[serde(default)]
    pub root_control_only: bool,
    #[serde(default)]
    pub subject_only: bool,
    pub event_mapping_kind: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SchemaRegistry {
    pub schemas: Vec<SchemaRegistration>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SchemaRegistration {
    pub schema: String,
    pub file: String,
    #[serde(default = "active_status")]
    pub status: String,
}

fn active_status() -> String {
    "active".to_owned()
}

#[derive(Debug, Deserialize)]
pub struct AccountDataRegistry {
    pub account_data_key_patterns: Vec<AccountDataPattern>,
}

#[derive(Debug, Deserialize)]
pub struct AccountDataPattern {
    pub key_pattern: String,
    pub scope: String,
    pub storage: String,
    pub plaintext_schema: Option<String>,
    pub encrypted_value_schema: Option<String>,
    pub writer_authorities: Vec<String>,
    pub holder_self_operations: Vec<String>,
    pub write_event_kinds: Vec<String>,
    pub deletion_mode: String,
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct AgentRuntimeRegistry {
    pub layers: Vec<AgentRuntimeLayer>,
    pub capability_sets: BTreeMap<String, AgentCapabilitySet>,
    pub feature_additions: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct AgentRuntimeLayer {
    pub layer: String,
    pub missing_reason: String,
    pub recovery: String,
}

#[derive(Debug, Deserialize)]
pub struct AgentCapabilitySet {
    pub selection_rule: String,
    pub activation_operations: Vec<String>,
    pub mandatory_operations: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ContractRegistry {
    pub capability_action_registry: CapabilityActionRegistry,
    pub id_kind_registry: IdKindRegistry,
    pub schema_registry: SchemaRegistry,
    pub realm_bootstrap_registry: RealmBootstrapRegistry,
    pub http_signature_contract_registry: HttpSignatureContractRegistry,
    pub protocol_time_tolerance_registry: ProtocolTimeToleranceRegistry,
    pub operation_registry: OperationRegistry,
    pub event_kind_registry: EventKindRegistry,
}

#[derive(Debug, Deserialize)]
pub struct HttpSignatureContractRegistry {
    pub common_contract: HttpSignatureCommonContract,
    pub freshness_profiles: Vec<HttpSignatureFreshnessProfile>,
    pub scenarios: Vec<HttpSignatureScenario>,
}

#[derive(Debug, Deserialize)]
pub struct HttpSignatureCommonContract {
    pub covered_components: Vec<String>,
    pub signature_parameters: Vec<String>,
    pub freshness_profile: String,
}

#[derive(Debug, Deserialize)]
pub struct HttpSignatureFreshnessProfile {
    pub freshness_profile: String,
    pub max_signature_lifetime_seconds: Option<i64>,
    pub created_skew_seconds: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct HttpSignatureScenario {
    pub scenario_id: String,
    #[serde(default)]
    pub operations: Vec<String>,
    pub extends: Option<String>,
    #[serde(default)]
    pub additional_covered_components: Vec<String>,
    #[serde(default)]
    pub conditional_covered_components: Vec<HttpSignatureConditionalComponent>,
    pub required_headers: Vec<String>,
    pub freshness_profile: String,
}

#[derive(Debug, Deserialize)]
pub struct HttpSignatureConditionalComponent {
    pub component: String,
    pub condition: String,
}

#[derive(Debug, Deserialize)]
pub struct ProtocolTimeToleranceRegistry {
    pub tolerances: Vec<ProtocolTimeTolerance>,
    pub clock_tiers: BTreeMap<String, ClockTierDefinition>,
    pub scenarios: Vec<ProtocolTimeToleranceScenario>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ClockTierDefinition {
    pub description: String,
    pub allowed_tolerance_ids: Vec<String>,
    pub allowed_directions: Vec<String>,
    pub max_future_skew_ms: i64,
    pub min_window_ms: Option<i64>,
    pub max_window_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct ProtocolTimeTolerance {
    pub tolerance_id: String,
    pub name: String,
    pub value: i64,
    pub unit: String,
}

#[derive(Debug, Deserialize)]
pub struct ProtocolTimeWindow {
    pub precision_ms: i64,
    pub phase: String,
    pub clock: String,
    pub expiry: String,
    pub elapsed: String,
    pub min_delta_ms: Option<i64>,
    pub min_inclusive: bool,
    pub max_lifetime_ms: Option<i64>,
    pub max_elapsed_ms: Option<i64>,
    pub max_remaining_ms: Option<i64>,
    pub backdate_ms: Option<i64>,
    pub default_lifetime_ms: Option<i64>,
    pub replay_floor_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct ProtocolTimeToleranceScenario {
    pub window: ProtocolTimeWindow,
    pub scenario_id: String,
    pub tolerance_id: String,
    pub clock_tier: String,
    pub direction: String,
    pub comparison: String,
}

#[derive(Debug, Deserialize)]
pub struct RealmBootstrapRegistry {
    pub ordinary_collaboration: RealmBootstrapProfile,
    pub direct_conversation: RealmBootstrapProfile,
    pub first_contact: RealmBootstrapFirstContact,
}

#[derive(Debug, Deserialize)]
pub struct RealmBootstrapProfile {
    pub atomic: bool,
    pub all_or_nothing: bool,
    pub genesis_confirms_complete_unit: bool,
    pub ordered_slots: Vec<RealmBootstrapSlot>,
}

#[derive(Debug, Deserialize)]
pub struct RealmBootstrapSlot {
    pub pair_group: Option<String>,
    pub event_kind: String,
    pub presence: String,
    pub id_source: Option<String>,
    pub condition: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct RealmBootstrapFirstContact {
    pub require_create_derived_realm_id: bool,
    pub require_complete_genesis_state_commitment: bool,
    pub fail_closed_until_complete: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OperationRegistry {
    pub operations: Vec<OperationRegistration>,
    pub surface_groups: Vec<OperationSurfaceGroup>,
    pub high_security_session_authentication_policy: HighSecuritySessionAuthenticationPolicy,
    #[serde(default)]
    pub coordination_relations: Vec<CoordinationRelation>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CoordinationRelation {
    pub relation: String,
    pub entry_service_kind: String,
    pub target_service_kind: String,
    pub entry_operation: String,
    pub sub_operations: Vec<String>,
    pub execution_coupling: String,
    pub request_receipt_binding: String,
    pub durable_owner: String,
    pub fence_transition: String,
    pub crash_recovery_owner: String,
    pub terminal_success_boundary: String,
    #[serde(default)]
    pub error_translations: Vec<CoordinationErrorTranslation>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CoordinationErrorTranslation {
    pub sub_operation: String,
    pub downstream_http_status: u16,
    pub downstream_error_code: String,
    #[serde(default)]
    pub downstream_reason_code: Option<String>,
    pub entry_http_status: u16,
    pub entry_error_code: String,
    #[serde(default)]
    pub entry_reason_code: Option<String>,
    pub recovery_class: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OperationDurableEffect {
    pub kind: String,
    #[serde(default)]
    pub event_kinds: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OperationRegistration {
    pub operation: String,
    #[serde(default)]
    pub durable_effect: Option<OperationDurableEffect>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct HighSecuritySessionAuthenticationPolicy {
    pub applies_to_operation_id_prefix: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OperationSurfaceGroup {
    pub surface: String,
    pub surface_class: String,
    pub profile: Option<String>,
    pub operations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EventKindRegistry {
    pub event_kinds: Vec<EventKindRegistration>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EventKindRegistration {
    pub event_kind: String,
    pub status: String,
    pub wire_scope: String,
    pub id_source: Option<String>,
    pub id_kind: Option<String>,
    #[serde(default)]
    pub id_kinds: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeploymentProbeRegistry {
    pub probes: Vec<DeploymentProbe>,
}

#[derive(Debug, Deserialize)]
pub struct DeploymentProbe {
    pub probe_id: String,
    pub tls: Option<DeploymentProbeTls>,
    pub probe: ProbeContract,
}

#[derive(Debug, Deserialize)]
pub struct ProbeContract {
    pub kind: String,
    #[serde(default)]
    pub required_assertions: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeploymentProbeTls {
    pub required_named_group: String,
}
