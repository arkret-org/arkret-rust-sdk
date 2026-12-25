use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;

use anyhow::{Result, bail};

use crate::model::{CapabilityAction, RealmBootstrapProfile, SpecInputs};
use crate::render::{
    associated_name, event_kind_slice, header, option_string, rust_string, string_slice, variant,
};

pub struct GeneratedOutput {
    pub relative_path: PathBuf,
    pub contents: String,
}

pub fn generate(inputs: &SpecInputs) -> Result<Vec<GeneratedOutput>> {
    validate(inputs)?;
    Ok(vec![
        GeneratedOutput {
            relative_path: "crates/signatures/src/generated/http_signature_contract.rs".into(),
            contents: generate_http_signature_contract(inputs)?,
        },
        GeneratedOutput {
            relative_path: "crates/identifiers/src/generated/protocol_time_tolerances.rs".into(),
            contents: generate_protocol_time_tolerances(inputs)?,
        },
        GeneratedOutput {
            relative_path: "crates/wire/src/generated/registry_descriptors.rs".into(),
            contents: generate_registry_descriptors(inputs),
        },
        GeneratedOutput {
            relative_path: "crates/wire/src/generated/runtime_contracts.rs".into(),
            contents: generate_runtime_contracts(inputs),
        },
        GeneratedOutput {
            relative_path: "crates/wire/src/generated/event_runtime_contracts.rs".into(),
            contents: generate_event_runtime_contracts(inputs)?,
        },
        GeneratedOutput {
            relative_path: "crates/wire/src/generated/coordination_relations.rs".into(),
            contents: generate_coordination_relations(inputs)?,
        },
    ])
}

fn generate_http_signature_contract(inputs: &SpecInputs) -> Result<String> {
    let registry = &inputs.contracts.http_signature_contract_registry;
    let profile = registry
        .freshness_profiles
        .iter()
        .find(|profile| profile.freshness_profile == registry.common_contract.freshness_profile)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "HTTP signature common contract references unknown freshness profile {}",
                registry.common_contract.freshness_profile
            )
        })?;
    let max_lifetime = profile.max_signature_lifetime_seconds.ok_or_else(|| {
        anyhow::anyhow!(
            "HTTP signature freshness profile {} has no max_signature_lifetime_seconds",
            profile.freshness_profile
        )
    })?;
    let created_skew = profile.created_skew_seconds.ok_or_else(|| {
        anyhow::anyhow!(
            "HTTP signature freshness profile {} has no created_skew_seconds",
            profile.freshness_profile
        )
    })?;
    if max_lifetime <= 0 || created_skew < 0 {
        bail!("HTTP signature freshness values must be positive/non-negative");
    }

    let scenario_ids = registry
        .scenarios
        .iter()
        .map(|scenario| scenario.scenario_id.as_str())
        .collect::<BTreeSet<_>>();
    if scenario_ids.len() != registry.scenarios.len() {
        bail!("HTTP signature scenario ids must be unique");
    }
    for scenario in &registry.scenarios {
        if scenario.freshness_profile != profile.freshness_profile {
            bail!(
                "HTTP signature scenario {} does not use the common freshness profile",
                scenario.scenario_id
            );
        }
        if let Some(parent) = &scenario.extends
            && !scenario_ids.contains(parent.as_str())
        {
            bail!(
                "HTTP signature scenario {} extends unknown scenario {}",
                scenario.scenario_id,
                parent
            );
        }
    }

    let mut output = header(
        &[&inputs.contracts_source],
        &format!(
            "http_signature_scenarios={}, freshness_profile={}",
            registry.scenarios.len(),
            profile.freshness_profile
        ),
    );
    output.push_str(
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\n\
pub enum HttpSignatureScenario {\n",
    );
    for scenario in &registry.scenarios {
        writeln!(
            output,
            "    {},",
            variant(
                &scenario.scenario_id,
                &["ak.http_signature.scenario.", ".v1"]
            )
        )
        .expect("write to String");
    }
    output.push_str(
        "}\n\n\
#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
pub struct HttpSignatureConditionalComponentDescriptor {\n\
    pub component: &'static str,\n\
    pub condition: &'static str,\n\
}\n\n\
#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
pub struct HttpSignatureScenarioDescriptor {\n\
    pub scenario: HttpSignatureScenario,\n\
    pub scenario_id: &'static str,\n\
    pub extends: Option<HttpSignatureScenario>,\n\
    pub additional_covered_components: &'static [&'static str],\n\
    pub conditional_covered_components: &'static [HttpSignatureConditionalComponentDescriptor],\n\
    pub operations: &'static [&'static str],\n\
    pub required_headers: &'static [&'static str],\n\
    pub freshness_profile_id: &'static str,\n\
}\n\n",
    );
    writeln!(
        output,
        "pub const HTTP_SIGNATURE_FRESHNESS_PROFILE_ID: &str = {};",
        rust_string(&profile.freshness_profile)
    )
    .expect("write to String");
    writeln!(
        output,
        "pub const HTTP_SIGNATURE_MAX_LIFETIME_SECONDS: i64 = {max_lifetime};"
    )
    .expect("write to String");
    writeln!(
        output,
        "pub const HTTP_SIGNATURE_CREATED_SKEW_SECONDS: i64 = {created_skew};"
    )
    .expect("write to String");
    writeln!(
        output,
        "pub const HTTP_SIGNATURE_COMMON_COVERED_COMPONENTS: &[&str] = {};",
        string_slice(&registry.common_contract.covered_components)
    )
    .expect("write to String");
    writeln!(
        output,
        "pub const HTTP_SIGNATURE_REQUIRED_PARAMETERS: &[&str] = {};\n",
        string_slice(&registry.common_contract.signature_parameters)
    )
    .expect("write to String");

    for scenario in &registry.scenarios {
        let name = associated_name(
            &scenario.scenario_id,
            &["ak.http_signature.scenario.", ".v1"],
        );
        writeln!(
            output,
            "const {name}_CONDITIONAL_COMPONENTS: &[HttpSignatureConditionalComponentDescriptor] = &["
        )
        .expect("write to String");
        for conditional in &scenario.conditional_covered_components {
            writeln!(
                output,
                "    HttpSignatureConditionalComponentDescriptor {{ component: {}, condition: {} }},",
                rust_string(&conditional.component),
                rust_string(&conditional.condition)
            )
            .expect("write to String");
        }
        output.push_str("];\n");
    }
    output.push_str(
        "\npub const HTTP_SIGNATURE_SCENARIOS: &[HttpSignatureScenarioDescriptor] = &[\n",
    );
    for scenario in &registry.scenarios {
        let variant_name = variant(
            &scenario.scenario_id,
            &["ak.http_signature.scenario.", ".v1"],
        );
        let const_name = associated_name(
            &scenario.scenario_id,
            &["ak.http_signature.scenario.", ".v1"],
        );
        let parent = scenario.extends.as_ref().map_or_else(
            || "None".to_owned(),
            |parent| {
                format!(
                    "Some(HttpSignatureScenario::{})",
                    variant(parent, &["ak.http_signature.scenario.", ".v1"])
                )
            },
        );
        writeln!(
            output,
            "    HttpSignatureScenarioDescriptor {{ scenario: HttpSignatureScenario::{variant_name}, scenario_id: {}, extends: {parent}, additional_covered_components: {}, conditional_covered_components: {const_name}_CONDITIONAL_COMPONENTS, required_headers: {}, freshness_profile_id: {}, operations: {} }},",
            rust_string(&scenario.scenario_id),
            string_slice(&scenario.additional_covered_components),
            string_slice(&scenario.required_headers),
            rust_string(&scenario.freshness_profile),
            string_slice(&scenario.operations),
        )
        .expect("write to String");
    }
    output.push_str(
        "];\n\n\
pub const fn http_signature_scenario_descriptor(\n\
    scenario: HttpSignatureScenario,\n\
) -> &'static HttpSignatureScenarioDescriptor {\n\
    &HTTP_SIGNATURE_SCENARIOS[scenario as usize]\n\
}\n",
    );
    Ok(output)
}

fn generate_protocol_time_tolerances(inputs: &SpecInputs) -> Result<String> {
    let registry = &inputs.contracts.protocol_time_tolerance_registry;
    validate_protocol_time_tolerances(registry)?;

    let mut output = header(
        &[&inputs.contracts_source],
        &format!(
            "protocol_time_tolerances={}, clock_tiers={}, protocol_time_tolerance_scenarios={}",
            registry.tolerances.len(),
            registry.clock_tiers.len(),
            registry.scenarios.len()
        ),
    );
    output.push_str(
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
pub enum ProtocolTimeToleranceDirection {\n\
    NotApplicable,\n\
    NotAfterCut,\n\
    FutureOnly,\n\
    PastOnly,\n\
    SymmetricTimestamp,\n\
}\n\n\
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\n\
pub enum ClockTier {\n",
    );
    for tier_id in registry.clock_tiers.keys() {
        writeln!(output, "    {},", variant(tier_id, &[])).expect("write to String");
    }
    output.push_str(
        "}\n\n\
#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
pub struct ClockTierDescriptor {\n\
    pub tier: ClockTier,\n\
    pub tier_id: &'static str,\n\
    pub description: &'static str,\n\
    pub allowed_tolerance_ids: &'static [&'static str],\n\
    pub allowed_directions: &'static [ProtocolTimeToleranceDirection],\n\
    pub max_future_skew_ms: i64,\n\
    pub min_window_ms: Option<i64>,\n\
    pub max_window_ms: Option<i64>,\n\
}\n\n\
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\n\
pub enum ProtocolTimeToleranceScenario {\n",
    );
    for scenario in &registry.scenarios {
        writeln!(
            output,
            "    {},",
            protocol_time_scenario_variant(&scenario.scenario_id)
        )
        .expect("write to String");
    }
    output.push_str(
        "}\n\n\
#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
pub struct ProtocolTimeToleranceDescriptor {\n\
    pub tolerance_id: &'static str,\n\
    pub name: &'static str,\n\
    pub value_ms: i64,\n\
}\n\n\
#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
pub struct ProtocolTimeToleranceScenarioDescriptor {\n\
    pub scenario: ProtocolTimeToleranceScenario,\n\
    pub scenario_id: &'static str,\n\
    pub tolerance_id: &'static str,\n\
    pub clock_tier: ClockTier,\n\
    pub direction: ProtocolTimeToleranceDirection,\n\
    pub precision_ms: i64,\n\
    pub phase: &'static str,\n\
    pub clock: &'static str,\n\
    pub expiry: &'static str,\n\
    pub elapsed: &'static str,\n\
    pub min_delta_ms: Option<i64>,\n\
    pub min_inclusive: bool,\n\
    pub max_lifetime_ms: Option<i64>,\n\
    pub max_elapsed_ms: Option<i64>,\n\
    pub max_remaining_ms: Option<i64>,\n\
    pub backdate_ms: Option<i64>,\n\
    pub default_lifetime_ms: Option<i64>,\n\
    pub replay_floor_ms: Option<i64>,\n\
    pub comparison: &'static str,\n\
}\n\n",
    );

    for tolerance in &registry.tolerances {
        writeln!(
            output,
            "pub const {}: i64 = {};",
            associated_name(&tolerance.name, &[]),
            tolerance.value
        )
        .expect("write to String");
    }
    output.push_str(
        "\npub const PROTOCOL_TIME_TOLERANCES: &[ProtocolTimeToleranceDescriptor] = &[\n",
    );
    for tolerance in &registry.tolerances {
        writeln!(
            output,
            "    ProtocolTimeToleranceDescriptor {{ tolerance_id: {}, name: {}, value_ms: {} }},",
            rust_string(&tolerance.tolerance_id),
            rust_string(&tolerance.name),
            associated_name(&tolerance.name, &[])
        )
        .expect("write to String");
    }
    output.push_str("];\n\npub const CLOCK_TIERS: &[ClockTierDescriptor] = &[\n");
    for (tier_id, tier) in &registry.clock_tiers {
        let directions = tier
            .allowed_directions
            .iter()
            .map(|direction| {
                format!(
                    "ProtocolTimeToleranceDirection::{}",
                    variant(direction, &[])
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            output,
            "    ClockTierDescriptor {{ tier: ClockTier::{}, tier_id: {}, description: {}, allowed_tolerance_ids: {}, allowed_directions: &[{directions}], max_future_skew_ms: {}, min_window_ms: {:?}, max_window_ms: {:?} }},",
            variant(tier_id, &[]),
            rust_string(tier_id),
            rust_string(&tier.description),
            string_slice(&tier.allowed_tolerance_ids),
            tier.max_future_skew_ms,
            tier.min_window_ms,
            tier.max_window_ms,
        )
        .expect("write to String");
    }
    output.push_str("];\n\npub const PROTOCOL_TIME_TOLERANCE_SCENARIOS: &[ProtocolTimeToleranceScenarioDescriptor] = &[\n");
    for scenario in &registry.scenarios {
        writeln!(
            output,
            "    ProtocolTimeToleranceScenarioDescriptor {{ scenario: ProtocolTimeToleranceScenario::{}, scenario_id: {}, tolerance_id: {}, clock_tier: ClockTier::{}, direction: ProtocolTimeToleranceDirection::{}, comparison: {}, precision_ms: {:?}, phase: {:?}, clock: {:?}, expiry: {:?}, elapsed: {:?}, min_delta_ms: {:?}, min_inclusive: {:?}, max_lifetime_ms: {:?}, max_elapsed_ms: {:?}, max_remaining_ms: {:?}, backdate_ms: {:?}, default_lifetime_ms: {:?}, replay_floor_ms: {:?} }},",
            protocol_time_scenario_variant(&scenario.scenario_id),
            rust_string(&scenario.scenario_id),
            rust_string(&scenario.tolerance_id),
            variant(&scenario.clock_tier, &[]),
            variant(&scenario.direction, &[]),
            rust_string(&scenario.comparison),
            scenario.window.precision_ms,
            scenario.window.phase,
            scenario.window.clock,
            scenario.window.expiry,
            scenario.window.elapsed,
            scenario.window.min_delta_ms,
            scenario.window.min_inclusive,
            scenario.window.max_lifetime_ms,
            scenario.window.max_elapsed_ms,
            scenario.window.max_remaining_ms,
            scenario.window.backdate_ms,
            scenario.window.default_lifetime_ms,
            scenario.window.replay_floor_ms,
        )
        .expect("write to String");
    }
    output.push_str("];\n\npub fn protocol_time_tolerance(value: &str) -> Option<&'static ProtocolTimeToleranceDescriptor> {\n    PROTOCOL_TIME_TOLERANCES.iter().find(|row| row.tolerance_id == value)\n}\n\npub fn clock_tier(value: &str) -> Option<&'static ClockTierDescriptor> {\n    CLOCK_TIERS.iter().find(|row| row.tier_id == value)\n}\n\npub const fn clock_tier_descriptor(tier: ClockTier) -> &'static ClockTierDescriptor {\n    &CLOCK_TIERS[tier as usize]\n}\n\npub fn protocol_time_tolerance_scenario(value: &str) -> Option<&'static ProtocolTimeToleranceScenarioDescriptor> {\n    PROTOCOL_TIME_TOLERANCE_SCENARIOS.iter().find(|row| row.scenario_id == value)\n}\n\npub const fn protocol_time_tolerance_scenario_descriptor(\n    scenario: ProtocolTimeToleranceScenario,\n) -> &'static ProtocolTimeToleranceScenarioDescriptor {\n    &PROTOCOL_TIME_TOLERANCE_SCENARIOS[scenario as usize]\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn typed_and_wire_scenario_lookups_are_bijective() {\n        for row in PROTOCOL_TIME_TOLERANCE_SCENARIOS {\n            assert_eq!(\n                protocol_time_tolerance_scenario_descriptor(row.scenario),\n                row\n            );\n            assert_eq!(protocol_time_tolerance_scenario(row.scenario_id), Some(row));\n            let tier = clock_tier_descriptor(row.clock_tier);\n            assert!(tier.allowed_tolerance_ids.contains(&row.tolerance_id));\n            assert!(tier.allowed_directions.contains(&row.direction));\n        }\n        for tier in CLOCK_TIERS {\n            assert_eq!(clock_tier_descriptor(tier.tier), tier);\n            assert_eq!(clock_tier(tier.tier_id), Some(tier));\n        }\n        assert_eq!(\n            CLOCK_TIERS.len(),\n            CLOCK_TIERS.last().unwrap().tier as usize + 1\n        );\n        assert_eq!(\n            PROTOCOL_TIME_TOLERANCE_SCENARIOS.len(),\n            PROTOCOL_TIME_TOLERANCE_SCENARIOS.last().unwrap().scenario as usize + 1\n        );\n        assert!(protocol_time_tolerance_scenario(\"ak.time_tolerance.unknown.v1\").is_none());\n        assert!(clock_tier(\"unknown_tier\").is_none());\n    }\n}\n");
    Ok(output)
}

fn generate_coordination_relations(inputs: &SpecInputs) -> Result<String> {
    let relations = &inputs.operations.coordination_relations;
    let operations = inputs
        .operations
        .operations
        .iter()
        .map(|row| row.operation.as_str())
        .collect::<BTreeSet<_>>();
    let mut relation_ids = BTreeSet::new();
    for row in relations {
        if !relation_ids.insert(row.relation.as_str()) {
            bail!("duplicate coordination relation {}", row.relation);
        }
        if !operations.contains(row.entry_operation.as_str()) {
            bail!(
                "coordination relation {} references unknown entry_operation {}",
                row.relation,
                row.entry_operation
            );
        }
        if row.sub_operations.is_empty() {
            bail!(
                "coordination relation {} must declare at least one sub_operation",
                row.relation
            );
        }
        for sub in &row.sub_operations {
            if !operations.contains(sub.as_str()) {
                bail!(
                    "coordination relation {} references unknown sub_operation {}",
                    row.relation,
                    sub
                );
            }
        }
        for err in &row.error_translations {
            if !operations.contains(err.sub_operation.as_str()) {
                bail!(
                    "coordination relation {} error translation references unknown sub_operation {}",
                    row.relation,
                    err.sub_operation
                );
            }
        }
    }

    let mut output = header(
        &[&inputs.operations_source],
        &format!("coordination_relations={}", relations.len()),
    );
    output.push_str(
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\n\
pub enum CoordinationRelation {\n",
    );
    for row in relations {
        writeln!(
            output,
            "    {},",
            coordination_relation_variant(&row.relation)
        )
        .expect("write to String");
    }
    output.push_str(
        "}\n\n\
#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
pub struct CoordinationErrorTranslation {\n\
    pub sub_operation: &'static str,\n\
    pub downstream_http_status: u16,\n\
    pub downstream_error_code: &'static str,\n\
    pub downstream_reason_code: Option<&'static str>,\n\
    pub entry_http_status: u16,\n\
    pub entry_error_code: &'static str,\n\
    pub entry_reason_code: Option<&'static str>,\n\
    pub recovery_class: &'static str,\n\
}\n\n\
#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
pub struct CoordinationRelationDescriptor {\n\
    pub relation: CoordinationRelation,\n\
    pub relation_id: &'static str,\n\
    pub entry_service_kind: &'static str,\n\
    pub target_service_kind: &'static str,\n\
    pub entry_operation: &'static str,\n\
    pub sub_operations: &'static [&'static str],\n\
    pub execution_coupling: &'static str,\n\
    pub request_receipt_binding: &'static str,\n\
    pub durable_owner: &'static str,\n\
    pub fence_transition: &'static str,\n\
    pub crash_recovery_owner: &'static str,\n\
    pub terminal_success_boundary: &'static str,\n\
    pub error_translations: &'static [CoordinationErrorTranslation],\n\
}\n\n\
pub const COORDINATION_RELATIONS: &[CoordinationRelationDescriptor] = &[\n",
    );
    for row in relations {
        let mut errors_buf = String::new();
        for err in &row.error_translations {
            write!(
                errors_buf,
                "CoordinationErrorTranslation {{ sub_operation: {}, downstream_http_status: {}, downstream_error_code: {}, downstream_reason_code: {}, entry_http_status: {}, entry_error_code: {}, entry_reason_code: {}, recovery_class: {} }}, ",
                rust_string(&err.sub_operation),
                err.downstream_http_status,
                rust_string(&err.downstream_error_code),
                option_string(err.downstream_reason_code.as_deref()),
                err.entry_http_status,
                rust_string(&err.entry_error_code),
                option_string(err.entry_reason_code.as_deref()),
                rust_string(&err.recovery_class),
            )
            .expect("write to String");
        }
        writeln!(
            output,
            "    CoordinationRelationDescriptor {{ relation: CoordinationRelation::{}, relation_id: {}, entry_service_kind: {}, target_service_kind: {}, entry_operation: {}, sub_operations: {}, execution_coupling: {}, request_receipt_binding: {}, durable_owner: {}, fence_transition: {}, crash_recovery_owner: {}, terminal_success_boundary: {}, error_translations: &[{errors_buf}] }},",
            coordination_relation_variant(&row.relation),
            rust_string(&row.relation),
            rust_string(&row.entry_service_kind),
            rust_string(&row.target_service_kind),
            rust_string(&row.entry_operation),
            string_slice(&row.sub_operations),
            rust_string(&row.execution_coupling),
            rust_string(&row.request_receipt_binding),
            rust_string(&row.durable_owner),
            rust_string(&row.fence_transition),
            rust_string(&row.crash_recovery_owner),
            rust_string(&row.terminal_success_boundary),
        )
        .expect("write to String");
    }
    output.push_str(
        "];\n\n\
pub fn coordination_relation_by_id(\n\
    value: &str,\n\
) -> Option<&'static CoordinationRelationDescriptor> {\n\
    COORDINATION_RELATIONS\n\
        .iter()\n\
        .find(|row| row.relation_id == value)\n\
}\n\n\
pub const fn coordination_relation_descriptor(\n\
    relation: CoordinationRelation,\n\
) -> &'static CoordinationRelationDescriptor {\n\
    &COORDINATION_RELATIONS[relation as usize]\n\
}\n\n\
#[cfg(test)]\n\
mod tests {\n\
    use super::*;\n\n\
    #[test]\n\
    fn typed_and_wire_coordination_relation_lookups_are_bijective() {\n\
        for row in COORDINATION_RELATIONS {\n\
            assert_eq!(coordination_relation_descriptor(row.relation), row);\n\
            assert_eq!(coordination_relation_by_id(row.relation_id), Some(row));\n\
        }\n\
        assert_eq!(\n\
            COORDINATION_RELATIONS.len(),\n\
            COORDINATION_RELATIONS.last().unwrap().relation as usize + 1\n\
        );\n\
        assert!(coordination_relation_by_id(\"ak.coordination_relation.unknown.v1\").is_none());\n\
    }\n\
}\n",
    );
    Ok(output)
}

fn coordination_relation_variant(relation_id: &str) -> String {
    variant(
        relation_id
            .strip_prefix("ak.coordination_relation.")
            .and_then(|value| value.strip_suffix(".v1"))
            .unwrap_or(relation_id),
        &[],
    )
}

fn protocol_time_scenario_variant(scenario_id: &str) -> String {
    variant(
        scenario_id
            .strip_prefix("ak.time_tolerance.")
            .and_then(|value| value.strip_suffix(".v1"))
            .unwrap_or(scenario_id),
        &[],
    )
}

fn validate_protocol_time_tolerances(
    registry: &crate::model::ProtocolTimeToleranceRegistry,
) -> Result<()> {
    let mut tolerance_ids = BTreeSet::new();
    let mut tolerance_names = BTreeSet::new();
    for tolerance in &registry.tolerances {
        if !tolerance_ids.insert(tolerance.tolerance_id.as_str()) {
            bail!(
                "duplicate protocol time tolerance id {}",
                tolerance.tolerance_id
            );
        }
        if !tolerance_names.insert(tolerance.name.as_str()) {
            bail!("duplicate protocol time tolerance name {}", tolerance.name);
        }
        if tolerance.unit != "milliseconds" || tolerance.value < 0 {
            bail!(
                "protocol time tolerance {} must be a non-negative millisecond value",
                tolerance.tolerance_id
            );
        }
    }
    if registry.clock_tiers.is_empty() {
        bail!("protocol time tolerance registry must define at least one clock tier");
    }
    for (tier_id, tier) in &registry.clock_tiers {
        if tier.max_future_skew_ms < 0 {
            bail!("clock tier {tier_id} max_future_skew_ms must be non-negative");
        }
        for tol_id in &tier.allowed_tolerance_ids {
            if !tolerance_ids.contains(tol_id.as_str()) {
                bail!("clock tier {tier_id} references unknown tolerance {tol_id}");
            }
        }
    }
    let mut scenario_ids = BTreeSet::new();
    for scenario in &registry.scenarios {
        if !scenario_ids.insert(scenario.scenario_id.as_str()) {
            bail!(
                "duplicate protocol time tolerance scenario {}",
                scenario.scenario_id
            );
        }
        if !tolerance_ids.contains(scenario.tolerance_id.as_str()) {
            bail!(
                "protocol time tolerance scenario {} references unknown tolerance {}",
                scenario.scenario_id,
                scenario.tolerance_id
            );
        }
        if !matches!(
            scenario.direction.as_str(),
            "not_applicable"
                | "not_after_cut"
                | "future_only"
                | "past_only"
                | "symmetric_timestamp"
        ) {
            bail!(
                "protocol time tolerance scenario {} uses unsupported direction {}",
                scenario.scenario_id,
                scenario.direction
            );
        }
        let Some(tier) = registry.clock_tiers.get(scenario.clock_tier.as_str()) else {
            bail!(
                "protocol time tolerance scenario {} references unknown clock tier {}",
                scenario.scenario_id,
                scenario.clock_tier
            );
        };
        if !tier
            .allowed_tolerance_ids
            .iter()
            .any(|id| id == &scenario.tolerance_id)
        {
            bail!(
                "protocol time tolerance scenario {} uses tolerance {} disallowed by clock tier {}",
                scenario.scenario_id,
                scenario.tolerance_id,
                scenario.clock_tier
            );
        }
        if !tier
            .allowed_directions
            .iter()
            .any(|dir| dir == &scenario.direction)
        {
            bail!(
                "protocol time tolerance scenario {} uses direction {} disallowed by clock tier {}",
                scenario.scenario_id,
                scenario.direction,
                scenario.clock_tier
            );
        }
    }

    Ok(())
}

fn validate(inputs: &SpecInputs) -> Result<()> {
    let operations = inputs
        .operations
        .operations
        .iter()
        .map(|row| row.operation.as_str())
        .collect::<BTreeSet<_>>();
    let approval = &inputs.capability_actions.approval_requirement_eligibility;
    let eligibility_kinds = approval
        .eligibility_kind_definitions
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let expected_eligibility_kinds = BTreeSet::from([
        "event_submission_carrier",
        "registered_operation_carrier",
        "ineligible_no_registered_carrier",
    ]);
    if eligibility_kinds != expected_eligibility_kinds {
        bail!("approval eligibility kinds are not the closed v1 set");
    }
    if approval
        .event_mapping_defaults
        .keys()
        .collect::<BTreeSet<_>>()
        != inputs
            .capability_actions
            .event_mapping_kind_definitions
            .keys()
            .collect::<BTreeSet<_>>()
    {
        bail!("approval eligibility defaults do not cover every event mapping kind");
    }
    if approval
        .event_mapping_defaults
        .values()
        .any(|value| !eligibility_kinds.contains(value.as_str()))
    {
        bail!("approval eligibility defaults contain an unknown eligibility kind");
    }
    if approval
        .event_mapping_defaults
        .get("non_event_surface")
        .map(String::as_str)
        != Some("ineligible_no_registered_carrier")
        || approval
            .event_mapping_defaults
            .iter()
            .any(|(mapping, eligibility)| {
                mapping != "non_event_surface" && eligibility != "event_submission_carrier"
            })
    {
        bail!("approval eligibility defaults do not preserve the durable/non-event boundary");
    }
    if approval
        .actor_private_event_eligibility
        .as_deref()
        .is_some_and(|eligibility| eligibility != "ineligible_no_registered_carrier")
    {
        bail!("actor-private Event actions require no approval carrier");
    }
    let carrier_ids = approval
        .carriers
        .iter()
        .map(|row| row.carrier_id.as_str())
        .collect::<BTreeSet<_>>();
    if carrier_ids.len() != approval.carriers.len() {
        bail!("approval evidence carrier ids must be unique");
    }
    for carrier in &approval.carriers {
        if !operations.contains(carrier.operation.as_str()) {
            bail!(
                "approval evidence carrier {} references unknown operation {}",
                carrier.carrier_id,
                carrier.operation
            );
        }
        if !matches!(
            carrier.carrier_class.as_str(),
            "event_submission" | "non_event_operation"
        ) {
            bail!(
                "approval evidence carrier {} has unknown class",
                carrier.carrier_id
            );
        }
        if carrier.allowed_target_kinds.is_empty()
            || carrier
                .allowed_target_kinds
                .iter()
                .any(|value| !matches!(value.as_str(), "event" | "operation"))
        {
            bail!(
                "approval evidence carrier {} has invalid target kinds",
                carrier.carrier_id
            );
        }
    }
    for (eligibility, carrier_id) in &approval.default_carrier_by_eligibility_kind {
        if !eligibility_kinds.contains(eligibility.as_str()) {
            bail!("approval default carrier uses unknown eligibility kind {eligibility}");
        }
        if !carrier_ids.contains(carrier_id.as_str()) {
            bail!("approval eligibility {eligibility} references unknown carrier {carrier_id}");
        }
    }
    if approval
        .default_carrier_by_eligibility_kind
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        != BTreeSet::from(["event_submission_carrier"])
    {
        bail!("only event_submission_carrier may have a default approval carrier");
    }
    let event_default = approval
        .default_carrier_by_eligibility_kind
        .get("event_submission_carrier")
        .and_then(|carrier_id| {
            approval
                .carriers
                .iter()
                .find(|carrier| carrier.carrier_id == *carrier_id)
        });
    if event_default.map(|carrier| carrier.carrier_class.as_str()) != Some("event_submission") {
        bail!("event_submission_carrier default must name an event_submission carrier");
    }
    let actions = inputs
        .capability_actions
        .actions
        .iter()
        .map(|row| row.action.as_str())
        .collect::<BTreeSet<_>>();
    let mut overridden_actions = BTreeSet::new();
    for row in &approval.action_overrides {
        if let Some(approver_action) = row.approver_capability_action.as_deref()
            && !actions.contains(approver_action)
        {
            bail!("unknown approver capability action for {}", row.action);
        }
        if !overridden_actions.insert(row.action.as_str()) {
            bail!("duplicate approval eligibility override for {}", row.action);
        }
        if !actions.contains(row.action.as_str()) {
            bail!(
                "approval eligibility override names unknown action {}",
                row.action
            );
        }
        if !eligibility_kinds.contains(row.eligibility_kind.as_str()) {
            bail!(
                "approval eligibility override for {} has unknown kind",
                row.action
            );
        }
        if !carrier_ids.contains(row.carrier_id.as_str()) {
            bail!(
                "approval eligibility override for {} names unknown carrier",
                row.action
            );
        }
        let action = inputs
            .capability_actions
            .actions
            .iter()
            .find(|action| action.action == row.action)
            .expect("override action existence checked above");
        if approval.actor_private_event_eligibility.is_some()
            && targets_only_actor_private_events(inputs, action)
        {
            bail!(
                "actor-private action {} cannot override the approval carrier",
                row.action
            );
        }
        let carrier = approval
            .carriers
            .iter()
            .find(|carrier| carrier.carrier_id == row.carrier_id)
            .expect("override carrier existence checked above");
        let aggregate_carrier = action.event_mapping_kind == "operation_verb"
            && !action.target_event_kinds.is_empty()
            && inputs
                .operations
                .operations
                .iter()
                .find(|operation| operation.operation == carrier.operation)
                .and_then(|operation| operation.durable_effect.as_ref())
                .is_some_and(|effect| {
                    effect.kind == "event_log"
                        && action
                            .target_event_kinds
                            .iter()
                            .all(|kind| effect.event_kinds.contains(kind))
                });
        let creation_kind = match row.action.as_str() {
            "ak.applet.bot.provision" => Some("ak.realm.actor.create"),
            "ak.realm.ghost.create" => Some("ak.realm.ghost.create"),
            _ => None,
        };
        if let Some(creation_kind) = creation_kind {
            if row.eligibility_kind != "event_submission_carrier"
                || row.carrier_id != "event_admission_submission.approval_signatures"
                || carrier.carrier_class != "event_submission"
                || action.target_event_kinds != [creation_kind]
                || row.approver_capability_action.as_deref() != Some("ak.realm.admin")
            {
                bail!(
                    "approval eligibility override for {} requires its exact Realm actor creation approval carrier and Realm administrator",
                    row.action
                );
            }
        }
        let event_carrier = row.eligibility_kind == "event_submission_carrier"
            && carrier.carrier_class == "event_submission"
            && !action.target_event_kinds.is_empty()
            && approval
                .event_mapping_defaults
                .get(&action.event_mapping_kind)
                .is_some_and(|kind| kind == "event_submission_carrier")
            && approval
                .default_carrier_by_eligibility_kind
                .get(&row.eligibility_kind)
                == Some(&row.carrier_id);
        let operation_carrier = (action.event_mapping_kind == "non_event_surface"
            || aggregate_carrier)
            && row.eligibility_kind == "registered_operation_carrier"
            && carrier.carrier_class == "non_event_operation";
        if !(event_carrier || operation_carrier) {
            bail!(
                "approval eligibility override for {} does not select its registered carrier class",
                row.action
            );
        }
    }
    for required in [
        "ak.applet.bot.provision",
        "ak.realm.ghost.create",
        "ak.applet.configure",
    ] {
        if !overridden_actions.contains(required) {
            bail!("required approval qualification override missing for {required}");
        }
    }
    for action in &inputs.capability_actions.actions {
        if !approval
            .event_mapping_defaults
            .contains_key(&action.event_mapping_kind)
        {
            bail!(
                "capability action {} has no approval eligibility default",
                action.action
            );
        }
    }
    for (owner, values) in inputs
        .agent_runtime
        .capability_sets
        .iter()
        .flat_map(|(name, rule)| {
            [
                (
                    format!("capability_sets.{name}.activation_operations"),
                    &rule.activation_operations,
                ),
                (
                    format!("capability_sets.{name}.mandatory_operations"),
                    &rule.mandatory_operations,
                ),
            ]
        })
        .chain(
            inputs
                .agent_runtime
                .feature_additions
                .iter()
                .map(|(name, values)| (format!("feature_additions.{name}"), values)),
        )
    {
        for value in values {
            if !operations.contains(value.as_str()) {
                bail!("{owner} references unknown operation {value}");
            }
        }
    }
    for (name, rule) in &inputs.agent_runtime.capability_sets {
        if rule.selection_rule != "any_activation_operation_present_in_authorizing_key_actions" {
            bail!("capability_sets.{name} uses unsupported selection_rule");
        }
        let activation = rule.activation_operations.iter().collect::<BTreeSet<_>>();
        if activation.len() != rule.activation_operations.len() {
            bail!("capability_sets.{name} repeats an activation operation");
        }
    }
    for group in &inputs.operations.surface_groups {
        for value in &group.operations {
            if !operations.contains(value.as_str()) {
                bail!(
                    "operation surface {} references unknown operation {value}",
                    group.surface
                );
            }
        }
    }
    let session_policy = &inputs
        .operations
        .high_security_session_authentication_policy;
    if session_policy.applies_to_operation_id_prefix != "ak.self." {
        bail!("high-security session policy must apply to ak.self.* operations");
    }
    let probes = &inputs.deployment_probes.probes;
    let mut expected = std::collections::BTreeSet::from([
        "deployment_probe.tls.pq_hybrid_x25519mlkem768.v1",
        "deployment_probe.trusted_proxy.v1",
        "deployment_probe.tls_identity.v1",
        "deployment_probe.outbound_policy.v1",
    ]);
    for row in probes {
        let pq = row.probe_id == "deployment_probe.tls.pq_hybrid_x25519mlkem768.v1";
        if !expected.remove(row.probe_id.as_str())
            || row.tls.is_some() != pq
            || (pq && row.probe.kind != "tls_negotiated_group")
            || (!pq
                && (row.probe.kind != "isolated_assertions"
                    || row.probe.required_assertions.is_empty()))
        {
            bail!("unexpected or incomplete deployment probe {}", row.probe_id);
        }
    }
    if !expected.is_empty() {
        bail!("missing deployment probes: {expected:?}");
    }

    let event_kinds = inputs
        .event_kinds
        .event_kinds
        .iter()
        .map(|row| row.event_kind.as_str())
        .collect::<BTreeSet<_>>();
    for (owner, profile) in bootstrap_profiles(inputs) {
        let mut conditions = BTreeSet::new();
        for slot in &profile.ordered_slots {
            if !event_kinds.contains(slot.event_kind.as_str()) {
                bail!(
                    "realm_bootstrap_registry.{owner} references unknown event kind {}",
                    slot.event_kind
                );
            }
            if slot.extra.keys().any(|key| key != "expected_commit_id") {
                bail!("realm_bootstrap_registry.{owner} contains an unsupported slot field");
            }
            if let Some(expected_commit_id) = slot.extra.get("expected_commit_id") {
                if !expected_commit_id.is_null() {
                    bail!("realm_bootstrap_registry.{owner} supports only expected_commit_id=null");
                }
            }
            if let Some(condition) = &slot.condition
                && !conditions.insert(condition)
            {
                bail!("realm_bootstrap_registry.{owner} repeats condition {condition}");
            }
        }
    }
    let id_kinds = inputs
        .id_kinds
        .id_kinds
        .iter()
        .filter(|row| row.status == "active")
        .map(|row| row.kind.as_str())
        .collect::<BTreeSet<_>>();
    for event in &inputs.event_kinds.event_kinds {
        if event.status != "active" {
            continue;
        }
        let derived_id_kinds = event
            .id_kind
            .iter()
            .chain(event.id_kinds.iter())
            .collect::<Vec<_>>();
        if event.id_source.as_deref() == Some("event_derived") && derived_id_kinds.is_empty() {
            bail!(
                "{} declares event_derived without an id kind",
                event.event_kind
            );
        }
        for id_kind in derived_id_kinds {
            if !id_kinds.contains(id_kind.as_str()) {
                bail!("{} references unknown id kind {id_kind}", event.event_kind);
            }
        }
    }
    Ok(())
}

fn bootstrap_profiles(inputs: &SpecInputs) -> [(&'static str, &RealmBootstrapProfile); 2] {
    [
        (
            "ordinary_collaboration",
            &inputs
                .contracts
                .realm_bootstrap_registry
                .ordinary_collaboration,
        ),
        (
            "direct_conversation",
            &inputs
                .contracts
                .realm_bootstrap_registry
                .direct_conversation,
        ),
    ]
}

fn targets_only_actor_private_events(inputs: &SpecInputs, action: &CapabilityAction) -> bool {
    !action.target_event_kinds.is_empty()
        && action.target_event_kinds.iter().all(|target| {
            inputs.event_kinds.event_kinds.iter().any(|event| {
                event.event_kind == *target
                    && event.status == "active"
                    && event.wire_scope == "actor_private_event"
            })
        })
}

fn approval_resolution<'a>(
    inputs: &'a SpecInputs,
    action: &'a CapabilityAction,
) -> (&'a str, Option<&'a str>) {
    let registry = &inputs.capability_actions.approval_requirement_eligibility;
    if let Some(eligibility) = registry.actor_private_event_eligibility.as_deref()
        && targets_only_actor_private_events(inputs, action)
    {
        return (eligibility, None);
    }
    if let Some(override_row) = registry
        .action_overrides
        .iter()
        .find(|row| row.action == action.action)
    {
        return (
            &override_row.eligibility_kind,
            Some(&override_row.carrier_id),
        );
    }
    let eligibility = registry
        .event_mapping_defaults
        .get(&action.event_mapping_kind)
        .expect("approval eligibility defaults validated before generation");
    let carrier_id = registry
        .default_carrier_by_eligibility_kind
        .get(eligibility)
        .map(String::as_str);
    (eligibility, carrier_id)
}

fn generate_registry_descriptors(inputs: &SpecInputs) -> String {
    let mut ids = inputs
        .id_kinds
        .id_kinds
        .iter()
        .filter(|row| row.status == "active")
        .collect::<Vec<_>>();
    ids.sort_by_key(|row| &row.kind);
    let mut special = inputs
        .id_kinds
        .special_forms
        .iter()
        .filter(|row| matches!(row.status.as_str(), "active" | "profile_extension"))
        .collect::<Vec<_>>();
    special.sort_by_key(|row| &row.kind);
    let mut actions = inputs.capability_actions.actions.iter().collect::<Vec<_>>();
    actions.sort_by_key(|row| &row.action);
    let mut approval_carriers = inputs
        .capability_actions
        .approval_requirement_eligibility
        .carriers
        .iter()
        .collect::<Vec<_>>();
    approval_carriers.sort_by_key(|row| &row.carrier_id);
    let mut schemas = inputs
        .schemas
        .schemas
        .iter()
        .filter(|row| row.status == "active")
        .collect::<Vec<_>>();
    schemas.sort_by_key(|row| &row.schema);
    let mut patterns = inputs
        .account_data
        .account_data_key_patterns
        .iter()
        .filter(|row| row.status == "active")
        .collect::<Vec<_>>();
    patterns.sort_by_key(|row| &row.key_pattern);

    let mut output = header(
        &[
            &inputs.id_kinds_source,
            &inputs.capability_actions_source,
            &inputs.schemas_source,
            &inputs.account_data_source,
        ],
        &format!(
            "id_kinds={}, special_forms={}, actions={}, approval_carriers={}, schemas={}, account_data_patterns={}",
            ids.len(),
            special.len(),
            actions.len(),
            approval_carriers.len(),
            schemas.len(),
            patterns.len()
        ),
    );
    output.push_str(
        r#"use crate::{CapabilityActionId, SchemaId, event_kind_str};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdKindDescriptor {
    pub kind: &'static str,
    pub id_form: &'static str,
    pub identity_authority: &'static str,
    pub category: &'static str,
    pub wire_form: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpecialFormIdKindDescriptor {
    pub kind: &'static str,
    pub wire_form: &'static str,
    pub payload_pattern: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityRiskTier { Low, Medium, High }

impl CapabilityRiskTier {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Low => "low", Self::Medium => "medium", Self::High => "high" }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRequirementEligibility {
    EventSubmissionCarrier,
    RegisteredOperationCarrier,
    IneligibleNoRegisteredCarrier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalEvidenceCarrierDescriptor {
    pub carrier_id: &'static str,
    pub carrier_class: &'static str,
    pub operation_id: &'static str,
    pub request_schema_ref: &'static str,
    pub carrier_schema_ref: &'static str,
    pub carrier_field: &'static str,
    pub evidence_schema_ref: &'static str,
    pub allowed_target_kinds: &'static [&'static str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityActionDescriptor {
    pub action: CapabilityActionId,
    pub category: &'static str,
    pub risk_tier: CapabilityRiskTier,
    pub required_constraints: &'static [&'static str],
    pub required_evaluator_checks: &'static [&'static str],
    pub target_event_kinds: &'static [&'static str],
    pub grant_authority_actions: &'static [&'static str],
    pub profile: Option<&'static str>,
    pub root_control_only: bool,
    pub subject_only: bool,
    pub event_mapping_kind: &'static str,
    pub approval_requirement_eligibility: ApprovalRequirementEligibility,
    pub approval_evidence_carrier_id: Option<&'static str>,
    pub approver_capability_action: Option<CapabilityActionId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaDescriptor { pub schema_id: &'static str, pub file: &'static str }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountDataPatternDescriptor {
    pub key_pattern: &'static str,
    pub scope: &'static str,
    pub storage: &'static str,
    pub plaintext_schema: Option<&'static str>,
    pub encrypted_value_schema: Option<&'static str>,
    pub writer_authorities: &'static [&'static str],
    pub holder_self_operations: &'static [&'static str],
    pub write_event_kinds: &'static [&'static str],
    pub deletion_mode: &'static str,
}

pub const REGISTERED_ID_KINDS: &[IdKindDescriptor] = &[
"#,
    );
    for row in ids {
        writeln!(
            output,
            "    IdKindDescriptor {{ kind: {}, id_form: {}, identity_authority: {}, category: {}, wire_form: {} }},",
            rust_string(&row.kind),
            rust_string(&row.id_form),
            rust_string(&row.identity_authority),
            rust_string(&row.category),
            rust_string(&row.wire_form)
        )
        .expect("write to String");
    }
    output.push_str(
        "];\n\npub const REGISTERED_SPECIAL_FORM_ID_KINDS: &[SpecialFormIdKindDescriptor] = &[\n",
    );
    for row in special {
        writeln!(
            output,
            "    SpecialFormIdKindDescriptor {{ kind: {}, wire_form: {}, payload_pattern: {} }},",
            rust_string(&row.kind),
            rust_string(&row.wire_form),
            rust_string(&row.payload_pattern)
        )
        .expect("write to String");
    }
    output.push_str(
        "];\n\npub const APPROVAL_EVIDENCE_CARRIERS: &[ApprovalEvidenceCarrierDescriptor] = &[\n",
    );
    for row in approval_carriers {
        writeln!(
            output,
            "    ApprovalEvidenceCarrierDescriptor {{ carrier_id: {}, carrier_class: {}, operation_id: {}, request_schema_ref: {}, carrier_schema_ref: {}, carrier_field: {}, evidence_schema_ref: {}, allowed_target_kinds: {} }},",
            rust_string(&row.carrier_id),
            rust_string(&row.carrier_class),
            rust_string(&row.operation),
            rust_string(&row.request_schema_ref),
            rust_string(&row.carrier_schema_ref),
            rust_string(&row.carrier_field),
            rust_string(&row.evidence_schema_ref),
            string_slice(&row.allowed_target_kinds),
        )
        .expect("write to String");
    }
    output.push_str(
        "];\n\npub const REGISTERED_CAPABILITY_ACTIONS: &[CapabilityActionDescriptor] = &[\n",
    );
    for row in actions {
        let (approval_eligibility, approval_carrier_id) = approval_resolution(inputs, row);
        let approver_action = inputs
            .capability_actions
            .approval_requirement_eligibility
            .action_overrides
            .iter()
            .find(|entry| entry.action == row.action)
            .and_then(|entry| entry.approver_capability_action.as_deref())
            .map(|action| format!("Some(CapabilityActionId::{})", variant(action, &["ak."])))
            .unwrap_or_else(|| "None".to_owned());
        writeln!(
            output,
            "    CapabilityActionDescriptor {{ action: CapabilityActionId::{}, category: {}, risk_tier: CapabilityRiskTier::{}, required_constraints: {}, required_evaluator_checks: {}, target_event_kinds: {}, grant_authority_actions: {}, profile: {}, root_control_only: {}, subject_only: {}, event_mapping_kind: {}, approval_requirement_eligibility: ApprovalRequirementEligibility::{}, approval_evidence_carrier_id: {}, approver_capability_action: {} }},",
            variant(&row.action, &["ak."]),
            rust_string(&row.category),
            variant(&row.risk_tier, &[]),
            string_slice(&row.required_constraints),
            string_slice(&row.required_evaluator_checks),
            event_kind_slice(&row.target_event_kinds),
            string_slice(&row.grant_authority_actions),
            option_string(row.profile.as_deref()),
            row.root_control_only,
            row.subject_only,
            rust_string(&row.event_mapping_kind),
            variant(approval_eligibility, &[]),
            option_string(approval_carrier_id),
            approver_action,
        )
        .expect("write to String");
    }
    output.push_str("];\n\npub const REGISTERED_SCHEMA_IDS: &[SchemaDescriptor] = &[\n");
    for row in schemas {
        writeln!(
            output,
            "    SchemaDescriptor {{ schema_id: SchemaId::{}, file: {} }},",
            associated_name(&row.schema, &["ak.schema.", "ak."]),
            rust_string(&row.file)
        )
        .expect("write to String");
    }
    output.push_str(
        "];\n\npub const REGISTERED_ACCOUNT_DATA_PATTERNS: &[AccountDataPatternDescriptor] = &[\n",
    );
    for row in patterns {
        writeln!(
            output,
            "    AccountDataPatternDescriptor {{ key_pattern: {}, scope: {}, storage: {}, plaintext_schema: {}, encrypted_value_schema: {}, writer_authorities: {}, holder_self_operations: {}, write_event_kinds: {}, deletion_mode: {} }},",
            rust_string(&row.key_pattern),
            rust_string(&row.scope),
            rust_string(&row.storage),
            option_string(row.plaintext_schema.as_deref()),
            option_string(row.encrypted_value_schema.as_deref()),
            string_slice(&row.writer_authorities),
            string_slice(&row.holder_self_operations),
            event_kind_slice(&row.write_event_kinds),
            rust_string(&row.deletion_mode),
        )
        .expect("write to String");
    }
    output.push_str(
        r#"];

pub fn capability_action(value: &str) -> Option<&'static CapabilityActionDescriptor> {
    CapabilityActionId::from_wire(value).map(capability_action_descriptor)
}

pub const fn capability_action_descriptor(id: CapabilityActionId) -> &'static CapabilityActionDescriptor {
    &REGISTERED_CAPABILITY_ACTIONS[id as usize]
}

pub fn capability_actions_for_event_kind(event_kind: &str) -> impl Iterator<Item = &'static CapabilityActionDescriptor> {
    REGISTERED_CAPABILITY_ACTIONS.iter().filter(move |row| row.target_event_kinds.contains(&event_kind))
}

pub fn approval_evidence_carrier(value: &str) -> Option<&'static ApprovalEvidenceCarrierDescriptor> {
    APPROVAL_EVIDENCE_CARRIERS.iter().find(|row| row.carrier_id == value)
}

pub fn approval_evidence_carrier_for_action(
    action: CapabilityActionId,
) -> Option<&'static ApprovalEvidenceCarrierDescriptor> {
    capability_action_descriptor(action)
        .approval_evidence_carrier_id
        .and_then(approval_evidence_carrier)
}

pub fn account_data_pattern(value: &str) -> Option<&'static AccountDataPatternDescriptor> {
    REGISTERED_ACCOUNT_DATA_PATTERNS.iter().find(|row| account_data_pattern_matches(row.key_pattern, value))
}

fn account_data_pattern_matches(pattern: &str, value: &str) -> bool {
    let mut pattern_rest = pattern;
    let mut value_rest = value;
    while let Some(open) = pattern_rest.find('<') {
        let literal = &pattern_rest[..open];
        if !value_rest.starts_with(literal) { return false; }
        value_rest = &value_rest[literal.len()..];
        let Some(close_offset) = pattern_rest[open + 1..].find('>') else { return false; };
        let after = open + close_offset + 2;
        pattern_rest = &pattern_rest[after..];
        if let Some(next_open) = pattern_rest.find('<') {
            let separator = &pattern_rest[..next_open];
            let Some(separator_at) = value_rest.find(separator) else { return false; };
            if separator_at == 0 { return false; }
            value_rest = &value_rest[separator_at..];
        } else {
            return !value_rest.is_empty() && pattern_rest.is_empty();
        }
    }
    pattern_rest == value_rest
}

pub fn schema(value: &str) -> Option<&'static SchemaDescriptor> {
    REGISTERED_SCHEMA_IDS.iter().find(|row| row.schema_id == value)
}
"#,
    );
    output
}

fn generate_runtime_contracts(inputs: &SpecInputs) -> String {
    let mut output = header(
        &[
            &inputs.agent_runtime_source,
            &inputs.contracts_source,
            &inputs.operations_source,
            &inputs.event_kinds_source,
            &inputs.schemas_source,
            &inputs.id_kinds_source,
            &inputs.deployment_probes_source,
        ],
        &format!(
            "capability_sets={}, layers={}, feature_additions={}, bootstrap_profiles=2, operation_surface_groups={}",
            inputs.agent_runtime.capability_sets.len(),
            inputs.agent_runtime.layers.len(),
            inputs.agent_runtime.feature_additions.len(),
            inputs.operations.surface_groups.len(),
        ),
    );
    output.push_str(
        "use crate::{ServiceOperationId, event_kind_str};\n\n#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\npub enum AgentRuntimeCapability {\n",
    );
    for name in inputs.agent_runtime.capability_sets.keys() {
        writeln!(output, "    {},", variant(name, &[])).expect("write to String");
    }
    output.push_str(
        r#"}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentRuntimeCapabilitySelectionRule {
    AnyActivationOperationPresentInAuthorizingKeyActions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentRuntimeCapabilityDescriptor {
    pub capability: AgentRuntimeCapability,
    pub selection_rule: AgentRuntimeCapabilitySelectionRule,
    pub activation_operations: &'static [ServiceOperationId],
    pub mandatory_operations: &'static [ServiceOperationId],
}

pub const AGENT_RUNTIME_CAPABILITIES: &[AgentRuntimeCapabilityDescriptor] = &[
"#,
    );
    for (name, rule) in &inputs.agent_runtime.capability_sets {
        writeln!(output, "    AgentRuntimeCapabilityDescriptor {{").unwrap();
        writeln!(
            output,
            "        capability: AgentRuntimeCapability::{},",
            variant(name, &[])
        )
        .unwrap();
        writeln!(
            output,
            "        selection_rule: AgentRuntimeCapabilitySelectionRule::{},",
            variant(&rule.selection_rule, &[])
        )
        .unwrap();
        for (field, operations) in [
            ("activation_operations", &rule.activation_operations),
            ("mandatory_operations", &rule.mandatory_operations),
        ] {
            writeln!(output, "        {field}: &[").unwrap();
            for operation in operations {
                writeln!(
                    output,
                    "            ServiceOperationId::{},",
                    variant(operation, &["ak."])
                )
                .unwrap();
            }
            output.push_str("        ],\n");
        }
        output.push_str("    },\n");
    }
    output.push_str("];\n\npub const fn agent_runtime_capability_descriptor(capability: AgentRuntimeCapability) -> &'static AgentRuntimeCapabilityDescriptor {\n    match capability {\n");
    for (index, name) in inputs.agent_runtime.capability_sets.keys().enumerate() {
        writeln!(
            output,
            "        AgentRuntimeCapability::{} => &AGENT_RUNTIME_CAPABILITIES[{index}],",
            variant(name, &[])
        )
        .expect("write to String");
    }
    output.push_str("    }\n}\n\n#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\npub enum AgentRuntimeScopeLayer {\n");
    for row in &inputs.agent_runtime.layers {
        writeln!(output, "    {},", variant(&row.layer, &[])).expect("write to String");
    }
    output.push_str(
        r#"}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentRuntimeScopeLayerDescriptor {
    pub layer: AgentRuntimeScopeLayer,
    pub missing_reason: &'static str,
    pub recovery: &'static str,
}

pub const AGENT_RUNTIME_SCOPE_LAYERS: &[AgentRuntimeScopeLayerDescriptor] = &[
"#,
    );
    for row in &inputs.agent_runtime.layers {
        writeln!(
            output,
            "    AgentRuntimeScopeLayerDescriptor {{ layer: AgentRuntimeScopeLayer::{}, missing_reason: {}, recovery: {} }},",
            variant(&row.layer, &[]), rust_string(&row.missing_reason), rust_string(&row.recovery)
        )
        .expect("write to String");
    }
    output.push_str("];\n\npub const fn agent_runtime_scope_layer_descriptor(layer: AgentRuntimeScopeLayer) -> &'static AgentRuntimeScopeLayerDescriptor {\n    match layer {\n");
    for (index, row) in inputs.agent_runtime.layers.iter().enumerate() {
        writeln!(
            output,
            "        AgentRuntimeScopeLayer::{} => &AGENT_RUNTIME_SCOPE_LAYERS[{index}],",
            variant(&row.layer, &[])
        )
        .expect("write to String");
    }
    output.push_str("    }\n}\n\n#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\npub enum AgentRuntimeFeature {\n");
    for name in inputs.agent_runtime.feature_additions.keys() {
        writeln!(output, "    {},", variant(name, &[])).expect("write to String");
    }
    output.push_str(
        "}\n\npub const AGENT_RUNTIME_FEATURE_OPERATIONS: &[&[ServiceOperationId]] = &[\n",
    );
    for values in inputs.agent_runtime.feature_additions.values() {
        writeln!(
            output,
            "    &[{}],",
            values
                .iter()
                .map(|value| format!("ServiceOperationId::{}", variant(value, &["ak."])))
                .collect::<Vec<_>>()
                .join(", ")
        )
        .expect("write to String");
    }
    output.push_str("];\n\npub const fn agent_runtime_feature_operations(feature: AgentRuntimeFeature) -> &'static [ServiceOperationId] {\n    match feature {\n");
    for (index, name) in inputs.agent_runtime.feature_additions.keys().enumerate() {
        writeln!(
            output,
            "        AgentRuntimeFeature::{} => AGENT_RUNTIME_FEATURE_OPERATIONS[{index}],",
            variant(name, &[])
        )
        .expect("write to String");
    }
    output.push_str(
        r#"    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapProfile { OrdinaryCollaboration, DirectConversation }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapPresence { Required, Optional, Conditional }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapIdSource { EventDerived }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapCondition {
"#,
    );
    let conditions = bootstrap_profiles(inputs)
        .into_iter()
        .flat_map(|(_, profile)| profile.ordered_slots.iter())
        .filter_map(|slot| slot.condition.as_deref())
        .collect::<BTreeSet<_>>();
    for condition in conditions {
        writeln!(output, "    {},", variant(condition, &[])).expect("write to String");
    }
    output.push_str(
        r#"}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapExpectedCommitId { Null }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealmBootstrapSlotDescriptor {
    pub pair_group: Option<&'static str>,
    pub event_kind: &'static str,
    pub presence: RealmBootstrapPresence,
    pub id_source: Option<RealmBootstrapIdSource>,
    pub condition: Option<RealmBootstrapCondition>,
    pub expected_commit_id: Option<RealmBootstrapExpectedCommitId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealmBootstrapProfileDescriptor {
    pub profile: RealmBootstrapProfile,
    pub atomic: bool,
    pub all_or_nothing: bool,
    pub genesis_confirms_complete_unit: bool,
    pub ordered_slots: &'static [RealmBootstrapSlotDescriptor],
}

"#,
    );
    for (name, profile) in bootstrap_profiles(inputs) {
        writeln!(
            output,
            "const {}_BOOTSTRAP_SLOTS: &[RealmBootstrapSlotDescriptor] = &[",
            associated_name(name, &[])
        )
        .expect("write to String");
        for slot in &profile.ordered_slots {
            let id_source = slot.id_source.as_ref().map_or_else(
                || "None".to_owned(),
                |value| format!("Some(RealmBootstrapIdSource::{})", variant(value, &[])),
            );
            let condition = slot.condition.as_ref().map_or_else(
                || "None".to_owned(),
                |value| format!("Some(RealmBootstrapCondition::{})", variant(value, &[])),
            );
            let expected_commit_id = if slot.extra.contains_key("expected_commit_id") {
                "Some(RealmBootstrapExpectedCommitId::Null)"
            } else {
                "None"
            };
            writeln!(
                output,
                "    RealmBootstrapSlotDescriptor {{ pair_group: {:?}, event_kind: event_kind_str::{}, presence: RealmBootstrapPresence::{}, id_source: {id_source}, condition: {condition}, expected_commit_id: {expected_commit_id} }},",
                slot.pair_group, associated_name(&slot.event_kind, &["ak."]), variant(&slot.presence, &[])
            )
            .expect("write to String");
        }
        output.push_str("];\n\n");
    }
    output
        .push_str("pub const REALM_BOOTSTRAP_PROFILES: &[RealmBootstrapProfileDescriptor] = &[\n");
    for (name, profile) in bootstrap_profiles(inputs) {
        writeln!(
            output,
            "    RealmBootstrapProfileDescriptor {{ profile: RealmBootstrapProfile::{}, atomic: {}, all_or_nothing: {}, genesis_confirms_complete_unit: {}, ordered_slots: {}_BOOTSTRAP_SLOTS }},",
            variant(name, &[]), profile.atomic, profile.all_or_nothing,
            profile.genesis_confirms_complete_unit, associated_name(name, &[])
        )
        .expect("write to String");
    }
    let first_contact = &inputs.contracts.realm_bootstrap_registry.first_contact;
    writeln!(
        output,
        r#"];

pub const fn realm_bootstrap_profile_descriptor(profile: RealmBootstrapProfile) -> &'static RealmBootstrapProfileDescriptor {{
    match profile {{
        RealmBootstrapProfile::OrdinaryCollaboration => &REALM_BOOTSTRAP_PROFILES[0],
        RealmBootstrapProfile::DirectConversation => &REALM_BOOTSTRAP_PROFILES[1],
    }}
}}

pub fn realm_bootstrap_slot_for_condition(
    profile: RealmBootstrapProfile,
    condition: RealmBootstrapCondition,
) -> Option<&'static RealmBootstrapSlotDescriptor> {{
    realm_bootstrap_profile_descriptor(profile)
        .ordered_slots
        .iter()
        .find(|slot| slot.condition == Some(condition))
}}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealmBootstrapFirstContactDescriptor {{
    pub require_create_derived_realm_id: bool,
    pub require_complete_genesis_state_commitment: bool,
    pub fail_closed_until_complete: bool,
}}

pub const REALM_BOOTSTRAP_FIRST_CONTACT: RealmBootstrapFirstContactDescriptor = RealmBootstrapFirstContactDescriptor {{
    require_create_derived_realm_id: {},
    require_complete_genesis_state_commitment: {},
    fail_closed_until_complete: {},
}};"#,
        first_contact.require_create_derived_realm_id,
        first_contact.require_complete_genesis_state_commitment,
        first_contact.fail_closed_until_complete,
    )
    .expect("write to String");
    output.push_str(
        r#"

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationSurfaceGroupDescriptor {
    pub surface: &'static str,
    pub surface_class: &'static str,
    pub profile: Option<&'static str>,
    pub operations: &'static [ServiceOperationId],
}

pub const REGISTERED_OPERATION_SURFACE_GROUPS: &[OperationSurfaceGroupDescriptor] = &[
"#,
    );
    for group in &inputs.operations.surface_groups {
        writeln!(
            output,
            "    OperationSurfaceGroupDescriptor {{ surface: {}, surface_class: {}, profile: {}, operations: &[{}] }},",
            rust_string(&group.surface),
            rust_string(&group.surface_class),
            option_string(group.profile.as_deref()),
            group.operations
                .iter()
                .map(|operation| format!("ServiceOperationId::{}", variant(operation, &["ak."])))
                .collect::<Vec<_>>()
                .join(", ")
        )
        .expect("write to String");
    }
    let session_policy = &inputs
        .operations
        .high_security_session_authentication_policy;
    writeln!(
        output,
        r#"];

pub const HIGH_SECURITY_SESSION_OPERATION_PREFIX: &str = {};

pub const PQ_HYBRID_TLS_REQUIRED_GROUP: &str = {};"#,
        rust_string(&session_policy.applies_to_operation_id_prefix),
        rust_string(
            &inputs
                .deployment_probes
                .probes
                .iter()
                .find_map(|row| row.tls.as_ref())
                .expect("validated PQ probe")
                .required_named_group
        ),
    )
    .expect("write to String");
    output
}

fn generate_event_runtime_contracts(inputs: &SpecInputs) -> Result<String> {
    let mut events = inputs
        .event_kinds
        .event_kinds
        .iter()
        .filter(|event| event.status == "active")
        .collect::<Vec<_>>();
    events.sort_by_key(|event| &event.event_kind);
    let mut output = header(
        &[&inputs.event_kinds_source, &inputs.id_kinds_source],
        &format!("active_events={}", events.len()),
    );
    writeln!(output, "use crate::event_kind_str;").expect("write to String");
    output.push_str(
        r#"
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventIdSource { EventDerived }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRuntimeContractDescriptor {
    pub event_kind: &'static str,
    pub id_source: Option<EventIdSource>,
    pub derived_id_kinds: &'static [&'static str],
}

"#,
    );
    output.push_str("pub const EVENT_RUNTIME_CONTRACTS: &[EventRuntimeContractDescriptor] = &[\n");
    for event in events {
        let mut derived_id_kinds = event.id_kind.iter().cloned().collect::<Vec<_>>();
        derived_id_kinds.extend(event.id_kinds.iter().cloned());
        let id_source = if event.id_source.as_deref() == Some("event_derived") {
            "Some(EventIdSource::EventDerived)"
        } else {
            "None"
        };
        writeln!(
            output,
            "    EventRuntimeContractDescriptor {{ event_kind: event_kind_str::{}, id_source: {id_source}, derived_id_kinds: {} }},",
            associated_name(&event.event_kind, &["ak."]),
            string_slice(&derived_id_kinds),
        )
        .expect("write to String");
    }
    output.push_str(
        r#"];

pub fn event_runtime_contract(event_kind: &str) -> Option<&'static EventRuntimeContractDescriptor> {
    EVENT_RUNTIME_CONTRACTS
        .binary_search_by_key(&event_kind, |descriptor| descriptor.event_kind)
        .ok()
        .map(|index| &EVENT_RUNTIME_CONTRACTS[index])
}
"#,
    );
    Ok(output)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn spec_artifacts() -> PathBuf {
        crate::spec_artifacts()
    }

    #[test]
    fn approval_actions_follow_registered_contract_and_reject_unknown_references() {
        let mut inputs = SpecInputs::load(&spec_artifacts()).expect("load canonical artifacts");
        validate(&inputs).expect("current formal approval actions");
        let row = inputs
            .capability_actions
            .approval_requirement_eligibility
            .action_overrides
            .iter_mut()
            .find(|row| row.approver_capability_action.is_some())
            .expect("registered approver action");
        row.approver_capability_action = Some("ak.unknown.approval".to_owned());
        assert!(
            validate(&inputs)
                .unwrap_err()
                .to_string()
                .contains("unknown approver capability action")
        );
    }

    #[test]
    fn event_approval_overrides_preserve_the_durable_carrier_and_admin_qualification() {
        for action_id in ["ak.applet.bot.provision", "ak.realm.ghost.create"] {
            let inputs = SpecInputs::load(&spec_artifacts()).expect("load canonical artifacts");
            validate(&inputs).expect("formal event override");
            let action = inputs
                .capability_actions
                .actions
                .iter()
                .find(|action| action.action == action_id)
                .unwrap();
            assert_eq!(
                approval_resolution(&inputs, action),
                (
                    "event_submission_carrier",
                    Some("event_admission_submission.approval_signatures"),
                )
            );
            let descriptor = generate_registry_descriptors(&inputs);
            let line = descriptor
                .lines()
                .find(|line| {
                    line.contains(&format!(
                        "action: CapabilityActionId::{},",
                        variant(action_id, &["ak."])
                    ))
                })
                .unwrap();
            assert!(
                line.contains("approver_capability_action: Some(CapabilityActionId::RealmAdmin)")
            );
            for mutation in ["class", "targets"] {
                let mut invalid = SpecInputs::load(&spec_artifacts()).unwrap();
                if mutation == "class" {
                    invalid
                        .capability_actions
                        .approval_requirement_eligibility
                        .action_overrides
                        .iter_mut()
                        .find(|row| row.action == action_id)
                        .unwrap()
                        .eligibility_kind = "registered_operation_carrier".to_owned();
                } else {
                    invalid
                        .capability_actions
                        .actions
                        .iter_mut()
                        .find(|row| row.action == action_id)
                        .unwrap()
                        .target_event_kinds
                        .clear();
                }
                assert!(validate(&invalid).is_err(), "{action_id}: {mutation}");
            }
        }
    }

    #[test]
    fn realm_actor_creation_approval_overrides_reject_wrong_carriers_targets_and_approvers() {
        for action in ["ak.applet.bot.provision", "ak.realm.ghost.create"] {
            for mutation in 0..4 {
                let mut inputs =
                    SpecInputs::load(&spec_artifacts()).expect("load canonical artifacts");
                let row = inputs
                    .capability_actions
                    .approval_requirement_eligibility
                    .action_overrides
                    .iter_mut()
                    .find(|row| row.action == action)
                    .expect("creation override");
                match mutation {
                    0 => row.carrier_id = "applet_configuration.approval_signatures".into(),
                    1 => row.eligibility_kind = "registered_operation_carrier".into(),
                    2 => row.approver_capability_action = Some("ak.realm.owner".into()),
                    3 => {
                        inputs
                            .capability_actions
                            .actions
                            .iter_mut()
                            .find(|row| row.action == action)
                            .unwrap()
                            .target_event_kinds = vec!["ak.message.create".into()]
                    }
                    _ => unreachable!(),
                }
                assert!(validate(&inputs).unwrap_err().to_string()
                    .contains("requires its exact Realm actor creation approval carrier and Realm administrator"));
            }
        }
    }

    #[test]
    fn required_creation_approval_qualification_cannot_be_omitted() {
        for action in [
            "ak.applet.bot.provision",
            "ak.realm.ghost.create",
            "ak.applet.configure",
        ] {
            let mut inputs = SpecInputs::load(&spec_artifacts()).expect("load canonical artifacts");
            inputs
                .capability_actions
                .approval_requirement_eligibility
                .action_overrides
                .retain(|row| row.action != action);
            assert!(
                validate(&inputs)
                    .unwrap_err()
                    .to_string()
                    .contains("required approval qualification override missing")
            );
        }
    }

    #[test]
    fn protocol_time_codegen_emits_closed_typed_scenarios() {
        let inputs = SpecInputs::load(&spec_artifacts()).expect("load canonical artifacts");
        let output = generate_protocol_time_tolerances(&inputs).expect("generate time contract");

        for variant in ["ApprovalApprovedAt", "TemporalConstraint", "BlobPresignTtl"] {
            assert!(output.contains(&format!("    {variant},")));
            assert!(output.contains(&format!(
                "scenario: ProtocolTimeToleranceScenario::{variant}"
            )));
        }
        assert!(output.contains("protocol_time_tolerance_scenario_descriptor"));
    }

    #[test]
    fn protocol_time_codegen_rejects_mutated_scenario_contracts() {
        let mut inputs = SpecInputs::load(&spec_artifacts()).expect("load canonical artifacts");
        let scenarios = &mut inputs.contracts.protocol_time_tolerance_registry.scenarios;

        scenarios[0].direction = "unknown".to_owned();
        assert!(
            generate_protocol_time_tolerances(&inputs)
                .unwrap_err()
                .to_string()
                .contains("unsupported direction")
        );

        let mut inputs = SpecInputs::load(&spec_artifacts()).expect("reload canonical artifacts");
        inputs.contracts.protocol_time_tolerance_registry.scenarios[0].tolerance_id =
            "ak.time_tolerance.unknown.v1".to_owned();
        assert!(
            generate_protocol_time_tolerances(&inputs)
                .unwrap_err()
                .to_string()
                .contains("references unknown tolerance")
        );

        let mut inputs = SpecInputs::load(&spec_artifacts()).expect("reload canonical artifacts");
        let duplicate = inputs.contracts.protocol_time_tolerance_registry.scenarios[0]
            .scenario_id
            .clone();
        inputs.contracts.protocol_time_tolerance_registry.scenarios[1].scenario_id = duplicate;
        assert!(
            generate_protocol_time_tolerances(&inputs)
                .unwrap_err()
                .to_string()
                .contains("duplicate protocol time tolerance scenario")
        );
    }
}
