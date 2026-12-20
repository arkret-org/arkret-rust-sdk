use std::sync::OnceLock;

use arkret_schema::generated::{
    CapabilityRiskTier, REGISTERED_ID_KINDS, REGISTERED_SCHEMA_IDS,
    REGISTERED_SPECIAL_FORM_ID_KINDS,
};
use arkret_wire::ProfileId;
use arkret_wire::generated::{EVENT_KIND_DESCRIPTORS, SERVICE_OPERATION_DESCRIPTORS};

use super::*;

const FILESYSTEM_ARTIFACTS_SENTINEL: &str = "<filesystem-spec-artifacts>";
/// The registry `status` that marks an entry part of the v1 surface the SDK
/// must cover. Registries that omit the field are read as active.
const ACTIVE_STATUS: &str = "active";
static SPEC_ARTIFACTS: OnceLock<std::result::Result<BTreeMap<String, Value>, String>> =
    OnceLock::new();

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SpecArtifactBundle {
    pub schema_registry: Value,
    pub event_kind_registry: Value,
    pub operation_registry: Value,
    #[serde(default)]
    pub operation_clause_registry: Value,
    pub id_kind_registry: Value,
    #[serde(default)]
    pub capability_action_registry: Value,
    #[serde(default)]
    pub conformance_profiles: Value,
    #[serde(skip)]
    pub artifacts_dir: Option<PathBuf>,
}

/// Profile requirement slice loaded from
/// `profiles/conformance-profiles.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRequirement {
    pub profile_id: String,
    #[serde(default)]
    pub inherits: Vec<String>,
    #[serde(default)]
    pub enforcement_phases: Vec<String>,
    #[serde(default)]
    pub operation_requirements: Vec<ArtifactOperationRequirement>,
    #[serde(default)]
    pub required_event_kinds: Vec<String>,
    #[serde(default)]
    pub required_schemas: Vec<String>,
    #[serde(default)]
    pub rejected_event_kinds: Vec<String>,
    #[serde(default)]
    pub required_fixtures: Vec<String>,
    #[serde(default)]
    pub required_capability_actions: Vec<String>,
    /// Registered runtime features required from `ServiceDescribe`.
    #[serde(default)]
    pub required_features: Vec<String>,
    #[serde(default)]
    pub required_constraint_kinds: Vec<String>,
    #[serde(default)]
    pub non_event_grant_authority_rules: Vec<ParsedNonEventGrantAuthorityRule>,
    pub event_grant_authority_rules: Vec<ParsedNonEventGrantAuthorityRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactOperationRequirement {
    pub direction: String,
    pub operation_id: String,
    pub binding_kind: String,
}

/// Closed machine rule authorizing one non-event capability grant surface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedNonEventGrantAuthorityRule {
    pub issuer_action: String,
    pub issuer_owner_authority_allowed: bool,
    pub grantable_action: String,
    pub required_registration_event_kind: String,
    pub required_claimed_profile: String,
    pub required_constraint_kind: String,
    pub required_constraint_subkind: String,
    pub subject_binding: String,
    pub scope_binding: String,
    pub epoch_binding: String,
    pub requested_action_binding: String,
}

/// Machine-readable descriptor for one capability action registry entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCapabilityActionDescriptor {
    pub action: String,
    pub category: String,
    pub risk_tier: CapabilityRiskTier,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_constraints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_evaluator_checks: Vec<String>,
    pub target_event_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_authority_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub root_control_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub subject_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reducer_only: bool,
    pub event_mapping_kind: String,
}

// The operation-clause source is maintained alongside the protocol tools.
const OPERATION_CLAUSE_PATH: &str = "../../../tools/data/registries/operation-clause-registry.json";

impl SpecArtifactBundle {
    pub fn load(artifacts_dir: impl AsRef<Path>) -> Result<Self> {
        let requested_dir = artifacts_dir.as_ref();
        let (artifacts_dir, registry_dir) = if requested_dir.ends_with("registry") {
            let artifacts_dir = requested_dir
                .parent()
                .unwrap_or(requested_dir)
                .to_path_buf();
            (artifacts_dir, requested_dir.to_path_buf())
        } else {
            (requested_dir.to_path_buf(), requested_dir.join("registry"))
        };
        Ok(Self {
            schema_registry: read_json_artifact(&registry_dir.join("schema-registry.json"))?,
            event_kind_registry: read_json_artifact(
                &registry_dir.join("event-kind-registry.json"),
            )?,
            operation_registry: read_json_artifact(&registry_dir.join("operation-registry.json"))?,
            operation_clause_registry: read_json_artifact(
                &artifacts_dir.join(OPERATION_CLAUSE_PATH),
            )?,
            id_kind_registry: read_json_artifact(&registry_dir.join("id-kind-registry.json"))?,
            capability_action_registry: read_json_artifact(
                &registry_dir.join("capability-action-registry.json"),
            )?,
            conformance_profiles: read_json_artifact(
                &artifacts_dir
                    .join("profiles")
                    .join("conformance-profiles.json"),
            )?,
            artifacts_dir: Some(artifacts_dir),
        })
    }

    pub fn load_configured() -> Result<Self> {
        Ok(Self {
            schema_registry: read_spec_json_artifact("registry/schema-registry.json")?,
            event_kind_registry: read_spec_json_artifact("registry/event-kind-registry.json")?,
            operation_registry: read_spec_json_artifact("registry/operation-registry.json")?,
            operation_clause_registry: read_json_artifact(
                &default_spec_artifacts_dir()
                    .ok_or_else(|| {
                        SchemaError::Protocol("spec artifacts directory is unavailable".to_owned())
                    })?
                    .join(OPERATION_CLAUSE_PATH),
            )?,
            id_kind_registry: read_spec_json_artifact("registry/id-kind-registry.json")?,
            capability_action_registry: read_spec_json_artifact(
                "registry/capability-action-registry.json",
            )?,
            conformance_profiles: read_spec_json_artifact("profiles/conformance-profiles.json")?,
            artifacts_dir: Some(PathBuf::from(FILESYSTEM_ARTIFACTS_SENTINEL)),
        })
    }

    pub fn drift_report(&self) -> ArtifactDriftReport {
        let registered_schema_ids: Vec<&str> = REGISTERED_SCHEMA_IDS
            .iter()
            .map(|descriptor| descriptor.schema_id)
            .collect();
        let registered_event_kinds: Vec<&str> = EVENT_KIND_DESCRIPTORS
            .iter()
            .map(|descriptor| descriptor.kind)
            .collect();
        let registered_operations: Vec<&str> = SERVICE_OPERATION_DESCRIPTORS
            .iter()
            .map(|descriptor| descriptor.id.as_str())
            .collect();
        let registered_id_kinds: Vec<&str> = REGISTERED_ID_KINDS
            .iter()
            .map(|descriptor| descriptor.kind)
            .collect();
        let registered_special_forms: Vec<&str> = REGISTERED_SPECIAL_FORM_ID_KINDS
            .iter()
            .map(|descriptor| descriptor.kind)
            .collect();
        ArtifactDriftReport {
            checked_files: vec![
                "registry/schema-registry.json".to_owned(),
                "registry/event-kind-registry.json".to_owned(),
                "registry/operation-registry.json".to_owned(),
                OPERATION_CLAUSE_PATH.to_owned(),
                "registry/id-kind-registry.json".to_owned(),
                "registry/capability-action-registry.json".to_owned(),
                "profiles/conformance-profiles.json".to_owned(),
            ],
            missing_schemas: missing_registry_values(
                &self.schema_registry,
                "schemas",
                "schema_id",
                &registered_schema_ids,
            ),
            missing_event_kinds: missing_registry_values(
                &self.event_kind_registry,
                "event_kinds",
                "event_kind",
                &registered_event_kinds,
            ),
            missing_operations: missing_registry_values(
                &self.operation_registry,
                "operations",
                "operation_id",
                &registered_operations,
            ),
            missing_id_kinds: missing_registry_values(
                &self.id_kind_registry,
                "id_kinds",
                "kind",
                &registered_id_kinds,
            ),
            missing_special_form_id_kinds: missing_registry_values(
                &self.id_kind_registry,
                "special_forms",
                "kind",
                &registered_special_forms,
            ),
            missing_profiles: self.missing_profile_values(SUPPORTED_PROFILE_IDS),
            profile_requirement_issues: self.profile_requirement_drift(),
            missing_payload_validators: self.payload_validator_drift(),
            unlisted_schemas: unlisted_active_registry_values(
                &self.schema_registry,
                "schemas",
                "schema_id",
                &registered_schema_ids,
            ),
            unlisted_event_kinds: unlisted_active_registry_values(
                &self.event_kind_registry,
                "event_kinds",
                "event_kind",
                SUPPORTED_EVENT_KINDS,
            ),
            unlisted_operations: unlisted_active_registry_values(
                &self.operation_registry,
                "operations",
                "operation_id",
                SUPPORTED_SERVICE_OPERATIONS,
            ),
            unlisted_id_kinds: unlisted_active_registry_values(
                &self.id_kind_registry,
                "id_kinds",
                "kind",
                SUPPORTED_ID_KINDS,
            ),
            unlisted_special_form_id_kinds: unlisted_active_registry_values(
                &self.id_kind_registry,
                "special_forms",
                "kind",
                SUPPORTED_SPECIAL_FORM_ID_KINDS,
            ),
        }
    }

    fn payload_validator_drift(&self) -> Vec<String> {
        let Some(artifacts_dir) = &self.artifacts_dir else {
            return Vec::new();
        };
        let catalog = if artifacts_dir == Path::new(FILESYSTEM_ARTIFACTS_SENTINEL) {
            event_payload_validator_catalog_from_configured_spec_artifacts()
        } else {
            event_payload_validator_catalog_from_spec_artifacts(artifacts_dir)
        };
        let catalog = match catalog {
            Ok(catalog) => catalog,
            Err(error) => return vec![format!("catalog_error: {error}")],
        };
        catalog.missing_payload_validators_for(active_standard_durable_event_kinds(
            &self.event_kind_registry,
        ))
    }

    /// Return every `ak.profile.*.vN` ID referenced by the conformance profile
    /// artifact, including profile requirement keys and optional-extension refs.
    pub fn profile_ids(&self) -> BTreeSet<String> {
        let mut ids = BTreeSet::new();
        collect_profile_ids(&self.conformance_profiles, &mut ids);
        ids
    }

    /// Return the machine-readable requirements for one profile ID.
    pub fn profile_requirement(&self, profile_id: &str) -> Result<Option<ProfileRequirement>> {
        let Some(requirements) = self
            .conformance_profiles
            .get("profile_requirements")
            .and_then(Value::as_object)
        else {
            return Ok(None);
        };
        let Some(entry) = requirements.get(profile_id) else {
            return Ok(None);
        };
        Ok(Some(ProfileRequirement {
            profile_id: profile_id.to_owned(),
            inherits: optional_string_array(entry, "inherits", profile_id)?,
            enforcement_phases: optional_string_array(entry, "enforcement_phases", profile_id)?,
            operation_requirements: optional_typed_array(
                entry,
                "operation_requirements",
                profile_id,
            )?,
            required_event_kinds: optional_string_array(entry, "required_event_kinds", profile_id)?,
            required_schemas: optional_string_array(entry, "required_schemas", profile_id)?,
            rejected_event_kinds: optional_string_array(entry, "rejected_event_kinds", profile_id)?,
            required_fixtures: optional_string_array(entry, "required_fixtures", profile_id)?,
            required_capability_actions: optional_string_array(
                entry,
                "required_capability_actions",
                profile_id,
            )?,
            required_features: optional_string_array(entry, "required_features", profile_id)?,
            required_constraint_kinds: profile_required_constraint_kinds(entry, profile_id)?,
            non_event_grant_authority_rules: optional_typed_array(
                entry,
                "non_event_grant_authority_rules",
                profile_id,
            )?,
            event_grant_authority_rules: optional_typed_array(
                entry,
                "event_grant_authority_rules",
                profile_id,
            )?,
        }))
    }

    fn missing_profile_values(&self, expected: &[&str]) -> Vec<String> {
        let profiles = self.profile_ids();
        expected
            .iter()
            .filter(|profile| !profiles.contains(**profile))
            .map(|profile| (*profile).to_owned())
            .collect()
    }

    /// Cross-check every profile requirement against the SDK's generated
    /// constants, pairing the profile's own status with the status of the
    /// registry entry it references.
    ///
    /// The generated constants track the **active** registry surface, while a
    /// candidate profile may legitimately require a candidate registry entry.
    /// Pairing statuses avoids reporting that deliberate omission as drift.
    ///
    /// Pairing keeps every other case a hard error, and splits apart two the flat
    /// comparison reported with one message:
    ///
    /// * the reference resolves to no registry entry at all — a dangling requirement;
    /// * an **active** profile requires a non-active entry — a spec-side status inversion,
    ///   previously indistinguishable from an SDK generation gap.
    fn profile_requirement_drift(&self) -> Vec<String> {
        let operations = RequirementSurface {
            requirement_field: "required_endpoint",
            declared: SERVICE_OPERATION_DESCRIPTORS
                .iter()
                .map(|descriptor| descriptor.id.as_str())
                .collect(),
            declared_label: "REGISTERED_OPERATION_IDS",
            registry: &self.operation_registry,
            array_field: "operations",
            key_field: "operation_id",
        };
        let event_kinds = RequirementSurface {
            requirement_field: "required_event_kind",
            declared: EVENT_KIND_DESCRIPTORS
                .iter()
                .map(|descriptor| descriptor.kind)
                .collect(),
            declared_label: "REGISTERED_EVENT_KINDS",
            registry: &self.event_kind_registry,
            array_field: "event_kinds",
            key_field: "event_kind",
        };
        let schemas = RequirementSurface {
            requirement_field: "required_schema",
            declared: REGISTERED_SCHEMA_IDS
                .iter()
                .map(|descriptor| descriptor.schema_id)
                .collect(),
            declared_label: "REGISTERED_SCHEMA_IDS",
            registry: &self.schema_registry,
            array_field: "schemas",
            key_field: "schema_id",
        };

        let mut issues = Vec::new();
        let Some(requirements) = self
            .conformance_profiles
            .get("profile_requirements")
            .and_then(Value::as_object)
        else {
            return issues;
        };
        for (profile_id, entry) in requirements {
            let requirement = match self.profile_requirement(profile_id) {
                Ok(Some(requirement)) => requirement,
                Ok(None) => continue,
                Err(error) => {
                    issues.push(format!(
                        "{profile_id}: profile requirement parse error: {error}"
                    ));
                    continue;
                }
            };
            let profile_status = entry
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or(ACTIVE_STATUS);
            let operation_ids = requirement
                .operation_requirements
                .iter()
                .map(|row| row.operation_id.clone())
                .collect::<Vec<_>>();
            operations.check(&mut issues, profile_id, profile_status, &operation_ids);
            event_kinds.check(
                &mut issues,
                profile_id,
                profile_status,
                &requirement.required_event_kinds,
            );
            schemas.check(
                &mut issues,
                profile_id,
                profile_status,
                &requirement.required_schemas,
            );
        }
        issues
    }

    /// Look up a capability action descriptor from the loaded spec artifact.
    ///
    /// Returns `Ok(None)` for actions absent from the registry. The caller can
    /// then apply the spec's fail-closed default for unknown actions.
    pub fn capability_action(
        &self,
        action: &str,
    ) -> Result<Option<ParsedCapabilityActionDescriptor>> {
        capability_action_from_registry(&self.capability_action_registry, action)
    }
}

/// Two-way drift between the SDK's declared spec coverage (`SUPPORTED_*`)
/// and the spec's registry/profile artifacts.
///
/// `missing_*` lists entries the SDK declares coverage for that the spec no
/// longer ships. These are hard errors and are surfaced by [`Self::validate`].
/// `profile_requirement_issues` lists profile requirement references that point
/// at operation/schema/event constants missing from the SDK-declared coverage.
/// `unlisted_*` lists entries the spec ships that the SDK has not yet declared
/// coverage for. These are hard errors because the SDK tracks the active v1
/// registry surface.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDriftReport {
    pub checked_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_schemas: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_event_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_operations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_id_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_special_form_id_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_requirement_issues: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_payload_validators: Vec<String>,
    /// Active spec-side entries the SDK has not declared coverage for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlisted_schemas: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlisted_event_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlisted_operations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlisted_id_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlisted_special_form_id_kinds: Vec<String>,
}

impl ArtifactDriftReport {
    pub fn validate(&self) -> Result<()> {
        if self.missing_schemas.is_empty()
            && self.missing_event_kinds.is_empty()
            && self.missing_operations.is_empty()
            && self.missing_id_kinds.is_empty()
            && self.missing_special_form_id_kinds.is_empty()
            && self.missing_profiles.is_empty()
            && self.profile_requirement_issues.is_empty()
            && self.missing_payload_validators.is_empty()
            && !self.has_unlisted()
        {
            Ok(())
        } else {
            Err(SchemaError::Protocol(format!(
                "spec artifact drift detected: schemas={:?} events={:?} operations={:?} ids={:?} special_forms={:?} profiles={:?} profile_requirements={:?} payload_validators={:?} unlisted_schemas={:?} unlisted_events={:?} unlisted_operations={:?} unlisted_ids={:?} unlisted_special_forms={:?}",
                self.missing_schemas,
                self.missing_event_kinds,
                self.missing_operations,
                self.missing_id_kinds,
                self.missing_special_form_id_kinds,
                self.missing_profiles,
                self.profile_requirement_issues,
                self.missing_payload_validators,
                self.unlisted_schemas,
                self.unlisted_event_kinds,
                self.unlisted_operations,
                self.unlisted_id_kinds,
                self.unlisted_special_form_id_kinds
            )))
        }
    }

    /// True when the spec ships active entries the SDK does not declare.
    pub fn has_unlisted(&self) -> bool {
        !self.unlisted_schemas.is_empty()
            || !self.unlisted_event_kinds.is_empty()
            || !self.unlisted_operations.is_empty()
            || !self.unlisted_id_kinds.is_empty()
            || !self.unlisted_special_form_id_kinds.is_empty()
    }
}

/// SDK-declared coverage of non-schema spec artifacts.
///
/// Schema coverage is generated as [`REGISTERED_SCHEMA_IDS`] and is checked in
/// both directions by [`SpecArtifactBundle::drift_report`]. The remaining
/// constants enumerate event kinds, service operations, profile IDs and
/// typed-ID kinds the SDK recognises from the v1 spec artifacts. The report
/// produces:
///
/// * `missing_*` (hard error) - the SDK declares coverage for an entry the spec no longer ships.
///   Surfaced by [`ArtifactDriftReport::validate`]; bring the constant in line with the spec when
///   this fires.
/// * `unlisted_*` (hard error) - the spec ships an active entry the SDK has not declared coverage
///   for.
///
/// Active event kinds the SDK recognises from the spec registry.
/// Every registered event kind has a generated typed representation and
/// descriptor-backed validation in this SDK.
pub const SUPPORTED_EVENT_KINDS: &[&str] =
    arkret_wire::generated::REGISTERED_EVENT_KIND_WIRE_VALUES;

/// Every registered service operation has generated route and metadata support.
pub const SUPPORTED_SERVICE_OPERATIONS: &[&str] =
    arkret_wire::generated::REGISTERED_SERVICE_OPERATION_IDS;

/// Profile IDs that still appear as hand-written SDK constants or service
/// requirement fixtures and are therefore hard-checked against the profile
/// artifact.
pub const SUPPORTED_PROFILE_IDS: &[&str] = &[ProfileId::DIRECTORY_SERVICE_V1];

/// Registered `id_kinds` with a concrete SDK type, across all wire forms.
/// The schema coverage tests compare these names to both the type declarations
/// and the generated registry descriptors.
pub const SUPPORTED_ID_KINDS: &[&str] = &[
    "account_status_record",
    "actor_profile",
    "applet",
    "backup",
    "backup_series",
    "blob",
    "block",
    "call",
    "consent",
    "device",
    "device_message",
    "event",
    "ghost",
    "grant",
    "invite",
    "invite_locator",
    "keypackage_claim",
    "message",
    "message_stream",
    "mls_welcome_delivery",
    "notification_projection",
    "operation",
    "policy",
    "realm",
    "realm_invite_link",
    "receipt",
    "recovery_session",
    "relation",
    "request",
    "rtc_participant",
    "scheduled_send",
    "session_grant",
    "space",
    "strand",
    "transaction",
];

/// Special-form id kinds (non-UUIDv7) the SDK ships a Rust type for, from the
/// spec id-kind-registry `special_forms` array. Validated separately from
/// [`SUPPORTED_ID_KINDS`] because the spec lists them under `special_forms`,
/// not `id_kinds`.
///
/// Like [`SUPPORTED_ID_KINDS`], this list is not free-form:
/// `crates/schema/tests/id_kind_coverage.rs` pins it to
/// the identifiers declarations and wire-owned signer/delegation reference types
/// in both directions.
/// Until that gate existed the list claimed four kinds with no type behind them
/// — `mls` and `pseudonym` (both `profile_extension`, validated by the E2EE
/// profile), `plan` and `service_registration_receipt` (both active, and now
/// implemented by `PlanId` / `ServiceRegistrationReceiptId`).
pub const SUPPORTED_SPECIAL_FORM_ID_KINDS: &[&str] = &[
    "blob",
    "cursor",
    "did_core",
    "endpoint_bundle",
    "membership_compensation_delegation",
    "organization_registration_challenge",
    "organization_registration_receipt",
    "plan",
    "realm_authority_handoff",
    "stream_commit",
    "realm_snapshot",
    "service_registration_receipt",
    "signer_evidence",
    "trust_domain",
];

pub fn default_spec_artifacts_dir() -> Option<PathBuf> {
    if let Ok(artifacts_dir) = std::env::var("ARKRET_SPEC_ARTIFACTS") {
        return Some(PathBuf::from(artifacts_dir));
    }
    let co_checkout = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join("arkret")
        .join("spec")
        .join("v1")
        .join("artifacts");
    co_checkout.is_dir().then_some(co_checkout)
}

fn checked_schema_rows(registry: &Value) -> Result<Vec<(&str, &str, Option<&str>)>> {
    let mut ids = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let mut rows = Vec::new();
    let schemas = registry
        .get("schemas")
        .and_then(Value::as_array)
        .ok_or_else(|| SchemaError::Protocol("schema registry missing schemas".to_owned()))?;
    for entry in schemas {
        let schema_id = entry
            .get("schema_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                SchemaError::Protocol("schema registry entry missing schema_id".to_owned())
            })?;
        let file = entry.get("file").and_then(Value::as_str).ok_or_else(|| {
            SchemaError::Protocol(format!("schema artifact {schema_id} has no file"))
        })?;
        let fragment = match entry.get("fragment") {
            None => None,
            Some(Value::String(value)) if value.starts_with("#/") => Some(value.as_str()),
            _ => {
                return Err(SchemaError::Protocol(format!(
                    "invalid registry fragment for {schema_id}"
                )));
            }
        };
        if schema_id.is_empty()
            || schema_id.contains('#')
            || !ids.insert(schema_id)
            || !targets.insert((file, fragment))
        {
            return Err(SchemaError::Protocol(format!(
                "ambiguous schema registration for {schema_id}"
            )));
        }
        rows.push((schema_id, file, fragment));
    }
    Ok(rows)
}

#[test]
fn registry_rows_require_distinct_ids_and_explicit_non_root_fragments() {
    use serde_json::json;
    let root = json!({"file":"schemas/x.json","schema_id":"x"});
    let child = json!({"file":"schemas/x.json","schema_id":"y","fragment":"#/$defs/y"});
    assert!(checked_schema_rows(&json!({"schemas":[root,child]})).is_ok());
    for other in [
        json!({"file":"schemas/x.json","schema_id":"y"}),
        json!({"file":"schemas/z.json","schema_id":"x"}),
        json!({"file":"schemas/x.json","schema_id":"y","fragment":null}),
        json!({"file":"schemas/x.json","schema_id":"y","fragment":"#"}),
    ] {
        assert!(checked_schema_rows(&json!({"schemas":[root,other]})).is_err());
    }
}

#[cfg(test)]
mod tests;

mod registry;
pub use registry::*;
