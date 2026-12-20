use super::*;

pub fn schema_registry_from_spec_artifacts(
    artifacts_dir: impl AsRef<Path>,
) -> Result<ProtocolSchemaRegistry> {
    let artifacts_dir = artifacts_dir.as_ref();
    let bundle = SpecArtifactBundle::load(artifacts_dir)?;
    let mut registry = ProtocolSchemaRegistry::new();
    for (schema_id, file, fragment) in checked_schema_rows(&bundle.schema_registry)? {
        let schema_path = artifacts_dir.join(file);
        let schema = read_json_artifact(&schema_path)?;
        registry
            .register_reference_document_from(schema.clone(), schema_path.display().to_string())?;
        if let Some(fragment) = fragment {
            registry.register_fragment(schema_id, schema, fragment)?;
        } else {
            registry.register(schema_id, schema);
        }
    }
    register_schema_documents_from_dir(&mut registry, &artifacts_dir.join("schemas"))?;
    Ok(registry)
}

pub fn schema_registry_from_configured_spec_artifacts() -> Result<ProtocolSchemaRegistry> {
    let bundle = SpecArtifactBundle::load_configured()?;
    let mut registry = ProtocolSchemaRegistry::new();
    for (schema_id, file, fragment) in checked_schema_rows(&bundle.schema_registry)? {
        let schema = read_spec_json_artifact(file)?;
        registry.register_reference_document_from(schema.clone(), file)?;
        if let Some(fragment) = fragment {
            registry.register_fragment(schema_id, schema, fragment)?;
        } else {
            registry.register(schema_id, schema);
        }
    }
    for (path, schema) in spec_artifacts()? {
        if path.starts_with("schemas/") && path.ends_with(".json") && schema.get("$id").is_some() {
            registry.register_reference_document_from(schema.clone(), path)?;
        }
    }
    Ok(registry)
}

pub(super) fn register_schema_documents_from_dir(
    registry: &mut ProtocolSchemaRegistry,
    directory: &Path,
) -> Result<()> {
    let entries = fs::read_dir(directory).map_err(|error| {
        SchemaError::Protocol(format!(
            "failed to read schema artifact directory {}: {error}",
            directory.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            SchemaError::Protocol(format!(
                "failed to read schema artifact entry in {}: {error}",
                directory.display()
            ))
        })?;
        let path = entry.path();
        if path.is_dir() {
            register_schema_documents_from_dir(registry, &path)?;
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
            let schema = read_json_artifact(&path)?;
            if schema.get("$id").is_some() {
                registry.register_reference_document_from(schema, path.display().to_string())?;
            }
        }
    }
    Ok(())
}

pub(super) fn active_standard_durable_event_kinds(registry: &Value) -> Vec<&str> {
    let Some(entries) = registry.get("event_kinds").and_then(Value::as_array) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| entry.get("status").and_then(Value::as_str) == Some("active"))
        .filter(|entry| entry.get("wire_scope").and_then(Value::as_str) == Some("durable_event"))
        .filter_map(|entry| entry.get("event_kind").and_then(Value::as_str))
        .filter(|event_kind| events::is_standard_event_kind(event_kind))
        .collect()
}

pub fn schema_registry_from_default_spec_artifacts() -> Result<Option<ProtocolSchemaRegistry>> {
    if let Some(artifacts_dir) = default_spec_artifacts_dir() {
        Ok(Some(schema_registry_from_spec_artifacts(artifacts_dir)?))
    } else {
        Ok(None)
    }
}

pub(super) fn capability_action_from_registry(
    registry: &Value,
    action: &str,
) -> Result<Option<ParsedCapabilityActionDescriptor>> {
    let Some(entry) = registry_entry(registry, "actions", "action", action) else {
        return Ok(None);
    };
    Ok(Some(capability_action_from_entry(entry, action)?))
}

pub(super) fn capability_action_from_entry(
    entry: &Value,
    action: &str,
) -> Result<ParsedCapabilityActionDescriptor> {
    let action_field = required_registry_string(entry, "action", action)?;
    if action_field != action {
        return Err(SchemaError::Protocol(format!(
            "capability action registry lookup for {action} returned {action_field}"
        )));
    }
    let risk_tier = match required_registry_string(entry, "risk_tier", action)? {
        "low" => CapabilityRiskTier::Low,
        "medium" => CapabilityRiskTier::Medium,
        "high" => CapabilityRiskTier::High,
        other => {
            return Err(SchemaError::Protocol(format!(
                "capability action {action} has unknown risk_tier {other:?}"
            )));
        }
    };
    let profile = match entry.get("profile") {
        Some(Value::String(profile)) => Some(profile.clone()),
        Some(Value::Null) | None => None,
        Some(_) => {
            return Err(SchemaError::Protocol(format!(
                "capability action {action} field profile must be string or null"
            )));
        }
    };
    Ok(ParsedCapabilityActionDescriptor {
        action: action.to_owned(),
        category: required_registry_string(entry, "category", action)?.to_owned(),
        risk_tier,
        required_constraints: registry_string_array(entry, "required_constraints", action)?,
        required_evaluator_checks: registry_string_array(
            entry,
            "required_evaluator_checks",
            action,
        )?,
        target_event_kinds: registry_string_array(entry, "target_event_kinds", action)?,
        grant_authority_actions: registry_string_array(entry, "grant_authority_actions", action)?,
        profile,
        root_control_only: registry_flag(entry, "root_control_only", action)?,
        subject_only: registry_flag(entry, "subject_only", action)?,
        reducer_only: registry_flag(entry, "reducer_only", action)?,
        event_mapping_kind: required_registry_string(entry, "event_mapping_kind", action)?
            .to_owned(),
    })
}

pub(super) fn registry_flag(entry: &Value, field: &str, label: &str) -> Result<bool> {
    match entry.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(SchemaError::Protocol(format!(
            "capability action {label} field {field} must be a boolean"
        ))),
    }
}

pub(super) fn required_registry_string<'a>(
    entry: &'a Value,
    field: &str,
    label: &str,
) -> Result<&'a str> {
    entry.get(field).and_then(Value::as_str).ok_or_else(|| {
        SchemaError::Protocol(format!(
            "registry entry {label} field {field} must be a string"
        ))
    })
}

pub(super) fn registry_string_array(
    entry: &Value,
    field: &str,
    label: &str,
) -> Result<Vec<String>> {
    let Some(raw) = entry.get(field) else {
        return Ok(Vec::new());
    };
    let array = raw.as_array().ok_or_else(|| {
        SchemaError::Protocol(format!(
            "registry entry {label} field {field} must be an array"
        ))
    })?;
    array
        .iter()
        .map(|item| {
            item.as_str().map(str::to_owned).ok_or_else(|| {
                SchemaError::Protocol(format!(
                    "registry entry {label} field {field} contains a non-string"
                ))
            })
        })
        .collect()
}

pub(super) fn collect_profile_ids(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(text) if is_profile_id(text) => {
            out.insert(text.clone());
        }
        Value::Array(values) => {
            for value in values {
                collect_profile_ids(value, out);
            }
        }
        Value::Object(object) => {
            for (key, value) in object {
                if is_profile_id(key) {
                    out.insert(key.clone());
                }
                collect_profile_ids(value, out);
            }
        }
        _ => {}
    }
}

pub(super) fn is_profile_id(value: &str) -> bool {
    value.starts_with("ak.profile.") && value.rsplit_once(".v").is_some()
}

pub(super) fn optional_string_array(
    value: &Value,
    field: &str,
    profile_id: &str,
) -> Result<Vec<String>> {
    let Some(raw) = value.get(field) else {
        return Ok(Vec::new());
    };
    let array = raw.as_array().ok_or_else(|| {
        SchemaError::Protocol(format!(
            "profile {profile_id} field {field} must be an array"
        ))
    })?;
    let mut out = Vec::with_capacity(array.len());
    for item in array {
        let text = item.as_str().ok_or_else(|| {
            SchemaError::Protocol(format!(
                "profile {profile_id} field {field} contains a non-string"
            ))
        })?;
        out.push(text.to_owned());
    }
    Ok(out)
}

pub(super) fn optional_typed_array<T>(
    value: &Value,
    field: &str,
    profile_id: &str,
) -> Result<Vec<T>>
where
    T: for<'de> Deserialize<'de>,
{
    let Some(raw) = value.get(field) else {
        return Ok(Vec::new());
    };
    serde_json::from_value(raw.clone()).map_err(|error| {
        SchemaError::Protocol(format!(
            "profile {profile_id} field {field} has an invalid shape: {error}"
        ))
    })
}

pub(super) fn profile_required_constraint_kinds(
    value: &Value,
    profile_id: &str,
) -> Result<Vec<String>> {
    let mut out = optional_string_array(value, "required_constraint_kinds", profile_id)?;
    out.extend(optional_string_array(
        value,
        "required_constraint_subkinds",
        profile_id,
    )?);
    out.sort();
    out.dedup();
    Ok(out)
}

/// One SDK-declared surface a profile requirement can reference, paired with
/// the spec registry that surface is generated from.
///
/// Carrying the registry alongside the generated constant is what lets
/// [`SpecArtifactBundle::profile_requirement_drift`] tell a dangling reference
/// apart from an entry the SDK correctly did not generate.
pub(super) struct RequirementSurface<'a> {
    pub(super) requirement_field: &'a str,
    pub(super) declared: BTreeSet<&'a str>,
    pub(super) declared_label: &'a str,
    pub(super) registry: &'a Value,
    pub(super) array_field: &'a str,
    pub(super) key_field: &'a str,
}

impl RequirementSurface<'_> {
    pub(super) fn check(
        &self,
        issues: &mut Vec<String>,
        profile_id: &str,
        profile_status: &str,
        required: &[String],
    ) {
        let Self {
            requirement_field,
            declared_label,
            array_field,
            ..
        } = self;
        for value in required {
            if self.declared.contains(value.as_str()) {
                continue;
            }
            match registry_entry_status(self.registry, self.array_field, self.key_field, value) {
                None => issues.push(format!(
                    "{profile_id}: {requirement_field} {value} missing from {declared_label} and \
                     absent from the spec {array_field} registry"
                )),
                Some(ACTIVE_STATUS) => issues.push(format!(
                    "{profile_id}: {requirement_field} {value} is active in the spec registry but \
                     missing from {declared_label}"
                )),
                Some(status) if profile_status == ACTIVE_STATUS => issues.push(format!(
                    "{profile_id}: active profile requires {requirement_field} {value}, which the \
                     spec registry marks {status}"
                )),
                // A non-active profile requiring a non-active registry entry:
                // the SDK generates the active surface only, so the absence from
                // `declared_label` is the correct outcome, not drift.
                Some(_) => {}
            }
        }
    }
}

/// The status of one registry entry, or `None` when the registry ships no such
/// entry at all.
///
/// Registries that omit `status` — the operation registry does throughout, and
/// so do a large minority of schema registry rows — read as active, matching
/// [`unlisted_active_registry_values`].
pub(super) fn registry_entry_status<'a>(
    registry: &'a Value,
    array_field: &str,
    key_field: &str,
    expected_key: &str,
) -> Option<&'a str> {
    registry_entry(registry, array_field, key_field, expected_key).map(|entry| {
        entry
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or(ACTIVE_STATUS)
    })
}

pub(super) fn read_json_artifact(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path).map_err(|error| {
        SchemaError::Protocol(format!("failed to read {}: {error}", path.display()))
    })?;
    serde_json::from_str(&text).map_err(|error| {
        SchemaError::Protocol(format!("failed to parse {}: {error}", path.display()))
    })
}

pub(super) fn spec_artifacts() -> Result<&'static BTreeMap<String, Value>> {
    match SPEC_ARTIFACTS.get_or_init(|| {
        let root = default_spec_artifacts_dir()
            .ok_or_else(|| "spec artifacts directory is unavailable".to_owned())?;
        let mut artifacts = BTreeMap::new();
        load_json_artifact_tree(&root, &root, &mut artifacts)?;
        Ok(artifacts)
    }) {
        Ok(artifacts) => Ok(artifacts),
        Err(error) => Err(SchemaError::Protocol(error.clone())),
    }
}

pub(super) fn load_json_artifact_tree(
    root: &Path,
    directory: &Path,
    artifacts: &mut BTreeMap<String, Value>,
) -> std::result::Result<(), String> {
    for entry in fs::read_dir(directory)
        .map_err(|error| format!("failed to read {}: {error}", directory.display()))?
    {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            load_json_artifact_tree(root, &path, artifacts)?;
            continue;
        }
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .map_err(|error| error.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(&path)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        let value = serde_json::from_str(&text)
            .map_err(|error| format!("failed to parse {}: {error}", path.display()))?;
        artifacts.insert(relative, value);
    }
    Ok(())
}

pub(in super::super) fn read_spec_json_artifact(path: &str) -> Result<Value> {
    spec_artifacts()?
        .get(path)
        .cloned()
        .ok_or_else(|| SchemaError::Protocol(format!("spec artifact {path} is missing")))
}

pub fn spec_json_artifact(path: &str) -> Result<Value> {
    read_spec_json_artifact(path)
}

/// Registration wire example based on the protocol's first-generation KAT.
/// Possession-signature tests sign the transcript using the matching device
/// seed before verifying it. Shape-only checks do not trust the placeholder.
pub fn registration_authorization_example() -> Result<Value> {
    let vectors = spec_json_artifact("fixtures/crypto-signature-fixture.json")?;
    let cert =
        &vectors["transcript_kats"]["ak.endpoint_auth.account_generation_cert.v1"]["carrier"];
    Ok(serde_json::json!({
        "device_id": cert["anchor_device_id"],
        "device_public_key_did": "did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH",
        "hpke_key": "z6LSqJx82hap7xzqc4dRzHR7HFy2WCH8Nh7MtyLHwxcxwcTm",
        "algorithms": cert["anchor_algorithms"],
        "device_key_algorithm": "Ed25519",
        "authorized_by": cert["account_id"]["principal_id"],
        "not_before": cert["issued_at"],
        "authorization_binding_kind": "registration_anchor",
        "authorized_device_generation": cert["device_generation"],
        "account_generation_certificate": cert,
        "device_signature": "c2lnbmF0dXJl"
    }))
}

pub(super) fn missing_registry_values(
    registry: &Value,
    array_field: &str,
    key_field: &str,
    expected: &[&str],
) -> Vec<String> {
    expected
        .iter()
        .filter(|value| registry_entry(registry, array_field, key_field, value).is_none())
        .map(|value| (*value).to_owned())
        .collect()
}

/// Inverse of [`missing_registry_values`]: list active registry entries the
/// SDK has not declared coverage for. Filters on `status == "active"` so the
/// strict drift report doesn't flag inactive/profile-extension entries.
pub(super) fn unlisted_active_registry_values(
    registry: &Value,
    array_field: &str,
    key_field: &str,
    declared: &[&str],
) -> Vec<String> {
    let declared_set: BTreeSet<&str> = declared.iter().copied().collect();
    let Some(entries) = registry.get(array_field).and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        if entry
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or(ACTIVE_STATUS)
            != ACTIVE_STATUS
        {
            continue;
        }
        let Some(key) = entry.get(key_field).and_then(Value::as_str) else {
            continue;
        };
        if !declared_set.contains(key) {
            out.push(key.to_owned());
        }
    }
    out.sort();
    out
}

pub(in super::super) fn registry_entry<'a>(
    registry: &'a Value,
    array_field: &str,
    key_field: &str,
    expected_key: &str,
) -> Option<&'a Value> {
    registry[array_field]
        .as_array()?
        .iter()
        .find(|entry| entry[key_field].as_str() == Some(expected_key))
}
