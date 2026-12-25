use std::sync::{Arc, OnceLock};

#[cfg(test)]
use arkret_wire::{EventKind, SchemaId};

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPayloadSchemaRule {
    pub event_kind: String,
    pub payload_schema_id: String,
    pub required_fields: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EventPayloadValidatorCatalog {
    pub rules: BTreeMap<String, EventPayloadSchemaRule>,
    #[serde(default, skip)]
    registry: Arc<ProtocolSchemaRegistry>,
}

impl EventPayloadValidatorCatalog {
    pub fn has_payload_validator(&self, event_kind: &str) -> bool {
        self.rules.contains_key(event_kind)
    }

    pub fn validate_payload(&self, event_kind: &str, payload: &Value) -> Result<()> {
        let warnings = self.validate_payload_with_warnings(event_kind, payload)?;
        for warning in warnings {
            tracing::warn!(
                event_kind = %event_kind,
                warning = %warning,
                "event payload validation warning"
            );
        }
        Ok(())
    }

    pub fn validate_payload_with_warnings(
        &self,
        event_kind: &str,
        payload: &Value,
    ) -> Result<Vec<String>> {
        let Some(rule) = self.rules.get(event_kind) else {
            return Err(SchemaError::Protocol(format!(
                "event kind '{event_kind}' has no payload validator"
            )));
        };
        validate_required_payload_fields(event_kind, payload, &rule.required_fields)?;
        let mut warnings = Vec::new();
        warnings.extend(
            self.registry
                .validate_value_with_warnings(&rule.payload_schema_id, payload)
                .map_err(|error| {
                    SchemaError::Protocol(format!(
                        "event kind '{event_kind}' payload violates {}: {error}",
                        rule.payload_schema_id
                    ))
                })?,
        );
        Ok(warnings)
    }

    pub fn missing_payload_validators_for<'a>(
        &self,
        event_kinds: impl IntoIterator<Item = &'a str>,
    ) -> Vec<String> {
        event_kinds
            .into_iter()
            .filter(|event_kind| !self.has_payload_validator(event_kind))
            .map(str::to_owned)
            .collect()
    }
}

fn validate_required_payload_fields(
    event_kind: &str,
    payload: &Value,
    required_fields: &[String],
) -> Result<()> {
    let object = payload.as_object().ok_or_else(|| {
        SchemaError::Protocol(format!(
            "event kind '{event_kind}' payload must be a JSON object"
        ))
    })?;
    for field in required_fields {
        if !object.contains_key(field) {
            return Err(SchemaError::Protocol(format!(
                "event kind '{event_kind}' payload requires field '{field}'"
            )));
        }
    }
    Ok(())
}

static DEFAULT_EVENT_PAYLOAD_VALIDATOR_CATALOG: OnceLock<
    std::result::Result<EventPayloadValidatorCatalog, String>,
> = OnceLock::new();

pub fn event_payload_validator_catalog() -> Result<EventPayloadValidatorCatalog> {
    match DEFAULT_EVENT_PAYLOAD_VALIDATOR_CATALOG.get_or_init(|| {
        build_default_event_payload_validator_catalog().map_err(|err| err.to_string())
    }) {
        Ok(catalog) => Ok(catalog.clone()),
        Err(error) => Err(SchemaError::Protocol(error.clone())),
    }
}

fn build_default_event_payload_validator_catalog() -> Result<EventPayloadValidatorCatalog> {
    if let Some(artifacts_dir) = default_spec_artifacts_dir() {
        event_payload_validator_catalog_from_spec_artifacts(artifacts_dir)
    } else {
        Err(SchemaError::Protocol(
            "JSON Schema conformance validation requires an explicit spec artifacts directory; runtime validation uses the typed event payload dispatch"
                .to_owned(),
        ))
    }
}

pub fn event_payload_validator_catalog_from_spec_artifacts(
    artifacts_dir: impl AsRef<Path>,
) -> Result<EventPayloadValidatorCatalog> {
    let artifacts_dir = artifacts_dir.as_ref();
    let bundle = SpecArtifactBundle::load(artifacts_dir)?;
    let registry = schema_registry_from_spec_artifacts(artifacts_dir)?;
    event_payload_validator_catalog_from_bundle(&bundle, registry)
}

pub fn event_payload_validator_catalog_from_configured_spec_artifacts()
-> Result<EventPayloadValidatorCatalog> {
    let bundle = SpecArtifactBundle::load_configured()?;
    let registry = schema_registry_from_configured_spec_artifacts()?;
    event_payload_validator_catalog_from_bundle(&bundle, registry)
}

fn event_payload_validator_catalog_from_bundle(
    bundle: &SpecArtifactBundle,
    registry: ProtocolSchemaRegistry,
) -> Result<EventPayloadValidatorCatalog> {
    let entries = bundle
        .event_kind_registry
        .get("event_kinds")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            SchemaError::Protocol("event kind registry missing event_kinds".to_owned())
        })?;

    let mut rules = BTreeMap::new();
    for entry in entries {
        if entry.get("status").and_then(Value::as_str) != Some("active") {
            continue;
        }
        let Some(event_kind) = entry.get("event_kind").and_then(Value::as_str) else {
            continue;
        };
        if !events::is_standard_event_kind(event_kind) {
            continue;
        }
        let payload_schema_id =
            payload_schema_ref_for_event_entry(entry, &bundle.schema_registry).ok_or_else(|| {
                SchemaError::Protocol(format!(
                    "active standard event kind '{event_kind}' is missing a resolvable payload_schema_ref"
                ))
            })?;
        let required_fields = required_fields_for_schema_ref(&registry, &payload_schema_id)
            .ok_or_else(|| {
                SchemaError::Protocol(format!(
                    "event kind '{event_kind}' payload_schema_ref '{payload_schema_id}' does not resolve"
                ))
            })?;
        rules.insert(
            event_kind.to_owned(),
            EventPayloadSchemaRule {
                event_kind: event_kind.to_owned(),
                payload_schema_id,
                required_fields,
            },
        );
    }
    Ok(EventPayloadValidatorCatalog {
        rules,
        registry: Arc::new(registry),
    })
}

pub(super) fn payload_schema_ref_for_event_entry(
    entry: &Value,
    schema_registry: &Value,
) -> Option<String> {
    if let Some(schema_ref) = entry.get("payload_schema_ref").and_then(Value::as_str) {
        let (file, fragment) = schema_ref
            .split_once('#')
            .map_or((schema_ref, None), |(file, fragment)| {
                (file, Some(fragment))
            });
        let schema_id = schema_registry
            .get("schemas")
            .and_then(Value::as_array)?
            .iter()
            // The registry also names individual fragments in the same file.
            // Only the document binding can resolve a file-relative JSON pointer.
            .find(|schema| {
                schema.get("file").and_then(Value::as_str) == Some(file)
                    && schema.get("fragment").is_none()
            })?
            .get("schema")
            .and_then(Value::as_str)?;
        return Some(match fragment {
            Some(fragment) => format!("{schema_id}#{fragment}"),
            None => schema_id.to_owned(),
        });
    }
    None
}

fn required_fields_for_schema_ref(
    registry: &ProtocolSchemaRegistry,
    schema_ref: &str,
) -> Option<Vec<String>> {
    let schema = registry.schema(schema_ref)?;
    Some(
        schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use serde_json::json;

    use super::*;

    #[test]
    fn concurrent_catalog_clones_compile_each_payload_validator_once() {
        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();
        let payload = Arc::new(settings_update());
        let worker_count = 8;
        let barrier = Arc::new(Barrier::new(worker_count));
        let workers = (0..worker_count)
            .map(|_| {
                let catalog = catalog.clone();
                let payload = Arc::clone(&payload);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    catalog
                        .validate_payload("ak.realm.settings.update", payload.as_ref())
                        .unwrap();
                })
            })
            .collect::<Vec<_>>();

        for worker in workers {
            worker.join().unwrap();
        }

        let stats = catalog.registry.validator_stats();
        assert_eq!(stats.compiled_validators, 1);
        assert_eq!(stats.cache_misses, 1);
        assert_eq!(stats.cache_hits, (worker_count - 1) as u64);
    }

    #[test]
    fn rsvp_payload_allows_nullable_occurrence_but_not_null_event_ref() {
        let catalog = event_payload_validator_catalog().unwrap();
        let entry = json!({
            "schedule_basis_event_ids": [
                "ak:event:AWnAqJ5-2jBzaey4VIckTGtKAtXIQYxWPNXLYnqGCMmg"
            ],
            "response": {"status": "accepted"}
        });
        // occurrence=null is the whole series.
        catalog
            .validate_payload(
                "ak.rsvp.set",
                &json!({
                    "event_strand_id": "ak:strand:AQVC6IqFkbYCve-UUUa0ciJb36fBVkZWvlnEwgTs3Q15",
                    "occurrence": null,
                    "entry": entry
                }),
            )
            .unwrap();
        assert!(
            catalog
                .validate_payload(
                    "ak.rsvp.set",
                    &json!({
                        "event_strand_id": null,
                        "occurrence": null,
                        "entry": entry
                    }),
                )
                .is_err()
        );
        // The pre-closure flat shape carried status at the payload root; the
        // response now lives inside the complete entry.
        assert!(
            catalog
                .validate_payload(
                    "ak.rsvp.set",
                    &json!({
                        "event_strand_id": "ak:strand:AQVC6IqFkbYCve-UUUa0ciJb36fBVkZWvlnEwgTs3Q15",
                        "occurrence": null,
                        "status": "accepted"
                    }),
                )
                .is_err()
        );
        // Exactly one response branch.
        assert!(
            catalog
                .validate_payload(
                    "ak.rsvp.set",
                    &json!({
                        "event_strand_id": "ak:strand:AQVC6IqFkbYCve-UUUa0ciJb36fBVkZWvlnEwgTs3Q15",
                        "occurrence": null,
                        "entry": {"schedule_basis_event_ids": [
                            "ak:event:AWnAqJ5-2jBzaey4VIckTGtKAtXIQYxWPNXLYnqGCMmg"
                        ]}
                    }),
                )
                .is_err()
        );
    }

    #[test]
    fn catalog_validates_known_payload_fields() {
        let catalog = event_payload_validator_catalog().unwrap();
        catalog
            .validate_payload(
                "ak.strand.move",
                &json!({
                    "board_space_id": "ak:space:ATqrupSFYozzL7O90hPaSlvHmLnxxSRiRUZA4RgeuZpD",
                    "strand_id": "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9",
                    "target_space_id": "ak:space:AUl4PuPYccbXn1G6ELp6eIIBxEMjcgAj8cXBfX9KLb1G",
                    "rank": "U"
                }),
            )
            .unwrap();
        assert!(matches!(
            catalog.validate_payload(
                "ak.strand.move",
                &json!({
                    "strand_id": "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9",
                    "target_space_id": "ak:space:AUl4PuPYccbXn1G6ELp6eIIBxEMjcgAj8cXBfX9KLb1G",
                    "rank": "U"
                })
            ),
            Err(SchemaError::Protocol(_))
        ));
    }

    #[test]
    fn artifact_catalog_enforces_deep_schema_rules() {
        let Some(artifacts_dir) = default_spec_artifacts_dir() else {
            return;
        };
        let catalog = event_payload_validator_catalog_from_spec_artifacts(artifacts_dir).unwrap();
        catalog
            .validate_payload(
                EventKind::StrandMove.as_str(),
                &json!({
                    "board_space_id": "ak:space:ATqrupSFYozzL7O90hPaSlvHmLnxxSRiRUZA4RgeuZpD",
                    "strand_id": "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9",
                    "target_space_id": "ak:space:AUl4PuPYccbXn1G6ELp6eIIBxEMjcgAj8cXBfX9KLb1G",
                    "rank": "U"
                }),
            )
            .unwrap();
        assert!(
            catalog
                .validate_payload(
                    EventKind::StrandMove.as_str(),
                    &json!({
                        "board_space_id": "not-a-space-id",
                        "strand_id": "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9",
                        "target_space_id": "ak:space:AUl4PuPYccbXn1G6ELp6eIIBxEMjcgAj8cXBfX9KLb1G",
                        "rank": "U"
                    }),
                )
                .is_err()
        );
        assert!(
            catalog
                .validate_payload(
                    EventKind::StrandMove.as_str(),
                    &json!({
                        "board_space_id": "ak:space:ATqrupSFYozzL7O90hPaSlvHmLnxxSRiRUZA4RgeuZpD",
                        "strand_id": "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9",
                        "target_space_id": "ak:space:AUl4PuPYccbXn1G6ELp6eIIBxEMjcgAj8cXBfX9KLb1G",
                        "rank": "U",
                        "unexpected": true
                    }),
                )
                .is_err(),
            "closed strand-move payload accepted an unexpected field"
        );
    }

    /// Every active standard event kind must resolve through its explicit
    /// registry `payload_schema_ref`; there is no naming fallback or exception.
    #[test]
    fn catalog_covers_every_active_standard_kind() {
        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();
        let bundle = SpecArtifactBundle::load_configured().unwrap();
        let entries = bundle
            .event_kind_registry
            .get("event_kinds")
            .and_then(Value::as_array)
            .unwrap();

        let mut missing = BTreeSet::new();
        for entry in entries {
            if entry.get("status").and_then(Value::as_str) != Some("active") {
                continue;
            }
            let Some(event_kind) = entry.get("event_kind").and_then(Value::as_str) else {
                continue;
            };
            if !events::is_standard_event_kind(event_kind) {
                continue;
            }
            if !catalog.has_payload_validator(event_kind) {
                missing.insert(event_kind.to_owned());
            }
        }

        assert_eq!(
            missing,
            BTreeSet::new(),
            "active standard kinds without an explicit payload validator"
        );
    }

    /// Active standard kinds whose explicit registry ref selects the loose
    /// `generic_standard_payload` shape.
    ///
    /// Every entry is a deliberate "no dedicated event-payload def" decision. A
    /// *new* active standard kind that silently inherits this loose shape must be
    /// added here with a rationale, which is exactly what
    /// [`every_active_standard_kind_avoids_undocumented_generic_payloads`]
    /// forces — so the hand-maintained match table cannot quietly drift a new
    /// kind onto an under-specified payload surface.
    const KINDS_USING_GENERIC_STANDARD_PAYLOAD: &[EventKind] = &[];

    /// Beyond [`catalog_covers_every_active_standard_kind`]
    /// (which fails closed when a kind resolves to *no* validator), this test
    /// pins *which* kinds are allowed to resolve to a **catch-all** payload shape
    /// (`generic_standard_payload`) rather than a dedicated
    /// `event-payload.schema.json#/$defs/*_payload` def.
    ///
    /// It asserts, over the configured spec event-kind registry, that the set
    /// of active standard kinds landing on each catch-all shape is *exactly* the
    /// documented list — catching drift in both directions:
    /// - a newly registered kind that silently inherits a catch-all via a broad family arm (appears
    ///   in the computed set, absent from the list) → red;
    /// - a kind that gained a dedicated def in the spec but is still listed as catch-all here
    ///   (absent from the computed set, still listed) → red, prompting removal from the list.
    ///
    /// Any kind resolving to a dedicated `*_payload` def is, by construction, in
    /// neither set and needs no maintenance here. This turns hand-table drift
    /// toward under-validation into a CI-catchable failure.
    #[test]
    fn every_active_standard_kind_avoids_undocumented_generic_payloads() {
        const GENERIC_DEF: &str = "generic_standard_payload";

        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();
        let bundle = SpecArtifactBundle::load_configured().unwrap();
        let entries = bundle
            .event_kind_registry
            .get("event_kinds")
            .and_then(Value::as_array)
            .unwrap();

        let mut generic = BTreeSet::new();
        for entry in entries {
            if entry.get("status").and_then(Value::as_str) != Some("active") {
                continue;
            }
            let Some(event_kind) = entry.get("event_kind").and_then(Value::as_str) else {
                continue;
            };
            if !events::is_standard_event_kind(event_kind) {
                continue;
            }
            let Some(rule) = catalog.rules.get(event_kind) else {
                // No validator at all is the concern of
                // `catalog_covers_every_active_standard_kind`, not this test.
                continue;
            };
            let def = rule
                .payload_schema_id
                .rsplit("#/$defs/")
                .next()
                .unwrap_or(rule.payload_schema_id.as_str());
            if def == GENERIC_DEF {
                generic.insert(event_kind.to_owned());
            }
        }

        let expected_generic: BTreeSet<String> = KINDS_USING_GENERIC_STANDARD_PAYLOAD
            .iter()
            .map(|kind| kind.as_str().to_owned())
            .collect();
        assert_eq!(
            generic, expected_generic,
            "active standard kinds resolving to the loose `generic_standard_payload` shape \
             drifted from the documented KINDS_USING_GENERIC_STANDARD_PAYLOAD set; either wire \
             the new kind to a dedicated `*_payload` def in the registry or register \
             it here with a rationale"
        );
    }

    #[test]
    fn applet_registration_resolves_to_strong_payload_not_generic() {
        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();
        // The strong def wins over the generic fallback.
        assert_eq!(
            catalog.rules["ak.applet.registration"].payload_schema_id,
            format!(
                "{schemaid_event_payload_v1}#/$defs/applet_registration_payload",
                schemaid_event_payload_v1 = SchemaId::EVENT_PAYLOAD_V1
            )
        );
        assert!(!catalog.has_payload_validator("ak.applet.discovery"));
        assert!(!catalog.has_payload_validator("ak.organization.moderation_policy"));
    }

    #[test]
    fn catalog_reports_registered_payload_validators() {
        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();

        assert!(catalog.has_payload_validator(EventKind::RealmSettingsUpdate.as_str()));
        assert!(!catalog.has_payload_validator("ak.unknown.test"));
    }

    #[test]
    fn search_policy_resolves_against_the_document_and_never_a_sibling_fragment() {
        let event = json!({
            "event_kind": "ak.test.search_policy",
            "payload_schema_ref": "schemas/search-service.schema.json#/$defs/search_policy",
        });
        let mut registry = json!({"schemas": [
            {"file":"schemas/search-service.schema.json",
             "schema":"ak.schema.encrypted_index_manifest.v1",
             "fragment":"#/$defs/encrypted_index_manifest"},
            {"file":"schemas/search-service.schema.json",
             "schema":"ak.schema.search_service.v1"},
        ]});
        assert_eq!(
            payload_schema_ref_for_event_entry(&event, &registry).as_deref(),
            Some("ak.schema.search_service.v1#/$defs/search_policy")
        );
        registry["schemas"].as_array_mut().unwrap().pop();
        assert_eq!(payload_schema_ref_for_event_entry(&event, &registry), None);
    }

    #[test]
    fn payload_schema_resolution_requires_the_canonical_ref_carrier() {
        let schema_registry = json!({
            "schemas": [{
                "file": "schemas/event-payload.schema.json",
                "schema": SchemaId::EVENT_PAYLOAD_V1
            }]
        });
        assert_eq!(
            payload_schema_ref_for_event_entry(
                &json!({
                    "event_kind": EventKind::MessageCreate.as_str(),
                    "payload_schema_ref": "schemas/event-payload.schema.json#/$defs/message_create_payload"
                }),
                &schema_registry,
            ),
            Some(format!(
                "{}#/$defs/message_create_payload",
                SchemaId::EVENT_PAYLOAD_V1
            ))
        );
        assert_eq!(
            payload_schema_ref_for_event_entry(
                &json!({
                    "event_kind": EventKind::MessageCreate.as_str(),
                    "payload_schema": SchemaId::EVENT_PAYLOAD_V1
                }),
                &schema_registry,
            ),
            None,
            "the removed payload_schema carrier must not regain precedence"
        );
        assert_eq!(
            payload_schema_ref_for_event_entry(
                &json!({"event_kind": EventKind::MessageCreate.as_str()}),
                &schema_registry,
            ),
            None,
            "missing refs must not fall back to a guessed def name"
        );
    }

    fn settings_update() -> Value {
        json!({"expected_commit_id":null,"settings":{"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}}})
    }

    #[test]
    fn strong_catalog_accepts_read_receipt_policy_in_settings() {
        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();
        assert_eq!(
            catalog.rules["ak.realm.settings.update"].payload_schema_id,
            format!(
                "{}#/$defs/realm_settings_update_payload",
                SchemaId::EVENT_PAYLOAD_V1
            )
        );
        let mut payload = settings_update();
        payload["settings"]["read_receipt_policy"] = json!({"disclosure":"required"});
        catalog
            .validate_payload("ak.realm.settings.update", &payload)
            .unwrap();
        payload["settings"]["read_receipt_policy"]["unknown"] = json!(true);
        assert!(
            catalog
                .validate_payload("ak.realm.settings.update", &payload)
                .is_err()
        );
    }

    #[test]
    fn settings_close_join_rule_discoverability_and_revision() {
        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();
        let validate =
            |payload: &Value| catalog.validate_payload("ak.realm.settings.update", payload);
        for join in [
            "public",
            "invite",
            "knock",
            "restricted",
            "knock_restricted",
            "closed",
        ] {
            let mut body = settings_update();
            body["settings"]["join_rule"] = json!(join);
            validate(&body).unwrap();
        }
        for discovery in [
            "public",
            "listed",
            "restricted",
            "unlisted",
            "invite_only",
            "secret",
        ] {
            let mut body = settings_update();
            body["settings"]["discoverability"] = json!({"discoverability":discovery});
            validate(&body).unwrap();
        }
        for (field, value) in [
            ("join_rule", json!("open")),
            ("discoverability", json!(1)),
            ("discoverability", json!("listed")),
            (
                "discoverability",
                json!({"discoverability":"listed","unexpected":true}),
            ),
            ("unknown", json!(true)),
        ] {
            let mut body = settings_update();
            body["settings"][field] = value;
            assert!(validate(&body).is_err(), "{field} accepted: {body}");
        }
        let mut body = settings_update();
        body["settings"]
            .as_object_mut()
            .unwrap()
            .remove("join_rule");
        assert!(validate(&body).is_err());
        let mut body = settings_update();
        body.as_object_mut().unwrap().remove("expected_commit_id");
        assert!(validate(&body).is_err());
    }

    fn registration_anchored_device_authorize_payload() -> Value {
        registration_authorization_example().unwrap()
    }

    #[test]
    fn strong_catalog_accepts_device_authorize_payload() {
        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();
        assert_eq!(
            catalog.rules["ak.device.authorize"].payload_schema_id,
            format!(
                "{schemaid_event_payload_v1}#/$defs/device_authorize_payload",
                schemaid_event_payload_v1 = SchemaId::EVENT_PAYLOAD_V1
            )
        );
        catalog
            .validate_payload(
                "ak.device.authorize",
                &registration_anchored_device_authorize_payload(),
            )
            .unwrap();
    }

    fn realm_organization_active_payload() -> Value {
        json!({
            "statement_handle": "org-stmt-1",
            "organization_id": "ak:did_core:webvh:example.test",
            "relationship": "owner",
            "status": "active",
            "control_scopes": ["official_badge", "realm_admin"],
            "issued_at": "2026-06-25T00:00:00.000Z",
            "authorization": {
                "issuer_id": "ak:did_core:webvh:example.test",
                "issuer_role": "organization",
                "verification_method": "did:webvh:example.test:orgs:org1#k1",
                "signed_at": "2026-06-25T00:00:00.000Z",
                "proof": "c2ln"
            }
        })
    }

    /// SDK-ORG-03: the strong catalog MUST resolve `ak.realm.organization` to
    /// the `realm_organization_payload` def and derive the 8 top-level required fields.
    #[test]
    fn strong_catalog_validates_realm_organization_relationship_statement() {
        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();
        assert_eq!(
            catalog.rules["ak.realm.organization"].payload_schema_id,
            format!(
                "{schemaid_event_payload_v1}#/$defs/realm_organization_payload",
                schemaid_event_payload_v1 = SchemaId::EVENT_PAYLOAD_V1
            )
        );
        let required: BTreeSet<&str> = catalog.rules["ak.realm.organization"]
            .required_fields
            .iter()
            .map(String::as_str)
            .collect();
        for field in [
            "statement_handle",
            "organization_id",
            "relationship",
            "status",
            "control_scopes",
            "issued_at",
            "authorization",
        ] {
            assert!(required.contains(field), "missing required field {field}");
        }

        assert!(!required.contains("realm_id"));
        let mut duplicate_realm = realm_organization_active_payload();
        duplicate_realm["realm_id"] =
            json!("ak:realm:AVFSR4O2uTcP6zGsyewp0OdaGeDZBXQAUZ9VIEKLSXYo");
        assert!(
            catalog
                .validate_payload("ak.realm.organization", &duplicate_realm)
                .is_err()
        );
        // Active positive case.
        catalog
            .validate_payload(
                "ak.realm.organization",
                &realm_organization_active_payload(),
            )
            .unwrap();

        // Revoked positive case (carries revokes_statement_handle).
        let mut revoked = realm_organization_active_payload();
        revoked["status"] = json!("revoked");
        revoked["revokes_statement_handle"] = json!("org-stmt-0");
        catalog
            .validate_payload("ak.realm.organization", &revoked)
            .unwrap();
    }

    /// SDK-ORG-03 negative cases: each MUST be rejected by the strong schema.
    #[test]
    fn strong_catalog_rejects_invalid_realm_organization_statements() {
        let catalog = event_payload_validator_catalog_from_configured_spec_artifacts().unwrap();

        // revoked status without revokes_statement_handle.
        let mut revoked_missing = realm_organization_active_payload();
        revoked_missing["status"] = json!("revoked");
        assert!(
            catalog
                .validate_payload("ak.realm.organization", &revoked_missing)
                .is_err(),
            "revoked without revokes_statement_handle must fail"
        );

        // governance_service issuer without delegation_ref.
        let mut gov_missing = realm_organization_active_payload();
        gov_missing["authorization"]["issuer_role"] = json!("governance_service");
        assert!(
            catalog
                .validate_payload("ak.realm.organization", &gov_missing)
                .is_err(),
            "governance_service without delegation_ref must fail"
        );

        // account_authority issuer without delegation_ref.
        let mut acct_missing = realm_organization_active_payload();
        acct_missing["authorization"]["issuer_role"] = json!("account_authority");
        assert!(
            catalog
                .validate_payload("ak.realm.organization", &acct_missing)
                .is_err(),
            "account_authority without delegation_ref must fail"
        );

        // missing proof.
        let mut no_proof = realm_organization_active_payload();
        no_proof["authorization"]
            .as_object_mut()
            .unwrap()
            .remove("proof");
        assert!(
            catalog
                .validate_payload("ak.realm.organization", &no_proof)
                .is_err(),
            "missing authorization.proof must fail"
        );

        // bad relationship.
        let mut bad_rel = realm_organization_active_payload();
        bad_rel["relationship"] = json!("admin");
        assert!(
            catalog
                .validate_payload("ak.realm.organization", &bad_rel)
                .is_err(),
            "invalid relationship must fail"
        );

        // bad control_scopes item.
        let mut bad_scope = realm_organization_active_payload();
        bad_scope["control_scopes"] = json!(["not_a_scope"]);
        assert!(
            catalog
                .validate_payload("ak.realm.organization", &bad_scope)
                .is_err(),
            "invalid control_scopes item must fail"
        );
    }
}
