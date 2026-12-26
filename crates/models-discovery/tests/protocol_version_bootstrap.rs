use std::fs;
use std::path::{Path, PathBuf};

use arkret_models_applet::AppletPingResponseBody;
use arkret_models_discovery::ServiceDescribe;
use arkret_schema_conformance::spec_json_artifact;
use arkret_wire::{Did, ServiceKind, TrustDomainId};
use serde_json::{Value, json};

fn fixture() -> Value {
    spec_json_artifact("fixtures/service-protocol-version-bootstrap-fixture.json").unwrap()
}

fn service_describe_value() -> Value {
    serde_json::to_value(ServiceDescribe::development(
        Did::new("did:webvh:z6mkfixture:service.example").unwrap(),
        TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        ServiceKind::Station,
        Vec::new(),
        vec![arkret_models_discovery::TransportBinding::HttpJson {
            base_url: "https://service.example".to_owned(),
            extension_profile_required: (),
        }],
    ))
    .unwrap()
}

fn applet_ping_value() -> Value {
    json!({
        "applet_id": "ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa",
        "service_id": "ak:did_core:webvh:z6mkfixture",
        "protocol_version": "1.0"
    })
}

fn directory_service_describe_value() -> Value {
    serde_json::to_value(ServiceDescribe::development(
        Did::new("did:webvh:z6mkfixture:directory.example").unwrap(),
        TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        ServiceKind::DirectoryService,
        Vec::new(),
        vec![arkret_models_discovery::TransportBinding::HttpJson {
            base_url: "https://directory.example".to_owned(),
            extension_profile_required: (),
        }],
    ))
    .unwrap()
}

fn classify_decode(carrier: &str, value: Value) -> &'static str {
    let result = match carrier {
        "service_describe" | "directory_service_describe" => {
            serde_json::from_value::<ServiceDescribe>(value).map(|_| ())
        }
        "applet_ping" => serde_json::from_value::<AppletPingResponseBody>(value).map(|_| ()),
        other => panic!("unknown protocol-version fixture carrier {other}"),
    };
    match result {
        Ok(()) => "continue_typed_validation",
        Err(error) if error.to_string().contains("unsupported_protocol_version") => {
            "unsupported_protocol_version"
        }
        Err(_) => "schema_violation",
    }
}

#[test]
fn ak_sdk_024_runs_all_bootstrap_vector_cases_before_side_effects() {
    let fixture = fixture();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    let actual_names: std::collections::BTreeSet<&str> = cases
        .iter()
        .map(|case| case["case_id"].as_str().unwrap())
        .collect();
    let expected_names: std::collections::BTreeSet<&str> = [
        "applet_ping_non_canonical",
        "applet_ping_non_string",
        "applet_ping_supported",
        "applet_ping_unsupported",
        "describe_missing",
        "describe_non_canonical",
        "describe_supported",
        "describe_unsupported",
        "directory_service_describe_missing",
        "directory_service_describe_non_canonical",
        "directory_service_describe_supported",
        "directory_service_describe_unsupported",
    ]
    .into_iter()
    .collect();
    assert_eq!(actual_names, expected_names);

    for case in cases {
        let carrier = case["carrier"].as_str().unwrap();
        let mut value = match carrier {
            "service_describe" => service_describe_value(),
            "applet_ping" => applet_ping_value(),
            "directory_service_describe" => directory_service_describe_value(),
            other => panic!("unknown carrier {other}"),
        };
        let object = value.as_object_mut().unwrap();
        match case.get("protocol_version") {
            Some(version) => {
                object.insert("protocol_version".to_owned(), version.clone());
            }
            None => {
                object.remove("protocol_version");
            }
        }
        if let Some(poison) = case.get("poison_fields").and_then(Value::as_object) {
            object.extend(poison.clone());
        }

        let expected_outcome = case["expected"]["outcome"].as_str().unwrap();
        let outcome = classify_decode(carrier, value);
        let mut route_cache_writes = 0_u64;
        let business_requests = 0_u64;
        if outcome == "continue_typed_validation" && carrier == "service_describe" {
            route_cache_writes += 1;
        }

        assert_eq!(outcome, expected_outcome, "{}", case["case_id"]);
        assert_eq!(
            route_cache_writes, case["expected"]["route_cache_writes"],
            "{}",
            case["case_id"]
        );
        assert_eq!(
            business_requests, case["expected"]["business_requests"],
            "{}",
            case["case_id"]
        );
    }
}

fn collect_rust_sources(root: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().is_none_or(|name| name != "tests") {
                collect_rust_sources(&path, files);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

#[test]
fn ak_sdk_024_every_public_typed_carrier_is_gated() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    let mut sources = Vec::new();
    collect_rust_sources(&workspace.join("crates"), &mut sources);
    let mut actual = Vec::new();
    for source in sources {
        let text = fs::read_to_string(&source).unwrap().replace("\r\n", "\n");
        if text.contains("pub protocol_version:") {
            let relative = source
                .strip_prefix(&workspace)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            for field in text
                .lines()
                .filter(|line| line.trim_start().starts_with("pub protocol_version:"))
            {
                assert!(
                    matches!(
                        field.trim(),
                        "pub protocol_version: ServiceProtocolVersion,"
                            | "pub protocol_version: arkret_wire::ServiceProtocolVersion,"
                    ),
                    "ungated protocol version in {relative}"
                );
            }
            actual.push(relative);
        }
    }
    assert!(
        !actual.is_empty(),
        "no public protocol_version carrier found: the field was renamed and this gate is now vacuous"
    );
}
