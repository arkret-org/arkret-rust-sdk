use arkret_models_discovery::{
    DirectoryRealmSearchResponseBody, DirectorySearchRealmsRequestBody, InteropSurfaceEntry,
    InteropSurfaceKind, ServiceDescribe,
};
use arkret_wire::{Did, ServiceKind, TrustDomainId};
use serde_json::json;

#[test]
fn interop_surface_entry_is_closed_and_supports_delegated_resolver() {
    let surface = InteropSurfaceEntry::delegated_resolver("station_did_resolver")
        .with_notes("delegated DID document surface");
    let encoded = serde_json::to_value(&surface).unwrap();
    assert_eq!(encoded["kind"], "delegated_resolver");
    assert_eq!(surface.kind, InteropSurfaceKind::DelegatedResolver);
    assert!(
        serde_json::from_value::<InteropSurfaceEntry>(json!({
            "name": "private_routes", "kind": "external_interop", "base_path": "/_product"
        }))
        .is_err()
    );
}

#[test]
fn service_describe_requires_v1_and_closed_interop_surfaces() {
    let mut description = ServiceDescribe::development(
        Did::new("did:webvh:z6mkfixture:service.example").unwrap(),
        TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
        ServiceKind::Station,
        Vec::new(),
        vec![arkret_models_discovery::TransportBinding::HttpJson {
            base_url: "https://service.example".to_owned(),
            extension_profile_required: (),
        }],
    );
    description.interop_surfaces = vec![
        InteropSurfaceEntry::delegated_resolver("station_did_resolver"),
        InteropSurfaceEntry::mimi_passthrough("mimi_bridge"),
    ];
    let mut wire = serde_json::to_value(&description).unwrap();
    assert_eq!(wire["protocol_version"], "1.0");
    assert_eq!(
        wire["interop_surfaces"],
        json!([
            {"name": "station_did_resolver", "kind": "delegated_resolver"},
            {"name": "mimi_bridge", "kind": "mimi_passthrough"}
        ])
    );
    let decoded: ServiceDescribe = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(decoded.interop_surfaces, description.interop_surfaces);
    wire["protocol_version"] = json!("unsupported");
    assert!(serde_json::from_value::<ServiceDescribe>(wire.clone()).is_err());
    wire["protocol_version"] = json!("1.0");
    wire.as_object_mut().unwrap().remove("interop_surfaces");
    assert!(serde_json::from_value::<ServiceDescribe>(wire).is_err());
}

#[test]
fn public_realm_search_models_are_closed() {
    let request: DirectorySearchRealmsRequestBody =
        serde_json::from_value(json!({"query": "engineering", "limit": 20})).unwrap();
    request.validate().unwrap();
    assert!(
        serde_json::from_value::<DirectorySearchRealmsRequestBody>(json!({
            "query": "engineering", "source_realm_id": "ak:realm:legacy"
        }))
        .is_err()
    );
    let outcome: DirectoryRealmSearchResponseBody =
        serde_json::from_value(json!({"realms": [], "has_more": false})).unwrap();
    outcome.validate().unwrap();
}

#[test]
fn public_realm_entry_rejects_old_member_metadata() {
    let entry = json!({
        "realm_id": "ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir",
        "public_metadata": {"display_name": "Engineering"},
        "indexed_at": "2026-09-20T00:00:00Z",
        "expires_at": "2026-09-21T00:00:00Z",
        "member_count": 42
    });
    assert!(
        serde_json::from_value::<arkret_models_discovery::PublicRealmDirectoryEntry>(entry)
            .is_err()
    );
}
