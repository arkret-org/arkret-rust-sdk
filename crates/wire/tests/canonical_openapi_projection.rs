use std::collections::BTreeSet;

use arkret_wire::{
    CANONICAL_OPERATIONS, CANONICAL_SCHEMAS, CanonicalOpenApiProjectionError, MountedHttpRoute,
    OpenApiProjectionOptions, ServiceOperationId, canonical_operation, project_canonical_openapi,
    resolve_canonical_http_operation, validate_closed_openapi_refs,
};

const COAUTH_MOUNTED_ROUTES: &[(&str, &str)] = &[
    ("POST", "/_arkret/root/identity/resolve"),
    ("GET", "/_arkret/root/identity/document"),
    ("POST", "/_arkret/gate/account/authentication-handoffs"),
    ("POST", "/_arkret/open/device-pairing/requests"),
    ("POST", "/_arkret/gate/account/device-pairing/finalizations"),
    ("POST", "/_arkret/gate/account/device-pair"),
    ("POST", "/_arkret/gate/account/device-pairing/code-claims"),
    ("GET", "/_arkret/gate/account/onboarding"),
    ("POST", "/_arkret/gate/account/did-binding-challenges"),
    ("POST", "/_arkret/gate/account/identity-binding-challenges"),
    ("POST", "/_arkret/gate/account/identity-abandonments"),
    ("POST", "/_arkret/gate/account/register"),
    ("POST", "/_arkret/gate/account/logout"),
    ("POST", "/_arkret/gate/account/session-grants/refresh"),
    ("POST", "/_arkret/gate/account/recovery-policy-approvals"),
    ("POST", "/_arkret/gate/account/session-grants/revoke"),
    ("POST", "/_arkret/gate/account/session-grants"),
    (
        "POST",
        "/_arkret/gate/account/recovery-session-grants/issue",
    ),
    ("POST", "/_arkret/gate/account/erasure-requests"),
    ("POST", "/_arkret/peer/account-status/resolve"),
];

#[test]
fn canonical_openapi_table_covers_every_registered_operation_and_full_projection() {
    assert_eq!(CANONICAL_OPERATIONS.len(), ServiceOperationId::ALL.len());
    assert_eq!(ServiceOperationId::ALL.len(), 193);

    let mut routes = Vec::with_capacity(ServiceOperationId::ALL.len());
    for operation_id in ServiceOperationId::ALL.iter().copied() {
        let descriptor = operation_id.descriptor();
        let resolved =
            resolve_canonical_http_operation(descriptor.http_method, descriptor.http_path)
                .expect("every registered operation should resolve from its canonical binding");
        assert_eq!(resolved, operation_id);

        let entry = canonical_operation(operation_id);
        assert_eq!(entry.operation_id, operation_id);
        assert_eq!(entry.method, descriptor.http_method);
        assert_eq!(entry.path, descriptor.http_path);

        let op_json: serde_json::Value = serde_json::from_str(entry.operation_json)
            .expect("canonical operation JSON should parse");
        assert_eq!(op_json["operationId"], operation_id.as_str());

        routes.push(MountedHttpRoute::new(
            descriptor.http_method,
            descriptor.http_path,
        ));
    }

    let doc = project_canonical_openapi(&routes, &OpenApiProjectionOptions::default())
        .expect("full 193-operation projection should succeed");
    validate_closed_openapi_refs(&doc).expect("full document should have closed refs");
    let schemas = doc["components"]["schemas"].as_object().unwrap();
    assert!(!schemas.is_empty());
    assert!(schemas.len() <= CANONICAL_SCHEMAS.len());
}

#[test]
fn projects_coauth_subset_with_minimal_closed_components() {
    let routes: Vec<MountedHttpRoute> = COAUTH_MOUNTED_ROUTES
        .iter()
        .map(|(method, path)| MountedHttpRoute::new(*method, *path))
        .collect();
    let options = OpenApiProjectionOptions {
        title: Some("Arkret Protocol API".to_owned()),
        version: Some("0.3.0".to_owned()),
        ..Default::default()
    };

    let doc = project_canonical_openapi(&routes, &options)
        .expect("coauth 20-route subset should project cleanly");
    validate_closed_openapi_refs(&doc).expect("projected subset should have closed refs");

    assert_eq!(doc["info"]["title"], "Arkret Protocol API");
    assert_eq!(doc["info"]["version"], "0.3.0");
    assert!(doc.get("security").is_none());

    let paths = doc["paths"].as_object().unwrap();
    assert_eq!(paths.len(), 20);
    for (method, path) in COAUTH_MOUNTED_ROUTES {
        let op = &paths[*path][method.to_ascii_lowercase()];
        let expected_id = resolve_canonical_http_operation(method, path).unwrap();
        assert_eq!(op["operationId"], expected_id.as_str());
    }

    // Path-item metadata (e.g. servers on authentication-handoffs) is preserved.
    assert!(
        paths["/_arkret/gate/account/authentication-handoffs"]["servers"]
            .as_array()
            .is_some_and(|servers| !servers.is_empty())
    );

    let projected_schemas = doc["components"]["schemas"].as_object().unwrap();
    assert!(!projected_schemas.is_empty());
    assert!(projected_schemas.len() < CANONICAL_SCHEMAS.len());

    let projected_schemes: BTreeSet<&str> = doc["components"]["securitySchemes"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let expected_schemes: BTreeSet<&str> = [
        "AccountHandoffAuth",
        "BearerAuth",
        "ContentDigest",
        "DestinationServiceId",
        "DestinationTrustDomain",
        "DpopProof",
        "HttpMessageSignature",
        "SessionGrantAuth",
        "SourceServiceId",
        "SourceTrustDomain",
    ]
    .into_iter()
    .collect();
    assert_eq!(projected_schemes, expected_schemes);
}

#[test]
fn rejects_empty_duplicate_unknown_and_mismatched_template_routes() {
    let empty_err = project_canonical_openapi(&[], &OpenApiProjectionOptions::default())
        .expect_err("empty route list must be rejected");
    assert!(matches!(
        empty_err,
        CanonicalOpenApiProjectionError::EmptyRoutes
    ));

    let dup_err = project_canonical_openapi(
        &[
            MountedHttpRoute::new("POST", "/_arkret/gate/account/register"),
            MountedHttpRoute::new("POST", "/_arkret/gate/account/register"),
        ],
        &OpenApiProjectionOptions::default(),
    )
    .expect_err("duplicate route must be rejected");
    assert!(matches!(
        dup_err,
        CanonicalOpenApiProjectionError::DuplicateRoute { .. }
    ));

    let unknown_err = resolve_canonical_http_operation("GET", "/_arkret/gate/account/register")
        .expect_err("wrong method must be rejected");
    assert!(matches!(
        unknown_err,
        CanonicalOpenApiProjectionError::UnknownRoute { .. }
    ));

    let unknown_path_err = resolve_canonical_http_operation("POST", "/_coauth/internal/login")
        .expect_err("private path must be rejected");
    assert!(matches!(
        unknown_path_err,
        CanonicalOpenApiProjectionError::UnknownRoute { .. }
    ));

    let renamed_placeholder =
        resolve_canonical_http_operation("GET", "/_arkret/self/committed-events/{wrong_id}")
            .expect_err("renamed path placeholder must be rejected");
    assert!(matches!(
        renamed_placeholder,
        CanonicalOpenApiProjectionError::RouteTemplateMismatch { .. }
    ));

    let concrete_segment =
        resolve_canonical_http_operation("GET", "/_arkret/self/committed-events/evt-123")
            .expect_err("concrete segment instead of canonical template must be rejected");
    assert!(matches!(
        concrete_segment,
        CanonicalOpenApiProjectionError::RouteTemplateMismatch { .. }
    ));
}

#[test]
fn validator_rejects_unclosed_dangling_and_missing_security_refs() {
    let routes = vec![MountedHttpRoute::new(
        "POST",
        "/_arkret/gate/account/register",
    )];
    let base = project_canonical_openapi(&routes, &OpenApiProjectionOptions::default()).unwrap();

    let mut dangling = base.clone();
    dangling["components"]["schemas"]
        .as_object_mut()
        .unwrap()
        .clear();
    assert!(matches!(
        validate_closed_openapi_refs(&dangling),
        Err(CanonicalOpenApiProjectionError::UnknownComponentRef { .. })
    ));

    let mut external = base.clone();
    external["paths"]["/_arkret/gate/account/register"]["post"]["responses"]["200"]["content"]["application/json"]
        ["schema"]["$ref"] = serde_json::json!("../schemas/account-operations.schema.json");
    assert!(matches!(
        validate_closed_openapi_refs(&external),
        Err(CanonicalOpenApiProjectionError::UnclosedRef { .. })
    ));

    let mut missing_scheme = base.clone();
    missing_scheme["components"]["securitySchemes"]
        .as_object_mut()
        .unwrap()
        .remove("DpopProof");
    assert!(matches!(
        validate_closed_openapi_refs(&missing_scheme),
        Err(CanonicalOpenApiProjectionError::UnknownSecurityScheme { .. })
    ));

    let mut empty_paths = base;
    empty_paths["paths"].as_object_mut().unwrap().clear();
    assert!(matches!(
        validate_closed_openapi_refs(&empty_paths),
        Err(CanonicalOpenApiProjectionError::InvalidDocument { .. })
    ));
}
