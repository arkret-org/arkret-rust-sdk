use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use thiserror::Error;

use crate::ServiceOperationId;
use crate::generated::canonical_openapi::{
    CANONICAL_HEADERS, CANONICAL_OPENAPI_INFO_DESCRIPTION, CANONICAL_OPENAPI_INFO_SUMMARY,
    CANONICAL_OPENAPI_INFO_TITLE, CANONICAL_OPENAPI_INFO_VERSION, CANONICAL_OPENAPI_SERVERS_JSON,
    CANONICAL_OPENAPI_VERSION, CANONICAL_RESPONSES, CANONICAL_SCHEMAS, CANONICAL_SECURITY_SCHEMES,
    canonical_operation, canonical_path_item_metadata,
};

const HTTP_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

const SCHEMA_MAP_KEYWORDS: [&str; 5] = [
    "$defs",
    "definitions",
    "properties",
    "patternProperties",
    "dependentSchemas",
];

const SCHEMA_SINGLE_KEYWORDS: [&str; 12] = [
    "additionalProperties",
    "unevaluatedProperties",
    "propertyNames",
    "items",
    "contains",
    "not",
    "if",
    "then",
    "else",
    "unevaluatedItems",
    "contentSchema",
    "additionalItems",
];

const SCHEMA_ARRAY_KEYWORDS: [&str; 4] = ["allOf", "anyOf", "oneOf", "prefixItems"];

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OpenApiProjectionOptions {
    pub title: Option<String>,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub version: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct MountedHttpRoute {
    pub method: String,
    pub path: String,
}

impl MountedHttpRoute {
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
        }
    }
}

#[derive(Debug, Error)]
pub enum CanonicalOpenApiProjectionError {
    #[error("cannot project canonical OpenAPI document from an empty route set")]
    EmptyRoutes,
    #[error("duplicate mounted HTTP route: {method} {path}")]
    DuplicateRoute { method: String, path: String },
    #[error("duplicate canonical HTTP operation mounted across routes: {operation_id}")]
    DuplicateOperation { operation_id: ServiceOperationId },
    #[error("mounted route does not match any canonical Arkret HTTP operation: {method} {path}")]
    UnknownRoute { method: String, path: String },
    #[error(
        "mounted route {method} {path} matched {operation_id} but differs from canonical binding {canonical_method} {canonical_path}"
    )]
    RouteTemplateMismatch {
        method: String,
        path: String,
        operation_id: ServiceOperationId,
        canonical_method: &'static str,
        canonical_path: &'static str,
    },
    #[error("unclosed or non-component OpenAPI $ref: {reference}")]
    UnclosedRef { reference: String },
    #[error("unknown OpenAPI component $ref target: {reference}")]
    UnknownComponentRef { reference: String },
    #[error("unknown OpenAPI security scheme: {scheme}")]
    UnknownSecurityScheme { scheme: String },
    #[error("invalid OpenAPI document structure: {reason}")]
    InvalidDocument { reason: String },
    #[error("failed to decode canonical OpenAPI JSON artifact: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn resolve_canonical_http_operation(
    method: &str,
    path: &str,
) -> Result<ServiceOperationId, CanonicalOpenApiProjectionError> {
    let operation_id = ServiceOperationId::from_http_request(method, path).ok_or_else(|| {
        CanonicalOpenApiProjectionError::UnknownRoute {
            method: method.to_owned(),
            path: path.to_owned(),
        }
    })?;
    let descriptor = operation_id.descriptor();
    if descriptor.http_method != method || descriptor.http_path != path {
        return Err(CanonicalOpenApiProjectionError::RouteTemplateMismatch {
            method: method.to_owned(),
            path: path.to_owned(),
            operation_id,
            canonical_method: descriptor.http_method,
            canonical_path: descriptor.http_path,
        });
    }
    Ok(operation_id)
}

pub fn project_canonical_openapi(
    routes: &[MountedHttpRoute],
    options: &OpenApiProjectionOptions,
) -> Result<Value, CanonicalOpenApiProjectionError> {
    if routes.is_empty() {
        return Err(CanonicalOpenApiProjectionError::EmptyRoutes);
    }

    let mut seen_routes = BTreeSet::new();
    let mut seen_operations = BTreeSet::new();
    let mut path_items: BTreeMap<String, Map<String, Value>> = BTreeMap::new();

    for route in routes {
        if !seen_routes.insert((route.method.as_str(), route.path.as_str())) {
            return Err(CanonicalOpenApiProjectionError::DuplicateRoute {
                method: route.method.clone(),
                path: route.path.clone(),
            });
        }
        let operation_id = resolve_canonical_http_operation(&route.method, &route.path)?;
        if !seen_operations.insert(operation_id) {
            return Err(CanonicalOpenApiProjectionError::DuplicateOperation { operation_id });
        }

        let entry = canonical_operation(operation_id);
        if entry.method != route.method || entry.path != route.path {
            return Err(CanonicalOpenApiProjectionError::RouteTemplateMismatch {
                method: route.method.clone(),
                path: route.path.clone(),
                operation_id,
                canonical_method: entry.method,
                canonical_path: entry.path,
            });
        }

        let operation_value: Value = serde_json::from_str(entry.operation_json)?;
        let path_item = path_items.entry(entry.path.to_owned()).or_default();
        if path_item.is_empty()
            && let Some(metadata_json) = canonical_path_item_metadata(entry.path)
        {
            let metadata_value: Value = serde_json::from_str(metadata_json)?;
            let metadata_obj = metadata_value.as_object().ok_or_else(|| {
                CanonicalOpenApiProjectionError::InvalidDocument {
                    reason: format!("path item metadata for {} is not an object", entry.path),
                }
            })?;
            for (key, value) in metadata_obj {
                path_item.insert(key.clone(), value.clone());
            }
        }
        path_item.insert(entry.method.to_ascii_lowercase(), operation_value);
    }

    let mut paths_map = Map::new();
    for (path, item) in path_items {
        paths_map.insert(path, Value::Object(item));
    }

    let mut initial_refs = Vec::new();
    let mut needed_security_schemes = BTreeSet::new();
    for path_item in paths_map.values() {
        scan_path_item(path_item, &mut initial_refs, &mut needed_security_schemes)?;
    }

    let mut pending_schemas = BTreeSet::new();
    let mut pending_responses = BTreeSet::new();
    let mut pending_headers = BTreeSet::new();

    for reference in initial_refs {
        enqueue_component_ref(
            &reference,
            &mut pending_schemas,
            &mut pending_responses,
            &mut pending_headers,
        )?;
    }

    let mut out_schemas = Map::new();
    let mut out_responses = Map::new();
    let mut out_headers = Map::new();

    while !pending_responses.is_empty()
        || !pending_headers.is_empty()
        || !pending_schemas.is_empty()
    {
        while let Some(name) = pending_responses.pop_first() {
            if out_responses.contains_key(&name) {
                continue;
            }
            let raw = lookup_component(CANONICAL_RESPONSES, "responses", &name)?;
            let value: Value = serde_json::from_str(raw)?;
            let mut refs = Vec::new();
            scan_response(&value, &mut refs)?;
            for reference in refs {
                enqueue_component_ref(
                    &reference,
                    &mut pending_schemas,
                    &mut pending_responses,
                    &mut pending_headers,
                )?;
            }
            out_responses.insert(name, value);
        }

        while let Some(name) = pending_headers.pop_first() {
            if out_headers.contains_key(&name) {
                continue;
            }
            let raw = lookup_component(CANONICAL_HEADERS, "headers", &name)?;
            let value: Value = serde_json::from_str(raw)?;
            let mut refs = Vec::new();
            scan_header(&value, &mut refs)?;
            for reference in refs {
                enqueue_component_ref(
                    &reference,
                    &mut pending_schemas,
                    &mut pending_responses,
                    &mut pending_headers,
                )?;
            }
            out_headers.insert(name, value);
        }

        while let Some(name) = pending_schemas.pop_first() {
            if out_schemas.contains_key(&name) {
                continue;
            }
            let raw = lookup_component(CANONICAL_SCHEMAS, "schemas", &name)?;
            let value: Value = serde_json::from_str(raw)?;
            let mut refs = Vec::new();
            scan_schema(&value, &mut refs)?;
            for reference in refs {
                enqueue_component_ref(
                    &reference,
                    &mut pending_schemas,
                    &mut pending_responses,
                    &mut pending_headers,
                )?;
            }
            out_schemas.insert(name, value);
        }
    }

    let mut out_security_schemes = Map::new();
    for scheme in needed_security_schemes {
        let raw = CANONICAL_SECURITY_SCHEMES
            .binary_search_by_key(&scheme.as_str(), |(key, _)| *key)
            .ok()
            .map(|index| CANONICAL_SECURITY_SCHEMES[index].1)
            .ok_or(CanonicalOpenApiProjectionError::UnknownSecurityScheme {
                scheme: scheme.clone(),
            })?;
        out_security_schemes.insert(scheme, serde_json::from_str(raw)?);
    }

    let mut components = Map::new();
    if !out_security_schemes.is_empty() {
        components.insert(
            "securitySchemes".to_owned(),
            Value::Object(out_security_schemes),
        );
    }
    if !out_headers.is_empty() {
        components.insert("headers".to_owned(), Value::Object(out_headers));
    }
    if !out_responses.is_empty() {
        components.insert("responses".to_owned(), Value::Object(out_responses));
    }
    if !out_schemas.is_empty() {
        components.insert("schemas".to_owned(), Value::Object(out_schemas));
    }

    let mut info = Map::new();
    info.insert(
        "title".to_owned(),
        Value::String(
            options
                .title
                .as_deref()
                .unwrap_or(CANONICAL_OPENAPI_INFO_TITLE)
                .to_owned(),
        ),
    );
    let summary = options
        .summary
        .as_deref()
        .unwrap_or(CANONICAL_OPENAPI_INFO_SUMMARY);
    if !summary.is_empty() {
        info.insert("summary".to_owned(), Value::String(summary.to_owned()));
    }
    let description = options
        .description
        .as_deref()
        .unwrap_or(CANONICAL_OPENAPI_INFO_DESCRIPTION);
    if !description.is_empty() {
        info.insert(
            "description".to_owned(),
            Value::String(description.to_owned()),
        );
    }
    info.insert(
        "version".to_owned(),
        Value::String(
            options
                .version
                .as_deref()
                .unwrap_or(CANONICAL_OPENAPI_INFO_VERSION)
                .to_owned(),
        ),
    );

    let servers: Value = serde_json::from_str(CANONICAL_OPENAPI_SERVERS_JSON)?;

    let mut doc = Map::new();
    doc.insert(
        "openapi".to_owned(),
        Value::String(CANONICAL_OPENAPI_VERSION.to_owned()),
    );
    doc.insert("info".to_owned(), Value::Object(info));
    doc.insert("servers".to_owned(), servers);
    doc.insert("paths".to_owned(), Value::Object(paths_map));
    doc.insert("components".to_owned(), Value::Object(components));

    let document = Value::Object(doc);
    validate_closed_openapi_refs(&document)?;
    Ok(document)
}

pub fn validate_closed_openapi_refs(doc: &Value) -> Result<(), CanonicalOpenApiProjectionError> {
    let root = doc
        .as_object()
        .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
            reason: "OpenAPI document root must be an object".to_owned(),
        })?;
    let paths = root
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
            reason: "OpenAPI document must contain a paths object".to_owned(),
        })?;
    if paths.is_empty() {
        return Err(CanonicalOpenApiProjectionError::InvalidDocument {
            reason: "OpenAPI paths object must not be empty".to_owned(),
        });
    }
    let components = root
        .get("components")
        .and_then(Value::as_object)
        .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
            reason: "OpenAPI document must contain a components object".to_owned(),
        })?;

    let mut refs = Vec::new();
    let mut security_schemes = BTreeSet::new();
    if let Some(top_security) = root.get("security") {
        collect_security_requirements(top_security, &mut security_schemes)?;
    }
    for path_item in paths.values() {
        scan_path_item(path_item, &mut refs, &mut security_schemes)?;
    }

    if let Some(schemas) = components.get("schemas") {
        let map = schemas.as_object().ok_or_else(|| {
            CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "components.schemas must be an object".to_owned(),
            }
        })?;
        for schema in map.values() {
            scan_schema(schema, &mut refs)?;
        }
    }
    if let Some(responses) = components.get("responses") {
        let map = responses.as_object().ok_or_else(|| {
            CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "components.responses must be an object".to_owned(),
            }
        })?;
        for response in map.values() {
            scan_response(response, &mut refs)?;
        }
    }
    if let Some(headers) = components.get("headers") {
        let map = headers.as_object().ok_or_else(|| {
            CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "components.headers must be an object".to_owned(),
            }
        })?;
        for header in map.values() {
            scan_header(header, &mut refs)?;
        }
    }
    if let Some(parameters) = components.get("parameters") {
        let map = parameters.as_object().ok_or_else(|| {
            CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "components.parameters must be an object".to_owned(),
            }
        })?;
        for parameter in map.values() {
            scan_parameter(parameter, &mut refs)?;
        }
    }
    if let Some(request_bodies) = components.get("requestBodies") {
        let map = request_bodies.as_object().ok_or_else(|| {
            CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "components.requestBodies must be an object".to_owned(),
            }
        })?;
        for request_body in map.values() {
            scan_request_body(request_body, &mut refs)?;
        }
    }

    for reference in refs {
        let (section, name) = parse_component_ref(&reference)?;
        let exists = components
            .get(section)
            .and_then(Value::as_object)
            .is_some_and(|map| map.contains_key(name));
        if !exists {
            return Err(CanonicalOpenApiProjectionError::UnknownComponentRef { reference });
        }
    }

    let defined_schemes = components.get("securitySchemes").and_then(Value::as_object);
    for scheme in security_schemes {
        let exists = defined_schemes.is_some_and(|map| map.contains_key(&scheme));
        if !exists {
            return Err(CanonicalOpenApiProjectionError::UnknownSecurityScheme { scheme });
        }
    }

    Ok(())
}

fn lookup_component(
    table: &[(&'static str, &'static str)],
    section: &str,
    name: &str,
) -> Result<&'static str, CanonicalOpenApiProjectionError> {
    table
        .binary_search_by_key(&name, |(key, _)| *key)
        .ok()
        .map(|index| table[index].1)
        .ok_or_else(|| CanonicalOpenApiProjectionError::UnknownComponentRef {
            reference: format!("#/components/{section}/{name}"),
        })
}

fn parse_component_ref(reference: &str) -> Result<(&str, &str), CanonicalOpenApiProjectionError> {
    let rest = reference.strip_prefix("#/components/").ok_or_else(|| {
        CanonicalOpenApiProjectionError::UnclosedRef {
            reference: reference.to_owned(),
        }
    })?;
    let mut parts = rest.split('/');
    let section = parts.next();
    let name = parts.next();
    if parts.next().is_some() {
        return Err(CanonicalOpenApiProjectionError::UnclosedRef {
            reference: reference.to_owned(),
        });
    }
    match (section, name) {
        (Some(section), Some(name)) if !section.is_empty() && !name.is_empty() => {
            Ok((section, name))
        }
        _ => Err(CanonicalOpenApiProjectionError::UnclosedRef {
            reference: reference.to_owned(),
        }),
    }
}

fn enqueue_component_ref(
    reference: &str,
    pending_schemas: &mut BTreeSet<String>,
    pending_responses: &mut BTreeSet<String>,
    pending_headers: &mut BTreeSet<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    let (section, name) = parse_component_ref(reference)?;
    match section {
        "schemas" => {
            pending_schemas.insert(name.to_owned());
        }
        "responses" => {
            pending_responses.insert(name.to_owned());
        }
        "headers" => {
            pending_headers.insert(name.to_owned());
        }
        _ => {
            return Err(CanonicalOpenApiProjectionError::UnknownComponentRef {
                reference: reference.to_owned(),
            });
        }
    }
    Ok(())
}

fn collect_security_requirements(
    value: &Value,
    schemes: &mut BTreeSet<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    let list =
        value
            .as_array()
            .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "OpenAPI security field must be an array".to_owned(),
            })?;
    for entry in list {
        let obj =
            entry
                .as_object()
                .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                    reason: "OpenAPI security requirement must be an object".to_owned(),
                })?;
        for scheme in obj.keys() {
            schemes.insert(scheme.clone());
        }
    }
    Ok(())
}

fn scan_path_item(
    path_item: &Value,
    refs: &mut Vec<String>,
    security_schemes: &mut BTreeSet<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    let obj =
        path_item
            .as_object()
            .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "OpenAPI path item must be an object".to_owned(),
            })?;
    if let Some(params) = obj.get("parameters") {
        let list =
            params
                .as_array()
                .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                    reason: "path item parameters must be an array".to_owned(),
                })?;
        for param in list {
            scan_parameter(param, refs)?;
        }
    }
    for method in HTTP_METHODS {
        if let Some(operation) = obj.get(method) {
            scan_operation(operation, refs, security_schemes)?;
        }
    }
    Ok(())
}

fn scan_operation(
    operation: &Value,
    refs: &mut Vec<String>,
    security_schemes: &mut BTreeSet<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    let obj =
        operation
            .as_object()
            .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "OpenAPI operation must be an object".to_owned(),
            })?;
    if let Some(security) = obj.get("security") {
        collect_security_requirements(security, security_schemes)?;
    }
    if let Some(params) = obj.get("parameters") {
        let list =
            params
                .as_array()
                .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                    reason: "operation parameters must be an array".to_owned(),
                })?;
        for param in list {
            scan_parameter(param, refs)?;
        }
    }
    if let Some(request_body) = obj.get("requestBody") {
        scan_request_body(request_body, refs)?;
    }
    if let Some(responses) = obj.get("responses") {
        let map = responses.as_object().ok_or_else(|| {
            CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "operation responses must be an object".to_owned(),
            }
        })?;
        for response in map.values() {
            scan_response(response, refs)?;
        }
    }
    Ok(())
}

fn scan_parameter(
    parameter: &Value,
    refs: &mut Vec<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    let obj =
        parameter
            .as_object()
            .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "OpenAPI parameter must be an object".to_owned(),
            })?;
    if let Some(reference) = obj.get("$ref") {
        refs.push(
            reference
                .as_str()
                .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                    reason: "parameter $ref must be a string".to_owned(),
                })?
                .to_owned(),
        );
    }
    if let Some(schema) = obj.get("schema") {
        scan_schema(schema, refs)?;
    }
    if let Some(content) = obj.get("content") {
        scan_content_map(content, refs)?;
    }
    Ok(())
}

fn scan_header(
    header: &Value,
    refs: &mut Vec<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    let obj =
        header
            .as_object()
            .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "OpenAPI header must be an object".to_owned(),
            })?;
    if let Some(reference) = obj.get("$ref") {
        refs.push(
            reference
                .as_str()
                .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                    reason: "header $ref must be a string".to_owned(),
                })?
                .to_owned(),
        );
    }
    if let Some(schema) = obj.get("schema") {
        scan_schema(schema, refs)?;
    }
    if let Some(content) = obj.get("content") {
        scan_content_map(content, refs)?;
    }
    Ok(())
}

fn scan_request_body(
    request_body: &Value,
    refs: &mut Vec<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    let obj = request_body.as_object().ok_or_else(|| {
        CanonicalOpenApiProjectionError::InvalidDocument {
            reason: "OpenAPI requestBody must be an object".to_owned(),
        }
    })?;
    if let Some(reference) = obj.get("$ref") {
        refs.push(
            reference
                .as_str()
                .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                    reason: "requestBody $ref must be a string".to_owned(),
                })?
                .to_owned(),
        );
    }
    if let Some(content) = obj.get("content") {
        scan_content_map(content, refs)?;
    }
    Ok(())
}

fn scan_response(
    response: &Value,
    refs: &mut Vec<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    let obj =
        response
            .as_object()
            .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "OpenAPI response must be an object".to_owned(),
            })?;
    if let Some(reference) = obj.get("$ref") {
        refs.push(
            reference
                .as_str()
                .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                    reason: "response $ref must be a string".to_owned(),
                })?
                .to_owned(),
        );
    }
    if let Some(headers) = obj.get("headers") {
        let map = headers.as_object().ok_or_else(|| {
            CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "response headers must be an object".to_owned(),
            }
        })?;
        for header in map.values() {
            scan_header(header, refs)?;
        }
    }
    if let Some(content) = obj.get("content") {
        scan_content_map(content, refs)?;
    }
    Ok(())
}

fn scan_content_map(
    content: &Value,
    refs: &mut Vec<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    let map =
        content
            .as_object()
            .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "OpenAPI content map must be an object".to_owned(),
            })?;
    for media_type in map.values() {
        let mt = media_type.as_object().ok_or_else(|| {
            CanonicalOpenApiProjectionError::InvalidDocument {
                reason: "OpenAPI media type must be an object".to_owned(),
            }
        })?;
        if let Some(schema) = mt.get("schema") {
            scan_schema(schema, refs)?;
        }
    }
    Ok(())
}

fn scan_schema(
    schema: &Value,
    refs: &mut Vec<String>,
) -> Result<(), CanonicalOpenApiProjectionError> {
    match schema {
        Value::Bool(_) => Ok(()),
        Value::Object(map) => {
            if let Some(reference) = map.get("$ref") {
                refs.push(
                    reference
                        .as_str()
                        .ok_or_else(|| CanonicalOpenApiProjectionError::InvalidDocument {
                            reason: "schema $ref must be a string".to_owned(),
                        })?
                        .to_owned(),
                );
            }
            for key in SCHEMA_MAP_KEYWORDS {
                if let Some(child_map) = map.get(key) {
                    let obj = child_map.as_object().ok_or_else(|| {
                        CanonicalOpenApiProjectionError::InvalidDocument {
                            reason: format!("non-object schema map keyword: {key}"),
                        }
                    })?;
                    for child in obj.values() {
                        scan_schema(child, refs)?;
                    }
                }
            }
            for key in SCHEMA_SINGLE_KEYWORDS {
                if let Some(child) = map.get(key) {
                    scan_schema(child, refs)?;
                }
            }
            for key in SCHEMA_ARRAY_KEYWORDS {
                if let Some(child_array) = map.get(key) {
                    let arr = child_array.as_array().ok_or_else(|| {
                        CanonicalOpenApiProjectionError::InvalidDocument {
                            reason: format!("non-array schema applicator keyword: {key}"),
                        }
                    })?;
                    for child in arr {
                        scan_schema(child, refs)?;
                    }
                }
            }
            Ok(())
        }
        _ => Err(CanonicalOpenApiProjectionError::InvalidDocument {
            reason: "schema node must be an object or boolean".to_owned(),
        }),
    }
}
