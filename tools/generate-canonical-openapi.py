#!/usr/bin/env python3
"""Generate closed canonical OpenAPI artifacts for arkret-wire projection."""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

import yaml

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from canonical_openapi import CanonicalClosure, children, raw_rust_string

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
ALLOWED_PATH_ITEM_KEYS = set(HTTP_METHODS) | {"parameters", "servers", "summary", "description"}
COMPONENT_TABLES = (
    ("CANONICAL_SECURITY_SCHEMES", "securitySchemes"),
    ("CANONICAL_HEADERS", "headers"),
    ("CANONICAL_RESPONSES", "responses"),
    ("CANONICAL_SCHEMAS", "schemas"),
)


def rust_string(value: str) -> str:
    escaped = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    return '"' + "".join(
        escaped[ch] if ch in escaped else f"\\u{{{ord(ch):x}}}" if ord(ch) < 32 or ord(ch) == 127 else ch
        for ch in value
    ) + '"'


def compact_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def operation_variant(operation_id: str) -> str:
    value = operation_id.removeprefix("ak.")
    parts = []
    current = []
    for ch in value:
        if ch.isascii() and ch.isalnum():
            current.append(ch)
        elif current:
            parts.append("".join(current))
            current = []
    if current:
        parts.append("".join(current))
    result = "".join(part[0].upper() + part[1:] for part in parts if part)
    if not result or result[0].isdigit():
        result = "Value" + result
    return result


def walk_schema(node: object, transform) -> None:
    if isinstance(node, bool):
        return
    if not isinstance(node, dict):
        raise ValueError(f"schema position is neither object nor boolean: {node!r}")
    if "$ref" in node:
        ref = node["$ref"]
        if not isinstance(ref, str):
            raise ValueError(f"non-string schema $ref: {ref!r}")
        node["$ref"] = transform(ref)
    for _, child in children(node):
        walk_schema(child, transform)


def walk_media_type(media_type: object, transform) -> None:
    if not isinstance(media_type, dict):
        raise ValueError(f"invalid OpenAPI media type: {media_type!r}")
    if "schema" in media_type:
        walk_schema(media_type["schema"], transform)


def walk_parameter(parameter: object, transform) -> None:
    if not isinstance(parameter, dict):
        raise ValueError(f"invalid OpenAPI parameter: {parameter!r}")
    if "$ref" in parameter:
        parameter["$ref"] = transform(parameter["$ref"])
    if "schema" in parameter:
        walk_schema(parameter["schema"], transform)
    content = parameter.get("content")
    if isinstance(content, dict):
        for media_type in content.values():
            walk_media_type(media_type, transform)


def walk_header(header: object, transform) -> None:
    if not isinstance(header, dict):
        raise ValueError(f"invalid OpenAPI header: {header!r}")
    if "$ref" in header:
        header["$ref"] = transform(header["$ref"])
    if "schema" in header:
        walk_schema(header["schema"], transform)
    content = header.get("content")
    if isinstance(content, dict):
        for media_type in content.values():
            walk_media_type(media_type, transform)


def walk_request_body(request_body: object, transform) -> None:
    if not isinstance(request_body, dict):
        raise ValueError(f"invalid OpenAPI requestBody: {request_body!r}")
    if "$ref" in request_body:
        request_body["$ref"] = transform(request_body["$ref"])
    content = request_body.get("content")
    if isinstance(content, dict):
        for media_type in content.values():
            walk_media_type(media_type, transform)


def walk_response(response: object, transform) -> None:
    if not isinstance(response, dict):
        raise ValueError(f"invalid OpenAPI response: {response!r}")
    if "$ref" in response:
        response["$ref"] = transform(response["$ref"])
    headers = response.get("headers")
    if isinstance(headers, dict):
        for header in headers.values():
            walk_header(header, transform)
    content = response.get("content")
    if isinstance(content, dict):
        for media_type in content.values():
            walk_media_type(media_type, transform)


def walk_operation(operation: object, transform) -> None:
    if not isinstance(operation, dict):
        raise ValueError(f"invalid OpenAPI operation: {operation!r}")
    for parameter in operation.get("parameters", ()):
        walk_parameter(parameter, transform)
    if "requestBody" in operation:
        walk_request_body(operation["requestBody"], transform)
    responses = operation.get("responses")
    if isinstance(responses, dict):
        for response in responses.values():
            walk_response(response, transform)


def walk_path_item(path_item: object, transform) -> None:
    if not isinstance(path_item, dict):
        raise ValueError(f"invalid OpenAPI path item: {path_item!r}")
    for parameter in path_item.get("parameters", ()):
        walk_parameter(parameter, transform)
    for method in HTTP_METHODS:
        if method in path_item:
            walk_operation(path_item[method], transform)


def walk_components(components: object, transform) -> None:
    if not isinstance(components, dict):
        raise ValueError(f"invalid OpenAPI components: {components!r}")
    unsupported = components.keys() - {section for _, section in COMPONENT_TABLES}
    if unsupported:
        raise ValueError(f"unsupported projected OpenAPI components sections: {sorted(unsupported)}")
    for scheme in components.get("securitySchemes", {}).values():
        if "$ref" in scheme:
            raise ValueError(f"unsupported OpenAPI security scheme reference: {scheme['$ref']!r}")
    for schema in components.get("schemas", {}).values():
        walk_schema(schema, transform)
    for response in components.get("responses", {}).values():
        walk_response(response, transform)
    for header in components.get("headers", {}).values():
        walk_header(header, transform)


def validate_registry_vs_openapi(registry: dict, document: dict) -> dict[tuple[str, str], str]:
    operations = registry.get("operation_registry", {}).get("operations")
    if not isinstance(operations, list) or not operations:
        raise ValueError("contract-registry.json has no operation_registry.operations")

    registry_ops: dict[tuple[str, str], str] = {}
    registry_by_id: dict[str, tuple[str, str]] = {}
    for row in operations:
        operation_id = row.get("operation_id")
        http_binding = row.get("http")
        if not isinstance(operation_id, str) or not isinstance(http_binding, str) or " " not in http_binding:
            raise ValueError(f"invalid registry operation row: {row!r}")
        method, path = http_binding.split(" ", 1)
        if not method.isupper() or method.lower() not in HTTP_METHODS:
            raise ValueError(f"invalid HTTP method in contract registry for {operation_id}: {method!r}")
        if not path.startswith("/"):
            raise ValueError(f"invalid HTTP path in contract registry for {operation_id}: {path!r}")
        key = (method, path)
        if key in registry_ops:
            raise ValueError(f"duplicate HTTP binding in contract registry: {method} {path}")
        if operation_id in registry_by_id:
            raise ValueError(f"duplicate operation_id in contract registry: {operation_id}")
        registry_ops[key] = operation_id
        registry_by_id[operation_id] = key

    paths = document.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise ValueError("arkret-service-api.openapi.yaml has no paths")

    openapi_ops: dict[tuple[str, str], str] = {}
    openapi_by_id: dict[str, tuple[str, str]] = {}
    for path, path_item in paths.items():
        if not isinstance(path, str) or not isinstance(path_item, dict):
            raise ValueError(f"invalid OpenAPI path entry: {path!r}")
        unknown_keys = set(path_item) - ALLOWED_PATH_ITEM_KEYS
        if unknown_keys:
            raise ValueError(f"unsupported OpenAPI path item keys on {path}: {sorted(unknown_keys)}")
        for method_lower, operation in path_item.items():
            if method_lower not in HTTP_METHODS:
                continue
            if not isinstance(operation, dict):
                raise ValueError(f"invalid OpenAPI operation on {method_lower.upper()} {path}")
            operation_id = operation.get("operationId")
            if not isinstance(operation_id, str) or not operation_id:
                raise ValueError(f"missing operationId on {method_lower.upper()} {path}")
            if not isinstance(operation.get("security"), list):
                raise ValueError(f"missing explicit security list on {operation_id} ({method_lower.upper()} {path})")
            key = (method_lower.upper(), path)
            if key in openapi_ops:
                raise ValueError(f"duplicate OpenAPI operation key: {key}")
            if operation_id in openapi_by_id:
                raise ValueError(f"duplicate OpenAPI operationId: {operation_id}")
            openapi_ops[key] = operation_id
            openapi_by_id[operation_id] = key

    if registry_ops != openapi_ops:
        only_registry = sorted(set(registry_ops) - set(openapi_ops))
        only_openapi = sorted(set(openapi_ops) - set(registry_ops))
        mismatched = sorted(
            (key, registry_ops[key], openapi_ops[key])
            for key in set(registry_ops) & set(openapi_ops)
            if registry_ops[key] != openapi_ops[key]
        )
        raise ValueError(
            "contract-registry.json and arkret-service-api.openapi.yaml#paths differ: "
            f"only_registry={only_registry!r}, only_openapi={only_openapi!r}, mismatched={mismatched!r}"
        )

    return openapi_ops


def validate_closed_document(paths: dict, components: dict) -> None:
    security_schemes = components.get("securitySchemes", {})

    def check_ref(ref: str) -> str:
        if not isinstance(ref, str) or not ref.startswith("#/components/"):
            raise ValueError(f"unclosed or non-component OpenAPI $ref: {ref!r}")
        parts = ref.removeprefix("#/components/").split("/")
        if len(parts) != 2:
            raise ValueError(f"unsupported component $ref pointer: {ref!r}")
        section, name = parts
        if section == "securitySchemes":
            raise ValueError(f"unsupported OpenAPI security scheme $ref: {ref!r}")
        target_map = components.get(section)
        if not isinstance(target_map, dict) or name not in target_map:
            raise ValueError(f"dangling OpenAPI $ref: {ref!r}")
        return ref

    for path_item in paths.values():
        walk_path_item(path_item, check_ref)
        for method in HTTP_METHODS:
            op = path_item.get(method)
            if isinstance(op, dict):
                for requirement in op.get("security", []):
                    if not isinstance(requirement, dict):
                        raise ValueError(f"invalid security requirement: {requirement!r}")
                    for scheme_name in requirement:
                        if scheme_name not in security_schemes:
                            raise ValueError(f"unknown OpenAPI security scheme: {scheme_name!r}")

    walk_components(components, check_ref)


def generate(artifacts: Path) -> str:
    artifacts = artifacts.resolve(strict=True)
    registry = json.loads((artifacts / "registry/contract-registry.json").read_bytes())
    document = copy.deepcopy(
        yaml.safe_load((artifacts / "openapi/arkret-service-api.openapi.yaml").read_bytes())
    )

    openapi_ops = validate_registry_vs_openapi(registry, document)
    paths = document["paths"]
    components = document.get("components")
    if not isinstance(components, dict):
        raise ValueError("arkret-service-api.openapi.yaml has no components object")

    external_refs: set[str] = set()

    def collect_ref(ref: str) -> str:
        if ref.startswith("#"):
            if not ref.startswith("#/components/"):
                raise ValueError(f"unsupported local OpenAPI $ref: {ref!r}")
            return ref
        if not ref.startswith("../schemas/"):
            raise ValueError(f"unsupported external OpenAPI $ref: {ref!r}")
        external_refs.add(ref)
        return ref

    for path_item in paths.values():
        walk_path_item(path_item, collect_ref)
    walk_components(components, collect_ref)

    roots = {ref: ref.removeprefix("../schemas/") for ref in sorted(external_refs)}
    closure = CanonicalClosure(artifacts / "schemas")
    closure_data = closure.build(roots)
    root_names = closure_data["roots"]

    def rewrite_ref(ref: str) -> str:
        if ref.startswith("../schemas/"):
            return "#/components/schemas/" + root_names[ref]
        return ref

    for path_item in paths.values():
        walk_path_item(path_item, rewrite_ref)
    walk_components(components, rewrite_ref)

    schemas = components.setdefault("schemas", {})
    overlap = set(schemas) & set(closure_data["components"])
    if overlap:
        raise ValueError(f"canonical closure schema names collide with OpenAPI schemas: {sorted(overlap)}")
    schemas.update(closure_data["components"])

    validate_closed_document(paths, components)

    openapi_version = document.get("openapi")
    info = document.get("info", {})
    servers = document.get("servers", [])
    if not isinstance(openapi_version, str) or not isinstance(info, dict) or not isinstance(servers, list):
        raise ValueError("arkret-service-api.openapi.yaml is missing required top-level metadata")

    path_item_metadata = []
    for path in sorted(paths):
        metadata = {
            key: value
            for key, value in paths[path].items()
            if key not in HTTP_METHODS
        }
        if metadata:
            path_item_metadata.append((path, compact_json(metadata)))

    operation_entries = []
    for (method, path), operation_id in openapi_ops.items():
        variant = operation_variant(operation_id)
        op_json = compact_json(paths[path][method.lower()])
        operation_entries.append((variant, operation_id, method, path, op_json))
    operation_entries.sort(key=lambda item: item[0])

    lines = [
        "// @generated; do not edit by hand.",
        "// Generator: tools/generate-canonical-openapi.py",
        "// Input: openapi/arkret-service-api.openapi.yaml",
        "// Input: registry/contract-registry.json",
    ]
    lines.extend(f"// Input: schemas/{file}" for file in sorted(closure.inputs))
    lines.extend([
        "",
        f"pub const CANONICAL_OPENAPI_VERSION: &str = {rust_string(openapi_version)};",
        f"pub const CANONICAL_OPENAPI_INFO_TITLE: &str = {rust_string(str(info['title']))};",
        f"pub const CANONICAL_OPENAPI_INFO_SUMMARY: &str = {rust_string(str(info.get('summary', '')))};",
        f"pub const CANONICAL_OPENAPI_INFO_DESCRIPTION: &str = {raw_rust_string(str(info.get('description', '')))};",
        f"pub const CANONICAL_OPENAPI_INFO_VERSION: &str = {rust_string(str(info['version']))};",
        f"pub const CANONICAL_OPENAPI_SERVERS_JSON: &str = {raw_rust_string(compact_json(servers))};",
        "",
    ])

    for const_name, section_name in COMPONENT_TABLES:
        section_map = components.get(section_name, {})
        lines.append(f"pub const {const_name}: &[(&str, &str)] = &[")
        for key in sorted(section_map):
            lines.append(f"    ({rust_string(key)}, {raw_rust_string(compact_json(section_map[key]))}),")
        lines.extend(["];", ""])

    lines.extend([
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct CanonicalPathItemMetadata {",
        "    pub path: &'static str,",
        "    pub metadata_json: &'static str,",
        "}",
        "",
        "pub const CANONICAL_PATH_ITEM_METADATA: &[CanonicalPathItemMetadata] = &[",
    ])
    for path, metadata_json in path_item_metadata:
        lines.append(
            f"    CanonicalPathItemMetadata {{ path: {rust_string(path)}, metadata_json: {raw_rust_string(metadata_json)} }},"
        )
    lines.extend([
        "];",
        "",
        "pub fn canonical_path_item_metadata(path: &str) -> Option<&'static str> {",
        "    CANONICAL_PATH_ITEM_METADATA",
        "        .binary_search_by_key(&path, |entry| entry.path)",
        "        .ok()",
        "        .map(|index| CANONICAL_PATH_ITEM_METADATA[index].metadata_json)",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct CanonicalOperationEntry {",
        "    pub operation_id: crate::ServiceOperationId,",
        "    pub method: &'static str,",
        "    pub path: &'static str,",
        "    pub operation_json: &'static str,",
        "}",
        "",
        "pub const CANONICAL_OPERATIONS: &[CanonicalOperationEntry] = &[",
    ])
    for variant, _, method, path, op_json in operation_entries:
        lines.extend([
            "    CanonicalOperationEntry {",
            f"        operation_id: crate::ServiceOperationId::{variant},",
            f"        method: {rust_string(method)},",
            f"        path: {rust_string(path)},",
            f"        operation_json: {raw_rust_string(op_json)},",
            "    },",
        ])
    lines.extend([
        "];",
        "",
        "pub fn canonical_operation(id: crate::ServiceOperationId) -> &'static CanonicalOperationEntry {",
        "    match id {",
    ])
    for index, (variant, _, _, _, _) in enumerate(operation_entries):
        lines.append(
            f"        crate::ServiceOperationId::{variant} => &CANONICAL_OPERATIONS[{index}],"
        )
    lines.extend([
        "    }",
        "}",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_root / "crates/wire/src/generated/canonical_openapi.rs"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(generate(args.artifacts_dir), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
