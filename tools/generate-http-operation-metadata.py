#!/usr/bin/env python3
"""Generate native operation metadata from the published Arkret HTTP binding."""

import argparse
import hashlib
import json
import re
from pathlib import Path

import yaml

GENERATOR_NAME = "tools/generate-http-operation-metadata.py"
REGISTRY_INPUT = "registry/contract-registry.json"
OPENAPI_INPUT = "openapi/arkret-service-api.openapi.yaml"
LOCAL_RESPONSE_REF_PREFIX = "#/components/responses/"
LOCAL_HEADER_REF_PREFIX = "#/components/headers/"


def rust_string(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(f"expected ASCII protocol metadata, got {value!r}")
    return json.dumps(value)


def service_operation_variant(operation_id):
    """Convert an operation_id to its ServiceOperationId enum variant name.

    Matches tools/spec-codegen/src/render.rs::variant(value, &["ak."]).
    """
    if not isinstance(operation_id, str) or not operation_id.isascii():
        raise ValueError(f"expected ASCII operation_id, got {operation_id!r}")
    value = operation_id.removeprefix("ak.")
    parts = re.split(r"[^A-Za-z0-9]+", value)
    result = "".join(part[0].upper() + part[1:] for part in parts if part)
    if not result or result[0].isdigit():
        result = "Value" + result
    return result


def parse_explicit_status(operation_id, raw_status):
    if isinstance(raw_status, bool):
        raise ValueError(
            f"{operation_id}: invalid status {raw_status!r} at responses.{raw_status} "
            f"(expected 3-digit HTTP status code 100..=599 or 'default')"
        )
    if isinstance(raw_status, int):
        status = raw_status
    elif isinstance(raw_status, str) and re.fullmatch(r"[0-9]{3}", raw_status):
        status = int(raw_status)
    else:
        raise ValueError(
            f"{operation_id}: invalid status {raw_status!r} at responses.{raw_status} "
            f"(expected 3-digit HTTP status code 100..=599 or 'default')"
        )
    if not 100 <= status <= 599:
        raise ValueError(
            f"{operation_id}: out-of-range status {status} at responses.{raw_status} "
            f"(expected 100..=599)"
        )
    return status


def parse_response_descriptor(operation_id, method, raw_status, status_code, response, document):
    if not isinstance(response, dict):
        raise ValueError(
            f"{operation_id}: status {raw_status!r} at responses.{raw_status} must be a mapping"
        )
    if "$ref" in response:
        ref = response["$ref"]
        if not isinstance(ref, str) or not ref.startswith(LOCAL_RESPONSE_REF_PREFIX):
            raise ValueError(
                f"{operation_id}: status {raw_status!r} at responses.{raw_status}.$ref "
                f"has unsupported non-local or non-response $ref {ref!r}"
            )
        ref_name = ref.removeprefix(LOCAL_RESPONSE_REF_PREFIX)
        components_responses = document.get("components", {}).get("responses", {})
        if not isinstance(components_responses, dict) or ref_name not in components_responses:
            raise ValueError(
                f"{operation_id}: status {raw_status!r} at responses.{raw_status}.$ref "
                f"targets missing component {ref!r}"
            )
        response = components_responses[ref_name]
        if not isinstance(response, dict):
            raise ValueError(
                f"{operation_id}: status {raw_status!r} at responses.{raw_status}.$ref "
                f"target {ref!r} must be a mapping"
            )

    content = response.get("content", {})
    if content is None:
        content = {}
    if not isinstance(content, dict):
        raise ValueError(
            f"{operation_id}: status {raw_status!r} at responses.{raw_status}.content "
            f"must be a mapping"
        )
    if method == "HEAD" and content:
        raise ValueError(
            f"{operation_id}: status {raw_status!r} at responses.{raw_status}.content "
            f"must be empty for HEAD operation"
        )

    headers = response.get("headers", {})
    if headers is None:
        headers = {}
    if not isinstance(headers, dict):
        raise ValueError(
            f"{operation_id}: status {raw_status!r} at responses.{raw_status}.headers "
            f"must be a mapping"
        )

    seen_lower = {}
    required_names = []
    for header_name, header_spec in headers.items():
        if not isinstance(header_name, str) or not header_name or not header_name.isascii():
            raise ValueError(
                f"{operation_id}: status {raw_status!r} at responses.{raw_status}.headers.{header_name!r} "
                f"must be a non-empty ASCII header name"
            )
        lower = header_name.lower()
        if lower in seen_lower:
            raise ValueError(
                f"{operation_id}: status {raw_status!r} at responses.{raw_status}.headers.{header_name} "
                f"duplicates header {seen_lower[lower]!r} case-insensitively"
            )
        seen_lower[lower] = header_name

        if not isinstance(header_spec, dict):
            raise ValueError(
                f"{operation_id}: status {raw_status!r} at responses.{raw_status}.headers.{header_name} "
                f"must be a mapping, got {type(header_spec).__name__}"
            )
        if "$ref" in header_spec:
            header_ref = header_spec["$ref"]
            if not isinstance(header_ref, str) or not header_ref.startswith(LOCAL_HEADER_REF_PREFIX):
                raise ValueError(
                    f"{operation_id}: status {raw_status!r} at responses.{raw_status}.headers.{header_name}.$ref "
                    f"has unsupported non-local or non-header $ref {header_ref!r}"
                )
            header_ref_name = header_ref.removeprefix(LOCAL_HEADER_REF_PREFIX)
            components_headers = document.get("components", {}).get("headers", {})
            if not isinstance(components_headers, dict) or header_ref_name not in components_headers:
                raise ValueError(
                    f"{operation_id}: status {raw_status!r} at responses.{raw_status}.headers.{header_name}.$ref "
                    f"targets missing component {header_ref!r}"
                )
            header_spec = components_headers[header_ref_name]
            if not isinstance(header_spec, dict):
                raise ValueError(
                    f"{operation_id}: status {raw_status!r} at responses.{raw_status}.headers.{header_name}.$ref "
                    f"target {header_ref!r} must be a mapping"
                )
            if "$ref" in header_spec:
                raise ValueError(
                    f"{operation_id}: status {raw_status!r} at responses.{raw_status}.headers.{header_name}.$ref "
                    f"target {header_ref!r} must not contain a nested $ref"
                )
        if "required" in header_spec:
            req = header_spec["required"]
            if not isinstance(req, bool):
                raise ValueError(
                    f"{operation_id}: status {raw_status!r} at responses.{raw_status}.headers.{header_name}.required "
                    f"must be a boolean, got {req!r}"
                )
            if req:
                required_names.append(header_name)

    return (
        status_code,
        "application/problem+json" in content,
        tuple(sorted(headers)),
        tuple(sorted(required_names)),
    )


def response_shape_const_name(statuses):
    canonical = [
        {
            "status": status,
            "problem_body": problem_body,
            "headers": list(headers),
            "required_headers": list(required_headers),
        }
        for status, problem_body, headers, required_headers in statuses
    ]
    digest = (
        hashlib.sha256(
            json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        .hexdigest()[:12]
        .upper()
    )
    if not statuses:
        prefix = "NONE"
    else:
        success_statuses = [status for status, _, _, _ in statuses if 200 <= status < 300]
        if success_statuses:
            prefix = "_".join(str(status) for status in success_statuses)
        else:
            prefix = "PROBLEM"
    return f"RESPONSES_{prefix}_{digest}"


def format_default_response_descriptor(problem_body, headers, required_headers):
    if problem_body and not headers and not required_headers:
        return "default_problem()"
    names = ", ".join(map(rust_string, headers))
    required = ", ".join(map(rust_string, required_headers))
    return (
        f"HttpDefaultResponseDescriptor {{ "
        f"problem_body: {str(problem_body).lower()}, "
        f"headers: &[{names}], required_headers: &[{required}] }}"
    )


def format_response_descriptor(status, problem_body, headers, required_headers):
    if not headers and not required_headers:
        if problem_body:
            return f"problem({status})"
        return f"ok_empty({status})"
    names = ", ".join(map(rust_string, headers))
    required = ", ".join(map(rust_string, required_headers))
    return (
        f"HttpResponseDescriptor {{ status: {status}, "
        f"problem_body: {str(problem_body).lower()}, "
        f"headers: &[{names}], required_headers: &[{required}] }}"
    )


def generate_from_documents(registry, document):
    rows = sorted(
        registry["operation_registry"]["operations"],
        key=lambda row: row["operation_id"],
    )

    seen_operation_ids = set()
    seen_variants = {}
    responses_by_name = {}
    used_by = {}
    response_arms = []
    default_response_arms = []
    carrier_arms = []

    for row in rows:
        operation_id = row["operation_id"]
        if operation_id in seen_operation_ids:
            raise ValueError(f"duplicate operation_id in registry: {operation_id}")
        seen_operation_ids.add(operation_id)

        variant = service_operation_variant(operation_id)
        if variant in seen_variants:
            raise ValueError(
                f"ServiceOperationId variant collision {variant!r}: "
                f"{seen_variants[variant]!r} and {operation_id!r}"
            )
        seen_variants[variant] = operation_id

        method, path = row["http"].split(" ", 1)
        operation = document["paths"][path][method.lower()]
        if operation["operationId"] != operation_id:
            raise ValueError(
                f"{operation_id}: OpenAPI operationId differs at paths.{path}.{method.lower()}.operationId: "
                f"{operation['operationId']!r}"
            )

        carrier = operation.get("x-arkret-idempotency-carrier")
        if (carrier is not None) != (row.get("idempotency_mechanism") == "idempotency_key"):
            raise ValueError(
                f"{operation_id}: OpenAPI x-arkret-idempotency-carrier presence differs from registry idempotency_mechanism"
            )
        if carrier is not None:
            if not isinstance(carrier, dict):
                raise ValueError(
                    f"{operation_id}: x-arkret-idempotency-carrier must be a mapping, got {carrier!r}"
                )
            raw_kind = carrier.get("kind")
            if raw_kind == "header":
                kind, locator_key = "Header", "header_name"
            elif raw_kind == "body":
                kind, locator_key = "Body", "json_pointer"
            else:
                raise ValueError(
                    f"{operation_id}: invalid x-arkret-idempotency-carrier.kind: {raw_kind!r}"
                )
            if set(carrier) != {"kind", locator_key}:
                raise ValueError(
                    f"{operation_id}: invalid x-arkret-idempotency-carrier keys {sorted(carrier)!r} "
                    f"(expected ['kind', {locator_key!r}])"
                )
            locator_value = carrier[locator_key]
            if not isinstance(locator_value, str) or not locator_value.strip() or not locator_value.isascii():
                raise ValueError(
                    f"{operation_id}: empty or invalid x-arkret-idempotency-carrier.{locator_key}: {locator_value!r}"
                )
            carrier_arms.append(
                f"            Self::{variant} => Some(IdempotencyCarrier::{kind}({rust_string(locator_value)})),"
            )

        raw_responses = operation.get("responses")
        if not isinstance(raw_responses, dict):
            raise ValueError(f"{operation_id}: responses must be a mapping")

        statuses = []
        seen_statuses = set()
        default_descriptor = None

        for raw_status, response in raw_responses.items():
            if raw_status == "default":
                default_descriptor = parse_response_descriptor(
                    operation_id, method, "default", 0, response, document
                )
                continue
            status = parse_explicit_status(operation_id, raw_status)
            if status in seen_statuses:
                raise ValueError(
                    f"{operation_id}: duplicate status {status} at responses.{raw_status}"
                )
            seen_statuses.add(status)
            statuses.append(
                parse_response_descriptor(
                    operation_id, method, raw_status, status, response, document
                )
            )

        statuses.sort(key=lambda item: item[0])
        key = tuple(statuses)
        const_name = response_shape_const_name(key)
        if const_name in responses_by_name:
            if responses_by_name[const_name] != key:
                raise ValueError(
                    f"response constant hash collision for {const_name}: "
                    f"{responses_by_name[const_name]!r} vs {key!r}"
                )
        else:
            responses_by_name[const_name] = key
            used_by[const_name] = []
        used_by[const_name].append(operation_id)

        response_arms.append(f"            Self::{variant} => {const_name},")
        if default_descriptor is not None:
            _, default_problem_body, default_headers, default_required = default_descriptor
            formatted_default = format_default_response_descriptor(
                default_problem_body, default_headers, default_required
            )
            default_response_arms.append(
                f"            Self::{variant} => Some({formatted_default}),"
            )

    lines = [
        "// @generated; do not edit by hand.",
        f"// Generator: {GENERATOR_NAME}",
        f"// Input: {REGISTRY_INPUT}",
        f"// Input: {OPENAPI_INPUT}",
        (
            f"// Entries: operations={len(rows)}, "
            f"response_shapes={len(responses_by_name)}, "
            f"default_responses={len(default_response_arms)}, "
            f"idempotency_carriers={len(carrier_arms)}"
        ),
        "",
    ]

    for const_name in sorted(responses_by_name):
        lines.append("// Used by:")
        for op_id in sorted(used_by[const_name]):
            lines.append(f"// - {op_id}")
        lines.append(f"const {const_name}: &[HttpResponseDescriptor] = &[")
        for descriptor in responses_by_name[const_name]:
            lines.append(f"    {format_response_descriptor(*descriptor)},")
        lines.extend(("];", ""))

    lines.extend(
        (
            "impl ServiceOperationId {",
            "    /// Explicit HTTP response shapes and headers from the published OpenAPI binding.",
            "    pub fn http_responses(self) -> &'static [HttpResponseDescriptor] {",
            "        match self {",
            *response_arms,
            "        }",
            "    }",
            "",
            "    /// OpenAPI `default` fallback response descriptor, if declared by the operation.",
            "    pub fn http_default_response(self) -> Option<HttpDefaultResponseDescriptor> {",
        )
    )
    if default_response_arms:
        lines.extend(
            (
                "        match self {",
                *default_response_arms,
                "            _ => None,",
                "        }",
            )
        )
    else:
        lines.extend(("        let _ = self;", "        None"))
    lines.extend(
        (
            "    }",
            "",
            "    /// Published carrier for operations using the idempotency-key mechanism.",
            "    pub fn idempotency_carrier(self) -> Option<IdempotencyCarrier> {",
        )
    )
    if carrier_arms:
        lines.extend(
            (
                "        match self {",
                *carrier_arms,
                "            _ => None,",
                "        }",
            )
        )
    else:
        lines.extend(("        let _ = self;", "        None"))
    lines.extend(("    }", "}", ""))
    return "\n".join(lines)


def generate(artifacts):
    registry = json.loads((artifacts / REGISTRY_INPUT).read_bytes())
    document = yaml.safe_load((artifacts / OPENAPI_INPUT).read_bytes())
    return generate_from_documents(registry, document)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_root / "crates/wire/src/generated/http_operation_metadata.rs"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(generate(args.artifacts_dir), encoding="utf-8", newline="\n")
