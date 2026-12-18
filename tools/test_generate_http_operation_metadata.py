#!/usr/bin/env python3
"""Unit tests for tools/generate-http-operation-metadata.py."""

import copy
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
GENERATOR_PATH = REPO_ROOT / "tools" / "generate-http-operation-metadata.py"
OPERATION_IDS_PATH = REPO_ROOT / "crates" / "wire" / "src" / "generated" / "operation_ids.rs"


def load_generator():
    spec = importlib.util.spec_from_file_location("generate_http_operation_metadata", GENERATOR_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


GEN = load_generator()


def make_fixture():
    registry = {
        "operation_registry": {
            "operations": [
                {
                    "operation_id": "ak.self.blob.resource.head.v1",
                    "http": "HEAD /v1/self/blobs/{blob_id}",
                },
                {
                    "operation_id": "ak.self.contact.command.request.v1",
                    "http": "POST /v1/self/contacts/request",
                    "idempotency_mechanism": "idempotency_key",
                },
                {
                    "operation_id": "ak.peer.mls.claim_finality.read.resolve.v1",
                    "http": "POST /v1/peer/mls/claim-finality/resolve",
                },
                {
                    "operation_id": "ak.self.keys.keypackage_disposal.read.resolve.v1",
                    "http": "POST /v1/self/keys/keypackage-disposal/resolve",
                },
                {
                    "operation_id": "ak.self.mls.join_receipt.command.issue.v1",
                    "http": "POST /v1/self/mls/join-receipt/issue",
                },
            ]
        }
    }
    document = {
        "components": {
            "headers": {
                "RetryAfter": {
                    "description": "Retry hint.",
                    "schema": {"type": "string"},
                },
                "RequiredTrace": {
                    "description": "Required trace header.",
                    "required": True,
                    "schema": {"type": "string"},
                },
            },
            "responses": {
                "Problem429": {
                    "description": "Rate limited.",
                    "headers": {
                        "Retry-After": {"$ref": "#/components/headers/RetryAfter"},
                    },
                    "content": {"application/problem+json": {}},
                },
                "ProblemDefault": {
                    "description": "Protocol error.",
                    "content": {"application/problem+json": {}},
                },
            },
        },
        "paths": {
            "/v1/self/blobs/{blob_id}": {
                "head": {
                    "operationId": "ak.self.blob.resource.head.v1",
                    "responses": {
                        "200": {
                            "description": "Blob metadata.",
                            "headers": {
                                "Content-Length": {"required": True},
                                "ETag": {"required": False},
                            },
                        },
                        "404": {"description": "Not found."},
                    },
                }
            },
            "/v1/self/contacts/request": {
                "post": {
                    "operationId": "ak.self.contact.command.request.v1",
                    "x-arkret-idempotency-carrier": {
                        "kind": "header",
                        "header_name": "Idempotency-Key",
                    },
                    "responses": {
                        "200": {"description": "OK.", "content": {"application/json": {}}},
                        "400": {"description": "Bad request.", "content": {"application/problem+json": {}}},
                        "429": {"$ref": "#/components/responses/Problem429"},
                    },
                }
            },
            "/v1/peer/mls/claim-finality/resolve": {
                "post": {
                    "operationId": "ak.peer.mls.claim_finality.read.resolve.v1",
                    "responses": {
                        "200": {"description": "OK.", "content": {"application/json": {}}},
                        "default": {"$ref": "#/components/responses/ProblemDefault"},
                    },
                }
            },
            "/v1/self/keys/keypackage-disposal/resolve": {
                "post": {
                    "operationId": "ak.self.keys.keypackage_disposal.read.resolve.v1",
                    "responses": {
                        "200": {"description": "OK.", "content": {"application/json": {}}},
                        "default": {
                            "description": "Protocol error.",
                            "content": {"application/problem+json": {}},
                        },
                    },
                }
            },
            "/v1/self/mls/join-receipt/issue": {
                "post": {
                    "operationId": "ak.self.mls.join_receipt.command.issue.v1",
                    "responses": {
                        "200": {"description": "OK.", "content": {"application/json": {}}},
                        "default": {
                            "description": "Protocol error.",
                            "content": {"application/problem+json": {}},
                        },
                    },
                }
            },
        },
    }
    return registry, document


def extract_response_arm_map(generated_source):
    match = re.search(
        r"pub fn http_responses\(self\) -> &'static \[HttpResponseDescriptor\] \{\n"
        r"        match self \{\n(.*?)\n        \}\n    \}",
        generated_source,
        re.S,
    )
    assert match is not None, "http_responses match block not found"
    arms = {}
    for line in match.group(1).splitlines():
        arm_match = re.match(r"\s*Self::([A-Za-z0-9_]+) => ([A-Z0-9_]+),\s*$", line)
        assert arm_match is not None, f"unexpected response arm line: {line!r}"
        arms[arm_match.group(1)] = arm_match.group(2)
    return arms


class GenerateHttpOperationMetadataTests(unittest.TestCase):
    def test_reverse_order_input_produces_byte_identical_output(self):
        registry, document = make_fixture()
        forward = GEN.generate_from_documents(registry, document)

        reversed_registry = copy.deepcopy(registry)
        reversed_registry["operation_registry"]["operations"].reverse()

        reversed_document = copy.deepcopy(document)
        for path_item in reversed_document["paths"].values():
            for op in path_item.values():
                op["responses"] = dict(reversed(list(op["responses"].items())))
                for resp in op["responses"].values():
                    if isinstance(resp, dict) and isinstance(resp.get("headers"), dict):
                        resp["headers"] = dict(reversed(list(resp["headers"].items())))

        backward = GEN.generate_from_documents(reversed_registry, reversed_document)
        self.assertEqual(forward, backward)

    def test_inserting_operation_reusing_shape_causes_zero_constant_renames(self):
        registry, document = make_fixture()
        before = GEN.generate_from_documents(registry, document)
        before_arms = extract_response_arm_map(before)

        registry_after = copy.deepcopy(registry)
        document_after = copy.deepcopy(document)
        registry_after["operation_registry"]["operations"].insert(
            0,
            {
                "operation_id": "ak.aaa.new_op.command.submit.v1",
                "http": "POST /v1/aaa/new-op",
            },
        )
        document_after["paths"]["/v1/aaa/new-op"] = {
            "post": {
                "operationId": "ak.aaa.new_op.command.submit.v1",
                "responses": {
                    "200": {"description": "OK.", "content": {"application/json": {}}},
                    "400": {"description": "Bad request.", "content": {"application/problem+json": {}}},
                    "429": {"$ref": "#/components/responses/Problem429"},
                },
            }
        }

        after = GEN.generate_from_documents(registry_after, document_after)
        after_arms = extract_response_arm_map(after)

        for variant, const_name in before_arms.items():
            self.assertEqual(
                after_arms[variant],
                const_name,
                f"constant name for existing operation {variant} changed",
            )
        self.assertEqual(
            after_arms["AaaNewOpCommandSubmitV1"],
            before_arms["SelfContactCommandRequestV1"],
        )

    def test_default_response_projection_and_generated_structure(self):
        registry, document = make_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            (artifacts / "registry").mkdir(parents=True)
            (artifacts / "openapi").mkdir(parents=True)
            (artifacts / "registry" / "contract-registry.json").write_text(
                json.dumps(registry), encoding="utf-8"
            )
            (artifacts / "openapi" / "arkret-service-api.openapi.yaml").write_text(
                yaml.safe_dump(document), encoding="utf-8"
            )
            generated = GEN.generate(artifacts)

        self.assertIn("// @generated; do not edit by hand.", generated)
        self.assertIn("// Generator: tools/generate-http-operation-metadata.py", generated)
        self.assertIn("// Input: registry/contract-registry.json", generated)
        self.assertIn("// Input: openapi/arkret-service-api.openapi.yaml", generated)

        # Exhaustive enum dispatch on http_responses (no as_str, no wildcard arm).
        self.assertNotIn("self.as_str()", generated)
        self.assertNotIn("_ => &[]", generated)

        # Helpers are used for headerless responses; explicit struct for headers.
        self.assertIn("ok_empty(200)", generated)
        self.assertIn("problem(400)", generated)
        self.assertIn(
            'HttpResponseDescriptor { status: 429, problem_body: true, headers: &["Retry-After"], required_headers: &[] }',
            generated,
        )

        # All 3 default responses are projected.
        self.assertIn("pub fn http_default_response(self) -> Option<HttpDefaultResponseDescriptor>", generated)
        self.assertIn("Self::PeerMlsClaimFinalityReadResolveV1 => Some(default_problem()),", generated)
        self.assertIn("Self::SelfKeysKeypackageDisposalReadResolveV1 => Some(default_problem()),", generated)
        self.assertIn("Self::SelfMlsJoinReceiptCommandIssueV1 => Some(default_problem()),", generated)

    def test_local_header_ref_resolves_required_flag(self):
        registry, document = make_fixture()
        document["paths"]["/v1/self/contacts/request"]["post"]["responses"]["200"]["headers"] = {
            "X-Trace-Id": {"$ref": "#/components/headers/RequiredTrace"}
        }
        generated = GEN.generate_from_documents(registry, document)
        self.assertIn(
            'HttpResponseDescriptor { status: 200, problem_body: false, headers: &["X-Trace-Id"], required_headers: &["X-Trace-Id"] }',
            generated,
        )

    def test_rejects_2xx_and_non_integer_status_codes(self):
        for bad_status in ("2XX", "abc", True, 999, 99):
            with self.subTest(bad_status=bad_status):
                registry, document = make_fixture()
                op_id = "ak.self.contact.command.request.v1"
                document["paths"]["/v1/self/contacts/request"]["post"]["responses"][bad_status] = {
                    "description": "Invalid."
                }
                with self.assertRaises(ValueError) as ctx:
                    GEN.generate_from_documents(registry, document)
                self.assertIn(op_id, str(ctx.exception))
                self.assertIn(str(bad_status), str(ctx.exception))

    def test_rejects_non_local_response_ref(self):
        for bad_ref in (
            "./common.yaml#/components/responses/Problem429",
            "https://arkret.org/openapi.yaml#/components/responses/Problem429",
            "#/components/schemas/Problem",
            "#/components/responses/DoesNotExist",
        ):
            with self.subTest(bad_ref=bad_ref):
                registry, document = make_fixture()
                op_id = "ak.self.contact.command.request.v1"
                document["paths"]["/v1/self/contacts/request"]["post"]["responses"]["429"] = {
                    "$ref": bad_ref
                }
                with self.assertRaises(ValueError) as ctx:
                    GEN.generate_from_documents(registry, document)
                self.assertIn(op_id, str(ctx.exception))
                self.assertIn("responses.429.$ref", str(ctx.exception))

    def test_rejects_invalid_header_ref_non_dict_header_and_non_bool_required(self):
        op_id = "ak.self.contact.command.request.v1"

        # Non-local header $ref
        registry, document = make_fixture()
        document["paths"]["/v1/self/contacts/request"]["post"]["responses"]["200"]["headers"] = {
            "X-Bad": {"$ref": "./headers.yaml#/components/headers/Bad"}
        }
        with self.assertRaises(ValueError) as ctx:
            GEN.generate_from_documents(registry, document)
        self.assertIn(op_id, str(ctx.exception))
        self.assertIn("responses.200.headers.X-Bad.$ref", str(ctx.exception))

        # Non-dict header entry
        registry, document = make_fixture()
        document["paths"]["/v1/self/contacts/request"]["post"]["responses"]["200"]["headers"] = {
            "X-Bad": "not-a-dict"
        }
        with self.assertRaises(ValueError) as ctx:
            GEN.generate_from_documents(registry, document)
        self.assertIn(op_id, str(ctx.exception))
        self.assertIn("responses.200.headers.X-Bad", str(ctx.exception))

        # Non-boolean required flag
        for bad_required in ("true", 1, None):
            with self.subTest(bad_required=bad_required):
                registry, document = make_fixture()
                document["paths"]["/v1/self/contacts/request"]["post"]["responses"]["200"]["headers"] = {
                    "X-Bad": {"required": bad_required}
                }
                with self.assertRaises(ValueError) as ctx:
                    GEN.generate_from_documents(registry, document)
                self.assertIn(op_id, str(ctx.exception))
                self.assertIn("responses.200.headers.X-Bad.required", str(ctx.exception))

    def test_rejects_case_insensitive_duplicate_header_names(self):
        registry, document = make_fixture()
        op_id = "ak.self.contact.command.request.v1"
        document["paths"]["/v1/self/contacts/request"]["post"]["responses"]["200"]["headers"] = {
            "Retry-After": {"required": False},
            "retry-after": {"required": True},
        }
        with self.assertRaises(ValueError) as ctx:
            GEN.generate_from_documents(registry, document)
        self.assertIn(op_id, str(ctx.exception))
        self.assertIn("responses.200.headers", str(ctx.exception))

    def test_rejects_empty_idempotency_locator_string(self):
        op_id = "ak.self.contact.command.request.v1"
        for carrier in (
            {"kind": "header", "header_name": ""},
            {"kind": "header", "header_name": "   "},
            {"kind": "body", "json_pointer": ""},
            {"kind": "body", "json_pointer": "   "},
        ):
            with self.subTest(carrier=carrier):
                registry, document = make_fixture()
                document["paths"]["/v1/self/contacts/request"]["post"][
                    "x-arkret-idempotency-carrier"
                ] = carrier
                with self.assertRaises(ValueError) as ctx:
                    GEN.generate_from_documents(registry, document)
                self.assertIn(op_id, str(ctx.exception))
                self.assertIn("x-arkret-idempotency-carrier", str(ctx.exception))

    def test_rejects_head_declaring_content(self):
        registry, document = make_fixture()
        op_id = "ak.self.blob.resource.head.v1"
        document["paths"]["/v1/self/blobs/{blob_id}"]["head"]["responses"]["200"]["content"] = {
            "application/octet-stream": {}
        }
        with self.assertRaises(ValueError) as ctx:
            GEN.generate_from_documents(registry, document)
        self.assertIn(op_id, str(ctx.exception))
        self.assertIn("responses.200.content", str(ctx.exception))

    def test_service_operation_variant_matches_all_generated_operation_ids(self):
        source = OPERATION_IDS_PATH.read_text(encoding="utf-8")

        const_to_op_id = dict(
            re.findall(r'pub const ([A-Z0-9_]+):\s*&\'static str\s*=\s*"([^"]+)";', source)
        )
        as_str_match = re.search(
            r"pub const fn as_str\(self\) -> &'static str \{(.*?)pub fn from_wire\(",
            source,
            re.S,
        )
        self.assertIsNotNone(as_str_match, "as_str match block not found in operation_ids.rs")
        variant_to_const = dict(
            re.findall(
                r"Self::([A-Za-z0-9_]+)\s*=>\s*\{?\s*Self::([A-Z0-9_]+)\s*\}?,?",
                as_str_match.group(1),
            )
        )

        self.assertGreaterEqual(len(variant_to_const), 180)
        self.assertEqual(set(variant_to_const.values()), set(const_to_op_id.keys()))

        for expected_variant, const_name in sorted(variant_to_const.items()):
            operation_id = const_to_op_id[const_name]
            self.assertEqual(
                GEN.service_operation_variant(operation_id),
                expected_variant,
                f"variant mismatch for {operation_id}",
            )


if __name__ == "__main__":
    unittest.main()
