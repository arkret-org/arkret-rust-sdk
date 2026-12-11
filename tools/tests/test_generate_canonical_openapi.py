import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml


REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_ARTIFACTS = REPO_ROOT.parent / "arkret" / "spec" / "v1" / "artifacts"
MODULE_PATH = REPO_ROOT / "tools" / "generate-canonical-openapi.py"
SPEC = importlib.util.spec_from_file_location("generate_canonical_openapi", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


def write_minimal_artifacts(root: Path, *, ref: str = "../schemas/sample.schema.json#/$defs/body") -> None:
    (root / "openapi").mkdir(parents=True, exist_ok=True)
    (root / "registry").mkdir(parents=True, exist_ok=True)
    (root / "schemas").mkdir(parents=True, exist_ok=True)

    schema = {
        "$id": "https://arkret.org/v1/schemas/sample.schema.json",
        "$defs": {
            "body": {
                "type": "object",
                "additionalProperties": False,
                "required": ["ok"],
                "properties": {"ok": {"type": "boolean"}},
            }
        },
    }
    (root / "schemas" / "sample.schema.json").write_text(json.dumps(schema), encoding="utf-8")

    registry = {
        "operation_registry": {
            "operations": [
                {
                    "operation_id": "ak.gate.account.command.register.v1",
                    "http": "POST /_arkret/gate/account/register",
                }
            ]
        }
    }
    (root / "registry" / "contract-registry.json").write_text(json.dumps(registry), encoding="utf-8")

    openapi = {
        "openapi": "3.2.0",
        "info": {"title": "Arkret Service API", "version": "1.0.0-candidate"},
        "servers": [{"url": "https://{host}"}],
        "components": {
            "securitySchemes": {"DpopProof": {"type": "apiKey", "in": "header", "name": "DPoP"}},
            "headers": {},
            "responses": {},
            "schemas": {"AliasBody": {"$ref": ref}},
        },
        "paths": {
            "/_arkret/gate/account/register": {
                "post": {
                    "operationId": "ak.gate.account.command.register.v1",
                    "security": [{"DpopProof": []}],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AliasBody"}}},
                    },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {"application/json": {"schema": {"$ref": ref}}},
                        }
                    },
                }
            }
        },
    }
    (root / "openapi" / "arkret-service-api.openapi.yaml").write_text(
        yaml.safe_dump(openapi, sort_keys=False), encoding="utf-8"
    )


class CanonicalOpenApiGeneratorTests(unittest.TestCase):
    def test_generates_closed_rust_artifact_from_canonical_spec(self) -> None:
        generated = GENERATOR.generate(SPEC_ARTIFACTS)
        self.assertIn("pub const CANONICAL_OPENAPI_VERSION: &str = \"3.2.0\";", generated)
        self.assertIn("pub const CANONICAL_OPERATIONS: &[CanonicalOperationEntry] = &[", generated)
        self.assertIn("ServiceOperationId::GateAccountCommandRegisterV1", generated)
        self.assertIn("#/components/schemas/arkret_v1_", generated)
        self.assertNotIn('"$ref":"../schemas/', generated)

    def test_rejects_component_sections_the_projection_cannot_emit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_minimal_artifacts(root)
            doc_path = root / "openapi" / "arkret-service-api.openapi.yaml"
            doc = yaml.safe_load(doc_path.read_text(encoding="utf-8"))
            doc["components"]["parameters"] = {"Limit": {"name": "limit", "in": "query"}}
            doc["paths"]["/_arkret/gate/account/register"]["post"]["parameters"] = [
                {"$ref": "#/components/parameters/Limit"}
            ]
            doc_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unsupported projected OpenAPI components sections"):
                GENERATOR.generate(root)

    def test_rejects_registry_and_openapi_path_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_minimal_artifacts(root)
            doc_path = root / "openapi" / "arkret-service-api.openapi.yaml"
            doc = yaml.safe_load(doc_path.read_text(encoding="utf-8"))
            doc["paths"]["/_arkret/gate/account/extra"] = {
                "get": {
                    "operationId": "ak.gate.account.read.extra.v1",
                    "security": [],
                    "responses": {"200": {"description": "OK"}},
                }
            }
            doc_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "differ"):
                GENERATOR.generate(root)

            # Reset and mismatch operationId
            write_minimal_artifacts(root)
            doc = yaml.safe_load(doc_path.read_text(encoding="utf-8"))
            doc["paths"]["/_arkret/gate/account/register"]["post"]["operationId"] = "ak.gate.account.command.wrong.v1"
            doc_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "differ"):
                GENERATOR.generate(root)

    def test_rejects_external_non_schema_and_dangling_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_minimal_artifacts(root, ref="../other/outside.schema.json")
            with self.assertRaisesRegex(ValueError, "unsupported external OpenAPI \\$ref"):
                GENERATOR.generate(root)

            shutil.rmtree(root)
            write_minimal_artifacts(root, ref="#/components/schemas/Missing")
            with self.assertRaisesRegex(ValueError, "dangling OpenAPI \\$ref"):
                GENERATOR.generate(root)

    def test_rejects_unknown_security_scheme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_minimal_artifacts(root)
            doc_path = root / "openapi" / "arkret-service-api.openapi.yaml"
            doc = yaml.safe_load(doc_path.read_text(encoding="utf-8"))
            doc["paths"]["/_arkret/gate/account/register"]["post"]["security"] = [{"MissingScheme": []}]
            doc_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown OpenAPI security scheme"):
                GENERATOR.generate(root)


if __name__ == "__main__":
    unittest.main()
