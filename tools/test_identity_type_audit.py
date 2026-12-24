import tempfile
import json
import unittest
from pathlib import Path

from identity_type_audit import SchemaResolver, scan_source_file, validate


class IdentityTypeAuditTests(unittest.TestCase):
    def test_wire_names_follow_serde_for_did_url_arrays(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schema = {"type": "array", "items": {"$ref": "#/$defs/did_url"}}
            (root / "example.schema.json").write_text(json.dumps({
                "$defs": {"document": {"properties": {
                    "assertionMethod": schema, "explicit": schema,
                }}}
            }), encoding="utf-8")
            source = root / "document.rs"
            source.write_text(
                '#[serde(rename_all = "camelCase")]\n'
                'pub struct Document { pub assertion_method: Vec<String>,'
                ' #[serde(rename = "explicit")] pub other_methods: Vec<String> }',
                encoding="utf-8",
            )
            fields = scan_source_file(source, root)
            self.assertEqual([field.field_name for field in fields], ["assertionMethod", "explicit"])
            self.assertEqual(len(validate(fields, SchemaResolver(root))), 2)

    def test_complete_identity_objects_are_not_scalar_role_aliases(self) -> None:
        for definition, valid, invalid in (
            ("account_id", "AccountId", "DidCoreId"),
            ("actor_id", "ActorId", "DidCoreId"),
            ("actor_id", "Vec<ActorId>", "Vec<AccountId>"),
            ("did_core_id", "DidCoreId", "ActorId"),
        ):
            with self.subTest(definition=definition, valid=valid):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    schemas = root / "schemas"
                    schemas.mkdir()
                    field = {"$ref": f"#/$defs/{definition}"}
                    if valid.startswith("Vec<"):
                        field = {"type": "array", "items": field}
                    (schemas / "example.schema.json").write_text(json.dumps({
                        "$defs": {"entry": {"properties": {"identity": field}}}
                    }), encoding="utf-8")
                    for rust_type, expected_errors in ((valid, 0), (invalid, 1)):
                        source = root / f"sample_{expected_errors}.rs"
                        source.write_text(
                            "/// `example.schema.json#/$defs/entry`\n"
                            f"pub struct Entry {{\n    pub identity: {rust_type},\n}}\n",
                            encoding="utf-8",
                        )
                        errors = validate(scan_source_file(source, root), SchemaResolver(schemas))
                        self.assertEqual(len(errors), expected_errors, errors)

    def test_core_schema_rejects_did_rust_field(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schemas = root / "schemas"
            schemas.mkdir()
            (schemas / "example.schema.json").write_text(
                """{
  "$defs": {
    "did_core_id": {"type": "string", "pattern": "^ak:did_core:"},
    "claim_issuer": {
      "type": "object",
      "properties": {
        "actor_id": {"$ref": "#/$defs/did_core_id"}
      }
    }
  }
}
""",
                encoding="utf-8",
            )
            source = root / "lib.rs"
            source.write_text(
                """/// `example.schema.json#/$defs/claim_issuer`
pub struct ClaimIssuer {
    pub actor_id: Did,
}
""",
                encoding="utf-8",
            )
            fields = scan_source_file(source, root)
            errors = validate(fields, SchemaResolver(schemas))

        self.assertEqual(len(errors), 1)
        self.assertIn("requires core (DidCoreId)", errors[0])

    def test_core_schema_accepts_did_core_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schemas = root / "schemas"
            schemas.mkdir()
            (schemas / "example.schema.json").write_text(
                """{
  "$defs": {
    "did_core_id": {"type": "string"},
    "claim_issuer": {
      "type": "object",
      "properties": {
        "actor_id": {"$ref": "#/$defs/did_core_id"}
      }
    }
  }
}
""",
                encoding="utf-8",
            )
            source = root / "lib.rs"
            source.write_text(
                """/// `example.schema.json#/$defs/claim_issuer`
pub struct ClaimIssuer {
    pub actor_id: DidCoreId,
}
""",
                encoding="utf-8",
            )
            fields = scan_source_file(source, root)
            errors = validate(fields, SchemaResolver(schemas))

        self.assertEqual(errors, [])

    def test_did_schema_accepts_did_and_rejects_core(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schemas = root / "schemas"
            schemas.mkdir()
            (schemas / "example.schema.json").write_text(
                """{
  "$defs": {
    "did": {"type": "string", "pattern": "^did:"},
    "resolution": {
      "type": "object",
      "properties": {
        "did": {"$ref": "#/$defs/did"}
      }
    }
  }
}
""",
                encoding="utf-8",
            )
            valid = root / "valid.rs"
            valid.write_text(
                """/// `example.schema.json#/$defs/resolution`
pub struct Resolution {
    pub did: Did,
}
""",
                encoding="utf-8",
            )
            invalid = root / "invalid.rs"
            invalid.write_text(
                """/// `example.schema.json#/$defs/resolution`
pub struct Resolution {
    pub did: DidCoreId,
}
""",
                encoding="utf-8",
            )
            resolver = SchemaResolver(schemas)
            valid_errors = validate(scan_source_file(valid, root), resolver)
            invalid_errors = validate(scan_source_file(invalid, root), resolver)

        self.assertEqual(valid_errors, [])
        self.assertEqual(len(invalid_errors), 1)
        self.assertIn("requires did (Did)", invalid_errors[0])


if __name__ == "__main__":
    unittest.main()
