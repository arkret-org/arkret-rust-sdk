import json
import tempfile
import unittest
from pathlib import Path

from tools.deny_unknown_audit import contextual_owners, reviewed_schema_owner, scan_file
from tools.wire_value_audit import SchemaResolver


class DenyUnknownAuditTests(unittest.TestCase):
    def test_explicit_schema_pointer_above_pub_struct_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "crates" / "fixture" / "src" / "lib.rs"
            source.parent.mkdir(parents=True)
            source.write_text(
                """
/// Counterpart for
/// `spec/v1/artifacts/schemas/example.schema.json#/$defs/example_payload`.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExamplePayload {
    pub value: String,
}
""".lstrip(),
                encoding="utf-8",
            )

            sites = scan_file(source, root)

        self.assertEqual(len(sites), 1)
        self.assertEqual(
            sites[0].spec_pointer,
            "example.schema.json#/$defs/example_payload",
        )


    def test_inline_schema_is_attributed_through_the_parent_field_type(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "crates" / "fixture" / "src" / "lib.rs"
            source.parent.mkdir(parents=True)
            source.write_text("""
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Container { pub entries: Vec<Child> }
#[serde(deny_unknown_fields)]
pub struct Child { pub payload: String }
""", encoding="utf-8")
            schema = root / "example.schema.json"
            schema.write_text(json.dumps({
                "type": "object", "additionalProperties": False,
                "properties": {"entries": {"type": "array", "items": {
                    "type": "object", "additionalProperties": False,
                    "properties": {"payload": {"type": "string"}}
                }}}
            }), encoding="utf-8")
            owners = contextual_owners(SchemaResolver(root), root, {
                "crates/fixture/src/lib.rs::Container": "example.schema.json"
            })
            self.assertEqual(owners, {
                "crates/fixture/src/lib.rs::Child": "example.schema.json#/properties/entries/items"
            })
            # A renamed/drifted field is never inferred as an exact owner.
            source.write_text(source.read_text().replace("pub payload:", "pub drifted:"))
            self.assertEqual(contextual_owners(SchemaResolver(root), root, {
                "crates/fixture/src/lib.rs::Container": "example.schema.json"
            }), {})

    def test_reviewed_schema_owner_cannot_hide_a_field_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "crates" / "fixture" / "src" / "lib.rs"
            source.parent.mkdir(parents=True)
            source.write_text(
                '#[serde(deny_unknown_fields)]\npub struct Payload { pub value: String }\n',
                encoding="utf-8",
            )
            schema = root / "example.schema.json"
            schema.write_text(json.dumps({
                "type": "object", "additionalProperties": False,
                "properties": {"value": {"type": "string"}},
            }), encoding="utf-8")
            site = scan_file(source, root)[0]
            resolver = SchemaResolver(root)
            pointer, _, _ = reviewed_schema_owner(resolver, site, root, ["example.schema.json"])
            self.assertEqual(pointer, "example.schema.json")
            source.write_text(source.read_text().replace("value:", "different:"))
            with self.assertRaisesRegex(ValueError, "reviewed schema owner drift"):
                reviewed_schema_owner(resolver, site, root, ["example.schema.json"])


if __name__ == "__main__":
    unittest.main()
