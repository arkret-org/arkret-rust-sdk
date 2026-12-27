import json
import tempfile
import unittest
from pathlib import Path

from tools.deny_unknown_audit import contextual_owners, reviewed_schema_owner, scan_file, validate
from tools.wire_value_audit import SchemaResolver


class DenyUnknownAuditTests(unittest.TestCase):
    def test_only_proven_discriminators_select_a_conditional_ban(self):
        from tools.deny_unknown_audit import selected_conditions

        ban = {"not": {"required": ["session_anchor_at"]}}
        condition = {"required": ["kind"], "properties": {"kind": {"const": "forward"}}}
        schema = {"allOf": [{"if": condition, "else": ban}]}
        branch = {"required": ["kind"], "properties": {"kind": {"const": "replicate"}}}
        self.assertEqual(list(selected_conditions(schema, branch)), [ban])
        self.assertEqual(list(selected_conditions(schema, condition)), [{}])
        self.assertEqual(list(selected_conditions(schema, {"properties": branch["properties"]})), [])
        condition["additionalProperties"] = False
        self.assertEqual(list(selected_conditions(schema, branch)), [])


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

    def test_regenerating_inventory_cannot_approve_a_new_site(self) -> None:
        site = {"rust_type": "fixture::Marker", "classification": "needs_review",
                "cfg_gated": False, "flatten_extra": False}
        errors = validate({"entries": [site]}, {})
        self.assertEqual(errors, ["unreviewed deny_unknown_fields contract: fixture::Marker"])

    def test_minimal_branch_requires_the_exact_condition_and_property_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "crates" / "fixture" / "src" / "lib.rs"
            source.parent.mkdir(parents=True)
            source.write_text(
                '#[serde(deny_unknown_fields)]\nstruct Marker { status: String, id: String }\n',
                encoding="utf-8",
            )
            site = scan_file(source, root)[0]
            schema = root / "record.schema.json"

            def review(status, maximum):
                schema.write_text(json.dumps({
                    "type": "object", "additionalProperties": False,
                    "properties": {"status": {}, "id": {}, "live": {}},
                    "required": ["id", "status"],
                    "allOf": [{
                        "if": {"properties": {"status": {"const": status}}, "required": ["status"]},
                        "then": {"maxProperties": maximum},
                    }],
                }), encoding="utf-8")
                reviewed_schema_owner(SchemaResolver(root), site, root, [schema.name],
                                      minimal_when={"status": "deleted"})

            review("deleted", 2)
            for status, maximum in [("live", 2), ("deleted", 3), ("deleted", 1)]:
                with self.assertRaisesRegex(ValueError, "minimal branch drift"):
                    review(status, maximum)

    def test_reviewed_references_apply_sibling_bans_and_check_every_pointer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "crates" / "fixture" / "src" / "lib.rs"
            source.parent.mkdir(parents=True)
            source.write_text(
                '#[serde(deny_unknown_fields)]\npub struct Payload { pub value: String }\n',
                encoding="utf-8",
            )
            site = scan_file(source, root)[0]
            schema = root / "example.schema.json"
            schema.write_text(json.dumps({
                "$defs": {
                    "base": {"type": "object", "additionalProperties": False,
                             "properties": {"value": {}, "other": {}}},
                    "restricted": {"$ref": "#/$defs/base", "not": {"required": ["other"]}},
                },
            }), encoding="utf-8")
            resolver = SchemaResolver(root)
            prefix = schema.name + "#/$defs/"
            reviewed_schema_owner(resolver, site, root, [prefix + "restricted"])
            with self.assertRaisesRegex(ValueError, "reviewed schema owner drift"):
                reviewed_schema_owner(resolver, site, root, [prefix + "restricted", prefix + "base"])
            with self.assertRaisesRegex(ValueError, "Payload.*missing"):
                reviewed_schema_owner(resolver, site, root, [prefix + "restricted", prefix + "missing"])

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
