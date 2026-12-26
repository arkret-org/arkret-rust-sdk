import json
import tempfile
import unittest
from pathlib import Path

from tools.schema_struct_gate import schema_property_names, validate
from tools.wire_value_audit import SchemaResolver


class SchemaStructGateTests(unittest.TestCase):
    def representation_fixture(self, source, mapping, properties, **schema_keywords):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'crates/models/src/lib.rs'
            path.parent.mkdir(parents=True)
            path.write_text(source, encoding='utf-8')
            schemas = root / 'schemas'
            schemas.mkdir()
            (schemas / 'example.schema.json').write_text(json.dumps({
                'type': 'object', 'properties': properties, **schema_keywords,
            }), encoding='utf-8')
            registry = root / 'registry.json'
            registry.write_text(json.dumps({'mappings': [{
                'rust_type': 'crates/models/src/lib.rs::Payload',
                'schema': 'example.schema.json#', **mapping,
            }], 'exemptions': []}), encoding='utf-8')
            return validate(registry, schemas, root)

    def test_transparent_wrapper_compares_the_inner_object(self):
        carrier = "#[derive(Serialize)] pub struct Inner { id: String }"
        wrapper = "#[derive(Serialize)] #[serde(transparent)] pub struct Payload { pub event: Inner }"
        mapping = {"transparent_carrier": "crates/models/src/lib.rs::Inner"}
        self.assertFalse(self.representation_fixture(carrier + wrapper, mapping, {"id": {}}))
        self.assertTrue(self.representation_fixture(carrier + wrapper, mapping, {"event": {}}))
        for broken in (wrapper.replace("event: Inner", "event: Other"),
                       wrapper.replace("event: Inner", "event: Inner, extra: String"),
                       wrapper.replace("#[serde(transparent)]", "")):
            self.assertTrue(self.representation_fixture(carrier + broken, mapping, {"id": {}}))

    def test_transparent_carrier_preserves_derived_remote_self_after_validation(self):
        source = '''#[derive(Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Inner { id: String }
impl Serialize for Inner {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.validate_shape().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}
#[derive(Serialize)] #[serde(transparent)] pub struct Payload { pub event: Inner }'''
        mapping = {"transparent_carrier": "crates/models/src/lib.rs::Inner"}
        self.assertFalse(self.representation_fixture(source, mapping, {"id": {}}))
        self.assertTrue(self.representation_fixture(source, mapping, {"event": {}}))
        for before, after in [
            ('remote = "Self"', 'remote = "Other"'),
            ('deny_unknown_fields', 'deny_unknown_fields, into = "Other"'),
            ('Self::serialize', 'Other::serialize'),
            ('self, serializer)', '&self.id, serializer)'),
            ('self.validate_shape()', 'return self.serialize_other(serializer); self.validate_shape()'),
        ]:
            self.assertTrue(self.representation_fixture(source.replace(before, after), mapping, {"id": {}}))

    def test_closed_authority_branch_retains_common_fields_and_only_its_presence_bans(self):
        source = "#[derive(Serialize, Deserialize)] pub struct Payload { common: String, native: String }"
        props = {"common": {}, "native": {}, "legacy": {}}
        branches = [
            {"not": {"required": ["native"]}},
            {"not": {"required": ["legacy"]}},
        ]
        mapping = {"schema_field_set": "accepted", "schema_branch": 1}
        self.assertEqual(self.representation_fixture(source, mapping, props, additionalProperties=False, oneOf=branches), [])
        nested = {"oneOf": branches}
        self.assertEqual(self.representation_fixture(
            source, mapping, props, additionalProperties=False, allOf=[nested]), [])
        for siblings in ([nested, nested], [nested, {"not": {"required": ["common"]}}]):
            self.assertTrue(self.representation_fixture(
                source, mapping, props, additionalProperties=False, allOf=siblings))
        for bad_index in [True, -1, 2, "1"]:
            errors = self.representation_fixture(source, {**mapping, "schema_branch": bad_index}, props, additionalProperties=False, oneOf=branches)
            self.assertTrue(any("schema_branch" in error for error in errors), errors)
        errors = self.representation_fixture(source, {**mapping, "schema_branch": 0}, props, additionalProperties=False, oneOf=branches)
        self.assertTrue(any("field mismatch" in error for error in errors), errors)
        errors = self.representation_fixture(source.replace("native:", "hidden:"), mapping, props, additionalProperties=False, oneOf=branches)
        self.assertTrue(any("Rust-only=['hidden']" in error for error in errors), errors)

    def test_private_wire_adapter_is_checked_instead_of_domain_members(self):
        source = '''#[derive(Serialize, Deserialize)]
#[serde(try_from = "PayloadWire")]
// An ordinary comment must not hide the attached serde representation.
pub struct Payload { #[serde(flatten)] pub branch: Branch }
#[derive(Deserialize)]
struct PayloadWire { member: String }
'''
        mapping = {'wire_adapter': 'crates/models/src/lib.rs::PayloadWire'}
        self.assertEqual(self.representation_fixture(source, mapping, {'member': {}}), [])
        errors = self.representation_fixture(source.replace('member:', 'stale:'), mapping, {'member': {}})
        self.assertTrue(any('field mismatch' in error for error in errors), errors)
        errors = self.representation_fixture(source.replace('PayloadWire")', 'OtherWire")'), mapping, {'member': {}})
        self.assertTrue(any('actual validating decode' in error for error in errors), errors)

    def test_manual_map_uses_emitted_names_and_requires_open_dynamic_contract(self):
        source = '''pub struct Payload { pub internal: String }
impl Serialize for Payload { fn serialize() {
    let mut map = serializer.serialize_map(None)?;
    map.serialize_entry("member", &self.internal)?;
    map.end()
} }
'''
        self.assertEqual(self.representation_fixture(source, {'manual_map': True}, {'member': {}}), [])
        bad = source.replace('"member"', '"stale"')
        errors = self.representation_fixture(bad, {'manual_map': True}, {'member': {}})
        self.assertTrue(any('unregistered members' in error for error in errors), errors)
        dynamic = source.replace('map.end()', 'map.serialize_entry(key, value)?; map.end()')
        errors = self.representation_fixture(dynamic, {'manual_map': True}, {'member': {}}, additionalProperties=False)
        self.assertTrue(any('explicit open extension contract' in error for error in errors), errors)
        self.assertEqual(self.representation_fixture(dynamic, {'manual_map': True}, {'member': {}}, additionalProperties=True), [])

    def test_derived_into_requires_the_actual_carrier_and_conversion(self):
        source = '''#[derive(Serialize)]
#[serde(into = "PayloadWire")]
pub struct Payload { pub internal: String }
#[derive(Serialize)]
struct PayloadWire { member: String }
impl From<Payload> for PayloadWire { fn from(value: Payload) -> Self { Self { member: value.internal } } }
'''
        mapping = {'wire_adapter': 'crates/models/src/lib.rs::PayloadWire'}
        self.assertEqual(self.representation_fixture(source, mapping, {'member': {}}), [])
        for mutation in (source.replace('member:', 'stale:'),
                         source.replace('into = "PayloadWire"', 'into = "OtherWire"'),
                         source.replace('impl From<Payload>', 'impl From<Other>')):
            self.assertTrue(self.representation_fixture(mutation, mapping, {'member': {}}))

    def test_same_name_object_cannot_omit_its_schema_pointer_to_escape_coverage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'crates/models/src/lib.rs'
            source.parent.mkdir(parents=True)
            source.write_text('#[derive(Serialize)]\npub struct ReadView { pub stale: String }', encoding='utf-8')
            schemas = root / 'schemas'
            schemas.mkdir()
            (schemas / 'example.schema.json').write_text(json.dumps({'$defs': {
                'read_view': {'type': 'object', 'properties': {'canonical': {'type': 'string'}}}
            }}), encoding='utf-8')
            registry = root / 'registry.json'
            registry.write_text(json.dumps({'mappings': [], 'exemptions': []}), encoding='utf-8')
            self.assertTrue(any('unregistered named object' in error
                                for error in validate(registry, schemas, root)))

    def test_compound_capitalization_cannot_escape_schema_coverage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'crates/models/src/lib.rs'
            source.parent.mkdir(parents=True)
            source.write_text('#[derive(Serialize)] pub struct KeyPackagesUploadResponseBody { pub stale: u32 }', encoding='utf-8')
            schemas = root / 'schemas'
            schemas.mkdir()
            (schemas / 'keypackage-operations.schema.json').write_text(json.dumps({'$defs': {
                'keypackages_upload_response_body': {'type': 'object', 'properties': {'accepted_count': {'type': 'integer'}}}
            }}), encoding='utf-8')
            registry = root / 'registry.json'
            registry.write_text(json.dumps({'mappings': [], 'exemptions': []}), encoding='utf-8')
            self.assertTrue(any('unregistered named object' in error for error in validate(registry, schemas, root)))

    def test_full_width_coordinate_cannot_fall_back_to_json_number(self) -> None:
        for helper in ('', '#[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]'):
            with self.subTest(helper=helper), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / 'crates/models/src/lib.rs'
                source.parent.mkdir(parents=True)
                source.write_text(f'pub struct Payload {{\n{helper}\npub epoch: u64,\n}}', encoding='utf-8')
                schemas = root / 'schemas'
                schemas.mkdir()
                (schemas / 'example.schema.json').write_text(json.dumps({'properties': {
                    'epoch': {'$ref': './decimal-integers.schema.json#/$defs/uint64_decimal'}}}), encoding='utf-8')
                registry = root / 'registry.json'
                registry.write_text(json.dumps({'mappings': [{
                    'rust_type': 'crates/models/src/lib.rs::Payload', 'schema': 'example.schema.json#'}],
                    'exemptions': []}), encoding='utf-8')
                errors = validate(registry, schemas, root)
                self.assertEqual(any('decimal serialization mismatch' in error for error in errors), not bool(helper), errors)

    def property_names(self, node: dict) -> set[str]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schema = root / "example.schema.json"
            schema.write_text(json.dumps({"$defs": {"payload": node}}), encoding="utf-8")
            return schema_property_names(SchemaResolver(root), schema, {"$ref": "#/$defs/payload"}, accepted=True)

    def test_member_forbidden_in_every_branch_is_not_a_wire_field(self) -> None:
        self.assertEqual(self.property_names({
            "properties": {"device": {}, "agent": {}, "retired": {}},
            "oneOf": [
                {"not": {"anyOf": [{"required": ["agent"]}, {"required": ["retired"]}]}},
                {"not": {"anyOf": [{"required": ["device"]}, {"required": ["retired"]}]}},
            ],
        }), {"device", "agent"})

    def test_member_allowed_by_one_branch_is_retained(self) -> None:
        self.assertEqual(self.property_names({
            "properties": {"member": {}},
            "anyOf": [{"not": {"required": ["member"]}}, {}],
        }), {"member"})

    def test_negated_joint_presence_does_not_forbid_individual_members(self) -> None:
        self.assertEqual(self.property_names({
            "properties": {"first": {}, "second": {}},
            "allOf": [{"not": {"required": ["first", "second"]}}],
        }), {"first", "second"})

    def test_ref_and_all_of_preserve_global_presence_exclusion(self) -> None:
        self.assertEqual(self.property_names({
            "properties": {"active": {}, "retired": {}},
            "allOf": [{"not": {"required": ["retired"]}}],
        }), {"active"})

    def fixture(
        self,
        rust_field: str = "recovery_keys",
        registered: bool = True,
        flattened: bool = False,
        reverse_order: bool = False,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "crates" / "models" / "src" / "lib.rs"
            source.parent.mkdir(parents=True)
            flatten_field = (
                "    #[serde(flatten)]\n"
                "    pub extra: std::collections::BTreeMap<String, serde_json::Value>,\n"
                if flattened
                else ""
            )
            source.write_text(
                f'''/// Counterpart for `example.schema.json#/$defs/payload`.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Payload {{
    #[serde(rename = "created_at")]
    pub created: String,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub {rust_field}: Vec<String>,
{flatten_field}
}}
''',
                encoding="utf-8",
            )
            schemas = root / "schemas"
            schemas.mkdir()
            (schemas / "example.schema.json").write_text(
                json.dumps(
                    {
                        "$defs": {
                            "payload": {
                                "allOf": [
                                    {"properties": {"created_at": {"type": "string"}}},
                                    {
                                        "oneOf": [
                                            {"properties": {"recovery_keys": {"type": "array"}}},
                                            {"properties": {"recovery_keys": {"type": "array"}}},
                                        ]
                                    },
                                ]
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            registry = root / "registry.json"
            registry.write_text(
                json.dumps(
                    {
                        "mappings": (
                            [
                                {
                                    "rust_type": "crates/models/src/lib.rs::Payload",
                                    "schema": "example.schema.json#/$defs/payload",
                                    **(
                                        {
                                            "comparison": "rust_fields_subset",
                                            "reason": (
                                                "serde(flatten) carries schema-only fields while "
                                                "declared Rust fields remain checked."
                                            ),
                                        }
                                        if flattened
                                        else {}
                                    ),
                                }
                            ]
                            if registered
                            else []
                        ),
                        "exemptions": [],
                    }
                ),
                encoding="utf-8",
            )
            if reverse_order:
                text = source.read_text(encoding="utf-8")
                start = text.index('    #[serde(rename = "created_at")]')
                middle = text.index("    #[cfg_attr", start)
                end = text.index("\n", text.index("Vec<String>,", middle)) + 1
                source.write_text(text[:start] + text[middle:end] + text[start:middle] + text[end:], encoding="utf-8")
            return validate(registry, schemas, root)

    def test_composed_order_mutation_fails(self):
        self.assertTrue(any("field order mismatch" in error for error in self.fixture(reverse_order=True)))

    def test_matching_composed_schema_passes(self) -> None:
        self.assertEqual(self.fixture(), [])

    def test_field_name_mutation_fails(self) -> None:
        errors = self.fixture("recovery_key_entries")
        self.assertTrue(any("field mismatch" in error for error in errors))

    def test_unregistered_counterpart_fails(self) -> None:
        errors = self.fixture(registered=False)
        self.assertTrue(any("unregistered schema counterpart" in error for error in errors))

    def test_flattened_struct_allows_schema_only_fields(self) -> None:
        self.assertEqual(self.fixture(flattened=True), [])

    def test_flattened_struct_rust_only_mutation_fails(self) -> None:
        errors = self.fixture("ghost_field", flattened=True)
        self.assertTrue(
            any("Rust-only=['ghost_field']" in error for error in errors),
            errors,
        )





class PublicModelShapeReviewTests(unittest.TestCase):
    def test_third_copy_cannot_inherit_an_exact_owner_review(self):
        from tools.public_model_duplicates import review_errors
        review = {'owners': ['a::InvitationProof', 'b::AdmissionProof'],
                  'reason': 'Invitation and holder admission have separate registered signing transcripts.'}
        self.assertEqual(review_errors({frozenset(review['owners'])}, [review]), [])
        self.assertTrue(review_errors({frozenset([*review['owners'], 'c::AnotherProof'])}, [review]))
        self.assertTrue(review_errors(set(), [review]))

    def test_wire_types_and_serde_attributes_are_part_of_the_representation(self):
        from dataclasses import replace
        from tools.public_model_duplicates import duplicate_groups
        from tools.schema_struct_gate import RustStruct
        a = RustStruct('crates/models-crypto/src/a.rs::A', '', 'A', 1,
                       frozenset({'x', 'y'}), False, None, None,
                       {'x': ('String', ''), 'y': ('bool', '')}, True)
        b = replace(a, rust_type='crates/models-crypto/src/b.rs::B', name='B')
        self.assertTrue(duplicate_groups({a.rust_type: a, b.rust_type: b}))
        for fields in ({'x': ('String', ''), 'y': ('u64', '')},
                       {'x': ('String', ''), 'y': ('bool', 'default')}):
            self.assertFalse(duplicate_groups({a.rust_type: a, b.rust_type: replace(b, scalar_fields=fields)}))


if __name__ == "__main__":
    unittest.main()
