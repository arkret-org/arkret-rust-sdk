import copy
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("closed_models", ROOT / "generate-closed-models.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class BindingPrefixTests(unittest.TestCase):
    def test_compiled_bytes_by_domain(self):
        artifacts = Path(os.environ.get(
            "ARKRET_SPEC_ARTIFACTS", ROOT.parents[1] / "arkret/spec/v1/artifacts"
        ))
        registry = artifacts / "registry/proof-context-registry.json"
        rows = json.loads(registry.read_text(encoding="utf-8"))["domain_separations"]
        source = ROOT.parent / "crates/canonical/src/generated/binding_prefixes.rs"
        declarations = source.read_text(encoding="utf-8")
        names = []
        checks = []
        for row in rows:
            if "prefix_bytes_hex" not in row:
                continue
            name = re.sub("[^A-Za-z0-9]", "_", row["domain"]).upper()
            names.append(name)
            expected = bytes.fromhex(row["prefix_bytes_hex"])
            checks.append(f"assert_eq!(DomainPrefix::{name}, &{list(expected)});")
        self.assertEqual(re.findall(r"pub const (\w+):", declarations), names)
        self.assertEqual(len(names), len(set(names)))
        self.assertNotIn("= &[", declarations)

        # Exercise every escape, including bytes absent in today's registry.
        sample = bytes(range(256))
        literal = module.byte_string(sample)
        for escape in (r"\0", r"\n", r'\"', r"\\", r"\xff"):
            self.assertIn(escape, literal)
        checks.append(f"assert_eq!({literal}, &{list(sample)});")
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / "prefixes.rs"
            program.write_text(
                declarations + "\nfn main() {\n" + "\n".join(checks) + "\n}",
                encoding="utf-8",
            )
            binary = program.with_suffix(".exe" if os.name == "nt" else "")
            subprocess.run(["rustc", "--edition=2024", program, "-o", binary], check=True)
            subprocess.run([binary], check=True)


class ClosedModelsTests(unittest.TestCase):
    def test_full_generation_rejects_unused_retired_reference(self):
        ref = "example.schema.json#/$defs/retired"
        self.bindings["references"][ref] = "crate::Retired"
        with self.assertRaisesRegex(ValueError, "unresolved closed-model reference: .*retired"):
            self.generate()
        generator = module.Generator(self.root, self.bindings)
        self.assertIn("out.rs", generator.generate({"out.rs"}))

    def test_dotted_suite_constant_preserves_exact_wire_value(self):
        self.schema = {"type": "string", "const": "ak.hpke_x25519_aead_chacha20poly1305.v1"}
        output = self.generate()
        self.assertIn('serde(rename = "ak.hpke_x25519_aead_chacha20poly1305.v1")', output)
        self.assertIn("AkHpkeX25519AeadChacha20poly1305V1,", output)
        self.schema = {"type": "string", "enum": ["ak.suite", "ak_suite"]}
        with self.assertRaisesRegex(ValueError, "duplicate Rust variant"):
            self.generate()

    def test_manifest_provides_match_actual_generated_declarations(self):
        entry = {'generator': 'closed-models', 'outputs': ['out.rs'], 'provides': ['Example']}
        module.validate_manifest_provides(self.bindings, {'entries': [entry]})
        for declared in ([], ['RetiredAlias'], ['Example', 'RetiredAlias'], ['Example', 'Example']):
            with self.assertRaisesRegex(ValueError, 'provides differ'):
                module.validate_manifest_provides(self.bindings, {'entries': [{**entry, 'provides': declared}]})
        with self.assertRaisesRegex(ValueError, 'no output'):
            module.validate_manifest_provides(self.bindings, {'entries': [{**entry, 'outputs': []}]})

    def test_two_schema_types_cannot_collapse_to_one_rust_name(self):
        self.bindings['families'][0]['types'].append({
            'name': 'Example', 'schema': 'another.schema.json'})
        with self.assertRaisesRegex(ValueError, 'duplicate Rust type name'):
            self.generate()

    def test_representation_cannot_emit_a_stale_wire_member(self):
        self.bindings['families'][0]['types'][0]['rust'] = {
            'signature':'pub struct Example',
            'attributes':['#[derive(serde::Serialize, serde::Deserialize)]'],
            'members':{
                'second':{'name':'old_second','visibility':'pub','type':'bool','attributes':[]},
                'first':{'name':'first','visibility':'pub','type':'Option<u8>','attributes':[]},
            },
        }
        with self.assertRaisesRegex(ValueError,'different wire member'):
            self.generate()
        self.bindings['families'][0]['types'][0]['rust']['members']['second']['name']='second'
        self.assertIn('pub second: bool',self.generate())

    def test_an_outcome_cannot_hide_a_response_or_current_state(self):
        self.bindings['families'][0]['types'][0]['name']='ExampleOutcome'
        with self.assertRaisesRegex(ValueError,'settled processing role'):
            self.generate()

    def test_scoped_identifier_adapter_follows_refs_and_stricter_siblings(self):
        profile = {"$defs": {"bounded": {"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^(?!ak:)"}}}
        (self.root / "profiles.schema.json").write_text(json.dumps(profile), encoding="utf-8")
        ref = "profiles.schema.json#/$defs/bounded"
        self.bindings["references"][ref] = "String"
        self.schema["properties"]["second"] = {"$ref": ref, "maxLength": 64}
        self.schema["properties"]["first"] = {"$ref": ref}
        output = self.generate()
        self.assertIn("deserialize_focus_identifier", output)
        self.assertIn("deserialize_optional_bounded_non_typed_identifier", output)
        self.assertNotIn("deserialize_non_null_optional", output)

    def test_reviewed_namespaced_const_variant_keeps_exact_wire_literal(self):
        self.schema = {"const": "ak.schema.private_plaintext.v1"}
        self.bindings["families"][0]["types"][0]["variant_names"] = {"ak.schema.private_plaintext.v1": "V1"}
        output = self.generate()
        self.assertIn('#[serde(rename = "ak.schema.private_plaintext.v1")]', output)
        self.assertIn("    V1,", output)
        self.bindings["families"][0]["types"][0]["variant_names"] = {"ak.schema.private_plaintext.v1": "bad::variant"}
        with self.assertRaisesRegex(ValueError, "invalid reviewed Rust variant"):
            self.generate()

    def test_indirect_timestamp_reference_keeps_canonical_timestamp_adapter(self):
        (self.root / "time.schema.json").write_text(json.dumps({"$defs": {"timestamp": {"type": "string"}}}), encoding="utf-8")
        (self.root / "alias.schema.json").write_text(json.dumps({"$ref": "time.schema.json#/$defs/timestamp"}), encoding="utf-8")
        self.bindings["references"]["alias.schema.json"] = "arkret_canonical::Timestamp"
        self.schema["properties"]["second"] = {"$ref": "alias.schema.json"}
        output = self.generate()
        self.assertIn("::canonical_timestamp", output)

    def test_agent_key_profile_reference_selects_the_full_vocabulary_adapter(self):
        profile = {"$defs": {"agent_key_id": {"type": "string", "minLength": 1, "maxLength": 256,
            "pattern": r"^(?!ak:)(?:did:[a-z0-9]+:[^\s#]+#[^\s#]+|[a-zA-Z0-9._:-]{1,256})(?![\s\S])"}}}
        (self.root / "event-payload.schema.json").write_text(json.dumps(profile), encoding="utf-8")
        ref = "event-payload.schema.json#/$defs/agent_key_id"
        self.bindings["references"][ref] = "String"
        self.schema["properties"]["second"] = {"$ref": ref}
        self.schema["properties"]["first"] = {"$ref": ref}
        output = self.generate()
        self.assertIn("deserialize_agent_key_identifier", output)
        self.assertIn("deserialize_optional_agent_key_identifier", output)
        self.assertNotIn("deserialize_bounded_non_typed_identifier", output)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.schema = {
            "type": "object", "additionalProperties": False,
            "required": ["second"],
            "properties": {"second": {"type": "boolean"}, "first": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}},
        }
        self.bindings = {"references": {}, "families": [{"output": "out.rs", "types": [{"name": "Example", "schema": "example.schema.json"}]}]}

    def generate(self):
        (self.root / "example.schema.json").write_text(json.dumps(self.schema), encoding="utf-8")
        return module.Generator(self.root, self.bindings).generate()["out.rs"]

    def test_field_order_presence_and_default_annotations(self):
        output = self.generate()
        self.assertLess(output.index("pub second"), output.index("pub first"))
        self.assertIn("pub first: Option<u8>", output)
        self.assertIn("deserialize_non_null_optional", output)
        self.assertNotIn("= 20", output)
        self.assertNotIn("sha256=", output)
        self.assertTrue(output.startswith("// @generated"))

    def test_unrelated_schema_metadata_leaves_output_unchanged(self):
        original = self.generate()
        self.schema["description"] = "Independently edited documentation."
        self.assertEqual(self.generate(), original)

    def test_selected_output_matches_full_generation_including_provenance(self):
        full = self.generate()
        selected = module.Generator(self.root, self.bindings).generate({"out.rs"})
        self.assertEqual(selected, {"out.rs": full})

    def test_selected_output_does_not_generate_an_unrelated_missing_schema(self):
        self.generate()
        self.bindings["families"].append({"output": "other.rs", "types": [
            {"name": "Other", "schema": "unavailable.schema.json"}
        ]})
        selected = module.Generator(self.root, self.bindings).generate({"out.rs"})
        self.assertEqual(set(selected), {"out.rs"})
        self.assertIn("Bindings: tools/closed-model-bindings.json", selected["out.rs"])
        with self.assertRaises(FileNotFoundError):
            module.Generator(self.root, self.bindings).generate()

    def test_local_generated_references_do_not_keep_qualified_reexports(self):
        self.schema["properties"]["first"] = {"$ref": "#/$defs/child"}
        self.schema["$defs"] = {"child": {"const": "child"}}
        child_schema = "example.schema.json#/$defs/child"
        self.bindings["references"][child_schema] = "crate::example::Child"
        self.bindings["families"][0]["types"].append({"name": "Child", "schema": child_schema})
        output = self.generate()
        self.assertIn("pub first: Option<Child>", output)
        self.assertNotIn("Option<crate::example::Child>", output)

        self.bindings["families"][0]["types"].pop()
        output = self.generate()
        self.assertIn("pub first: Option<crate::example::Child>", output)

    def test_string_const_and_partial_equality_representation(self):
        self.schema = {"const": "holder_session"}
        row = self.bindings["families"][0]["types"][0]
        row["eq"] = False
        output = self.generate()
        self.assertIn('serde(rename = "holder_session")', output)
        self.assertIn("HolderSession,", output)
        self.assertIn("PartialEq, serde::Serialize", output)
        self.assertNotIn("PartialEq, Eq,", output)
        self.schema = {"const": 42}
        with self.assertRaisesRegex(ValueError, "unsupported enum"):
            self.generate()

    def representation(self):
        row = self.bindings["families"][0]["types"][0]
        row["rust"] = {"signature": "pub struct Example", "attributes": ['#[derive(serde::Serialize, serde::Deserialize)]', '#[serde(deny_unknown_fields)]'], "members": {
            "first": {"name": "first", "type": "Option<u32>", "visibility": "pub", "attributes": []},
            "second": {"name": "second", "type": "bool", "visibility": "pub", "attributes": ['#[serde(default)]']}}}
        self.bindings["families"][0]["inline"] = True
        return row["rust"]

    def test_representation_schema_owns_order_presence_and_member_set(self):
        rust = self.representation()
        output = self.generate()
        self.assertLess(output.index("pub second"), output.index("pub first"))
        self.assertNotIn("#[serde(default)]", output)
        self.assertIn("deserialize_non_null_optional", output)
        self.assertNotIn("//!", output)
        rust["members"]["invented"] = rust["members"]["first"]
        with self.assertRaisesRegex(ValueError, "member set drifted"):
            self.generate()

    def test_representation_required_nullable_rejects_absence(self):
        rust = self.representation()
        self.schema["required"].append("first")
        self.schema["properties"]["first"] = {"type": ["integer", "null"]}
        rust["members"]["first"]["attributes"] = ['#[serde(default)]']
        output = self.generate()
        self.assertIn("deserialize_required_nullable", output)
        self.assertNotIn("default", output)

    def test_representation_cannot_omit_a_required_member(self):
        rust = self.representation()
        self.schema["required"].append("first")
        self.schema["properties"]["first"] = {"type": ["integer", "null"]}
        rust["members"]["first"]["attributes"] = ['#[serde(skip_serializing_if = "Option::is_none")]']
        with self.assertRaisesRegex(ValueError, "required member cannot be omitted"):
            self.generate()

    def test_representation_enforces_schema_closedness_for_derived_decoder(self):
        rust = self.representation()
        rust["attributes"] = ['#[derive(serde::Serialize, serde::Deserialize)]']
        self.assertIn("#[serde(deny_unknown_fields)]", self.generate())

    def test_representation_free_json_and_nullable_union_keep_null(self):
        rust = self.representation()
        for shape in ({}, {"anyOf": [{"type": "string"}, {"type": "null"}]}):
            self.schema["properties"]["first"] = shape
            rust["members"]["first"]["type"] = "Option<serde_json::Value>"
            self.assertNotIn("deserialize_non_null_optional", self.generate())

    def test_representation_nullable_presence_selects_one_shared_value_owner(self):
        rust = self.representation()
        self.schema["properties"]["first"] = {"anyOf": [{"type": "string"}, {"type": "null"}]}
        rust["members"]["first"]["type"] = "Option<Option<String>>"
        output = self.generate()
        self.assertIn("deserialize_optional_value_preserving_null", output)
        self.assertNotIn("deserialize_non_null_optional", output)
        rust["members"]["first"]["attributes"] = [
            '#[serde(default, deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]'
        ]
        output = self.generate()
        self.assertIn("deserialize_optional_value_preserving_null", output)
        self.assertNotIn("deserialize_non_null_optional", output)
        rust["members"]["first"]["attributes"] = []
        rust["members"]["first"]["type"] = "Option<serde_json::Value>"
        self.schema["properties"]["first"] = {}
        self.assertIn("deserialize_optional_value_preserving_null", self.generate())
        self.schema["properties"]["first"] = {"type": "object"}
        output = self.generate()
        self.assertNotIn("deserialize_optional_value_preserving_null", output)
        self.assertIn("deserialize_non_null_optional", output)

    def test_referenced_nullable_inner_value_keeps_outer_presence(self):
        (self.root / "nullable.schema.json").write_text(
            json.dumps({"type": ["string", "null"]}), encoding="utf-8")
        self.bindings["references"]["nullable.schema.json"] = "Option<String>"
        self.schema["properties"]["first"] = {"$ref": "nullable.schema.json"}
        output = self.generate()
        self.assertIn("pub first: Option<Option<String>>", output)
        self.assertIn("deserialize_optional_value_preserving_null", output)
        self.assertNotIn("deserialize_non_null_optional", output)

    def test_nullable_custom_timestamp_and_tristate_codecs_remain_owned(self):
        rust = self.representation()
        self.schema["properties"]["first"] = {"type": ["string", "null"]}
        for required, typ, attr in (
            (True, "Option<arkret_canonical::Timestamp>", '#[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]'),
            (False, "Option<Option<String>>", '#[serde(default, deserialize_with = "deserialize_present_nullable")]'),
        ):
            rust["members"]["first"]["type"] = typ
            rust["members"]["first"]["attributes"] = [attr]
            self.schema["required"] = ["second"]
            if required:
                # A single Option cannot preserve absent, null and a timestamp.
                with self.assertRaisesRegex(ValueError, "invalid presence binding"):
                    self.generate()
                self.schema["required"].append("first")
            output = self.generate()
            self.assertIn(attr, output)
            self.assertNotIn("deserialize_optional_value_preserving_null", output)
            self.assertNotIn("deserialize_non_null_optional", output)

    def test_representation_non_null_timestamp_keeps_canonical_adapter(self):
        rust = self.representation()
        self.schema["properties"]["first"] = {"type": "string"}
        rust["members"]["first"]["type"] = "Option<arkret_canonical::Timestamp>"
        rust["members"]["first"]["attributes"] = ['#[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]']
        output = self.generate()
        self.assertIn("deserialize_non_null_optional_timestamp", output)
        self.assertIn("serialize_optional_canonical_timestamp", output)

    def test_null_applicability_requires_exactly_one_union_branch(self):
        generator = module.Generator(self.root, self.bindings)
        for shape, expected in (
            (True, True), (False, False),
            ({"oneOf": [{}, {"type": "null"}]}, False),
            ({"oneOf": [{"type": "string"}, {"type": "null"}]}, True),
            ({"anyOf": [{}, {"type": "null"}]}, True),
            ({"not": {"const": None}}, False),
            ({"if": {"type": "null"}, "then": False, "else": True}, False),
            ({"if": {"type": "string"}, "then": False, "else": True}, True),
        ):
            with self.subTest(shape=shape):
                self.assertEqual(generator.nullable(shape, "example.schema.json"), expected)

    def test_null_applicability_retains_reference_siblings_and_rejects_cycles(self):
        (self.root / "target.schema.json").write_text('{}', encoding="utf-8")
        generator = module.Generator(self.root, self.bindings)
        self.assertFalse(generator.nullable(
            {"$ref": "target.schema.json", "not": {"const": None}}, "example.schema.json"))
        (self.root / "cycle.schema.json").write_text('{"$ref":"cycle.schema.json"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "cyclic null applicability"):
            generator.nullable({"$ref": "cycle.schema.json"}, "example.schema.json")

    def test_representation_root_ref_and_composition_track_dependencies(self):
        self.representation()
        (self.root / "target.schema.json").write_text(json.dumps(self.schema), encoding="utf-8")
        self.schema = {"$ref": "target.schema.json"}
        output = self.generate()
        self.assertIn("Input: schemas/target.schema.json", output)
        self.assertIn("pub first", output)

    def test_rejects_unknown_structural_composition(self):
        for keyword, value in (("oneOf", []), ("allOf", []), ("patternProperties", {}), ("dependentSchemas", {})):
            with self.subTest(keyword=keyword):
                original = copy.deepcopy(self.schema)
                self.schema[keyword] = value
                with self.assertRaises(ValueError):
                    self.generate()
                self.schema = original

    def test_rejects_unbound_refs_nullable_and_open_objects(self):
        for shape in ({"$ref": "other.schema.json"}, {"type": ["string", "null"]}, {"type": "object"}):
            self.schema["properties"]["first"] = shape
            with self.assertRaises(ValueError):
                self.generate()
        self.schema["additionalProperties"] = True
        with self.assertRaises(ValueError):
            self.generate()

    def test_rejects_path_escape(self):
        with self.assertRaisesRegex(ValueError, "escapes root"):
            module.Generator(self.root, self.bindings).node("../outside.schema.json")

    def test_inline_state_union_requires_a_closed_distinct_required_discriminator(self):
        self.schema = {"oneOf": [
            {"type": "object", "additionalProperties": False, "required": ["state"],
             "properties": {"state": {"const": "never_written"}}},
            {"type": "object", "additionalProperties": False, "required": ["state", "revision"],
             "properties": {"state": {"const": "present"}, "revision": {"type": "string"}}},
        ]}
        output = self.generate()
        self.assertIn('serde(tag = "state", deny_unknown_fields)', output)
        self.assertIn('NeverWritten {', output)
        self.assertIn('revision: String', output)
        for change in ("duplicate", "optional", "open", "composition"):
            original = copy.deepcopy(self.schema)
            branch = self.schema["oneOf"][1]
            if change == "duplicate":
                branch["properties"]["state"]["const"] = "never_written"
            elif change == "optional":
                branch["required"] = ["revision"]
            elif change == "open":
                branch["additionalProperties"] = True
            else:
                branch["not"] = {}
            with self.assertRaises(ValueError):
                self.generate()
            self.schema = original

    def test_inline_finite_state_branch_preserves_all_tags_and_shared_fields(self):
        self.schema = {"oneOf": [
            {"type": "object", "additionalProperties": False, "required": ["state", "root"],
             "properties": {"state": {"const": "rekeyed"}, "root": {"type": "string"}}},
            {"type": "object", "additionalProperties": False, "required": ["state", "proof"],
             "properties": {"state": {"enum": ["removed", "terminated"]}, "proof": {"type": "string"}}},
        ]}
        output = self.generate()
        self.assertIn('Rekeyed {\n        root: String,', output)
        for tag in ("Removed", "Terminated"):
            self.assertIn(tag + ' {\n        proof: String,', output)
        self.assertNotIn('state:', output)
        original = copy.deepcopy(self.schema)
        for values in (["rekeyed", "removed"], ["removed", "removed"], [], ["removed", 7]):
            with self.subTest(values=values):
                self.schema = copy.deepcopy(original)
                self.schema["oneOf"][1]["properties"]["state"]["enum"] = values
                with self.assertRaises(ValueError):
                    self.generate()
        self.schema = copy.deepcopy(original)
        self.schema["oneOf"][1]["properties"]["state"]["enum"] = ["a_b", "aB"]
        with self.assertRaisesRegex(ValueError, "duplicate Rust variant"):
            self.generate()

    def test_conditional_state_union_cannot_mix_retirement_evidence(self):
        self.schema = {
            "type": "object", "additionalProperties": False,
            "required": ["state", "scope"],
            "properties": {
                "state": {"enum": ["removed", "terminated"]}, "scope": {"type": "string"},
                "absence": {"type": "string"}, "terminal": {"type": "string"},
            },
            "allOf": [{
                "if": {"properties": {"state": {"const": "removed"}}, "required": ["state"]},
                "then": {"required": ["absence"], "not": {"required": ["terminal"]}},
                "else": {"required": ["terminal"], "not": {"required": ["absence"]}},
            }],
        }
        self.schema["properties"]["epoch"] = {"$ref": "decimal-integers.schema.json#/$defs/uint64_decimal"}
        self.schema["required"].append("epoch")
        (self.root / "decimal-integers.schema.json").write_text(json.dumps({
            "$defs": {"uint64_decimal": {"type": "string"}}
        }), encoding="utf-8")
        output = self.generate()
        self.assertEqual(output.count('serde(with = "arkret_canonical::serde_helpers::uint64_decimal")'), 2)
        self.assertIn('Removed {\n        scope: String,\n        absence: String,', output)
        self.assertIn('Terminated {\n        scope: String,\n        terminal: String,', output)
        self.assertNotIn('Option<', output)
        original = copy.deepcopy(self.schema)
        del self.schema["properties"]["absence"]
        del self.schema["allOf"][0]["then"]["required"]
        del self.schema["allOf"][0]["else"]["not"]
        output = self.generate()
        self.assertEqual(output.count("terminal: String,"), 1)
        self.assertNotIn("absence:", output)
        self.assertNotIn("Option<", output)
        for change in ("extra_field", "missing_forbidden", "overlapping_required", "wrong_tag", "root_constraint"):
            with self.subTest(change=change):
                self.schema = copy.deepcopy(original)
                if change == "extra_field":
                    self.schema["properties"]["unknown"] = {"type": "string"}
                elif change == "missing_forbidden":
                    self.schema["allOf"][0]["then"].pop("not")
                elif change == "overlapping_required":
                    self.schema["allOf"][0]["else"]["required"] = ["absence"]
                elif change == "wrong_tag":
                    self.schema["allOf"][0]["if"]["properties"]["state"]["const"] = "unregistered"
                else:
                    self.schema["not"] = {}
                with self.assertRaisesRegex(ValueError, 'unsupported object composition'):
                    self.generate()

    def test_named_inline_union_cannot_broaden_closed_branch_membership(self):
        self.schema = {"oneOf": [
            {"type": "object", "additionalProperties": False, "required": ["state"],
             "properties": {"state": {"const": "pending"}}},
            {"type": "object", "additionalProperties": False, "required": ["cleanup"],
             "properties": {"cleanup": {"type": "string"}}},
        ]}
        row = self.bindings["families"][0]["types"][0]
        row['branch_variants'] = ['Pending', 'Retired']
        # Named branches use real schema-pointer identities, never field lists
        # supplied by a Rust binding or a permissive serde_json::Value branch.
        for index, name in enumerate(['PendingBody', 'RetiredBody']):
            self.bindings['references'][f'example.schema.json#/oneOf/{index}'] = name
        output = self.generate()
        self.assertIn('Pending(PendingBody)', output)
        self.assertIn('Retired(RetiredBody)', output)
        self.schema['oneOf'][1]['required'] = []
        with self.assertRaisesRegex(ValueError, 'distinct closed required branch types'):
            self.generate()

    def test_union_requires_disjoint_closed_required_kind(self):
        self.schema = {"oneOf": [{"$ref": "#/$defs/left"}, {"$ref": "#/$defs/right"}], "$defs": {}}
        for name in ("left", "right"):
            self.schema["$defs"][name] = {"type": "object", "additionalProperties": False, "required": ["kind"], "properties": {"kind": {"const": name}}}
            self.bindings["references"][f"example.schema.json#/$defs/{name}"] = name.title()
        output = self.generate()
        self.assertIn("Left(Left)", output)
        self.assertIn("Right(Right)", output)
        for change in ("duplicate_kind", "optional_kind", "open_branch"):
            original = copy.deepcopy(self.schema)
            if change == "duplicate_kind":
                self.schema["$defs"]["right"]["properties"]["kind"]["const"] = "left"
            elif change == "optional_kind":
                self.schema["$defs"]["right"]["required"] = []
            else:
                self.schema["$defs"]["right"]["additionalProperties"] = True
            with self.assertRaises(ValueError):
                self.generate()
            self.schema = original
        self.bindings["families"][0]["types"][0]["schema"] = "../example.schema.json"
        with self.assertRaises(ValueError):
            self.generate()

    def test_doc_cache_preserves_inputs_across_families_and_order(self):
        shared = {"$defs": {"shared_id": {"type": "string", "minLength": 1}}}
        (self.root / "shared.schema.json").write_text(json.dumps(shared), encoding="utf-8")
        first = {
            "type": "object",
            "additionalProperties": False,
            "required": ["id"],
            "properties": {"id": {"$ref": "shared.schema.json#/$defs/shared_id"}},
        }
        second = {
            "type": "object",
            "additionalProperties": False,
            "required": ["other_id"],
            "properties": {"other_id": {"$ref": "shared.schema.json#/$defs/shared_id"}},
        }
        (self.root / "first.schema.json").write_text(json.dumps(first), encoding="utf-8")
        (self.root / "second.schema.json").write_text(json.dumps(second), encoding="utf-8")
        bindings = {
            "references": {"shared.schema.json#/$defs/shared_id": "String"},
            "families": [
                {"output": "first.rs", "types": [{"name": "First", "schema": "first.schema.json"}]},
                {"output": "second.rs", "types": [{"name": "Second", "schema": "second.schema.json"}]},
            ],
        }
        gen_forward = module.Generator(self.root, copy.deepcopy(bindings))
        out_forward = gen_forward.generate()
        bindings_rev = copy.deepcopy(bindings)
        bindings_rev["families"].reverse()
        gen_reverse = module.Generator(self.root, bindings_rev)
        out_reverse = gen_reverse.generate()
        self.assertEqual(out_forward, out_reverse)
        self.assertEqual(gen_forward.output_inputs["first.rs"], {"schemas/first.schema.json", "schemas/shared.schema.json"})
        self.assertEqual(gen_forward.output_inputs["second.rs"], {"schemas/second.schema.json", "schemas/shared.schema.json"})
        self.assertEqual(gen_forward.output_inputs, gen_reverse.output_inputs)

    def test_selected_sibling_still_checks_reads_but_allows_other_dependencies(self):
        entry = {"generator": "closed-models", "outputs": ["a.rs", "b.rs"],
                 "artifacts": ["a.json"], "transitive_artifacts": ["b.json"]}
        manifest = {"entries": [entry]}
        reads = {"a.rs": {"a.json"}}
        module.validate_manifest_dependencies(manifest, reads)
        reads["a.rs"].add("undeclared.json")
        with self.assertRaisesRegex(ValueError, "undeclared.json"):
            module.validate_manifest_dependencies(manifest, reads)
        entry["transitive_artifacts"].append("a.json")
        with self.assertRaisesRegex(ValueError, "repeats root"):
            module.validate_manifest_dependencies(manifest, reads)

    def test_validate_manifest_dependencies_detects_missing_overlap_and_stale(self):
        output_inputs = {"out.rs": {"schemas/root.schema.json", "schemas/common.schema.json"}}
        valid_manifest = {
            "entries": [{
                "generator": "closed-models",
                "outputs": ["out.rs"],
                "artifacts": ["schemas/root.schema.json"],
                "transitive_artifacts": ["schemas/common.schema.json"],
            }]
        }
        module.validate_manifest_dependencies(valid_manifest, output_inputs)

        missing_manifest = copy.deepcopy(valid_manifest)
        missing_manifest["entries"][0]["transitive_artifacts"] = []
        with self.assertRaisesRegex(ValueError, "undeclared artifact inputs"):
            module.validate_manifest_dependencies(missing_manifest, output_inputs)

        overlap_manifest = copy.deepcopy(valid_manifest)
        overlap_manifest["entries"][0]["transitive_artifacts"] = ["schemas/root.schema.json", "schemas/common.schema.json"]
        with self.assertRaisesRegex(ValueError, "repeats root artifacts"):
            module.validate_manifest_dependencies(overlap_manifest, output_inputs)

        stale_manifest = copy.deepcopy(valid_manifest)
        stale_manifest["entries"][0]["transitive_artifacts"] = ["schemas/common.schema.json", "schemas/unused.schema.json"]
        with self.assertRaisesRegex(ValueError, "unread transitive_artifacts"):
            module.validate_manifest_dependencies(stale_manifest, output_inputs)

    def test_explicit_state_write_indices_independent_of_output_filename(self):
        registry_dir = self.root.parent / "registry"
        registry_dir.mkdir(exist_ok=True)
        (registry_dir / "contract-registry.json").write_text(
            json.dumps({
                "event_kind_registry": {
                    "event_kinds": [{
                        "event_kind": "ak.call.state",
                        "state_writes": [
                            {"state_family": "call_roster"},
                            {"state_family": "call_moderation"},
                        ],
                    }]
                }
            }),
            encoding="utf-8",
        )
        self.bindings["families"][0]["output"] = "renamed_calls.rs"
        self.bindings["families"][0]["state_write_indices"] = {
            "event_kind": "ak.call.state",
            "state_families": ["call_roster", "call_moderation"],
        }
        (self.root / "example.schema.json").write_text(json.dumps(self.schema), encoding="utf-8")
        gen = module.Generator(self.root, self.bindings)
        output = gen.generate()["renamed_calls.rs"]
        self.assertIn("pub const CALL_ROSTER_WRITE_INDEX: usize = 0;", output)
        self.assertIn("pub const CALL_MODERATION_WRITE_INDEX: usize = 1;", output)
        self.assertIn("// Input: registry/contract-registry.json", output)
        self.assertIn("registry/contract-registry.json", gen.output_inputs["renamed_calls.rs"])


if __name__ == "__main__":
    unittest.main()
