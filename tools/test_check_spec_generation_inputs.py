import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


TOOL = Path(__file__).with_name("check-spec-generation-inputs.py")
SPEC = importlib.util.spec_from_file_location("check_spec_generation_inputs", TOOL)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class GenerationInputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "registry").mkdir()
        self.manifest = self.root / "sdk-manifest.json"
        self.registry_manifest = self.root / "registry/registry-manifest.json"
        self.registry_input = self.root / "registry/canonical.json"
        self.write_json(self.registry_input, {})
        self.write_json(
            self.registry_manifest,
            {
                "registries": [
                    {
                        "file": "registry/canonical.json",
                        "source_role": "canonical",
                            }
                ],
            },
        )
        self.write_json(self.manifest, {"entries": [{"outputs": ["crates/example/src/out.rs"], "artifacts": ["registry/canonical.json"]}]})

    @staticmethod
    def write_json(path, value):
        path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8", newline="\n")

    def check(self):
        MODULE.check_inputs(self.root, self.manifest)

    def test_canonical_registry_is_accepted(self):
        self.check()

    def test_noncanonical_artifact_line_endings_fail_without_rewriting_source(self):
        canonical = self.registry_input.read_bytes()
        for ending in (b"\r\n", b"\r"):
            with self.subTest(ending=ending):
                source = canonical.replace(b"\n", ending)
                self.assertNotEqual(hashlib.sha256(source).digest(), hashlib.sha256(canonical).digest())
                self.registry_input.write_bytes(source)
                with self.assertRaisesRegex(ValueError, r"canonical\.json.*Git eol=lf"):
                    self.check()
                self.assertEqual(self.registry_input.read_bytes(), source)
        self.registry_input.write_bytes(canonical)
        self.check()

    def test_registry_manifest_also_requires_original_lf_bytes(self):
        source = self.registry_manifest.read_bytes().replace(b"\n", b"\r\n")
        self.registry_manifest.write_bytes(source)
        with self.assertRaisesRegex(ValueError, r"registry-manifest\.json.*Git eol=lf"):
            self.check()
        self.assertEqual(self.registry_manifest.read_bytes(), source)

    def test_escaped_payload_carriage_return_is_not_an_artifact_line_ending(self):
        self.write_json(self.registry_input, {"payload": "a\r\nb"})
        source = self.registry_input.read_bytes()
        self.assertNotIn(b"\r", source)
        self.check()
        self.assertEqual(self.registry_input.read_bytes(), source)

    def test_non_registry_json_inputs_require_lf_too(self):
        source = b'{\r\n  "payload": true\r\n}\r\n'
        artifact = self.root / "schema.json"
        artifact.write_bytes(source)
        self.write_json(self.manifest, {"entries": [{"outputs": ["crates/example/src/out.rs"], "artifacts": ["schema.json"]}]})
        with self.assertRaisesRegex(ValueError, r"schema\.json.*Git eol=lf"):
            self.check()
        self.assertEqual(artifact.read_bytes(), source)

    def test_derived_registry_role_is_rejected(self):
        value = json.loads(self.registry_manifest.read_text())
        value["registries"][0]["source_role"] = "generated"
        self.write_json(self.registry_manifest, value)
        with self.assertRaisesRegex(ValueError, "derived registry"):
            self.check()

    def test_unregistered_registry_is_rejected(self):
        value = json.loads(self.registry_manifest.read_text())
        value["registries"] = []
        self.write_json(self.registry_manifest, value)
        with self.assertRaisesRegex(ValueError, "unregistered registry"):
            self.check()

    def test_unmatched_or_escaping_input_is_rejected(self):
        for path, reason in (("registry/missing.json", "matches no file"), ("../outside.json", "escapes artifacts root")):
            with self.subTest(path=path):
                self.write_json(self.manifest, {"entries": [{"outputs": ["crates/example/src/out.rs"], "artifacts": [path]}]})
                with self.assertRaisesRegex(ValueError, reason):
                    self.check()

    def test_output_paths_are_portable_and_confined(self):
        for path in ("../out.rs", "crates/../out.rs", "/crates/a/out.rs", "crates/a/log.txt",
                     "crates/a//out.rs", r"crates\a\out.rs", "crates/a/out.rs:stream"):
            with self.subTest(path=path):
                self.write_json(self.manifest, {"entries": [{"outputs": [path]}]})
                with self.assertRaisesRegex(ValueError, "invalid generation output"):
                    self.check()

    def test_outputs_cannot_alias_across_entries_on_windows(self):
        self.write_json(self.manifest, {"entries": [{"outputs": ["crates/a/src/out.rs"]},
                                                    {"outputs": ["crates/A/src/out.rs"]}]})
        with self.assertRaisesRegex(ValueError, "duplicate generation output"):
            self.check()

    def test_empty_outputs_entry_is_rejected(self):
        self.write_json(
            self.manifest,
            {"entries": [{"owner": "arkret-state", "generator": "spec-codegen", "outputs": [], "artifacts": ["registry/canonical.json"]}]},
        )
        with self.assertRaisesRegex(ValueError, "empty outputs"):
            self.check()

    def test_transitive_artifacts_are_validated(self):
        self.write_json(
            self.manifest,
            {"entries": [{"outputs": ["crates/example/src/out.rs"], "artifacts": ["registry/canonical.json"], "transitive_artifacts": ["registry/missing.json"]}]},
        )
        with self.assertRaisesRegex(ValueError, "matches no file"):
            self.check()


if __name__ == "__main__":
    unittest.main()
