#!/usr/bin/env python3

import json
import tempfile
import unittest
from pathlib import Path

from test_kit_production_gate import audit


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class TestKitProductionGateTests(unittest.TestCase):
    def test_archived_manifests_are_not_live_source_but_new_repositories_are(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = '[package]\nname = "archive"\n[dependencies]\narkret-test-kit = "0.3.0"\n'
            for path in ("cowork/evidence/source/Cargo.toml", ".codex-tmp/frozen/Cargo.toml",
                         "cotest/artifacts/frozen/conflicted/Cargo.toml"):
                write(root / path, manifest)
            write(root / 'cotest/artifacts/broken/Cargo.toml', '<<<<<<< archived conflict')
            self.assertEqual(audit(root, root / "absent.json"), [])
            write(root / "new-service/crates/worker/Cargo.toml", manifest)
            errors = audit(root, root / "absent.json")
            self.assertEqual(len(errors), 1)
            self.assertIn("new-service/crates/worker/Cargo.toml", errors[0])

    def test_fixture_derivation_cannot_return_to_signatures(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(root / "sdk/signatures/Cargo.toml", '[package]\nname = "arkret-signatures"\n')
            write(root / "sdk/signatures/src/lib.rs", 'pub use helper::development_signing_key;\n')
            errors = audit(root, root / "absent.json")
            self.assertTrue(any("belongs to arkret-test-kit" in error for error in errors))
            write(root / "sdk/signatures/src/lib.rs", 'pub fn from_seed() {}\n')
            self.assertEqual(audit(root, root / "absent.json"), [])
            write(root / "sdk/signatures/src/helper.rs", 'pub fn development_signing_key_seed() {}\n')
            self.assertTrue(audit(root, root / "absent.json"))

    def test_signatures_source_scan_cannot_be_empty(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(root / "sdk/signatures/Cargo.toml", '[package]\nname = "arkret-signatures"\n')
            self.assertTrue(any("scan is empty" in error for error in audit(root, root / "absent.json")))

    def test_clock_is_only_reachable_from_conformance_features(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "service/Cargo.toml"
            manifest = ('[package]\nname = "service"\n[dependencies]\n'
                        'clock = { package = "arkret-canonical", version = "0.3.0" }\n'
                        '[features]\nconformance-harness = ["clock/conformance-clock"]\n')
            write(path, manifest)
            self.assertEqual(audit(root, root / "absent.json"), [])
            write(path, manifest + 'default = ["conformance-harness"]\n')
            self.assertIn("conformance-clock", audit(root, root / "absent.json")[0])

    def test_a_production_dependency_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(
                root / "service" / "Cargo.toml",
                '[package]\nname = "service"\n\n[dependencies]\narkret-test-kit = { path = "../x" }\n',
            )
            errors = audit(root, root / "absent.json")
        self.assertEqual(len(errors), 1)
        self.assertIn("service/Cargo.toml declares arkret-test-kit", errors[0])

    def test_schema_engine_cannot_return_through_a_build_alias(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(root / "service/Cargo.toml", """
[package]
name = "service"
[build-dependencies]
validator = { package = "jsonschema", version = "0.60" }
""")
            errors = audit(root, root / "absent.json")
            self.assertEqual(len(errors), 1)
            self.assertIn("declares jsonschema", errors[0])

    def test_a_dev_dependency_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(
                root / "service" / "Cargo.toml",
                '[package]\nname = "service"\n\n[dev-dependencies]\narkret-test-kit = { path = "../x" }\n',
            )
            self.assertEqual(audit(root, root / "absent.json"), [])

    def test_an_optional_dependency_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(
                root / "service" / "Cargo.toml",
                '[package]\nname = "service"\n\n[dependencies]\n'
                'arkret-test-kit = { path = "../x", optional = true }\n',
            )
            self.assertEqual(audit(root, root / "absent.json"), [])

    def test_default_features_cannot_activate_optional_test_kit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "service/Cargo.toml"
            for edge in ('dep:arkret-test-kit', 'arkret-test-kit', 'arkret-test-kit/fixture'):
                write(manifest, '[package]\nname = "service"\n[dependencies]\n'
                      'arkret-test-kit = { path = "../x", optional = true }\n'
                      '[features]\ndefault = ["nested"]\nnested = ["test-support"]\n'
                      f'test-support = ["{edge}"]\n')
                self.assertTrue(audit(root, root / "absent.json"))
            write(manifest, '[package]\nname = "service"\n[dependencies]\n'
                  'arkret-test-kit = { path = "../x", optional = true }\n'
                  '[features]\ndefault = ["arkret-test-kit?/fixture"]\n'
                  'test-support = ["dep:arkret-test-kit"]\n')
            self.assertEqual(audit(root, root / "absent.json"), [])

    def test_workspace_aliases_and_forwarded_features(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(root / "Cargo.toml", """
[workspace]
members = ["app", "shared"]
[workspace.dependencies]
oracle = { package = "arkret-schema-conformance", version = "0.3" }
""")
            write(root / "shared/Cargo.toml", """
[package]
name = "shared"
[features]
test-support = ["dep:oracle"]
[dependencies]
oracle = { workspace = true, optional = true }
""")
            manifest = root / "app/Cargo.toml"
            app = """
[package]
name = "app"
[dependencies]
core = { package = "shared", path = "../shared", optional = true }
[features]
native = ["core?/test-support"]
"""
            write(manifest, app)
            self.assertEqual(audit(root, root / "absent.json"), [])
            write(manifest, app + 'local = ["dep:core"]')
            self.assertTrue(audit(root, root / "absent.json"))
            write(manifest, app + '\n[build-dependencies]\noracle.workspace = true')
            self.assertIn("arkret-schema-conformance", audit(root, root / "absent.json")[0])

    def test_a_workspace_dependency_table_alone_links_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(
                root / "Cargo.toml",
                '[workspace]\nmembers = []\n\n[workspace.dependencies]\n'
                'arkret-test-kit = { path = "crates/test-kit" }\n',
            )
            self.assertEqual(audit(root, root / "absent.json"), [])

    def test_a_recorded_harness_decision_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(
                root / "harness" / "Cargo.toml",
                '[package]\nname = "harness"\n\n[dependencies]\narkret-test-kit = { path = "../x" }\n',
            )
            decisions = root / "decisions.json"
            decisions.write_text(
                json.dumps(
                    {
                        "decisions": [
                            {
                                "manifest": "harness/Cargo.toml",
                                "rationale": "this crate is itself the conformance harness and has no production build",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(audit(root, decisions), [])

    def test_a_stale_decision_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(root / "harness" / "Cargo.toml", '[package]\nname = "harness"\n')
            decisions = root / "decisions.json"
            decisions.write_text(
                json.dumps(
                    {
                        "decisions": [
                            {
                                "manifest": "harness/Cargo.toml",
                                "rationale": "this crate is itself the conformance harness and has no production build",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            errors = audit(root, decisions)
        self.assertEqual(len(errors), 1)
        self.assertIn("stale decision for harness/Cargo.toml", errors[0])

    def test_absent_repository_is_not_a_stale_decision_in_partial_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            decisions = root / "decisions.json"
            decisions.write_text(json.dumps({"decisions": [{
                "manifest": "harness/Cargo.toml",
                "rationale": "this crate is itself a conformance harness without a production build",
            }]}), encoding="utf-8")
            self.assertEqual(audit(root, decisions), [])
            (root / "harness").mkdir()
            self.assertTrue(audit(root, decisions))

    def test_a_thin_rationale_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            decisions = root / "decisions.json"
            decisions.write_text(
                json.dumps(
                    {
                        "decisions": [{"manifest": "harness/Cargo.toml", "rationale": "tests"}],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                audit(root, decisions)


if __name__ == "__main__":
    unittest.main()
