import importlib.util
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = REPO_ROOT / "tools" / "wire_value_audit.py"
SPEC = importlib.util.spec_from_file_location("wire_value_audit", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
AUDIT = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = AUDIT
SPEC.loader.exec_module(AUDIT)


class WireValueAuditTests(unittest.TestCase):
    def test_restricted_dictionary_does_not_open_closed_models(self) -> None:
        resolver = AUDIT.SchemaResolver(REPO_ROOT)
        node = {
            "type": "object", "additionalProperties": False, "maxProperties": 32,
            "patternProperties": {"^x_[a-z]+$": {"type": "string"}},
        }
        self.assertEqual(resolver.classify_node(MODULE_PATH, node), "pattern_map")
        for change in ({"required": ["id"]}, {"patternProperties": {}},
                       {"patternProperties": {"^x_": {}}}, {"maxProperties": None}):
            self.assertEqual(resolver.classify_node(MODULE_PATH, node | change), "closed")

    def test_restricted_visibility_functions_use_parameter_parenthesis(self) -> None:
        source = textwrap.dedent(
            """
            use serde_json::Value;

            pub(super) fn validate_super(kind: &str, payload: &Value) {}
            pub(crate) fn validate_crate(kind: &str, payload: &Value) {}
            pub(in crate::nested) fn validate_in(kind: &str, payload: &Value) {}
            pub(crate) fn context_is_not_a_discriminator(state: &AppState, payload: &Value) {}
            """
        )
        with tempfile.TemporaryDirectory() as temporary:
            repository_root = Path(temporary)
            path = repository_root / "visibility.rs"
            path.write_text(source, encoding="utf-8")
            findings = AUDIT.scan_dynamic_file(path, repository_root, "fixture")

        paired_symbols = {
            finding.symbol
            for finding in findings
            if finding.category == "paired_api"
        }
        self.assertEqual(
            paired_symbols,
            {"validate_super", "validate_crate", "validate_in"},
        )

    def test_index_comparison_is_not_a_mutation(self) -> None:
        source = 'row["value"] == expected; row["kind"] => arm; row["body"] = replacement;'
        self.assertEqual(
            [(operation, field) for _, operation, field in AUDIT.mutation_evidence(source)],
            [("index_assign", "body")],
        )

    def test_nested_generic_functions_own_their_mutations(self) -> None:
        source = textwrap.dedent(
            """
            fn serialize<S>(serializer: S) {}
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) {
                object.remove("value");
            }
            fn project<T: Into<Vec<String>>>(kind: &str, payload: &Value) {}
            fn declaration<T>();
            fn after(kind: &str, payload: &Value) {}
            """
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "generic.rs"
            path.write_text(source, encoding="utf-8")
            findings = AUDIT.scan_dynamic_file(path, root, "fixture")
        self.assertEqual(
            {finding.symbol for finding in findings if finding.category == "json_path_mutation"},
            {"deserialize"},
        )
        self.assertEqual(
            {finding.symbol for finding in findings if finding.category == "paired_api"},
            {"project", "after"},
        )

    def test_gitignored_generated_output_is_not_production_source(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            generated = root / "tools" / "spec-struct-proto" / "out"
            generated.mkdir(parents=True)
            (generated / "generated.rs").write_text("", encoding="utf-8")
            tracked = root / "tools" / "spec-struct-proto" / "src"
            tracked.mkdir(parents=True)
            (tracked / "tracked.rs").write_text("", encoding="utf-8")
            found = {
                path.relative_to(root).as_posix()
                for path in AUDIT.production_rust_files(root)
            }
        self.assertEqual(found, {"tools/spec-struct-proto/src/tracked.rs"})

    def test_root_artifacts_are_excluded_but_production_artifact_modules_are_checked(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative, name in [
                ("artifacts/checkpoint/before/crates/wire/src/lib.rs", "FrozenBackup"),
                ("crates/wire/src/artifacts/live.rs", "LiveArtifact"),
                ("crates/wire/src/lib.rs", "NewWire"),
            ]:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    f"pub struct {name} {{ pub payload: serde_json::Value }}\n"
                    f"pub fn make_{name}(kind: &str, payload: &serde_json::Value) {{ "
                    'let value = serde_json::json!({"kind":kind,"payload":payload}); }\n',
                    encoding="utf-8",
                )
            fields = AUDIT.scan_fields(root)
            dynamic = AUDIT.scan_dynamic_findings(root)
            self.assertEqual(
                {field.struct_name for field in fields}, {"LiveArtifact", "NewWire"}
            )
            self.assertTrue(dynamic)
            self.assertFalse(any("FrozenBackup" in finding.symbol for finding in dynamic))
            resolver = AUDIT.SchemaResolver(root / "schemas")
            report = AUDIT.report(fields, dynamic, resolver, {}, [root.name])
            errors = AUDIT.validate(report, {}, resolver)
            self.assertTrue(any("NewWire.payload" in error for error in errors))
            self.assertTrue(any("LiveArtifact.payload" in error for error in errors))
            self.assertFalse(any("FrozenBackup" in error for error in errors))

    def test_cfg_test_module_declarations_are_not_production_source(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "src"
            (source / "support" / "nested").mkdir(parents=True)
            (source / "runtime").mkdir()
            (source / "lib.rs").write_text(
                textwrap.dedent(
                    """
                    pub mod runtime;
                    /// Shared fixtures.
                    #[cfg(test)]
                    pub(crate) mod support;
                    #[cfg(not(test))]
                    mod shipped;
                    """
                ),
                encoding="utf-8",
            )
            (source / "shipped.rs").write_text("", encoding="utf-8")
            (source / "support" / "mod.rs").write_text("", encoding="utf-8")
            (source / "support" / "nested" / "deep.rs").write_text("", encoding="utf-8")
            (source / "runtime.rs").write_text("#[cfg(test)]\nmod fixture;\n", encoding="utf-8")
            (source / "runtime" / "fixture.rs").write_text("", encoding="utf-8")
            found = {
                path.relative_to(root).as_posix()
                for path in AUDIT.production_rust_files(root)
            }
        self.assertEqual(found, {"src/lib.rs", "src/runtime.rs", "src/shipped.rs"})

    def test_automatic_allowlist_mutation_is_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            allowlist_path = root / "allowlist.json"
            original = '{"entries": []}\n'
            allowlist_path.write_text(original, encoding="utf-8")
            resolver = AUDIT.SchemaResolver(root / "schemas")
            with self.assertRaises(RuntimeError):
                AUDIT.seed_open_allowlist(allowlist_path, {"entries": []}, {})
            with self.assertRaises(RuntimeError):
                AUDIT.refresh_allowlist(allowlist_path, {"entries": []}, {}, resolver)
            self.assertEqual(allowlist_path.read_text(encoding="utf-8"), original)

    def test_cli_refuses_mutation_flags_and_report_collision(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            allowlist_path = root / "allowlist.json"
            original = '{"entries": []}\n'
            allowlist_path.write_text(original, encoding="utf-8")
            for args in (
                ["--refresh-inventory", "--allowlist", str(allowlist_path)],
                ["--seed-open-allowlist", "--allowlist", str(allowlist_path)],
                [
                    "--discover",
                    "--allowlist",
                    str(allowlist_path),
                    "--report",
                    str(allowlist_path),
                ],
            ):
                proc = subprocess.run(
                    [sys.executable, str(MODULE_PATH), *args],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 2, msg=f"{args}: {proc.stderr}")
                self.assertEqual(allowlist_path.read_text(encoding="utf-8"), original)

    def test_validate_enforces_metadata_fingerprint_expiry_and_closed_priority(self) -> None:
        import datetime

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schemas = root / "schemas"
            schemas.mkdir()
            (schemas / "closed.schema.json").write_text(
                '{"type":"object","additionalProperties":false,"properties":{"data":{"type":"string"}}}',
                encoding="utf-8",
            )
            resolver = AUDIT.SchemaResolver(schemas)
            evidence = "public serde_json::Value field"
            fp = AUDIT.evidence_fingerprint(evidence)
            base_entry = {
                "finding": "src/lib.rs::Foo.data",
                "category": "public_value_field",
                "path": "src/lib.rs",
                "symbol": "Foo.data",
                "field": "data",
                "data_field": "data",
                "rust_type": "serde_json::Value",
                "schema_shape": "unknown",
                "classification": "polymorphic_boundary",
                "lifecycle": "retained_boundary",
                "decision": "raw",
                "authority": "Foo contract",
                "owner_repository": "fixture",
                "action": "Decode before business logic.",
                "test": "python tools/wire_value_audit.py --check",
                "reason": "Validated raw ingress boundary.",
                "fingerprint": fp,
                "evidence": evidence,
            }
            payload = {
                "summary": {"scope": {"repositories": ["fixture"]}},
                "entries": [base_entry],
            }
            good_allow = {
                base_entry["finding"]: {
                    "finding": base_entry["finding"],
                    "category": "public_value_field",
                    "classification": "polymorphic_boundary",
                    "reviewer": "alice",
                    "owner_repository": "fixture",
                    "fingerprint": fp,
                    "expires_on": "2027-01-01",
                    "reason": "Validated raw ingress boundary.",
                }
            }
            self.assertEqual(
                AUDIT.validate(payload, good_allow, resolver, today=datetime.date(2026, 12, 25)),
                [],
            )

            # Missing reviewer, category, fingerprint
            incomplete = {
                base_entry["finding"]: {
                    "finding": base_entry["finding"],
                    "classification": "polymorphic_boundary",
                    "owner_repository": "fixture",
                    "reason": "Validated raw ingress boundary.",
                }
            }
            errs = AUDIT.validate(payload, incomplete, resolver, today=datetime.date(2026, 12, 25))
            self.assertTrue(any("no category" in e for e in errs))
            self.assertTrue(any("no reviewer/owner" in e for e in errs))
            self.assertTrue(any("no fingerprint" in e for e in errs))

            # Fingerprint drift
            drifted = dict(good_allow[base_entry["finding"]])
            drifted["fingerprint"] = "sha256:" + "0" * 64
            errs = AUDIT.validate(
                payload, {base_entry["finding"]: drifted}, resolver, today=datetime.date(2026, 12, 25)
            )
            self.assertTrue(any("fingerprint mismatch" in e for e in errs))

            # Expired review
            errs = AUDIT.validate(
                payload, good_allow, resolver, today=datetime.date(2027, 1, 2)
            )
            self.assertTrue(any("expired" in e for e in errs))

            # Closed schema forbids exemption
            closed_entry = dict(base_entry, schema_shape="closed")
            closed_payload = {
                "summary": {"scope": {"repositories": ["fixture"]}},
                "entries": [closed_entry],
            }
            errs = AUDIT.validate(
                closed_payload, good_allow, resolver, today=datetime.date(2026, 12, 25)
            )
            self.assertTrue(any("closed schema forbids" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
