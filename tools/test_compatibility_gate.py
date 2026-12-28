#!/usr/bin/env python3

from __future__ import annotations

import copy
import json
import re
import posixpath
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


if __package__:
    from . import compatibility_gate as gate
else:
    import compatibility_gate as gate


class ManifestFixture:
    @classmethod
    def setUpClass(cls) -> None:
        cls.sdk_root = Path(__file__).resolve().parents[1]
        cls.workspace_root = cls.sdk_root.parent
        cls.manifest_path = cls.sdk_root / "compatibility" / "manifest.json"
        cls.manifest = json.loads(cls.manifest_path.read_text(encoding="utf-8"))


class CompatibilityGateTests(ManifestFixture, unittest.TestCase):
    """Tool behavior: no real consumer source or checkout state is required."""

    def test_all_protocol_repositories_keep_independent_compile_coverage(self) -> None:
        workflow = (self.sdk_root / ".github/workflows/compatibility.yml").read_text(encoding="utf-8")
        self.assertIn('python -m pip install "cryptography>=41"', workflow)
        for repository, entry in self.manifest["repositories"].items():
            path = posixpath.normpath("arkret-org/" + entry["checkout_path"])
            output = repository.replace("-", "_")
            self.assertIn(f"path: {path}\n          ref: ${{{{ steps.manifest.outputs.{output} }}}}", workflow)
        for repository in self.manifest["repositories"]:
            if repository == "arkret":
                continue
            checks = [row for row in self.manifest["checks"]
                      if row["repository"] == repository and row["category"] == "compile"]
            self.assertTrue(any("--target" not in row["command"] for row in checks), repository)
        for repository in ("inkson", "codmin", "coauth", "flagon"):
            self.assertTrue(any(row["repository"] == repository
                                and "wasm32-unknown-unknown" in row["command"]
                                for row in self.manifest["checks"]), repository)
        savfox = next(row for row in self.manifest["checks"] if row["id"] == "savfox.compile")
        self.assertIn("savfox-channels/arkret", savfox["command"])
        self.assertIn("--all-targets", savfox["command"])
        self.assertIn("--locked", savfox["command"])

    def test_repository_commits_must_be_exact(self) -> None:
        mutated = copy.deepcopy(self.manifest)
        mutated["repositories"]["coland"]["commit"] = "main"
        with self.assertRaisesRegex(gate.CompatibilityError, "exact 40-byte hex SHA"):
            gate.validate_manifest(mutated)

    def test_merge_order_must_follow_dependency_order(self) -> None:
        mutated = copy.deepcopy(self.manifest)
        order = mutated["train"]["merge_order"]
        order.remove("arkret-rust-sdk")
        order.insert(order.index("arkret"), "arkret-rust-sdk")
        with self.assertRaisesRegex(gate.CompatibilityError, "arkret before arkret-rust-sdk"):
            gate.validate_manifest(mutated)

    def test_candidate_resolution_only_changes_named_repository(self) -> None:
        candidate = "a" * 40
        head = "b" * 40
        with patch.object(gate, "resolve_repository_head", return_value=head) as resolve_head:
            resolved = gate.resolve_manifest(self.manifest, {"garth": candidate}, ref="compatibility/test")
        resolve_head.assert_any_call(self.manifest["repositories"]["coland"]["repository"], "compatibility/test")
        self.assertEqual(resolve_head.call_count, len(self.manifest["repositories"]) - 1)
        self.assertEqual(resolved["repositories"]["garth"]["commit"], candidate)
        self.assertEqual(resolved["repositories"]["coland"]["commit"], head)
        self.assertEqual(
            resolved["resolved_candidates"],
            [{"repository": "garth", "commit": candidate}],
        )

    def test_manifest_source_sdk_and_consumer_candidates_are_both_exact(self) -> None:
        original = copy.deepcopy(self.manifest)
        sdk_candidate, consumer_candidate = "a" * 40, "b" * 40
        candidates = gate.parse_candidates([
            f"garth={consumer_candidate}", f"arkret-rust-sdk={sdk_candidate}",
        ])
        with patch.object(gate, "resolve_repository_head", return_value="c" * 40):
            resolved = gate.resolve_manifest(self.manifest, candidates)
        for repository in self.manifest["repositories"]:
            self.assertEqual(
                resolved["repositories"][repository]["commit"],
                candidates.get(repository, "c" * 40),
            )
        self.assertEqual(resolved["resolved_candidates"], [
            {"repository": "arkret-rust-sdk", "commit": sdk_candidate},
            {"repository": "garth", "commit": consumer_candidate},
        ])
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "github-output.txt"
            gate.write_github_outputs(resolved, output)
            lines = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
        self.assertEqual(lines["arkret_rust_sdk"], sdk_candidate)
        self.assertEqual(lines["garth"], consumer_candidate)
        self.assertEqual(self.manifest, original)

    def test_first_command_failure_reports_surface(self) -> None:
        document = copy.deepcopy(self.manifest)
        document["checks"] = [
            {
                "id": "probe.failure",
                "repository": "arkret-rust-sdk",
                "category": "static",
                "surface": {"kind": "type", "name": "arkret_wire::Event"},
                "working_directory": ".",
                "command": [sys.executable, "-c", "raise SystemExit(7)"],
            }
        ]
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(gate.CompatibilityError, '"kind": "type"'):
                gate.run_checks(document, Path(temporary), {"static"}, set())

    def test_source_guard_scans_live_sources_and_skips_root_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            source = workspace / "inkson" / "src" / "record.rs"
            source.parent.mkdir(parents=True)
            sample = "pub struct Record { #[serde(flatten)] extra: serde_json::Value }\n"
            source.write_text(sample, encoding="utf-8")
            document = copy.deepcopy(self.manifest)
            for guard in document["policy"]["source_guards"]:
                guard["repositories"] = ["inkson"]
            with self.assertRaisesRegex(gate.CompatibilityError, "no-permissive-flattened-extra"):
                gate.check_source_guards(document, workspace)
            archived = workspace / "inkson/artifacts/evidence/source/record.rs"
            archived.parent.mkdir(parents=True)
            source.rename(archived)
            gate.check_source_guards(document, workspace)
            nested = workspace / "inkson/src/artifacts/live.rs"
            nested.parent.mkdir(parents=True)
            nested.write_text(sample, encoding="utf-8")
            with self.assertRaisesRegex(gate.CompatibilityError, "no-permissive-flattened-extra"):
                gate.check_source_guards(document, workspace)

    def test_runner_records_failure_continues_independent_and_blocks_dependents(self) -> None:
        checks = []
        for check_id, category, code, dependencies in [
            ("failure", "static", 7, []),
            ("independent", "static", 0, []),
            ("dependent", "static", 0, ["failure"]),
            ("filtered", "compile", 0, []),
            ("skipped", "static", 0, []),
        ]:
            checks.append({"id": check_id, "repository": "arkret-rust-sdk",
                           "surface": {"kind": "type", "name": "probe"},
                           "category": category, "working_directory": ".",
                           "command": [sys.executable, "-c", f"raise SystemExit({code})"],
                           "depends_on": dependencies})
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "results.json"
            with self.assertRaisesRegex(gate.CompatibilityError, '"exit_code": 7'):
                gate.run_checks({"checks": checks}, Path(temporary), {"static"}, {"skipped"}, report)
            results = json.loads(report.read_text(encoding="utf-8"))["checks"]
        self.assertEqual([row["status"] for row in results],
                         ["failed", "passed", "blocked", "not_run", "not_run"])
        self.assertEqual(results[2]["dependencies"], ["failure"])
        self.assertNotIn("exit_code", results[2])

    def test_all_skipped_is_not_reported_as_success(self) -> None:
        with self.assertRaisesRegex(gate.CompatibilityError, "not completed"):
            gate.run_checks(self.manifest, self.workspace_root, {"static"},
                            {check["id"] for check in self.manifest["checks"]})

    def test_dependencies_must_reference_earlier_checks(self) -> None:
        for dependency in ["unknown", self.manifest["checks"][0]["id"],
                           self.manifest["checks"][-1]["id"]]:
            mutated = copy.deepcopy(self.manifest)
            mutated["checks"][0]["depends_on"] = [dependency]
            with self.assertRaisesRegex(gate.CompatibilityError, "depends_on must name earlier checks"):
                gate.validate_manifest(mutated)

    def test_unlaunchable_check_writes_failed_report(self) -> None:
        check = copy.deepcopy(self.manifest["checks"][0])
        check["command"] = ["missing-arkret-regression-executable"]
        check["working_directory"] = "."
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "report.json"
            with self.assertRaisesRegex(gate.CompatibilityError, '"exit_code": 127'):
                gate.run_checks({"checks": [check]}, Path(temporary), {check["category"]}, set(), report)
            row = json.loads(report.read_text(encoding="utf-8"))["checks"][0]
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["exit_code"], 127)

    def test_executable_alias_resolves_without_changing_arguments_or_manifest(self) -> None:
        check = copy.deepcopy(self.manifest["checks"][0])
        check["working_directory"] = "."
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "argument result.json"
            arguments = ["spaces and quotes \" preserved", "literal $() & ;"]
            check["command"] = [
                "arkret-regression-executable-alias", "-c",
                "import json, pathlib, sys; pathlib.Path(sys.argv[1]).write_text(json.dumps(sys.argv[2:]))",
                str(output), *arguments,
            ]
            original_command = list(check["command"])
            with patch.object(gate.shutil, "which", return_value=sys.executable) as resolve:
                results = gate.run_checks({"checks": [check]}, Path(temporary),
                                          {check["category"]}, set())
            resolve.assert_called_once_with(original_command[0])
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), arguments)
        self.assertEqual(results[0]["status"], "passed")
        self.assertEqual(results[0]["command"], original_command)
        self.assertEqual(check["command"], original_command)

    def test_exact_selection_runs_named_check_and_reports_unselected(self) -> None:
        checks = copy.deepcopy(self.manifest["checks"][:2])
        for check in checks:
            check["working_directory"] = "."
        checks[0]["repository"] = "coland"
        checks[0]["working_directory"] = "missing-consumer"
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "selection.json"
            with patch.object(gate.subprocess, "run") as execute:
                execute.return_value.returncode = 0
                results = gate.run_checks({"checks": checks}, Path(temporary),
                                          {"static"}, set(), report, {checks[1]["id"]})
                expected_command = list(checks[1]["command"])
                expected_command[0] = (
                    sys.executable if expected_command[0] == "python"
                    else gate.shutil.which(expected_command[0]) or expected_command[0]
                )
                execute.assert_called_once_with(expected_command, cwd=Path(temporary), check=False)
            self.assertEqual(results, json.loads(report.read_text(encoding="utf-8"))["checks"])
        self.assertEqual([row["status"] for row in results], ["not_run", "passed"])
        self.assertEqual(results[0]["reason"], "check not selected")

    def test_exact_checks_must_all_be_eligible_before_execution(self) -> None:
        pair = {"sdk.operation-coverage", "sdk.protocol-type-names"}
        with patch.object(gate.subprocess, "run") as execute:
            execute.return_value.returncode = 0
            results = gate.run_checks(self.manifest, self.workspace_root, {"static"}, set(), selected=pair)
            self.assertEqual({r["check_id"] for r in results if r["status"] == "passed"}, pair)
            execute.reset_mock()
            for selected, skipped, reason in [
                (pair | {"sdk.compile-default"}, set(), "sdk.compile-default requires category compile"),
                (pair, {"sdk.operation-coverage"}, "sdk.operation-coverage explicitly skipped"),
                (pair, pair, "sdk.protocol-type-names explicitly skipped"),
            ]:
                with self.subTest(reason=reason), self.assertRaisesRegex(gate.CompatibilityError, reason):
                    gate.run_checks(self.manifest, self.workspace_root, {"static"}, skipped, selected=selected)
            execute.assert_not_called()

    def test_repository_allows_category_and_skip_filters(self) -> None:
        with patch.object(gate.subprocess, "run") as execute:
            execute.return_value.returncode = 0
            results = gate.run_checks(self.manifest, self.workspace_root, {"static"},
                                      {"sdk.operation-coverage"}, repository="arkret-rust-sdk")
        self.assertEqual({row["check_id"] for row in results if row["status"] == "passed"}, {
            check["id"] for check in self.manifest["checks"]
            if check["repository"] == "arkret-rust-sdk" and check["category"] == "static"
            and check["id"] != "sdk.operation-coverage"
        })

    def test_unknown_exact_selection_fails_before_execution(self) -> None:
        with patch.object(gate.subprocess, "run") as execute:
            with self.assertRaisesRegex(gate.CompatibilityError, "unknown selected checks: typo"):
                gate.run_checks(self.manifest, self.workspace_root, {"compile"}, set(), selected={"typo"})
            execute.assert_not_called()

    def test_selection_does_not_pass_unselected_prerequisite(self) -> None:
        checks = copy.deepcopy(self.manifest["checks"][:3])
        checks[1]["depends_on"] = [checks[0]["id"]]
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "blocked.json"
            with patch.object(gate.subprocess, "run") as execute:
                execute.return_value.returncode = 0
                with self.assertRaisesRegex(gate.CompatibilityError, "not completed"):
                    gate.run_checks({"checks": checks}, Path(temporary), {"static"},
                                    set(), report, {checks[1]["id"], checks[2]["id"]})
                self.assertEqual(execute.call_count, 1)
            results = json.loads(report.read_text(encoding="utf-8"))["checks"]
        self.assertEqual([row["status"] for row in results], ["not_run", "blocked", "passed"])

    def test_sdk_compile_matrix_is_shared_with_standalone_ci(self) -> None:
        gate.validate_manifest(self.manifest)
        checks = {check["id"]: check for check in self.manifest["checks"]}
        expected = {
            "sdk.compile-default": ["-p", "arkret"],
            "sdk.compile-no-default": ["-p", "arkret", "--no-default-features"],
            "sdk.compile-client": ["-p", "arkret", "--no-default-features", "--features", "client"],
            "sdk.compile-server": ["-p", "arkret", "--no-default-features", "--features", "server"],
            "sdk.compile-mls": ["-p", "arkret", "--no-default-features", "--features", "mls"],
            "sdk.compile-wasm-client": ["-p", "arkret", "--target", "wasm32-unknown-unknown", "--no-default-features", "--features", "client"],
            "sdk.compile-wasm-mls": ["-p", "arkret-mls", "--target", "wasm32-unknown-unknown", "--no-default-features"],
            "sdk.compile-wasm-identifiers": ["-p", "arkret-identifiers", "--target", "wasm32-unknown-unknown", "--no-default-features"],
        }
        for name, args in expected.items():
            self.assertEqual(checks[name]["command"], ["cargo", "check", *args, "--locked"])
            self.assertEqual(checks[name]["category"], "compile")
            self.assertEqual(checks[name]["working_directory"], "arkret-rust-sdk")
        workflow = (self.sdk_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r"--check (sdk\.compile[.\w-]*)", workflow)), set(expected) | {"sdk.compile"})
        self.assertNotIn("- run: cargo check --no-default-features", workflow)
        self.assertNotIn("- run: cargo check -p arkret --target", workflow)

    def test_sdk_structure_time_event_checks_are_shared_with_standalone_ci(self) -> None:
        expected = {
            "sdk.test-layout-regression": ["-m", "unittest", "tools.tests.test_test_layout_gate"],
            "sdk.test-layout": ["tools/test_layout_gate.py"],
            "sdk.time-representations": ["tools/lint-time-representations.py"],
            "sdk.optional-timestamp-defaults-regression": ["tools/test_lint_optional_timestamp_defaults.py"],
            "sdk.optional-timestamp-defaults": ["tools/lint-optional-timestamp-defaults.py"],
            "sdk.event-preimage-authoring-regression": ["tools/test_lint_event_preimage_authoring.py"],
            "sdk.event-preimage-authoring": ["tools/lint-event-preimage-authoring.py"],
            "sdk.event-derived-id-minting-regression": ["tools/test_lint_event_derived_id_minting.py"],
            "sdk.event-derived-id-minting": ["tools/lint-event-derived-id-minting.py"],
        }
        checks = {check["id"]: check for check in self.manifest["checks"]}
        for name, arguments in expected.items():
            with self.subTest(check=name):
                self.assertEqual(checks[name]["command"], ["python", *arguments])
                self.assertEqual(checks[name]["repository"], "arkret-rust-sdk")
                self.assertEqual(checks[name]["working_directory"], "arkret-rust-sdk")
                self.assertEqual(checks[name]["category"], "static")
                script = arguments[-1].replace(".", "/") + ".py" if arguments[0] == "-m" else arguments[0]
                self.assertTrue((self.sdk_root / script).is_file())
        workflow = (self.sdk_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for arguments in expected.values():
            self.assertNotIn("python " + " ".join(arguments), workflow)
        self.assertNotIn("lint-cell-family-literals.py", workflow)

    def test_sdk_type_and_artifact_checks_share_commands_and_reports_with_ci(self) -> None:
        expected = {
            "sdk.identity-type-regression": ["python", "tools/test_identity_type_audit.py"],
            "sdk.identity-types": ["cargo", "xtask", "audit", "identity"],
            "sdk.layering": ["cargo", "xtask", "check-layering"],
            "sdk.layering-regression": ["cargo", "test", "--locked", "-p", "xtask", "graph::"],
            "sdk.protocol-type-names-regression": ["cargo", "test", "--locked", "-p", "xtask", "types::"],
            "sdk.protocol-type-names": ["cargo", "xtask", "lint", "types"],
            "sdk.wire-value-regression": ["python", "tools/tests/test_wire_value_audit.py"],
            "sdk.wire-values": ["python", "tools/wire_value_audit.py", "--check"],
            "sdk.deny-unknown-regression": ["python", "-m", "tools.test_deny_unknown_audit"],
            "sdk.deny-unknown": ["python", "tools/deny_unknown_audit.py", "--check"],
            "sdk.generated-contracts-regression": ["python", "-m", "unittest", "tools.test_schema_struct_gate", "tools.test_generate_closed_models"],
            "sdk.utf8-byte-order": ["pwsh", "-NoProfile", "-File", "tools/test-utf8-byte-order.ps1"],
            "sdk.operation-coverage-regression": ["python", "-m", "unittest", "tools.tests.test_operation_coverage_matrix"],
            "sdk.operation-coverage": ["python", "tools/generate-operation-coverage-matrix.py", "--check",
                                       "--artifacts", "../arkret/spec/v1/artifacts"],
        }
        expected["sdk.independent-wire-kats"] = ["python", "tools/regenerate-independent-wire-kats.py", "--check"]
        checks = {check["id"]: check for check in self.manifest["checks"]}
        for name, command in expected.items():
            with self.subTest(check=name):
                self.assertEqual(checks[name]["command"], command)
                self.assertEqual(checks[name]["category"], "static")
                self.assertEqual(checks[name]["working_directory"], "arkret-rust-sdk")
        workflow = (self.sdk_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        block = workflow.split("- name: Run manifest SDK schema and artifact checks", 1)[1]
        self.assertIn("--category static", block)
        self.assertIn("--repository arkret-rust-sdk", block)
        self.assertEqual(set(re.findall(r"--skip (sdk[.\w-]+)", block)), {
            "sdk.wire-type-ownership", "sdk.dependency-matrix", "sdk.test-kit-production-boundary"
        })
        self.assertIn('path: ${{ runner.temp }}/sdk-schema-artifacts.json', block)

    def test_github_outputs_are_exact_pins(self) -> None:
        self.assertTrue(all("commit" not in entry for entry in self.manifest["repositories"].values()))
        with patch.object(gate, "resolve_repository_head", return_value="c" * 40):
            exact = gate.resolve_manifest(self.manifest, {})
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "github-output.txt"
            gate.write_github_outputs(exact, output)
            lines = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
        self.assertEqual(lines["arkret_rust_sdk"], "c" * 40)


class CompatibilityWorkspaceTests(ManifestFixture, unittest.TestCase):
    """Integration checks against the actual sibling checkout collection."""

    def test_manifest_and_workspace_probes_are_valid(self) -> None:
        gate.check_workspace(self.manifest, self.workspace_root)

    def test_workspace_snapshot_records_exact_heads(self) -> None:
        snapshot = gate.snapshot_workspace_heads(
            self.manifest, self.workspace_root, allow_dirty=True
        )
        gate.validate_manifest(snapshot)
        self.assertRegex(snapshot["repositories"]["arkret-rust-sdk"]["commit"], r"^[0-9a-f]{40}$")

    def test_deleted_sdk_field_is_rejected_with_exact_type_and_field(self) -> None:
        failure = gate.negative_mutation(self.manifest, self.workspace_root)
        self.assertEqual(failure, "type arkret_wire::Event missing field event_id")


if __name__ == "__main__":
    selected = None
    if "--tools-only" in sys.argv and "--workspace-only" in sys.argv:
        raise SystemExit("choose only one of --tools-only or --workspace-only")
    for flag, suite in [("--tools-only", "CompatibilityGateTests"),
                        ("--workspace-only", "CompatibilityWorkspaceTests")]:
        if flag in sys.argv:
            sys.argv.remove(flag)
            selected = suite
    unittest.main(defaultTest=selected)
