from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "generate-operation-coverage-matrix.py"
SPEC = importlib.util.spec_from_file_location("operation_coverage_matrix", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ProfileCatalogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profiles = {
            "implementation_profiles": ["client"],
            "deployment_profiles": ["deployment"],
            "hardening_profiles": ["hardening"],
            "identity_extension_profiles": ["extension"],
            "candidate_profiles": ["candidate"],
            "profile_roles": {
                "client": "client", "deployment": "admin",
                "hardening": "admin", "extension": "interop",
            },
            "profile_requirements": {
                key: {} for key in ("client", "deployment", "hardening", "extension")
            },
        }

    def test_only_operation_profiles_are_claimable(self) -> None:
        self.assertEqual(
            MODULE.claimable_profiles(self.profiles), ["client", "deployment", "hardening"]
        )

    def test_rejects_mismatched_partitions(self) -> None:
        for key, invalid in [
            ("implementation_profiles", ["deployment"]),
            ("candidate_profiles", ["client"]),
            ("profile_roles", {**self.profiles["profile_roles"], "client": "unknown"}),
            ("profile_requirements", {"extra": {}}),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                MODULE.claimable_profiles({**self.profiles, key: invalid})


class EvidenceSymbolTests(unittest.TestCase):
    operation = "ak.self.mls.first_leaf.command.reconcile.v1"
    send = "client.send_operation(Operation::SelfMlsFirstLeafCommandReconcileV1, data).await"
    sample = "example.rs::exercise"

    def check(self, source, kind="client_test"):
        MODULE.validate_binding(self.operation, kind, self.sample, MODULE.rust_functions(source),
                                {"MlsFirstLeafRequestBody"}, {})

    def test_requires_exact_owner_and_unique_symbol(self):
        source = "pub trait AppletHandler { fn ping(&self); }"
        functions = MODULE.rust_functions(source)
        ref = "crates/server/src/applet.rs::AppletHandler::ping"
        self.assertIsNone(MODULE.find_function(ref, functions).body)
        for bad in (ref.replace("ping", "stale"), ref.replace("AppletHandler", "Other")):
            with self.assertRaisesRegex(ValueError, "evidence symbol does not exist"):
                MODULE.find_function(bad, functions)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            MODULE.find_function(ref, functions * 2)

    def test_ignores_comments_literals_unrelated_helpers_and_uninvoked_items(self):
        for noise in ("// " + self.send + "\n", "/* nested /* brace } */ " + self.send + " */",
                      'r#" } // ' + self.send + '"#', 'fn nested() { ' + self.send + '; }',
                      self.send.replace("SelfMls", "PeerMls"), self.send.removesuffix(".await"),
                      self.send.removesuffix(".await") + "; unrelated().await"):
            with self.subTest(noise=noise), self.assertRaises(ValueError):
                self.check("async fn other() {" + self.send + ";}\n#[tokio::test]\n"
                           "async fn exercise() { assert!(ok); " + noise + "; }")

    def test_requires_assertion_and_test_attribute(self):
        for source in ("async fn exercise() {assert!(ok); " + self.send + ";}",
                       "#[tokio::test] async fn exercise() {" + self.send + ";}"):
            with self.assertRaisesRegex(ValueError, "asserting test"):
                self.check(source)

    def test_unique_called_helper_is_traced_but_ambiguous_and_cyclic_helpers_are_not(self):
        test = "#[tokio::test] async fn exercise() { assert!(call().await); }"
        helper = "async fn call() { let client = Client::builder(url).build().unwrap(); " + self.send + " }"
        self.check(test + helper)
        for invalid in [test.replace("assert!(call().await)", "call().await; assert!(unrelated)") + helper,
                        test + helper.replace("client.send_operation", "other.send_operation")]:
            with self.assertRaisesRegex(ValueError, "no client_test binding"):
                self.check(invalid)
        for defs in (helper * 2, "fn call(){ again() } fn again(){ call() }"):
            with self.assertRaisesRegex(ValueError, "no client_test binding"):
                self.check(test + defs)

    def test_union_evidence_preserves_exact_registered_type_spelling(self):
        operation = {"response_schema_ref":
                     "schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView"}
        models = MODULE.model_names(operation, MODULE.DEFAULT_ARTIFACTS, {})
        self.assertIn("CommittedEventView", models)
        self.assertNotIn("Committedeventview", models)
        frame = {"response_schema_ref": "schemas/signal-stream-frame.schema.json"}
        self.assertEqual(MODULE.model_names(frame, MODULE.DEFAULT_ARTIFACTS, {}), {"SignalStreamFrame"})
        self.assertEqual(MODULE.model_names(frame, MODULE.DEFAULT_ARTIFACTS,
                                           {"signal-stream-frame.schema.json": "ExplicitType"}),
                         {"ExplicitType"})

    def test_model_check_does_not_count_as_a_client_call(self):
        source = "#[test] fn exercise() { let x: MlsFirstLeafRequestBody = fixture(); assert!(x.validate().is_ok()); }"
        self.check(source, "model_test")
        with self.assertRaisesRegex(ValueError, "no client_test binding"):
            self.check(source)
        with self.assertRaisesRegex(ValueError, "no model_test binding"):
            self.check(source.replace("MlsFirstLeafRequestBody", "Unrelated"), "model_test")

    def test_unrelated_receiver_dead_branch_and_ignored_result_are_not_evidence(self):
        methods = {"client": ["endpoint.rs::Client::scan_commit_stream"]}
        header = "#[tokio::test] async fn exercise() { let client = Client::builder(url).build().unwrap(); "
        call = "let answer = client.scan_commit_stream(&req).await;"
        check = "assert!(answer.is_ok());"

        def validate(body):
            MODULE.validate_binding(self.operation, "client_test", self.sample,
                                    MODULE.rust_functions(header + body + "}"), set(), methods)

        validate(call + check)
        for body in ["let _ = other.scan_commit_stream(&req).await; assert!(true);",
                     call.replace("client.", "other.") + check,
                     "if false {" + call + check + "} assert!(unrelated);",
                     call + "assert!(true);", call + "assert!(other.is_ok());",
                     call + "let answer = unrelated;" + check,
                     "let _ = client.scan_commit_stream(&req).await; assert!(other);"]:
            with self.subTest(body=body), self.assertRaises(ValueError):
                validate(body)

    def test_operation_scoped_evidence_is_reused_across_inherited_rows(self):
        # The companion --check command regenerates this document from source.
        # Read its checked output here instead of launching the extractor twice.
        doc = MODULE.DEFAULT_OUTPUT.read_text(encoding="utf-8")
        summary, requirements = doc.split("## Effective profile requirements")
        for operation, method in (("ak.self.events.command.submit.v1", "submit_to_realm_authority"),
                                  ("ak.self.committed_event.read.scan.v1", "scan_commit_stream")):
            rows = [line for line in requirements.splitlines() if operation in line]
            self.assertTrue(rows and all(row.endswith(" partial |") for row in rows))
            evidence, = [line for line in summary.splitlines() if operation in line]
            self.assertIn(f"| {len(rows)} |", evidence)
            self.assertIn(f"::Client::{method}", evidence)
            self.assertTrue(evidence.endswith(" Unverified |"))
        for line in summary.splitlines():
            if "first_leaf.command.reconcile" in line:
                self.assertIn("existing_member_claim", line)
                self.assertTrue(line.endswith(" | — | — | Unverified |"))


if __name__ == "__main__":
    unittest.main()
