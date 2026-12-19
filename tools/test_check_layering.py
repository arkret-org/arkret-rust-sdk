#!/usr/bin/env python3
"""Exercise precise carrier edges and the retained layering rejection rules."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import unittest
from pathlib import Path
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "check_layering", Path(__file__).with_name("check-layering.py")
)
assert SPEC is not None and SPEC.loader is not None
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


class LayeringTests(unittest.TestCase):
    def run_gate(self, edges: dict[str, list[str]], forbidden: str | None = None,
                 *, removed: tuple[str, str] | None = None) -> tuple[int, str]:
        # The gate checks missing registered dependencies as well as additions.
        # Start from a complete graph and apply just the changes under test.
        graph = {owner: set(targets) for owner, targets in gate.ALLOWED_EDGES.items()}
        for owner, targets in edges.items():
            graph.setdefault(owner, set()).update(targets)
        if removed:
            graph[removed[0]].remove(removed[1])
        packages = [
            {"name": name, "dependencies": [{"name": target, "kind": None} for target in targets]}
            for name, targets in graph.items()
        ]
        output = io.StringIO()
        with patch.object(gate, "cargo_metadata", return_value={"packages": packages}), \
                patch.object(gate, "no_default_normal_tree", return_value={forbidden} if forbidden else set()), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            result = gate.main()
        return result, output.getvalue()

    def test_missing_dependency_leaves_an_obsolete_permission(self) -> None:
        result, output = self.run_gate({}, removed=("arkret-http-client", "arkret-retry"))
        self.assertEqual(result, 1, output)
        self.assertIn("arkret-http-client: obsolete allowed edge -> arkret-retry", output)

    def test_formal_carrier_reuse_edges_are_accepted(self) -> None:
        result, output = self.run_gate({
            "arkret-identity": ["arkret-models-collaboration"],
            "arkret-models-applet": ["arkret-models-collaboration"],
            "arkret-models-collaboration": [],
        })
        self.assertEqual(result, 0, output)
        self.assertIn("layering OK", output)

    def test_native_archive_behavior_and_leaf_carrier_edges_are_precise(self) -> None:
        result, output = self.run_gate({
            "arkret-identity": ["arkret-crypto"],
            "arkret-models-applet": ["arkret-models-crypto"],
        })
        self.assertEqual(result, 0, output)
        for owner, target in [
            ("arkret-crypto", "arkret-identity"),
            ("arkret-models-crypto", "arkret-models-applet"),
            ("arkret-models-applet", "arkret-crypto"),
        ]:
            with self.subTest(owner=owner, target=target):
                result, output = self.run_gate({owner: [target]})
                self.assertEqual(result, 1, output)
                self.assertIn(f"{owner}: forbidden edge -> {target}", output)

    def test_unrelated_cross_domain_edge_is_still_rejected(self) -> None:
        result, output = self.run_gate({"arkret-models-discovery": ["arkret-models-collaboration"]})
        self.assertEqual(result, 1)
        self.assertIn("arkret-models-discovery: forbidden edge -> arkret-models-collaboration", output)

    def test_shared_fixtures_reuse_identity_and_models_but_not_services(self) -> None:
        result, output = self.run_gate({"arkret-test-kit": [
            "arkret-identity", "arkret-models-collaboration", "arkret-models-identity",
        ]})
        self.assertEqual(result, 0, output)
        for forbidden in ["arkret-server", "arkret-http-client", "arkret"]:
            with self.subTest(forbidden=forbidden):
                result, output = self.run_gate({"arkret-test-kit": [forbidden]})
                self.assertEqual(result, 1, output)

    def test_model_to_behavior_edge_is_still_rejected(self) -> None:
        result, output = self.run_gate({"arkret-models-collaboration": ["arkret-identity"]})
        self.assertEqual(result, 1)
        self.assertIn("arkret-models-collaboration: forbidden edge -> arkret-identity", output)

    def test_carrier_reuse_does_not_allow_runtime_in_data_graph(self) -> None:
        for runtime in ["tokio", "reqwest", "openmls"]:
            with self.subTest(runtime=runtime):
                result, output = self.run_gate({"arkret-models-applet": ["arkret-models-collaboration"]}, runtime)
                self.assertEqual(result, 1)
                self.assertIn(f"forbidden third-party {runtime}", output)

    def test_umbrella_dependency_is_still_rejected(self) -> None:
        result, output = self.run_gate({"arkret-identity": ["arkret"]})
        self.assertEqual(result, 1)
        self.assertIn("umbrella", output)

    def test_unregistered_crate_is_still_rejected(self) -> None:
        result, output = self.run_gate({"arkret-unregistered-fixture": []})
        self.assertEqual(result, 1)
        self.assertIn("crate is not registered", output)

    def test_kernel_crates_reject_extension_models_under_no_default_features(self) -> None:
        for kernel in ["arkret-crypto", "arkret-mls", "arkret-identity", "arkret-policy"]:
            for ext in ["arkret-models-collaboration", "arkret-models-applet", "arkret-models-discovery"]:
                with self.subTest(kernel=kernel, ext=ext):
                    result, output = self.run_gate({kernel: []}, ext)
                    self.assertEqual(result, 1, output)
                    self.assertIn(f"{kernel}: kernel default normal tree must not depend on extension model crates: {ext}", output)

    def test_http_client_retry_and_models_kernel_edges_are_allowed(self) -> None:
        result, output = self.run_gate({
            "arkret-http-client": ["arkret-retry"],
            "arkret-models-kernel": ["arkret-models-identity", "arkret-models-crypto", "arkret-schema"],
            "arkret-models-collaboration": ["arkret-models-kernel"],
        })
        self.assertEqual(result, 0, output)
        self.assertIn("layering OK", output)


if __name__ == "__main__":
    unittest.main()
