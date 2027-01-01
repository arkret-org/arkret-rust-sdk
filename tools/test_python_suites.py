"""Exercise discovery, ownership and failure propagation without invoking Cargo."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import compatibility_gate, python_suites
else:
    import compatibility_gate
    import python_suites


class PythonSuiteTests(unittest.TestCase):
    def test_discovery_runs_new_cases_and_attributes_failure_to_named_check(self):
        seen = []

        class Existing(unittest.TestCase):
            def test_failure(self):
                seen.append("named")
                self.fail("intentional failure")

        class New(unittest.TestCase):
            def test_new(self):
                seen.append("new")

        path = Path(__file__).resolve()
        groups = python_suites.partition([Existing("test_failure"), New("test_new")],
                                         {"named": {path: Existing.__qualname__}})
        owner = "arkret-rust-sdk"
        document = {"repositories": {owner: {"checkout_path": owner}}, "checks": [
            {"id": "named", "category": "static", "repository": owner, "working_directory": owner,
             "command": ["python", "example.py"], "surface": {}},
        ]}
        with tempfile.TemporaryDirectory() as directory, patch.object(python_suites, "discover", return_value=groups), \
                redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            (Path(directory) / owner).mkdir()
            report = Path(directory) / "report.json"
            with self.assertRaisesRegex(compatibility_gate.CompatibilityError, "named"):
                compatibility_gate.run_checks(document, Path(directory), {"static"}, set(), report,
                                              repository=owner, discover_python=True)
            self.assertEqual([item["status"] for item in json.loads(report.read_text())["checks"]],
                             ["failed", "passed"])
        self.assertEqual(seen, ["named", "new"])

    def test_skipping_a_named_suite_does_not_reassign_its_cases(self):
        owner = "arkret-rust-sdk"
        named = {"id": "named-regression", "category": "static", "repository": owner,
                 "working_directory": owner, "command": ["python", "named.py"], "surface": {}}
        document = {"repositories": {owner: {"checkout_path": owner}}, "checks": [named]}
        groups = {named["id"]: [self], "sdk.python-discovery": []}
        with tempfile.TemporaryDirectory() as directory, patch.object(python_suites, "discover", return_value=groups) as discover, \
                redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            (Path(directory) / owner).mkdir()
            results = compatibility_gate.run_checks(document, Path(directory), {"static"}, {named["id"]},
                                                    None, repository=owner, discover_python=True)
        self.assertEqual(discover.call_args.args[1], [named])
        self.assertEqual([row["status"] for row in results], ["not_run", "passed"])

    def test_script_entry_can_import_the_repository_tools_package(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(sys, "path", sys.path.copy()):
            root = Path(directory).resolve()
            tool_dir = root / "tools"
            tool_dir.mkdir()
            (tool_dir / "test_compatibility_gate.py").write_text(
                "import unittest\nclass CompatibilityWorkspaceTests(unittest.TestCase):\n"
                "    def test_registered(self): pass\n", encoding="utf-8"
            )
            (tool_dir / "test_new_tool.py").write_text(
                "import unittest\nfrom tools import probe\n"
                "class Extra(unittest.TestCase):\n    def test_discovered(self): pass\n",
                encoding="utf-8"
            )
            (tool_dir / "probe.py").touch()
            sys.path.insert(0, str(tool_dir))
            with patch.dict(sys.modules):
                for key in ("tools", "tools.probe", "test_compatibility_gate", "test_new_tool"):
                    sys.modules.pop(key, None)
                groups = python_suites.discover(root, [])
                self.assertEqual(len(groups["workspace-only"]), 1)
                self.assertEqual(len(groups["sdk.python-discovery"]), 1)

    def test_duplicate_identity_and_two_owners_fail(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            python_suites.partition([self, self], {})
        with self.assertRaisesRegex(ValueError, "overlapping"):
            python_suites.partition([self], {key: {Path(__file__).resolve(): None} for key in ("a", "b")})
