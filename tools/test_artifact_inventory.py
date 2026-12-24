"""Exercise the inventory against small local fixtures, never real artifacts."""

import hashlib
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "artifact_inventory", Path(__file__).with_name("artifact_inventory.py")
)
assert SPEC is not None and SPEC.loader is not None
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


class ArtifactInventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name).resolve()
        self.root = self.workspace / "arkret-rust-sdk" / tool.RUN
        self.root.mkdir(parents=True)
        self.report = self.workspace / tool.REPORT
        self.report.parent.mkdir(parents=True)
        self.prefix = hashlib.sha256(b"current").hexdigest()[:16]
        self.report.write_text(
            f"| SDK | ok | `a.log` | `{self.prefix}` |\n"
            f"| Other | ok | `b.log` | `{self.prefix}` |\n",
            encoding="utf-8",
        )

    @unittest.skipUnless(os.name == "posix", "requires POSIX du and symlinks")
    def test_citations_require_filename_and_digest_and_exclude_symlinks(self):
        case = self.root / tool.NESTED / "run42"
        case.mkdir(parents=True)
        (case / "a.log").write_bytes(b"current")
        (case / "b.log").symlink_to(case / "a.log")
        (case.parent / "alias").symlink_to(case, target_is_directory=True)
        (self.root / "a.log").write_bytes(b"stale")
        (self.root / "external").symlink_to(self.workspace, target_is_directory=True)
        (self.root / "package42" / "package").mkdir(parents=True)
        (self.root / "package42" / "a.log").write_bytes(b"current")
        (self.root / "verify42" / ".git").mkdir(parents=True)
        with patch.object(hashlib, "file_digest", wraps=hashlib.file_digest) as digest:
            result = tool.inventory(self.workspace)
            self.assertEqual(digest.call_count, 2)
        items = result["entries"]
        self.assertEqual(items["external"]["kind"], "symlink")
        self.assertEqual(items["verify42"]["kind"], "git_checkout")
        self.assertEqual(items["a.log"]["evidence"][0]["report_lines"], [])
        log, = items["mimi496"]["evidence"]
        self.assertEqual(log["report_lines"], [1])
        self.assertEqual(log["path"], (tool.NESTED / "run42/a.log").as_posix())
        self.assertEqual(result["matched_citations"], 1)
        self.assertEqual(result["unmatched_in_scope"][0]["name"], "b.log")
        self.assertEqual(result["du_kib_entries"], sum(i["du_kib"] for i in items.values()))
        self.assertEqual((case / "a.log").read_bytes(), b"current")

    def test_incomplete_citations_are_not_silently_shifted(self):
        self.report.write_text(
            f"| SDK | ok | `a.log`, `b.log` | `{self.prefix}` |\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, "Unpaired"):
            tool.citations(self.report)

    @unittest.skipUnless(os.name == "posix", "requires symlinks")
    def test_link_in_input_path_is_rejected(self):
        alias = self.workspace / "alias"
        alias.symlink_to(self.workspace, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlink"):
            tool.inventory(alias)
