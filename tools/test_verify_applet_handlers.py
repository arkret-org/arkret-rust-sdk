"""Negative controls for the direct AppletHandler execution receipt."""
import importlib.util
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location(
    "handler_checks", Path(__file__).with_name("verify-applet-handlers.py"))
checks = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checks)

RESULT = """
running 1 test
test web::tests::applet_reads::ping ... ok

successes:

---- web::tests::applet_reads::ping stdout ----
BridgeAppletHandler::ping ak.edge.applet.read.ping.v1

successes:
    web::tests::applet_reads::ping

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 128 filtered out; finished in 0.28s
"""


class HandlerReceiptTests(unittest.TestCase):
    def test_unscoped_lookups_cannot_supply_installation_evidence(self):
        checks.verify_interfaces()
        self.assertEqual(checks.SCOPED_READS, {
            "ak.edge.applet.realm.read.resolve.v1",
            "ak.edge.applet.protocol.resource.get.v1",
            "ak.edge.applet.third_party_location.read.resolve.v1",
        })
        self.assertTrue(checks.SCOPED_READS.isdisjoint(checks.OPERATIONS.values()))

    def test_exact_result(self):
        checks.verify_result("ping", RESULT.replace("\n", "\r\n"))

    def test_other_handler_or_test_cannot_supply_a_receipt(self):
        for original, change in (
            ("::ping ... ok", "::describe ... ok"),
            ("::ping stdout", "::other stdout"),
            ("BridgeAppletHandler::ping", "BridgeAppletHandler::describe"),
            ("applet.read.ping.v1", "applet.read.describe.v1"),
            ("1 passed", "0 passed"),
            ("0 ignored", "1 ignored"),
            (" ... ok", " ... ignored"),
            ("running 1 test", "running 2 tests"),
            ("running 1 test", "running 1 test\ntest other ... ok"),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                checks.verify_result("ping", RESULT.replace(original, change))

    def test_missing_or_duplicate_result_is_rejected(self):
        for output in ("", RESULT + RESULT, RESULT.replace("BridgeAppletHandler::ping", "")):
            with self.assertRaises(ValueError):
                checks.verify_result("ping", output)


if __name__ == "__main__":
    unittest.main()
