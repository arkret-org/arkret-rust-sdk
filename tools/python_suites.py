"""Partition the SDK unittest discovery by manifest check without rerunning cases."""

from __future__ import annotations

from collections import Counter
import inspect
from pathlib import Path
import sys
import unittest


def cases(suite):
    for case in suite:
        if isinstance(case, unittest.TestSuite):
            yield from cases(case)
        else:
            yield case


def identity(case):
    return (Path(inspect.getfile(type(case))).resolve(), type(case).__qualname__, case._testMethodName)


def partition(discovered, selectors):
    """Give each method one owner. Preserve discovery order within a suite."""
    groups = {key: [] for key in selectors}
    groups["sdk.python-discovery"] = []
    inventory = Counter()
    for case in discovered:
        path, cls, method = identity(case)
        owners = [key for key, files in selectors.items()
                  if path in files and files[path] in (None, cls)]
        if len(owners) > 1:
            raise ValueError(f"overlapping Python checks for {case.id()}: {owners}")
        inventory[path, cls, method] += 1
        groups[owners[0] if owners else "sdk.python-discovery"].append(case)
    if not inventory or max(inventory.values()) > 1:
        raise ValueError("empty or duplicate unittest discovery")
    if inventory != Counter(identity(case) for group in groups.values() for case in group):
        raise ValueError("unittest inventory mismatch")
    for key in selectors:
        missing = set(selectors[key]) - {identity(case)[0] for case in groups[key]}
        if missing:
            raise ValueError(f"missing unittest module for {key}: {missing}")
    return groups


def discover(root, checks):
    root = root.resolve()
    # A direct invocation of tools/compatibility_gate.py puts tools/ on
    # sys.path. The discovered modules also import the SDK's tools package.
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    loader = unittest.TestLoader()
    discovered = list(cases(loader.discover(str(root / "tools"), pattern="test_*.py")))
    if loader.errors:
        raise ValueError("\n".join(loader.errors))
    # This suite needs the complete sibling checkout in compatibility.yml.
    selectors = {"workspace-only": {root / "tools/test_compatibility_gate.py": "CompatibilityWorkspaceTests"}}
    for check in checks:
        command = check["command"]
        if command[0] != "python" or not check["id"].endswith("-regression"):
            continue
        if command == ["python", "tools/test_dep_matrix.py"]:
            continue  # Standalone script with its own top-level function runner.
        if command[1:3] == ["-m", "unittest"]:
            files = {root / (module.replace(".", "/") + ".py"): None for module in command[3:]}
        elif command[1] == "-m" and len(command) == 3:
            files = {root / (command[2].replace(".", "/") + ".py"): None}
        elif command[2:] == ["--tools-only"] and command[1] == "tools/test_compatibility_gate.py":
            files = {root / command[1]: "CompatibilityGateTests"}
        elif len(command) == 2 and command[1].endswith(".py"):
            files = {root / command[1]: None}
        else:
            raise ValueError(f"unrecognized Python regression command: {command}")
        selectors[check["id"]] = files
    return partition(discovered, selectors)


def execute(group):
    actual = Counter()

    class Result(unittest.TextTestResult):
        def startTest(self, case):
            actual[identity(case)] += 1
            super().startTest(case)

    expected = Counter(map(identity, group))
    result = unittest.TextTestRunner(resultclass=Result).run(unittest.TestSuite(group))
    return int(not result.wasSuccessful() or actual != expected)
