#!/usr/bin/env python3
"""Exercise Bridges' AppletHandler reads against this checkout of arkret-server.

Run with sibling arkret and bridges repositories. These are direct downstream
handler results, not evidence for HTTP admission or a deployed profile.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

SDK = Path(__file__).resolve().parents[1]
BRIDGES = SDK.parent / "bridges"
REGISTRY = SDK.parent / "arkret/spec/v1/artifacts/registry/contract-registry.json"
EVIDENCE = SDK / "tools/operation-coverage-evidence.json"
TEST_PREFIX = "web::tests::applet_reads::"
BUILD = ["cargo", "test", "--locked", "-p", "arkret-bridge-runtime", "--lib",
         "--no-run", "--message-format=json-render-diagnostics"]
OPERATIONS = {
    "ping": "ak.edge.applet.read.ping.v1",
    "describe": "ak.edge.applet.read.describe.v1",
    "resolve_actor": "ak.edge.applet.actor.read.resolve.v1",
}

# These three reads need a verified installation scope before any handler
# output can receive execution credit. Legacy lookups do not exercise it.
SCOPED_READS = {
    "ak.edge.applet.realm.read.resolve.v1",
    "ak.edge.applet.protocol.resource.get.v1",
    "ak.edge.applet.third_party_location.read.resolve.v1",
}


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def source_tree(root: Path) -> dict:
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root)

    paths = ["crates", "Cargo.toml", "Cargo.lock", ".cargo"]
    files = git("ls-files", "-coz", "--exclude-standard", "--", *paths)
    tree = hashlib.sha256()
    for name in sorted(set(files.split(b"\0")) - {b""}):
        tree.update(name + b"\0" + digest(root / name.decode()).encode())
    return {
        "head": git("rev-parse", "HEAD").decode().strip(),
        "modified": bool(git("status", "--porcelain", "--", *paths)),
        "source_sha256": tree.hexdigest(),
    }


def snapshot() -> dict:
    return {
        "sdk": source_tree(SDK),
        "bridges": source_tree(BRIDGES),
        "contract_registry_sha256": digest(REGISTRY),
        "operation_evidence_sha256": digest(EVIDENCE),
        "runner_sha256": digest(Path(__file__)),
    }


def verify_interfaces() -> None:
    entries = json.loads(REGISTRY.read_bytes())["operation_registry"]["operations"]
    evidence = json.loads(EVIDENCE.read_bytes())["operations"]
    for operation in SCOPED_READS:
        if sum(row["operation"] == operation for row in entries) != 1:
            raise ValueError(f"missing or ambiguous scoped read {operation}")
    for method, operation in OPERATIONS.items():
        reference = f"crates/server/src/applet.rs::AppletHandler::{method}"
        if (sum(row["operation"] == operation for row in entries) != 1
                or reference not in evidence[operation]["interface"]):
            raise ValueError(f"missing or ambiguous SDK binding for {operation}")


def build() -> Path:
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"], cwd=BRIDGES))
    target = Path(metadata["target_directory"]).resolve()
    server_sources = set()
    binaries = set()
    for line in subprocess.check_output(BUILD, cwd=BRIDGES).splitlines():
        row = json.loads(line)
        if row["reason"] != "compiler-artifact":
            continue
        unit = row["target"]
        source = Path(unit["src_path"]).resolve()
        if unit["name"] == "arkret_server" and "applet" in row["features"]:
            server_sources.add(source)
        if (source == BRIDGES / "crates/runtime/src/lib.rs" and row["profile"]["test"]
                and unit["name"] == "arkret_bridge_runtime" and row["executable"]):
            binaries.add(Path(row["executable"]).resolve(strict=True))
    if server_sources != {SDK / "crates/server/src/lib.rs"} or len(binaries) != 1:
        raise ValueError("build did not identify this SDK and one Bridges runtime test executable")
    binary = binaries.pop()
    if not binary.is_relative_to(target):
        raise ValueError("test executable outside the Cargo target directory")
    return binary


def verify_result(method: str, output: str) -> None:
    test = TEST_PREFIX + method
    lines = output.splitlines()
    reports = [s for s in lines if s.startswith("test result:")]
    markers = [s for s in lines if s.startswith("BridgeAppletHandler::")]
    if ([s for s in lines if s.startswith("running ")] != ["running 1 test"]
            or [s for s in lines if s.startswith("test ") and " ... " in s] != [f"test {test} ... ok"]
            or [s for s in lines if s.startswith("---- ")] != [f"---- {test} stdout ----"]
            or markers != [f"BridgeAppletHandler::{method} {OPERATIONS[method]}"]
            or len(reports) != 1 or not re.fullmatch(
                r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out; finished in .+",
                reports[0])):
        raise ValueError(f"missing or inconsistent handler execution for {test}")


def run() -> None:
    before = snapshot()
    verify_interfaces()
    binary = build()
    binary_hash = digest(binary)
    root = SDK.parent / "cotest/artifacts/applet-handler-coverage"
    root.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix="applet-", dir=root))
    tests = []
    for method, operation in OPERATIONS.items():
        symbol = TEST_PREFIX + method
        args = ["--exact", symbol, "--show-output", "--color", "never"]
        output = subprocess.check_output([binary, *args], cwd=BRIDGES / "crates/runtime")
        log = run_dir / f"{method}.log"
        log.write_bytes(output)
        verify_result(method, output.decode())
        tests.append({"operation": operation, "handler": f"BridgeAppletHandler::{method}",
                      "test": symbol, "arguments": args, "stdout_sha256": digest(log)})
    if before != snapshot() or binary_hash != digest(binary):
        raise ValueError("source or executable changed during verification")
    receipt = run_dir / "receipt.json"
    data = {"scope": "direct AppletHandler reads with fixture resolver",
            "unverified_scoped_reads": sorted(SCOPED_READS),
            "sources": before, "build": BUILD, "binary_sha256": binary_hash, "passed": tests}
    receipt.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"{len(tests)} direct handler tests passed: {receipt}")


if __name__ == "__main__":
    run()
