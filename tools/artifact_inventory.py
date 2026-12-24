#!/usr/bin/env python3
"""Read-only inventory of the 1156–2159 SDK runs. Emit JSON on stdout.

Run from the SDK with python3 -B tools/artifact_inventory.py and redirect
outside the inspected tree. Requires POSIX du and the sibling cowork checkout.
Only top-level allocations are summed. Nodes can contain both source and build
output. Neither timestamps nor a missing citation authorize removal.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

RUN = Path("artifacts/1156-2159/20261220")
REPORT = Path("cowork/reports/acceptance/2026-12-20-0037-1156-2159-recovery-authorization.md")
NESTED = Path("mimi496/cotest") / RUN


def physical(path: Path) -> Path:
    for part in [*reversed(path.parents), path]:
        if stat.S_ISLNK(part.lstat().st_mode):
            raise ValueError(f"Refusing symlink: {part}")
    return path


def citations(report: Path) -> list[dict]:
    refs = []
    for line_no, line in enumerate(physical(report).read_text(encoding="utf-8").splitlines(), 1):
        if not line.startswith("|"):
            continue
        fields = line.strip("|").split("|")
        if len(fields) < 4:
            continue
        logs = re.findall(r"`([^`/]+\.log)`", fields[-2])
        prefixes = re.findall(r"`([a-f0-9]{16})`", fields[-1])
        if len(logs) != len(prefixes):
            raise ValueError(f"Unpaired log and digest at {report}:{line_no}")
        for name, prefix in zip(logs, prefixes):
            refs.append({"line": line_no, "name": name, "sha256_prefix": prefix})
    if not refs:
        raise ValueError(f"No log references parsed from {report}")
    return refs


def usage(root: Path, entries: list[Path]) -> dict[str, int]:
    # A single invocation accounts for hard links across sibling directories.
    if not entries:
        return {}
    names = [p.name for p in entries]
    if any("\n" in name or "\r" in name for name in names):
        raise ValueError("Line break in du input name")
    result = subprocess.run(
        ["du", "-P", "-s", "-k", *(f"./{name}" for name in names)],
        cwd=root, check=True, text=True, stdout=subprocess.PIPE,
    )
    sizes = {}
    for line in result.stdout.splitlines():
        size, path = line.split(maxsplit=1)
        sizes[Path(path).name] = int(size)
    if sizes.keys() != set(names):
        raise ValueError("Incomplete du output")
    return sizes


def timestamps(meta: os.stat_result) -> dict:
    return {
        "atime_utc": datetime.fromtimestamp(meta.st_atime, timezone.utc).isoformat(),
        "mtime_utc": datetime.fromtimestamp(meta.st_mtime, timezone.utc).isoformat(),
    }


def classify(entry: Path, mode: int) -> str:
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISREG(mode):
        return "log" if entry.suffix == ".log" else "evidence_or_other_file"
    if not stat.S_ISDIR(mode):
        return "special_file"
    children = set(os.listdir(entry))
    if ".git" in children:
        return "git_checkout"
    if "package" in children:
        return "package_archives_unpacked_sources_and_builds"
    if "registry" in children and ".package-cache" in children:
        return "cargo_cache"
    if ".rustc_info.json" in children:
        return "cargo_build"
    if entry.name in {"mimi496", "validation301"}:
        return "mixed_checkouts_and_evidence"
    return "other_directory"


def log_candidates(root: Path, names: set[str]):
    # Scope follows the acceptance report. Do not descend into targets, caches,
    # repository source, per-case state, or the symlink to the spec checkout.
    roots = [root]
    for relative in (Path("mimi496"), Path("validation301"), NESTED):
        directory = root
        for segment in relative.parts:
            directory /= segment
            try:
                if not stat.S_ISDIR(directory.lstat().st_mode):
                    break
            except FileNotFoundError:
                break
        else:
            roots.append(directory)
            if relative == NESTED:
                roots.extend(p for p in sorted(directory.iterdir()) if stat.S_ISDIR(p.lstat().st_mode))
    for directory in roots:
        for path in sorted(directory.iterdir()):
            if path.name in names and stat.S_ISREG(path.lstat().st_mode):
                yield path


def inventory(workspace: Path) -> dict:
    root = physical(workspace / "arkret-rust-sdk" / RUN)
    references = citations(workspace / REPORT)
    entries = sorted(root.iterdir())
    # Snapshot entry metadata before du reads the directories.
    metadata = {p.name: p.lstat() for p in entries}
    sizes = usage(root, entries)
    items = {}
    totals = defaultdict(int)
    for entry in entries:
        name = entry.name
        info = metadata[name]
        kind = classify(entry, info.st_mode)
        totals[kind] += sizes[name]
        items[name] = {
            "kind": kind, "du_kib": sizes[name], **timestamps(info),
            "evidence": [],
        }

    lookup = defaultdict(list)
    for ref in references:
        lookup[ref["name"], ref["sha256_prefix"]].append(ref["line"])
    matched = set()
    for path in log_candidates(root, {ref["name"] for ref in references}):
        relative = path.relative_to(root)
        with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW)) as f:
            info = os.fstat(f.fileno())
            digest = hashlib.file_digest(f, "sha256").hexdigest()
            after = os.fstat(f.fileno())
            if (info.st_size, info.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise ValueError(f"Log changed during read: {path}")
        key = path.name, digest[:16]
        matched.add(key)
        items[relative.parts[0]]["evidence"].append({
            "path": relative.as_posix(), "bytes": info.st_size, **timestamps(info),
            "sha256": digest, "report_lines": lookup.get(key, []),
        })
    unmatched = [r for r in references if (r["name"], r["sha256_prefix"]) not in matched]
    return {
        "root": RUN.as_posix(), "report": REPORT.as_posix(),
        "scope": [
            "Top-level names identify runs and entries. Allocation excludes the parent directory.",
            "du -P -s -k counts allocated KiB. Shared APFS blocks are not reclaimable estimates.",
            "atime and mtime describe each entry, not the last use of its descendants.",
            "Only cited log basenames at the SDK, validation, mimi and nested Cotest run levels are hashed.",
            "Report lines require a basename and SHA-256 prefix match. Other repositories are out of scope.",
        ],
        "du_kib_by_kind": dict(totals), "du_kib_entries": sum(sizes.values()),
        "report_citations": len(references), "matched_citations": len(references) - len(unmatched),
        "unmatched_in_scope": unmatched, "entries": items,
    }


if __name__ == "__main__":
    print(json.dumps(inventory(Path(__file__).absolute().parents[2]), indent=2))
