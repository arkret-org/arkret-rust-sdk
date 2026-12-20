#!/usr/bin/env python3
"""Reject drift from Arkret's canonical UTC-millisecond wire profile."""

from __future__ import annotations

import re
import sys
from pathlib import Path

from optional_timestamp_audit import DEFAULT_SPEC_ROOT, report_errors, run


ROOT = Path(__file__).resolve().parents[1]
CRATES = ROOT / "crates"
EXTERNAL_FORMATTER_FILES = {Path("crates/signatures/src/protocol_api/webvh/inception.rs")}


def main() -> int:
    errors: list[str] = []
    for path in sorted(CRATES.rglob("*.rs")):
        relative = path.relative_to(ROOT)
        text = path.read_text(encoding="utf-8")
        if re.search(r"\bexpires_at_unix(?:_ms)?\b", text):
            errors.append(f"{relative}: Arkret wire instant must not use expires_at_unix*")
        if (
            "to_rfc3339_opts" in text
            and relative not in EXTERNAL_FORMATTER_FILES
            and relative != Path("crates/canonical/src/canonical.rs")
        ):
            errors.append(f"{relative}: use the shared canonical timestamp formatter")
        if re.search(r"\.to_rfc3339\(\)", text):
            errors.append(f"{relative}: use the shared canonical timestamp formatter")
        if relative in {
            Path("crates/server/src/cursor.rs"),
            Path("crates/server/src/cursor_authority.rs"),
        }:
            for pattern in (r"\bcursor\.t\b", r"\bcursor\.x\b", r"\bpub\s+[tx]\s*:"):
                if re.search(pattern, text):
                    errors.append(f"{relative}: forbidden cursor t/x representation remains")

    if report_errors(run(DEFAULT_SPEC_ROOT)):
        errors.append("timestamp schema or canonical representation mismatch")

    if errors:
        print("time representation lint failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print("time representation lint passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
