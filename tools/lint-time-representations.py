#!/usr/bin/env python3
"""Reject drift from Arkret's canonical UTC-millisecond wire profile."""

from __future__ import annotations

import re
import sys
from pathlib import Path

from schema_struct_gate import attached_prefix
from wire_value_audit import mask_non_code, matching_brace


ROOT = Path(__file__).resolve().parents[1]
CRATES = ROOT / "crates"
EXTERNAL_FORMATTER_FILES = {Path("crates/signatures/src/protocol_api/webvh/inception.rs")}
EXTERNAL_DATETIME_FIELDS = {
    (Path("crates/identity/src/resolvers/did_webvh.rs"), "version_created_at"),
    (Path("crates/models-identity/src/service_identity.rs"), "version_created_at"),
    (Path("crates/models-applet/src/applet/registration.rs"), "version_created_at"),
    (
        Path("crates/models-applet/src/applet/generated/registration_contracts.rs"),
        "version_created_at",
    ),
    (Path("crates/signatures/src/protocol_api/webvh/inception.rs"), "version_created_at"),
}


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
            Path("crates/wire/src/cursor.rs"),
            Path("crates/server/src/cursor_authority.rs"),
        }:
            for pattern in (r"\bcursor\.t\b", r"\bcursor\.x\b", r"\bpub\s+[tx]\s*:"):
                if re.search(pattern, text):
                    errors.append(f"{relative}: forbidden cursor t/x representation remains")

    type_pattern = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+\w+[^;{]*\{")
    field_pattern = re.compile(
        r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*"
        r"[^,\n]*\b(?:arkret_canonical::)?Timestamp\b[^,\n]*,?\s*$"
    )
    for path in sorted(CRATES.rglob("*.rs")):
        source = path.read_text(encoding="utf-8")
        masked = mask_non_code(source)
        relative = path.relative_to(ROOT)
        for match in type_pattern.finditer(masked):
            attributes = attached_prefix(source, match.start(), masked)
            derives = " ".join(re.findall(r"\bderive\s*\(([^)]*)\)", attributes, re.DOTALL))
            serializes = bool(re.search(r"\bSerialize\b", derives))
            deserializes = bool(re.search(r"\bDeserialize\b", derives)) and not bool(re.search(r"\b(?:try_from|from)\s*=", attributes))
            if not (serializes or deserializes):
                continue
            opening = masked.find("{", match.start(), match.end())
            closing = matching_brace(masked, opening)
            for field in field_pattern.finditer(masked, opening + 1, closing):
                field_attrs = attached_prefix(source, field.start(), masked)
                if re.search(r"\bskip\b", field_attrs):
                    continue
                if (relative, field.group(1)) in EXTERNAL_DATETIME_FIELDS:
                    continue
                with_adapter = bool(re.search(r'\bwith\s*=\s*"[^"]*canonical_timestamp"', field_attrs))
                serialize_adapter = bool(re.search(r'\bserialize_with\s*=\s*"[^"]*(?:serialize_(?:optional_)?canonical_timestamp|canonical_timestamp::serialize)"', field_attrs))
                deserialize_adapter = bool(re.search(r'\bdeserialize_with\s*=\s*"[^"]*(?:deserialize_(?:optional_canonical_timestamp|canonical_timestamp|non_null_optional_timestamp)|canonical_timestamp::deserialize)"', field_attrs))
                if not with_adapter and ((serializes and not serialize_adapter) or (deserializes and not deserialize_adapter)):
                    line = source.count("\n", 0, field.start()) + 1
                    errors.append(f"{relative}:{line}: serde Timestamp field lacks canonical timestamp adapter")

    if errors:
        print("time representation lint failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print("time representation lint passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
