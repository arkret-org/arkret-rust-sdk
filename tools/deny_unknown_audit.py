#!/usr/bin/env python3
"""Audit `#[serde(deny_unknown_fields)]` distribution against Spec openness.

Enforces the unknown-field strictness policy (see cowork
`2026-07-14-sdk-wire-strong-type-convergence.md`, section "2026-07-15 decision"):

  1. No `cfg`-gated `deny_unknown_fields` (runtime accept/reject must be
     identical in every build; environment may only change signal strength).
  2. A Rust type mirroring a Spec object with `additionalProperties: true`
     (or a non-`false` additionalProperties schema / `unevaluatedProperties`
     that permits extras) MUST NOT carry `deny_unknown_fields` (C class).
  3. A type carrying `deny_unknown_fields` MUST NOT also flatten an extra map
     (the closed object would silently re-open).

The forward half of gate 2 ("every `additionalProperties: false` object has a
Rust owner that denies") is enforced for the mapped `models-discovery` surface
by the spec-struct drift gate invoked in `--check` mode. This tool also validates
the reverse: every existing `deny_unknown_fields` sits on a genuinely closed
boundary.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from schema_struct_gate import parse_struct, preceding_attributes, schema_property_names  # noqa: E402

from wire_value_audit import (  # noqa: E402
    POINTER_RE,
    SchemaResolver,
    mask_non_code,
    matching_brace,
    normalize_pointer,
    preceding_docs,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC_ROOT = ROOT.parent / "arkret" / "spec" / "v1" / "artifacts" / "schemas"
DEFAULT_ALLOWLIST = ROOT / "tools" / "deny_unknown_allowlist.json"
DEFAULT_INVENTORY = ROOT / "tools" / "deny_unknown_inventory.json"

DENY_RE = re.compile(r"deny_unknown_fields")
TYPE_DECL_RE = re.compile(r"\b(struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)")
CFG_ATTR_RE = re.compile(r"#\s*\[\s*cfg(?:_attr)?\s*\(")
FLATTEN_RE = re.compile(r"#\s*\[\s*serde\s*\([^)]*\bflatten\b")

# Cryptographic / canonical boundaries: deny is a completeness floor here, and
# these get explicit unknown-field negative tests. Membership is by file path.
A_CLASS_MARKERS = (
    "signatures/",
    "mls_governance_proof.rs",
    "mls_payloads.rs",
    "operation_payloads/",
    "event_wire.rs",
    "sdk_conformance.rs",
    "proof.rs",
    "jwt.rs",
    "signer.rs",
)


@dataclass(frozen=True)
class DenySite:
    crate: str
    file: str
    line: int
    kind: str
    value_kind: str
    spec_pointer: str | None
    cfg_gated: bool
    flatten_extra: bool


def preceding_attr_block(masked: str, decl_start: int) -> tuple[int, str]:
    """Return (block_start, block_text) for the attribute/doc run above a decl.

    Walks backward over the contiguous run of attribute (`#[...]`) and doc lines
    directly above the declaration, stopping at the first blank separator.
    """
    text = masked
    start = decl_start
    # Start of the line containing decl_start.
    line_start = text.rfind("\n", 0, decl_start) + 1
    idx = line_start
    while idx > 0:
        prev_line_end = idx - 1
        prev_line_start = text.rfind("\n", 0, prev_line_end) + 1
        stripped = text[prev_line_start:prev_line_end].strip()
        if stripped.startswith("#[") or stripped.startswith("#!") or stripped == "" or stripped.startswith("//"):
            idx = prev_line_start
            start = prev_line_start
            if stripped == "":
                # allow a single blank line inside the attr block, then stop if next is blank too
                break
            continue
        break
    return start, text[start:line_start]


def scan_file(path: Path, source_root: Path) -> list[DenySite]:
    source = path.read_text(encoding="utf-8")
    masked = mask_non_code(source)
    relative = path.relative_to(source_root).as_posix()
    crate = relative.split("/", 2)[1] if "/" in relative else relative
    sites: list[DenySite] = []
    for match in DENY_RE.finditer(masked):
        decl = TYPE_DECL_RE.search(masked, match.end())
        if decl is None:
            continue
        kind = decl.group(1)
        value_kind = decl.group(2)
        decl_start = decl.start()
        _, block_text = preceding_attr_block(masked, decl_start)
        # Only associate this deny with the decl if the deny lies within the
        # attribute block directly above it (no other type decl in between).
        between = masked[match.end() : decl_start]
        if TYPE_DECL_RE.search(between):
            continue
        # A `cfg_attr` line that also carries `deny_unknown_fields` gates the
        # deny on a build config -- forbidden, since runtime accept/reject must
        # not fork per build.
        cfg_gated = False
        for raw_line in block_text.splitlines():
            s = raw_line.strip()
            if "deny_unknown_fields" in s and CFG_ATTR_RE.search(s):
                cfg_gated = True
                break
        # Detect a flattened extra map inside the type body.
        flatten_extra = False
        opening = masked.find("{", decl.end())
        if opening != -1 and kind == "struct":
            try:
                closing = matching_brace(masked, opening)
            except ValueError:
                closing = -1
            if closing != -1:
                body = source[opening + 1 : closing]
                flatten_extra = bool(FLATTEN_RE.search(body))
        # TYPE_DECL_RE starts at the `struct` / `enum` token, after a possible
        # `pub ` prefix on the same line. Start at the declaration line so
        # `preceding_docs` does not see that prefix as an intervening code line
        # and discard an explicit schema pointer above the type.
        decl_line_start = source.rfind("\n", 0, decl_start) + 1
        docs = preceding_docs(source, decl_line_start)
        pointer_match = POINTER_RE.search(docs)
        pointer = normalize_pointer(pointer_match.group(1)) if pointer_match else None
        line = source.count("\n", 0, match.start()) + 1
        sites.append(
            DenySite(
                crate=crate,
                file=relative,
                line=line,
                kind=kind,
                value_kind=value_kind,
                spec_pointer=pointer,
                cfg_gated=cfg_gated,
                flatten_extra=flatten_extra,
            )
        )
    return sites


def scan_sites(source_root: Path) -> list[DenySite]:
    sites: list[DenySite] = []
    for path in sorted((source_root / "crates").glob("**/*.rs")):
        sites.extend(scan_file(path, source_root))
    return sorted(sites, key=lambda s: (s.file, s.line))


def name_inferred_node(resolver: SchemaResolver, site: DenySite) -> tuple[str | None, Any, Path | None]:
    name = resolver.rust_name_to_schema_name(site.value_kind)
    candidates = resolver.build_def_index().get(name, [])
    unique = list(dict.fromkeys((p, frag) for p, frag, _ in candidates))
    if len(unique) == 1:
        p, frag = unique[0]
        _, node = resolver.resolve_ref(p, resolver.pointer_node(f"{p.name}{frag}")[1] if frag else resolver.load(p))
        return f"{p.name}{frag}", node, p
    return None, None, None


def resolve_owner_node(resolver: SchemaResolver, site: DenySite) -> tuple[str | None, Any, Path | None]:
    """Return (effective_pointer, resolved_node, schema_path) for the type's Spec owner.

    Prefer the declared doc pointer, but fall back to name inference whenever the
    pointer is missing or resolves to something whose openness is indefinite --
    the two strategies are complementary (a pointer may target a `oneOf` wrapper
    schema, while name inference lands on the concrete object def). The schema
    file path is threaded along so that composition branches with relative or
    fragment-only `$ref`s resolve against the owning document, not the spec root
    directory.
    """
    pointer_result: tuple[str | None, Any, Path | None] = (None, None, None)
    if site.spec_pointer:
        try:
            path, node = resolver.pointer_node(site.spec_pointer)
            path, node = resolver.resolve_ref(path, node)
            pointer_result = (site.spec_pointer, node, path)
        except (FileNotFoundError, KeyError, json.JSONDecodeError, TypeError):
            pointer_result = (None, None, None)
    if pointer_result[1] is not None and object_openness(
        resolver, pointer_result[1], pointer_result[2]
    ) in {"closed", "open"}:
        return pointer_result
    inferred = name_inferred_node(resolver, site)
    if inferred[1] is not None and object_openness(resolver, inferred[1], inferred[2]) in {"closed", "open"}:
        return inferred
    return pointer_result if pointer_result[1] is not None else inferred


def object_openness(resolver: SchemaResolver, node: Any, path: Path | None = None) -> str:
    """closed | open | unspecified | non_object."""
    if not isinstance(node, dict):
        return "unspecified"
    node_type = node.get("type")
    is_object = node_type == "object" or (isinstance(node_type, list) and "object" in node_type)
    has_props = isinstance(node.get("properties"), dict)
    uneval = node.get("unevaluatedProperties")
    additional = node.get("additionalProperties")
    if additional is False or uneval is False:
        return "closed"
    if additional is True or additional == {} or isinstance(additional, dict):
        return "open"
    if uneval is True:
        return "open"
    # oneOf/anyOf/allOf composition without a top-level additionalProperties:
    for union_key in ("oneOf", "anyOf", "allOf"):
        branches = node.get(union_key)
        if isinstance(branches, list):
            shapes = set()
            for branch in branches:
                # Resolve branch $refs against the owning schema file when it
                # is known; the spec root is a directory, so fragment-only or
                # relative refs cannot resolve against it.
                bpath = path if path is not None else resolver.root
                try:
                    bpath, resolved = resolver.resolve_ref(bpath, branch)
                except (FileNotFoundError, KeyError, json.JSONDecodeError, TypeError):
                    shapes.add("unspecified")
                    continue
                shapes.add(object_openness(resolver, resolved, bpath))
            if "open" in shapes:
                return "open"
            if shapes <= {"closed"} and shapes:
                return "closed"
            return "unspecified"
    if is_object or has_props:
        # object with properties but no explicit additionalProperties: ambiguous
        return "unspecified"
    return "unspecified"


def a_or_b(site: DenySite) -> str:
    return "A" if any(marker in site.file for marker in A_CLASS_MARKERS) else "B"


def forward_closed_violations(source_root: Path, resolver: SchemaResolver,
                              mappings: dict[str, str]) -> list[str]:
    """Require strict derived deserialization for every registered closed object."""
    errors = []
    files: dict[str, tuple[str, str]] = {}
    for rust_type, pointer in mappings.items():
        relative, name = rust_type.rsplit("::", 1)
        if relative not in files:
            source = (source_root / relative).read_text(encoding="utf-8")
            files[relative] = source, mask_non_code(source)
        source, masked = files[relative]
        path, node = resolver.pointer_node(pointer)
        path, node = resolver.resolve_ref(path, node)
        if object_openness(resolver, node, path) != "closed":
            continue
        declaration = re.search(r"\b(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+" + re.escape(name) + r"\b", masked)
        if declaration is None:
            continue
        attributes = preceding_attributes(source, declaration.start(), masked)
        if not re.search(r"\bderive\s*\([^)]*\bDeserialize\b", attributes):
            continue
        # Transparent wrappers delegate deserialization to their single owner.
        if re.search(r"\b(?:try_from|from)\s*=|\btransparent\b", attributes):
            continue
        if isinstance(node, dict) and node.get("patternProperties"):
            opening = masked.find("{", declaration.end())
            body = source[opening:matching_brace(masked, opening)]
            # A closed-by-pattern object must retain its validated extension
            # map; deny_unknown_fields would reject protocol extension names.
            if re.search(r"\bflatten\b.{0,300}?\b(?:pub\s+)?\w+\s*:\s*(?:arkret_wire::)?XExtensionMap\b", body, re.S):
                continue
            if (relative == "crates/models-collaboration/src/objects/productivity.rs"
                    and name == "ClientUiState" and "deserialize_ui_extensions" in body):
                continue
        if not DENY_RE.search(attributes):
            errors.append(f"registered closed object derives Deserialize without deny_unknown_fields: {rust_type} -> {pointer}")
    return errors


def load_allowlist(path: Path) -> dict[str, dict[str, Any]]:
    if not path.exists():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {entry["rust_type"]: entry for entry in payload.get("entries", [])}


def shape_matched_owner(resolver: SchemaResolver, site: DenySite,
                        source_root: Path, mappings: dict[str, str]) -> tuple[str | None, Any, Path | None]:
    """Only infer an additional owner when its semantic name and exact field set agree."""
    if site.kind != "struct":
        return None, None, None
    file = source_root / site.file
    source = file.read_text(encoding="utf-8")
    masked = mask_non_code(source)
    declaration = re.search(
        r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+(" + re.escape(site.value_kind) + r")\b[^;{]*\{",
        masked,
    )
    if declaration is None:
        return None, None, None
    item = parse_struct(file, declaration, source, masked, source_root)
    if item.fields is None or not item.fields or item.has_flatten:
        return None, None, None
    spelling = resolver.rust_name_to_schema_name(site.value_kind)
    names = {spelling}
    for suffix in ("_wire", "_fields", "_body", "_payload"):
        if spelling.endswith(suffix):
            names.add(spelling[:-len(suffix)])
    pointers = {
        f"{path.name}{fragment}"
        for name in names
        for path, fragment, _ in resolver.build_def_index().get(name, [])
    }
    # A dedicated decoder may share its public counterpart's exact schema,
    # including owners declared in an adjacent generated file.
    if site.value_kind.endswith(("Wire", "Fields")):
        original = re.sub(r"(Wire|Fields)$", "", site.value_kind)
        pointers.update(pointer for key, pointer in mappings.items()
                        if key.rsplit("::", 1)[-1] == original and key.startswith(f"crates/{site.crate}/"))
    valid = []
    for pointer in sorted(pointers):
        try:
            path, node = resolver.pointer_node(pointer)
            path, node = resolver.resolve_ref(path, node)
            if (object_openness(resolver, node, path) in {"closed", "open"}
                    and schema_property_names(resolver, path, node) == set(item.fields)):
                valid.append((pointer, node, path))
        except (FileNotFoundError, KeyError, TypeError, ValueError):
            continue
    return valid[0] if len(valid) == 1 else (None, None, None)


def report(sites: list[DenySite], resolver: SchemaResolver, allowlist: dict[str, dict[str, Any]], mappings: dict[str, str] | None = None, source_root: Path | None = None) -> dict[str, Any]:
    entries = []
    for site in sites:
        key = f"{site.file}::{site.value_kind}"
        if mappings and key in mappings:
            pointer = mappings[key]
            owner_path, mapped_node = resolver.pointer_node(pointer)
            owner_path, node = resolver.resolve_ref(owner_path, mapped_node)
        else:
            pointer, node, owner_path = resolve_owner_node(resolver, site)
        openness = object_openness(resolver, node, owner_path) if node is not None else "unresolved"
        if openness not in {"closed", "open"} and source_root is not None:
            exact = shape_matched_owner(resolver, site, source_root, mappings or {})
            if exact[1] is not None:
                pointer, node, owner_path = exact
                openness = object_openness(resolver, node, owner_path)
        if openness == "closed":
            classification = a_or_b(site)
        elif openness == "open":
            classification = "C_violation"
        else:
            classification = "needs_review"
        override = allowlist.get(key)
        if override and override.get("classification"):
            classification = override["classification"]
        entries.append(
            {
                "rust_type": key,
                "crate": site.crate,
                "file": site.file,
                "line": site.line,
                "kind": site.kind,
                "value_kind": site.value_kind,
                "spec_pointer": pointer or site.spec_pointer,
                "schema_openness": openness,
                "classification": classification,
                "cfg_gated": site.cfg_gated,
                "flatten_extra": site.flatten_extra,
            }
        )
    return {
        "summary": {
            "total": len(entries),
            "by_classification": dict(sorted(Counter(e["classification"] for e in entries).items())),
            "by_openness": dict(sorted(Counter(e["schema_openness"] for e in entries).items())),
            "by_crate": dict(sorted(Counter(e["crate"] for e in entries).items())),
        },
        "entries": entries,
    }


def validate(payload: dict[str, Any], allowlist: dict[str, dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    seen = set()
    for entry in payload["entries"]:
        key = entry["rust_type"]
        seen.add(key)
        if entry["cfg_gated"]:
            errors.append(f"cfg-gated deny_unknown_fields (runtime behavior must not fork per build): {key}")
        if entry["flatten_extra"]:
            errors.append(f"deny_unknown_fields type also flattens an extra map (closed object re-opened): {key}")
        if entry["classification"] == "C_violation":
            errors.append(
                "deny_unknown_fields on an open (additionalProperties permits extras) object; "
                f"remove the deny so unknown fields are dropped, not rejected: {key} -> {entry['spec_pointer']}"
            )
    for key in sorted(set(allowlist) - seen):
        errors.append(f"stale deny allowlist entry (type no longer denies unknown fields): {key}")
    return errors


def without_lines(inventory: dict[str, Any]) -> dict[str, Any]:
    """Compare inventories by site identity and adjudication, not line number.

    A site is keyed by file and Rust type; an unrelated edit that only shifts
    its line is not drift.
    """
    return {
        **inventory,
        "entries": [
            {name: value for name, value in entry.items() if name != "line"}
            for entry in inventory.get("entries", [])
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spec-root", type=Path, default=DEFAULT_SPEC_ROOT)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--write-report", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    sites = scan_sites(args.source_root)
    resolver = SchemaResolver(args.spec_root)
    allowlist = load_allowlist(args.allowlist)
    registry_path = args.source_root / "tools" / "schema_struct_registry.json"
    mappings = {}
    if registry_path.exists():
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
        mappings = {entry["rust_type"]: entry["schema"] for entry in registry["mappings"]}
    payload = report(sites, resolver, allowlist, mappings, args.source_root)
    rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if args.write_report:
        with args.write_report.open("w", encoding="utf-8", newline="\n") as report_file:
            report_file.write(rendered)
    else:
        print(rendered, end="")
    if args.check:
        errors = validate(payload, allowlist)
        errors.extend(forward_closed_violations(args.source_root, resolver, mappings))
        forward_gate = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "spec-struct-proto" / "run_feasibility.py"),
                "--crate",
                "models-discovery",
                "--check",
            ],
            cwd=ROOT,
            check=False,
            text=True,
            capture_output=True,
        )
        if forward_gate.returncode != 0:
            errors.append(
                "closed-schema forward deny/shape gate failed:\n"
                + forward_gate.stdout
                + forward_gate.stderr
            )
        if args.inventory.exists() and args.source_root.resolve() == ROOT.resolve():
            tracked = json.loads(args.inventory.read_text(encoding="utf-8"))
            if without_lines(tracked) != without_lines(payload):
                errors.append(
                    "deny inventory drifted; regenerate tools/deny_unknown_inventory.json"
                )
        if errors:
            for error in errors:
                print(error, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
