#!/usr/bin/env python3
"""Audit `#[serde(deny_unknown_fields)]` distribution against Spec openness.

Enforces the unknown-field strictness policy:

  1. No `cfg`-gated `deny_unknown_fields` (runtime accept/reject must be
     identical in every build; environment may only change signal strength).
  2. A Rust type mirroring a Spec object with `additionalProperties: true`
     (or a non-`false` additionalProperties schema / `unevaluatedProperties`
     that permits extras) MUST NOT carry `deny_unknown_fields` (C class).
  3. A type carrying `deny_unknown_fields` MUST NOT also flatten an extra map
     (the closed object would silently re-open).
  4. A regenerated inventory cannot approve an unreviewed site.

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

from schema_struct_gate import parse_struct, preceding_attributes, schema_property_names, scan_structs, rename_field, NAMED_FIELD_RE, RENAME_RE, RENAME_ALL_RE, serde_arguments  # noqa: E402

from wire_value_audit import (  # noqa: E402
    POINTER_RE,
    SchemaResolver,
    mask_non_code,
    matching_brace,
    matching_delimiter,
    split_top_level_fields,
    normalize_pointer,
    preceding_docs,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC_ROOT = ROOT.parent / "arkret" / "spec" / "v1" / "artifacts" / "schemas"
DEFAULT_ALLOWLIST = ROOT / "tools" / "deny_unknown_allowlist.json"
DEFAULT_INVENTORY = ROOT / "artifacts" / "deny-unknown-audit" / "inventory.json"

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
    if node.get("patternProperties"):
        return "open"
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
            # allOf is an intersection: an explicitly closed conjunct cannot
            # be opened by another conjunct that merely adds constraints.
            if union_key == "allOf" and "closed" in shapes:
                return "closed"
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
    # Deployment DTOs have a private, closed contract and intentionally
    # have no public operation-registry schema pointer.
    for file in (source_root / "crates/deployment-contracts/src").rglob("*.rs"):
        source = file.read_text(encoding="utf-8")
        code = mask_non_code(source)
        for match in re.finditer(r"\bpub\s+struct\s+(\w+)\b", code):
            attrs = preceding_attributes(source, match.start(), code)
            if (re.search(r"\bderive\s*\([^)]*\bDeserialize\b", attrs)
                    and not DENY_RE.search(attrs)):
                errors.append(f"deployment DTO must reject unknown fields: {file}::{match[1]}")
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
    entries = payload.get("entries", [])
    for entry in entries:
        if not isinstance(entry.get("rationale"), str) or len(entry["rationale"].strip()) < 25:
            raise ValueError(f"deny audit decision needs an explicit rationale: {entry.get('rust_type')}")
        if entry.get("classification") == "internal_test_fixture" and "/tests/" not in entry["rust_type"]:
            raise ValueError(f"test-only decision points outside an integration test: {entry['rust_type']}")
    return {entry["rust_type"]: entry for entry in entries}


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


def forbidden_conjunct_members(resolver: SchemaResolver, path: Path, node: Any,
                               seen: frozenset[tuple[Path, int]] = frozenset()) -> set[str]:
    """Member names forbidden unconditionally by a single-member required negation."""
    path, node = resolver.resolve_ref(path, node)
    marker = (path, id(node))
    if not isinstance(node, dict) or marker in seen:
        return set()
    seen = seen | {marker}
    result = set()
    negated = node.get("not")
    if isinstance(negated, dict):
        # JSON Schema annotations do not alter the required-member negation.
        negated = {key: value for key, value in negated.items()
                   if key not in {"$comment", "description", "title"}}
        if set(negated) == {"required"} and isinstance(negated["required"], list) and len(negated["required"]) == 1:
            result.add(negated["required"][0])
        if set(negated) == {"anyOf"}:
            for branch in negated["anyOf"]:
                if isinstance(branch, dict) and set(branch) == {"required"} and len(branch["required"]) == 1:
                    result.add(branch["required"][0])
    for branch in node.get("allOf", []):
        result.update(forbidden_conjunct_members(resolver, path, branch, seen))
    return result


def selected_conditions(node: dict, branch: dict):
    """Resolve only exact, required string discriminators proven by this branch."""
    for clause in node.get("allOf", []):
        condition = clause.get("if") if isinstance(clause, dict) else None
        if not isinstance(condition, dict) or set(condition) != {"required", "properties"}:
            continue
        required = condition["required"]
        if len(required) != 1 or required[0] not in branch.get("required", []):
            continue
        tag = required[0]
        if set(condition["properties"]) != {tag}:
            continue
        rule = condition["properties"][tag]
        actual = branch.get("properties", {}).get(tag, {})
        if not isinstance(rule, dict) or set(rule) != {"const"} or not isinstance(actual, dict):
            continue
        value = actual.get("const")
        if isinstance(value, str) and isinstance(rule["const"], str):
            yield clause.get("then" if value == rule["const"] else "else", {})


def reviewed_schema_owner(resolver: SchemaResolver, site: DenySite,
                          source_root: Path, pointers: list[str], inherited_tag: str | None = None, exclusive_branch: int | None = None, branch_path: str | None = None,
                          minimal_when: dict[str, str] | None = None) -> tuple[str, Any, Path]:
    """Recheck every explicitly reviewed branch against the current Rust declaration."""
    key = f"{site.file}::{site.value_kind}"
    file = source_root / site.file
    source = file.read_text(encoding="utf-8")
    masked = mask_non_code(source)
    declaration = re.search(
        r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+(" + re.escape(site.value_kind) + r")\b[^;{]*\{",
        masked,
    )
    item = parse_struct(file, declaration, source, masked, source_root) if declaration else None
    if item is None or item.fields is None or item.has_flatten or not pointers:
        raise ValueError(f"reviewed schema owner has no checkable closed struct: {key}")
    result = None
    for pointer in pointers:
        try:
            path, node = resolver.pointer_node(pointer)
        except (KeyError, IndexError, OSError, TypeError) as error:
            raise ValueError(f"unresolved reviewed schema owner: {key} -> {pointer}") from error
        # A reference can narrow the target with sibling constraints.
        local_bans = forbidden_conjunct_members(resolver, path, {"not": node.get("not")}) if isinstance(node, dict) else set()
        path, node = resolver.resolve_ref(path, node)
        admissible = schema_property_names(resolver, path, node) - forbidden_conjunct_members(resolver, path, node)
        admissible -= local_bans
        if minimal_when is not None:
            # A conditional maxProperties equal to the number of mandatory
            # fields leaves no room for optional members of the live carrier.
            required = set(node.get("required", []))
            if len(minimal_when) != 1 or not minimal_when.keys() <= required <= admissible:
                raise ValueError(f"invalid minimal branch discriminator: {key} -> {pointer}")
            tag, value = next(iter(minimal_when.items()))
            condition = {"properties": {tag: {"const": value}}, "required": [tag]}
            matches = [clause for clause in node.get("allOf", []) if clause.get("if") == condition]
            if len(matches) != 1 or matches[0].get("then") != {"maxProperties": len(required)}:
                raise ValueError(f"reviewed minimal branch drift: {key} -> {pointer}")
            admissible = required
        if exclusive_branch is not None:
            branches = node.get("oneOf")
            if not isinstance(branches, list) or not 0 <= exclusive_branch < len(branches):
                raise ValueError(f"reviewed exclusive branch disappeared: {key} -> {pointer}")
            branch = branches[exclusive_branch]
            for selected in selected_conditions(node, branch):
                admissible -= forbidden_conjunct_members(resolver, path, selected)
            admissible -= forbidden_conjunct_members(resolver, path, branch)
        if branch_path:
            branch = node
            union_kind = None
            for part in branch_path.split("/"):
                if isinstance(branch, list):
                    selected = branch[int(part)]
                    if union_kind == "oneOf" and all(
                            isinstance(item, dict) and set(item) == {"required"}
                            and len(item["required"]) == 1 for item in branch):
                        admissible -= {item["required"][0] for item in branch if item is not selected}
                    branch = selected
                    union_kind = None
                else:
                    union_kind = part
                    branch = branch[part]
                if isinstance(branch, dict):
                    admissible -= forbidden_conjunct_members(resolver, path, branch)
        if inherited_tag is not None:
            discriminator = node.get("properties", {}).get(inherited_tag, {})
            if not isinstance(discriminator, dict) or not isinstance(discriminator.get("const"), str):
                raise ValueError(f"reviewed tagged variant lacks its required const discriminator: {key} -> {pointer}")
            admissible.discard(inherited_tag)
        if object_openness(resolver, node, path) != "closed" or admissible != set(item.fields):
            raise ValueError(f"reviewed schema owner drift: {key} -> {pointer}")
        if result is None:
            result = (pointer, node, path)
    assert result is not None
    return result


def contextual_owners(resolver: SchemaResolver, source_root: Path,
                      mappings: dict[str, str]) -> dict[str, str]:
    """Trace an explicitly registered member's exact Rust type to its schema.

    An inline nested schema need not have the same name as its Rust type.
    Accept a contextual match only when the actual referenced Rust struct is
    unambiguous, the complete property set agrees, and all observed contexts
    agree on the resolved schema. Reject flatten, dynamic maps and unresolved
    unions rather than guessing at a semantic owner.
    """
    structs = scan_structs(source_root)
    # Dedicated private serde decoders still carry a concrete wire shape.
    private_struct = re.compile(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)[^;{]*\{")
    for file in sorted((source_root / "crates").glob("*/src/**/*.rs")):
        source = file.read_text(encoding="utf-8")
        masked = mask_non_code(source)
        for match in private_struct.finditer(masked):
            name = match.group(1)
            if not name.endswith(("Wire", "Fields")):
                continue
            key = f"{file.relative_to(source_root).as_posix()}::{name}"
            if key not in structs:
                structs[key] = parse_struct(file, match, source, masked, source_root)
    by_name: dict[str, list[Any]] = {}
    for item in structs.values():
        by_name.setdefault(item.name, []).append(item)

    def nested_member(pointer: str, name: str, seen: frozenset[tuple[Path, int]] = frozenset()) -> list[str]:
        escaped = name.replace("~", "~0").replace("/", "~1")
        try:
            path, node = resolver.pointer_node(pointer)
            path, node = resolver.resolve_ref(path, node)
        except (FileNotFoundError, KeyError, TypeError, ValueError):
            return []
        marker = (path, id(node))
        if not isinstance(node, dict) or marker in seen:
            return []
        seen = seen | {marker}
        base = pointer if "#" in pointer else pointer + "#"
        result = []
        if name in node.get("properties", {}):
            result.append(base + "/properties/" + escaped)
        for kind in ("allOf", "oneOf", "anyOf"):
            for index, _ in enumerate(node.get(kind, [])):
                result.extend(nested_member(base + f"/{kind}/{index}", name, seen))
        return result

    def unwrap_field(pointer: str, rust_type: str) -> tuple[str, str] | None:
        rust_type = rust_type.strip()
        while True:
            wrapper = re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*::)*(Option|Box|Vec)\s*<\s*(.+)\s*>", rust_type, re.DOTALL)
            if wrapper is None:
                break
            kind, rust_type = wrapper.groups()
            if kind == "Vec":
                base = pointer if "#" in pointer else pointer + "#"
                pointer = base + "/items"
        if not re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*", rust_type.strip()):
            return None
        return pointer, rust_type.strip().rsplit("::", 1)[-1]

    def select_child(parent: Any, name: str) -> Any | None:
        candidates = by_name.get(name, [])
        same_file = [item for item in candidates if item.file == parent.file]
        same_crate = [item for item in candidates if item.file.split("/")[1] == parent.file.split("/")[1]]
        choices = same_file or same_crate or candidates
        return choices[0] if len(choices) == 1 else None

    resolved = dict(mappings)
    inferred: dict[str, str] = {}
    ambiguous: set[str] = set()
    # Re-evaluate known contexts as new nested parents become reachable. An
    # inconsistent type never becomes an owner of further child mappings.
    while True:
        candidates: dict[str, list[tuple[str, str, str]]] = {}
        for parent_key, parent_pointer in resolved.items():
            parent = structs.get(parent_key)
            if parent is None or parent.fields is None:
                continue
            for name, (rust_type, _) in parent.scalar_fields.items():
                for pointer in nested_member(parent_pointer, name):
                    field = unwrap_field(pointer, rust_type)
                    if field is None:
                        continue
                    pointer, child_name = field
                    child = select_child(parent, child_name)
                    if child is None or child.rust_type in mappings or child.rust_type in ambiguous or child.fields is None or child.has_flatten:
                        continue
                    try:
                        path, node = resolver.pointer_node(pointer)
                        path, node = resolver.resolve_ref(path, node)
                        openness = object_openness(resolver, node, path)
                        if openness not in {"closed", "open"} or schema_property_names(resolver, path, node) != set(child.fields):
                            continue
                    except (FileNotFoundError, KeyError, TypeError, ValueError, AttributeError):
                        continue
                    canonical = json.dumps(node, sort_keys=True, separators=(",", ":"))
                    candidates.setdefault(child.rust_type, []).append((pointer, str(path), canonical))
        # A private decoder with the same fields as its public counterpart
        # inherits only a known contextual owner in the same file or crate.
        for parent_key, pointer in resolved.items():
            parent = structs.get(parent_key)
            if parent is None:
                continue
            for suffix in ("Wire", "Fields"):
                child = select_child(parent, parent.name + suffix)
                if child is None or child.rust_type in mappings or child.rust_type in ambiguous or child.fields is None or child.has_flatten:
                    continue
                try:
                    path, node = resolver.pointer_node(pointer)
                    path, node = resolver.resolve_ref(path, node)
                    if object_openness(resolver, node, path) not in {"closed", "open"} or schema_property_names(resolver, path, node) != set(child.fields):
                        continue
                except (FileNotFoundError, KeyError, TypeError, ValueError, AttributeError):
                    continue
                canonical = json.dumps(node, sort_keys=True, separators=(",", ":"))
                candidates.setdefault(child.rust_type, []).append((pointer, str(path), canonical))
        additions = {}
        conflicting = set()
        for key, values in candidates.items():
            if len({(path, node) for _, path, node in values}) == 1:
                additions[key] = min(pointer for pointer, _, _ in values)
            else:
                conflicting.add(key)
        if conflicting:
            ambiguous.update(conflicting)
            inferred = {}
            resolved = dict(mappings)
            continue
        if additions == inferred:
            return inferred
        inferred = additions
        resolved = {**mappings, **inferred}


def contextual_enum_owners(resolver: SchemaResolver, source_root: Path,
                           mappings: dict[str, str], sites: list[DenySite],
                           reviewed: dict[str, dict[str, Any]] | None = None) -> dict[str, str]:
    """Check an internally tagged union through a registered parent's field.

    The discriminator and complete serialized member set must agree in every
    variant. Untagged, flattened or otherwise ambiguous variants stay pending.
    """
    structs = scan_structs(source_root)
    enum_sites = [site for site in sites if site.kind == "enum"]
    by_name: dict[str, list[DenySite]] = {}
    for site in enum_sites:
        by_name.setdefault(site.value_kind, []).append(site)

    def shape(site: DenySite, seen: frozenset[str] = frozenset()) -> tuple[str, dict[str, set[str]]] | None:
        identity = f"{site.file}::{site.value_kind}"
        if identity in seen:
            return None
        seen = seen | {identity}
        source = (source_root / site.file).read_text(encoding="utf-8")
        masked = mask_non_code(source)
        match = re.search(r"\b(?:pub(?:\([^)]*\))?\s+)?enum\s+" + re.escape(site.value_kind) + r"\b[^;{]*\{", masked)
        if match is None:
            return None
        attrs = " ".join(serde_arguments(preceding_attributes(source, match.start(), masked)))
        tag = re.search(r'\btag\s*=\s*"([^"]+)"', attrs)
        untagged = re.search(r'\buntagged\b', attrs) is not None
        if (tag is None and not untagged) or re.search(r'\bcontent\b', attrs):
            return None
        style_match = RENAME_ALL_RE.search(attrs)
        style = style_match.group(1) if style_match else None
        tag_name = tag.group(1) if tag else ""
        opening = masked.find("{", match.start(), match.end())
        closing = matching_brace(masked, opening)
        variants = {}
        for _, raw in split_top_level_fields(source[opening + 1:closing], masked[opening + 1:closing]):
            code = mask_non_code(raw)
            offset = 0
            while True:
                while offset < len(code) and code[offset].isspace():
                    offset += 1
                if not code.startswith("#[", offset):
                    break
                offset = matching_delimiter(code, offset + 1) + 1
            variant = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*", code[offset:])
            if variant is None:
                return None
            attrs = " ".join(serde_arguments(raw[:offset]))
            if re.search(r"\b(?:skip|other|untagged)\b", attrs):
                return None
            rename = RENAME_RE.search(attrs)
            name = rename.group(1) if rename else (
                SchemaResolver.rust_name_to_schema_name(variant.group(1)) if style == "snake_case"
                else rename_field(variant.group(1), style, variant=True)
            )
            rest = code[offset + variant.end():].strip()
            fields = {tag_name} if tag_name else set()
            if rest.startswith("{"):
                start = code.find("{", offset + variant.end())
                end = matching_brace(code, start)
                for _, field in split_top_level_fields(raw[start+1:end], code[start+1:end]):
                    parsed = NAMED_FIELD_RE.search(mask_non_code(field).strip())
                    field_attrs = " ".join(serde_arguments(field))
                    if parsed is None or re.search(r"\b(?:flatten|skip)\b", field_attrs):
                        return None
                    rename = RENAME_RE.search(field_attrs)
                    fields.add(rename.group(1) if rename else parsed.group(1))
            elif rest.startswith("("):
                wrapped = re.fullmatch(r"\(\s*(?:Box\s*<\s*)?(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\s*>?\s*\)", rest)
                if wrapped is None:
                    return None
                choices = [item for item in structs.values() if item.name == wrapped.group(1)]
                same_file = [item for item in choices if item.file == site.file]
                same_crate = [item for item in choices if item.file.startswith(f"crates/{site.crate}/")]
                choices = same_file or same_crate or choices
                if not choices and untagged:
                    candidates = by_name.get(wrapped.group(1), [])
                    if len(candidates) != 1:
                        return None
                    nested = shape(candidates[0], seen)
                    if nested is None or nested[0]:
                        return None
                    for nested_name, nested_fields in nested[1].items():
                        variants[f"{name}/{nested_name}"] = nested_fields
                    continue
                if len(choices) != 1 or choices[0].fields is None or choices[0].has_flatten:
                    return None
                fields.update(choices[0].fields)
            elif rest:
                return None
            if name in variants:
                return None
            variants[name] = fields
        return (tag_name, variants) if variants else None

    def branch_tag(path: Path, node: Any, tag: str, seen: frozenset[tuple[Path, int]] = frozenset()) -> set[str]:
        path, node = resolver.resolve_ref(path, node)
        marker = (path, id(node))
        if not isinstance(node, dict) or marker in seen:
            return set()
        seen = seen | {marker}
        result = set()
        value = node.get("properties", {}).get(tag)
        if isinstance(value, dict):
            _, value = resolver.resolve_ref(path, value)
            const = value.get("const")
            if isinstance(const, str):
                result.add(const)
            elif isinstance(value.get("enum"), list) and len(value["enum"]) == 1 and isinstance(value["enum"][0], str):
                result.add(value["enum"][0])
        for branch in node.get("allOf", []):
            result.update(branch_tag(path, branch, tag, seen))
        return result

    def schema_matches(pointer: str, variant_shape: tuple[str, dict[str, set[str]]], branch_indices: list[int] | None = None) -> tuple[str, str] | None:
        try:
            path, node = resolver.pointer_node(pointer)
            path, node = resolver.resolve_ref(path, node)
            if object_openness(resolver, node, path) != "closed" or not isinstance(node, dict):
                return None
            tag, expected = variant_shape
            def leaves(branch_path: Path, branch: Any) -> list[tuple[Path, Any]]:
                branch_path, branch = resolver.resolve_ref(branch_path, branch)
                if not isinstance(branch, dict):
                    return []
                # A common identifier may select one alternative of a closed
                # tagged union via an allOf containing only a tag restriction.
                conjuncts = branch.get("allOf")
                if isinstance(conjuncts, list) and len(conjuncts) == 2:
                    restricted = conjuncts[1]
                    if (isinstance(restricted, dict)
                            and set(restricted) == {"properties", "required"}
                            and restricted["required"] == [tag]
                            and set(restricted["properties"]) == {tag}
                            and set(restricted["properties"][tag]) == {"const"}):
                        selected = restricted["properties"][tag]["const"]
                        return [(p, leaf) for p, leaf in leaves(branch_path, conjuncts[0])
                                if branch_tag(p, leaf, tag) == {selected}]
                union = branch.get("oneOf", branch.get("anyOf"))
                if isinstance(union, list) and not branch.get("properties"):
                    return [leaf for item in union for leaf in leaves(branch_path, item)]
                return [(branch_path, branch)]

            if branch_indices is None:
                branches = leaves(path, node)
            else:
                union = node.get("oneOf", node.get("anyOf"))
                if not isinstance(union, list) or not branch_indices or any(
                        not 0 <= index < len(union) for index in branch_indices):
                    return None
                branches = [leaf for index in branch_indices for leaf in leaves(path, union[index])]
            if not branches:
                return None
            if not tag:
                if not all(object_openness(resolver, branch, branch_path) == "closed"
                           for branch_path, branch in branches):
                    return None
                actual = Counter(frozenset(schema_property_names(resolver, branch_path, branch))
                                 for branch_path, branch in branches)
                if actual == Counter(frozenset(fields) for fields in expected.values()):
                    return str(path), json.dumps(node, sort_keys=True, separators=(",", ":"))
                return None
            actual = {}
            for branch_path, branch in branches:
                if object_openness(resolver, branch, branch_path) != "closed":
                    return None
                tags = branch_tag(branch_path, branch, tag)
                if not tags and not any(k in branch for k in ("allOf", "oneOf", "anyOf", "if")):
                    values = branch.get("properties", {}).get(tag, {}).get("enum")
                    if isinstance(values, list) and values and all(isinstance(value, str) for value in values):
                        tags = set(values)
                        fields = schema_property_names(resolver, branch_path, branch)
                        for name in tags:
                            if name in actual and actual[name] != fields:
                                return None
                            actual[name] = fields
                        continue
                if len(tags) != 1:
                    return None
                name = next(iter(tags))
                fields = schema_property_names(resolver, branch_path, branch)
                if name in actual and actual[name] != fields:
                    return None
                actual[name] = fields
            if actual == expected:
                return str(path), json.dumps(node, sort_keys=True, separators=(",", ":"))
        except (FileNotFoundError, KeyError, TypeError, ValueError, AttributeError):
            return None
        return None

    result: dict[str, list[tuple[str, str, str]]] = {}
    for site in enum_sites:
        key = f"{site.file}::{site.value_kind}"
        entry = (reviewed or {}).get(key, {})
        pointers = entry.get("schema_owners", [])
        if not pointers:
            continue
        variant_shape = shape(site)
        if variant_shape is None:
            raise ValueError(f"reviewed enum has no checkable tagged shape: {key}")
        for pointer in pointers:
            matched = schema_matches(pointer, variant_shape, entry.get("enum_branch_indices"))
            if matched is None:
                raise ValueError(f"reviewed enum schema owner drift: {key} -> {pointer}")
            path, canonical = matched
            result.setdefault(key, []).append((pointer, path, canonical))
    for parent_key, parent_pointer in mappings.items():
        parent = structs.get(parent_key)
        if parent is None or parent.fields is None:
            continue
        for name, (rust_type, _) in parent.scalar_fields.items():
            rust_type = rust_type.strip()
            wrappers = []
            while (wrapper := re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*::)*(Option|Box|Vec)\s*<\s*(.+)\s*>", rust_type, re.DOTALL)) is not None:
                kind, rust_type = wrapper.groups()
                wrappers.append(kind)
            if not re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*", rust_type.strip()):
                continue
            choices = by_name.get(rust_type.strip().rsplit("::", 1)[-1], [])
            same_file = [item for item in choices if item.file == parent.file]
            same_crate = [item for item in choices if item.file.startswith(f"crates/{parent.file.split('/')[1]}/")]
            choices = same_file or same_crate or choices
            if len(choices) != 1:
                continue
            site = choices[0]
            variant_shape = shape(site)
            if variant_shape is None:
                continue
            base = parent_pointer if "#" in parent_pointer else parent_pointer + "#"
            escaped = name.replace("~", "~0").replace("/", "~1")
            pointer = base + "/properties/" + escaped + "/items" * wrappers.count("Vec")
            matched = schema_matches(pointer, variant_shape)
            if matched is not None:
                path, canonical = matched
                result.setdefault(f"{site.file}::{site.value_kind}", []).append((pointer, path, canonical))
    return {key: min(pointer for pointer, _, _ in values) for key, values in result.items()
            if len({(path, canonical) for _, path, canonical in values}) == 1}


def report(sites: list[DenySite], resolver: SchemaResolver, allowlist: dict[str, dict[str, Any]], mappings: dict[str, str] | None = None, source_root: Path | None = None) -> dict[str, Any]:
    entries = []
    # Explicitly reviewed owners undergo their own structural validation below.
    # They also provide a checked ownership context for the next nested level.
    reviewed_mappings = {
        key: entry["schema_owners"][0] for key, entry in allowlist.items()
        if entry.get("schema_owners")
    }
    context_mappings = {**(mappings or {}), **reviewed_mappings}
    contextual = contextual_owners(resolver, source_root, context_mappings) if source_root is not None else {}
    if source_root is not None:
        contextual.update(contextual_enum_owners(resolver, source_root, {**context_mappings, **contextual}, sites, allowlist))
    for site in sites:
        key = f"{site.file}::{site.value_kind}"
        if mappings and key in mappings:
            pointer = mappings[key]
            owner_path, mapped_node = resolver.pointer_node(pointer)
            owner_path, node = resolver.resolve_ref(owner_path, mapped_node)
        else:
            pointer, node, owner_path = resolve_owner_node(resolver, site)
        openness = object_openness(resolver, node, owner_path) if node is not None else "unresolved"
        if openness not in {"closed", "open"} and key in contextual:
            pointer = contextual[key]
            owner_path, node = resolver.pointer_node(pointer)
            owner_path, node = resolver.resolve_ref(owner_path, node)
            openness = object_openness(resolver, node, owner_path)
        if openness not in {"closed", "open"} and source_root is not None:
            exact = shape_matched_owner(resolver, site, source_root, mappings or {})
            if exact[1] is not None:
                pointer, node, owner_path = exact
                openness = object_openness(resolver, node, owner_path)
        override = allowlist.get(key)
        if override and override.get("schema_owners") and source_root is not None and site.kind == "struct":
            inherited_tag = None
            if tagged_parent := override.get("tagged_parent"):
                parent_key = f"{site.file}::{tagged_parent}"
                if parent_key not in contextual or not allowlist.get(parent_key, {}).get("schema_owners"):
                    raise ValueError(f"reviewed tagged parent is not independently verified: {key}")
                source = (source_root / site.file).read_text(encoding="utf-8")
                code = mask_non_code(source)
                parent = re.search(r"\b(?:pub(?:\([^)]*\))?\s+)?enum\s+" + re.escape(tagged_parent) + r"\b[^;{]*\{", code)
                if parent is None:
                    raise ValueError(f"reviewed tagged parent disappeared: {key}")
                attrs = " ".join(serde_arguments(preceding_attributes(source, parent.start(), code)))
                tag = re.search(r'\btag\s*=\s*"([^"]+)"', attrs)
                opening = code.find("{", parent.start(), parent.end())
                closing = matching_brace(code, opening)
                if tag is None or not re.search(r"\(\s*(?:Box\s*<\s*)?" + re.escape(site.value_kind) + r"\s*>?\s*\)", code[opening:closing]):
                    raise ValueError(f"reviewed tagged parent does not carry this variant: {key}")
                inherited_tag = tag.group(1)
            pointer, node, owner_path = reviewed_schema_owner(
                resolver, site, source_root, override["schema_owners"], inherited_tag, override.get("exclusive_branch"),
                override.get("branch_path"), override.get("minimal_when")
            )
            openness = object_openness(resolver, node, owner_path)
        if openness == "closed":
            classification = a_or_b(site)
        elif openness == "open":
            classification = "C_violation"
        else:
            classification = "needs_review"
        if override and override.get("classification") and classification == "needs_review":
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
        if entry["classification"] == "needs_review":
            errors.append(f"unreviewed deny_unknown_fields contract: {key}")
        if entry["classification"] == "C_violation":
            errors.append(
                "deny_unknown_fields on an open (additionalProperties permits extras) object; "
                f"remove the deny so unknown fields are dropped, not rejected: {key} -> {entry['spec_pointer']}"
            )
    for key in sorted(set(allowlist) - seen):
        errors.append(f"stale deny allowlist entry (type no longer denies unknown fields): {key}")
    return errors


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
        for entry in registry["mappings"]:
            mappings.update(entry.get("wire_branches", {}))
    try:
        payload = report(sites, resolver, allowlist, mappings, args.source_root)
    except (KeyError, IndexError, OSError, ValueError) as error:
        print(f"deny_unknown_fields audit failed: {error}", file=sys.stderr)
        return 1
    rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if args.write_report:
        args.write_report.parent.mkdir(parents=True, exist_ok=True)
        with args.write_report.open("w", encoding="utf-8", newline="\n") as report_file:
            report_file.write(rendered)
    elif not args.check:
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
        if errors:
            for error in errors:
                print(error, file=sys.stderr)
            return 1
        print(f"deny_unknown_fields audit passed ({len(payload['entries'])} site(s) checked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
