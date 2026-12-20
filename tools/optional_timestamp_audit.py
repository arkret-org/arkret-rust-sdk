#!/usr/bin/env python3
"""Check canonical serde adapters and timestamp presence/nullability against live schemas."""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))

from schema_struct_gate import (
    DEFAULT_REGISTRY, DEFAULT_SPEC_ROOT, ROOT, RENAME_RE, RENAME_ALL_RE,
    attached_prefix, rename_field, serde_arguments,
)
from wire_value_audit import (
    SchemaResolver, matching_delimiter, normalize_pointer, prepared_source,
    split_top_level_fields,
)

CRATES = ROOT / "crates"
DEFAULT_INVENTORY = ROOT / "tools" / "optional_timestamp_inventory.json"
POINTER_RE = re.compile(r"\x60([^\x60]*\.schema\.json(?:#[^\x60]*)?)\x60")
DECL = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(struct|enum)\s+(\w+)"
    r"(?:\s*<[^;{]*?>)?\s*(?:where\b[^;{]*)?([({])"
)
# Native did:webvh log timestamps have a method-specific RFC3339 contract.
# Arkret epoch evidence named version_created_at still uses canonical milliseconds.
EXTERNAL_DATETIME_FIELDS = {
    ("crates/identity/src/resolvers/did_webvh.rs", "DidWebvhLogEntry", "versionTime"),
    ("crates/models-identity/src/service_identity.rs", "ServiceWebvhInceptionOperation", "versionTime"),
}


@dataclass(frozen=True)
class TimestampSite:
    file: str
    line: int
    struct_name: str
    field_name: str
    field_type: str
    schema_pointer: str | None
    classification: str
    errors: tuple[str, ...]


@dataclass(frozen=True)
class Field:
    name: str
    line: int
    rust_type: str
    serde: str
    serialize: bool
    deserialize: bool
    default: bool


ATTRIBUTE = re.compile(r"\s*#\s*\[")


def members(source: str, masked: str, opening: int):
    """Yield top-level members without treating commas inside generic arguments as separators."""
    start = opening + 1
    end = matching_delimiter(masked, opening)
    for index, (offset, raw) in enumerate(split_top_level_fields(source[start:end], masked[start:end])):
        pos = start + offset
        stop = pos + len(raw)
        attrs = []
        while (attr := ATTRIBUTE.match(masked, pos, stop)):
            close = matching_delimiter(masked, attr.end() - 1)
            attrs.extend(serde_arguments(source[attr.start():close + 1]))
            pos = close + 1
        pos += len(masked[pos:stop]) - len(masked[pos:stop].lstrip())
        if pos < stop:
            yield index, pos, masked[pos:stop], " ".join(attrs)


def iter_fields(path: Path) -> Iterable[tuple[str, str, Field]]:
    source, masked = prepared_source(path)
    if "Timestamp" not in masked:
        return
    for match in DECL.finditer(masked):
        kind, name, _ = match.groups()
        prefix = attached_prefix(source, match.start(), masked)
        derive = " ".join(re.findall(r"\bderive\s*\(([^)]*)\)", prefix))
        serialize = bool(re.search(r"\bSerialize\b", derive))
        deserialize = bool(re.search(r"\bDeserialize\b", derive)) and not re.search(
            r"\b(?:try_from|from)\s*=", prefix
        )
        if not serialize and not deserialize:
            continue
        default = bool(re.search(r"#\s*\[\s*serde\s*\([^)]*\bdefault\b", prefix))
        style = RENAME_ALL_RE.search(prefix) if kind == "struct" else None
        opening = match.end() - 1
        remote = re.search(r'\bremote\s*=\s*"(\w+)"', prefix)
        if remote and remote[1] != "Self":
            name = remote[1]
        groups = [(name, opening)]
        if kind == "enum":
            groups = []
            for _, pos, variant, attrs in members(source, masked, opening):
                arm = re.match(r"(\w+)\s*([({])", variant)
                if arm and not re.search(r"\bskip\b", attrs):
                    groups.append((f"{name}::{arm[1]}", pos + arm.end() - 1))
        for owner, start in groups:
            for index, pos, item, attrs in members(source, masked, start):
                if not re.search(r"\bTimestamp\b", item) or re.search(r"\bskip\b", attrs):
                    continue
                item = re.sub(r"^pub(?:\s*\([^)]*\))?\s+", "", item)
                key = str(index)
                if masked[start] == "{":
                    named = re.match(r"(?:r#)?(\w+)\s*:\s*", item)
                    if not named:
                        raise ValueError(f"cannot parse timestamp member in {path}::{owner}")
                    rename = RENAME_RE.search(attrs)
                    key = rename[1] if rename else rename_field(named[1], style[1] if style else None)
                    item = item[named.end():]
                item = re.sub(r"^&\s*(?:'\w+\s+)?(?:mut\s+)?", "", item)
                yield owner, prefix, Field(
                    key, source.count("\n", 0, pos) + 1, re.sub(r"\s+", "", item), attrs,
                    serialize and not re.search(r"\bskip_serializing\b", attrs),
                    bool(deserialize and not re.search(r"\bskip_deserializing\b", attrs)),
                    default or bool(re.search(r"\bdefault\b", attrs)),
                )


def permits_null(resolver: SchemaResolver, path: Path, node: Any) -> bool:
    """Evaluate JSON null against the property, including referenced and intersecting constraints."""
    if not isinstance(node, dict):
        return bool(node)
    if "$ref" in node:
        target, obj = resolver.resolve_ref(path, {"$ref": node["$ref"]})
        if not permits_null(resolver, target, obj):
            return False
    types = node.get("type")
    if types is not None and "null" not in (types if isinstance(types, list) else [types]):
        return False
    if node.get("const") is not None or ("enum" in node and None not in node["enum"]):
        return False
    if "not" in node and permits_null(resolver, path, node["not"]):
        return False
    for key in ("allOf", "anyOf", "oneOf"):
        if key in node:
            values = [permits_null(resolver, path, child) for child in node[key]]
            if not {"allOf": all(values), "anyOf": any(values), "oneOf": sum(values) == 1}[key]:
                return False
    return True


def shape(resolver, path, node, field):
    if not isinstance(node, dict):
        return None, False
    props = node.get("properties", {})
    nullable = permits_null(resolver, path, props[field]) if field in props else None
    required = field in node.get("required", [])
    children = [(path, member) for member in node.get("allOf", [])]
    if "$ref" in node:
        children.append(resolver.resolve_ref(path, {"$ref": node["$ref"]}))
    for child_path, child in children:
        sub_null, sub_required = shape(resolver, child_path, child, field)
        required |= sub_required
        if sub_null is not None:
            nullable = sub_null if nullable is None else nullable and sub_null
    return nullable, required


def owners(resolver, registry, key, owner, prefix, field):
    if key in registry:
        yield from registry[key]
        return
    for raw in POINTER_RE.findall(prefix):
        pointer = normalize_pointer(raw)
        try:
            path, obj = resolver.pointer_node(pointer)
        except (KeyError, OSError, ValueError, IndexError):
            continue
        if shape(resolver, path, obj, field)[0] is not None:
            yield pointer
            return
    inferred = resolver.inferred_owner(owner, field)
    yield f"{inferred[0].name}{inferred[1]}" if inferred else None


def classify(field: Field, nullable: bool | None, required: bool) -> tuple[str, list[str]]:
    """A wire proxy can deserialize a model whose public fields only serialize."""
    adapters = dict(re.findall(r'\b(with|serialize_with|deserialize_with)\s*=\s*"([^"]+)"', field.serde))
    def adapter(direction):
        value = adapters.get("with") or adapters.get(direction + "_with", "")
        value = value.removesuffix("::" + direction).split("::")[-1].removeprefix(direction + "_")
        return "non_null_optional_canonical_timestamp" if value == "non_null_optional_timestamp" else value

    errors = []
    enc, dec = adapter("serialize"), adapter("deserialize")
    rust_type = re.sub(r"(?:\w+::)+", "", field.rust_type)
    types = {
        "Timestamp": {"canonical_timestamp"},
        "Option<Timestamp>": {"optional_canonical_timestamp", "non_null_optional_canonical_timestamp"},
    }
    canonical = types.get(rust_type, set())
    if field.serialize and enc not in canonical:
        errors.append("missing canonical timestamp serializer")
    if field.deserialize and dec not in canonical:
        errors.append("missing canonical timestamp deserializer")
    if nullable is None:
        return "unmapped", errors
    classification = ("required" if required else "optional") + ("_nullable" if nullable else "_non_null")
    expected = {
        "required_non_null": ("Timestamp", "canonical_timestamp"),
        "required_nullable": ("Option<Timestamp>", "optional_canonical_timestamp"),
        "optional_non_null": ("Option<Timestamp>", "non_null_optional_canonical_timestamp"),
    }
    if classification == "optional_nullable":
        return classification, errors + ["optional timestamps must omit missing values and reject null"]
    expected_type, expected_decoder = expected[classification]
    if rust_type != expected_type:
        errors.append(f"expected {expected_type}")
    if field.deserialize:
        if field.default == required:
            errors.append("unexpected default" if required else "missing default")
        if dec != expected_decoder:
            errors.append(f"expected decoder {expected_decoder}")
    if field.serialize:
        skip = re.search(r'\bskip_serializing_if\s*=\s*"([^"]+)"', field.serde)
        if required and skip:
            errors.append("required member may be omitted")
        if not required and (not skip or not skip[1].endswith("Option::is_none")):
            errors.append("optional member must omit None")
    return classification, errors


def run(spec_root: Path) -> list[TimestampSite]:
    resolver = SchemaResolver(spec_root)
    registry = defaultdict(list)
    for mapping in json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))["mappings"]:
        for carrier, pointer in mapping.get("wire_branches", {}).items():
            registry[carrier].append(pointer)
        for key in ("rust_type", "wire_adapter"):
            if key in mapping:
                registry[mapping[key]].append(mapping["schema"])
    # Nested object under entries.items has neither a named $def nor a dedicated registry entry.
    registry.setdefault(
        "crates/models-discovery/src/service_description/profiles.rs::RateLimitEntry",
        ["service-describe.schema.json#/properties/rate_limit_policy/properties/entries/items"],
    )
    sites = []
    for path in sorted(CRATES.rglob("*.rs")):
        relative = path.relative_to(ROOT).as_posix()
        source, masked = prepared_source(path)
        if "Timestamp" not in masked:
            continue
        # Serde's from/try_from proxy owns decoding, even when the registry
        # only needs the public model to describe serialized members.
        for declaration in DECL.finditer(masked):
            key = f"{relative}::{declaration[2]}"
            if key not in registry:
                continue
            prefix = attached_prefix(source, declaration.start(), masked)
            proxy = re.search(r'\b(?:try_from|from)\s*=\s*"(\w+)"', prefix)
            if proxy:
                registry.setdefault(f"{relative}::{proxy[1]}", registry[key])
            wire = declaration[2] + "Wire"
            if re.search(rf"\b{wire}::deserialize\s*\(", masked):
                registry.setdefault(f"{relative}::{wire}", registry[key])
        for owner, prefix, field in iter_fields(path):
            if (relative, owner, field.name) in EXTERNAL_DATETIME_FIELDS:
                continue
            key = f"{relative}::{owner}"
            for pointer in owners(resolver, registry, key, owner, prefix, field.name):
                nullable, required = None, False
                if pointer:
                    nullable, required = shape(resolver, *resolver.pointer_node(pointer), field.name)
                category, errors = classify(field, nullable, required)
                # A map uses Serde on each value. The canonical Timestamp
                # implementation rejects null, non-UTC and sub-millisecond values.
                if (not pointer and not field.serde and field.serialize and field.deserialize
                        and re.fullmatch(r"(?:std::collections::)?BTreeMap<DeviceId,Timestamp>", field.rust_type)
                        and re.search(r"(?m)^use arkret_canonical::Timestamp;", masked)):
                    category, errors = "canonical_map_values", []
                if pointer and nullable is None:
                    errors.append(f"cannot establish timestamp shape in {pointer}")
                sites.append(TimestampSite(relative, field.line, owner, field.name, field.rust_type,
                                           pointer, category, tuple(errors)))
    return sites


def report_errors(sites: list[TimestampSite]) -> bool:
    for site in sites:
        if site.errors:
            print(f"{site.file}:{site.line}: {site.struct_name}.{site.field_name} "
                  f"({site.classification}): {', '.join(site.errors)}", file=sys.stderr)
    return any(site.errors for site in sites)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec-root", type=Path, default=DEFAULT_SPEC_ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--check", action="store_true", help="check the committed inventory without writing")
    args = parser.parse_args()

    sites = run(args.spec_root)
    counts = Counter(site.classification for site in sites)
    inventory = {
        "total": len(sites),
        "counts": dict(sorted(counts.items())),
        "sites": [{**asdict(site), "errors": list(site.errors)} for site in sites],
    }
    if args.check:
        if report_errors(sites):
            return 1
        try:
            expected = json.loads(args.output.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"cannot read timestamp inventory: {error}", file=sys.stderr)
            return 1
        # Source line numbers are diagnostic metadata, not a contract change.
        for document in (expected, inventory):
            for site in document["sites"]:
                site.pop("line", None)
        if expected != inventory:
            print("optional timestamp inventory drift; run tools/optional_timestamp_audit.py", file=sys.stderr)
            return 1
        print("optional timestamp inventory matches source and spec")
        return 0
    with args.output.open("w", encoding="utf-8", newline="\n") as output:
        output.write(json.dumps(inventory, indent=2, ensure_ascii=False) + "\n")
    print(f"total sites: {len(sites)}")
    for classification, count in sorted(counts.items()):
        print(f"  {classification}: {count}")
    print(f"inventory written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
