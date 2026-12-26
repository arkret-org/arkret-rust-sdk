#!/usr/bin/env python3
"""Compare registered Rust wire-struct field sets with live Spec schemas.

The coverage boundary is deliberate and reviewable: every public named struct
whose directly attached rustdoc contains a Spec schema pointer must occur in
``schema_struct_registry.json`` as either an exact mapping or an explained
exemption. Additional mappings may register structs whose pointer is maintained
only in the registry. This keeps new counterpart declarations from bypassing
the gate while avoiding fuzzy type/schema matching.

Mappings with ``schema_field_set=accepted`` compare the exact set of members
that may occur in a valid branch, excluding only schema-proven presence bans.
Existing mappings default to the declared property set; no named field can be
excluded by a mapping override.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from wire_value_audit import (  # noqa: E402
    POINTER_RE,
    STRUCT_RE,
    SchemaResolver,
    mask_non_code,
    matching_brace,
    normalize_pointer,
    split_top_level_fields,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC_ROOT = ROOT.parent / "arkret" / "spec" / "v1" / "artifacts" / "schemas"
DEFAULT_REGISTRY = ROOT / "tools" / "schema_struct_registry.json"
def serde_arguments(attributes: str) -> list[str]:
    """Read direct and conditional serde metadata, including nested cfg_attr."""
    if 'serde' not in attributes:
        return []
    masked = mask_non_code(attributes)
    values = []

    def visit(text: str, code: str) -> None:
        item = re.match(r"\s*(serde|cfg_attr)\s*\(", code)
        if not item:
            return
        depth = 1
        for index in range(item.end(), len(code)):
            depth += (code[index] == "(") - (code[index] == ")")
            if depth == 0:
                break
        if depth:
            raise ValueError("unterminated serde metadata")
        args = text[item.end():index]
        if item[1] == "serde":
            values.append(args)
        else:
            for _, nested in list(split_top_level_fields(args, code[item.end():index]))[1:]:
                visit(nested, mask_non_code(nested))

    for attr in re.finditer(r"#\s*\[", masked):
        visit(attributes[attr.end():], masked[attr.end():])
    return values


RENAME_RE = re.compile(r'\brename\s*=\s*"([^"]+)"')
RENAME_ALL_RE = re.compile(r'\brename_all\s*=\s*"([^"]+)"')
SKIP_RE = re.compile(r"\b(?:skip|skip_serializing)\b")
FLATTEN_RE = re.compile(r"\bflatten\b")
NAMED_FIELD_RE = re.compile(
    r"(?:^|(?<=\]))\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*:(?!:)\s*(.+)\Z",
    re.DOTALL | re.MULTILINE,
)
STRUCT_TRANSFORM_RE = re.compile(r"\b(?:transparent|into|try_into)\b")


@dataclass(frozen=True)
class RustStruct:
    rust_type: str
    file: str
    name: str
    line: int
    fields: frozenset[str] | None
    has_flatten: bool
    pointer: str | None
    unsupported_reason: str | None
    scalar_fields: dict[str, tuple[str, str]]
    serializable: bool = False
    direct_decode: bool = False


def attached_prefix(source: str, start: int, masked_source: str | None = None) -> str:
    """Read attached attributes and trivia, including multiline attributes."""
    masked = masked_source[:start] if masked_source is not None else mask_non_code(source[:start])
    cursor = len(masked)
    while True:
        cursor = len(masked[:cursor].rstrip())
        if cursor == 0 or masked[cursor - 1] != ']':
            return source[cursor:start]
        closing = cursor
        depth = 1
        cursor -= 1
        while cursor and depth:
            cursor -= 1
            if masked[cursor] == ']':
                depth += 1
            elif masked[cursor] == '[':
                depth -= 1
        preceding = masked[:cursor].rstrip()
        if not preceding.endswith('#'):
            return source[closing:start]
        cursor = len(preceding) - 1


def direct_docs(source: str, start: int, masked_source: str | None = None) -> str:
    return '\n'.join(line.strip() for line in attached_prefix(source, start, masked_source).splitlines()
                     if line.lstrip().startswith('///'))


def preceding_attributes(source: str, start: int, masked_source: str | None = None) -> str:
    return attached_prefix(source, start, masked_source)


def rename_field(name: str, style: str | None, *, variant: bool = False) -> str:
    if not style:
        return name
    if style == "lowercase":
        return name.lower() if variant else name
    if style == "UPPERCASE":
        return name.upper()
    if style in ("PascalCase", "camelCase"):
        pascal = name if variant else "".join(w[:1].upper() + w[1:] for w in name.split("_"))
        return pascal[:1].lower() + pascal[1:] if style == "camelCase" else pascal
    if style not in ("snake_case", "SCREAMING_SNAKE_CASE", "kebab-case", "SCREAMING-KEBAB-CASE"):
        raise ValueError(f"unsupported serde rename_all style {style!r}")
    snake = re.sub(r"(?<!^)([A-Z])", r"_\1", name).lower() if variant else name
    if style.startswith("SCREAMING"):
        snake = snake.upper()
    return snake.replace("_", "-") if "-" in style else snake


def parse_struct(
    path: Path,
    match: re.Match[str],
    source: str,
    masked: str,
    root: Path,
) -> RustStruct:
    name = match.group(1)
    opening = masked.find("{", match.start(), match.end())
    closing = matching_brace(masked, opening)
    body = source[opening + 1 : closing]
    masked_body = masked[opening + 1 : closing]
    attributes = preceding_attributes(source, match.start(), masked)
    serde_attributes = " ".join(serde_arguments(attributes))
    rename_all_match = RENAME_ALL_RE.search(serde_attributes)
    rename_all = rename_all_match.group(1) if rename_all_match else None
    fields: set[str] = set()
    scalar_fields: dict[str, tuple[str, str]] = {}
    has_flatten = False
    unsupported_reason = (
        "struct-level serde conversion/transparent representation is not an object field set"
        if STRUCT_TRANSFORM_RE.search(serde_attributes)
        else None
    )
    for _, raw_field in split_top_level_fields(body, masked_body):
        field_match = NAMED_FIELD_RE.search(mask_non_code(raw_field).strip())
        if field_match is None:
            continue
        field_attributes = " ".join(serde_arguments(raw_field))
        if unsupported_reason is not None:
            break
        if FLATTEN_RE.search(field_attributes):
            has_flatten = True
            continue
        if SKIP_RE.search(field_attributes):
            continue
        rename_match = RENAME_RE.search(field_attributes)
        field_name = rename_match.group(1) if rename_match else rename_field(field_match.group(1), rename_all)
        fields.add(field_name)
        scalar_fields[field_name] = (field_match.group(2), field_attributes)
    docs = direct_docs(source, match.start(), masked)
    pointer_match = POINTER_RE.search(docs)
    pointer = normalize_pointer(pointer_match.group(1)) if pointer_match else None
    relative = path.relative_to(root).as_posix()
    return RustStruct(
        rust_type=f"{relative}::{name}",
        file=relative,
        name=name,
        line=source.count("\n", 0, match.start()) + 1,
        fields=None if unsupported_reason else frozenset(fields),
        has_flatten=has_flatten,
        pointer=pointer,
        unsupported_reason=unsupported_reason,
        scalar_fields=scalar_fields,
        direct_decode=bool(re.search(r"\bderive\s*\([^)]*\bDeserialize\b", attributes))
        and not re.search(r"\b(?:try_from|from)\s*=", serde_attributes),
        serializable=(bool(re.search(r'\bderive\s*\([^)]*\bSerialize\b', mask_non_code(attributes))) or bool(re.search(
            r'\bimpl(?:\s*<[^{};]*>)?\s+(?:serde::)?Serialize\s+for\s+' + re.escape(name) + r'\b',
            masked))),
    )


def decimal_property_formats(resolver: SchemaResolver, path: Path, node: Any,
                             seen: frozenset[str] = frozenset()) -> dict[str, str]:
    """Read only this object's members, including ref and union branches."""
    if not isinstance(node, dict):
        return {}
    result: dict[str, str] = {}
    reference = node.get('$ref')
    if isinstance(reference, str) and reference not in seen:
        target_path, target = resolver.resolve_ref(path, {'$ref': reference})
        result.update(decimal_property_formats(resolver, target_path, target, seen | {reference}))
    for name, shape in node.get('properties', {}).items():
        reference = shape.get('$ref', '') if isinstance(shape, dict) else ''
        if 'decimal-integers.schema.json#/$defs/' in reference:
            result[name] = reference.rsplit('/', 1)[-1]
    for keyword in ('allOf', 'anyOf', 'oneOf'):
        for branch in node.get(keyword, []):
            result.update(decimal_property_formats(resolver, path, branch, seen))
    return result


def scan_structs(root: Path = ROOT) -> dict[str, RustStruct]:
    found: dict[str, RustStruct] = {}
    for path in sorted((root / "crates").glob("*/src/**/*.rs")):
        source = path.read_text(encoding="utf-8")
        masked = mask_non_code(source)
        for match in STRUCT_RE.finditer(masked):
            item = parse_struct(path, match, source, masked, root)
            found[item.rust_type] = item
    return found


def declares_empty_object(node: Any) -> bool:
    """True when the schema node is a deliberately empty closed object.

    An empty property set is otherwise indistinguishable from a pointer that
    resolved to the wrong target, so the caller must keep rejecting that case.
    A def that spells out `"properties": {}` together with
    `"additionalProperties": false` is stating that the wire object carries no
    members at all, and the matching Rust counterpart is a unit struct.
    """
    return (
        isinstance(node, dict)
        and node.get("type") == "object"
        and node.get("properties") == {}
        and node.get("additionalProperties") is False
    )


def schema_member_order(
    resolver: SchemaResolver,
    path: Path,
    node: Any,
    seen: set[tuple[Path, str]] | None = None,
    *,
    accepted: bool = False,
) -> tuple[str, ...]:
    """Collect object properties through cross-file refs and composition."""
    seen = set() if seen is None else seen
    if isinstance(node, dict) and isinstance(node.get("$ref"), str):
        reference = node["$ref"]
        marker = (path.resolve(), reference)
        if marker in seen:
            return ()
        seen.add(marker)
        resolved_path, resolved_node = resolver.resolve_ref(path, node)
        names = list(schema_member_order(resolver, resolved_path, resolved_node, seen, accepted=accepted))
    else:
        names = []
    if not isinstance(node, dict):
        return tuple(names)
    properties = node.get("properties")
    if isinstance(properties, dict):
        names.extend(name for name, subschema in properties.items() if subschema is not False)
    for keyword in ("allOf", "oneOf", "anyOf"):
        branches = node.get(keyword)
        if isinstance(branches, list):
            for branch in branches:
                names.extend(schema_member_order(resolver, path, branch, seen.copy(), accepted=accepted))
    excluded = schema_forbidden_property_names(resolver, path, node) if accepted else set()
    return tuple(name for name in dict.fromkeys(names) if name not in excluded)


def schema_property_names(
    resolver: SchemaResolver,
    path: Path,
    node: Any,
    seen: set[tuple[Path, str]] | None = None,
    *,
    accepted: bool = False,
) -> set[str]:
    return set(schema_member_order(resolver, path, node, seen, accepted=accepted))


def schema_forbidden_property_names(
    resolver: SchemaResolver,
    path: Path,
    node: Any,
    seen: set[tuple[Path, str]] | None = None,
) -> set[str]:
    """Remove only members proven impossible by presence-only exclusions.

    A negated multi-member required set does not forbid either member alone.
    Alternative branches forbid a member globally only when all forbid it.
    """
    if not isinstance(node, dict):
        return set()
    seen = set() if seen is None else seen
    forbidden: set[str] = set()
    if isinstance(node.get("$ref"), str):
        marker = (path.resolve(), node["$ref"])
        if marker not in seen:
            seen.add(marker)
            ref_path, ref_node = resolver.resolve_ref(path, node)
            forbidden.update(schema_forbidden_property_names(resolver, ref_path, ref_node, seen))
    properties = node.get("properties")
    if isinstance(properties, dict):
        forbidden.update(name for name, subschema in properties.items() if subschema is False)
    excluded = node.get("not")
    if isinstance(excluded, dict):
        clauses = excluded.get("anyOf") if set(excluded) == {"anyOf"} else [excluded]
        if isinstance(clauses, list):
            for clause in clauses:
                if isinstance(clause, dict) and set(clause) == {"required"}:
                    required = clause["required"]
                    if isinstance(required, list) and len(required) == 1 and isinstance(required[0], str):
                        forbidden.add(required[0])
    for branch in node.get("allOf", []):
        forbidden.update(schema_forbidden_property_names(resolver, path, branch, seen.copy()))
    for keyword in ("oneOf", "anyOf"):
        branches = node.get(keyword)
        if isinstance(branches, list) and branches:
            forbidden.update(set.intersection(*[
                schema_forbidden_property_names(resolver, path, branch, seen.copy())
                for branch in branches
            ]))
    return forbidden


def load_registry(path: Path) -> dict[str, Any]:
    document = json.loads(path.read_text(encoding="utf-8"))
    return document


def named_object_candidates(spec_root: Path) -> dict[str, set[str]]:
    """Find explicit definition names and conventional root names for review.

    A name match requires an explicit binding; it never chooses that binding.
    For example DndSchedule binds to the nested schedule, not the document root.
    """
    resolver = SchemaResolver(spec_root)
    candidates: dict[str, set[str]] = {}
    for path in sorted(spec_root.glob("*.schema.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        root_name = path.name.removesuffix(".schema.json").replace("-", "_")
        declarations = [(root_name, document, path.name)]
        declarations.extend((name, node, path.name + "#/$defs/" + name)
                            for name, node in document.get("$defs", {}).items())
        for name, node, pointer in declarations:
            name = "".join(word[:1].upper() + word[1:] for word in name.split("_"))
            if isinstance(node, dict) and schema_property_names(resolver, path, node):
                candidates.setdefault(name, set()).add(pointer)
    return candidates


def custom_serializer(item: RustStruct, source_root: Path) -> str | None:
    source = (source_root / item.file).read_text(encoding='utf-8')
    masked = mask_non_code(source)
    match = re.search(r'\bimpl\s+(?:serde::)?Serialize\s+for\s+' + re.escape(item.name) + r'\b', masked)
    if not match:
        return None
    opening = masked.index('{', match.end())
    return source[opening + 1:matching_brace(masked, opening)]


def serializer_members(body: str) -> tuple[set[str], bool]:
    calls = re.findall(r'\.serialize_(?:entry|field)\s*\(\s*([^,]+),', body)
    fields = {match[1] for value in calls
              if (match := re.fullmatch(r'\s*"([^"]+)"\s*', value))}
    return fields, any(re.fullmatch(r'\s*"[^"]+"\s*', value) is None for value in calls)


def adapter_struct(adapter: str, item: RustStruct, source_root: Path, serializer=None) -> RustStruct:
    file_name, separator, name = adapter.rpartition('::')
    if not separator or file_name != item.file:
        raise ValueError('wire_adapter must be one named private carrier in the same source file')
    path = source_root / file_name
    source = path.read_text(encoding='utf-8')
    masked = mask_non_code(source)
    matches = list(re.finditer(r'\bstruct\s+(' + re.escape(name) + r')\s*\{', masked))
    if len(matches) != 1:
        raise ValueError('wire_adapter must resolve to exactly one declaration')
    if item.has_flatten:
        public = re.search(r'\bpub\s+struct\s+' + re.escape(item.name) + r'\b', masked)
        attributes = preceding_attributes(source, public.start(), masked) if public else ''
        if not re.search(r'\btry_from\s*=\s*"' + re.escape(name) + '"', attributes):
            raise ValueError('flattened wire_adapter must be the actual validating decode representation')
    elif name not in (serializer or custom_serializer(item, source_root) or ''):
        public = re.search(r'\bpub\s+struct\s+' + re.escape(item.name) + r'\b', masked)
        attributes = preceding_attributes(source, public.start(), masked) if public else ''
        if not re.search(r'\binto\s*=\s*"' + re.escape(name) + '"', attributes):
            raise ValueError('custom or derived serializer must use its declared wire_adapter')
        conversion = r'\bimpl\s+From\s*<\s*' + re.escape(item.name) + r'\s*>\s+for\s+' + re.escape(name) + r'\b'
        if re.search(conversion, masked) is None:
            raise ValueError('derived into wire_adapter requires its actual From conversion')
    return parse_struct(path, matches[0], source, masked, source_root)


def validates_then_derives(target: RustStruct, source_root: Path, serializer: str) -> bool:
    """Accept only a shape check followed by unchanged remote Self serialization."""
    source = (source_root / target.file).read_text(encoding="utf-8")
    masked = mask_non_code(source)
    declaration = re.search(r'\bpub\s+struct\s+' + re.escape(target.name) + r'\s*\{', masked)
    if not declaration:
        return False
    attrs = preceding_attributes(source, declaration.start(), masked)
    if not re.search(r'\bderive\s*\([^)]*\bSerialize\b', mask_non_code(attrs)):
        return False
    if not re.fullmatch(r'remote\s*=\s*"Self"\s*,\s*deny_unknown_fields', " ".join(serde_arguments(attrs)).strip()):
        return False
    return bool(re.fullmatch(
        r'fnserialize<S:serde::Serializer>\(&self,serializer:S,?\)->std::result::Result<S::Ok,S::Error>\{'
        r'self\.validate_\w+\(\)\.map_err\(serde::ser::Error::custom\)\?;'
        r'Self::serialize\(self,serializer\)\}',
        re.sub(r'\s+', '', serializer),
    ))


def transparent_struct(target: RustStruct, item: RustStruct, source_root: Path) -> RustStruct:
    """Resolve only a derived single-field transparent wrapper to its actual carrier."""
    source = (source_root / item.file).read_text(encoding="utf-8")
    masked = mask_non_code(source)
    declaration = re.search(r'\bpub\s+struct\s+' + re.escape(item.name) + r'\s*\{', masked)
    if not declaration:
        raise ValueError("transparent wrapper declaration missing")
    attrs = preceding_attributes(source, declaration.start(), masked)
    serde = " ".join(serde_arguments(attrs)).strip()
    if serde != "transparent" or custom_serializer(item, source_root) is not None:
        raise ValueError("transparent wrapper must derive serialization with serde(transparent)")
    opening = declaration.end() - 1
    body = masked[opening + 1:matching_brace(masked, opening)]
    if not re.fullmatch(r'\s*(?:pub\s+)?\w+\s*:\s*' + re.escape(target.name) + r'\s*,?\s*', body):
        raise ValueError("transparent wrapper must contain exactly its named carrier")
    serializer = custom_serializer(target, source_root)
    if target.fields is None or not target.serializable or (
        serializer is not None and not validates_then_derives(target, source_root, serializer)
    ):
        raise ValueError("transparent carrier must have directly comparable serialized fields")
    return target


def unit_enums(root: Path) -> dict[str, set[str]]:
    """Index unambiguous, derived string enums. Data-carrying variants use object schemas."""
    from wire_value_audit import prepared_source
    enums = {}
    for file in (root / "crates").rglob("*.rs"):
        source, code = prepared_source(file)
        for match in re.finditer(r"\bpub\s+enum\s+(\w+)\s*\{", code):
            prefix = preceding_attributes(source, match.start(), code)
            if not re.search(r"\bderive\s*\([^)]*\bSerialize\b", prefix):
                continue
            attrs = " ".join(serde_arguments(prefix))
            if re.search(r"\b(?:tag|untagged|into)\b", attrs):
                continue
            style = RENAME_ALL_RE.search(attrs)
            start, end = match.end(), matching_brace(code, match.end() - 1)
            values = set()
            for _, raw in split_top_level_fields(source[start:end], code[start:end]):
                variant = re.fullmatch(r"(?:\s*#\s*\[[^]]*\])*\s*(\w+)\s*", mask_non_code(raw))
                if not variant:
                    break
                rename = RENAME_RE.search(" ".join(serde_arguments(raw)))
                values.add(rename[1] if rename else rename_field(
                    variant[1], style[1] if style else None, variant=True
                ))
            else:
                if values:
                    enums.setdefault(match[1], set()).add(frozenset(values))
    return {k: set(next(iter(v))) for k, v in enums.items() if len(v) == 1}


def string_domain(resolver, path, node):
    if not isinstance(node, dict):
        return None
    values = None
    if "$ref" in node:
        file, _, fragment = node["$ref"].partition("#")
        path2 = (path.parent / file).resolve() if file else path
        target = resolver.load(path2)
        for segment in fragment.lstrip("/").split("/") if fragment else []:
            target = target[segment.replace("~1", "/").replace("~0", "~")]
        if target != node:
            values = string_domain(resolver, path2, target)
    if "const" in node or "enum" in node:
        literals = node.get("enum", [node.get("const")])
        exact = {item for item in literals if isinstance(item, str)}
        values = exact if values is None else values & exact
    for branch in node.get("allOf", []):
        child = string_domain(resolver, path, branch)
        if child is not None:
            values = child if values is None else values & child
    if values and "not" in node:
        values -= string_domain(resolver, path, node["not"]) or set()
    return values


def rejects_missing_before_projection(serializer, carrier, member):
    """Recognize an unconditional early return before a builder publishes its wire form."""
    if not serializer:
        return False
    body = mask_non_code(serializer)
    guard = re.search(
        r"\{\s*if\s+((?:self\.\w+\.is_none\(\)\s*\|\|\s*)*self\.\w+\.is_none\(\))"
        r"\s*\{\s*return\s+Err\([^{}]*\);\s*\}\s*" + re.escape(carrier) + r"::serialize\(",
        body,
    )
    return guard is not None and member in re.findall(r"self\.(\w+)\.is_none", guard[1])


def member_errors(item, resolver, path, node, enums, serializer=None):
    from optional_timestamp_audit import permits_null
    path, node = resolver.resolve_ref(path, node)
    if not isinstance(node, dict):
        return
    for name, (rust, attrs) in item.scalar_fields.items():
        prop = node.get("properties", {}).get(name)
        if not isinstance(prop, dict):
            continue
        typ = re.sub(r"\s+", "", rust)
        site = f"{item.rust_type}.{name}"
        enum = re.fullmatch(r"(?:Option<)?(?:\w+::)*(\w+)>?", typ)
        if item.direct_decode and enum and enum[1] in enums and not re.search(r"\b(?:with|serialize_with)\s*=", attrs):
            domain = string_domain(resolver, path, prop)
            if domain and enums[enum[1]] != domain:
                yield f"enum domain mismatch for {site}: expected {sorted(domain)}"
        if not item.direct_decode or any(k in node for k in ("if", "allOf", "oneOf", "anyOf", "dependentRequired")):
            continue
        required = name in node.get("required", [])
        nullable = permits_null(resolver, path, prop)
        optional = typ.startswith(("Option<", "OptionalField<", "arkret_canonical::OptionalField<"))
        skip = re.search(r"\bskip_serializing_if\s*=", attrs)
        custom = re.search(r"\b(?:deserialize_with|with|serialize_with)\s*=", attrs)
        _, definition = resolver.resolve_ref(path, prop)
        if (custom and typ.startswith("Vec<") and isinstance(definition, dict)
                and definition.get("minItems", 0) > 0):
            continue
        if not required and not optional and re.search(r"\bdefault\b|skip_serializing_if", attrs):
            yield f"optional member loses explicit default at {site}"
        elif required and skip and not rejects_missing_before_projection(serializer, item.name, name):
            yield f"required member can be omitted at {site}"
        elif typ.startswith("Option<") and not custom:
            if required or not nullable or not typ.startswith("Option<Option<"):
                yield f"Option requires an explicit presence adapter at {site}"


def validate(
    registry_path: Path = DEFAULT_REGISTRY,
    spec_root: Path = DEFAULT_SPEC_ROOT,
    source_root: Path = ROOT,
) -> list[str]:
    registry = load_registry(registry_path)
    structs = scan_structs(source_root)
    mappings = registry.get("mappings", [])
    exemptions = registry.get("exemptions", [])
    errors: list[str] = []
    registered: dict[str, str] = {}
    model_owners: dict[str, str] = {}
    for kind, entries in (("mapping", mappings), ("exemption", exemptions)):
        for entry in entries:
            rust_type = entry.get("rust_type")
            if not isinstance(rust_type, str):
                errors.append(f"{kind} without rust_type")
                continue
            if rust_type in registered:
                errors.append(f"duplicate registration for {rust_type}")
            registered[rust_type] = kind
            pointer = entry.get("schema")
            owner = re.match(r"crates/(models-[^/]+)/", rust_type)
            if kind == "mapping" and owner and isinstance(pointer, str):
                prior = model_owners.setdefault(pointer, owner[1])
                if prior != owner[1]:
                    errors.append(f"{pointer} has conflicting model owners: {prior}, {owner[1]}")
    for rust_type, item in structs.items():
        if item.pointer and rust_type not in registered:
            errors.append(
                f"unregistered schema counterpart {rust_type} ({item.pointer}); "
                "add an exact mapping or explained exemption"
            )
    # Compound spellings such as keypackage/KeyPackage and websocket/WebSocket
    # are the same lexical candidate. A match still requires an exact owner
    # binding; folding case never selects a schema on the caller's behalf.
    candidates = {name.casefold() for name in named_object_candidates(spec_root)}
    for rust_type, item in structs.items():
        if item.serializable and item.name.casefold() in candidates and rust_type not in registered:
            errors.append(
                f"unregistered named object {rust_type}; explicitly bind its canonical "
                "schema or its checked wire representation (name equality is not identity)"
            )
    resolver = SchemaResolver(spec_root)
    enums = unit_enums(source_root)
    for entry in mappings:
        rust_type = entry.get("rust_type")
        pointer = entry.get("schema")
        comparison = entry.get("comparison", "exact")
        reason = entry.get("reason")
        item = structs.get(rust_type)
        if item is None:
            errors.append(f"registered Rust struct no longer exists: {rust_type}")
            continue
        serializer_item = item
        if "serializer_file" in entry:
            sibling = Path(entry["serializer_file"])
            if sibling.parent != Path(item.file).parent or not (source_root / sibling).is_file():
                errors.append(f"invalid sibling serializer for {rust_type}")
                continue
            serializer_item = replace(item, file=sibling.as_posix())
        serializer = custom_serializer(serializer_item, source_root)
        if "serializer_file" in entry and serializer is None:
            errors.append(f"missing serializer implementation for {rust_type}")
            continue
        if 'transparent_carrier' in entry:
            try:
                target = structs[entry['transparent_carrier']]
                item = transparent_struct(target, item, source_root)
            except (ValueError, KeyError) as error:
                errors.append(f'transparent representation for {rust_type}: {error}')
                continue
        if 'wire_adapter' in entry:
            try:
                adapter = entry['wire_adapter']
                location = adapter.rpartition("::")[0]
                if location not in (item.file, serializer_item.file):
                    raise ValueError("adapter must belong to the declaration or its checked serializer")
                item = adapter_struct(adapter, replace(item, file=location), source_root, serializer)
            except (ValueError, KeyError) as error:
                errors.append(f'wire representation for {rust_type}: {error}')
                continue
        if entry.get('manual_map') is True:
            if serializer is None or 'serialize_map' not in serializer:
                errors.append(f'manual_map for {rust_type} requires its actual map serializer')
                continue
            fields, _dynamic = serializer_members(serializer)
            if not fields:
                errors.append(f'manual_map for {rust_type} has no statically named members')
                continue
            item = replace(item, fields=frozenset(fields))
        if not isinstance(pointer, str):
            errors.append(f"mapping for {rust_type} has no schema pointer")
            continue
        if comparison not in {"exact", "rust_fields_subset"}:
            errors.append(f"mapping for {rust_type} has unknown comparison {comparison!r}")
            continue
        if comparison == "rust_fields_subset":
            if not item.has_flatten:
                errors.append(
                    f"subset mapping for {rust_type} requires a serde(flatten) field"
                )
                continue
            if not isinstance(reason, str) or len(reason.strip()) < 20:
                errors.append(
                    f"subset mapping for {rust_type} needs a concrete schema-only exemption reason"
                )
                continue
        elif item.has_flatten:
            errors.append(
                f"flattened mapping for {rust_type} must use comparison=rust_fields_subset"
            )
            continue
        if item.fields is None:
            errors.append(f"mapping for {rust_type} is not statically comparable: {item.unsupported_reason}")
            continue
        try:
            schema_path, node = resolver.pointer_node(pointer)
            field_set = entry.get("schema_field_set", "declared")
            if field_set not in {"declared", "accepted"}:
                raise ValueError(f"unknown schema_field_set {field_set!r}")
            if "schema_branch" in entry:
                index = entry["schema_branch"]
                # A closed object may factor its subject union into allOf
                # alongside independent purpose constraints. Never guess
                # between multiple unions or discard sibling constraints.
                if "oneOf" not in node:
                    unions = [part for part in node.get("allOf", [])
                              if isinstance(part, dict) and set(part) == {"oneOf"}]
                    if len(unions) == 1:
                        node = {**node, "oneOf": unions[0]["oneOf"],
                                "allOf": [part for part in node["allOf"] if part is not unions[0]]}
                branches = node.get("oneOf")
                if (field_set != "accepted" or type(index) is not int
                    or not isinstance(branches, list) or not 0 <= index < len(branches)
                    or node.get("type") != "object"
                    or node.get("additionalProperties") is not False):
                    raise ValueError("schema_branch requires one exact branch of a closed object and accepted field-set checking")
                # Retain the root's common properties and constraints. Only
                # canonical presence bans in the selected authority branch can
                # remove members; mappings cannot supply a field allowlist.
                node = {**node, "oneOf": [branches[index]]}
            order = schema_member_order(resolver, schema_path, node, accepted=field_set == "accepted")
            schema_fields = set(order)
            branches = entry.get("wire_branches")
            if branches:
                emitted_fields = set()
                for carrier, contract in branches.items():
                    proxy = adapter_struct(carrier, item, source_root)
                    branch_path, branch = resolver.pointer_node(contract)
                    if tuple(proxy.scalar_fields) != schema_member_order(resolver, branch_path, branch):
                        errors.append(f"wire branch fields differ for {carrier}: {contract}")
                    emitted_fields.update(proxy.scalar_fields)
                    errors.extend(member_errors(proxy, resolver, branch_path, branch, enums))
                # An internal enum can emit distinct timestamp keys in closed
                # variants. Verify the field, match arms and actual wire members.
                if (item.scalar_fields.get("time", ("", ""))[0] == "RegistrationTime"
                        and serializer and "match self.time" in serializer):
                    arms = re.findall(
                        r"RegistrationTime::\w+\((\w+)\)\s*=>\s*(\w+)\s*\{\s*\1,",
                        serializer,
                    )
                    if ({name for _, name in arms} == {c.split("::")[-1] for c in branches}
                            and {key for key, _ in arms} == {"accepted_at", "validated_at"}):
                        item = replace(item, fields=(item.fields - {"time"}) | {key for key, _ in arms})
                if set(item.fields) != emitted_fields:
                    errors.append(f"{rust_type} differs from its wire branch union")
            elif serializer is None or "wire_adapter" in entry:
                errors.extend(member_errors(item, resolver, schema_path, node, enums, serializer))
            if not branches and not entry.get("manual_map") and tuple(item.scalar_fields) != tuple(k for k in order if k in item.scalar_fields):
                errors.append(f"field order mismatch for {rust_type}: expected {order}")
            decimal_formats = decimal_property_formats(resolver, schema_path, node)
            if serializer is not None:
                emitted, dynamic = serializer_members(serializer)
                if emitted and not emitted <= schema_fields:
                    errors.append(f'custom serializer for {rust_type} emits unregistered members: {sorted(emitted - schema_fields)}')
                if (
                    entry.get('manual_map') is True
                    and dynamic
                    and node.get('additionalProperties') is not True
                    and not node.get('patternProperties')
                ):
                    errors.append(f'custom map serializer for {rust_type} needs an explicit open extension contract')
        except (FileNotFoundError, KeyError, ValueError, json.JSONDecodeError) as error:
            errors.append(f"cannot resolve {pointer} for {rust_type}: {error}")
            continue
        for name, format_name in decimal_formats.items():
            field_type, attributes = item.scalar_fields.get(name, ('', ''))
            if re.search(r'\b(?:u64|i64)\b', field_type):
                valid_helpers = {format_name, 'optional_' + format_name}
                if (format_name == "uint64_decimal"
                        and node.get("properties", {}).get(name, {}).get("not") == {"const": "0"}):
                    valid_helpers.add("positive_uint64_decimal")
                if name == 'expected_server_revision' and format_name == 'nonnegative_int64_decimal':
                    valid_helpers.add('replace_expected_int64_decimal')
                if (format_name == "nonnegative_int64_decimal"
                        and node.get("properties", {}).get(name, {}).get("not") == {"const": "0"}):
                    valid_helpers.add("positive_int64_decimal")
                if not any('serde_helpers::' + helper + '"' in attributes for helper in valid_helpers):
                    errors.append(f'decimal serialization mismatch for {rust_type}.{name}: Spec requires {format_name}')
        if not schema_fields and not declares_empty_object(node):
            errors.append(f"schema target for {rust_type} has no object properties: {pointer}")
            continue
        rust_only = set(item.fields) - schema_fields
        schema_only = schema_fields - set(item.fields)
        if rust_only or (comparison == "exact" and schema_only):
            errors.append(
                f"field mismatch for {rust_type} -> {pointer}: "
                f"Rust-only={sorted(rust_only)}, "
                f"Spec-only={sorted(schema_only)}"
            )
    for entry in exemptions:
        rust_type = entry.get("rust_type")
        reason = entry.get("reason")
        if rust_type not in structs:
            errors.append(f"exempted Rust struct no longer exists: {rust_type}")
        elif structs[rust_type].has_flatten:
            errors.append(
                f"flattened Rust struct {rust_type} cannot bypass Rust-only field checking"
            )
        if not isinstance(reason, str) or len(reason.strip()) < 20:
            errors.append(f"exemption for {rust_type} needs a concrete reason")
    return errors


def bootstrap(registry_path: Path, spec_root: Path) -> None:
    structs = scan_structs()
    resolver = SchemaResolver(spec_root)
    mappings: list[dict[str, str]] = []
    exemptions: list[dict[str, str]] = []
    for item in structs.values():
        if not item.pointer:
            continue
        if item.fields is None:
            exemptions.append({"rust_type": item.rust_type, "reason": item.unsupported_reason or "unsupported shape"})
            continue
        try:
            schema_path, node = resolver.pointer_node(item.pointer)
            schema_fields = schema_property_names(resolver, schema_path, node)
        except (FileNotFoundError, KeyError, ValueError, json.JSONDecodeError) as error:
            exemptions.append({"rust_type": item.rust_type, "reason": f"Documented pointer is not a direct object node: {error}."})
            continue
        if item.has_flatten and schema_fields:
            mappings.append(
                {
                    "rust_type": item.rust_type,
                    "schema": item.pointer,
                    "comparison": "rust_fields_subset",
                    "reason": (
                        "serde(flatten) may carry schema-only fields; every declared "
                        "non-flatten Rust field remains checked against schema properties."
                    ),
                }
            )
        elif schema_fields and schema_fields == set(item.fields):
            mappings.append({"rust_type": item.rust_type, "schema": item.pointer})
        else:
            exemptions.append(
                {
                    "rust_type": item.rust_type,
                    "reason": (
                        "Documented counterpart is not field-set exact; "
                        f"Rust-only={sorted(set(item.fields) - schema_fields)}, "
                        f"Spec-only={sorted(schema_fields - set(item.fields))}."
                    ),
                }
            )
    document = {"mappings": mappings, "exemptions": exemptions}
    registry_path.write_text(
        json.dumps(document, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--spec-root", type=Path, default=DEFAULT_SPEC_ROOT)
    parser.add_argument("--bootstrap", action="store_true")
    args = parser.parse_args()
    if args.bootstrap:
        bootstrap(args.registry, args.spec_root)
    errors = validate(args.registry, args.spec_root)
    from public_model_duplicates import check as duplicate_errors
    errors.extend(duplicate_errors(scan_structs()))
    if errors:
        print("schema struct gate failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    registry = load_registry(args.registry)
    print(
        "schema struct gate passed "
        f"({len(registry['mappings'])} registered mappings, {len(registry['exemptions'])} exemptions)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
