#!/usr/bin/env python3
"""Generate selected production closed models from canonical schemas.

Bindings select Rust names/traits and external SDK types, never object members.
Schema defaults are annotations, not permission to insert signed wire members.
Supported scoped identifier bounds are enforced by shared serde adapters.
Other domain constraints remain with the existing validate methods and schema gate.
Unsupported structural composition fails the whole generation transaction.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
# Keep direct CLI and importlib-based generator tests on the same tool source.
sys.path.insert(0, str(ROOT))
TIMESTAMP = "time.schema.json#/$defs/timestamp"
HELPERS = "arkret_canonical::serde_helpers"
OPTIONAL_TIMESTAMP_ADAPTER = re.compile(r'\bwith\s*=\s*"(?:[^"]*::)?optional_canonical_timestamp"')


def normalize(pointer: str, owner: str = "") -> str:
    file, mark, fragment = pointer.partition("#")
    return (file.removeprefix("./") or owner.split("#")[0]) + (mark + fragment)


def rust_name(wire: str) -> str:
    name = "".join(part[:1].upper() + part[1:] for part in re.split(r"[._]", wire))
    if not re.fullmatch(r"[A-Z][A-Za-z0-9]*", name):
        raise ValueError(f"unsupported Rust variant: {wire}")
    return name


def discriminator_values(shape: dict) -> tuple[str, ...] | None:
    """Only finite, unconditional string tags can become serde variants."""
    if (not isinstance(shape, dict) or shape.get("type", "string") != "string"
        or any(key in shape for key in ("$ref", "oneOf", "anyOf", "allOf", "not", "if"))
        or ("const" in shape) == ("enum" in shape)):
        return None
    values = shape.get("enum", [shape.get("const")])
    if (not isinstance(values, list) or not values
        or not all(isinstance(value, str) for value in values)
        or len(set(values)) != len(values)):
        return None
    return tuple(values)


def conditional_closed_union(node: dict) -> dict | None:
    """Expand one exact required/forbidden state split without inventing fields."""
    clauses = node.get("allOf", [])
    if (node.get("type") != "object" or node.get("additionalProperties") is not False
        or any(key in node for key in ("$ref", "oneOf", "anyOf", "not", "if", "patternProperties", "dependentRequired", "dependentSchemas"))
        or len(clauses) != 1 or set(clauses[0]) != {"if", "then", "else"}):
        return None
    clause = clauses[0]
    condition = clause["if"]
    if (set(condition) != {"properties", "required"}
        or len(condition["properties"]) != 1
        or set(condition["required"]) != set(condition["properties"])):
        return None
    tag, condition_shape = next(iter(condition["properties"].items()))
    positive = discriminator_values(condition_shape)
    properties = node.get("properties", {})
    required = set(node.get("required", []))
    tags = discriminator_values(properties.get(tag, {}))
    if (positive is None or len(positive) != 1 or tags is None
        or positive[0] not in tags or len(tags) < 2 or tag not in required):
        return None
    extra = []
    forbidden = []
    for side in ("then", "else"):
        branch = clause[side]
        if set(branch) != {"required", "not"} or set(branch["not"]) != {"required"}:
            return None
        extra.append(set(branch["required"]))
        forbidden.append(set(branch["not"]["required"]))
    if (any(len(fields) != 1 for fields in forbidden)
        or extra != list(reversed(forbidden)) or extra[0] & extra[1]
        or required & (extra[0] | extra[1])
        or set(properties) != required | extra[0] | extra[1]):
        return None
    branches = []
    for index, values in enumerate((positive, tuple(value for value in tags if value != positive[0]))):
        fields = {field: shape for field, shape in properties.items() if field not in forbidden[index]}
        fields[tag] = {"enum": list(values)}
        branches.append({"type": "object", "additionalProperties": False,
                         "required": list(fields), "properties": fields})
    return {"oneOf": branches}


class Generator:
    def decimal_kind(self, node: dict, pointer: str) -> str | None:
        target = normalize(node.get("$ref", ""), pointer)
        for kind in ("uint64_decimal", "positive_uint64_decimal", "nonnegative_int64_decimal"):
            if target == "decimal-integers.schema.json#/$defs/" + kind:
                return kind
        return None

    def __init__(self, schemas: Path, bindings: dict):
        self.schemas = schemas
        self.bindings = bindings
        for family in bindings['families']:
            names = [row['name'] for row in family['types']]
            if len(names) != len(set(names)):
                raise ValueError(f"duplicate Rust type name in {family['output']}")
        self.names = {
            row["schema"]: row["name"]
            for family in bindings["families"] for row in family["types"]
            if "rust" not in row
        }
        self.names.update(bindings["references"])
        self.local_aliases: dict[str, str] = {}
        self.inputs: set[str] = set()
        self._doc_cache: dict[str, dict] = {}
        self.output_inputs: dict[str, set[str]] = {}

    def _load_schema_doc(self, file: str) -> dict:
        cached = self._doc_cache.get(file)
        if cached is not None:
            return cached
        raw = (self.schemas / file).read_bytes()
        doc = json.loads(raw)

        def rebase(value):
            if isinstance(value, dict):
                return {
                    key: normalize(child, file) if key == "$ref" else rebase(child)
                    for key, child in value.items()
                }
            return [rebase(child) for child in value] if isinstance(value, list) else value

        rebased = rebase(doc)
        self._doc_cache[file] = rebased
        return rebased

    def node(self, pointer: str) -> dict:
        file, _, fragment = pointer.partition("#")
        if Path(file).name != file:
            raise ValueError(f"schema path escapes root: {file}")
        self.inputs.add(file)
        node = self._load_schema_doc(file)
        for part in fragment.split("/")[1:]:
            token = part.replace("~1", "/").replace("~0", "~")
            while isinstance(node, dict) and token not in node and "$ref" in node:
                node = self.node(node["$ref"])
            node = node[int(token)] if isinstance(node, list) else node[token]
        return node

    def nullable(self, node: dict, owner: str, seen=None) -> bool:
        seen = set() if seen is None else seen
        if isinstance(node, bool):
            return node
        kind = node.get("type")
        if kind is not None and kind != "null" and not (isinstance(kind, list) and "null" in kind):
            return False
        if "const" in node and node["const"] is not None:
            return False
        if "enum" in node and None not in node["enum"]:
            return False
        if "$ref" in node:
            target = normalize(node["$ref"], owner)
            if target in seen:
                raise ValueError(f"cyclic null applicability reference: {target}")
            if not self.nullable(self.node(target), target, seen | {target}):
                return False
        if "allOf" in node and not all(self.nullable(branch, owner, seen) for branch in node["allOf"]):
            return False
        if "anyOf" in node and not any(self.nullable(branch, owner, seen) for branch in node["anyOf"]):
            return False
        if "oneOf" in node and sum(self.nullable(branch, owner, seen) for branch in node["oneOf"]) != 1:
            return False
        if "not" in node and self.nullable(node["not"], owner, seen):
            return False
        if "if" in node:
            branch = "then" if self.nullable(node["if"], owner, seen) else "else"
            if branch in node and not self.nullable(node[branch], owner, seen):
                return False
        # Applicability-only keywords (properties, pattern, minimum, etc.) do
        # not reject null unless a type/enum/const/composition proves it.
        return True

    def identifier_adapter(self, node: dict, owner: str, typ: str, optional: bool = False) -> str | None:
        """Keep the exact canonical scoped string profile at serde ingress."""
        if typ not in {"String", "NonEmptyString", "arkret_wire::NonEmptyString", "Option<String>", "Option<NonEmptyString>", "Option<arkret_wire::NonEmptyString>"}:
            return None
        referenced_profiles = set()
        def constraints(shape, here, seen):
            minimum = shape.get("minLength", 0)
            maximum = shape.get("maxLength", float("inf"))
            patterns = {shape["pattern"]} if "pattern" in shape else set()
            branches = [(branch, here) for branch in shape.get("allOf", [])]
            if "$ref" in shape:
                target = normalize(shape["$ref"], here)
                referenced_profiles.add(target)
                if target in seen:
                    raise ValueError(f"cyclic identifier profile: {target}")
                branches.append((self.node(target), target))
                seen = seen | {target}
            for branch, branch_owner in branches:
                lo, hi, pats = constraints(branch, branch_owner, seen)
                minimum, maximum = max(minimum, lo), min(maximum, hi)
                patterns |= pats
            return minimum, maximum, patterns
        minimum, maximum, patterns = constraints(node, owner, set())
        if "event-payload.schema.json#/$defs/agent_key_id" in referenced_profiles:
            return "arkret_wire::deserialize_" + ("optional_" if optional else "") + "agent_key_identifier"
        if maximum == 256 and "^[A-Za-z0-9_.-]+$" in patterns:
            if optional:
                raise ValueError(f"optional secret profile needs an explicit adapter: {owner}")
            return "arkret_wire::deserialize_secret_storage_identifier"
        if minimum >= 1 and "^(?!ak:)" in patterns and maximum in {64, 256}:
            name = "focus_identifier" if maximum == 64 else "bounded_non_typed_identifier"
            return "arkret_wire::deserialize_" + ("optional_" if optional else "") + name
        return None

    def check_presence(self, owner, wire, shape, required, typ, attributes):
        nullable = self.nullable(shape, owner)
        attrs = " ".join(attributes)
        option = typ.startswith("Option<")
        nested = typ.startswith("Option<Option<")
        if required:
            valid = option == nullable and not nested
        elif nullable:
            valid = (nested or typ in {"Option<Value>", "Option<serde_json::Value>"}
                     or (typ == "Option<StrandWatchValue>" and '"deserialize_watch_preimage"' in attrs)
                     or (typ == "AccountDataBody" and '"AccountDataBody::is_absent"' in attrs))
        elif typ.startswith("arkret_canonical::OptionalField<"):
            valid = '"arkret_canonical::OptionalField::is_absent"' in attrs and "default" in attrs
        elif typ.startswith("Vec<"):
            # These codecs reject present empty lists. The empty sentinel can
            # only originate from an omitted member.
            codecs = {
                "endpoint_auth_bundles": ("arkret_wire::deserialize_endpoint_auth_bundles", "deserialize_mimi_bundles"),
                "service_resolutions": ("deserialize_service_histories", "deserialize_mimi_resolutions"),
            }
            valid = ('"Vec::is_empty"' in attrs and "default" in attrs
                     and any(f'"{codec}"' in attrs for codec in codecs.get(wire, ())))
        elif typ == "bool":
            valid = (wire == "tombstone" and shape.get("const") is True
                     and '"std::ops::Not::not"' in attrs)
        else:
            valid = option and not nested
        if not required and option and "skip_serializing_if" in attrs and '"Option::is_none"' not in attrs:
            valid = False
        if not valid:
            raise ValueError(f"invalid presence binding: {owner}/{wire}: {typ}, {required=}, {nullable=}")

    def representation(self, row: dict, node: dict) -> str:
        """Project schema-owned members using reviewed Rust representation hooks.

        The hooks carry types/traits/serde adapters, never membership or order.
        include! keeps private validators and public Rust paths at their owner.
        """
        pointer = row["schema"]
        seen = set()
        while "$ref" in node:
            target = node["$ref"]
            if target in seen:
                raise ValueError(f"cyclic object reference: {pointer}")
            seen.add(target)
            node = self.node(target)
        if (node.get("type") != "object" or node.get("additionalProperties") is not False
            or "patternProperties" in node):
            raise ValueError(f"representation requires closed named object members: {pointer}")
        rust = row["rust"]
        properties = node.get("properties", {})
        if set(properties) != set(rust["members"]):
            raise ValueError(f"Rust representation member set drifted: {pointer}")
        attributes = list(rust["attributes"])
        if any(attr.startswith("#[derive") and "Deserialize" in attr for attr in attributes) and not any("deny_unknown_fields" in attr for attr in attributes):
            attributes.append("#[serde(deny_unknown_fields)]")
        lines = [f"/// Counterpart: `{pointer}`.", *attributes, rust["signature"] + " {"]
        required = set(node.get("required", []))
        for wire, shape in properties.items():
            binding = rust["members"][wire]
            attributes = list(binding["attributes"])
            typ = binding["type"]
            emitted = binding['name'].removeprefix('r#')
            for attribute in attributes:
                rename = re.search(r'\brename\s*=\s*"([^"]+)"',attribute)
                if rename:
                    emitted = rename.group(1)
            if emitted != wire:
                raise ValueError(f"Rust field emits a different wire member: {pointer}/{wire}: {emitted}")
            self.check_presence(pointer, wire, shape, wire in required, typ, attributes)
            decimal = self.decimal_kind(shape, pointer)
            if decimal:
                scalar = "u64"
                optional = wire not in required
                if optional and decimal != "uint64_decimal":
                    raise ValueError(f"optional signed decimal needs an explicit adapter: {pointer}/{wire}")
                typ = f"Option<{scalar}>" if optional else scalar
                helper = "optional_" + decimal if optional else decimal
                attributes = [attr for attr in attributes if "deserialize_with" not in attr and "serialize_with" not in attr and not re.search(r'\bwith\s*=',attr)]
                attributes.append(f'#[serde(with = "{HELPERS}::{helper}")]')
                if any("ToSchema" in attribute for attribute in rust["attributes"]):
                    attributes.append('#[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]')
            for qualified, local in self.local_aliases.items():
                typ = re.sub(r"(?<![\w:])" + re.escape(qualified) + r"(?![\w:])", local, typ)
            if wire in required:
                if any("skip_serializing_if" in attr for attr in attributes):
                    raise ValueError(f"required member cannot be omitted by its Rust representation: {pointer}/{wire}")
                attributes = [re.sub(r'\bdefault(?:\s*=\s*"[^"]*")?\s*,?\s*', '', attr) for attr in attributes]
                attributes = [attr for attr in attributes if not re.fullmatch(r'#\[serde\(\s*\)\]', attr)]
                if typ.startswith("Option<") and not any("deserialize_with" in attr or re.search(r"\bwith\s*=", attr) for attr in attributes):
                    attributes.append(f'#[serde(deserialize_with = "{HELPERS}::deserialize_required_nullable")]')
            nullable_value = ((typ.startswith("Option<Option<") or typ in {"Option<Value>", "Option<serde_json::Value>"})
                              and self.nullable(shape, pointer))
            if nullable_value and wire not in required:
                # The outer Option owns presence; its inner value can retain
                # the canonical schema's null. Custom typed/time codecs remain
                # with their reviewed owner rather than being overwritten.
                attributes = [attr.replace(
                    f'"{HELPERS}::deserialize_non_null_optional"',
                    f'"{HELPERS}::deserialize_optional_value_preserving_null"')
                    for attr in attributes]
                if not any("deserialize_with" in attr or re.search(r"\bwith\s*=", attr) for attr in attributes):
                    default = "" if any(re.search(r"\bdefault\b", attr) for attr in attributes) else "default, "
                    attributes.append(f'#[serde({default}deserialize_with = "{HELPERS}::deserialize_optional_value_preserving_null")]')
                    if not any("skip_serializing_if" in attr for attr in attributes):
                        attributes.append('#[serde(skip_serializing_if = "Option::is_none")]')
            if typ.startswith("Option<") and wire not in required and not self.nullable(shape, pointer):
                for index, attr in enumerate(attributes):
                    if OPTIONAL_TIMESTAMP_ADAPTER.search(attr):
                        default = "" if any(re.search(r"\bdefault\b", item) for item in attributes) else "default, "
                        attributes[index] = OPTIONAL_TIMESTAMP_ADAPTER.sub(
                            f'{default}serialize_with = "{HELPERS}::serialize_optional_canonical_timestamp", deserialize_with = "{HELPERS}::deserialize_non_null_optional_timestamp"', attr)
            if (typ.startswith("Option<") and wire not in required and not self.nullable(shape, pointer)
                and not any("deserialize_with" in attr or re.search(r"\bwith\s*=", attr) for attr in attributes)):
                default = "" if any(re.search(r"\bdefault\b", attr) for attr in attributes) else "default, "
                attributes.append(f'#[serde({default}deserialize_with = "{HELPERS}::deserialize_non_null_optional")]')
                if not any("skip_serializing_if" in attr for attr in attributes):
                    attributes.append('#[serde(skip_serializing_if = "Option::is_none")]')
            adapter = self.identifier_adapter(shape, pointer, typ, typ.startswith("Option<"))
            if adapter:
                if any("deserialize_with" in attr for attr in attributes):
                    attributes = [re.sub(r'deserialize_with\s*=\s*"[^"]+"', f'deserialize_with = "{adapter}"', attr) for attr in attributes]
                else:
                    attributes.append(f'#[serde(deserialize_with = "{adapter}")]')
            lines.extend("    " + attr for attr in attributes)
            lines.append(f"    {binding['visibility']} {binding['name']}: {typ},")
        return "\n".join(lines + ["}", ""])

    def rust_type(self, node: dict, pointer: str) -> tuple[str, bool]:
        if "$ref" in node:
            target = normalize(node["$ref"], pointer)
            if target != TIMESTAMP and target not in self.names:
                decimal = self.decimal_kind(node, pointer)
                if decimal:
                    self.node(target)
                    return "u64", False
                raise ValueError(f"unbound schema reference: {target}")
            time_target = target
            time_seen = set()
            while time_target not in time_seen:
                time_seen.add(time_target)
                if time_target == TIMESTAMP:
                    self.node(time_target)
                    return "arkret_canonical::Timestamp", True
                time_node = self.node(time_target)
                if "$ref" not in time_node:
                    break
                time_target = normalize(time_node["$ref"], time_target)
            decimal = self.decimal_kind(node, pointer)
            if decimal:
                self.node(target)
                return "u64", False
            if target in self.names:
                return self.names[target], False
            raise ValueError(f"unbound schema reference: {target}")
        if pointer in self.names:
            return self.names[pointer], False
        if any(key in node for key in ("oneOf", "anyOf", "allOf", "not", "if", "enum", "const")):
            raise ValueError(f"unsupported field composition: {pointer}")
        kind = node.get("type")
        if kind == "string":
            return "String", False
        if kind == "boolean":
            return "bool", False
        if kind == "integer" and node.get("minimum", -1) >= 0:
            maximum = node.get("maximum", 2**64 - 1)
            if maximum > 2**64 - 1:
                raise ValueError(f"integer exceeds u64: {pointer}")
            return next(t for bound, t in ((255, "u8"), (65535, "u16"), (2**32-1, "u32"), (2**64-1, "u64")) if maximum <= bound), False
        if kind == "array":
            inner, _ = self.rust_type(node["items"], pointer + "/items")
            return f"Vec<{inner}>", False
        raise ValueError(f"unsupported field type: {pointer}: {kind}")

    def declaration(self, row: dict) -> str:
        pointer, name = row["schema"], row["name"]
        node = self.node(pointer)
        if "closed_branch" in row:
            # A specialized API can own one canonical authority branch while
            # the established legacy API continues owning its original branch.
            # All fields, requirements and exclusions are schema-derived.
            branch = node["oneOf"][row["closed_branch"]]
            properties = dict(node["properties"])
            for key, extra in branch.get("properties", {}).items():
                # A branch further constrains the parent member.
                properties[key] = ({"allOf": [properties[key], extra]}
                                   if key in properties else extra)
            required = list(dict.fromkeys(node.get("required", []) + branch.get("required", [])))
            forbidden = branch.get("not", {}).get("anyOf", [])
            for exclusion in forbidden:
                if set(exclusion) != {"required"} or len(exclusion["required"]) != 1:
                    raise ValueError(f"unsupported authority-branch exclusion: {pointer}")
                properties.pop(exclusion["required"][0], None)
            if not set(required) <= properties.keys():
                raise ValueError(f"authority branch requires a forbidden field: {pointer}")
            node = {"type": "object", "additionalProperties": False,
                    "properties": properties, "required": required}
        if name.endswith("Outcome") and node.get("x-arkret-name-role") not in {"terminal_outcome", "attempt_outcome"}:
            raise ValueError(f"Outcome requires a canonical settled processing role: {pointer}: {name}")
        if "rust" in row:
            if "#[serde(transparent)]" in row["rust"]["attributes"]:
                # The request is the signed Event itself, restricted to actor-private kinds.
                if node.get("$ref") != "event-envelope.schema.json" or not node.get("properties", {}).get("kind", {}).get("enum"):
                    raise ValueError(f"unexpected transparent Event shape: {pointer}")
                rust = row["rust"]
                if list(rust["members"]) != ["event"] or rust["members"]["event"]["type"] != "Event":
                    raise ValueError(f"unexpected transparent Event representation: {pointer}")
                return "\n".join([*rust["attributes"], rust["signature"] + " {", "    pub event: Event,", "}", ""])
            return self.representation(row, node)
        # Array bounds conditional on an optional member do not change Rust
        # field presence or types. The wire schema and model validator enforce
        # the bounds; accept only this non-structural conditional here.
        rules = node.get("allOf", [])
        if rules and all(
            set(rule) == {"if", "then", "else"}
            and set(rule["if"]) == {"required"}
            and set(rule["if"]["required"]) <= node.get("properties", {}).keys()
            and all(
                set(rule[branch]) == {"properties"}
                and all(
                    node["properties"].get(field, {}).get("type") == "array"
                    and set(bounds) <= {"minItems", "maxItems"}
                    for field, bounds in rule[branch]["properties"].items()
                )
                for branch in ("then", "else")
            )
            for rule in rules
        ):
            node = {key: value for key, value in node.items() if key != "allOf"}
        # Pagination constrains presence at runtime without changing member types.
        if rules == [{"if": {"properties": {"has_more": {"const": True}}, "required": ["has_more"]},
                      "then": {"required": ["next_cursor"]}, "else": {"not": {"required": ["next_cursor"]}}}]:
            node = {key: value for key, value in node.items() if key != "allOf"}
        conditional = conditional_closed_union(node) if "allOf" in node else None
        if conditional is not None:
            node = conditional
        if any(key in node for key in ("anyOf", "allOf", "not", "if", "patternProperties", "dependentRequired", "dependentSchemas")):
            raise ValueError(f"unsupported object composition: {pointer}")
        traits = ["Clone", "Debug", "PartialEq", "serde::Serialize", "serde::Deserialize"]
        if not row.get("partial_eq", True):
            traits.remove("PartialEq")
        if row.get("eq", row.get("partial_eq", True)):
            traits.insert(3, "Eq")
        if row.get("copy"):
            traits.insert(1, "Copy")
        if row.get("default") or row.get("default_variant"):
            traits.insert(2, "Default")
        lines = [f"/// Counterpart: `{pointer}`."]
        if row.get("openapi", True):
            lines.append('#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]')
        lines.append(f'#[derive({", ".join(traits)})]')
        if row.get("remote_self"):
            lines.append('#[serde(remote = "Self")]')
        if row.get("expect_large_enum_variant"):
            lines.append('#[expect(clippy::large_enum_variant, reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy.")]')
        if "reference_variants" in row:
            # Representation hooks select only Rust names/types. Membership and
            # order still come exclusively from the canonical oneOf branches.
            variants = row["reference_variants"]
            branches = node.get("oneOf", [])
            if len(variants) != len(branches) or not branches:
                raise ValueError(f"named reference union branch drift: {pointer}")
            lines += ['#[serde(untagged)]', f"pub enum {name} {{"]
            for index, (variant, typ) in enumerate(variants.items()):
                if not re.fullmatch(r"[A-Z][A-Za-z0-9]*", variant):
                    raise ValueError(f"unsupported named reference variant: {variant}")
                branch = branches[index]
                if not ("$ref" in branch or "allOf" in branch or
                        (branch.get("type") == "object" and branch.get("additionalProperties") is False)):
                    raise ValueError(f"named reference union is not a closed typed branch: {pointer}/{index}")
                lines.append(f"    {variant}({typ}),")
            return "\n".join(lines + ["}", ""])
        if "oneOf" in node and all("$ref" not in branch for branch in node["oneOf"]):
            branches = node["oneOf"]
            inline_pointer = pointer + ("/oneOf/" if "#" in pointer else "#/oneOf/")
            if "branch_variants" in row:
                variants = row["branch_variants"]
                if (len(variants) != len(branches) or not variants
                    or len(set(variants)) != len(variants)):
                    raise ValueError(f"closed union variant names differ from schema branches: {pointer}")
                field_sets = []
                types = []
                for index, branch in enumerate(branches):
                    fields = set(branch.get("properties", {}))
                    branch_pointer = f"{inline_pointer}{index}"
                    if (branch.get("type") != "object" or branch.get("additionalProperties") is not False
                        or fields != set(branch.get("required", [])) or fields in field_sets
                        or branch_pointer not in self.names
                        or any(key in branch for key in ("oneOf", "anyOf", "allOf", "not", "if", "patternProperties", "dependentRequired", "dependentSchemas"))):
                        raise ValueError(f"named inline union requires distinct closed required branch types: {pointer}")
                    field_sets.append(fields)
                    types.append(self.names[branch_pointer])
                lines += ['#[serde(untagged)]', f"pub enum {name} {{"]
                for variant, typ in zip(variants, types):
                    if not re.fullmatch(r"[A-Z][A-Za-z0-9]*", variant):
                        raise ValueError(f"unsupported Rust variant: {variant}")
                    lines.append(f"    {variant}({typ}),")
                return "\n".join(lines + ["}", ""])
            tags = [set(key for key, value in branch.get("properties", {}).items()
                        if discriminator_values(value) is not None) for branch in branches]
            common = set.intersection(*tags) if tags else set()
            if len(common) != 1:
                raise ValueError(f"inline union requires one common finite discriminator: {pointer}")
            tag = common.pop()
            lines += [f'#[serde(tag = "{tag}", deny_unknown_fields)]', f"pub enum {name} {{"]
            values = set()
            variant_names = set()
            for index, branch in enumerate(branches):
                properties = branch.get("properties", {})
                required = set(branch.get("required", []))
                branch_values = discriminator_values(properties[tag])
                if (branch.get("type") != "object" or branch.get("additionalProperties") is not False
                    or required != set(properties) or any(value in values for value in branch_values)
                    or any(key in branch for key in ("anyOf", "allOf", "not", "if", "patternProperties", "dependentRequired", "dependentSchemas"))):
                    raise ValueError(f"inline union requires closed required distinct branches: {pointer}")
                for value in branch_values:
                    variant = rust_name(value)
                    if variant in variant_names:
                        raise ValueError(f"duplicate Rust variant: {variant}")
                    values.add(value)
                    variant_names.add(variant)
                    lines += [f'    #[serde(rename = {json.dumps(value)})]', f"    {variant} {{"]
                    for field, shape in properties.items():
                        if field == tag:
                            continue
                        if not re.fullmatch(r"[a-z][a-z0-9_]*", field) or field in {"type", "ref", "self", "mod"}:
                            raise ValueError(f"unsupported Rust field name: {field}")
                        field_pointer = (pointer + ("/properties/" if "#" in pointer else "#/properties/") + field
                                         if conditional is not None else f"{inline_pointer}{index}/properties/{field}")
                        typ, timestamp = self.rust_type(shape, field_pointer)
                        if timestamp:
                            lines.append(f'        #[serde(with = "{HELPERS}::canonical_timestamp")]')
                        elif decimal := self.decimal_kind(shape, field_pointer):
                            lines.append(f'        #[serde(with = "{HELPERS}::{decimal}")]')
                            if row.get("openapi", True):
                                lines.append('#[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]')
                        rust_field = row.get("rust_field_names", {}).get(field, field)
                        if rust_field != field:
                            if not re.fullmatch(r"[a-z][a-z0-9_]*", rust_field):
                                raise ValueError(f"unsupported Rust field name: {rust_field}")
                            lines.append(f'        #[serde(rename = {json.dumps(field)})]')
                        lines.append(f"        {rust_field}: {typ},")
                    lines.append("    },")
        elif "oneOf" in node:
            lines += ['#[serde(untagged)]', f"pub enum {name} {{"]
            kinds = set()
            for branch in node["oneOf"]:
                if set(branch) != {"$ref"}:
                    raise ValueError(f"union branch must be a named reference: {pointer}")
                target = normalize(branch["$ref"], pointer)
                shape = self.node(target)
                kind = shape.get("properties", {}).get("kind", {}).get("const")
                if (shape.get("type") != "object" or shape.get("additionalProperties") is not False
                    or "kind" not in shape.get("required", []) or not isinstance(kind, str)
                    or kind in kinds or target not in self.names):
                    raise ValueError(f"union branches must have distinct required closed kind: {target}")
                kinds.add(kind)
                lines.append(f"    {rust_name(kind)}({self.names[target]}),")
            if not kinds:
                raise ValueError(f"empty union: {pointer}")
        elif "enum" in node or "const" in node:
            values = node.get("enum", [node.get("const")])
            if node.get("type", "string") != "string" or not all(isinstance(value, str) for value in values):
                raise ValueError(f"unsupported enum: {pointer}")
            lines += [f"pub enum {name} {{"]
            variants = set()
            for value in values:
                variant = row.get("variant_names", {}).get(value)
                if variant is None:
                    variant = rust_name(value)
                elif not re.fullmatch(r"[A-Z][A-Za-z0-9]*", variant):
                    raise ValueError(f"invalid reviewed Rust variant: {variant}")
                if variant in variants:
                    raise ValueError(f"duplicate Rust variant: {variant}")
                variants.add(variant)
                if value == row.get("default_variant"):
                    lines.append("    #[default]")
                lines += [f"    #[serde(rename = {json.dumps(value)})]", f"    {variant},"]
            if row.get("default_variant") and row["default_variant"] not in values:
                raise ValueError(f"default variant absent: {pointer}")
        else:
            if node.get("type") != "object" or node.get("additionalProperties") is not False:
                raise ValueError(f"not a closed object: {pointer}")
            properties = node.get("properties", {})
            required = set(node.get("required", []))
            if not required <= properties.keys():
                raise ValueError(f"required member has no property: {pointer}")
            lines += ['#[serde(deny_unknown_fields)]', f"pub struct {name} {{"]
            for field, shape in properties.items():
                if not re.fullmatch(r"[a-z][a-z0-9_]*", field) or field in {"type", "ref", "self", "mod"}:
                    raise ValueError(f"unsupported Rust field name: {field}")
                here = pointer + ("/properties/" if "#" in pointer else "#/properties/") + field
                rust_type, timestamp = self.rust_type(shape, here)
                decimal = self.decimal_kind(shape, here)
                if decimal and field not in required:
                    raise ValueError(f"optional decimal needs a reviewed representation: {here}")
                adapter = self.identifier_adapter(shape, here, rust_type, field not in required)
                if field not in required:
                    lines.append('    #[serde(default, skip_serializing_if = "Option::is_none",')
                    helper = ("deserialize_optional_value_preserving_null" if self.nullable(shape, here) and
                              (rust_type.startswith("Option<") or rust_type in {"Value", "serde_json::Value"})
                              else "deserialize_non_null_optional_timestamp" if timestamp else "deserialize_non_null_optional")
                    lines.append(f'        deserialize_with = "{adapter or (HELPERS + "::" + helper)}")]')
                    if timestamp:
                        lines.append(f'    #[serde(serialize_with = "{HELPERS}::serialize_optional_canonical_timestamp")]')
                    rust_type = f"Option<{rust_type}>"
                elif timestamp:
                    lines.append(f'    #[serde(with = "{HELPERS}::canonical_timestamp")]')
                elif decimal:
                    lines.append(f'    #[serde(with = "{HELPERS}::{decimal}")]')
                    if row.get("openapi", True):
                        lines.append('#[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]')
                if adapter and field in required:
                    lines.append(f'    #[serde(deserialize_with = "{adapter}")]')
                rust_field = row.get("rust_field_names", {}).get(field, field)
                if rust_field != field:
                    if not re.fullmatch(r"[a-z][a-z0-9_]*", rust_field):
                        raise ValueError(f"unsupported Rust field name: {rust_field}")
                    lines.append(f'    #[serde(rename = {json.dumps(field)})]')
                lines.append(f"    pub {rust_field}: {rust_type},")
        return "\n".join(lines + ["}", ""])

    def generate(self, selected_outputs: set[str] | None = None) -> dict[str, str]:
        # Full generation must also catch retired bindings that no model traverses.
        # Partial generation may have only the selected family's inputs available.
        if selected_outputs is None:
            for pointer in self.bindings["references"]:
                try:
                    self.node(pointer)
                except (FileNotFoundError, KeyError, IndexError, TypeError, ValueError) as exc:
                    raise ValueError(f"unresolved closed-model reference: {pointer}") from exc
        outputs = {}
        qualified_names = self.names.copy()
        for family in self.bindings["families"]:
            if selected_outputs is not None and family["output"] not in selected_outputs:
                continue
            self.inputs.clear()
            self.names = qualified_names.copy()
            self.local_aliases = {}
            for row in family["types"]:
                qualified = self.names.get(row["schema"], "")
                if qualified.endswith("::" + row["name"]):
                    self.names[row["schema"]] = row["name"]
                    self.local_aliases[qualified] = row["name"]
            contents = "\n".join(self.declaration(row) for row in family["types"])
            if "state_write_indices" in family:
                spec = family["state_write_indices"]
                event_kind = spec["event_kind"]
                state_families = spec["state_families"]
                path = self.schemas.parent / "registry" / "contract-registry.json"
                raw = path.read_bytes()
                registry = json.loads(raw)
                matching_events = [
                    row for row in registry["event_kind_registry"]["event_kinds"]
                    if row["event_kind"] == event_kind
                ]
                if len(matching_events) != 1:
                    raise ValueError(f"State write index event kind is not unique: {event_kind}")
                event = matching_events[0]
                for kind in state_families:
                    indices = [
                        i for i, row in enumerate(event["state_writes"])
                        if row["state_family"] == kind
                    ]
                    if len(indices) != 1:
                        raise ValueError(f"State write axis lacks one canonical write index: {kind}")
                    contents += f"\npub const {kind.upper()}_WRITE_INDEX: usize = {indices[0]};\n"
                self.inputs.add("../registry/contract-registry.json")

            normalized_inputs = sorted(
                path.removeprefix("../") if path.startswith("../") else f"schemas/{path}"
                for path in self.inputs
            )
            self.output_inputs[family["output"]] = set(normalized_inputs)

            header = ["// @generated; do not edit by hand.", "// Generator: tools/generate-closed-models.py"]
            header.extend(f"// Input: {path}" for path in normalized_inputs)
            header.append("// Bindings: tools/closed-model-bindings.json")
            outputs[family["output"]] = "\n".join(header) + "\n\n" + contents
        self.names = qualified_names
        return outputs


def validate_manifest_provides(bindings, manifest):
    by_output = {family['output']: [row['name'] for row in family['types']]
                 for family in bindings['families']}
    for entry in manifest['entries']:
        if entry['generator'] != 'closed-models':
            continue
        if not entry['outputs']:
            raise ValueError('closed-model generation entry has no output')
        expected = [name for path in entry['outputs'] for name in by_output[path]]
        declared = entry.get('provides', [])
        if len(declared) != len(set(declared)) or set(declared) != set(expected):
            raise ValueError('closed-model provides differ from actual generated declarations')


def validate_manifest_dependencies(manifest, output_inputs):
    for entry in manifest['entries']:
        if entry['generator'] != 'closed-models':
            continue
        entry_outputs = entry['outputs']
        if not any(out in output_inputs for out in entry_outputs):
            continue
        actual = set().union(*(output_inputs[out] for out in entry_outputs if out in output_inputs))
        root_artifacts = set(entry.get('artifacts', []))
        transitive_artifacts = set(entry.get('transitive_artifacts', []))
        overlap = root_artifacts & transitive_artifacts
        if overlap:
            raise ValueError(
                f"closed-model entry {entry_outputs} repeats root artifacts in transitive_artifacts: {sorted(overlap)}"
            )
        declared = root_artifacts | transitive_artifacts
        missing = sorted(actual - declared)
        if missing:
            raise ValueError(
                f"closed-model entry {entry_outputs} read undeclared artifact inputs: {missing}"
            )
        # A sibling omitted by --output may be the sole reader of a declared input.
        if not all(out in output_inputs for out in entry_outputs):
            continue
        stale_transitive = sorted(transitive_artifacts - actual)
        if stale_transitive:
            raise ValueError(
                f"closed-model entry {entry_outputs} lists unread transitive_artifacts: {stale_transitive}"
            )


def generate_binding_prefixes(artifacts_dir: Path, manifest: dict) -> tuple[str, str]:
    prefix_path = "crates/canonical/src/generated/binding_prefixes.rs"
    prefix_outputs = [
        path for entry in manifest["entries"]
        if entry["generator"] == "binding-prefixes"
        for path in entry["outputs"]
    ]
    if prefix_outputs != [prefix_path]:
        raise ValueError("binding prefix generation manifest mismatch")
    raw = (artifacts_dir / "registry/proof-context-registry.json").read_bytes()
    lines = [
        "// @generated by tools/generate-closed-models.py; do not edit.",
        "// Input: registry/proof-context-registry.json",
        "",
        "pub struct DomainPrefix;",
        "",
        "impl DomainPrefix {",
    ]
    for row in json.loads(raw)["domain_separations"]:
        if "prefix_bytes_hex" not in row:
            continue
        prefix = bytes.fromhex(row["prefix_bytes_hex"])
        name = re.sub(r"[^A-Za-z0-9]", "_", row["domain"]).upper()
        lines.append(f"    pub const {name}: &'static [u8] = &[{', '.join(str(byte) for byte in prefix)}];")
    return prefix_path, "\n".join(lines + ["}", ""])


def generate_rejected_profile_markers(artifacts_dir: Path, manifest: dict) -> tuple[str, str]:
    retired_path = "crates/wire/src/generated/rejected_profile_markers.rs"
    retired_outputs = [
        path for entry in manifest["entries"]
        if entry["generator"] == "rejected-profile-markers"
        for path in entry["outputs"]
    ]
    if retired_outputs != [retired_path]:
        raise ValueError("retired profile marker manifest mismatch")
    raw = (artifacts_dir / "registry/contract-registry.json").read_bytes()
    lines = [
        "// @generated by tools/generate-closed-models.py; do not edit.",
        "// Rejection markers only; these are never active or claimable profiles.",
        "// Input: registry/contract-registry.json",
        "",
        "pub struct RejectedProfileId;",
        "",
        "impl RejectedProfileId {",
    ]
    for row in json.loads(raw)["rejected_profile_markers"]:
        if row["behavior"] != "reject_without_activation_or_registration":
            raise ValueError("retired profiles must remain rejection-only")
        name = row["profile_id"].removeprefix("ak.profile.").replace(".", "_").upper()
        lines.append(f'    pub const {name}: &\'static str = {json.dumps(row["profile_id"])};')
    return retired_path, "\n".join(lines + ["}", ""])


def generate_current_value_projections(artifacts_dir: Path, manifest: dict) -> tuple[str, str]:
    output = "crates/wire/src/generated/current_value_projections.rs"
    declared = [path for entry in manifest["entries"]
                if entry["generator"] == "current-state-projections" for path in entry["outputs"]]
    if declared != [output]:
        raise ValueError("current-state projection manifest mismatch")
    registry = json.loads((artifacts_dir / "registry/contract-registry.json").read_text(encoding="utf-8"))
    schemas = artifacts_dir / "schemas"
    current = json.loads((schemas / "current-state.schema.json").read_text(encoding="utf-8"))
    lines = [
        "// @generated by tools/generate-closed-models.py; do not edit.",
        "// Inputs: current_state_registry.snapshot_projections and current-state.schema.json.",
        "",
        "const CURRENT_VALUE_PROJECTIONS: &[CurrentValueProjection] = &[",
    ]
    for kind, projection in registry["current_state_registry"]["snapshot_projections"].items():
        ref, _, pointer = projection["materialized_schema"].partition("#")
        materialized = json.loads((schemas / ref.removeprefix("./")).read_text(encoding="utf-8")) if ref else current
        for segment in pointer.strip("/").split("/") if pointer else []:
            materialized = materialized[segment.replace("~1", "/").replace("~0", "~")]
        compact = current["$defs"][f"{kind}_state_value"]
        restore = projection["restore"]
        if set(compact["properties"]) != set(materialized["properties"]) - set(restore):
            raise ValueError(f"{kind}: projection does not preserve precisely the unbound fields")
        patterns = compact.get("patternProperties", {})
        if set(patterns) - {"^x_[a-z][a-z0-9_]{0,63}$"}:
            raise ValueError(f"{kind}: unsupported compact extension pattern")
        lines += [
            "    CurrentValueProjection {",
            f"        kind: {json.dumps(kind)},",
            "        restore: &[",
        ]
        for name, rule in restore.items():
            if rule == "constant":
                value = materialized["properties"][name]["const"]
                if not isinstance(value, str):
                    raise ValueError(f"{kind}.{name}: expected a static string")
                source = f"RestoredMember::Constant({json.dumps(value)})"
            elif rule == "enclosing_realm_id":
                source = "RestoredMember::Realm"
            elif rule.startswith("selector."):
                source = f"RestoredMember::Selector({json.dumps('/' + rule.removeprefix('selector.').replace('.', '/'))})"
            else:
                raise ValueError(f"{kind}.{name}: unknown restoration source {rule}")
            lines.append(f"            ({json.dumps(name)}, {source}),")
        lines += [
            "        ],",
            f"        allowed: &[{', '.join(json.dumps(name) for name in compact['properties'])}],",
            f"        required: &[{', '.join(json.dumps(name) for name in compact.get('required', []))}],",
            f"        extensions: {str(bool(patterns)).lower()},",
            "    },",
        ]
    return output, "\n".join(lines + ["];", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--output", action="append", default=[],
                        help="Generate only this declared closed-model output; repeat as needed. Full sync remains the default.")
    args = parser.parse_args()
    bindings = json.loads((ROOT / "closed-model-bindings.json").read_text(encoding="utf-8"))
    manifest = json.loads((ROOT / "spec-generation-manifest.json").read_text(encoding="utf-8"))
    declared = [path for entry in manifest["entries"] if entry["generator"] == "closed-models" for path in entry["outputs"]]
    selected = [family["output"] for family in bindings["families"]]
    if len(set(selected)) != len(selected) or sorted(selected) != sorted(declared):
        raise ValueError("closed model bindings and generation manifest output sets differ")
    validate_manifest_provides(bindings, manifest)
    selected_outputs = set(args.output) or None
    projection_outputs = [path for entry in manifest["entries"]
                          if entry["generator"] == "current-state-projections" for path in entry["outputs"]]
    if selected_outputs is not None and not selected_outputs.issubset(declared + projection_outputs):
        raise ValueError("selected output is not declared in the closed-model generation manifest")
    generator = Generator(args.artifacts_dir / "schemas", bindings)
    outputs = generator.generate(selected_outputs)
    validate_manifest_dependencies(manifest, generator.output_inputs)
    registry = json.loads((ROOT / "schema_struct_registry.json").read_text(encoding="utf-8"))
    generated = {family["output"] + "::" + row["name"]: row["schema"] for family in bindings["families"] for row in family["types"]}
    retained = {row["rust_type"]: row for row in bindings["retained_models"]}
    expected = {row["rust_type"]: row["schema"] for row in registry["mappings"]}
    actual = {key: value for key, value in generated.items() if key in expected}
    if set(actual) & set(retained) or actual | {key: row["schema"] for key, row in retained.items()} != expected:
        raise ValueError("every schema mapping must have exactly one generated or reviewed retained owner")
    exempted = {row["rust_type"] for row in registry["exemptions"]}
    if {row["rust_type"] for row in bindings["retained_exemptions"]} != exempted:
        raise ValueError("every field-set exemption requires an explicit generation classification")
    for row in [*bindings["retained_models"], *bindings["retained_exemptions"]]:
        if row["category"] not in {"domain_semantics", "artifact_expression", "internal_implementation"} or len(row["reason"]) < 50:
            raise ValueError(f"unreviewed retained generation boundary: {row['rust_type']}")
    prefix_path, prefix_contents = generate_binding_prefixes(args.artifacts_dir, manifest)
    outputs[prefix_path] = prefix_contents
    retired_path, retired_contents = generate_rejected_profile_markers(args.artifacts_dir, manifest)
    outputs[retired_path] = retired_contents
    projection_path, projection_contents = generate_current_value_projections(args.artifacts_dir, manifest)
    outputs[projection_path] = projection_contents
    for relative, contents in outputs.items():
        if selected_outputs is not None and relative not in selected_outputs:
            continue
        output = args.output_root / relative
        if not output.resolve().is_relative_to(args.output_root.resolve()):
            raise ValueError(f"output escapes root: {relative}")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(contents, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
