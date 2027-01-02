#!/usr/bin/env python3
"""Generate the claimable-profile operation coverage matrix.

Check explicitly registered Rust symbols against the current operation registry.
Static bindings and test source are not receipts of an executed service.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import subprocess
from pathlib import Path
from typing import Any, NamedTuple
from collections import Counter

if __package__:
    from .wire_value_audit import mask_non_code, matching_brace, matching_delimiter
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from wire_value_audit import mask_non_code, matching_brace, matching_delimiter


REPO = Path(__file__).resolve().parent.parent
DEFAULT_ARTIFACTS = REPO.parent / "arkret" / "spec" / "v1" / "artifacts"
DEFAULT_EVIDENCE = REPO / "tools" / "operation-coverage-evidence.json"
DEFAULT_OUTPUT = REPO / "docs" / "operation-coverage-matrix.md"
CLAIMABLE_GROUPS = ("implementation_profiles", "deployment_profiles", "hardening_profiles")


def claimable_profiles(profiles: dict[str, Any]) -> list[str]:
    """Check the current catalog against the role and requirement partitions."""
    active: set[str] = set()
    claimable: set[str] = set()
    for group in (*CLAIMABLE_GROUPS, *(key for key in profiles if key.endswith("_extension_profiles"))):
        ids = profiles.get(group)
        if not isinstance(ids, list) or not all(isinstance(item, str) and item for item in ids):
            raise ValueError(f"invalid profile list: {group}")
        if len(set(ids)) != len(ids) or active.intersection(ids):
            raise ValueError(f"duplicate active profile in {group}")
        active.update(ids)
        if group in CLAIMABLE_GROUPS:
            claimable.update(ids)
    candidates = profiles.get("candidate_profiles")
    if not isinstance(candidates, list) or active.intersection(candidates):
        raise ValueError("candidate profiles must be separate from active profiles")
    roles = profiles.get("profile_roles")
    requirements = profiles.get("profile_requirements")
    if not isinstance(roles, dict) or not isinstance(requirements, dict) or not claimable:
        raise ValueError("missing profile catalog, roles, or requirements")
    if active != roles.keys() or active != requirements.keys():
        raise ValueError("active profile catalog, roles, and requirements disagree")
    for profile_id, role in roles.items():
        if role not in ("client", "server", "gateway", "directory", "admin", "interop"):
            raise ValueError(f"invalid role for {profile_id}")
    return sorted(claimable)


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


KINDS = ("interface", "client", "support", "model_test", "client_test", "support_test")
TEST_FN = re.compile(r"#\s*\[\s*(?:tokio::)?test(?:\([^]]*\))?\s*\]\s*(?:async\s+)?$")
ASSERTION = re.compile(r"\bassert(?:_eq|_ne|_matches)?\s*!")
FUNCTION = re.compile(r"\bfn\s+(\w+)\b[^{;]*([;{])")
OWNER = re.compile(r"^\s*(?:pub\s+)?(?:impl|trait)\s+(\w+)\b[^;{}]*\{", re.M)


class Function(NamedTuple):
    owner: str
    name: str
    signature: str
    body: str | None
    test: bool


def mask_unreachable(body: str) -> str:
    for match in re.finditer(r"\b(?:if|while)\s*\(*\s*false\s*\)*\s*\{", body):
        start = match.end() - 1
        if body[start] == "{":
            end = matching_brace(body, start) + 1
            body = body[:start] + " " * (end - start) + body[end:]
    return body


def assertions(body: str):
    for marker in ASSERTION.finditer(body):
        opening = re.match(r"\s*[({\[]", body[marker.end():])
        if not opening:
            continue
        start = marker.end() + opening.end() - 1
        end = matching_delimiter(body, start)
        content = body[start + 1:end]
        if not re.fullmatch(r"\s*\(*\s*true\s*\)*\s*(?:,.*)?", content, re.S):
            yield start, end, content


def rust_functions(source: str) -> list[Function]:
    code = mask_non_code(source)
    owners = [(m.start(), matching_brace(code, m.end() - 1), m[1]) for m in OWNER.finditer(code)]
    result = []
    end = 0
    for match in FUNCTION.finditer(code):
        if match.start() < end:
            continue
        owner = next((name for a, b, name in owners if a < match.start() < b), "")
        body = None
        if match[2] == "{":
            end = matching_brace(code, match.end() - 1)
            body = mask_unreachable(code[match.end():end])
            # A nested item is not a call by its enclosing function.
            if FUNCTION.search(body):
                body = None
        result.append(Function(owner, match[1], match[0], body, bool(TEST_FN.search(code[:match.start()]))))
    return result


def find_function(reference: str, functions: list[Function]) -> Function:
    parts = reference.split("::")
    if len(parts) not in (2, 3):
        raise ValueError(f"expected file::[owner::]function: {reference}")
    owner = parts[1] if len(parts) == 3 else ""
    matches = [item for item in functions if (item.owner, item.name) == (owner, parts[-1])]
    if not matches:
        raise ValueError(f"evidence symbol does not exist: {reference}")
    if len(matches) != 1:
        raise ValueError(f"ambiguous evidence symbol: {reference}")
    return matches[0]


def reachable_bodies(item: Function, functions: list[Function]) -> list[str]:
    """Follow only unqualified calls to unique, file-local non-test helpers."""
    pending = [item]
    seen = set()
    bodies = []
    while pending:
        current = pending.pop()
        if current.name in seen or current.body is None:
            continue
        seen.add(current.name)
        bodies.append(current.body)
        for name in set(re.findall(r"(?<![\w.:])(\w+)\s*\(", current.body)):
            candidates = [f for f in functions if not f.owner and f.name == name and not f.test]
            if len(candidates) == 1:
                pending.append(candidates[0])
    return bodies


def model_names(operation: dict, artifacts: Path, mappings: dict[str, str]) -> set[str]:
    """Only direct DTOs and explicit top-level union alternatives bind a model test."""
    names = set()
    for field in ("request_schema_ref", "response_schema_ref"):
        if not (ref := operation.get(field)):
            continue
        key = ref.removeprefix("schemas/")
        if key in mappings:
            names.add(mappings[key])
        path, _, pointer = ref.partition("#")
        node = load_json(artifacts / path)
        for part in pointer.strip("/").split("/") if pointer else ():
            node = node[part]
        # Enum definitions can already be Rust-cased. Never lowercase the
        # rest of a word: CommittedEventView and Committedeventview differ.
        if key not in mappings and "oneOf" in node:
            if re.fullmatch(r"/\$defs/[A-Za-z][A-Za-z0-9_]*", pointer):
                name = pointer.rsplit("/", 1)[1]
                names.add("".join(word[:1].upper() + word[1:] for word in name.split("_")))
            elif not pointer and re.fullmatch(r"[A-Z][A-Za-z0-9]*", node.get("title", "")):
                # A standalone frame union names the type in its schema title.
                names.add(node["title"])
        for branch in node.get("oneOf", []):
            for entry in (branch, *branch.get("allOf", [])):
                target = entry.get("$ref", "").removeprefix("./")
                if target in mappings:
                    names.add(mappings[target])
    return names


def checked_client_call(body: str, pattern: str, *, functions: list[Function], returned: bool) -> bool:
    """Credit a recognized client only when the test checks the observed result."""
    for call in re.finditer(r"\b(?P<receiver>\w+)\s*" + pattern, body):
        end = matching_delimiter(body, body.index("(", call.start()))
        if not re.match(r"\s*\.\s*await\b", body[end + 1:]):
            continue
        prefix = body[:call.start()]
        receiver = re.escape(call["receiver"])
        declarations = list(re.finditer(rf"\blet\s+(?:mut\s+)?{receiver}\s*=\s*([\w:]+)", prefix))
        if not declarations:
            continue
        constructor = declarations[-1][1]
        if constructor == "OwnStationStateClient::new":
            method = re.search(r"\.\s*(\w+)", call[0])[1]
            wrappers = [f for f in functions if f.owner == "OwnStationStateClient" and f.name == method]
            if len(wrappers) != 1 or not re.search(
                rf"\bself\s*\.\s*client\s*\.\s*{method}\s*\([^()]*\)\s*\.\s*await\b",
                wrappers[0].body or "",
            ):
                continue
        elif constructor != "Client::builder":
            continue
        if any(start < call.start() < stop for start, stop, _ in assertions(body)):
            return True
        assigned = re.search(r"\blet\s+(\w+)\s*(?::[^;=]*)?=\s*$", prefix)
        if assigned and assigned[1] != "_":
            name = re.escape(assigned[1])
            tail = re.split(rf"\blet\s+(?:mut\s+)?{name}\b", body[end + 1:], maxsplit=1)[0]
            if any(re.search(rf"\b{name}\b", content) for _, _, content in assertions(tail)):
                return True
        if returned and re.fullmatch(r"\s*\.\s*await\s*", body[end + 1:]):
            return True
    return False


def checked_helper_returns(test: Function, functions: list[Function]) -> set[str]:
    """Only a unique local helper awaited inside an assertion can forward a result."""
    checked = set()
    for _, _, content in assertions(test.body or ""):
        for call in re.finditer(r"(?<![\w.:])(\w+)\s*\(", content):
            end = matching_delimiter(content, call.end() - 1)
            if not re.match(r"\s*\.\s*await\b", content[end + 1:]):
                continue
            local = [f for f in functions if not f.owner and f.name == call[1] and not f.test]
            if len(local) == 1 and local[0].body is not None:
                checked.add(local[0].body)
    return checked


def validate_binding(operation_id: str, kind: str, reference: str, functions: list[Function],
                     models: set[str], evidence: dict[str, list[str]]) -> None:
    item = find_function(reference, functions)
    parts = operation_id.removeprefix("ak.").split(".")
    variant = "".join(part.capitalize() for word in parts for part in word.split("_"))
    constant = "_".join(parts).upper()
    typed = rf"\b(?:ServiceOperationId|Operation)::(?:{variant}|{constant})\b"
    transport = rf"\.(?:operation_request|send_operation(?:_with_options)?)\s*\(\s*{typed}"
    if kind == "interface":
        valid = item.body is None and item.signature.endswith(";") and item.owner and any(
            re.search(rf"\b{name}\b", item.signature) for name in models
        )
    elif kind == "client":
        valid = item.owner == "Client" and not item.test and re.search(transport, item.body or "")
    elif kind == "support":
        valid = not item.test and re.search(typed, item.body or "")
    else:
        bodies = reachable_bodies(item, functions)
        if not item.test or not any(list(assertions(body)) for body in bodies):
            raise ValueError(f"expected an asserting test: {reference}")
        if kind == "model_test":
            valid = any(re.search(rf"\b{name}\b", body) for body in bodies for name in models)
        elif kind == "client_test":
            methods = [ref.split("::")[-1] for ref in evidence.get("client", [])]
            checked = checked_helper_returns(item, functions)
            patterns = [transport, *(rf"\.\s*{re.escape(method)}\s*\(" for method in methods)]
            valid = any(
                checked_client_call(body, pattern, functions=functions, returned=body in checked)
                for body in bodies for pattern in patterns
            )
        else:
            calls = [ref.split("::", 1)[1] for ref in evidence.get("support", [])]
            valid = any(re.search(rf"\b{re.escape(call)}\s*\(", body) for call in calls for body in bodies)
    if not valid:
        raise ValueError(f"{reference} has no {kind} binding to {operation_id}")


def validate_evidence(evidence: dict, operations: dict, artifacts: Path) -> dict[str, dict[str, list[str]]]:
    entries = evidence.get("operations")
    if not isinstance(entries, dict):
        raise ValueError("operation coverage evidence missing operations object")
    mappings = {row["schema"]: row["rust_type"].split("::")[-1]
                for row in load_json(REPO / "tools/schema_struct_registry.json")["mappings"]}
    # Generated enum roots such as SecurityTransaction have a registered
    # SDK type but are deliberately outside the struct inventory.
    for schema, target in load_json(REPO / "tools/closed-model-bindings.json")["references"].items():
        if "#" not in schema and re.fullmatch(r"arkret_\w+::[A-Z]\w*", target):
            mappings.setdefault(schema, target.split("::")[-1])
    normalized = {}
    sources = {}
    for operation_id, entry in entries.items():
        if operation_id not in operations:
            raise ValueError(f"evidence references unknown operation {operation_id}")
        if not isinstance(entry, dict) or not entry or entry.keys() - set(KINDS):
            raise ValueError(f"invalid evidence categories for {operation_id}")
        models = model_names(operations[operation_id], artifacts, mappings)
        if not all(isinstance(refs, list) and all(isinstance(r, str) and r for r in refs)
                   for refs in entry.values()):
            raise ValueError(f"{operation_id} evidence must use string arrays")
        normalized[operation_id] = {}
        for kind in KINDS:
            refs = entry.get(kind, [])
            if len(refs) != len(set(refs)):
                raise ValueError(f"{operation_id}.{kind} contains duplicate evidence")
            for reference in refs:
                path = (REPO / reference.split("::", 1)[0]).resolve()
                if not path.is_relative_to(REPO / "crates") or path.suffix != ".rs" or not path.is_file():
                    raise ValueError(f"invalid SDK evidence path: {reference}")
                if path not in sources:
                    sources[path] = rust_functions(path.read_text(encoding="utf-8"))
                validate_binding(operation_id, kind, reference, sources[path], models, entry)
            normalized[operation_id][kind] = sorted(refs)
    return normalized


def effective_operations(
    profile_id: str,
    requirements: dict[str, Any],
    cache: dict[str, set[str]],
    stack: tuple[str, ...] = (),
) -> set[str]:
    if profile_id in cache:
        return cache[profile_id]
    if profile_id in stack:
        raise ValueError("profile inheritance cycle: " + " -> ".join((*stack, profile_id)))
    entry = requirements.get(profile_id)
    if not isinstance(entry, dict):
        raise ValueError(f"claimable profile lacks requirements: {profile_id}")
    rows = entry.get("operation_requirements", [])
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or not isinstance(row.get("operation"), str)
        for row in rows
    ):
        raise ValueError(f"{profile_id}.operation_requirements must be typed rows")
    operations = {row["operation"] for row in rows}
    for parent in entry.get("inherits", []):
        operations.update(
            effective_operations(parent, requirements, cache, (*stack, profile_id))
        )
    cache[profile_id] = operations
    return operations


def short_evidence(references: list[str]) -> str:
    if not references:
        return "—"
    return "<br>".join(f"`{reference}`" for reference in references)


def collect_client_bindings(operations: dict, evidence: dict) -> None:
    """Resolve direct public methods and same-name wrappers verified by the Rust AST."""
    by_variant = {}
    for op in operations:
        parts = op.removeprefix("ak.").split(".")
        variant = "".join(part.capitalize() for word in parts for part in word.split("_"))
        for symbol in (variant, "_".join(parts).upper()):
            if symbol in by_variant:
                raise ValueError(f"ambiguous operation symbol {symbol}")
            by_variant[symbol] = op
    result = subprocess.run(
        ["cargo", "run", "--locked", "--quiet", "-p", "xtask", "--", "client-bindings"],
        cwd=REPO, capture_output=True, encoding="utf-8",
    )
    if result.returncode or not result.stdout.strip():
        raise ValueError(f"client binding extraction failed: {result.stderr}")
    for line in result.stdout.splitlines():
        symbol, reference = line.split("\t")
        if symbol not in by_variant:
            raise ValueError(f"unregistered client operation {symbol}")
        op = by_variant[symbol]
        refs = evidence.setdefault(op, {kind: [] for kind in KINDS})["client"]
        if reference not in refs:
            refs.append(reference)
            refs.sort()


def generate(artifacts: Path, evidence_path_value: Path) -> str:
    profiles = load_json(artifacts / "profiles" / "conformance-profiles.json")
    contract_registry = load_json(artifacts / "registry" / "contract-registry.json")
    registry = contract_registry.get("operation_registry")
    if not isinstance(registry, dict):
        raise ValueError("contract registry lacks operation_registry")
    operations = {
        entry["operation"]: entry
        for entry in registry.get("operations", [])
        if isinstance(entry, dict) and isinstance(entry.get("operation"), str)
    }
    evidence = validate_evidence(load_json(evidence_path_value), operations, artifacts)
    collect_client_bindings(operations, evidence)
    claimable = claimable_profiles(profiles)
    requirements = profiles["profile_requirements"]
    roles = profiles["profile_roles"]

    cache: dict[str, set[str]] = {}
    rows: list[tuple[str, str, str, str, str]] = []
    for profile_id in claimable:
        role = roles[profile_id]
        for operation_id in sorted(
            effective_operations(profile_id, requirements, cache)
        ):
            operation = operations.get(operation_id)
            if operation is None:
                raise ValueError(
                    f"profile {profile_id} requires unknown operation {operation_id}"
                )
            proof = evidence.get(operation_id, {})
            status = "partial" if any(proof.values()) else "gap"
            rows.append(
                (
                    profile_id,
                    role,
                    operation_id,
                    operation.get("http", "non-http"),
                    status,
                )
            )

    counts = Counter(row[2] for row in rows)
    test_rows = sum(counts[op] for op, proof in evidence.items()
                    if any(proof[kind] for kind in KINDS if kind.endswith("_test")))
    lines = [
        "# Claimable Profile Operation Coverage Matrix",
        "",
        "> Generated by `tools/generate-operation-coverage-matrix.py`; do not edit by hand.",
        "> Direct client calls, local request helpers and awaited own-station wrappers are extracted by `cargo xtask client-bindings`. Additional evidence comes from `tools/operation-coverage-evidence.json`.",
        "",
        f"- Claimable profiles: {len(claimable)} (implementation + deployment + hardening profiles)",
        f"- Effective profile/operation requirements: {len(rows)}",
        f"- Distinct operations: {len({row[2] for row in rows})}",
        f"- Partial rows: {sum(row[-1] == 'partial' for row in rows)}",
        f"- Rows with registered test source: {test_rows}",
        "- Execution receipts: not collected by this static check",
        f"- Gap rows: {sum(row[-1] == 'gap' for row in rows)}",
        "",
        "## SDK evidence by operation",
        "",
        "Each entry is a source binding. Interface declarations and support utilities do not establish handler execution. "
        "Test columns identify assertions or calls in source, without attributing a run to them. "
        "Service execution requires separate downstream receipts.",
        "",
        "| Operation | Profile rows | Interface | Client | Support | Model test | Client test | Support test | Handler execution |",
        "| --- | ---: | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for op, proof in sorted(evidence.items()):
        count = counts[op]
        columns = [f"`{op}`", str(count), *(short_evidence(proof[k]) for k in KINDS), "Unverified"]
        lines.append("| " + " | ".join(columns) + " |")
    lines.extend([
        "",
        "## Effective profile requirements",
        "",
        "Inherited requirements share the evidence above. `partial` indicates a scoped static binding. "
        "`gap` means no SDK evidence was registered. Neither status certifies an operational deployment.",
        "",
        "| Profile | Role | Operation | Binding | Static coverage |",
        "| --- | --- | --- | --- | --- |",
    ])
    for profile_id, role, operation_id, binding, status in rows:
        lines.append(f"| `{profile_id}` | `{role}` | `{operation_id}` | `{binding}` | {status} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--artifacts", type=Path, default=DEFAULT_ARTIFACTS)
    parser.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    try:
        output = generate(args.artifacts, args.evidence)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"operation coverage matrix: {error}", file=sys.stderr)
        return 1
    if args.check:
        if not args.output.is_file() or args.output.read_text(encoding="utf-8") != output:
            print(
                "operation coverage matrix drifted; run "
                "python tools/generate-operation-coverage-matrix.py",
                file=sys.stderr,
            )
            return 1
        print("operation coverage matrix is current")
        return 0
    args.output.write_text(output, encoding="utf-8", newline="\n")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
