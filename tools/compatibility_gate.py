#!/usr/bin/env python3
"""Validate and execute an exact-SHA Arkret compatibility train."""

from __future__ import annotations

import argparse
import contextlib
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterable


REQUIRED_REPOSITORIES = {
    "arkret",
    "arkret-rust-sdk",
    "coland",
    "coauth",
    "garth",
    "inkson",
    "cotest",
    "codmin",
    "floria",
    "chime",
    "flagon",
    "bridges",
    "savfox",
    "cadra",
}
SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")


class CompatibilityError(RuntimeError):
    """A deterministic compatibility-gate failure."""


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise CompatibilityError(f"manifest could not be read: {path}: {error}") from error
    if not isinstance(document, dict):
        raise CompatibilityError("manifest root must be an object")
    return document


def validate_manifest(document: dict[str, Any]) -> None:
    schema_path = Path(__file__).resolve().parents[1] / "compatibility/manifest.schema.json"
    allowed = set(json.loads(schema_path.read_text(encoding="utf-8"))["properties"])
    if set(document) - allowed:
        raise CompatibilityError("manifest contains unknown fields")

    repositories = document.get("repositories")
    if not isinstance(repositories, dict):
        raise CompatibilityError("manifest repositories must be an object")
    missing_repositories = REQUIRED_REPOSITORIES - set(repositories)
    if missing_repositories:
        raise CompatibilityError(
            "manifest missing repositories: " + ", ".join(sorted(missing_repositories))
        )

    checkout_paths: set[str] = set()
    for name, entry in repositories.items():
        if not isinstance(entry, dict):
            raise CompatibilityError(f"repository {name} must be an object")
        commit = entry.get("commit")
        if "commit" in entry and (not isinstance(commit, str) or not SHA_PATTERN.fullmatch(commit)):
            raise CompatibilityError(f"repository {name} commit must be an exact 40-byte hex SHA")
        repository = entry.get("repository")
        if not isinstance(repository, str) or repository.count("/") != 1:
            raise CompatibilityError(f"repository {name} has an invalid GitHub repository name")
        checkout_path = entry.get("checkout_path")
        if not isinstance(checkout_path, str) or not checkout_path:
            raise CompatibilityError(f"repository {name} checkout_path must be non-empty")
        if checkout_path in checkout_paths:
            raise CompatibilityError(f"duplicate checkout_path: {checkout_path}")
        checkout_paths.add(checkout_path)
        roles = entry.get("roles")
        if not isinstance(roles, list) or not roles or not all(isinstance(role, str) for role in roles):
            raise CompatibilityError(f"repository {name} roles must be a non-empty string array")

    train = document.get("train")
    if not isinstance(train, dict) or not isinstance(train.get("merge_order"), list):
        raise CompatibilityError("train.merge_order must be an array")
    merge_order = train["merge_order"]
    if len(merge_order) != len(set(merge_order)):
        raise CompatibilityError("train.merge_order contains duplicates")
    if set(merge_order) != set(repositories):
        raise CompatibilityError("train.merge_order must list every repository exactly once")
    ordering_constraints = [
        ("arkret", "arkret-rust-sdk"),
        ("arkret-rust-sdk", "coland"),
        ("arkret-rust-sdk", "coauth"),
        ("arkret-rust-sdk", "garth"),
        ("floria", "coland"),
        ("garth", "inkson"),
        ("chime", "inkson"),
        ("inkson", "cotest"),
        ("coland", "cotest"),
        ("coauth", "cotest"),
    ]
    positions = {repository: position for position, repository in enumerate(merge_order)}
    for predecessor, successor in ordering_constraints:
        if predecessor in positions and successor in positions:
            if positions[predecessor] >= positions[successor]:
                raise CompatibilityError(
                    f"train.merge_order must place {predecessor} before {successor}"
                )

    probes = document.get("public_model_probes")
    if not isinstance(probes, list) or not probes:
        raise CompatibilityError("public_model_probes must be non-empty")
    for probe in probes:
        if not isinstance(probe, dict):
            raise CompatibilityError("public model probe must be an object")
        repository = probe.get("repository")
        if repository not in repositories:
            raise CompatibilityError(f"public model probe references unknown repository: {repository}")
        fields = probe.get("required_fields")
        if not isinstance(fields, list) or not fields or len(fields) != len(set(fields)):
            raise CompatibilityError(f"public model probe {probe.get('type')} has invalid required_fields")
        if not all(isinstance(field, str) and field for field in fields):
            raise CompatibilityError(f"public model probe {probe.get('type')} has invalid field name")

    artifact_probes = document.get("artifact_probes")
    if not isinstance(artifact_probes, list) or not artifact_probes:
        raise CompatibilityError("artifact_probes must be non-empty")
    for probe in artifact_probes:
        if not isinstance(probe, dict) or probe.get("repository") not in repositories:
            raise CompatibilityError("artifact probe references an unknown repository")
        if probe.get("kind") not in {"operation", "schema", "registry"}:
            raise CompatibilityError("artifact probe kind must be operation, schema, or registry")

    checks = document.get("checks")
    if not isinstance(checks, list) or not checks:
        raise CompatibilityError("checks must be non-empty")
    check_ids: set[str] = set()
    covered_repositories: set[str] = set()
    for check in checks:
        if not isinstance(check, dict):
            raise CompatibilityError("check must be an object")
        check_id = check.get("id")
        if not isinstance(check_id, str) or not check_id or check_id in check_ids:
            raise CompatibilityError(f"invalid or duplicate check id: {check_id}")
        check_ids.add(check_id)
        repository = check.get("repository")
        if repository not in repositories:
            raise CompatibilityError(f"check {check_id} references unknown repository: {repository}")
        covered_repositories.add(repository)
        if check.get("category") not in {"static", "compile", "contract"}:
            raise CompatibilityError(f"check {check_id} has invalid category")
        surface = check.get("surface")
        if not isinstance(surface, dict) or surface.get("kind") not in {
            "operation",
            "schema",
            "type",
        } or not isinstance(surface.get("name"), str):
            raise CompatibilityError(f"check {check_id} must identify an operation/schema/type surface")
        command = check.get("command")
        if not isinstance(command, list) or not command or not all(
            isinstance(argument, str) and argument for argument in command
        ):
            raise CompatibilityError(f"check {check_id} command must be a non-empty argv array")

    positions = {check["id"]: index for index, check in enumerate(checks)}
    for check in checks:
        dependencies = check.get("depends_on", [])
        if not isinstance(dependencies, list) or not all(
            isinstance(dependency, str) and dependency in positions
            and positions[dependency] < positions[check["id"]]
            for dependency in dependencies
        ):
            raise CompatibilityError(f"check {check['id']} depends_on must name earlier checks")

    compile_repositories = {"arkret-rust-sdk", "coland", "coauth", "garth", "inkson", "cotest"}
    missing_compile_checks = compile_repositories - covered_repositories
    if missing_compile_checks:
        raise CompatibilityError(
            "manifest missing repository checks: " + ", ".join(sorted(missing_compile_checks))
        )

    policy = document.get("policy")
    if not isinstance(policy, dict):
        raise CompatibilityError("manifest policy must be an object")
    if not isinstance(policy.get("required_status_check"), str) or not policy["required_status_check"]:
        raise CompatibilityError("manifest policy required_status_check must be non-empty")
    source_guards = policy.get("source_guards")
    if not isinstance(source_guards, list) or not source_guards:
        raise CompatibilityError("manifest policy source_guards must be non-empty")
    guard_ids: set[str] = set()
    for guard in source_guards:
        if not isinstance(guard, dict) or not isinstance(guard.get("id"), str):
            raise CompatibilityError("source guard must have an id")
        if guard["id"] in guard_ids:
            raise CompatibilityError(f"duplicate source guard id: {guard['id']}")
        guard_ids.add(guard["id"])
        guard_repositories = guard.get("repositories")
        if not isinstance(guard_repositories, list) or not guard_repositories:
            raise CompatibilityError(f"source guard {guard['id']} has no repositories")
        unknown_guard_repositories = set(guard_repositories) - set(repositories)
        if unknown_guard_repositories:
            raise CompatibilityError(
                f"source guard {guard['id']} references unknown repositories: "
                + ", ".join(sorted(unknown_guard_repositories))
            )
        try:
            re.compile(guard.get("pattern", ""))
        except re.error as error:
            raise CompatibilityError(f"source guard {guard['id']} has invalid regex: {error}") from error


def repository_root(document: dict[str, Any], workspace_root: Path, repository: str) -> Path:
    entry = document["repositories"][repository]
    if repository == "savfox" and (root := os.environ.get("ARKRET_SAVFOX_ROOT")):
        return workspace_root / root
    return workspace_root / entry["checkout_path"]


def extract_public_fields(source: str, type_name: str) -> set[str]:
    short_name = type_name.rsplit("::", 1)[-1]
    declaration = re.search(rf"\bpub\s+struct\s+{re.escape(short_name)}\s*\{{", source)
    if declaration is None:
        raise CompatibilityError(f"type {type_name} declaration not found")
    start = declaration.end()
    depth = 1
    position = start
    while position < len(source) and depth:
        if source[position] == "{":
            depth += 1
        elif source[position] == "}":
            depth -= 1
        position += 1
    if depth:
        raise CompatibilityError(f"type {type_name} has an unterminated declaration")
    body = source[start : position - 1]
    return set(re.findall(r"^\s*pub\s+([A-Za-z_][A-Za-z0-9_]*)\s*:", body, re.MULTILINE))


def check_public_models(document: dict[str, Any], workspace_root: Path) -> None:
    for probe in document["public_model_probes"]:
        path = repository_root(document, workspace_root, probe["repository"]) / probe["source"]
        try:
            source = path.read_text(encoding="utf-8")
        except OSError as error:
            raise CompatibilityError(
                f"type {probe['type']} source could not be read: {path}: {error}"
            ) from error
        actual_fields = extract_public_fields(source, probe["type"])
        for field in probe["required_fields"]:
            if field not in actual_fields:
                raise CompatibilityError(f"type {probe['type']} missing field {field}")


def check_artifacts(document: dict[str, Any], workspace_root: Path) -> None:
    for probe in document["artifact_probes"]:
        path = repository_root(document, workspace_root, probe["repository"]) / probe["path"]
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except OSError as error:
            raise CompatibilityError(
                f"{probe['kind']} {probe['name']} missing at {path}: {error}"
            ) from error
        except json.JSONDecodeError as error:
            raise CompatibilityError(
                f"{probe['kind']} {probe['name']} is not valid JSON: {path}: {error}"
            ) from error
        if not isinstance(parsed, (dict, list)):
            raise CompatibilityError(f"{probe['kind']} {probe['name']} must contain a JSON object or array")


def check_source_guards(document: dict[str, Any], workspace_root: Path) -> None:
    if __package__:
        from .wire_value_audit import mask_non_code
    else:
        from wire_value_audit import mask_non_code

    excluded_directories = {".git", "node_modules", "target", "vendor"}
    source_suffixes = {".rs", ".ts", ".tsx"}
    guards_by_repository: dict[str, list[tuple[dict[str, Any], re.Pattern[str]]]] = {}
    for guard in document["policy"]["source_guards"]:
        pattern = re.compile(guard["pattern"])
        for repository in guard["repositories"]:
            guards_by_repository.setdefault(repository, []).append((guard, pattern))

    for repository, guards in guards_by_repository.items():
        root = repository_root(document, workspace_root, repository)
        for current_root, directory_names, file_names in os.walk(root):
            current_path = Path(current_root)
            directory_names[:] = [
                name for name in directory_names if name not in excluded_directories
                and not name.startswith("target-")
                and not (name == "artifacts" and current_path == root)
            ]
            for file_name in file_names:
                path = current_path / file_name
                if path.suffix not in source_suffixes:
                    continue
                relative = f"{repository}/{path.relative_to(root).as_posix()}"
                source = path.read_text(encoding="utf-8", errors="replace")
                scanned = mask_non_code(source) if path.suffix == ".rs" else source
                for guard, pattern in guards:
                    if relative in set(guard.get("allow_paths", [])):
                        continue
                    approved_types = {entry["rust_type"] for entry in guard.get("allow_types", [])}
                    for match in pattern.finditer(scanned):
                        if approved_types and path.suffix == ".rs":
                            declarations = list(re.finditer(r"\b(?:struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", scanned[:match.start()]))
                            if declarations and f"{relative}::{declarations[-1].group(1)}" in approved_types:
                                continue
                        line = source.count("\n", 0, match.start()) + 1
                        raise CompatibilityError(
                            f"policy {guard['id']} matched {relative}:{line}"
                        )


def verify_workspace_heads(document: dict[str, Any], workspace_root: Path) -> None:
    for repository, entry in document["repositories"].items():
        if "commit" not in entry:
            raise CompatibilityError(f"repository {repository} has no resolved commit; use resolve or snapshot")
        checkout = repository_root(document, workspace_root, repository)
        try:
            actual = subprocess.run(
                ["git", "-C", str(checkout), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
        except (OSError, subprocess.CalledProcessError) as error:
            raise CompatibilityError(f"repository {repository} is not a readable git checkout") from error
        if actual != entry["commit"]:
            raise CompatibilityError(
                f"repository {repository} HEAD mismatch: expected {entry['commit']}, got {actual}"
            )
        dirty = subprocess.run(
            ["git", "-C", str(checkout), "status", "--porcelain"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if dirty:
            raise CompatibilityError(
                f"repository {repository} has uncommitted files outside the exact manifest commit"
            )


def snapshot_workspace_heads(
    document: dict[str, Any], workspace_root: Path, allow_dirty: bool = False
) -> dict[str, Any]:
    validate_manifest(document)
    snapshot = copy.deepcopy(document)
    snapshot.pop("resolved_candidates", None)
    for repository, entry in snapshot["repositories"].items():
        checkout = repository_root(document, workspace_root, repository)
        try:
            commit = subprocess.run(
                ["git", "-C", str(checkout), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
        except (OSError, subprocess.CalledProcessError) as error:
            raise CompatibilityError(f"repository {repository} is not a readable git checkout") from error
        if not SHA_PATTERN.fullmatch(commit):
            raise CompatibilityError(f"repository {repository} returned an invalid HEAD: {commit}")
        dirty = subprocess.run(
            ["git", "-C", str(checkout), "status", "--porcelain"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if dirty:
            if not allow_dirty:
                raise CompatibilityError(
                    f"repository {repository} is dirty; commit candidates before taking a snapshot"
                )
            # The pin names HEAD, so uncommitted work is simply not in the
            # candidate set. Say so on stderr: a silently narrowed snapshot is
            # how a pin ends up claiming a set nobody verified.
            print(
                f"warning: {repository} had uncommitted files at snapshot time; "
                f"the pin {commit} does not contain them",
                file=sys.stderr,
            )
        entry["commit"] = commit
    return snapshot


def check_workspace(
    document: dict[str, Any], workspace_root: Path, verify_heads: bool = False
) -> None:
    validate_manifest(document)
    if verify_heads:
        verify_workspace_heads(document, workspace_root)
    check_artifacts(document, workspace_root)
    check_public_models(document, workspace_root)
    check_source_guards(document, workspace_root)


def parse_candidates(values: Iterable[str]) -> dict[str, str]:
    candidates: dict[str, str] = {}
    for value in values:
        name, separator, commit = value.partition("=")
        if not separator or not name or not SHA_PATTERN.fullmatch(commit):
            raise CompatibilityError(f"candidate must use repository=<40-hex-sha>: {value}")
        candidates[name] = commit
    return candidates


def resolve_repository_head(repository: str, ref: str = "main") -> str:
    command = ["gh", "api", f"repos/{repository}/git/ref/heads/{ref}", "--jq", ".object.sha"]
    try:
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise CompatibilityError(f"cannot resolve {repository} on {ref}: {error}") from error


def resolve_manifest(
    document: dict[str, Any], candidates: dict[str, str], *, ref: str = "main",
) -> dict[str, Any]:
    validate_manifest(document)
    unknown = set(candidates) - set(document["repositories"])
    if unknown:
        raise CompatibilityError("candidate references unknown repositories: " + ", ".join(sorted(unknown)))
    resolved = copy.deepcopy(document)
    for repository, entry in resolved["repositories"].items():
        commit = candidates.get(repository) or entry.get("commit")
        if commit is None:
            commit = resolve_repository_head(entry["repository"], ref)
        if not SHA_PATTERN.fullmatch(commit):
            raise CompatibilityError(f"repository {repository} did not resolve to an exact commit")
        entry["commit"] = commit
    resolved["resolved_candidates"] = [
        {"repository": repository, "commit": candidates[repository]}
        for repository in resolved["train"]["merge_order"]
        if repository in candidates
    ]
    return resolved


def write_github_outputs(document: dict[str, Any], output_path: Path) -> None:
    lines = []
    for repository, entry in document["repositories"].items():
        key = repository.replace("-", "_")
        lines.append(f"{key}={entry['commit']}")
    output_path.write_text(
        "\n".join(lines) + "\n", encoding="utf-8", newline="\n"
    )


def run_checks(
    document: dict[str, Any],
    workspace_root: Path,
    categories: set[str],
    skipped: set[str],
    report_path: Path | None = None,
    selected: set[str] | None = None,
    *,
    repository: str | None = None,
    discover_python: bool = False,
) -> list[dict[str, Any]]:
    known_checks = {check["id"] for check in document["checks"]}
    unknown = (selected or set()) - known_checks
    if unknown:
        raise CompatibilityError("unknown selected checks: " + ", ".join(sorted(unknown)))
    if repository is not None:
        if selected:
            raise CompatibilityError("select by repository or exact checks, not both")
        if not any(check["repository"] == repository for check in document["checks"]):
            raise CompatibilityError(f"unknown repository: {repository}")
    conflicts = []
    for check in document["checks"]:
        if not selected or check["id"] not in selected:
            continue
        if check["id"] in skipped:
            conflicts.append(f"{check['id']} explicitly skipped")
        if check["category"] not in categories:
            conflicts.append(f"{check['id']} requires category {check['category']}")
    if conflicts:
        raise CompatibilityError("conflicting exact checks: " + ", ".join(conflicts))
    checks = document["checks"]
    suites = {}
    if discover_python:
        if repository != "arkret-rust-sdk" or categories != {"static"} or selected:
            raise CompatibilityError("Python discovery requires the SDK static job")
        if __package__:
            from . import python_suites
        else:
            import python_suites
        # A skipped named suite must not reappear in the unregistered remainder.
        eligible = [check for check in checks if check["category"] in categories
                    and check["repository"] == repository]
        try:
            suites = python_suites.discover(repository_root(document, workspace_root, repository), eligible)
        except ValueError as error:
            raise CompatibilityError(str(error)) from error
        print("Python selection:", {name: len(group) for name, group in suites.items()}, flush=True)
        checks = [*checks, {
            "id": "sdk.python-discovery", "repository": repository, "category": "static",
            "surface": {"kind": "type", "name": "unregistered tool tests"},
            "working_directory": document["repositories"][repository]["checkout_path"],
            "command": ["python", "-m", "unittest", "discover", "-s", "tools"],
        }]
    results: list[dict[str, Any]] = []
    statuses: dict[str, str] = {}
    failures: list[dict[str, Any]] = []
    for check in checks:
        result = {
            "check_id": check["id"], "repository": check["repository"],
            "surface": check["surface"], "command": check["command"],
        }
        results.append(result)
        blocked = [dependency for dependency in check.get("depends_on", [])
                   if statuses.get(dependency) != "passed"]
        if check["id"] in skipped:
            result.update(status="not_run", reason="explicitly skipped")
        elif (selected and check["id"] not in selected) or (
            repository is not None and check["repository"] != repository
        ):
            result.update(status="not_run", reason="check not selected")
        elif check["category"] not in categories:
            result.update(status="not_run", reason="category not selected")
        elif blocked:
            result.update(status="blocked", reason="prerequisites did not pass", dependencies=blocked)
        else:
            result["status"] = "running"
        statuses[check["id"]] = result["status"]
        if result["status"] != "running":
            print(f"==> {check['id']}: {result['status']} ({result['reason']})", flush=True)
            continue
        directory = check["working_directory"]
        if check["repository"] == "savfox":
            checkout = document["repositories"]["savfox"]["checkout_path"]
            working_directory = repository_root(document, workspace_root, "savfox") / Path(directory).relative_to(checkout)
        else:
            working_directory = workspace_root / directory
        print(f"==> {check['id']}: {' '.join(check['command'])}", flush=True)
        try:
            command = list(check["command"])
            if command[0] == "python":
                command[0] = sys.executable
            else:
                command[0] = shutil.which(command[0]) or command[0]
            if check["id"] in suites:
                group = suites[check["id"]]
                result["test_ids"] = [case.id() for case in group]
                with contextlib.chdir(working_directory):
                    completed_code = python_suites.execute(group)
            else:
                completed_code = subprocess.run(command, cwd=working_directory, check=False).returncode
        except OSError as error:
            completed_code = 127
            detail = str(error)
        else:
            detail = "command exited non-zero"
        if completed_code:
            failure = {
                "check_id": check["id"],
                "repository": check["repository"],
                "surface": check["surface"],
                "exit_code": completed_code,
                "detail": detail,
            }
            failures.append(failure)
            result.update(status="failed", exit_code=completed_code, reason=detail)
        else:
            result.update(status="passed", exit_code=0)
        statuses[check["id"]] = result["status"]
        print(f"==> {check['id']}: {result['status']} (exit {completed_code})", flush=True)
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps({"checks": results}, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    counts = {status: sum(row["status"] == status for row in results)
              for status in ("passed", "failed", "not_run", "blocked")}
    print("compatibility check results: " + json.dumps(counts, sort_keys=True), flush=True)
    if failures:
        raise CompatibilityError("first_incompatibility=" + json.dumps(failures[0], sort_keys=True))
    if counts["blocked"] or not counts["passed"]:
        raise CompatibilityError("selected compatibility checks were not completed")
    return results


def negative_mutation(document: dict[str, Any], workspace_root: Path) -> str:
    validate_manifest(document)
    probe = document["public_model_probes"][0]
    repository = probe["repository"]
    source_path = repository_root(document, workspace_root, repository) / probe["source"]
    source = source_path.read_text(encoding="utf-8")
    field = probe["required_fields"][0]
    pattern = re.compile(rf"^\s*pub\s+{re.escape(field)}\s*:[^\n]*\n", re.MULTILINE)
    mutated, replacements = pattern.subn("", source, count=1)
    if replacements != 1:
        raise CompatibilityError(f"negative mutation could not delete field {field}")

    with tempfile.TemporaryDirectory(prefix="arkret-compat-negative-") as temporary:
        temporary_root = Path(temporary)
        mutated_path = (
            temporary_root
            / document["repositories"][repository]["checkout_path"]
            / probe["source"]
        )
        mutated_path.parent.mkdir(parents=True)
        mutated_path.write_text(mutated, encoding="utf-8", newline="\n")
        try:
            check_public_models({"repositories": document["repositories"], "public_model_probes": [probe]}, temporary_root)
        except CompatibilityError as error:
            expected = f"type {probe['type']} missing field {field}"
            if str(error) != expected:
                raise CompatibilityError(
                    f"negative mutation failed for an unexpected reason: {error}"
                ) from error
            return expected
    raise CompatibilityError("negative mutation was not rejected")


def default_manifest_path() -> Path:
    return Path(__file__).resolve().parents[1] / "compatibility" / "manifest.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="validate manifest and static probes")
    check_parser.add_argument("--manifest", type=Path, default=default_manifest_path())
    check_parser.add_argument("--workspace-root", type=Path, required=True)
    check_parser.add_argument("--verify-workspace-heads", action="store_true")

    resolve_parser = subparsers.add_parser("resolve", help="resolve candidate commits")
    resolve_parser.add_argument("--manifest", type=Path, default=default_manifest_path())
    resolve_parser.add_argument("--candidate", action="append", default=[])
    resolve_parser.add_argument("--ref", default="main", help="branch for repositories without an explicit commit")
    resolve_parser.add_argument("--output", type=Path, required=True)
    resolve_parser.add_argument("--github-output", type=Path)

    snapshot_parser = subparsers.add_parser(
        "snapshot", help="generate an exact manifest from sibling checkout HEADs"
    )
    snapshot_parser.add_argument("--manifest", type=Path, default=default_manifest_path())
    snapshot_parser.add_argument("--workspace-root", type=Path, required=True)
    snapshot_parser.add_argument("--output", type=Path, required=True)
    snapshot_parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help=(
            "pin HEAD even where a checkout has uncommitted files, naming each "
            "such repository on stderr; needed in a shared workspace where the "
            "cleanliness of sibling checkouts is not under the caller's control"
        ),
    )

    run_parser = subparsers.add_parser("run", help="execute ordered manifest checks")
    run_parser.add_argument("--manifest", type=Path, default=default_manifest_path())
    run_parser.add_argument("--workspace-root", type=Path, required=True)
    run_parser.add_argument(
        "--category",
        action="append",
        choices=["static", "compile", "contract"],
        default=[],
    )
    run_parser.add_argument("--check", action="append", default=[],
                            help="select an exact manifest check id (repeatable; default selects all)")
    run_parser.add_argument("--repository", help="select manifest checks owned by one repository")
    run_parser.add_argument("--discover-python", action="store_true")
    run_parser.add_argument("--skip", action="append", default=[])
    run_parser.add_argument("--report", type=Path, help="write every check status, including failures and skips")

    negative_parser = subparsers.add_parser(
        "negative-mutation", help="prove a deleted SDK field is rejected"
    )
    negative_parser.add_argument("--manifest", type=Path, default=default_manifest_path())
    negative_parser.add_argument("--workspace-root", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    try:
        document = load_manifest(arguments.manifest)
        if arguments.command == "check":
            check_workspace(document, arguments.workspace_root, arguments.verify_workspace_heads)
            print("compatibility manifest and static probes are valid")
        elif arguments.command == "resolve":
            resolved = resolve_manifest(document, parse_candidates(arguments.candidate), ref=arguments.ref)
            arguments.output.parent.mkdir(parents=True, exist_ok=True)
            arguments.output.write_text(
                json.dumps(resolved, indent=2, sort_keys=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            if arguments.github_output:
                write_github_outputs(resolved, arguments.github_output)
            print(f"resolved compatibility manifest written to {arguments.output}")
        elif arguments.command == "snapshot":
            snapshot = snapshot_workspace_heads(
                document, arguments.workspace_root, arguments.allow_dirty
            )
            arguments.output.parent.mkdir(parents=True, exist_ok=True)
            arguments.output.write_text(
                json.dumps(snapshot, indent=2, sort_keys=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            print(f"compatibility manifest snapshot written to {arguments.output}")
        elif arguments.command == "run":
            validate_manifest(document)
            categories = set(arguments.category) or {"static", "compile", "contract"}
            known_checks = {check["id"] for check in document["checks"]}
            unknown_skips = set(arguments.skip) - known_checks
            if unknown_skips:
                raise CompatibilityError("unknown skipped checks: " + ", ".join(sorted(unknown_skips)))
            run_checks(document, arguments.workspace_root, categories, set(arguments.skip), arguments.report,
                       set(arguments.check), repository=arguments.repository, discover_python=arguments.discover_python)
            print("selected compatibility checks passed")
        elif arguments.command == "negative-mutation":
            failure = negative_mutation(document, arguments.workspace_root)
            print(f"negative mutation rejected as expected: {failure}")
        else:
            parser.error(f"unsupported command: {arguments.command}")
    except CompatibilityError as error:
        print(f"compatibility gate failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
