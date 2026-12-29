#!/usr/bin/env python3
"""Keep deterministic test fixtures and schema conformance tools out of production.

``arkret-test-kit`` derives Ed25519 signing keys from public strings: any
production path that can reach it can mint a fixture actor's signature. The
crate is therefore only ever legitimate as a ``[dev-dependencies]`` entry, as an
``optional`` dependency behind a test-support feature, or in a crate that is
itself a test harness -- and the last case needs a written decision, because
"this whole crate is tests" is a claim about the crate, not something the
manifest states.

The audit walks every ``Cargo.toml`` under the workspace root, so a new
repository is covered the moment it declares the dependency; nothing has to be
added to a list first. Coordination archives and temporary frozen checkouts
are not the source tree; their manifests must not be audited as new packages.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {"jsonschema", "arkret-test-kit", "arkret-schema-conformance", "inkson-wire-tool"}
TEST_FEATURES = {
    "spec-conformance", "test-support", "test-utils", "mls-test-utils",
    "route-material-test-support", "conformance-harness", "conformance-clock",
}
DEFAULT_DECISIONS = ROOT / "tools" / "test_kit_production_decisions.json"
SKIPPED_DIRECTORIES = {".git", "target", "node_modules", ".shared-target", "artifacts"}
NON_SOURCE_ROOTS = {"cowork", ".codex-tmp"}
DEV_SECTIONS = ("dev-dependencies", "dev_dependencies")


def manifests(workspace_root: Path) -> list[Path]:
    found: list[Path] = []
    stack = [workspace_root]
    while stack:
        directory = stack.pop()
        try:
            entries = list(directory.iterdir())
        except (PermissionError, FileNotFoundError):
            continue
        for entry in entries:
            if entry.is_dir():
                if directory == workspace_root and entry.name in NON_SOURCE_ROOTS:
                    continue
                if entry.name not in SKIPPED_DIRECTORIES:
                    stack.append(entry)
            elif entry.name == "Cargo.toml":
                found.append(entry)
    return sorted(found)


def declaration_tables(document: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Every dependency table in one manifest, tagged with its section name."""
    tables: list[tuple[str, dict[str, Any]]] = []
    # [workspace.dependencies] is inert on its own: it only takes effect where a
    # member writes `{ workspace = true }`, and that member declaration is what
    # this audit reads. Auditing both would report every entry twice and force a
    # decision for a table that links nothing.
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        node = document.get(section)
        if isinstance(node, dict):
            tables.append((section, node))
    target = document.get("target")
    if isinstance(target, dict):
        for platform, node in target.items():
            if not isinstance(node, dict):
                continue
            for nested in ("dependencies", "dev-dependencies", "build-dependencies"):
                inner = node.get(nested)
                if isinstance(inner, dict):
                    tables.append((f"target.{platform}.{nested}", inner))
    return tables


def production_edges(document: dict[str, Any]) -> tuple[set[str], dict[str, set[str]]]:
    """Any non-test feature can be selected in production, including non-default builds.

    Visit feature aliases before deciding which weak forwards take effect. A
    dep?/feature edge applies only if another edge enables that dependency.
    """
    features = document.get("features", {})
    pending = list(features.keys() - TEST_FEATURES)
    enabled: set[str] = set()
    forwarded: dict[str, set[str]] = {}
    visited: set[str] = set()
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        visited.add(name)
        for edge in features[name]:
            if edge.startswith("dep:"):
                enabled.add(edge[4:])
            elif "/" in edge:
                alias, feature = edge.split("/", 1)
                if not alias.endswith("?"):
                    enabled.add(alias)
                forwarded.setdefault(alias.rstrip("?"), set()).add(feature)
            elif edge in features:
                pending.append(edge)
            else:
                enabled.add(edge)
    return enabled, forwarded


def resolve_dependency(
    path: Path, alias: str, value: Any, documents: dict[Path, dict[str, Any]]
) -> tuple[str, set[str], bool]:
    declaration = value if isinstance(value, dict) else {}
    features = set(declaration.get("features", []))
    base = path.parent
    if declaration.get("workspace"):
        explicit = documents[path].get("package", {}).get("workspace")
        candidates = [(base / explicit).resolve()] if explicit else path.parents
        for directory in candidates:
            workspace = documents.get(directory / "Cargo.toml", {}).get("workspace")
            if workspace is None:
                continue
            inherited = workspace.get("dependencies", {}).get(alias)
            if inherited is None:
                raise ValueError(f"unresolved workspace dependency {alias}")
            if isinstance(inherited, dict):
                features.update(inherited.get("features", []))
                declaration = {**inherited, **declaration}
            base = directory
            break
        else:
            raise ValueError(f"no workspace for inherited dependency {alias}")
    package = declaration.get("package", alias)
    if "path" in declaration:
        target = (base / declaration["path"] / "Cargo.toml").resolve()
        package = documents.get(target, {}).get("package", {}).get("name", package)
    return package, features, declaration.get("optional") is True


def load_decisions(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    document = json.loads(path.read_text(encoding="utf-8"))
    decisions: dict[str, str] = {}
    for entry in document.get("decisions", []):
        manifest = entry.get("manifest")
        rationale = entry.get("rationale")
        if not isinstance(manifest, str):
            raise ValueError("every decision needs a manifest path")
        if not isinstance(rationale, str) or len(rationale.strip()) < 20:
            raise ValueError(f"decision for {manifest} needs a concrete rationale")
        decisions[manifest] = rationale
    return decisions


def signing_surface_errors(workspace_root: Path) -> list[str]:
    """Fixture derivation belongs to test-kit, never the signatures crate."""
    errors: list[str] = []
    for manifest in manifests(workspace_root):
        try:
            document = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            # The declaration audit below reports malformed manifests.
            continue
        if document.get("package", {}).get("name") != "arkret-signatures":
            continue
        source_root = manifest.parent / "src"
        sources = sorted(source_root.rglob("*.rs"))
        if not sources:
            errors.append(f"{manifest}: signatures source scan is empty")
        for source in sources:
            text = source.read_text(encoding="utf-8")
            for match in re.finditer(
                r"\bdevelopment_(?:signing_key(?:_seed)?|verifying_key)\b", text
            ):
                line = text.count("\n", 0, match.start()) + 1
                errors.append(
                    f"{source.relative_to(workspace_root).as_posix()}:{line}: "
                    f"{match.group()} belongs to arkret-test-kit, not signatures"
                )
    return errors


def audit(workspace_root: Path, decisions_path: Path) -> list[str]:
    decisions = load_decisions(decisions_path)
    errors = signing_surface_errors(workspace_root)
    claimed: set[str] = set()
    documents: dict[Path, dict[str, Any]] = {}
    for manifest in manifests(workspace_root):
        try:
            documents[manifest] = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
            errors.append(f"cannot parse {manifest}: {error}")
    # A harness decision covers its outgoing edges only. Incoming dependencies
    # are protected just like direct use of the fixture crates.
    protected = TOOLS | {
        document["package"]["name"]
        for path, document in documents.items()
        if path.relative_to(workspace_root).as_posix() in decisions and "package" in document
    }
    for manifest, document in documents.items():
        relative = manifest.relative_to(workspace_root).as_posix()
        package = document.get("package", {})
        name = package.get("name")
        if name == "inkson-wire-tool":
            targets = document.get("bin", [])
            if (
                package.get("publish") is not False
                or package.get("autolib") is not False
                or package.get("autobins") is not False
                or not targets
                or "lib" in document
                or any("spec-conformance" not in target.get("required-features", [])
                       for target in targets)
            ):
                errors.append(f"{relative} must be an unpublished spec-conformance tool")
            for directory in manifest.parents:
                workspace = documents.get(directory / "Cargo.toml", {}).get("workspace")
                if workspace is not None:
                    member = manifest.parent.relative_to(directory)
                    if any(member.match(item) for item in workspace.get("default-members", [])
                           if item not in {".", "./"}):
                        errors.append(f"{relative} must be selected explicitly by package")
                    break
        enabled, forwarded = production_edges(document)
        for section, table in declaration_tables(document):
            if section.split(".")[-1] in DEV_SECTIONS:
                continue
            for alias, value in table.items():
                try:
                    dependency, features, optional = resolve_dependency(
                        manifest, alias, value, documents
                    )
                except ValueError as error:
                    errors.append(f"{relative}: {error}")
                    continue
                if optional and alias not in enabled:
                    continue
                fixture_features = (features | forwarded.get(alias, set())) & TEST_FEATURES
                if dependency not in protected and not fixture_features:
                    continue
                if relative in decisions:
                    claimed.add(relative)
                    continue
                if name in {"arkret-test-kit", "arkret-schema-conformance"}:
                    continue
                details = f" features {sorted(fixture_features)}" if fixture_features else ""
                errors.append(
                    f"{relative} declares {dependency}{details} under [{section}] "
                    f"through {alias}; isolate test tools from production features"
                )
    for manifest in sorted(set(decisions) - claimed):
        repository = Path(manifest).parts[0]
        if not (workspace_root / repository).is_dir():
            # A partial checkout cannot establish that an absent repository's
            # decision has become stale. Required repositories are checked by CLI.
            continue
        errors.append(
            f"stale decision for {manifest}: it no longer declares a test-only "
            "dependency"
        )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace-root", type=Path, default=ROOT.parent)
    parser.add_argument("--decisions", type=Path, default=DEFAULT_DECISIONS)
    parser.add_argument(
        "--require-repository",
        action="append",
        default=[],
        help="fail when this repository is absent, so a partial checkout cannot pass",
    )
    args = parser.parse_args()
    workspace_root = args.workspace_root.resolve()
    missing = [
        repository
        for repository in args.require_repository
        if not (workspace_root / repository / "Cargo.toml").exists()
    ]
    if missing:
        print(
            "test-kit production gate cannot run against a partial checkout; missing: "
            + ", ".join(sorted(missing)),
            file=sys.stderr,
        )
        return 1
    errors = audit(workspace_root, args.decisions)
    if errors:
        print("test-kit production gate failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print("test-kit production gate passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
