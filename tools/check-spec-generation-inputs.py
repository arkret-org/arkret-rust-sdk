#!/usr/bin/env python3
"""Reject derived or non-LF artifact inputs before SDK code generation starts."""

import argparse
import glob
import json
import re
from pathlib import Path


def read_artifact_json(path: Path):
    raw = path.read_bytes()
    if b"\r" in raw:
        raise ValueError(
            f"noncanonical artifact line endings: {path}; "
            "align the Spec working tree with its Git eol=lf attributes before generation; "
            "artifact source digests cover the actual bytes"
        )
    return json.loads(raw.decode("utf-8"))


def check_inputs(artifacts_dir: Path, generation_manifest: Path) -> None:
    artifacts_dir = artifacts_dir.resolve(strict=True)
    manifest = json.loads(generation_manifest.read_text(encoding="utf-8"))
    registry_manifest = read_artifact_json(artifacts_dir / "registry/registry-manifest.json")

    registry_roles = {}
    for row in registry_manifest["registries"]:
        path = row["file"]
        if path in registry_roles:
            raise ValueError(f"duplicate registry manifest path: {path}")
        registry_roles[path] = row

    seen_outputs = set()
    for entry in manifest["entries"]:
        if not entry.get("outputs"):
            raise ValueError(f"generation manifest entry has empty outputs: {entry.get('owner')}/{entry.get('generator')}")
        # Output names are joined to both the scratch and tracked roots.
        for output in entry["outputs"]:
            if not isinstance(output, str) or not re.fullmatch(r"crates/(?:[a-zA-Z0-9_-]+/)+[a-zA-Z0-9_-]+\.rs", output):
                raise ValueError(f"invalid generation output path: {output}")
            if Path(output).name.casefold() == "schema_bundle.rs":
                raise ValueError("full schema bundles belong outside SDK generation")
            if output.casefold() in seen_outputs:
                raise ValueError(f"duplicate generation output path: {output}")
            seen_outputs.add(output.casefold())
        for field in ("artifacts", "transitive_artifacts"):
            for pattern in entry.get(field, []):
                if Path(pattern).is_absolute() or ".." in Path(pattern).parts:
                    raise ValueError(f"artifact input escapes artifacts root: {pattern}")
                matches = glob.glob(str(artifacts_dir / pattern))
                if not matches:
                    raise ValueError(f"artifact input matches no file: {pattern}")
                for match in matches:
                    path = Path(match).resolve(strict=True)
                    if not path.is_relative_to(artifacts_dir) or not path.is_file():
                        raise ValueError(f"artifact input escapes artifacts root: {pattern}")
                    relative = path.relative_to(artifacts_dir).as_posix()
                    if relative.startswith("registry/"):
                        row = registry_roles.get(relative)
                        if row is None:
                            raise ValueError(f"unregistered registry input: {relative}")
                        if row.get("source_role") != "canonical":
                            raise ValueError(f"derived registry cannot be a generation input: {relative}")
                    if path.suffix == ".json":
                        read_artifact_json(path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    check_inputs(args.artifacts_dir, args.manifest)


if __name__ == "__main__":
    main()
