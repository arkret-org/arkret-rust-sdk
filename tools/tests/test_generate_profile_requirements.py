import copy
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_ARTIFACTS = REPO_ROOT.parent / "arkret" / "spec" / "v1" / "artifacts"
MODULE_PATH = REPO_ROOT / "tools" / "generate-sdk-profile-requirements.py"
SPEC = importlib.util.spec_from_file_location(
    "generate_sdk_profile_requirements", MODULE_PATH
)
assert SPEC is not None and SPEC.loader is not None
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


def extract_pcr_governance_policy(generated: str, profile_id: str) -> Any:
    header = (
        f"        map.insert({json.dumps(profile_id, ensure_ascii=False)}, "
        "ProfileRequirements {"
    )
    matches = [match.start() for match in re.finditer(re.escape(header), generated)]
    if len(matches) != 1:
        raise AssertionError(
            f"expected exactly one ProfileRequirements block for {profile_id!r}, "
            f"found {len(matches)}"
        )
    start = matches[0]
    end = generated.find("\n        });", start)
    if end == -1:
        raise AssertionError(
            f"unterminated ProfileRequirements block for {profile_id!r}"
        )
    block = generated[start:end]
    field_match = re.search(
        r"^\s*pcr_governance_policy_json:\s*(.+),\s*$",
        block,
        flags=re.MULTILINE,
    )
    if field_match is None:
        raise AssertionError(
            f"missing pcr_governance_policy_json field in block for {profile_id!r}"
        )
    raw_expr = field_match.group(1).strip()
    if raw_expr == "None":
        return None
    if not (raw_expr.startswith("Some(") and raw_expr.endswith(")")):
        raise AssertionError(
            f"unexpected pcr_governance_policy_json expression for {profile_id!r}: {raw_expr!r}"
        )
    rust_str_literal = raw_expr[len("Some(") : -1].strip()
    embedded_json = json.loads(rust_str_literal)
    if not isinstance(embedded_json, str):
        raise AssertionError(
            f"expected Rust string literal inside Some(...), got {type(embedded_json).__name__}"
        )
    return json.loads(embedded_json)


def assert_pcr_policies_match_spec(
    generated: str, profile_requirements: dict[str, Any]
) -> None:
    for profile_id, row in profile_requirements.items():
        expected = row.get("pcr_governance_policy")
        actual = extract_pcr_governance_policy(generated, profile_id)
        if actual != expected:
            raise AssertionError(
                f"pcr_governance_policy mismatch for {profile_id!r}: "
                f"actual={actual!r} != expected={expected!r}"
            )


class ProfileRequirementGeneratorTests(unittest.TestCase):
    def test_closed_realm_allowlist_is_projected_from_the_profile(self) -> None:
        generated = GENERATOR.generate(
            SPEC_ARTIFACTS / "profiles" / "conformance-profiles.json",
            SPEC_ARTIFACTS / "registry" / "contract-registry.json",
        )
        self.assertIn("pub realm_event_kind_allowlist: Option<&'static [&'static str]>", generated)
        self.assertIn("realm_event_kind_allowlist: Some(&[", generated)
        self.assertIn("event_kind_str::REALM_GOVERNANCE_STATION_CHANGE", generated)

    def test_pcr_governance_policy_synthetic_fixture_preserves_structure_verbatim(self) -> None:
        synthetic_policy = {
            "nested": {
                "deep": {
                    "enabled": True,
                    "mutable": False,
                    "empty_object": {},
                    "optional_marker": None,
                }
            },
            "ordered_stages": ["zeta", "alpha", "middle", "beta"],
            "booleans": [True, False, True],
            "escaped_strings": {
                "quotes": 'value with "double quotes"',
                "backslashes": r"C:\path\to\file",
                "newlines_and_tabs": "line1\nline2\tend",
                "unicode": "caf\u00e9",
            },
        }
        synthetic_profiles = {
            "profile_requirements": {
                "ak.profile.synthetic_pcr.v1": {
                    "enforcement_phases": ["conformance"],
                    "operation_requirements": [],
                    "pcr_governance_policy": synthetic_policy,
                },
                "ak.profile.synthetic_plain.v1": {
                    "enforcement_phases": ["build"],
                    "operation_requirements": [],
                },
            }
        }
        synthetic_registry = {
            "event_kind_registry": {
                "event_kinds": [
                    {
                        "event_kind": "ak.realm.create",
                        "status": "active",
                    }
                ]
            }
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            profiles_path = root / "conformance-profiles.json"
            registry_path = root / "contract-registry.json"
            profiles_path.write_text(
                json.dumps(synthetic_profiles), encoding="utf-8"
            )
            registry_path.write_text(
                json.dumps(synthetic_registry), encoding="utf-8"
            )

            generated = GENERATOR.generate(profiles_path, registry_path)

        self.assertIn("pub pcr_governance_policy_json: Option<&'static str>", generated)
        self.assertEqual(
            extract_pcr_governance_policy(generated, "ak.profile.synthetic_pcr.v1"),
            synthetic_policy,
        )
        self.assertIsNone(
            extract_pcr_governance_policy(generated, "ak.profile.synthetic_plain.v1")
        )

    def test_pcr_governance_policy_matches_real_spec_artifact(self) -> None:
        profiles_path = SPEC_ARTIFACTS / "profiles" / "conformance-profiles.json"
        registry_path = SPEC_ARTIFACTS / "registry" / "contract-registry.json"
        spec = json.loads(profiles_path.read_text(encoding="utf-8"))
        profile_requirements = spec["profile_requirements"]
        pcr_profile_id = "ak.profile.principal_control_realm.v1"
        expected_policy = profile_requirements[pcr_profile_id]["pcr_governance_policy"]

        generated = GENERATOR.generate(profiles_path, registry_path)

        self.assertIn("pub pcr_governance_policy_json: Option<&'static str>", generated)
        actual_policy = extract_pcr_governance_policy(generated, pcr_profile_id)
        self.assertEqual(actual_policy, expected_policy)
        assert_pcr_policies_match_spec(generated, profile_requirements)

        # Negative mutation check 1: dropping a nested field must fail verification.
        dropped_field_requirements = copy.deepcopy(profile_requirements)
        del dropped_field_requirements[pcr_profile_id]["pcr_governance_policy"]["agent"][
            "required_evidence"
        ]
        with self.assertRaises(AssertionError):
            assert_pcr_policies_match_spec(generated, dropped_field_requirements)

        # Negative mutation check 2: swapping profile attribution must fail verification.
        swapped_requirements = copy.deepcopy(profile_requirements)
        other_profile_id = next(
            pid for pid in sorted(swapped_requirements) if pid != pcr_profile_id
        )
        swapped_requirements[other_profile_id]["pcr_governance_policy"] = (
            swapped_requirements[pcr_profile_id].pop("pcr_governance_policy")
        )
        with self.assertRaises(AssertionError):
            assert_pcr_policies_match_spec(generated, swapped_requirements)

    def test_registered_event_kinds_reuse_generated_constants(self) -> None:
        generated = GENERATOR.generate(
            SPEC_ARTIFACTS / "profiles" / "conformance-profiles.json",
            SPEC_ARTIFACTS / "registry" / "contract-registry.json",
        )

        self.assertIn(
            "event_kind_str::IDENTITY_RESOLUTION_UPDATE,",
            generated,
        )
        self.assertNotIn('"ak.identity.resolution.update"', generated)

    def test_non_event_wire_scope_selector_remains_a_literal(self) -> None:
        generated = GENERATOR.generate(
            SPEC_ARTIFACTS / "profiles" / "conformance-profiles.json",
            SPEC_ARTIFACTS / "registry" / "contract-registry.json",
        )

        self.assertIn('"wire_scope:actor_private_event"', generated)


if __name__ == "__main__":
    unittest.main()
