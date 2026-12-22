import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_ARTIFACTS = REPO_ROOT.parent / "arkret" / "spec" / "v1" / "artifacts"
MODULE_PATH = REPO_ROOT / "tools" / "generate-sdk-profile-requirements.py"
SPEC = importlib.util.spec_from_file_location(
    "generate_sdk_profile_requirements", MODULE_PATH
)
assert SPEC is not None and SPEC.loader is not None
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


class ProfileRequirementGeneratorTests(unittest.TestCase):
    def test_closed_realm_allowlist_is_projected_from_the_profile(self) -> None:
        generated = GENERATOR.generate(
            SPEC_ARTIFACTS / "profiles" / "conformance-profiles.json",
            SPEC_ARTIFACTS / "registry" / "contract-registry.json",
        )
        self.assertIn("pub realm_event_kind_allowlist: Option<&'static [&'static str]>", generated)
        self.assertIn("realm_event_kind_allowlist: Some(&[", generated)
        self.assertIn("event_kind_str::REALM_GOVERNANCE_STATION_CHANGE", generated)

    def test_governance_policy_stays_in_the_artifact(self) -> None:
        profiles = SPEC_ARTIFACTS / "profiles" / "conformance-profiles.json"
        registry = SPEC_ARTIFACTS / "registry" / "contract-registry.json"
        artifact = json.loads(profiles.read_text(encoding="utf-8"))
        row = artifact["profile_requirements"]["ak.profile.principal_control_realm.v1"]
        del row["pcr_governance_policy"]
        with tempfile.TemporaryDirectory() as tmpdir:
            stripped = Path(tmpdir) / profiles.name
            stripped.write_text(json.dumps(artifact), encoding="utf-8")
            self.assertEqual(GENERATOR.generate(profiles, registry),
                             GENERATOR.generate(stripped, registry))

    def test_conditional_operations_preserve_expansion_order(self) -> None:
        profiles = SPEC_ARTIFACTS / "profiles/conformance-profiles.json"
        contracts = SPEC_ARTIFACTS / "registry/contract-registry.json"
        rows = json.loads(profiles.read_text(encoding="utf-8"))["profile_requirements"]
        registry = json.loads(contracts.read_text(encoding="utf-8"))["operation_registry"]
        bundles = {b["operation_bundle_id"]: b["members"] for b in registry["operation_bundles"]}
        generated = GENERATOR.generate(profiles, contracts)
        for profile, row in rows.items():
            name = GENERATOR.associated_name(profile)
            table = generated.split(f"static {name}_CONDITIONAL: ", 1)[1].split(";", 1)[0]
            expected = []
            for condition, group in row.get("conditional_operation_requirements", {}).items():
                for op in group["operations"]:
                    expected.append((condition, "None", GENERATOR.operation_requirement(op)))
                for direction in ("provide", "consume"):
                    for bundle in group[direction]:
                        for member in bundles[bundle]:
                            op = GENERATOR.operation_requirement(dict(direction=direction, **member))
                            expected.append((condition, f'Some("{bundle}")', op))
            actual = re.findall(
                r'condition: "([^"]+)", bundle_id: ([^,]+), requirement: (ProfileOperationRequirement \{[^}]+\})',
                table,
            )
            self.assertEqual(actual, expected, profile)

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
