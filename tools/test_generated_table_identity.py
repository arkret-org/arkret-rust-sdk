"""Guard generated descriptor tables accessed by enum discriminant."""

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WIRE = "crates/wire/src/generated/"
TABLES = (
    (WIRE + "operation_ids.rs", "ServiceOperationId", "SERVICE_OPERATION_DESCRIPTORS", "id", None),
    (WIRE + "service_kinds.rs", "ServiceKind", "SERVICE_KIND_DESCRIPTORS", "service_kind", None),
    (WIRE + "security_strings.rs", "ProofContextId", "PROOF_CONTEXTS", "id", None),
    (WIRE + "security_strings.rs", "ExporterLabelId", "EXPORTER_LABELS", "id", None),
    (WIRE + "mls_creator_bootstrap.rs", "MlsCreatorBootstrapState", "MLS_CREATOR_BOOTSTRAP_STATES", "state", None),
    (WIRE + "mls_creator_bootstrap.rs", "MlsCreatorBootstrapTransition", "MLS_CREATOR_BOOTSTRAP_TRANSITIONS", "transition", None),
    ("crates/schema/src/generated/registry_descriptors.rs", "CapabilityActionId", "REGISTERED_CAPABILITY_ACTIONS", "action", WIRE + "capability_actions.rs"),
    ("crates/signatures/src/generated/http_signature_contract.rs", "HttpSignatureScenario", "HTTP_SIGNATURE_SCENARIOS", "scenario", None),
    ("crates/identifiers/src/generated/protocol_time_tolerances.rs", "ProtocolTimeToleranceScenario", "PROTOCOL_TIME_TOLERANCE_SCENARIOS", "scenario", None),
)


def variants(source: str, name: str) -> list[str]:
    body = source.split(f"pub enum {name} {{", 1)[1].split("\n}", 1)[0]
    return re.findall(r"^    ([A-Za-z][A-Za-z0-9_]*),$", body, re.M)


def descriptor_rows(source: str, table: str) -> list[str]:
    start = re.search(rf"^pub const {table}: .*? = &\[$", source, re.M)
    if start is None:
        raise AssertionError(f"missing generated descriptor table {table}")
    body = source[start.end():].split("\n];", 1)[0]
    return re.findall(r"^    \w+ \{\n.*?^    \},$", body, re.M | re.S)


def validate_identity(enum_variants: list[str], rows: list[str], enum: str, field: str) -> None:
    identities = []
    for row in rows:
        match = re.search(rf"^        {field}: {enum}::(\w+),$", row, re.M)
        if match is None:
            raise AssertionError(f"descriptor missing identity {enum}.{field}")
        identities.append(match.group(1))
    if identities != enum_variants:
        raise AssertionError(f"{enum} discriminants differ from descriptor identities")


class GeneratedTableIdentityTest(unittest.TestCase):
    def test_each_table_matches_discriminants_and_rejects_swapped_rows(self) -> None:
        for path, enum, table, field, enum_path in TABLES:
            with self.subTest(table=table):
                source = (ROOT / path).read_text(encoding="utf-8")
                enum_source = (ROOT / enum_path).read_text(encoding="utf-8") if enum_path else source
                enum_variants = variants(enum_source, enum)
                rows = descriptor_rows(source, table)
                self.assertGreaterEqual(len(enum_variants), 2)
                validate_identity(enum_variants, rows, enum, field)
                index = (len(rows) - 1) // 2
                mutated = rows.copy()
                mutated[index], mutated[index + 1] = mutated[index + 1], mutated[index]
                with self.assertRaises(AssertionError):
                    validate_identity(enum_variants, mutated, enum, field)


if __name__ == "__main__":
    unittest.main()
