import unittest
from pathlib import Path

from tools.optional_timestamp_audit import DEFAULT_SPEC_ROOT, SchemaResolver, carrier_shape, shape


class TimestampShapeTests(unittest.TestCase):
    def test_union_requires_every_branch_and_combines_nullability(self):
        required = {"properties": {"at": {"type": "string"}}, "required": ["at"]}
        nullable = {"properties": {"at": {"type": ["string", "null"]}}}
        for union in ("oneOf", "anyOf"):
            def check(node):
                return shape(None, Path(), node, "at")

            self.assertEqual(check({union: [required, {}]}), (False, False))
            self.assertEqual(check({union: [required, nullable]}), (True, False))
            self.assertEqual(check({union: [required, {"required": ["at"]}]}), (False, True))
            self.assertEqual(check({**required, union: [nullable, {}]}), (False, True))

    def test_tagged_timestamp_uses_nested_variant_obligations(self):
        resolver = SchemaResolver(DEFAULT_SPEC_ROOT)
        for tag, field in [("challenge", "expires_at"), ("ping", "sent_at")]:
            self.assertEqual(
                carrier_shape(resolver, "websocket-frame.schema.json", "ServerFrameWire",
                              field, ("kind", tag)),
                (False, True),
            )

    def test_profile_carriers_follow_their_own_lifecycle_branches(self):
        resolver = SchemaResolver(DEFAULT_SPEC_ROOT)
        for name, terminal in [("ActorProfile", False), ("RedactedActorProfile", True)]:
            key = f"crates/models-identity/src/actor_profile.rs::{name}"
            for field, mandatory in [("created_at", not terminal), ("state_changed_at", terminal)]:
                self.assertEqual(
                    carrier_shape(resolver, "actor-profile.schema.json", key, field),
                    (False, mandatory),
                )
