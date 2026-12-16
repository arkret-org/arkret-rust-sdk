#[test]
fn retired_identity_link_is_not_a_registered_wire_schema() {
    assert!(arkret_wire::SchemaId::from_wire("ak.schema.identity_link.v1").is_none());
}
