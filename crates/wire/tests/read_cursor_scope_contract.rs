use arkret_wire::ReadCursorScope;

#[test]
fn read_scope_strand_track_uses_explicit_track_field() {
    let scope = ReadCursorScope::strand(
        "ak:strand:AT_TSQZlyY7Fu85J33nzo3fSau9RjJOeu21RspghP1gC",
        Some("discussion"),
    );
    scope.validate().unwrap();

    let value = serde_json::to_value(&scope).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "kind": "strand",
            "container_ref": "ak:strand:AT_TSQZlyY7Fu85J33nzo3fSau9RjJOeu21RspghP1gC",
            "track_name": "discussion"
        })
    );
}

#[test]
fn cursor_keys_cannot_collapse_null_or_mistyped_containers() {
    use serde_json::json;
    let strand = "ak:strand:AT_TSQZlyY7Fu85J33nzo3fSau9RjJOeu21RspghP1gC";
    for invalid in [
        json!({"kind":"realm","container_ref":null}),
        json!({"kind":"strand","container_ref":strand,"track_name":null}),
        json!({"kind":"thread","container_ref":strand}),
        json!({"kind":"space","container_ref":strand}),
        json!({"kind":"strand","container_ref":"ak:strand:bad"}),
        json!({"kind":"realm","track_name":"discussion"}),
        json!({"kind":"realm","extra":true}),
    ] {
        assert!(serde_json::from_value::<ReadCursorScope>(invalid).is_err());
    }
    assert_eq!(
        serde_json::from_value::<ReadCursorScope>(json!({"kind":"strand","container_ref":strand}))
            .unwrap(),
        ReadCursorScope::strand(strand, None::<String>)
    );
}
