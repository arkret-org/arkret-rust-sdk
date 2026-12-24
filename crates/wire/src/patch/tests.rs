use serde_json::json;

use super::*;

#[test]
fn reducer_managed_reason_follows_the_registered_effective_set() {
    assert_eq!(
        reducer_managed_patch_reason("actor_profile", "id"),
        Some(ReasonCode::PATCH_PATH_REDUCER_MANAGED)
    );
    for path in ["state", "state_changed_at"] {
        assert_eq!(
            reducer_managed_patch_reason("actor_profile", path),
            Some(ReasonCode::PATCH_PATH_REDUCER_MANAGED)
        );
    }

    assert_eq!(
        reducer_managed_patch_reason("relation", "effective_scope"),
        Some(ReasonCode::EFFECTIVE_SCOPE_REDUCER_MANAGED)
    );
    assert_eq!(
        reducer_managed_patch_reason("relation", "effective_scope.realm_id"),
        Some(ReasonCode::EFFECTIVE_SCOPE_REDUCER_MANAGED)
    );
    assert_eq!(reducer_managed_patch_reason("relation", "metadata"), None);
}

/// An object kind with no registered patch surface must not open the
/// universal minimum.
#[test]
fn unregistered_object_kind_falls_back_to_the_universal_minimum() {
    for path in REDUCER_MANAGED_ANY_OBJECT_PATCH_PATHS {
        assert_eq!(
            reducer_managed_patch_reason("message", path),
            Some(ReasonCode::PATCH_PATH_REDUCER_MANAGED),
            "{path} must stay closed for an unproven object kind"
        );
    }
    assert_eq!(reducer_managed_patch_reason("message", "content"), None);
}

#[test]
fn direct_value_sugar_round_trips() {
    let mut p = Patch::new();
    p.insert("title", "hello").unwrap();
    let json_text = serde_json::to_string(&p).unwrap();
    assert_eq!(json_text, r#"{"title":"hello"}"#);
    let parsed: Patch = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed, p);
    let op = parsed.iter().next().unwrap().1;
    assert_eq!(op.op(), PatchOpKind::Set);
    assert_eq!(op.value(), Some(&json!("hello")));
}

#[test]
fn explicit_set_round_trips() {
    let mut p = Patch::new();
    p.insert_op("counts.pending", PatchOp::set(42)).unwrap();
    let json_text = serde_json::to_string(&p).unwrap();
    // Direct-value sugar is preferred over explicit set when both
    // would serialise to the same shape; but PatchOp::set() builds
    // an explicit Explicit variant, so we expect explicit output.
    assert!(json_text.contains(r#""$op":"set""#));
    let parsed: Patch = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed, p);
}

#[test]
fn unset_has_no_value() {
    let mut p = Patch::new();
    p.insert_op("optional_field", PatchOp::unset()).unwrap();
    let json_text = serde_json::to_string(&p).unwrap();
    assert_eq!(json_text, r#"{"optional_field":{"$op":"unset"}}"#);
    let parsed: Patch = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed, p);
}

#[test]
fn unset_with_value_rejected() {
    let err = serde_json::from_str::<Patch>(r#"{"f":{"$op":"unset","value":1}}"#).unwrap_err();
    assert!(err.to_string().contains("must not carry a value"));
}

#[test]
fn set_without_value_rejected() {
    let err = serde_json::from_str::<Patch>(r#"{"f":{"$op":"set"}}"#).unwrap_err();
    assert!(err.to_string().contains("requires a value"));
}

#[test]
fn unknown_op_field_rejected() {
    let err =
        serde_json::from_str::<Patch>(r#"{"f":{"$op":"set","value":1,"extra":true}}"#).unwrap_err();
    assert!(err.to_string().contains("must contain only $op and value"));
}

#[test]
fn add_remove_round_trip() {
    let mut p = Patch::new();
    p.insert_op("labels", PatchOp::add(json!("urgent")))
        .unwrap();
    p.insert_op("labels", PatchOp::remove(json!("draft")))
        .unwrap();
    // BTreeMap dedupes by key; the second insert wins.
    assert_eq!(p.len(), 1);
    let op = p.iter().next().unwrap().1;
    assert_eq!(op.op(), PatchOpKind::Remove);
    assert_eq!(op.value(), Some(&json!("draft")));
}

#[test]
fn empty_patch_fails_validate() {
    let p = Patch::new();
    assert!(p.validate().is_err());
}

#[test]
fn path_too_long_rejected() {
    let long_path = "a".repeat(PATCH_PATH_MAX_BYTES + 1);
    let mut p = Patch::new();
    assert!(p.insert(long_path, "x").is_err());
}

#[test]
fn path_too_deep_rejected() {
    let deep_path = std::iter::repeat_n("a", PATCH_PATH_MAX_SEGMENTS + 1)
        .collect::<Vec<_>>()
        .join(".");
    let mut p = Patch::new();
    assert!(p.insert(deep_path, "x").is_err());
}

#[test]
fn empty_path_rejected() {
    let mut p = Patch::new();
    assert!(p.insert("", "x").is_err());
}

#[test]
fn validate_patch_semantic_safety_rejects_direct_redactable_unset() {
    let mut patch = Patch::new();
    patch
        .insert_op("encrypted_content", PatchOp::unset())
        .unwrap();

    let err = validate_patch_semantic_safety(&patch).unwrap_err();
    assert!(
        err.to_string()
            .contains(ReasonCode::PATCH_UNSET_REDACTABLE_FIELD)
    );
}

#[test]
fn validate_patch_semantic_safety_allows_non_redactable_metadata_unset() {
    // `event-and-patch.md` §4.2.4 keeps these out of the ban on purpose:
    // they are ordinary optional members, and `unset` is their only
    // non-terminal clear path.
    for path in [
        "metadata",
        "metadata.title",
        "metadata.summary",
        "metadata.fields.summary",
        "metadata.fields.due_date",
        "encrypted_metadata",
    ] {
        let mut patch = Patch::new();
        patch.insert_op(path, PatchOp::unset()).unwrap();
        validate_patch_semantic_safety(&patch)
            .unwrap_or_else(|error| panic!("unset on {path} must be accepted: {error}"));
    }
}

#[test]
fn validate_patch_semantic_safety_allows_set_on_a_redactable_slot() {
    // Clearing a body is ordinary authoring: `set` with an empty body stays
    // legal on the very paths whose `unset` is banned.
    for path in REDACTABLE_FIELD_PATHS {
        let mut patch = Patch::new();
        patch
            .insert_op(
                *path,
                PatchOp::set(serde_json::json!({"kind": "ak.content.text", "body": ""})),
            )
            .unwrap();
        validate_patch_semantic_safety(&patch)
            .unwrap_or_else(|error| panic!("set on {path} must be accepted: {error}"));
    }
}

#[test]
fn redactable_slot_paths_come_from_the_registry_projection() {
    // The registry projection is the source: separating Strand Description
    // from Synthesis added the two `tracks.synthesis.*` slots, and this
    // assertion is what keeps the constant honest about that.
    assert_eq!(
        REDACTABLE_FIELD_PATHS,
        &[
            "content",
            "encrypted_content",
            "tracks.synthesis.content",
            "tracks.synthesis.encrypted_content"
        ]
    );
    for path in REDACTABLE_FIELD_PATHS {
        let mut patch = Patch::new();
        patch.insert_op(*path, PatchOp::unset()).unwrap();
        let error = validate_patch_semantic_safety(&patch).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(ReasonCode::PATCH_UNSET_REDACTABLE_FIELD)
        );
    }
}

fn patch_of(entries: &[(&str, PatchOp)]) -> Patch {
    let mut patch = Patch::new();
    for (path, op) in entries {
        patch.insert_op(*path, op.clone()).unwrap();
    }
    patch
}

#[test]
fn apply_set_returns_the_complete_poststate() {
    let prestate = json!({"metadata": {"fields": {"review_status": "pending"}}});
    let patch = patch_of(&[(
        "metadata.fields.review_status",
        PatchOp::set(json!("approved")),
    )]);

    let post = patch.apply(&prestate).unwrap();

    assert_eq!(
        post,
        json!({"metadata": {"fields": {"review_status": "approved"}}})
    );
    // The pre-state is left untouched.
    assert_eq!(
        prestate,
        json!({"metadata": {"fields": {"review_status": "pending"}}})
    );
}

#[test]
fn apply_direct_value_sugars_to_set() {
    let mut patch = Patch::new();
    patch.insert("title", "renamed").unwrap();

    let post = patch.apply(&json!({"title": "old"})).unwrap();

    assert_eq!(post, json!({"title": "renamed"}));
}

#[test]
fn apply_set_creates_missing_intermediate_objects() {
    // strand-and-message.md §4.6/§4.8: switching to a `discussion` track
    // that does not exist yet writes `enabled` + `primary` in one patch.
    let prestate = json!({"tracks": {"synthesis": {"primary": true}}});
    let patch = patch_of(&[
        ("tracks.discussion.enabled", PatchOp::set(json!(true))),
        ("tracks.discussion.primary", PatchOp::set(json!(true))),
        ("tracks.synthesis.primary", PatchOp::set(json!(false))),
    ]);

    let post = patch.apply(&prestate).unwrap();

    assert_eq!(
        post,
        json!({
            "tracks": {
                "synthesis": {"primary": false},
                "discussion": {"enabled": true, "primary": true}
            }
        })
    );
}

#[test]
fn apply_is_independent_of_wire_entry_order() {
    let prestate = json!({"tracks": {"synthesis": {"primary": true}}});
    let forward: Patch = serde_json::from_str(
        r#"{"tracks.discussion.primary":{"$op":"set","value":true},
            "tracks.synthesis.primary":{"$op":"set","value":false}}"#,
    )
    .unwrap();
    let reversed: Patch = serde_json::from_str(
        r#"{"tracks.synthesis.primary":{"$op":"set","value":false},
            "tracks.discussion.primary":{"$op":"set","value":true}}"#,
    )
    .unwrap();

    assert_eq!(
        forward.apply(&prestate).unwrap(),
        reversed.apply(&prestate).unwrap()
    );
}

#[test]
fn apply_set_on_a_non_object_intermediate_fails_closed() {
    let patch = patch_of(&[("metadata.title", PatchOp::set(json!("x")))]);

    let err = patch
        .apply(&json!({"metadata": "not-an-object"}))
        .unwrap_err();

    assert!(err.to_string().contains("not a JSON object"));
}

#[test]
fn profile_schema_activation_is_a_regular_atomic_patch() {
    let patch = patch_of(&[
        (
            "schema_refs",
            PatchOp::set(json!(["ak.schema.calendar_event.v1"])),
        ),
        (
            "metadata.fields.calendar",
            PatchOp::set(json!({"status": "confirmed"})),
        ),
    ]);
    let prestate = json!({"metadata": {"fields": {}}});

    let expected = json!({
        "metadata": {"fields": {"calendar": {"status": "confirmed"}}},
        "schema_refs": ["ak.schema.calendar_event.v1"],
    });
    assert_eq!(patch.apply(&prestate).unwrap(), expected);
    assert_eq!(
        patch
            .apply_for_typed_target(
                &prestate,
                "ak:strand:AU5DHBAGpYtmqCmUCrwMu2Tclj6LWbwoSjogDjJMHyNA",
            )
            .unwrap(),
        expected
    );
}

#[test]
fn apply_on_a_non_object_root_fails_closed() {
    let patch = patch_of(&[("title", PatchOp::set(json!("x")))]);

    let err = patch.apply(&json!("scalar")).unwrap_err();

    assert!(err.to_string().contains("not a JSON object"));
}

#[test]
fn apply_unset_removes_an_existing_field() {
    let patch = patch_of(&[("metadata.draft_note", PatchOp::unset())]);

    let post = patch
        .apply(&json!({"metadata": {"draft_note": "x", "keep": 1}}))
        .unwrap();

    assert_eq!(post, json!({"metadata": {"keep": 1}}));
}

#[test]
fn apply_unset_on_a_missing_field_fails_closed() {
    let patch = patch_of(&[("metadata.draft_note", PatchOp::unset())]);

    let err = patch.apply(&json!({"metadata": {"keep": 1}})).unwrap_err();

    assert!(err.to_string().contains("does not exist"));
}

#[test]
fn apply_unset_on_a_missing_parent_fails_closed() {
    let patch = patch_of(&[("metadata.draft_note", PatchOp::unset())]);

    let err = patch.apply(&json!({})).unwrap_err();

    assert!(err.to_string().contains("does not exist"));
}

#[test]
fn apply_add_appends_to_an_existing_array() {
    let patch = patch_of(&[("labels", PatchOp::add(json!("urgent")))]);

    let post = patch.apply(&json!({"labels": ["draft"]})).unwrap();

    assert_eq!(post, json!({"labels": ["draft", "urgent"]}));
}

#[test]
fn apply_add_of_a_present_value_fails_closed() {
    let patch = patch_of(&[("labels", PatchOp::add(json!("draft")))]);

    let err = patch.apply(&json!({"labels": ["draft"]})).unwrap_err();

    assert!(err.to_string().contains("already contains"));
}

#[test]
fn apply_add_against_a_non_array_fails_closed() {
    let patch = patch_of(&[("labels", PatchOp::add(json!("urgent")))]);

    let err = patch.apply(&json!({"labels": "draft"})).unwrap_err();

    assert!(err.to_string().contains("need a JSON array"));
}

#[test]
fn apply_add_on_a_missing_field_fails_closed() {
    let patch = patch_of(&[("labels", PatchOp::add(json!("urgent")))]);

    let err = patch.apply(&json!({})).unwrap_err();

    assert!(err.to_string().contains("does not exist"));
}

#[test]
fn apply_remove_drops_the_matching_element() {
    let patch = patch_of(&[("labels", PatchOp::remove(json!("draft")))]);

    let post = patch
        .apply(&json!({"labels": ["draft", "urgent"]}))
        .unwrap();

    assert_eq!(post, json!({"labels": ["urgent"]}));
}

#[test]
fn apply_remove_of_an_absent_value_fails_closed() {
    let patch = patch_of(&[("labels", PatchOp::remove(json!("draft")))]);

    let err = patch.apply(&json!({"labels": ["urgent"]})).unwrap_err();

    assert!(err.to_string().contains("does not contain"));
}

#[test]
fn apply_remove_of_a_duplicated_value_fails_closed() {
    let patch = patch_of(&[("labels", PatchOp::remove(json!("draft")))]);

    let err = patch
        .apply(&json!({"labels": ["draft", "draft"]}))
        .unwrap_err();

    assert!(err.to_string().contains("more than once"));
}

#[test]
fn apply_rejects_parent_child_path_conflicts() {
    let patch = patch_of(&[
        ("metadata", PatchOp::set(json!({"title": "a"}))),
        ("metadata.title", PatchOp::set(json!("b"))),
    ]);

    let err = patch
        .apply(&json!({"metadata": {"title": "x"}}))
        .unwrap_err();

    assert_eq!(err.error_code(), Some(ErrorCode::SchemaViolation));
    assert_eq!(err.reason_code(), Some(ReasonCode::PatchAtomicConflict));
}

#[test]
fn apply_rejects_two_spellings_of_the_same_field() {
    // `title` and `` `title` `` decode to the same object key, so canonical
    // path order would silently pick a winner.
    let patch = patch_of(&[
        ("title", PatchOp::set(json!("a"))),
        ("`title`", PatchOp::set(json!("b"))),
    ]);

    let err = patch.apply(&json!({"title": "x"})).unwrap_err();

    assert_eq!(err.error_code(), Some(ErrorCode::SchemaViolation));
}

#[test]
fn apply_supports_backtick_quoted_segments() {
    let patch = patch_of(&[("metadata.`Odd Key`", PatchOp::set(json!(1)))]);

    let post = patch.apply(&json!({"metadata": {}})).unwrap();

    assert_eq!(post, json!({"metadata": {"Odd Key": 1}}));
}

#[test]
fn apply_decodes_a_doubled_backtick_as_a_literal_one() {
    let patch = patch_of(&[("`a``b`", PatchOp::set(json!(1)))]);

    let post = patch.apply(&json!({})).unwrap();

    assert_eq!(post, json!({"a`b": 1}));
}

#[test]
fn apply_fails_closed_on_selector_segments() {
    let patch = patch_of(&[(r#"items[id="x"].name"#, PatchOp::set(json!("y")))]);

    let err = patch
        .apply(&json!({"items": [{"id": "x", "name": "old"}]}))
        .unwrap_err();

    let message = err.to_string();
    assert!(message.contains(ReasonCode::PATCH_PATH_INVALID));
    assert!(message.contains("stable-key selector"));
}

#[test]
fn apply_rejects_non_identifier_segments() {
    for path in ["Title", "_title", "ti-tle", "métadonnées"] {
        let patch = patch_of(&[(path, PatchOp::set(json!(1)))]);
        let err = patch.apply(&json!({})).unwrap_err();
        assert!(
            err.to_string().contains(ReasonCode::PATCH_PATH_INVALID),
            "{path} must be rejected as patch_path_invalid"
        );
    }
}

#[test]
fn apply_rejects_malformed_quoted_segments() {
    for path in ["`unterminated", "``", "`ok`x"] {
        let patch = patch_of(&[(path, PatchOp::set(json!(1)))]);
        let err = patch.apply(&json!({})).unwrap_err();
        assert!(
            err.to_string().contains(ReasonCode::PATCH_PATH_INVALID),
            "{path} must be rejected as patch_path_invalid"
        );
    }
}

#[test]
fn apply_rejects_redactable_paths_before_touching_the_prestate() {
    let redactable = patch_of(&[("encrypted_content", PatchOp::unset())]);
    assert!(
        redactable
            .apply(&json!({"encrypted_content": "x"}))
            .unwrap_err()
            .to_string()
            .contains(ReasonCode::PATCH_UNSET_REDACTABLE_FIELD)
    );
}

#[test]
fn apply_rejects_an_empty_patch() {
    assert!(Patch::new().apply(&json!({})).is_err());
}

#[test]
fn apply_leaves_the_prestate_untouched_when_one_path_fails() {
    let prestate = json!({"metadata": {"keep": 1}});
    let patch = patch_of(&[
        ("metadata.added", PatchOp::set(json!(true))),
        ("metadata.missing", PatchOp::unset()),
    ]);

    assert!(patch.apply(&prestate).is_err());
    assert_eq!(prestate, json!({"metadata": {"keep": 1}}));
}

#[test]
fn strand_stage_errors_preserve_the_owning_surface() {
    use crate::event_kind_str::{STRAND_CREATE, STRAND_STAGE_SET, STRAND_UPDATE};
    use crate::patch::strand_payload_rejection_reason as reason;
    assert_eq!(
        reason(STRAND_CREATE, &json!({"object":{"stage_changed_at":"x"}})),
        None
    );
    assert_eq!(
        reason(STRAND_STAGE_SET, &json!({"stage_changed_at":"x"})),
        Some(ReasonCode::UNKNOWN_FIELD)
    );
    for key in ["stage", "stage_changed_at", "stage.value"] {
        assert_eq!(
            reason(STRAND_UPDATE, &json!({"patch":{(key):"x"}})),
            Some(ReasonCode::PATCH_PATH_REDUCER_MANAGED)
        );
    }
    assert_eq!(
        reason(
            STRAND_UPDATE,
            &json!({"patch":{"encrypted_content":{"$op":"unset"}}})
        ),
        Some(ReasonCode::PATCH_UNSET_REDACTABLE_FIELD)
    );
}
