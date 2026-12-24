// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/reducer-managed-path-registry.json
// Entries: objects=4, effective_paths=47, universal_paths=9

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReducerManagedPatchPath {
    pub path: &'static str,
    pub basis: &'static str,
    pub reason_code: &'static str,
    pub owner_kind: &'static str,
    /// `Some(true)` when the named update payload already rejects the path
    /// through its own guard; `None` for a universal path, which no payload
    /// guard enumerates.
    pub schema_enforced: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReducerManagedPatchObject {
    pub object_kind: &'static str,
    /// Effective set: the universal paths this object's schema declares, plus its own bans.
    pub forbidden_paths: &'static [ReducerManagedPatchPath],
}

/// Every object kind whose update payload embeds the generic patch surface.
pub const REDUCER_MANAGED_PATCH_OBJECTS: &[ReducerManagedPatchObject] = &[
    ReducerManagedPatchObject {
        object_kind: "actor_profile",
        forbidden_paths: &[
            ReducerManagedPatchPath {
                path: "actor_id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "event_kind",
                schema_enforced: Some(true),
            },
            ReducerManagedPatchPath {
                path: "actor_kind",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "event_kind",
                schema_enforced: Some(true),
            },
            ReducerManagedPatchPath {
                path: "created_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "principal_id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "event_kind",
                schema_enforced: Some(true),
            },
            ReducerManagedPatchPath {
                path: "realm_id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "resolution",
                basis: "state_projection",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "state_family",
                schema_enforced: Some(true),
            },
            ReducerManagedPatchPath {
                path: "schema",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "state",
                basis: "dedicated_event_owned",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "state_changed_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "updated_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "updated_by",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
        ],
    },
    ReducerManagedPatchObject {
        object_kind: "relation",
        forbidden_paths: &[
            ReducerManagedPatchPath {
                path: "created_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "created_by",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "effective_scope",
                basis: "reducer_derived",
                reason_code: "effective_scope_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: Some(true),
            },
            ReducerManagedPatchPath {
                path: "from_ref",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "event_kind",
                schema_enforced: Some(true),
            },
            ReducerManagedPatchPath {
                path: "id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "realm_id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "relation_kind",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "event_kind",
                schema_enforced: Some(true),
            },
            ReducerManagedPatchPath {
                path: "schema",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "state",
                basis: "dedicated_event_owned",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "state_changed_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "to_ref",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "event_kind",
                schema_enforced: Some(true),
            },
            ReducerManagedPatchPath {
                path: "updated_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "updated_by",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
        ],
    },
    ReducerManagedPatchObject {
        object_kind: "space",
        forbidden_paths: &[
            ReducerManagedPatchPath {
                path: "created_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "created_by",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "parent_space_id",
                basis: "state_projection",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "state_family",
                schema_enforced: Some(true),
            },
            ReducerManagedPatchPath {
                path: "realm_id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "schema",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "state",
                basis: "dedicated_event_owned",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "state_changed_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "updated_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "updated_by",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
        ],
    },
    ReducerManagedPatchObject {
        object_kind: "strand",
        forbidden_paths: &[
            ReducerManagedPatchPath {
                path: "created_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "created_by",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "realm_id",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "schema",
                basis: "create_locked",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "stage",
                basis: "dedicated_event_owned",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "event_kind",
                schema_enforced: Some(false),
            },
            ReducerManagedPatchPath {
                path: "stage_changed_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "event_kind",
                schema_enforced: Some(false),
            },
            ReducerManagedPatchPath {
                path: "state",
                basis: "dedicated_event_owned",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "state_changed_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "synthesis_revision",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: Some(false),
            },
            ReducerManagedPatchPath {
                path: "updated_at",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
            ReducerManagedPatchPath {
                path: "updated_by",
                basis: "reducer_derived",
                reason_code: "patch_path_reducer_managed",
                owner_kind: "reducer",
                schema_enforced: None,
            },
        ],
    },
];

/// The general minimum set.
/// It applies whenever the object kind behind a patch is not proven.
pub const REDUCER_MANAGED_ANY_OBJECT_PATCH_PATHS: &[&str] = &[
    "created_at",
    "created_by",
    "id",
    "realm_id",
    "schema",
    "state",
    "state_changed_at",
    "updated_at",
    "updated_by",
];
