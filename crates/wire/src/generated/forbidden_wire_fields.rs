// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/forbidden-wire-fields.json
// Entries: forbidden_wire_fields=6

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForbiddenWireSelector {
    pub document_kind: &'static str,
    pub schema_ref: &'static str,
    pub instance_pointer: &'static str,
    pub except_instance_pointer: Option<&'static str>,
    pub match_kind: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForbiddenWireFieldDescriptor {
    pub id: &'static str,
    pub context: &'static str,
    pub rejection_level: &'static str,
    pub selectors: &'static [ForbiddenWireSelector],
    pub match_kind: &'static str,
    pub match_values: &'static [&'static str],
}

pub const FORBIDDEN_WIRE_FIELDS: &[ForbiddenWireFieldDescriptor] = &[
    ForbiddenWireFieldDescriptor {
        id: "ok",
        context: "http_response_body",
        rejection_level: "hard_reject",
        selectors: &[ForbiddenWireSelector {
            document_kind: "http_response",
            schema_ref: "*",
            instance_pointer: "",
            except_instance_pointer: None,
            match_kind: "root",
        }],
        match_kind: "field",
        match_values: &["ok"],
    },
    ForbiddenWireFieldDescriptor {
        id: "sidecar_exchange_binding",
        context: "plaintext_metadata_or_shared_scope_payload",
        rejection_level: "hard_reject",
        selectors: &[
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/message_create_payload",
                instance_pointer: "",
                except_instance_pointer: Some("/metadata/sidecar_exchange_binding"),
                match_kind: "descendants",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/message_revise_payload",
                instance_pointer: "",
                except_instance_pointer: Some("/metadata/sidecar_exchange_binding"),
                match_kind: "descendants",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/strand_create_payload",
                instance_pointer: "/object",
                except_instance_pointer: None,
                match_kind: "descendants",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "message.schema.json#/$defs/message_metadata",
                instance_pointer: "",
                except_instance_pointer: Some("/sidecar_exchange_binding"),
                match_kind: "descendants",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "message.schema.json#/$defs/content_block",
                instance_pointer: "",
                except_instance_pointer: None,
                match_kind: "descendants",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "strand.schema.json#/$defs/strand_metadata",
                instance_pointer: "",
                except_instance_pointer: None,
                match_kind: "descendants",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "strand.schema.json#/$defs/content_block",
                instance_pointer: "",
                except_instance_pointer: None,
                match_kind: "descendants",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/strand_patch_payload",
                instance_pointer: "/patch",
                except_instance_pointer: None,
                match_kind: "descendants",
            },
        ],
        match_kind: "field",
        match_values: &["sidecar_exchange_binding"],
    },
    ForbiddenWireFieldDescriptor {
        id: "fields.rank",
        context: "ranked_payload",
        rejection_level: "hard_reject",
        selectors: &[
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/relation_create_payload",
                instance_pointer: "/relation",
                except_instance_pointer: None,
                match_kind: "root",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/relation_replace_payload",
                instance_pointer: "/relation",
                except_instance_pointer: None,
                match_kind: "root",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/relation_update_payload",
                instance_pointer: "",
                except_instance_pointer: None,
                match_kind: "patch",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/space_create_payload",
                instance_pointer: "/object",
                except_instance_pointer: None,
                match_kind: "root",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/space_patch_payload",
                instance_pointer: "",
                except_instance_pointer: None,
                match_kind: "patch",
            },
        ],
        match_kind: "path",
        match_values: &["fields.rank"],
    },
    ForbiddenWireFieldDescriptor {
        id: "strand_assignment_metadata",
        context: "strand_payload",
        rejection_level: "hard_reject",
        selectors: &[
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/strand_create_payload",
                instance_pointer: "/object",
                except_instance_pointer: None,
                match_kind: "root",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/strand_patch_payload",
                instance_pointer: "",
                except_instance_pointer: None,
                match_kind: "patch",
            },
        ],
        match_kind: "path",
        match_values: &[
            "metadata.fields.assigned_actor_ids",
            "metadata.fields.assigned_to",
            "metadata.fields.assignee",
            "metadata.fields.assignees",
        ],
    },
    ForbiddenWireFieldDescriptor {
        id: "strand_position_metadata",
        context: "strand_payload",
        rejection_level: "hard_reject",
        selectors: &[
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/strand_create_payload",
                instance_pointer: "/object",
                except_instance_pointer: None,
                match_kind: "root",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/strand_patch_payload",
                instance_pointer: "",
                except_instance_pointer: None,
                match_kind: "patch",
            },
        ],
        match_kind: "path",
        match_values: &[
            "metadata.fields.board_space_id",
            "metadata.fields.list_space_id",
            "metadata.fields.rank",
        ],
    },
    ForbiddenWireFieldDescriptor {
        id: "strand_workflow_metadata",
        context: "strand_payload",
        rejection_level: "hard_reject",
        selectors: &[
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/strand_create_payload",
                instance_pointer: "/object",
                except_instance_pointer: None,
                match_kind: "root",
            },
            ForbiddenWireSelector {
                document_kind: "schema_instance",
                schema_ref: "event-payload.schema.json#/$defs/strand_patch_payload",
                instance_pointer: "",
                except_instance_pointer: None,
                match_kind: "patch",
            },
        ],
        match_kind: "path",
        match_values: &[
            "metadata.fields.lifecycle",
            "metadata.fields.progress_state",
            "metadata.fields.stage",
            "metadata.fields.stage_changed_at",
            "metadata.fields.stage_note",
            "metadata.fields.stage_reason",
            "metadata.fields.status",
            "metadata.fields.stage_explanation",
            "metadata.fields.stage_comment",
        ],
    },
];
