//! `ak.schema.patch.v1` — canonical field-patch grammar.
//!
//! Mirrors `arkret/spec/v1/artifacts/schemas/patch.schema.json`. A
//! patch is an object whose property names are dotted field paths
//! (snake_case identifiers, optional stable-key selectors
//! `field[<key>=<canonical-json-string>]`, backtick-quoted literals for
//! non-snake_case keys; max 1024 bytes, max 16 nesting segments) and
//! whose values are either:
//!
//! - A **direct value** — any JSON value that is *not* a JSON object containing a `$op`
//!   discriminator. Equivalent to `{"$op":"set", "value":<value>}`.
//! - An **explicit op object** — `{ "$op": "set"|"unset"|"add"|"remove", "value": ... }`. `value`
//!   is required for `set`/`add`/`remove` and MUST be absent for `unset`.
//!
//! Selector semantics and redactable-field protection are defined in
//! `zh/models/event-and-patch.md §4`.

use std::collections::BTreeMap;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, WireError};
use crate::error_codes::{ErrorCode, ReasonCode};
use crate::generated::{
    REDACTABLE_FIELD_PATHS, REDUCER_MANAGED_ANY_OBJECT_PATCH_PATHS, REDUCER_MANAGED_PATCH_OBJECTS,
};

/// Maximum patch-path length in bytes, per spec.
pub const PATCH_PATH_MAX_BYTES: usize = 1024;

/// Maximum patch-path nesting depth (segments separated by `.`).
pub const PATCH_PATH_MAX_SEGMENTS: usize = 16;

/// Whether a registered path bans `candidate`: the path itself and every dotted
/// descendant of it fall together (`event-and-patch.md` section 4.2.5).
///
/// Shared with consumers of the forbidden-wire-fields projection
/// (`crate::forbidden_wire`) so every matcher applies the same cover rule.
pub fn patch_path_covers(registered: &str, candidate: &str) -> bool {
    candidate == registered
        || (candidate.len() > registered.len()
            && candidate.starts_with(registered)
            && candidate.as_bytes()[registered.len()] == b'.')
}

/// The reason code a generic update surface must return when `path` addresses
/// a field the patch author does not own on `object_kind`, or `None` when the
/// path is the author's to write.
///
/// The decision comes from the registered effective set of
/// `registry/reducer-managed-path-registry.json`
/// ([`REDUCER_MANAGED_PATCH_OBJECTS`]), which already applies the registry's
/// own rule: the universal paths the object's schema declares, plus its own bans. An object kind
/// with no registered patch surface falls back to the universal minimum
/// ([`REDUCER_MANAGED_ANY_OBJECT_PATCH_PATHS`]), so an unknown kind fails
/// closed rather than silently admitting reducer-owned paths.
///
/// `path` is the full normalized dotted subject, not just a root segment: a
/// registered path and every dotted descendant of it fall together.
pub fn reducer_managed_patch_reason(object_kind: &str, path: &str) -> Option<&'static str> {
    match REDUCER_MANAGED_PATCH_OBJECTS
        .iter()
        .find(|object| object.object_kind == object_kind)
    {
        Some(object) => object
            .forbidden_paths
            .iter()
            .find(|registered| patch_path_covers(registered.path, path))
            .map(|registered| registered.reason_code),
        None => REDUCER_MANAGED_ANY_OBJECT_PATCH_PATHS
            .iter()
            .any(|registered| patch_path_covers(registered, path))
            .then_some(ReasonCode::PATCH_PATH_REDUCER_MANAGED),
    }
}

/// Explicit op discriminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchOpKind {
    /// Replace the field with `value`.
    Set,
    /// Remove the field. `value` MUST be absent.
    Unset,
    /// Add `value` to a collection at the field.
    Add,
    /// Remove `value` from a collection at the field.
    Remove,
}

/// A single patch entry. Either an inline value (sugared `set`) or an
/// explicit `{ "$op": ..., "value": ... }` object.
#[derive(Clone, Debug, PartialEq)]
pub enum PatchOp {
    /// Direct value form: `path: <value>` sugars to `{ "$op": "set",
    /// "value": <value> }`. The value MUST NOT itself be a JSON object
    /// carrying a `$op` field; validators MUST detect that case and
    /// reject with `patch_path_invalid` per spec.
    DirectValue(Value),
    /// Explicit op object.
    Explicit {
        op: PatchOpKind,
        /// Required for `set`/`add`/`remove`; absent for `unset`.
        value: Option<Value>,
    },
}

impl PatchOp {
    /// Build a `set` operation with the given value.
    pub fn set(value: impl Into<Value>) -> Self {
        Self::Explicit {
            op: PatchOpKind::Set,
            value: Some(value.into()),
        }
    }

    /// Build an `unset` operation.
    pub fn unset() -> Self {
        Self::Explicit {
            op: PatchOpKind::Unset,
            value: None,
        }
    }

    /// Build an `add` operation.
    pub fn add(value: impl Into<Value>) -> Self {
        Self::Explicit {
            op: PatchOpKind::Add,
            value: Some(value.into()),
        }
    }

    /// Build a `remove` operation.
    pub fn remove(value: impl Into<Value>) -> Self {
        Self::Explicit {
            op: PatchOpKind::Remove,
            value: Some(value.into()),
        }
    }

    /// Resolve the operation kind regardless of form.
    pub fn op(&self) -> PatchOpKind {
        match self {
            Self::DirectValue(_) => PatchOpKind::Set,
            Self::Explicit { op, .. } => *op,
        }
    }

    /// Borrow the value, if any. `unset` has none.
    pub fn value(&self) -> Option<&Value> {
        match self {
            Self::DirectValue(v) => Some(v),
            Self::Explicit { value, .. } => value.as_ref(),
        }
    }
}

impl Serialize for PatchOp {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::DirectValue(value) => value.serialize(serializer),
            Self::Explicit { op, value } => {
                let len = if value.is_some() { 2 } else { 1 };
                let mut map = serializer.serialize_map(Some(len))?;
                map.serialize_entry("$op", op)?;
                if let Some(v) = value {
                    map.serialize_entry("value", v)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for PatchOp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        // We parse to `Value` first so we can distinguish "object with
        // $op discriminator" from "object that happens to be the
        // direct value" (the latter is a degenerate but spec-legal
        // case: an object value WITHOUT a `$op` key sugars to set).
        let value = Value::deserialize(deserializer)?;
        match &value {
            Value::Object(map) if map.contains_key("$op") => {
                let op = map
                    .get("$op")
                    .and_then(Value::as_str)
                    .ok_or_else(|| de::Error::custom("$op must be a string"))?;
                let op_kind: PatchOpKind = serde_json::from_value(Value::String(op.to_owned()))
                    .map_err(|err| de::Error::custom(format!("invalid $op: {err}")))?;
                let inner_value = map.get("value").cloned();
                if matches!(op_kind, PatchOpKind::Unset) && inner_value.is_some() {
                    return Err(de::Error::custom("patch op 'unset' must not carry a value"));
                }
                if !matches!(op_kind, PatchOpKind::Unset) && inner_value.is_none() {
                    return Err(de::Error::custom(format!(
                        "patch op '{op}' requires a value",
                    )));
                }
                if map
                    .keys()
                    .any(|k| k.as_str() != "$op" && k.as_str() != "value")
                {
                    return Err(de::Error::custom(
                        "patch op object must contain only $op and value",
                    ));
                }
                Ok(Self::Explicit {
                    op: op_kind,
                    value: inner_value,
                })
            }
            _ => Ok(Self::DirectValue(value)),
        }
    }
}

/// A field-patch (ak.schema.patch.v1). MUST contain at least one entry
/// (`minProperties: 1` in the spec). Use [`Patch::insert`] /
/// [`Patch::insert_op`] to build one programmatically.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Patch {
    entries: BTreeMap<String, PatchOp>,
}

impl Patch {
    /// Create an empty patch. Callers MUST add at least one entry
    /// before serialising; an empty patch is rejected at validation.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a direct-value entry. Sugars to `{$op: set, value}`.
    pub fn insert(&mut self, path: impl Into<String>, value: impl Into<Value>) -> Result<()> {
        let path = path.into();
        validate_path(&path)?;
        self.entries
            .insert(path, PatchOp::DirectValue(value.into()));
        Ok(())
    }

    /// Insert an explicit-op entry.
    pub fn insert_op(&mut self, path: impl Into<String>, op: PatchOp) -> Result<()> {
        let path = path.into();
        validate_path(&path)?;
        self.entries.insert(path, op);
        Ok(())
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the patch is empty (invalid for the wire).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate over (path, op) pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &PatchOp)> {
        self.entries.iter()
    }

    /// Apply the patch to `prestate` and return the complete post-state.
    ///
    /// The caller supplies the current committed value; the result is the
    /// complete post-state submitted for governance-Station admission.
    /// `prestate` is never mutated: everything happens on a
    /// clone that is discarded on the first failure, which is how §4.4's
    /// "every path succeeds or none applies" atomicity is met.
    ///
    /// Application order is the **canonical patch-path order**: ascending
    /// bytewise over the wire path strings, which is what [`Patch`]'s
    /// `BTreeMap` already stores, so it does not depend on the order the
    /// paths arrived in on the wire nor on any hash-map iteration order.
    /// §4.4 permits exactly this and nothing more: canonical path order is
    /// for signing and diagnostics only and MUST NOT become an "apply A then
    /// B" business escape hatch, so any patch whose result could depend on it (a path
    /// that is a prefix of another, or two paths that decode to the same
    /// field) is rejected as `schema_violation` before a single op is
    /// applied. After that rejection the remaining paths are pairwise
    /// disjoint object locations and the result is order-independent by
    /// construction. Patch paths are pure ASCII under the §4.2.1 ABNF, so
    /// bytewise order and RFC 8785's UTF-16 code-unit order coincide.
    ///
    /// Op semantics, all fail-closed (§4.4: any single failure fails the whole
    /// patch, with no partial application of the paths that did pass):
    ///
    /// - `set` — replaces or creates the leaf. Missing **intermediate** object segments are
    ///   created, which `strand-and-message.md` §4.6/§4.8 requires (a `discussion` track that does
    ///   not exist yet is created by `tracks.discussion.enabled` + `tracks.discussion.primary` in
    ///   one patch). An intermediate that exists but is not a JSON object is a type mismatch and
    ///   fails.
    /// - `unset` — removes an **existing** leaf. Nothing is auto-created and an absent path fails
    ///   rather than becoming a silent no-op.
    /// - `add` / `remove` — the target MUST already exist and be a JSON array (the "collection"
    ///   these ops are defined against; §4.3.1 step 3 gives them set semantics). `add` rejects a
    ///   value already present, `remove` rejects a value that is absent or present more than once.
    ///   None of the three degenerates into a no-op.
    ///
    /// Selector segments (`field[key="value"]`) are refused; see
    /// `parse_object_path`.
    ///
    /// Redactable-field protection runs before application.
    pub fn apply(&self, prestate: &Value) -> Result<Value> {
        // `apply` only receives prestate JSON, and trusting an `id` found inside
        // it to choose the safety policy would let a caller borrow another
        // kind's carve-outs. The object kind is proven one layer up, from the
        // payload's typed target, so this hop stays on the superset.
        self.apply_checked(prestate)
    }

    /// Apply a patch after the caller has bound it to the typed target carried
    /// by the validated operation payload.
    ///
    /// Object-specific exceptions are safe only on this path. In particular,
    /// a Strand may update `schema_refs` to atomically activate a registered
    /// profile.
    pub fn apply_for_typed_target(&self, prestate: &Value, target_ref: &str) -> Result<Value> {
        let _ = target_ref;
        self.apply_checked(prestate)
    }

    fn apply_checked(&self, prestate: &Value) -> Result<Value> {
        validate_patch_semantic_safety(self)?;

        self.validate_atomic_paths()?;

        let mut parsed: Vec<(&str, Vec<String>, &PatchOp)> = Vec::with_capacity(self.entries.len());
        for (path, op) in &self.entries {
            parsed.push((path.as_str(), parse_object_path(path)?, op));
        }
        let mut post = prestate.clone();
        for (path, segments, op) in &parsed {
            apply_one(&mut post, path, segments, op)?;
        }
        Ok(post)
    }

    /// Reject paths whose targets cannot be resolved independently in one Event.
    pub fn validate_atomic_paths(&self) -> Result<()> {
        let parsed = self
            .entries
            .keys()
            .map(|path| Ok((path, parse_object_path(path)?)))
            .collect::<Result<Vec<_>>>()?;
        for (index, (path, segments)) in parsed.iter().enumerate() {
            for (other_path, other_segments) in &parsed[index + 1..] {
                if segments_overlap(segments, other_segments) {
                    return Err(WireError::ProtocolReason {
                        code: ErrorCode::SchemaViolation,
                        reason: ReasonCode::PatchAtomicConflict,
                        message: format!(
                            "patch paths '{path}' and '{other_path}' write the same field or a \
                             parent/child pair; split them into separate Events"
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// Validate that the patch satisfies the spec's wire-level
    /// constraints (`minProperties: 1` and path syntax).
    pub fn validate(&self) -> Result<()> {
        if self.entries.is_empty() {
            return Err(WireError::Protocol(
                "patch must contain at least one entry (minProperties: 1)".to_owned(),
            ));
        }
        for path in self.entries.keys() {
            validate_path(path)?;
        }
        Ok(())
    }
}

/// Validate a patch path's surface syntax. Admission still needs to do
/// the full ABNF check (`zh/models/event-and-patch.md §4.2.1`); this
/// only enforces the byte-length and segment-count limits the spec
/// names explicitly.
pub fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(WireError::Protocol(
            "patch path must not be empty".to_owned(),
        ));
    }
    if path.len() > PATCH_PATH_MAX_BYTES {
        return Err(WireError::Protocol(format!(
            "patch path exceeds {PATCH_PATH_MAX_BYTES} bytes ({} bytes)",
            path.len()
        )));
    }
    // Count top-level dot segments. Selectors (`[...]`) are part of a
    // segment, not a separator. We treat `.` as the splitter and let
    // the admission parser handle nested selectors.
    let segments = path.split('.').count();
    if segments > PATCH_PATH_MAX_SEGMENTS {
        return Err(WireError::Protocol(format!(
            "patch path exceeds {PATCH_PATH_MAX_SEGMENTS} segments ({segments} segments)",
        )));
    }
    Ok(())
}

/// Parse a patch path into its decoded object keys.
///
/// Implements the §4.2.1 ABNF for the two segment forms this crate can
/// resolve against a JSON document: `identifier` (`^[a-z][a-z0-9_]{0,63}$`)
/// and `quoted-identifier` (backtick-quoted printable ASCII, a literal
/// backtick doubled). The parser is deterministic and takes no fallback path,
/// per §4.2.2 — the first byte that does not fit the grammar ends the parse.
///
/// **`selector-segment` is refused.** It is not part of `ak.patch.v1`: §4.2.1
/// states the form MUST be rejected, and §4.2.3 gives the alternatives (rebuild
/// the collection as a map, use a profile-registered move/update event, or an
/// explicit API field). A selector segment fails closed with
/// `patch_path_invalid`.
pub fn parse_object_path(path: &str) -> Result<Vec<String>> {
    validate_path(path)?;
    let bytes = path.as_bytes();
    let mut segments: Vec<String> = Vec::new();
    let mut cursor = 0usize;
    loop {
        if cursor >= bytes.len() {
            return Err(patch_path_invalid(path, "has an empty trailing segment"));
        }
        if bytes[cursor] == b'`' {
            cursor += 1;
            let mut decoded = String::new();
            loop {
                let Some(&byte) = bytes.get(cursor) else {
                    return Err(patch_path_invalid(
                        path,
                        "has an unterminated backtick-quoted segment",
                    ));
                };
                if byte == b'`' {
                    // A literal backtick is escaped as two backticks.
                    if bytes.get(cursor + 1) == Some(&b'`') {
                        decoded.push('`');
                        cursor += 2;
                        continue;
                    }
                    cursor += 1;
                    break;
                }
                if !(0x20..=0x7f).contains(&byte) {
                    return Err(patch_path_invalid(
                        path,
                        "has a quoted segment with a byte outside quoted-char (%x20-5F / %x61-7F)",
                    ));
                }
                decoded.push(byte as char);
                cursor += 1;
            }
            if decoded.is_empty() {
                return Err(patch_path_invalid(path, "has an empty quoted segment"));
            }
            segments.push(decoded);
        } else {
            let start = cursor;
            while cursor < bytes.len() && bytes[cursor] != b'.' {
                cursor += 1;
            }
            let raw = &path[start..cursor];
            if raw.contains('[') || raw.contains(']') {
                return Err(patch_path_invalid(
                    path,
                    "uses a stable-key selector segment, which this applier refuses: the ABNF and \
                     the registered patch_path pattern disagree on the selector-value form and the \
                     key's uniqueness is only knowable from the item schema",
                ));
            }
            if !is_patch_identifier(raw) {
                return Err(patch_path_invalid(
                    path,
                    "has a segment that is not a ^[a-z][a-z0-9_]{0,63}$ identifier",
                ));
            }
            segments.push(raw.to_owned());
        }
        if cursor == bytes.len() {
            break;
        }
        if bytes[cursor] != b'.' {
            return Err(patch_path_invalid(
                path,
                "has a malformed segment separator",
            ));
        }
        cursor += 1;
    }
    Ok(segments)
}

fn is_patch_identifier(segment: &str) -> bool {
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    segment.len() <= 64
        && first.is_ascii_lowercase()
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Whether two decoded paths address the same field or a parent/child pair.
fn segments_overlap(left: &[String], right: &[String]) -> bool {
    left.iter().zip(right).all(|(a, b)| a == b)
}

fn apply_one(root: &mut Value, path: &str, segments: &[String], op: &PatchOp) -> Result<()> {
    let (leaf, parents) = segments
        .split_last()
        .ok_or_else(|| patch_path_invalid(path, "decodes to no segments"))?;
    match op.op() {
        PatchOpKind::Set => {
            let value = required_value(path, op)?;
            let parent = descend_mut(root, path, parents, true)?;
            let object = expect_object_mut(parent, path, leaf)?;
            object.insert(leaf.clone(), value.clone());
        }
        PatchOpKind::Unset => {
            let parent = descend_mut(root, path, parents, false)?;
            let object = expect_object_mut(parent, path, leaf)?;
            if object.remove(leaf).is_none() {
                return Err(patch_apply_failed(
                    path,
                    "the field does not exist in the pre-state",
                ));
            }
        }
        PatchOpKind::Add => {
            let value = required_value(path, op)?;
            let target = descend_mut(root, path, segments, false)?;
            let items = expect_array_mut(target, path)?;
            if items.iter().any(|item| item == value) {
                return Err(patch_apply_failed(
                    path,
                    "the collection already contains this value",
                ));
            }
            items.push(value.clone());
        }
        PatchOpKind::Remove => {
            let value = required_value(path, op)?;
            let target = descend_mut(root, path, segments, false)?;
            let items = expect_array_mut(target, path)?;
            let hits: Vec<usize> = items
                .iter()
                .enumerate()
                .filter(|(_, item)| *item == value)
                .map(|(index, _)| index)
                .collect();
            match hits.as_slice() {
                [] => {
                    return Err(patch_apply_failed(
                        path,
                        "the collection does not contain this value",
                    ));
                }
                [index] => {
                    items.remove(*index);
                }
                _ => {
                    return Err(patch_apply_failed(
                        path,
                        "the collection contains this value more than once",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Walk `segments` from `root`. `create_missing` is only ever true for `set`,
/// where §4.6/§4.8 of `strand-and-message.md` require a missing intermediate
/// object to be created; every other op must find the path already there.
fn descend_mut<'a>(
    root: &'a mut Value,
    path: &str,
    segments: &[String],
    create_missing: bool,
) -> Result<&'a mut Value> {
    let mut current = root;
    for segment in segments {
        let Value::Object(object) = current else {
            return Err(not_an_object(path, segment));
        };
        if !object.contains_key(segment) {
            if !create_missing {
                return Err(patch_apply_failed(
                    path,
                    &format!("segment '{segment}' does not exist in the pre-state"),
                ));
            }
            object.insert(segment.clone(), Value::Object(serde_json::Map::new()));
        }
        current = object
            .get_mut(segment)
            .expect("segment was just verified or inserted");
    }
    Ok(current)
}

fn expect_object_mut<'a>(
    value: &'a mut Value,
    path: &str,
    leaf: &str,
) -> Result<&'a mut serde_json::Map<String, Value>> {
    value
        .as_object_mut()
        .ok_or_else(|| not_an_object(path, leaf))
}

fn expect_array_mut<'a>(value: &'a mut Value, path: &str) -> Result<&'a mut Vec<Value>> {
    value.as_array_mut().ok_or_else(|| {
        patch_apply_failed(
            path,
            "add/remove need a JSON array but the field is not one",
        )
    })
}

fn required_value<'a>(path: &str, op: &'a PatchOp) -> Result<&'a Value> {
    op.value()
        .ok_or_else(|| patch_apply_failed(path, "op requires a `value` but carries none"))
}

fn not_an_object(path: &str, segment: &str) -> WireError {
    patch_apply_failed(
        path,
        &format!("the value enclosing '{segment}' is not a JSON object"),
    )
}

fn patch_path_invalid(path: &str, detail: &str) -> WireError {
    WireError::Protocol(format!(
        "{}: patch path '{path}' {detail}",
        ReasonCode::PATCH_PATH_INVALID
    ))
}

fn patch_apply_failed(path: &str, detail: &str) -> WireError {
    WireError::Protocol(format!("patch path '{path}' cannot be applied: {detail}"))
}

/// Preserve specific registered causes before the payload allow-list rejects the same path.
pub fn strand_payload_rejection_reason(kind: &str, payload: &Value) -> Option<&'static str> {
    if !matches!(
        kind,
        crate::event_kind_str::STRAND_STAGE_SET | crate::event_kind_str::STRAND_UPDATE
    ) {
        return None;
    }
    if payload.get("stage_changed_at").is_some() {
        return Some(ReasonCode::UNKNOWN_FIELD);
    }
    if kind != crate::event_kind_str::STRAND_UPDATE {
        return None;
    }
    let patch = serde_json::from_value::<Patch>(payload.get("patch")?.clone()).ok()?;
    patch.validate().ok()?;
    for (path, _) in patch.iter() {
        if let Some(reason) = reducer_managed_patch_reason("strand", path) {
            return Some(reason);
        }
    }
    if validate_patch_semantic_safety(&patch).is_err() {
        return Some(ReasonCode::PATCH_UNSET_REDACTABLE_FIELD);
    }
    None
}

/// Validate cross-object patch safety rules that are independent of the
/// current committed object value.
pub fn validate_patch_semantic_safety(patch: &Patch) -> Result<()> {
    patch.validate()?;
    for (path, op) in patch.iter() {
        if matches!(op.op(), PatchOpKind::Unset | PatchOpKind::Remove)
            && patch_path_targets_redactable_unset(path)
        {
            return Err(WireError::Protocol(
                ReasonCode::PATCH_UNSET_REDACTABLE_FIELD.to_owned(),
            ));
        }
    }
    Ok(())
}

/// Whether a patch path addresses a registered redactable content-carrier slot.
///
/// The slot set is the canonical projection in
/// `registry/redactable-field-registry.json`; this module never spells its own
/// list. `metadata`, `encrypted_metadata`, `metadata.title`, `metadata.summary`
/// and every path under `metadata.fields` are ordinary optional members, not
/// content slots: `$op="unset"` is their only non-terminal clear path and MUST
/// be accepted (`event-and-patch.md` §4.2.4). Realm-defined
/// `redactable: true` fields are declared by their own Realm schema and are
/// enforced by the governance Station's schema policy, not here.
fn patch_path_targets_redactable_unset(path: &str) -> bool {
    REDACTABLE_FIELD_PATHS
        .iter()
        .any(|slot| path == *slot || path.starts_with(&format!("{slot}.")))
}

impl Serialize for Patch {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.entries.len()))?;
        for (k, v) in &self.entries {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Patch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct PatchVisitor;
        impl<'de> Visitor<'de> for PatchVisitor {
            type Value = Patch;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a ak.schema.patch.v1 object (path -> op)")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut access: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut entries: BTreeMap<String, PatchOp> = BTreeMap::new();
                while let Some((path, op)) = access.next_entry::<String, PatchOp>()? {
                    if let Err(err) = validate_path(&path) {
                        return Err(de::Error::custom(err.to_string()));
                    }
                    entries.insert(path, op);
                }
                Ok(Patch { entries })
            }
        }
        deserializer.deserialize_map(PatchVisitor)
    }
}

#[cfg(test)]
mod tests;
