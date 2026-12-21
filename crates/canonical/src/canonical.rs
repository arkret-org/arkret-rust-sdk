use std::io::Write as _;

use serde::de::DeserializeOwned;
use serde::ser::{
    SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

use crate::CanonicalError as Error;

type Result<T, E = Error> = std::result::Result<T, E>;

/// Serialize a value with Arkret canonical JSON.
///
/// The v1 SDK uses an integer-only number profile for signing and hashing. This
/// rejects JSON floats even if serde_json can represent them.
pub fn canonical_json_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    value
        .serialize(NumberProfileValidator)
        .map_err(|_| Error::NonCanonicalNumber)?;
    let value = serde_json::to_value(value)?;
    canonical_json_value_bytes(&value)
}

#[derive(Clone, Copy, Debug)]
struct NumberProfileValidator;

#[derive(Debug)]
struct NumberProfileError;

impl std::fmt::Display for NumberProfileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("floating-point value")
    }
}

impl std::error::Error for NumberProfileError {}

impl serde::ser::Error for NumberProfileError {
    fn custom<T: std::fmt::Display>(_message: T) -> Self {
        Self
    }
}

impl serde::Serializer for NumberProfileValidator {
    type Ok = ();
    type Error = NumberProfileError;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn serialize_bool(self, _value: bool) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i8(self, _value: i8) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i16(self, _value: i16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i32(self, _value: i32) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i64(self, _value: i64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i128(self, _value: i128) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u8(self, _value: u8) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u16(self, _value: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u32(self, _value: u32) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u64(self, _value: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u128(self, _value: u128) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_f32(self, _value: f32) -> Result<(), Self::Error> {
        Err(NumberProfileError)
    }
    fn serialize_f64(self, _value: f64) -> Result<(), Self::Error> {
        Err(NumberProfileError)
    }
    fn serialize_char(self, _value: char) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_str(self, _value: &str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_bytes(self, _value: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(self)
    }
    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Ok(self)
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Ok(self)
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Ok(self)
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Ok(self)
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Ok(self)
    }
    fn collect_str<T: std::fmt::Display + ?Sized>(self, _value: &T) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeSeq for NumberProfileValidator {
    type Ok = ();
    type Error = NumberProfileError;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeTuple for NumberProfileValidator {
    type Ok = ();
    type Error = NumberProfileError;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeTupleStruct for NumberProfileValidator {
    type Ok = ();
    type Error = NumberProfileError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeTupleVariant for NumberProfileValidator {
    type Ok = ();
    type Error = NumberProfileError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeMap for NumberProfileValidator {
    type Ok = ();
    type Error = NumberProfileError;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Self::Error> {
        key.serialize(*self)
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeStruct for NumberProfileValidator {
    type Ok = ();
    type Error = NumberProfileError;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl SerializeStructVariant for NumberProfileValidator {
    type Ok = ();
    type Error = NumberProfileError;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(*self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Serialize an existing JSON value without cloning its complete tree through
/// `serde_json::to_value` first.
pub fn canonical_json_value_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_canonical_value(value, &mut out)?;
    Ok(out)
}

pub fn canonical_json_string<T: Serialize>(value: &T) -> Result<String> {
    let bytes = canonical_json_bytes(value)?;
    String::from_utf8(bytes)
        .map_err(|err| Error::Protocol(format!("canonical JSON produced invalid UTF-8: {err}")))
}

/// Serialize `value` and drop the named top-level members.
///
/// Every detached-proof family signs its object with the proof member absent,
/// so producer and verifier must strip exactly the same members before they
/// canonicalize. Routing all of them through one primitive keeps "which member
/// carries the signature" a single greppable list per type instead of an
/// open-coded `as_object_mut` chain repeated at each call site, and turns the
/// "payload is not an object" case into an error rather than a panic.
///
/// Members that are absent are ignored: `skip_serializing_if` families legally
/// omit an empty proof array, and an unsigned draft has no proof member at all.
/// Callers that require the member to be present must check that themselves,
/// because "this object was never signed" is a family-specific protocol fault
/// with a family-specific reason string.
pub fn unsigned_value<T: Serialize + ?Sized>(value: &T, drop_members: &[&str]) -> Result<Value> {
    let mut unsigned = serde_json::to_value(value)?;
    let object = unsigned.as_object_mut().ok_or_else(|| {
        Error::Protocol("a signed payload must serialize as a JSON object".to_owned())
    })?;
    for member in drop_members {
        object.remove(*member);
    }
    Ok(unsigned)
}

/// Returns `true` if `s` is already in Unicode NFC (Normalization Form C).
///
/// `encoding.md` §2.1: every wire string MUST be NFC *before* it is written to
/// canonical JSON, and a receiver MUST reject a non-NFC string rather than
/// silently normalising it during verify — two visually identical strings that
/// differ only in composition (precomposed vs decomposed) otherwise produce
/// different digests, a hash/signature false-negative vector.
pub fn is_nfc(s: &str) -> bool {
    unicode_normalization::is_nfc(s)
}

/// Normalize a string to Unicode NFC. Producers MAY call this before
/// placing free-text fields (e.g. `contact_requested_payload.message`)
/// into canonical JSON, since the receiver-side validators reject non-NFC
/// input rather than normalizing it. Already-NFC input is returned
/// unchanged (cheap fast path).
pub fn to_nfc(s: &str) -> String {
    if unicode_normalization::is_nfc(s) {
        return s.to_owned();
    }
    use unicode_normalization::UnicodeNormalization as _;
    s.nfc().collect()
}

/// Hard byte cap enforced on every canonical-JSON ingress entry point.
///
/// `scalability-constraints.md` §2: a single envelope larger than 1 MiB
/// (1,048,576 bytes) MUST be rejected. The canonical ingress helpers
/// ([`parse_canonical_json`] / [`from_canonical_json_slice`] /
/// [`validate_canonical_bytes`]) are the SDK's wire-input parsing surface, so
/// the cap is built in and fail-closed — there is no opt-out parameter.
/// Egress ([`canonical_json_bytes`]) is not capped.
pub const MAX_CANONICAL_JSON_INGRESS_BYTES: usize = 1_048_576;

/// Ceiling for any v1 canonical-JSON body budget.
///
/// `scalability-constraints.md` §2.1.2 caps a non-streaming JSON operation body
/// at 8 MiB and forbids registering a higher value, so no caller-supplied
/// budget may exceed it. Callers that need more must page, stream, or use a
/// Blob.
pub const MAX_CANONICAL_JSON_BODY_INGRESS_BYTES: usize = 8_388_608;

/// Ceiling for JSON message-content bytes before parsing.
///
/// This is deliberately distinct from the 8 MiB canonical-body ceiling: a
/// non-canonical request can be as large as the 16 MiB HTTP wire bound and
/// still canonicalize below 8 MiB. Callers must parse under the wire bound,
/// then measure the canonical value and finally enforce canonical spelling.
pub const MAX_JSON_WIRE_INGRESS_BYTES: usize = 16_777_216;

/// Maximum container nesting depth accepted on canonical-JSON ingress
/// (`scalability-constraints.md` §2: objects and arrays combined, the
/// top-level container counts as depth 1, the limit is inclusive). Depth 64
/// MUST be accepted, depth 65 MUST be rejected
/// (`ak.vector.encoding.reject_structure_depth_exceeded.v1`). The cap keeps
/// hand-crafted deep nesting from turning recursive parsing into a
/// stack-overflow abort independently of `serde_json`'s own 128-level guard.
pub const MAX_CANONICAL_JSON_NESTING_DEPTH: usize = 64;

/// Unified inbound canonical-JSON validation entry point (`encoding.md` §2 / §2.1).
///
/// Layers the receiver-side MUSTs that `serde_json::from_slice` does **not**
/// enforce, so every inbound envelope / proof / cursor / receipt can validate
/// through one call:
/// - input larger than [`MAX_CANONICAL_JSON_INGRESS_BYTES`] rejected before any parsing work
///   (`scalability-constraints.md` §2);
/// - UTF-8 BOM / `U+FEFF` rejected (byte scan in [`parse_canonical_json`]);
/// - duplicate object keys rejected at any depth ([`parse_canonical_json`]);
/// - every string value / object key rejected if non-NFC or containing an (escaped) `U+FEFF`;
/// - every JSON number rejected if it falls outside the canonical integer profile or the JSON
///   safe-integer range (reuses `write_number`).
/// - raw input bytes MUST exactly equal the canonical serialization of the parsed value, rejecting
///   unsorted object keys, whitespace, alternate string escapes, and non-minimal number forms.
pub fn validate_canonical_bytes(bytes: &[u8]) -> Result<()> {
    parse_canonical_json(bytes).map(|_| ())
}

/// Deserialize typed inbound canonical JSON after applying the receiver-side
/// canonical profile checks.
pub fn from_canonical_json_slice<T>(bytes: &[u8]) -> Result<T>
where
    T: DeserializeOwned,
{
    let value = parse_canonical_json(bytes)?;
    serde_json::from_value(value).map_err(Error::from)
}

/// UTF-8 string overload of [`from_canonical_json_slice`].
pub fn from_canonical_json_str<T>(s: &str) -> Result<T>
where
    T: DeserializeOwned,
{
    from_canonical_json_slice(s.as_bytes())
}

/// Validate JSON values without imposing a particular serialization order.
pub fn validate_canonical_value(value: &Value) -> Result<()> {
    match value {
        Value::Null | Value::Bool(_) => Ok(()),
        Value::String(s) => validate_canonical_string(s),
        Value::Number(number) => {
            let mut sink = Vec::new();
            write_number(number, &mut sink)
        }
        Value::Array(items) => items.iter().try_for_each(validate_canonical_value),
        Value::Object(map) => {
            for (key, val) in map {
                validate_canonical_string(key)?;
                validate_canonical_value(val)?;
            }
            Ok(())
        }
    }
}

fn validate_canonical_string(s: &str) -> Result<()> {
    // A raw U+FEFF is already rejected at the byte level, but an escaped
    // `﻿` survives JSON string decoding — reject it here too.
    if s.contains('\u{feff}') {
        return Err(Error::NonCanonicalString(
            "string value contains U+FEFF".to_owned(),
        ));
    }
    if !is_nfc(s) {
        return Err(Error::NonCanonicalString(format!(
            "string value is not Unicode NFC: {s:?}"
        )));
    }
    Ok(())
}

/// Parse inbound JSON bytes into a [`Value`] with the canonical-JSON ingress
/// rules that `serde_json::from_slice` does **not** enforce.
///
/// Per `encoding.md` §2, a JSON object with a duplicate key MUST be rejected —
/// last-wins / first-wins are both forbidden because they let an attacker craft
/// two byte-different inputs that parse to the "same" object, a signature
/// malleability vector. `serde_json` silently takes last-wins, so every inbound
/// envelope / proof / cursor / receipt path MUST go through this entry point
/// instead of a bare `serde_json::from_slice`.
///
/// This rejects duplicate keys at **any** nesting depth, then re-canonicalizes
/// the parsed value and compares the result to the original bytes. Any mismatch
/// means the ingress bytes were not the unique Arkret canonical JSON form.
pub fn parse_canonical_json(bytes: &[u8]) -> Result<Value> {
    parse_canonical_json_within(bytes, MAX_CANONICAL_JSON_INGRESS_BYTES)
}

/// [`parse_canonical_json`] with an explicit byte budget for the body class.
///
/// See [`parse_json_rejecting_duplicate_keys_within`] for why the budget is a
/// parameter rather than the Event Envelope constant.
fn parse_canonical_json_within(bytes: &[u8], max_ingress_bytes: usize) -> Result<Value> {
    let limit = max_ingress_bytes.min(MAX_CANONICAL_JSON_BODY_INGRESS_BYTES);
    let value = parse_json_rejecting_duplicate_keys_within(bytes, limit)?;
    validate_canonical_bytes_match(bytes, &value)?;
    Ok(value)
}

/// Parse inbound JSON bytes with the duplicate-key, nesting-depth, ingress-size
/// and BOM rules of [`parse_canonical_json`], but **without** requiring the
/// bytes to be the canonical serialization.
///
/// This is the ingress primitive for wire formats whose member order is fixed
/// by a schema rather than by canonical key sorting — the
/// `ak.profile.binding.websocket.v1` connection frames
/// (`zh/sync/websocket-binding.md` §4 requires parsers to reject duplicate
/// members before schema validation) are the only such format in v1. Anything that is signed,
/// digested or compared byte-for-byte MUST keep using [`parse_canonical_json`].
pub fn parse_json_rejecting_duplicate_keys(bytes: &[u8]) -> Result<Value> {
    parse_json_rejecting_duplicate_keys_within(bytes, MAX_CANONICAL_JSON_INGRESS_BYTES)
}

/// [`parse_json_rejecting_duplicate_keys`] with an explicit byte budget.
///
/// The 1 MiB default is the Event Envelope bound. Callers that parse an HTTP
/// operation before measuring its JCS form may pass the 16 MiB wire budget;
/// the later canonical-body check remains a separate obligation. The parser
/// budget is clamped to the v1 wire ceiling so an arbitrary caller value cannot
/// create an unbounded allocation path.
pub fn parse_json_rejecting_duplicate_keys_within(
    bytes: &[u8],
    max_ingress_bytes: usize,
) -> Result<Value> {
    let limit = max_ingress_bytes.min(MAX_JSON_WIRE_INGRESS_BYTES);
    // scalability-constraints.md §2: enforce the caller's raw input budget
    // before any BOM scan / parse work so oversized input cannot be
    // materialised into a `Value`.
    if bytes.len() > limit {
        return Err(Error::Protocol(format!(
            "canonical JSON input is {} bytes, exceeding the v1 ingress maximum of {limit} bytes (scalability-constraints.md §2)",
            bytes.len()
        )));
    }
    // encoding.md §2: reject any UTF-8 BOM / U+FEFF — at the stream start *or*
    // embedded inside a string value. U+FEFF is `EF BB BF` in UTF-8 and the
    // encoding is self-synchronising, so a raw byte-window scan catches every
    // occurrence (escaped `﻿` is rejected separately by `write_string` on
    // the canonical emit path).
    if bytes.windows(3).any(|w| w == [0xEF, 0xBB, 0xBF]) {
        return Err(Error::NonCanonicalString(
            "input contains a UTF-8 BOM / U+FEFF".to_owned(),
        ));
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = serde::de::DeserializeSeed::deserialize(CanonicalValueSeed { depth: 1 }, &mut de)
        .map_err(canonical_parse_error)?;
    de.end().map_err(canonical_parse_error)?;
    Ok(value)
}

fn validate_canonical_bytes_match(bytes: &[u8], value: &Value) -> Result<()> {
    validate_canonical_value(value)?;
    let canonical = canonical_json_value_bytes(value)?;
    if canonical.as_slice() == bytes {
        return Ok(());
    }
    Err(Error::Protocol(
        "canonical JSON input is not byte-for-byte canonical".to_owned(),
    ))
}

/// Map a parser error into the right [`Error`] variant. A duplicate key is
/// surfaced through serde's `custom` message with a stable prefix so the
/// strongly-typed [`Error::DuplicateObjectKey`] survives the round-trip.
fn canonical_parse_error(err: serde_json::Error) -> Error {
    let message = err.to_string();
    if let Some(rest) = message.strip_prefix(DUPLICATE_KEY_MARKER) {
        let mut deserializer = serde_json::Deserializer::from_str(rest);
        if let Ok(key) = String::deserialize(&mut deserializer) {
            return Error::DuplicateObjectKey(key);
        }
    }
    if message.contains(DEPTH_EXCEEDED_MARKER) {
        // Wire reason: structure_depth_exceeded (scalability-constraints.md §2).
        return Error::Protocol(format!(
            "canonical JSON nesting exceeds the v1 maximum depth of {MAX_CANONICAL_JSON_NESTING_DEPTH} (structure_depth_exceeded)"
        ));
    }
    Error::CanonicalJson(err)
}

const DUPLICATE_KEY_MARKER: &str = "arkret-duplicate-object-key:";
const DEPTH_EXCEEDED_MARKER: &str = "arkret-structure-depth-exceeded:";

/// `DeserializeSeed` that builds a [`Value`] while rejecting duplicate object
/// keys at every depth and enforcing the v1 nesting-depth cap
/// ([`MAX_CANONICAL_JSON_NESTING_DEPTH`]). Mirrors `serde_json`'s own `Value`
/// visitor but swaps the last-wins map insert for a duplicate-detecting one.
/// `depth` is the container depth this value sits at if it turns out to be an
/// object or array (top-level container = depth 1).
struct CanonicalValueSeed {
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for CanonicalValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(CanonicalValueVisitor { depth: self.depth })
    }
}

struct CanonicalValueVisitor {
    depth: usize,
}

impl<'de> serde::de::Visitor<'de> for CanonicalValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> std::result::Result<Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> std::result::Result<Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        if self.depth > MAX_CANONICAL_JSON_NESTING_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "{DEPTH_EXCEEDED_MARKER}{MAX_CANONICAL_JSON_NESTING_DEPTH}"
            )));
        }
        let mut items = Vec::new();
        while let Some(item) = sequence.next_element_seed(CanonicalValueSeed {
            depth: self.depth + 1,
        })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        if self.depth > MAX_CANONICAL_JSON_NESTING_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "{DEPTH_EXCEEDED_MARKER}{MAX_CANONICAL_JSON_NESTING_DEPTH}"
            )));
        }
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(CanonicalValueSeed {
                depth: self.depth + 1,
            })?;
            if object.contains_key(&key) {
                let encoded_key = serde_json::to_string(&key).map_err(serde::de::Error::custom)?;
                return Err(serde::de::Error::custom(format!(
                    "{DUPLICATE_KEY_MARKER}{encoded_key}"
                )));
            }
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// Active canonical JSON digest suites for v1 typed digest values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestSuite {
    #[default]
    Sha256,
    Blake3,
}

impl DigestSuite {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

#[cfg(test)]
mod tests;

mod digest;
pub use digest::*;

/// Sign exactly one generated domain prefix (including its registered separator)
/// followed by the canonical projection supplied by the carrier.
pub fn signature_transcript<T: Serialize + ?Sized>(prefix: &[u8], value: &T) -> Result<Vec<u8>> {
    let mut bytes = prefix.to_vec();
    bytes.extend_from_slice(&canonical_json_bytes(value)?);
    Ok(bytes)
}
