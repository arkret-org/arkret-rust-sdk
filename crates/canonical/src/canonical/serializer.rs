//! Emit sequences directly. Buffer only the current object's members for
//! UTF-16 sorting, with a shared byte buffer for all values in that object.
use super::*;

impl serde::ser::Error for Error {
    fn custom<T: std::fmt::Display>(message: T) -> Self {
        Self::CanonicalJson(serde::ser::Error::custom(message))
    }
}

pub(super) struct Canonical<'a>(pub(super) &'a mut Vec<u8>);

fn begin_variant(out: &mut Vec<u8>, name: &str) -> Result<()> {
    out.push(b'{');
    write_string(name, out)?;
    out.push(b':');
    Ok(())
}

macro_rules! integers {
    ($($method:ident: $ty:ty),*) => {$(
        fn $method(self, value: $ty) -> Result<()> {
            if !(i128::from(-MAX_SAFE_INTEGER)..=i128::from(MAX_SAFE_INTEGER)).contains(&i128::from(value)) {
                return Err(Error::NumberOutOfSafeRange);
            }
            write!(self.0, "{value}").expect("writing to Vec cannot fail");
            Ok(())
        }
    )*};
}

impl<'a> serde::Serializer for Canonical<'a> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Sequence<'a>;
    type SerializeTuple = Sequence<'a>;
    type SerializeTupleStruct = Sequence<'a>;
    type SerializeTupleVariant = Sequence<'a>;
    type SerializeMap = Object<'a>;
    type SerializeStruct = Struct<'a>;
    type SerializeStructVariant = Object<'a>;

    integers!(serialize_i8:i8,serialize_i16:i16,serialize_i32:i32,serialize_i64:i64,serialize_i128:i128,
        serialize_u8:u8,serialize_u16:u16,serialize_u32:u32,serialize_u64:u64);
    fn serialize_u128(self, n: u128) -> Result<()> {
        self.serialize_u64(n.try_into().map_err(|_| Error::NumberOutOfSafeRange)?)
    }
    fn serialize_f32(self, _: f32) -> Result<()> {
        Err(Error::NonCanonicalNumber)
    }
    fn serialize_f64(self, _: f64) -> Result<()> {
        Err(Error::NonCanonicalNumber)
    }
    fn serialize_bool(self, v: bool) -> Result<()> {
        self.0.extend_from_slice(if v { b"true" } else { b"false" });
        Ok(())
    }
    fn serialize_char(self, c: char) -> Result<()> {
        self.serialize_str(c.encode_utf8(&mut [0; 4]))
    }
    fn serialize_str(self, s: &str) -> Result<()> {
        write_string(s, self.0)
    }
    fn serialize_bytes(self, bytes: &[u8]) -> Result<()> {
        bytes.serialize(self)
    }
    fn serialize_none(self) -> Result<()> {
        self.serialize_unit()
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<()> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<()> {
        self.0.extend_from_slice(b"null");
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<()> {
        self.serialize_unit()
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, name: &'static str) -> Result<()> {
        self.serialize_str(name)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<()> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        name: &'static str,
        value: &T,
    ) -> Result<()> {
        begin_variant(self.0, name)?;
        value.serialize(Canonical(self.0))?;
        self.0.push(b'}');
        Ok(())
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq> {
        self.0.push(b'[');
        Ok(Sequence {
            out: self.0,
            first: true,
        })
    }
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct> {
        self.serialize_tuple(len)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant> {
        begin_variant(self.0, name)?;
        self.serialize_tuple(len)
    }
    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap> {
        Ok(Object {
            out: self.0,
            bytes: Vec::new(),
            members: Vec::with_capacity(len.unwrap_or(0).min(1024)),
            key: None,
        })
    }
    fn serialize_struct(self, name: &'static str, len: usize) -> Result<Self::SerializeStruct> {
        // Never mistake serde_json's raw token carrier for an ordinary DTO.
        if name == NUMBER_TOKEN {
            if len != 1 {
                return Err(Error::NonCanonicalNumber);
            }
            return Ok(Struct::Number(self.0, None));
        }
        if name == "$serde_json::private::RawValue" {
            return Err(Error::Protocol(
                "raw JSON must be parsed before signing".into(),
            ));
        }
        self.serialize_map(Some(len)).map(Struct::Object)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant> {
        begin_variant(self.0, name)?;
        self.serialize_map(Some(len))
    }
}

pub(super) struct Sequence<'a> {
    out: &'a mut Vec<u8>,
    first: bool,
}

macro_rules! sequence {
    ($trait:ident, $method:ident, $suffix:expr) => {
        impl $trait for Sequence<'_> {
            type Ok = ();
            type Error = Error;
            fn $method<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
                if !self.first {
                    self.out.push(b',');
                }
                self.first = false;
                value.serialize(Canonical(self.out))
            }
            fn end(self) -> Result<()> {
                self.out.extend_from_slice($suffix);
                Ok(())
            }
        }
    };
}
sequence!(SerializeSeq, serialize_element, b"]");
sequence!(SerializeTuple, serialize_element, b"]");
sequence!(SerializeTupleStruct, serialize_field, b"]");
sequence!(SerializeTupleVariant, serialize_field, b"]}");

pub(super) struct Object<'a> {
    out: &'a mut Vec<u8>,
    bytes: Vec<u8>,
    members: Vec<(std::borrow::Cow<'static, str>, std::ops::Range<usize>)>,
    key: Option<String>,
}

impl Object<'_> {
    fn member<T: Serialize + ?Sized>(
        &mut self,
        key: std::borrow::Cow<'static, str>,
        value: &T,
    ) -> Result<()> {
        let start = self.bytes.len();
        value.serialize(Canonical(&mut self.bytes))?;
        self.members.push((key, start..self.bytes.len()));
        Ok(())
    }

    fn finish(mut self, variant: bool) -> Result<()> {
        if self.key.is_some() {
            return Err(Error::Protocol("missing map value".into()));
        }
        self.members
            .sort_unstable_by(|a, b| compare_utf16(&a.0, &b.0));
        self.out.push(b'{');
        let mut last = None;
        for (key, range) in &self.members {
            if last == Some(key) {
                return Err(Error::DuplicateObjectKey(key.to_string()));
            }
            if last.is_some() {
                self.out.push(b',');
            }
            last = Some(key);
            write_string(key, self.out)?;
            self.out.push(b':');
            self.out.extend_from_slice(&self.bytes[range.clone()]);
        }
        self.out.push(b'}');
        if variant {
            self.out.push(b'}');
        }
        Ok(())
    }
}

impl SerializeMap for Object<'_> {
    type Ok = ();
    type Error = Error;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<()> {
        if self.key.is_some() {
            return Err(Error::Protocol("missing map value".into()));
        }
        self.key = Some(match serde_json::to_value(key)? {
            Value::String(s) => s,
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => safe_integer(&n)?.to_string(),
            _ => return Err(Error::Protocol("invalid canonical JSON map key".into())),
        });
        Ok(())
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        let key = self
            .key
            .take()
            .ok_or_else(|| Error::Protocol("missing map key".into()))?;
        self.member(key.into(), value)
    }
    fn end(self) -> Result<()> {
        self.finish(false)
    }
}

macro_rules! object {
    ($trait:ident, $variant:expr) => {
        impl $trait for Object<'_> {
            type Ok = ();
            type Error = Error;
            fn serialize_field<T: Serialize + ?Sized>(
                &mut self,
                key: &'static str,
                value: &T,
            ) -> Result<()> {
                self.member(key.into(), value)
            }
            fn end(self) -> Result<()> {
                self.finish($variant)
            }
        }
    };
}
// With arbitrary_precision, even small serde_json::Numbers serialize as
// a one-field struct. Only that struct uses this path, never ordinary map keys.
const NUMBER_TOKEN: &str = "$serde_json::private::Number";

pub(super) enum Struct<'a> {
    Object(Object<'a>),
    Number(&'a mut Vec<u8>, Option<i128>),
}

impl SerializeStruct for Struct<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<()> {
        match self {
            Self::Object(object) => object.member(key.into(), value),
            Self::Number(_, slot) if key == NUMBER_TOKEN && slot.is_none() => {
                let Value::String(text) = serde_json::to_value(value)? else {
                    return Err(Error::NonCanonicalNumber);
                };
                let n = text
                    .parse::<i128>()
                    .map_err(|_| Error::NonCanonicalNumber)?;
                if n.to_string() != text {
                    return Err(Error::NonCanonicalNumber);
                }
                *slot = Some(n);
                Ok(())
            }
            Self::Number(..) => Err(Error::NonCanonicalNumber),
        }
    }

    fn end(self) -> Result<()> {
        match self {
            Self::Object(object) => object.finish(false),
            Self::Number(out, Some(n)) => serde::Serializer::serialize_i128(Canonical(out), n),
            Self::Number(_, None) => Err(Error::NonCanonicalNumber),
        }
    }
}
object!(SerializeStructVariant, true);
