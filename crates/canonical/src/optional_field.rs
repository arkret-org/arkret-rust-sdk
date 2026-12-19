//! Presence for optional non-null collection members.
//!
//! An omitted collection and an explicit empty collection have the same
//! read-only view, but different signed representations. Mutation requires
//! explicitly opting into a present value.
use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct OptionalField<T> {
    present: bool,
    value: T,
}

impl<T> OptionalField<T> {
    pub fn is_absent(&self) -> bool {
        !self.present
    }
    pub fn as_option(&self) -> Option<&T> {
        self.present.then_some(&self.value)
    }
    pub fn as_option_mut(&mut self) -> Option<&mut T> {
        self.present.then_some(&mut self.value)
    }
    pub fn into_option(self) -> Option<T> {
        self.present.then_some(self.value)
    }
    pub fn into_value(self) -> T {
        self.value
    }
    pub fn make_present(&mut self) -> &mut T {
        self.present = true;
        &mut self.value
    }
}

impl<T> From<T> for OptionalField<T> {
    fn from(value: T) -> Self {
        Self {
            present: true,
            value,
        }
    }
}

impl<T> Deref for OptionalField<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> IntoIterator for OptionalField<Vec<T>> {
    type Item = <Vec<T> as IntoIterator>::Item;
    type IntoIter = <Vec<T> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        self.value.into_iter()
    }
}

impl<'a, T> IntoIterator for &'a OptionalField<Vec<T>> {
    type Item = <&'a Vec<T> as IntoIterator>::Item;
    type IntoIter = <&'a Vec<T> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        (&self.value).into_iter()
    }
}

impl<K, V> IntoIterator for OptionalField<std::collections::BTreeMap<K, V>> {
    type Item = <std::collections::BTreeMap<K, V> as IntoIterator>::Item;
    type IntoIter = <std::collections::BTreeMap<K, V> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        self.value.into_iter()
    }
}

impl<'a, K, V> IntoIterator for &'a OptionalField<std::collections::BTreeMap<K, V>> {
    type Item = <&'a std::collections::BTreeMap<K, V> as IntoIterator>::Item;
    type IntoIter = <&'a std::collections::BTreeMap<K, V> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        (&self.value).into_iter()
    }
}

impl<T: Serialize> Serialize for OptionalField<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.as_option().serialize(s)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for OptionalField<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        T::deserialize(d).map(Self::from)
    }
}

#[cfg(feature = "openapi")]
impl<T: salvo_oapi::ToSchema> salvo_oapi::ToSchema for OptionalField<T> {
    fn to_schema(components: &mut salvo_oapi::Components) -> salvo_oapi::RefOr<salvo_oapi::Schema> {
        T::to_schema(components)
    }
}
