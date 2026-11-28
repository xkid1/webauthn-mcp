//! Map-only deserialisation for struct-typed arguments.
//!
//! `#[derive(Deserialize)]` on a struct with named fields also accepts a positional *sequence*
//! (`[null, "alice", null]` for `{ id, name, displayName }`). Tool schemas only allow JSON
//! objects, and positional input silently binds values to whichever field happens to sit at
//! that index, so it must be rejected. [`deserialize_map_only`] runs a derived `Deserialize`
//! through a deserializer adapter that only ever asks for — and only ever accepts — a map.
//!
//! # Usage
//!
//! Declare the struct inside [`map_only_struct!`] instead of deriving `Deserialize`; the
//! fields are written once. Anywhere in this crate (including `src/apps/mcp`):
//!
//! ```ignore
//! use serde::Serialize; // only when the derive list contains `Serialize`
//!
//! use crate::types::map_only::map_only_struct;
//!
//! map_only_struct! {
//!     /// `credential` argument. Deserialises from a JSON object only (unknown keys rejected).
//!     #[derive(Debug, Clone)]
//!     #[serde(rename_all = "camelCase", deny_unknown_fields)]
//!     struct StoredCredentialArg {
//!         /// base64url credential ID.
//!         id: String,
//!         public_key: String,
//!         counter: u32,
//!         #[serde(default)]
//!         transports: Vec<String>,
//!     }
//! }
//! ```
//!
//! Rules:
//! - The `derive` list holds plain identifiers (`Debug`, `Clone`, `Serialize`, …) and must
//!   not contain `Deserialize`. When it contains `Serialize`, the container and field
//!   `#[serde(...)]` attributes are applied to the public struct as well (each derive ignores
//!   the other's attributes); without `Serialize` they go only to the private mirror, so
//!   deserialize-only types need no serde derive of their own.
//! - The container `#[serde(...)]` attribute is optional. Per field, doc comments come
//!   first, then any number of `#[serde(...)]` attributes; other attributes are not accepted.
//! - Generic structs and tuple structs are not supported.

use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};

const EXPECTING: &str = "a JSON object";

/// Deserialize `T` from a map / JSON object only; sequences and scalars are a type error.
///
/// `T` is normally a private, derived "fields" struct that a public type converts from, so
/// the public type's `Deserialize` impl cannot be bypassed. Usable with
/// `#[serde(deserialize_with = "…")]` as well. Prefer [`map_only_struct!`], which generates
/// the mirror struct and the conversion.
pub(crate) fn deserialize_map_only<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(MapOnly(deserializer))
}

/// Declare a struct whose `Deserialize` impl is map-only, without writing its fields twice.
///
/// The struct is emitted with the given `derive` list (which must not include `Deserialize`).
/// A private mirror struct with the same fields and the container / field `#[serde(...)]`
/// attributes derives `Deserialize`, and the public type's impl runs it through
/// [`deserialize_map_only`], so a derived (sequence accepting) impl is unreachable. The serde
/// attributes are copied onto the public struct only when its derive list names
/// `Serialize`. See [`crate::types::map_only`] for a usage example.
macro_rules! map_only_struct {
    // Scan the derive list for `Serialize`; the input is carried along unparsed in `$input`.
    (@scan [Serialize $($rest:ident)*] $mode:ident $input:tt) => {
        $crate::types::map_only::map_only_struct!(@emit serialize $input);
    };
    (@scan [$other:ident $($rest:ident)*] $mode:ident $input:tt) => {
        $crate::types::map_only::map_only_struct!(@scan [$($rest)*] $mode $input);
    };
    (@scan [] $mode:ident $input:tt) => {
        $crate::types::map_only::map_only_struct!(@emit $mode $input);
    };

    // `Serialize` derived: the public struct carries the serde attributes too.
    (@emit serialize {
        $(#[doc = $doc:literal])*
        #[derive($($derive:ident),* $(,)?)]
        $(#[serde($($container:tt)*)])?
        $vis:vis struct $name:ident {
            $(
                $(#[doc = $field_doc:literal])*
                $(#[serde($($field_serde:tt)*)])*
                $field_vis:vis $field:ident : $ty:ty
            ),* $(,)?
        }
    }) => {
        $(#[doc = $doc])*
        #[derive($($derive),*)]
        $(#[serde($($container)*)])?
        $vis struct $name {
            $(
                $(#[doc = $field_doc])*
                $(#[serde($($field_serde)*)])*
                $field_vis $field: $ty,
            )*
        }
        $crate::types::map_only::map_only_struct!(@deserialize $name
            [$($($container)*)?]
            { $( [$( ($($field_serde)*) )*] $field : $ty ),* });
    };

    // No `Serialize`: the serde attributes go to the private mirror only.
    (@emit deserialize_only {
        $(#[doc = $doc:literal])*
        #[derive($($derive:ident),* $(,)?)]
        $(#[serde($($container:tt)*)])?
        $vis:vis struct $name:ident {
            $(
                $(#[doc = $field_doc:literal])*
                $(#[serde($($field_serde:tt)*)])*
                $field_vis:vis $field:ident : $ty:ty
            ),* $(,)?
        }
    }) => {
        $(#[doc = $doc])*
        #[derive($($derive),*)]
        $vis struct $name {
            $(
                $(#[doc = $field_doc])*
                $field_vis $field: $ty,
            )*
        }
        $crate::types::map_only::map_only_struct!(@deserialize $name
            [$($($container)*)?]
            { $( [$( ($($field_serde)*) )*] $field : $ty ),* });
    };

    // The map-only `Deserialize` impl through the private, derived mirror struct.
    (@deserialize $name:ident [$($container:tt)*] {
        $( [$( ($($field_serde:tt)*) )*] $field:ident : $ty:ty ),*
    }) => {
        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                deserializer: D,
            ) -> ::core::result::Result<Self, D::Error> {
                #[derive(::serde::Deserialize)]
                #[serde($($container)*)]
                struct Fields {
                    $(
                        $(#[serde($($field_serde)*)])*
                        $field: $ty,
                    )*
                }
                let fields: Fields = $crate::types::map_only::deserialize_map_only(deserializer)?;
                Ok(Self {
                    $($field: fields.$field,)*
                })
            }
        }
    };

    // Entry point.
    (
        $(#[doc = $doc:literal])*
        #[derive($($derive:ident),* $(,)?)]
        $($rest:tt)*
    ) => {
        $crate::types::map_only::map_only_struct!(@scan [$($derive)*] deserialize_only {
            $(#[doc = $doc])*
            #[derive($($derive),*)]
            $($rest)*
        });
    };
}

pub(crate) use map_only_struct;

/// Deserializer adapter: every request is turned into `deserialize_map`.
struct MapOnly<D>(D);

impl<'de, D: Deserializer<'de>> Deserializer<'de> for MapOnly<D> {
    type Error = D::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.0.deserialize_map(ObjectVisitor(visitor))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_map(ObjectVisitor(visitor))
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
        ignored_any
    }
}

/// Forwards `visit_map` only; every other input kind falls through to serde's default
/// "invalid type" error, reported as "expected a JSON object".
struct ObjectVisitor<V>(V);

impl<'de, V: Visitor<'de>> Visitor<'de> for ObjectVisitor<V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(map)
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::deserialize_map_only;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Pair {
        a: u8,
        #[serde(default)]
        b: Option<u8>,
    }

    fn parse(value: serde_json::Value) -> Result<Pair, serde_json::Error> {
        deserialize_map_only(value)
    }

    #[test]
    fn accepts_objects() {
        assert_eq!(
            parse(json!({ "a": 1, "b": 2 })).unwrap(),
            Pair { a: 1, b: Some(2) }
        );
        let from_text: Pair =
            deserialize_map_only(&mut serde_json::Deserializer::from_str(r#"{"a":3}"#)).unwrap();
        assert_eq!(from_text, Pair { a: 3, b: None });
    }

    #[test]
    fn rejects_sequences_and_scalars() {
        for bad in [json!([1, 2]), json!([]), json!("x"), json!(1), json!(null)] {
            let err = parse(bad.clone()).unwrap_err().to_string();
            assert!(err.contains("expected a JSON object"), "{bad}: {err}");
        }
        let text = deserialize_map_only::<_, Pair>(&mut serde_json::Deserializer::from_str("[1]"));
        assert!(text.is_err());
    }

    #[test]
    fn keeps_field_level_rules() {
        assert!(parse(json!({ "a": 1, "extra": 0 })).is_err());
        assert!(parse(json!({ "b": 1 })).is_err());
    }

    super::map_only_struct! {
        /// Deserialize-only: no serde derive on the public struct.
        #[derive(Debug, PartialEq)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct ArgsOnly {
            /// Field docs are kept.
            first_value: u8,
            #[serde(default)]
            #[serde(rename = "other")]
            second_value: Vec<u8>,
        }
    }

    super::map_only_struct! {
        #[derive(Debug, PartialEq)]
        struct NoContainer {
            plain_field: u8,
        }
    }

    super::map_only_struct! {
        #[derive(Debug, PartialEq, Serialize)]
        #[serde(rename_all = "camelCase")]
        struct WithSerialize {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            maybe_value: Option<u8>,
        }
    }

    use serde::Serialize;

    #[test]
    fn macro_without_serialize_applies_container_and_field_attributes() {
        let ok: ArgsOnly =
            serde_json::from_value(json!({ "firstValue": 1, "other": [2] })).unwrap();
        assert_eq!(
            ok,
            ArgsOnly {
                first_value: 1,
                second_value: vec![2]
            }
        );
        let defaulted: ArgsOnly = serde_json::from_value(json!({ "firstValue": 3 })).unwrap();
        assert_eq!(defaulted.second_value, Vec::<u8>::new());
        for bad in [
            json!({ "firstValue": 1, "extra": 0 }),
            json!({ "first_value": 1 }),
            json!([1, [2]]),
            json!("x"),
        ] {
            assert!(
                serde_json::from_value::<ArgsOnly>(bad.clone()).is_err(),
                "{bad}"
            );
        }
        let err = serde_json::from_value::<ArgsOnly>(json!([1])).unwrap_err();
        assert!(err.to_string().contains("expected a JSON object"), "{err}");
    }

    #[test]
    fn macro_with_serialize_applies_attributes_to_both_directions() {
        let value: WithSerialize = serde_json::from_value(json!({ "maybeValue": 4 })).unwrap();
        assert_eq!(value.maybe_value, Some(4));
        assert_eq!(
            serde_json::to_value(&value).unwrap(),
            json!({ "maybeValue": 4 })
        );
        let empty: WithSerialize = serde_json::from_value(json!({})).unwrap();
        assert_eq!(serde_json::to_value(&empty).unwrap(), json!({}));
        assert!(serde_json::from_value::<WithSerialize>(json!([4])).is_err());
    }

    #[test]
    fn macro_container_attribute_is_optional() {
        let value: NoContainer = serde_json::from_value(json!({ "plain_field": 5 })).unwrap();
        assert_eq!(value, NoContainer { plain_field: 5 });
        assert!(serde_json::from_value::<NoContainer>(json!([5])).is_err());
    }
}
