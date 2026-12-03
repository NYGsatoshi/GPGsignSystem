use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::DomainError;

/// Validate a borrowed string before making any domain-owned copy. The outer
/// boundary also sanitizes errors emitted by a format's own deserializer.
pub(crate) fn validated_string<'de, D, T>(
    deserializer: D,
    parse: fn(&str) -> Result<T, DomainError>,
    error: DomainError,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringVisitor<T> {
        parse: fn(&str) -> Result<T, DomainError>,
        marker: PhantomData<T>,
    }

    impl<T> Visitor<'_> for StringVisitor<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a valid bounded contract string")
        }

        fn visit_str<E>(self, value: &str) -> Result<T, E>
        where
            E: de::Error,
        {
            (self.parse)(value).map_err(E::custom)
        }
    }

    deserializer
        .deserialize_str(StringVisitor {
            parse,
            marker: PhantomData,
        })
        .map_err(|_| de::Error::custom(error))
}

pub(crate) fn lower_hex(value: &str, width: usize) -> bool {
    value.len() == width
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Serde's derived struct deserializer also accepts a positional sequence in
/// some formats. Contract objects require an actual map, never a JSON array.
pub(crate) fn validated_object<'de, D, T>(
    deserializer: D,
    error: DomainError,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a strict contract object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer
        .deserialize_map(ObjectVisitor(PhantomData))
        .map_err(|_| de::Error::custom(error))
}
