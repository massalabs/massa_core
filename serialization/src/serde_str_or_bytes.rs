//! `serde::Deserialize` helpers for the types that are a string in human readable formats
//! (JSON: a base58check string) and raw bytes in binary formats.

use serde::de::{Deserializer, Error, Unexpected, Visitor};
use std::fmt::{self, Display};

/// Deserializes a `T` from a string, with `from_str`. Bytes are accepted if they are UTF-8.
pub fn deserialize_from_str<'de, D, T, ES>(
    d: D,
    expecting: &'static str,
    from_str: fn(&str) -> Result<T, ES>,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    ES: Display,
{
    d.deserialize_str(StrVisitor {
        expecting,
        from_str,
    })
}

/// Deserializes a `T` from a string with `from_str` if the format is human readable, else from
/// raw bytes with `from_bytes`.
pub fn deserialize_str_or_bytes<'de, D, T, ES, EB>(
    d: D,
    expecting_str: &'static str,
    from_str: fn(&str) -> Result<T, ES>,
    expecting_bytes: &'static str,
    from_bytes: fn(&[u8]) -> Result<T, EB>,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    ES: Display,
    EB: Display,
{
    if d.is_human_readable() {
        deserialize_from_str(d, expecting_str, from_str)
    } else {
        d.deserialize_bytes(BytesVisitor {
            expecting: expecting_bytes,
            from_bytes,
        })
    }
}

struct StrVisitor<T, ES> {
    expecting: &'static str,
    from_str: fn(&str) -> Result<T, ES>,
}

impl<T, ES: Display> Visitor<'_> for StrVisitor<T, ES> {
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(self.expecting)
    }

    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<T, E> {
        if let Ok(v_str) = std::str::from_utf8(v) {
            (self.from_str)(v_str).map_err(E::custom)
        } else {
            Err(E::invalid_value(Unexpected::Bytes(v), &self))
        }
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<T, E> {
        (self.from_str)(v).map_err(E::custom)
    }
}

struct BytesVisitor<T, EB> {
    expecting: &'static str,
    from_bytes: fn(&[u8]) -> Result<T, EB>,
}

impl<T, EB: Display> Visitor<'_> for BytesVisitor<T, EB> {
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(self.expecting)
    }

    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<T, E> {
        (self.from_bytes)(v).map_err(E::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::{BytesDeserializer, Error as ValueError, StrDeserializer};
    use serde::forward_to_deserialize_any;

    /// A binary (not human readable) format that holds raw bytes
    struct Binary<'a>(&'a [u8]);

    impl<'de> Deserializer<'de> for Binary<'_> {
        type Error = ValueError;
        fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ValueError> {
            visitor.visit_bytes(self.0)
        }
        fn is_human_readable(&self) -> bool {
            false
        }
        forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
            option unit unit_struct newtype_struct seq tuple tuple_struct map struct enum
            identifier ignored_any
        }
    }

    fn from_str(s: &str) -> Result<u8, std::num::ParseIntError> {
        s.parse()
    }

    fn from_bytes(v: &[u8]) -> Result<u8, &'static str> {
        match v {
            [b] => Ok(*b),
            _ => Err("one byte expected"),
        }
    }

    fn read<'de, D: Deserializer<'de, Error = ValueError>>(d: D) -> Result<u8, ValueError> {
        deserialize_str_or_bytes(d, "a number", from_str, "one byte", from_bytes)
    }

    #[test]
    fn human_readable_reads_the_string() {
        assert_eq!(read(StrDeserializer::<ValueError>::new("42")).unwrap(), 42);
        assert!(read(StrDeserializer::<ValueError>::new("x")).is_err());
    }

    #[test]
    fn human_readable_accepts_utf8_bytes_only() {
        assert_eq!(
            read(BytesDeserializer::<ValueError>::new(b"42")).unwrap(),
            42
        );
        let err = read(BytesDeserializer::<ValueError>::new(&[0xff])).unwrap_err();
        assert!(err.to_string().contains("a number"), "{err}");
    }

    #[test]
    fn binary_reads_the_bytes() {
        assert_eq!(read(Binary(&[42])).unwrap(), 42);
        let err = read(Binary(&[1, 2])).unwrap_err();
        assert_eq!(err.to_string(), "one byte expected");
    }
}
