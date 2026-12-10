use std::ops::{BitXor, BitXorAssign};

use core_serialization::{Deserializer, SerializeError, Serializer};
use nom::{
    error::{context, ContextError, ParseError},
    IResult,
};

use crate::Hash;

/// Extended Hash
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HashXof<const SIZE: usize>(pub [u8; SIZE]);

impl<const SIZE: usize> HashXof<SIZE> {
    /// From bytes
    pub fn from_bytes(bytes: &[u8; SIZE]) -> Self {
        HashXof(*bytes)
    }

    /// Transform into bytes
    pub fn to_bytes(&self) -> &[u8; SIZE] {
        &self.0
    }

    /// Compute from raw data
    pub fn compute_from(data: &[u8]) -> HashXof<SIZE> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(data);
        let mut hash = [0u8; SIZE];
        let mut output_reader = hasher.finalize_xof();
        output_reader.fill(&mut hash);
        HashXof(hash)
    }

    /// Compute from tuple of byte arrays
    pub fn compute_from_tuple(data: &[&[u8]]) -> Self {
        let mut hasher = blake3::Hasher::new();
        for d in data {
            hasher.update(&(d.len() as u64).to_be_bytes());
            hasher.update(d);
        }
        let mut hash = [0u8; SIZE];
        let mut output_reader = hasher.finalize_xof();
        output_reader.fill(&mut hash);
        HashXof(hash)
    }

    /// Zero hash (all bytes zero)
    pub fn zero() -> Self {
        HashXof([0u8; SIZE])
    }

    /// Compute a hash from a deterministic serialization of key-value changes.
    ///
    /// Each change is encoded as:
    /// - `key_len_BE (u64) || key || tag (1 byte: 0=delete, 1=put)`
    /// - For puts: followed by `value_len_BE (u64) || value`
    ///
    /// The caller must ensure deterministic iteration order (e.g. `BTreeMap`).
    pub fn compute_from_changes<'a>(
        changes: impl IntoIterator<Item = (&'a [u8], Option<&'a [u8]>)>,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        for (key, value) in changes {
            hasher.update(&(key.len() as u64).to_be_bytes());
            hasher.update(key);
            match value {
                Some(v) => {
                    hasher.update(&[1]);
                    hasher.update(&(v.len() as u64).to_be_bytes());
                    hasher.update(v);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
        }
        let mut hash = [0u8; SIZE];
        let mut output_reader = hasher.finalize_xof();
        output_reader.fill(&mut hash);
        HashXof(hash)
    }

    /// Compute a hash from key-value changes **and** range-delete bounds.
    ///
    /// Format: `H(changes) || H(ranges)` where each range is encoded as:
    /// `begin_len_BE (u64) || begin || end_len_BE (u64) || end`.
    ///
    /// The caller must ensure deterministic iteration order for both iterators.
    pub fn compute_from_changes_and_ranges<'a>(
        changes: impl IntoIterator<Item = (&'a [u8], Option<&'a [u8]>)>,
        range_deletes: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Self {
        let changes_hash = Self::compute_from_changes(changes);
        let changes_bytes = changes_hash.to_bytes();

        let mut range_hasher = blake3::Hasher::new();
        for (begin, end) in range_deletes {
            range_hasher.update(&(begin.len() as u64).to_be_bytes());
            range_hasher.update(begin);
            range_hasher.update(&(end.len() as u64).to_be_bytes());
            range_hasher.update(end);
        }
        let mut range_hash = [0u8; SIZE];
        let mut output_reader = range_hasher.finalize_xof();
        output_reader.fill(&mut range_hash);
        let range_hash = HashXof(range_hash);

        Self::compute_from_tuple(&[changes_bytes, range_hash.to_bytes()])
    }

    /// Serialize a Hash using `bs58` encoding with checksum.
    /// Motivations for using base58 encoding:
    ///
    /// base58_check is like base64 but-
    /// * fully standardized (no = vs /)
    /// * no weird characters (eg. +) only alphanumeric
    /// * ambiguous letters combined (eg. O vs 0, or l vs 1)
    /// * contains a checksum at the end to detect typing errors
    ///    
    pub fn to_bs58_check(&self) -> String {
        bs58::encode(self.0).with_check().into_string()
    }
}

// To use this xor operator you must ensure that you have all the criteria listed here :
// https://github.com/massalabs/massa/discussions/3852#discussioncomment-6188158
impl<const SIZE: usize> BitXorAssign for HashXof<SIZE> {
    fn bitxor_assign(&mut self, rhs: Self) {
        *self = *self ^ rhs;
    }
}

// To use this xor operator you must ensure that you have all the criteria listed here :
// https://github.com/massalabs/massa/discussions/3852#discussioncomment-6188158
impl<const SIZE: usize> BitXor for HashXof<SIZE> {
    type Output = Self;

    fn bitxor(self, other: Self) -> Self {
        let xored = self
            .0
            .iter()
            .zip(other.0.iter())
            .map(|(a, b)| a ^ b)
            .collect::<Vec<u8>>()
            .try_into()
            .unwrap();
        HashXof(xored)
    }
}

impl<const SIZE: usize> std::fmt::Display for HashXof<SIZE> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", Hash::compute_from(self.to_bytes()).to_bs58_check())
    }
}

impl<const SIZE: usize> std::fmt::Debug for HashXof<SIZE> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.to_bs58_check())
    }
}

/// Serializer for `HashXof`
#[derive(Default, Clone)]
pub struct HashXofSerializer;

impl HashXofSerializer {
    /// Creates a serializer for `HashXof`
    pub const fn new() -> Self {
        Self
    }
}

impl<const SIZE: usize> Serializer<HashXof<SIZE>> for HashXofSerializer {
    fn serialize(&self, value: &HashXof<SIZE>, buffer: &mut Vec<u8>) -> Result<(), SerializeError> {
        buffer.extend(value.to_bytes());
        Ok(())
    }
}

/// Deserializer for `HashXof`
#[derive(Default, Clone)]
pub struct HashXofDeserializer;

impl HashXofDeserializer {
    /// Creates a deserializer for `HashXof`
    pub const fn new() -> Self {
        Self
    }
}

impl<const SIZE: usize> Deserializer<HashXof<SIZE>> for HashXofDeserializer {
    /// ## Example
    /// ```rust
    /// use core_hash::{HashXof, HASH_XOF_SIZE_BYTES, HashXofDeserializer};
    /// use core_serialization::{Serializer, Deserializer, DeserializeError};
    ///
    /// let hash_deserializer = HashXofDeserializer::new();
    /// let hash: HashXof<HASH_XOF_SIZE_BYTES> = HashXof::compute_from(&"hello world".as_bytes());
    /// let (rest, deserialized) = hash_deserializer.deserialize::<DeserializeError>(hash.to_bytes()).unwrap();
    /// assert_eq!(deserialized, hash);
    /// assert_eq!(rest.len(), 0);
    /// ```
    fn deserialize<'a, E: ParseError<&'a [u8]> + ContextError<&'a [u8]>>(
        &self,
        buffer: &'a [u8],
    ) -> IResult<&'a [u8], HashXof<SIZE>, E> {
        context("Failed hashxof deserialization", |input: &'a [u8]| {
            if buffer.len() < SIZE {
                return Err(nom::Err::Error(ParseError::from_error_kind(
                    input,
                    nom::error::ErrorKind::LengthValue,
                )));
            }
            Ok((
                &buffer[SIZE..],
                HashXof::from_bytes(&buffer[..SIZE].try_into().map_err(|_| {
                    nom::Err::Error(ParseError::from_error_kind(
                        input,
                        nom::error::ErrorKind::Fail,
                    ))
                })?),
            ))
        })(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_serialization::{DeserializeError, Deserializer};

    #[test]
    fn test_zero() {
        let z = HashXof::<32>::zero();
        assert_eq!(z.0, [0u8; 32]);
    }

    #[test]
    fn test_compute_from_changes_empty() {
        let changes: [(&[u8], Option<&[u8]>); 0] = [];
        let h = HashXof::<32>::compute_from_changes(changes);
        let h2 = HashXof::<32>::compute_from_changes(changes);
        assert_eq!(h, h2);
    }

    #[test]
    fn test_compute_from_changes_deterministic() {
        let changes = [
            (b"key1" as &[u8], Some(b"val1" as &[u8])),
            (b"key2" as &[u8], None),
        ];
        let h1 = HashXof::<32>::compute_from_changes(changes.iter().copied());
        let h2 = HashXof::<32>::compute_from_changes(changes.iter().copied());
        assert_eq!(h1, h2, "same input must produce same hash");
    }

    #[test]
    fn test_compute_from_changes_order_matters() {
        let a = [(b"a" as &[u8], Some(b"1" as &[u8]))];
        let b = [(b"b" as &[u8], Some(b"1" as &[u8]))];
        let ha = HashXof::<32>::compute_from_changes(a.iter().copied());
        let hb = HashXof::<32>::compute_from_changes(b.iter().copied());
        assert_ne!(ha, hb, "different keys must produce different hashes");
    }

    #[test]
    fn test_compute_from_changes_and_ranges() {
        let changes = [(b"k" as &[u8], Some(b"v" as &[u8]))];
        let ranges = [(b"begin" as &[u8], b"end" as &[u8])];
        let h = HashXof::<32>::compute_from_changes_and_ranges(
            changes.iter().copied(),
            ranges.iter().copied(),
        );
        let h2 = HashXof::<32>::compute_from_changes_and_ranges(
            changes.iter().copied(),
            ranges.iter().copied(),
        );
        assert_eq!(h, h2);
    }

    #[test]
    fn test_roundtrip_serde() {
        let original = HashXof::<32>::compute_from(b"test data");
        let ser = HashXofSerializer::new();
        let mut buf = Vec::new();
        ser.serialize(&original, &mut buf).unwrap();
        let deser = HashXofDeserializer::new();
        let (rest, decoded) = deser.deserialize::<DeserializeError>(&buf).expect("deser");
        assert!(rest.is_empty());
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_serde_512() {
        let original = HashXof::<512>::compute_from(b"hello");
        let ser = HashXofSerializer::new();
        let mut buf = Vec::new();
        ser.serialize(&original, &mut buf).unwrap();
        assert_eq!(buf.len(), 512);
        let deser = HashXofDeserializer::new();
        let (rest, decoded) = deser.deserialize::<DeserializeError>(&buf).expect("deser");
        assert!(rest.is_empty());
        assert_eq!(decoded, original);
    }
}
