// Copyright (c) 2026 MASSA LABS <info@massa.net>

//! Identity of a node on the peer-to-peer network

use crate::error::ModelsError;
use core_hash::Hash as CoreHash;
use core_serialization::{Deserializer, SerializeError, Serializer};
use core_signature::{PublicKey, PublicKeyDeserializer, PublicKeyV0};
use nom::error::{ContextError, ErrorKind, ParseError};
use nom::IResult;
use serde_with::{DeserializeFromStr, SerializeDisplay};
use std::str::FromStr;

/// Start of what is hashed into the id of a node key that is not an Ed25519 one
const PEER_ID_LABEL: &[u8] = b"massa_core/peer-id/v1";
/// First character of the string form of a hashed id
const KEY_HASH_PREFIX: char = 'H';
/// Size in bytes of the hash of a public key
const KEY_HASH_SIZE: usize = 32;

/// Identity of a node on the network.
///
/// The id of an Ed25519 node key (version 0) is the public key itself. The id of a key of
/// another version is the version and the hash of the public key: those keys are about 2 kB,
/// and ids are copied, used as map keys, logged, and sent by the hundred in peer lists. The
/// public key then travels once, in the handshake, and is checked against the id
/// ([`PeerId::is_of`]).
///
/// Both serialize to 33 bytes.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, SerializeDisplay, DeserializeFromStr,
)]
pub enum PeerId {
    /// An Ed25519 public key
    Ed25519(PublicKeyV0),
    /// The hash of the public key of a key pair of `version`
    KeyHash {
        /// Version of the key, 1 to 127: one byte when serialized
        version: u8,
        /// `blake3(label || public key)`
        hash: [u8; KEY_HASH_SIZE],
    },
}

impl PeerId {
    /// Peer id of a public key
    pub fn from_public_key(public_key: &PublicKey) -> Self {
        match public_key {
            PublicKey::PublicKeyV0(public_key) => Self::Ed25519(*public_key),
            // Each version is named: a new kind of `PublicKey` that is not the key of a node
            // must not get an id here without a decision.
            PublicKey::PublicKeyV1(_) => Self::key_hash(public_key),
            // A reference to a registered key (version 127) is not the key of a node. It gets
            // a hashed id like any other key, rather than a panic on a value that can come
            // from outside: no handshake can prove that id, since a node proves its id with a
            // signature and a reference signs nothing. This arm is the resolution of merging
            // the peer id and the registry reference in this branch; the decision is to be
            // taken where the two meet for good.
            PublicKey::PublicKeyV127(_) => Self::key_hash(public_key),
        }
    }

    /// The hashed id of a key that is not an Ed25519 one
    fn key_hash(public_key: &PublicKey) -> Self {
        Self::KeyHash {
            version: u8::try_from(public_key.get_version()).expect("key versions are small"),
            hash: CoreHash::compute_from(&[PEER_ID_LABEL, &public_key.to_bytes()].concat())
                .into_bytes(),
        }
    }

    /// The public key, when the id holds it
    pub fn public_key(&self) -> Option<PublicKey> {
        match self {
            Self::Ed25519(public_key) => Some(PublicKey::PublicKeyV0(*public_key)),
            Self::KeyHash { .. } => None,
        }
    }

    /// Whether this is the id of `public_key`
    pub fn is_of(&self, public_key: &PublicKey) -> bool {
        *self == Self::from_public_key(public_key)
    }

    /// The 33 bytes of the id
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(public_key) => public_key.to_bytes(),
            Self::KeyHash { version, hash } => [&[*version][..], hash].concat(),
        }
    }
}

impl std::fmt::Display for PeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519(public_key) => public_key.fmt(f),
            Self::KeyHash { .. } => write!(
                f,
                "{KEY_HASH_PREFIX}{}",
                bs58::encode(self.to_bytes()).with_check().into_string()
            ),
        }
    }
}

impl FromStr for PeerId {
    type Err = ModelsError;

    /// The `H...` form of a hashed id, or a public key of any version, which gives its id: peer
    /// lists name nodes by their public key.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let Some(data) = s.strip_prefix(KEY_HASH_PREFIX) else {
            return PublicKey::from_str(s)
                .map(|public_key| Self::from_public_key(&public_key))
                .map_err(|_| ModelsError::PeerIdParseError);
        };
        let bytes = core_hash::decode_bs58_check(data, core_hash::MAX_ID_BYTES)
            .map_err(|_| ModelsError::PeerIdParseError)?;
        match &bytes[..] {
            [version @ 1..=127, hash @ ..] => Ok(Self::KeyHash {
                version: *version,
                hash: hash.try_into().map_err(|_| ModelsError::PeerIdParseError)?,
            }),
            _ => Err(ModelsError::PeerIdParseError),
        }
    }
}

/// Serializer of [`PeerId`]
#[derive(Default, Clone)]
pub struct PeerIdSerializer;

impl PeerIdSerializer {
    /// Creates a `PeerIdSerializer`
    pub const fn new() -> Self {
        Self
    }
}

impl Serializer<PeerId> for PeerIdSerializer {
    fn serialize(&self, value: &PeerId, buffer: &mut Vec<u8>) -> Result<(), SerializeError> {
        buffer.extend_from_slice(&value.to_bytes());
        Ok(())
    }
}

/// Deserializer of [`PeerId`]
#[derive(Default, Clone)]
pub struct PeerIdDeserializer {
    public_key_deserializer: PublicKeyDeserializer,
}

impl PeerIdDeserializer {
    /// Creates a `PeerIdDeserializer`
    pub const fn new() -> Self {
        Self {
            public_key_deserializer: PublicKeyDeserializer::new(),
        }
    }
}

impl Deserializer<PeerId> for PeerIdDeserializer {
    fn deserialize<'a, E: ParseError<&'a [u8]> + ContextError<&'a [u8]>>(
        &self,
        buffer: &'a [u8],
    ) -> IResult<&'a [u8], PeerId, E> {
        let error = |kind| Err(nom::Err::Error(E::from_error_kind(buffer, kind)));
        match buffer.split_first() {
            Some((0, _)) => {
                let (rest, public_key) = self.public_key_deserializer.deserialize(buffer)?;
                Ok((rest, PeerId::from_public_key(&public_key)))
            }
            Some((version @ 1..=127, rest)) if rest.len() >= KEY_HASH_SIZE => {
                let (hash, rest) = rest.split_at(KEY_HASH_SIZE);
                let hash = hash.try_into().expect("split at the size of a hash");
                Ok((
                    rest,
                    PeerId::KeyHash {
                        version: *version,
                        hash,
                    },
                ))
            }
            Some((1..=127, _)) | None => error(ErrorKind::Eof),
            Some(_) => error(ErrorKind::Verify),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_serialization::DeserializeError;
    use core_signature::KeyPair;

    /// The text of an id, in its `H...` form or as a public key, is refused before it is decoded
    /// when it is longer than any id or key: decoding these would take more than half an hour.
    #[test]
    fn a_text_longer_than_any_id_or_key_is_refused_at_once() {
        let long = "2".repeat(4 << 20);
        let started = std::time::Instant::now();
        assert!(PeerId::from_str(&format!("{KEY_HASH_PREFIX}{long}")).is_err());
        assert!(PeerId::from_str(&format!("P{long}")).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    fn read(bytes: &[u8]) -> Option<(usize, PeerId)> {
        PeerIdDeserializer::new()
            .deserialize::<DeserializeError>(bytes)
            .ok()
            .map(|(rest, id)| (rest.len(), id))
    }

    #[test]
    fn ids_of_both_key_versions_roundtrip() {
        for version in [0, 1] {
            let public_key = KeyPair::generate(version).unwrap().get_public_key();
            let id = PeerId::from_public_key(&public_key);
            assert!(id.is_of(&public_key));
            assert!(!id.is_of(&KeyPair::generate(version).unwrap().get_public_key()));
            assert_eq!(id.public_key().is_some(), version == 0);

            let mut bytes = Vec::new();
            PeerIdSerializer::new().serialize(&id, &mut bytes).unwrap();
            assert_eq!(bytes.len(), 33);
            assert_eq!(u64::from(bytes[0]), version);
            bytes.extend_from_slice(b"next");
            assert_eq!(read(&bytes), Some((4, id)));

            assert_eq!(PeerId::from_str(&id.to_string()).unwrap(), id);
            let json = serde_json::to_string(&id).unwrap();
            assert_eq!(json, format!("\"{id}\""));
            assert_eq!(serde_json::from_str::<PeerId>(&json).unwrap(), id);
        }
    }

    /// Nothing changes for the nodes that have an Ed25519 key: same bytes, same string.
    #[test]
    fn the_id_of_an_ed25519_key_is_the_key() {
        let public_key = KeyPair::generate(0).unwrap().get_public_key();
        let id = PeerId::from_public_key(&public_key);
        assert_eq!(id.to_bytes(), public_key.to_bytes());
        assert_eq!(id.to_string(), public_key.to_string());
    }

    /// Peer lists name nodes by their public key: a key of any version gives its id.
    #[test]
    fn a_public_key_gives_its_id() {
        for version in [0, 1] {
            let key = KeyPair::generate(version).unwrap().get_public_key();
            assert_eq!(
                PeerId::from_str(&key.to_string()).unwrap(),
                PeerId::from_public_key(&key)
            );
        }
    }

    #[test]
    fn malformed_ids_are_refused() {
        let key = KeyPair::generate(1).unwrap().get_public_key();
        let id = PeerId::from_public_key(&key);
        let bytes = id.to_bytes();
        assert_eq!(read(&[]), None);
        assert_eq!(read(&bytes[..32]), None);
        // not a version in one byte
        assert_eq!(read(&[&[0x81, 0x00][..], &bytes[1..]].concat()), None);

        let text = id.to_string();
        let hashed = |bytes: &[u8]| format!("H{}", bs58::encode(bytes).with_check().into_string());
        assert_eq!(hashed(&bytes), text);
        for wrong in [
            String::new(),
            "H".to_string(),
            text[1..].to_string(),
            text[..text.len() - 1].to_string(),
            hashed(&bytes[..32]),
            hashed(&[&bytes[..], &[0]].concat()),
            hashed(&[&[0][..], &bytes[1..]].concat()),
        ] {
            assert!(PeerId::from_str(&wrong).is_err(), "{wrong}");
        }
    }
}
