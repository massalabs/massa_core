// Copyright (c) 2022 MASSA LABS <info@massa.net>

use crate::error::CoreSignatureError;

use aws_lc_rs::digest::{Context as DigestContext, SHA512};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm,
    PqdsaVerificationAlgorithm, PqdsaVerifier, UnparsedPublicKey, ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING,
};
use ed25519_dalek::{Signer, Verifier};

use core_hash::{Hash, HASH_SIZE_BYTES};
use core_serialization::{
    DeserializeError, Deserializer, Serializer, U64VarIntDeserializer, U64VarIntSerializer,
};
use nom::{
    error::{ContextError, ParseError},
    IResult,
};
use rand::{rngs::OsRng, RngCore};
use serde::{
    de::{MapAccess, SeqAccess, Visitor},
    ser::SerializeStruct,
    Deserialize,
};
use std::str::FromStr;
use std::{borrow::Cow, cmp::Ordering, hash::Hasher, ops::Bound::Included, sync::Arc};
use transition::Versioned;
use zeroize::Zeroize;

/// Size in bytes of the seed an ML-DSA key pair is derived from (FIPS 204 `xi`), whatever
/// the parameter set
const MLDSA_SEED_SIZE_BYTES: usize = 32;

/// An ML-DSA parameter set (FIPS 204): its algorithms in aws-lc-rs and the sizes of its
/// public keys and signatures. The secret of every parameter set is the 32-byte seed.
struct MlDsaParams {
    /// Name of the parameter set, for the messages
    name: &'static str,
    signing: &'static PqdsaSigningAlgorithm,
    verification: &'static PqdsaVerificationAlgorithm,
    /// Size in bytes of a public key
    public_key_size: usize,
    /// Size in bytes of a signature
    signature_size: usize,
}

/// ML-DSA-65 (FIPS 204, NIST security category 3): the ML-DSA component of the keys of
/// version 1
const MLDSA_65: MlDsaParams = MlDsaParams {
    name: "ML-DSA-65",
    signing: &ML_DSA_65_SIGNING,
    verification: &ML_DSA_65,
    public_key_size: 1952,
    signature_size: 3309,
};

/// ML-DSA key pair: the key pair expanded from a seed with a parameter set. The ML-DSA component
/// of a version 1 key pair. The seed is not kept: the caller wipes its own.
#[derive(Clone)]
struct MlDsaKeyPair {
    key: PqdsaKeyPair,
}

impl MlDsaKeyPair {
    fn from_seed(
        params: &MlDsaParams,
        seed: &[u8; MLDSA_SEED_SIZE_BYTES],
    ) -> Result<Self, CoreSignatureError> {
        let key = PqdsaKeyPair::from_seed(params.signing, seed).map_err(|err| {
            CoreSignatureError::ParsingError(format!("invalid {} seed: {}", params.name, err))
        })?;
        Ok(Self { key })
    }
}

// ---- Version 1: composite ML-DSA-65 + ECDSA P-384 ----
//
// RFC 10073, "Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in
// X.509 Public Key Infrastructure" (Standards Track, November 2026; it was
// draft-ietf-lamps-pq-composite-sigs), instantiation `id-MLDSA65-ECDSA-P384-SHA512` (OID
// 1.3.6.1.5.5.7.6.46, Section 6):
//
// * message representative (Sections 2.2 and 3.2), with M the 32-byte hash version 0 signs
//   and the application context `ctx` empty:
//   `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`, 32 + 33 + 1 + 0 + 64 = 130 bytes,
//   Prefix = "CompositeAlgorithmSignatures2025", Label = "COMPSIG-MLDSA65-ECDSA-P384-SHA512";
// * the ML-DSA-65 component signs M' with the Label as its ML-DSA context (pure ML-DSA,
//   FIPS 204, `ctx = Label`), the P-384 component signs M' (ECDSA with SHA-384, FIPS 186-5); a
//   signature is valid only if both components verify (Sections 3.2 and 3.3);
// * public key = `mldsaPK || ecPoint` (1952 + 97 bytes; the point is uncompressed, 0x04 || x || y),
//   signature = `mldsaSig || r || s` (3309 + 96 bytes), plain concatenation. On the wire, as
//   every version: `version varint (1) || those bytes`.
//
// Why P-384: NIST deprecated the elliptic curves under 384 bits, Ed25519 among them, on
// 2026-12-30. The classical component is what is left if ML-DSA fails, so it is not one of
// those. Version 1 was ML-DSA-65 + Ed25519 before that, on test networks only.
//
// What differs from RFC 10073. The bytes that are signed do not, so a signature converts to the
// RFC's form and back without the key (`test_v1_rfc10073_test_vectors` does it):
//
// 1. `r || s` have a fixed size, 48 bytes each, where the RFC encodes them in DER, in 104 bytes
//    at most: a signature has one size, and one encoding.
// 2. ONLY THE LOW FORM OF `s` IS ACCEPTED (`s <= n / 2`, n the order of the curve). For any
//    ECDSA signature (r, s), (r, n - s) verifies too, and anyone can compute it: without this
//    rule whoever relays a signature could change it. Signing gives the low form. A signature
//    of another implementation has it one time in two; else `s` is to be replaced by `n - s`.
// 3. The private key: the wire secret stays `version (1) || 32 bytes` like version 0, instead of
//    `mldsaSeed || ECPrivateKey` (Section 4.2). Both component secrets are derived from those 32
//    bytes S (Section 3.1.1 allows a key generation that expands one seed):
//    `mldsaSeed = SHA-512("massa/key-v1/ML-DSA-65 seed" || S)[0..32]` and the P-384 scalar
//    `d = SHA-512("massa/key-v1/P-384 secret" || S)[0..48]`, big-endian. The order n is so close
//    to 2^384 that `d` is out of [1, n - 1] with a probability of about 2^-194, in which case
//    the secret is refused; the bias is as small. The labels name the key version. The same 32
//    bytes used as a key of version 0, or directly as an ML-DSA-65 seed, thus give keys that
//    are not the component keys: no component key is reused (Section 3.1, 9.3).
//
// The ML-DSA component, taken out of a composite signature, is not a valid ML-DSA-65 signature
// with the empty context.
//
// What a version 1 signature guarantees, and what it does not:
//
// * Nobody can sign a message the key did not sign as long as ONE of the two components
//   holds (EUF-CMA): forging needs a forgery of ML-DSA-65 and one of ECDSA P-384.
// * DO NOT RELY ON STRONG UNFORGEABILITY (SUF-CMA): a signature is not the only one of its
//   message. Whoever breaks one component, P-384 with a quantum computer for instance, can
//   replace that half of an existing signature and get a second valid signature of the same
//   message, without being able to sign anything new. Two signatures of one message by its key
//   also combine, the first half of one with the second half of the other. And signing is
//   randomized: the owner of the key gets another signature each time.
//   So nothing may take a signature, or a hash that covers it, for the identity of what was
//   signed: replay protection, deduplication, "already used" marks and evidence of a double
//   signature must be keyed on the signed content, never on the signature bytes. This holds
//   for every key version: write code that would stay right if a version 0 signature were
//   not unique either.
// * A SIGNATURE DOES NOT SAY WHICH KEY MADE IT: from a signature and its message anyone can compute
//   another P-384 point under which its ECDSA half verifies, and so, with the same ML-DSA half,
//   another version 1 public key that accepts it. What is signed must name the key or its
//   address, as the signed objects of this workspace do: their id covers the key.

/// Version 1: the fixed prefix of the message representative M' (RFC 10073, Section 2.2)
const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// Version 1: the label of `id-MLDSA65-ECDSA-P384-SHA512` (RFC 10073, Section 6)
const COMPOSITE_LABEL: &[u8; 33] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";
/// Version 1: the ML-DSA component, ML-DSA-65
const COMPOSITE_MLDSA: &MlDsaParams = &MLDSA_65;
/// Size in bytes of a scalar and of a coordinate of P-384
const P384_SCALAR_SIZE: usize = 48;
/// Size in bytes of a P-384 public key, the uncompressed point `0x04 || x || y`
const P384_PUBLIC_KEY_SIZE: usize = 1 + 2 * P384_SCALAR_SIZE;
/// Size in bytes of a P-384 signature, `r || s`
const P384_SIGNATURE_SIZE: usize = 2 * P384_SCALAR_SIZE;
/// Version 1: size of a composite public key, `mldsaPK || ecPoint`
const COMPOSITE_PUBLIC_KEY_SIZE: usize = COMPOSITE_MLDSA.public_key_size + P384_PUBLIC_KEY_SIZE;
/// Version 1: size of a composite signature, `mldsaSig || r || s`
const COMPOSITE_SIGNATURE_SIZE: usize = COMPOSITE_MLDSA.signature_size + P384_SIGNATURE_SIZE;
/// Version 1: size of SHA-512, the pre-hash PH of `id-MLDSA65-ECDSA-P384-SHA512`
const COMPOSITE_PREHASH_SIZE: usize = 64;

/// Longest payload of the text of a key pair, over the versions: its version, then a seed
const MAX_SECRET_KEY_BYTES: usize = 64;
/// Longest payload of the text of a public key, over the versions: its version, then the key of
/// version 1 (ML-DSA-65 + ECDSA P-384)
pub const MAX_PUBLIC_KEY_BYTES: usize = 1 + COMPOSITE_PUBLIC_KEY_SIZE;
/// Longest payload of the text of a signature, over the versions: its version, then the signature
/// of version 1
pub const MAX_SIGNATURE_BYTES: usize = 1 + COMPOSITE_SIGNATURE_SIZE;

/// Sizes in bytes of the serialized key pair, public key and signature of a key version, the
/// version itself included. For code that has to know a size before it has the bytes: with this
/// table a change of scheme has no size to correct elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SerializedSizes {
    /// Size of `KeyPair::to_bytes`
    pub key_pair: usize,
    /// Size of `PublicKey::to_bytes`
    pub public_key: usize,
    /// Size of `Signature::to_bytes`
    pub signature: usize,
}

/// The serialized sizes of the key pairs of `version`, `None` for a version without key pairs
pub const fn serialized_sizes(version: u64) -> Option<SerializedSizes> {
    match version {
        0 => Some(SerializedSizes {
            key_pair: 1 + ed25519_dalek::SECRET_KEY_LENGTH,
            public_key: 1 + ed25519_dalek::PUBLIC_KEY_LENGTH,
            signature: 1 + ed25519_dalek::SIGNATURE_LENGTH,
        }),
        1 => Some(SerializedSizes {
            key_pair: 1 + MLDSA_SEED_SIZE_BYTES,
            public_key: 1 + COMPOSITE_PUBLIC_KEY_SIZE,
            signature: 1 + COMPOSITE_SIGNATURE_SIZE,
        }),
        _ => None,
    }
}

/// Version 1: label of the derivation of the ML-DSA-65 seed from the 32-byte secret
const COMPOSITE_MLDSA_SEED_LABEL: &[u8; 27] = b"massa/key-v1/ML-DSA-65 seed";
/// Version 1: label of the derivation of the P-384 secret scalar from the 32-byte secret
const COMPOSITE_P384_SECRET_LABEL: &[u8; 25] = b"massa/key-v1/P-384 secret";

/// The order n of P-384 (SP 800-186), big-endian
const P384_ORDER: [u8; P384_SCALAR_SIZE] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];
/// The largest `s` of a signature in the low form, (n - 1) / 2, big-endian
const P384_HALF_ORDER: [u8; P384_SCALAR_SIZE] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe3, 0xb1, 0xa6, 0xc0, 0xfa, 0x1b, 0x96, 0xef,
    0xac, 0x0d, 0x06, 0xd9, 0x24, 0x58, 0x53, 0xbd, 0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x94, 0xb9,
];

/// DER around the scalar of a P-384 `ECPrivateKey` (RFC 5915) with the curve named and without
/// the public key, as RFC 10073 (Section 4) encodes it
const P384_PRIVATE_KEY_DER: (&[u8; 7], &[u8; 9]) = (
    &[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30],
    &[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22],
);

/// The P-384 key pair of a secret scalar, big-endian; refused if it is not in [1, n - 1]
fn p384_key_pair(scalar: &[u8; P384_SCALAR_SIZE]) -> Result<EcdsaKeyPair, CoreSignatureError> {
    let (head, tail) = P384_PRIVATE_KEY_DER;
    let mut der = [0u8; 7 + P384_SCALAR_SIZE + 9];
    der[..7].copy_from_slice(head);
    der[7..7 + P384_SCALAR_SIZE].copy_from_slice(scalar);
    der[7 + P384_SCALAR_SIZE..].copy_from_slice(tail);
    let key_pair = EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_FIXED_SIGNING, &der);
    der.zeroize();
    key_pair.map_err(|_| CoreSignatureError::ParsingError("invalid P-384 secret".to_string()))
}

/// Puts the `s` of a P-384 signature `r || s` in the low form: `s` or `n - s`, whichever is at
/// most n / 2. Both verify.
fn p384_to_low_s(signature: &mut [u8]) {
    let s = &mut signature[P384_SCALAR_SIZE..P384_SIGNATURE_SIZE];
    if *s <= P384_HALF_ORDER[..] {
        return;
    }
    let mut borrow = 0i16;
    for (digit, order) in s.iter_mut().zip(P384_ORDER).rev() {
        let difference = i16::from(order) - i16::from(*digit) - borrow;
        borrow = i16::from(difference < 0);
        *digit = difference.rem_euclid(256) as u8;
    }
}

/// Version 1: the message representative of RFC 10073 (Sections 2.2 and 3.2),
/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(message)`. The keys sign with the empty
/// `ctx`: `composite_message_representative(hash bytes, &[])`, 130 bytes.
fn composite_message_representative(message: &[u8], ctx: &[u8]) -> Vec<u8> {
    let ctx_len = u8::try_from(ctx.len()).expect("a composite context is at most 255 bytes");
    let mut prehash = DigestContext::new(&SHA512);
    prehash.update(message);
    let prehash = prehash.finish();
    let mut representative = Vec::with_capacity(
        COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 1 + ctx.len() + COMPOSITE_PREHASH_SIZE,
    );
    representative.extend_from_slice(COMPOSITE_PREFIX);
    representative.extend_from_slice(COMPOSITE_LABEL);
    representative.push(ctx_len);
    representative.extend_from_slice(ctx);
    representative.extend_from_slice(prehash.as_ref());
    representative
}

/// Version 1: a component secret derived from the 32-byte secret, `SHA-512(label || secret)`
/// truncated to the `N` bytes of `derived`, 64 at most. It is written into the caller's array, which
/// the caller wipes: returned by value, it would leave a copy in this function's stack frame.
fn composite_derive_secret<const N: usize>(
    label: &[u8],
    secret: &[u8; MLDSA_SEED_SIZE_BYTES],
    derived: &mut [u8; N],
) {
    let mut context = DigestContext::new(&SHA512);
    context.update(label);
    context.update(secret);
    let mut digest = context.finish();
    derived.copy_from_slice(&digest.as_ref()[..N]);
    // The digest holds the derived secret and aws-lc-rs has no way to wipe one: it is overwritten
    // with the digest of nothing, which `black_box` keeps the compiler from leaving out.
    digest = DigestContext::new(&SHA512).finish();
    std::hint::black_box(&mut digest);
}

/// Version 1 key pair: the 32-byte secret, which is its serialized form, and the two component
/// key pairs derived from it.
#[derive(Clone)]
struct CompositeKeyPair {
    secret: [u8; MLDSA_SEED_SIZE_BYTES],
    /// ML-DSA-65 key pair, expanded from its derived seed
    mldsa: MlDsaKeyPair,
    /// P-384 key pair of the derived scalar (AWS-LC wipes the memory it frees)
    p384: EcdsaKeyPair,
}

impl CompositeKeyPair {
    /// The key pair of the 32-byte `secret`: component secrets derived from it. The secrets are
    /// passed by reference all the way, so that the only copies are the one this key pair keeps
    /// and the ones the callers wipe.
    fn from_secret(secret: &[u8; MLDSA_SEED_SIZE_BYTES]) -> Result<Self, CoreSignatureError> {
        let mut mldsa_seed = [0u8; MLDSA_SEED_SIZE_BYTES];
        let mut p384_scalar = [0u8; P384_SCALAR_SIZE];
        composite_derive_secret(COMPOSITE_MLDSA_SEED_LABEL, secret, &mut mldsa_seed);
        composite_derive_secret(COMPOSITE_P384_SECRET_LABEL, secret, &mut p384_scalar);
        let key_pair = Self::from_components(secret, &mldsa_seed, &p384_scalar);
        mldsa_seed.zeroize();
        p384_scalar.zeroize();
        key_pair
    }

    /// The key pair of the given component secrets, the ML-DSA seed and the P-384 scalar;
    /// `secret` is only what `to_bytes` writes.
    fn from_components(
        secret: &[u8; MLDSA_SEED_SIZE_BYTES],
        mldsa_seed: &[u8; MLDSA_SEED_SIZE_BYTES],
        p384_scalar: &[u8; P384_SCALAR_SIZE],
    ) -> Result<Self, CoreSignatureError> {
        Ok(Self {
            secret: *secret,
            mldsa: MlDsaKeyPair::from_seed(COMPOSITE_MLDSA, mldsa_seed)?,
            p384: p384_key_pair(p384_scalar)?,
        })
    }

    /// The composite public key, `mldsaPK || ecPoint`
    fn public_key(&self) -> CompositePublicKey {
        let mldsa = self.mldsa.key.public_key().as_ref();
        let p384 = self.p384.public_key().as_ref();
        assert_eq!(
            (mldsa.len(), p384.len()),
            (COMPOSITE_MLDSA.public_key_size, P384_PUBLIC_KEY_SIZE),
            "an ML-DSA-65 public key is 1952 bytes long, an uncompressed P-384 point 97"
        );
        CompositePublicKey(Arc::from([mldsa, p384].concat()))
    }

    /// The composite signature of the message representative `representative`,
    /// `mldsaSig || r || s` (RFC 10073, Section 3.2, step 4): the ML-DSA component signs with
    /// the Label as its context, the P-384 component has none and is in the low form.
    fn sign_representative(
        &self,
        representative: &[u8],
    ) -> Result<CompositeSignatureBytes, CoreSignatureError> {
        let mldsa_size = COMPOSITE_MLDSA.signature_size;
        let mut signature = vec![0u8; COMPOSITE_SIGNATURE_SIZE];
        let len = self
            .mldsa
            .key
            .sign_with_context(
                representative,
                COMPOSITE_LABEL,
                &mut signature[..mldsa_size],
            )
            .map_err(|_| {
                CoreSignatureError::SignatureError(
                    "ML-DSA-65+P-384 signing failed: ML-DSA-65 component".to_string(),
                )
            })?;
        if len != mldsa_size {
            return Err(CoreSignatureError::SignatureError(format!(
                "ML-DSA-65+P-384: ML-DSA-65 component signature of unexpected size: {}",
                len
            )));
        }
        // the nonce comes from the key, the message and fresh randomness, inside AWS-LC
        let p384 = self
            .p384
            .sign(&SystemRandom::new(), representative)
            .map_err(|_| {
                CoreSignatureError::SignatureError(
                    "ML-DSA-65+P-384 signing failed: P-384 component".to_string(),
                )
            })?;
        signature[mldsa_size..].copy_from_slice(p384.as_ref());
        p384_to_low_s(&mut signature[mldsa_size..]);
        Ok(CompositeSignatureBytes(Arc::from(signature)))
    }
}

impl Drop for CompositeKeyPair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Version 1 public key: the composite public key bytes, `mldsaPK || ecPoint`
#[derive(Clone, PartialEq, Eq)]
struct CompositePublicKey(Arc<[u8]>);

impl CompositePublicKey {
    /// Reads a composite public key from its first `COMPOSITE_PUBLIC_KEY_SIZE` bytes; the P-384
    /// component must be a point of the curve in its uncompressed encoding, the only one
    fn from_bytes(data: &[u8]) -> Result<Self, CoreSignatureError> {
        if data.len() < COMPOSITE_PUBLIC_KEY_SIZE {
            return Err(CoreSignatureError::ParsingError(
                "public key byte array is of invalid size".to_string(),
            ));
        }
        let key = Self(Arc::from(&data[..COMPOSITE_PUBLIC_KEY_SIZE]));
        let point = key.p384_component();
        if point[0] != 0x04 || ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point).is_err() {
            return Err(CoreSignatureError::ParsingError(
                "invalid P-384 component of an ML-DSA-65+P-384 public key".to_string(),
            ));
        }
        Ok(key)
    }

    /// The P-384 component, `ecPoint`
    fn p384_component(&self) -> &[u8] {
        &self.0[COMPOSITE_MLDSA.public_key_size..]
    }

    /// Checks the composite signature `signature` of the message representative
    /// `representative`: valid only if both components verify (RFC 10073, Section 3.3; the
    /// Label is the ML-DSA context).
    fn verify_representative(
        &self,
        representative: &[u8],
        signature: &CompositeSignatureBytes,
    ) -> Result<(), CoreSignatureError> {
        self.verify_mldsa_component(representative, signature)?;
        self.verify_p384_component(representative, signature)
    }

    /// Checks the P-384 component: ECDSA with SHA-384 over the message representative, in the
    /// low form only (see the notes on version 1).
    fn verify_p384_component(
        &self,
        representative: &[u8],
        signature: &CompositeSignatureBytes,
    ) -> Result<(), CoreSignatureError> {
        let p384 = signature.p384_component();
        if p384[P384_SCALAR_SIZE..] > P384_HALF_ORDER[..] {
            return Err(CoreSignatureError::SignatureError(
                "Signature verification failed: the P-384 component of an ML-DSA-65+P-384 \
                 signature is not in its low form"
                    .to_string(),
            ));
        }
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, self.p384_component())
            .verify(representative, p384)
            .map_err(|_| {
                CoreSignatureError::SignatureError(
                    "Signature verification failed: invalid P-384 component of an \
                     ML-DSA-65+P-384 signature"
                        .to_string(),
                )
            })
    }

    /// Checks the ML-DSA-65 component of the composite signature `signature` of the message
    /// representative `representative`, with the Label as ML-DSA context (RFC 10073, Section
    /// 3.3). Half of the check.
    fn verify_mldsa_component(
        &self,
        representative: &[u8],
        signature: &CompositeSignatureBytes,
    ) -> Result<(), CoreSignatureError> {
        let invalid = || {
            CoreSignatureError::SignatureError(
                "Signature verification failed: invalid ML-DSA-65 component of an \
                 ML-DSA-65+P-384 signature"
                    .to_string(),
            )
        };
        // The key is parsed at each check, as it was before the context: a key of the wrong
        // size or encoding fails here like a wrong signature.
        let mldsa_key = ParsedPublicKey::new(
            COMPOSITE_MLDSA.verification,
            &self.0[..COMPOSITE_MLDSA.public_key_size],
        )
        .map_err(|_| invalid())?;
        PqdsaVerifier::new(&mldsa_key)
            .map_err(|_| invalid())?
            .verify_with_context(representative, COMPOSITE_LABEL, signature.mldsa_component())
            .map_err(|_| invalid())
    }
}

/// Bytes of a version 1 signature, `mldsaSig || r || s`. Shared and on the heap, so that
/// a `Signature` of any version stays small and cheap to clone.
#[derive(Clone, PartialEq, Eq)]
struct CompositeSignatureBytes(Arc<[u8]>);

impl CompositeSignatureBytes {
    /// The ML-DSA-65 component, `mldsaSig`
    fn mldsa_component(&self) -> &[u8] {
        &self.0[..COMPOSITE_MLDSA.signature_size]
    }

    /// The P-384 component, `r || s`
    fn p384_component(&self) -> &[u8] {
        &self.0[COMPOSITE_MLDSA.signature_size..]
    }
}

impl std::fmt::Debug for CompositeSignatureBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        // the bytes are not printed: they would take several kilobytes per signature
        write!(f, "CompositeSignatureBytes({} bytes)", self.0.len())
    }
}

#[allow(missing_docs)]
/// versioned KeyPair used for signature and decryption
///
/// * version 0: Ed25519
/// * version 1: ML-DSA-65 + ECDSA P-384, composite (RFC 10073), hybrid post-quantum
#[transition::versioned(versions("0", "1"))]
#[derive(Clone)]
pub struct KeyPair {
    #[transition::field(versions("0"))]
    ed25519: ed25519_dalek::SigningKey,
    #[transition::field(versions("1"))]
    composite: CompositeKeyPair,
}

impl std::fmt::Display for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            KeyPair::KeyPairV0(keypair) => keypair.fmt(f),
            KeyPair::KeyPairV1(keypair) => keypair.fmt(f),
        }
    }
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

const SECRET_PREFIX: char = 'S';

impl FromStr for KeyPair {
    type Err = CoreSignatureError;

    /// # Example
    /// ```
    /// # use core_signature::KeyPair;
    /// # use std::str::FromStr;
    ///
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let string = keypair.to_string();
    /// let keypair2 = KeyPair::from_str(&string).unwrap();
    /// assert_eq!(keypair.to_string(), keypair2.to_string());
    /// ```
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();
        match chars.next() {
            Some(prefix) if prefix == SECRET_PREFIX => {
                let data = chars.collect::<String>();
                let decoded_bs58_check = crate::base58::decode_check(&data, MAX_SECRET_KEY_BYTES)
                    // the text is not repeated: it may be a secret key but for one character
                    .map_err(|_| {
                        CoreSignatureError::ParsingError("bad secret key bs58".to_string())
                    })?;
                KeyPair::from_bytes(&decoded_bs58_check)
            }
            _ => Err(CoreSignatureError::ParsingError(
                "bad secret prefix".to_string(),
            )),
        }
    }
}

impl KeyPair {
    /// Get the version of the given KeyPair
    pub fn get_version(&self) -> u64 {
        match self {
            KeyPair::KeyPairV0(keypair) => keypair.get_version(),
            KeyPair::KeyPairV1(keypair) => keypair.get_version(),
        }
    }

    /// Generates a new KeyPair of the version given as parameter.
    /// Errors if the version number does not exist
    ///
    /// # Example
    ///  ```
    /// # use core_signature::KeyPair;
    /// # use core_hash::Hash;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized: String = signature.to_bs58_check();
    pub fn generate(version: u64) -> Result<Self, CoreSignatureError> {
        match version {
            <KeyPair!["0"]>::VERSION => Ok(KeyPairVariant!["0"](<KeyPair!["0"]>::generate())),
            <KeyPair!["1"]>::VERSION => Ok(KeyPairVariant!["1"](<KeyPair!["1"]>::generate())),
            _ => Err(CoreSignatureError::InvalidVersionError(format!(
                "KeyPair version {} doesn't exist.",
                version
            ))),
        }
    }

    /// Returns the Signature produced by signing
    /// data bytes with a `KeyPair`.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::KeyPair;
    /// # use core_hash::Hash;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    /// ```
    pub fn sign(&self, hash: &Hash) -> Result<Signature, CoreSignatureError> {
        match self {
            KeyPair::KeyPairV0(keypair) => keypair.sign(hash).map(Signature::SignatureV0),
            KeyPair::KeyPairV1(keypair) => keypair.sign(hash).map(Signature::SignatureV1),
        }
    }

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        match self {
            KeyPair::KeyPairV0(keypair) => keypair.get_ser_len(),
            KeyPair::KeyPairV1(keypair) => keypair.get_ser_len(),
        }
    }

    /// Return the bytes (as a Vec) representing the keypair
    ///
    /// # Example
    /// ```
    /// # use core_signature::KeyPair;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let bytes = keypair.to_bytes();
    /// ```
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            KeyPair::KeyPairV0(keypair) => keypair.to_bytes(),
            KeyPair::KeyPairV1(keypair) => keypair.to_bytes(),
        }
    }

    /// Get the public key of the keypair
    ///
    /// # Example
    /// ```
    /// # use core_signature::KeyPair;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let public_key = keypair.get_public_key();
    /// ```
    pub fn get_public_key(&self) -> PublicKey {
        match self {
            KeyPair::KeyPairV0(keypair) => PublicKey::PublicKeyV0(keypair.get_public_key()),
            KeyPair::KeyPairV1(keypair) => PublicKey::PublicKeyV1(keypair.get_public_key()),
        }
    }

    /// Convert a byte slice to a `KeyPair`
    ///
    /// # Example
    /// ```
    /// # use core_signature::KeyPair;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let bytes = keypair.to_bytes();
    /// let keypair2 = KeyPair::from_bytes(&bytes).unwrap();
    /// assert_eq!(keypair.to_string(), keypair2.to_string());
    /// ```
    pub fn from_bytes(data: &[u8]) -> Result<Self, CoreSignatureError> {
        let u64_deserializer = U64VarIntDeserializer::new(Included(0), Included(u64::MAX));
        let (rest, version) = u64_deserializer
            .deserialize::<DeserializeError>(data)
            .map_err(|err| CoreSignatureError::ParsingError(err.to_string()))?;
        match version {
            <KeyPair!["0"]>::VERSION => {
                Ok(KeyPairVariant!["0"](<KeyPair!["0"]>::from_bytes(rest)?))
            }
            <KeyPair!["1"]>::VERSION => {
                Ok(KeyPairVariant!["1"](<KeyPair!["1"]>::from_bytes(rest)?))
            }
            _ => Err(CoreSignatureError::InvalidVersionError(format!(
                "Unknown keypair version: {}",
                version
            ))),
        }
    }
}

#[transition::impl_version(versions("0", "1"))]
impl std::fmt::Display for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}{}",
            SECRET_PREFIX,
            crate::base58::encode_check(&self.to_bytes())
        )
    }
}

#[transition::impl_version(versions("0"), structures("KeyPair"))]
impl KeyPair {
    pub const SECRET_KEY_BYTES_SIZE: usize = ed25519_dalek::SECRET_KEY_LENGTH;

    /// Return the current version keypair
    pub fn get_version(&self) -> u64 {
        Self::VERSION
    }

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        Self::VERSION_VARINT_SIZE_BYTES + Self::SECRET_KEY_BYTES_SIZE
    }

    /// Return the bytes representing the keypair (should be a reference in the future)
    ///
    /// # Example
    /// ```
    /// # use core_signature::KeyPair;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let bytes = keypair.to_bytes();
    /// ```
    pub fn to_bytes(&self) -> Vec<u8> {
        let version_serializer = U64VarIntSerializer::new();
        let mut bytes: Vec<u8> =
            Vec::with_capacity(Self::VERSION_VARINT_SIZE_BYTES + Self::SECRET_KEY_BYTES_SIZE);
        version_serializer
            .serialize(&Self::VERSION, &mut bytes)
            .unwrap();
        bytes.extend_from_slice(&self.ed25519.to_bytes());
        bytes
    }
}

#[transition::impl_version(versions("1"), structures("KeyPair"))]
impl KeyPair {
    /// Size of the serialized secret: the 32 bytes both component keys are derived from
    pub const SECRET_KEY_BYTES_SIZE: usize = MLDSA_SEED_SIZE_BYTES;

    /// Return the current version keypair
    pub fn get_version(&self) -> u64 {
        Self::VERSION
    }

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        Self::VERSION_VARINT_SIZE_BYTES + Self::SECRET_KEY_BYTES_SIZE
    }

    /// Return the bytes representing the keypair: the version, then the 32-byte secret
    pub fn to_bytes(&self) -> Vec<u8> {
        let version_serializer = U64VarIntSerializer::new();
        let mut bytes: Vec<u8> =
            Vec::with_capacity(Self::VERSION_VARINT_SIZE_BYTES + Self::SECRET_KEY_BYTES_SIZE);
        version_serializer
            .serialize(&Self::VERSION, &mut bytes)
            .unwrap();
        bytes.extend_from_slice(&self.composite.secret);
        bytes
    }
}

#[transition::impl_version(versions("1"), structures("KeyPair", "Signature", "PublicKey"))]
impl KeyPair {
    /// Returns the composite ML-DSA-65 + P-384 signature (RFC 10073, empty application
    /// context) of the hash bytes: both components sign the message
    /// representative `M'` of the hash.
    pub fn sign(&self, hash: &Hash) -> Result<Signature, CoreSignatureError> {
        let representative = composite_message_representative(hash.to_bytes(), &[]);
        Ok(Signature {
            composite: self.composite.sign_representative(&representative)?,
        })
    }

    /// Get the public key of the keypair: the composite public key
    pub fn get_public_key(&self) -> PublicKey {
        PublicKey {
            composite: self.composite.public_key(),
        }
    }

    /// Generate a new `KeyPair` from a random 32-byte secret
    pub fn generate() -> Self {
        let mut secret = [0u8; MLDSA_SEED_SIZE_BYTES];
        OsRng.fill_bytes(&mut secret);
        let composite = CompositeKeyPair::from_secret(&secret);
        secret.zeroize();
        KeyPair {
            composite: composite
                .expect("a random secret gives a scalar out of range once in 2^194"),
        }
    }

    /// Convert a byte array of size `SECRET_KEY_BYTES_SIZE` (the secret) to a `KeyPair`.
    ///
    /// IMPORTANT: providing more bytes than needed does not result in an error.
    pub fn from_bytes(data: &[u8]) -> Result<Self, CoreSignatureError> {
        if data.len() < Self::SECRET_KEY_BYTES_SIZE {
            return Err(CoreSignatureError::ParsingError(
                "keypair byte array is of invalid size".to_string(),
            ));
        }
        Ok(KeyPair {
            composite: CompositeKeyPair::from_secret(
                data[..Self::SECRET_KEY_BYTES_SIZE].try_into().unwrap(),
            )?,
        })
    }
}

#[transition::impl_version(versions("0"), structures("KeyPair", "Signature", "PublicKey"))]
impl KeyPair {
    /// Returns the Signature produced by signing
    /// data bytes with a `KeyPair`.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::KeyPair;
    /// # use core_hash::Hash;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    /// ```
    pub fn sign(&self, hash: &Hash) -> Result<Signature, CoreSignatureError> {
        Ok(Signature {
            ed25519: self.ed25519.sign(hash.to_bytes()),
        })
    }

    /// Get the public key of the keypair
    ///
    /// # Example
    /// ```
    /// # use core_signature::KeyPair;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let public_key = keypair.get_public_key();
    /// ```
    pub fn get_public_key(&self) -> PublicKey {
        PublicKey {
            ed25519: self.ed25519.verifying_key(),
        }
    }

    /// Generate a new `KeyPair`
    ///
    /// # Example
    ///  ```
    /// # use core_signature::KeyPair;
    /// # use core_hash::Hash;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized: String = signature.to_bs58_check();
    /// ```
    pub fn generate() -> Self {
        let mut rng = OsRng;
        KeyPair {
            ed25519: ed25519_dalek::SigningKey::generate(&mut rng),
        }
    }

    /// Convert a byte array of size `SECRET_KEY_BYTES_SIZE` to a `KeyPair`.
    ///
    /// IMPORTANT: providing more bytes than needed does not result in an error.
    ///
    /// # Example
    /// ```
    /// # use core_signature::KeyPair;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let bytes = keypair.to_bytes();
    /// let keypair2 = KeyPair::from_bytes(&bytes).unwrap();
    /// ```
    pub fn from_bytes(data: &[u8]) -> Result<Self, CoreSignatureError> {
        if data.len() < Self::SECRET_KEY_BYTES_SIZE {
            return Err(CoreSignatureError::ParsingError(
                "keypair byte array is of invalid size".to_string(),
            ));
        }

        Ok(KeyPair {
            ed25519: ed25519_dalek::SigningKey::from_bytes(
                &data[..Self::SECRET_KEY_BYTES_SIZE].try_into().unwrap(),
            ),
        })
    }
}

impl ::serde::Serialize for KeyPair {
    /// `::serde::Serialize` trait for `KeyPair`
    /// if the serializer is human readable,
    /// serialization is done using `serialize_bs58_check`
    /// else, it uses `serialize_binary`
    ///
    /// # Example
    ///
    /// Human readable serialization :
    /// ```
    /// # use core_signature::KeyPair;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let serialized: String = serde_json::to_string(&keypair).unwrap();
    /// ```
    ///
    fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut keypair_serializer = s.serialize_struct("keypair", 2)?;
        keypair_serializer.serialize_field("secret_key", &Cow::from(self.to_string()))?;
        keypair_serializer
            .serialize_field("public_key", &Cow::from(self.get_public_key().to_string()))?;
        keypair_serializer.end()
    }
}

impl<'de> ::serde::Deserialize<'de> for KeyPair {
    /// `::serde::Deserialize` trait for `KeyPair`
    /// if the deserializer is human readable,
    /// deserialization is done using `deserialize_bs58_check`
    /// else, it uses `deserialize_binary`
    ///
    /// # Example
    ///
    /// Human readable deserialization :
    /// ```
    /// # use core_signature::KeyPair;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let serialized = serde_json::to_string(&keypair).unwrap();
    /// let deserialized: KeyPair = serde_json::from_str(&serialized).unwrap();
    /// ```
    ///
    fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<KeyPair, D::Error> {
        enum Field {
            SecretKey,
            PublicKey,
        }

        impl<'de> Deserialize<'de> for Field {
            fn deserialize<D>(deserializer: D) -> Result<Field, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct FieldVisitor;

                impl<'de> Visitor<'de> for FieldVisitor {
                    type Value = Field;

                    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                        formatter.write_str("`secret_key` or `public_key`")
                    }

                    fn visit_str<E>(self, value: &str) -> Result<Field, E>
                    where
                        E: serde::de::Error,
                    {
                        match value {
                            "secret_key" => Ok(Field::SecretKey),
                            "public_key" => Ok(Field::PublicKey),
                            _ => Err(serde::de::Error::unknown_field(value, FIELDS)),
                        }
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }

        struct KeyPairVisitor;

        impl<'de> Visitor<'de> for KeyPairVisitor {
            type Value = KeyPair;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("{'secret_key': 'xxx', 'public_key': 'xxx'}")
            }

            fn visit_seq<V>(self, mut seq: V) -> Result<KeyPair, V::Error>
            where
                V: SeqAccess<'de>,
            {
                let secret: Cow<str> = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                let _: Cow<str> = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                KeyPair::from_str(&secret).map_err(serde::de::Error::custom)
            }

            fn visit_map<V>(self, mut map: V) -> Result<KeyPair, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut secret = None;
                let mut public = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        Field::SecretKey => {
                            if secret.is_some() {
                                return Err(serde::de::Error::duplicate_field("secret"));
                            }
                            secret = Some(map.next_value()?);
                        }
                        Field::PublicKey => {
                            if public.is_some() {
                                return Err(serde::de::Error::duplicate_field("public"));
                            }
                            public = Some(map.next_value()?);
                        }
                    }
                }
                let secret: Cow<str> =
                    secret.ok_or_else(|| serde::de::Error::missing_field("secret"))?;
                let _: Cow<str> =
                    public.ok_or_else(|| serde::de::Error::missing_field("public"))?;
                KeyPair::from_str(&secret).map_err(serde::de::Error::custom)
            }
        }

        const FIELDS: &[&str] = &["secret_key", "public_key"];
        d.deserialize_struct("KeyPair", FIELDS, KeyPairVisitor)
    }
}

#[allow(missing_docs)]
/// Public key used to check if a message was encoded
/// by the corresponding `PublicKey`.
/// Generated from the `KeyPair` using `SignatureEngine`
///
/// * version 0: Ed25519
/// * version 1: ML-DSA-65 + ECDSA P-384, composite (RFC 10073), hybrid post-quantum
/// * version 127 ([`PUBLIC_KEY_REGISTRY_REFERENCE_VERSION`]): not a key but a reference to a
///   key recorded in an on-chain public key registry, given by the hash of the bytes of that
///   key. It stands for the key where the key itself would be too large to repeat, and
///   signatures cannot be verified against it: the registered key has to be read first.
#[transition::versioned(versions("0", "1", "127"))]
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    #[transition::field(versions("0"))]
    ed25519: ed25519_dalek::VerifyingKey,
    #[transition::field(versions("1"))]
    composite: CompositePublicKey,
    #[transition::field(versions("127"))]
    registered: Hash,
}

/// Version of a `PublicKey` that is a reference to a key of an on-chain public key registry.
///
/// Key pair versions count up from 0. The reference is not a key pair version: it takes the
/// highest version that still serializes on one byte, to stay clear of them.
pub const PUBLIC_KEY_REGISTRY_REFERENCE_VERSION: u64 = 127;

/// A version 0 (Ed25519) public key is 32 bytes and can be copied. `PublicKey`, which can be
/// of any version, cannot: a version 1 key is large and kept on the heap.
impl Copy for PublicKeyV0 {}

#[allow(clippy::derived_hash_with_manual_eq)]
impl std::hash::Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            PublicKey::PublicKeyV0(pubkey) => pubkey.hash(state),
            PublicKey::PublicKeyV1(pubkey) => pubkey.hash(state),
            PublicKey::PublicKeyV127(pubkey) => pubkey.hash(state),
        }
    }
}

impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &PublicKey) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PublicKey {
    fn cmp(&self, other: &PublicKey) -> Ordering {
        self.to_bytes().cmp(&other.to_bytes())
    }
}

#[test]
#[ignore]
fn pubkey_ordering() {
    // Note: keep the test code so when implementing PublicKeyV1 if will be easily re activated

    use std::collections::BTreeSet;

    let v0 = vec![
        PublicKey::from_str("P1wiuz54kR2kmvumCELcgxv1YVStCnPK8QQ6os2FNbGYwp188im").unwrap(),
        PublicKey::from_str("P12hzfgN14TCvAM3QgWvpPdHTKLUdqh2NzWqxkr2LAEG5hJmExr1").unwrap(),
    ];
    // let v1 = vec![
    //    PublicKey::from_str("P33GgHz13gmyTPfd1ntSWEr8WyQE6CoYj76EqwesX9VaRQDSc2d").unwrap(),
    //    PublicKey::from_str("P4PSBj9N2trF4Dp3hvQ4CUojAH5HkRMkEFH9BXHAswRvwXsTaGN").unwrap(),
    //];

    let mut map = BTreeSet::new();
    // map.extend(v1);
    map.extend(v0);
    // assert_eq!(map.first(), v0.first())
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            PublicKey::PublicKeyV0(pubkey) => pubkey.fmt(f),
            PublicKey::PublicKeyV1(pubkey) => pubkey.fmt(f),
            PublicKey::PublicKeyV127(pubkey) => pubkey.fmt(f),
        }
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

const PUBLIC_PREFIX: char = 'P';

impl FromStr for PublicKey {
    type Err = CoreSignatureError;

    /// # Example
    /// ```
    /// # use core_signature::{KeyPair, PublicKey};
    /// # use std::str::FromStr;
    ///
    /// let pubkey = KeyPair::generate(0).unwrap().get_public_key();
    /// let string = pubkey.to_string();
    /// let pubkey_2 = PublicKey::from_str(&string).unwrap();
    /// assert_eq!(pubkey.to_string(), pubkey_2.to_string());
    /// ```
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();
        match chars.next() {
            Some(prefix) if prefix == PUBLIC_PREFIX => {
                let data = chars.collect::<String>();
                let decoded_bs58_check = crate::base58::decode_check(&data, MAX_PUBLIC_KEY_BYTES)
                    .map_err(|_| {
                    CoreSignatureError::ParsingError("Bad public key bs58".to_owned())
                })?;
                PublicKey::from_bytes(&decoded_bs58_check)
            }
            _ => Err(CoreSignatureError::ParsingError(
                "Bad public key prefix".to_owned(),
            )),
        }
    }
}

impl PublicKey {
    /// Get the version of the given PublicKey
    pub fn get_version(&self) -> u64 {
        match self {
            PublicKey::PublicKeyV0(_) => <PublicKey!["0"]>::VERSION,
            PublicKey::PublicKeyV1(_) => <PublicKey!["1"]>::VERSION,
            PublicKey::PublicKeyV127(_) => <PublicKey!["127"]>::VERSION,
        }
    }

    /// Reference to this public key in the on-chain public key registry: the hash of its bytes.
    ///
    /// The reference says nothing on whether the key is registered. The reference of a
    /// reference is itself.
    ///
    /// # Example
    /// ```
    /// # use core_signature::KeyPair;
    /// let public_key = KeyPair::generate(1).unwrap().get_public_key();
    /// let reference = public_key.registry_reference();
    /// assert!(reference.is_registry_reference());
    /// assert!(reference.is_registry_reference_to(&public_key));
    /// assert!(reference.to_bytes().len() < public_key.to_bytes().len());
    /// ```
    pub fn registry_reference(&self) -> PublicKey {
        match self {
            PublicKey::PublicKeyV127(_) => self.clone(),
            _ => PublicKey::PublicKeyV127(PublicKeyV127 {
                registered: Hash::compute_from(&self.to_bytes()),
            }),
        }
    }

    /// Whether this is a reference to a key of the on-chain public key registry, not a key
    pub fn is_registry_reference(&self) -> bool {
        matches!(self, PublicKey::PublicKeyV127(_))
    }

    /// If this is a reference to a key of the on-chain public key registry, the hash of the
    /// bytes of the key it refers to
    pub fn registry_reference_hash(&self) -> Option<Hash> {
        match self {
            PublicKey::PublicKeyV127(reference) => Some(reference.registered),
            _ => None,
        }
    }

    /// Whether this is a registry reference to `public_key`, which must be a key and not
    /// itself a reference
    pub fn is_registry_reference_to(&self, public_key: &PublicKey) -> bool {
        match self {
            PublicKey::PublicKeyV127(reference) => {
                !public_key.is_registry_reference()
                    && reference.registered == Hash::compute_from(&public_key.to_bytes())
            }
            _ => false,
        }
    }

    /// Checks if the `Signature` associated with data bytes
    /// was produced with the `KeyPair` associated to given `PublicKey`.
    ///
    /// A reference to the public key registry verifies nothing: the caller has to read the
    /// registered key and verify against that key.
    pub fn verify_signature(
        &self,
        hash: &Hash,
        signature: &Signature,
    ) -> Result<(), CoreSignatureError> {
        match (self, signature) {
            (PublicKey::PublicKeyV0(pubkey), Signature::SignatureV0(signature)) => {
                pubkey.verify_signature(hash, signature)
            }
            (PublicKey::PublicKeyV1(pubkey), Signature::SignatureV1(signature)) => {
                pubkey.verify_signature(hash, signature)
            }
            (PublicKey::PublicKeyV127(_), _) => Err(CoreSignatureError::SignatureError(
                "Signature verification failed: the public key is a reference to the public key registry, the registered key is needed".to_string(),
            )),
            _ => Err(CoreSignatureError::SignatureError(
                "Signature verification failed: the public key and the signature are of different versions".to_string(),
            )),
        }
    }

    /// Serialize a `PublicKey` as bytes.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::{PublicKey, KeyPair};
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    ///
    /// let serialize = keypair.get_public_key().to_bytes();
    /// ```
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            PublicKey::PublicKeyV0(pubkey) => pubkey.to_bytes(),
            PublicKey::PublicKeyV1(pubkey) => pubkey.to_bytes(),
            PublicKey::PublicKeyV127(pubkey) => pubkey.to_bytes(),
        }
    }

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        match self {
            PublicKey::PublicKeyV0(pubkey) => pubkey.get_ser_len(),
            PublicKey::PublicKeyV1(pubkey) => pubkey.get_ser_len(),
            PublicKey::PublicKeyV127(pubkey) => pubkey.get_ser_len(),
        }
    }

    /// Deserialize a `PublicKey` from bytes.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::{PublicKey, KeyPair};
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    ///
    /// let serialized = keypair.get_public_key().to_bytes();
    /// let deserialized: PublicKey = PublicKey::from_bytes(&serialized).unwrap();
    /// ```
    pub fn from_bytes(data: &[u8]) -> Result<PublicKey, CoreSignatureError> {
        let u64_deserializer = U64VarIntDeserializer::new(Included(0), Included(u64::MAX));
        let (rest, version) = u64_deserializer
            .deserialize::<DeserializeError>(data)
            .map_err(|err| CoreSignatureError::ParsingError(err.to_string()))?;
        match version {
            <PublicKey!["0"]>::VERSION => {
                Ok(PublicKeyVariant!["0"](<PublicKey!["0"]>::from_bytes(rest)?))
            }
            <PublicKey!["1"]>::VERSION => {
                Ok(PublicKeyVariant!["1"](<PublicKey!["1"]>::from_bytes(rest)?))
            }
            <PublicKey!["127"]>::VERSION => Ok(PublicKeyVariant!["127"](
                <PublicKey!["127"]>::from_bytes(rest)?,
            )),
            _ => Err(CoreSignatureError::InvalidVersionError(format!(
                "Unknown PublicKey version: {}",
                version
            ))),
        }
    }
}

#[transition::impl_version(versions("0"))]
#[allow(clippy::derived_hash_with_manual_eq)]
impl std::hash::Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.ed25519.to_bytes().hash(state);
    }
}

#[transition::impl_version(versions("1"))]
#[allow(clippy::derived_hash_with_manual_eq)]
impl std::hash::Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.composite.0.hash(state);
    }
}

#[transition::impl_version(versions("127"))]
#[allow(clippy::derived_hash_with_manual_eq)]
impl std::hash::Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.registered.hash(state);
    }
}

#[transition::impl_version(versions("0", "1", "127"))]
impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &PublicKey) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[transition::impl_version(versions("0"))]
impl Ord for PublicKey {
    fn cmp(&self, other: &PublicKey) -> Ordering {
        self.ed25519.to_bytes().cmp(&other.ed25519.to_bytes())
    }
}

#[transition::impl_version(versions("1"))]
impl Ord for PublicKey {
    fn cmp(&self, other: &PublicKey) -> Ordering {
        self.composite.0.cmp(&other.composite.0)
    }
}

#[transition::impl_version(versions("127"))]
impl Ord for PublicKey {
    fn cmp(&self, other: &PublicKey) -> Ordering {
        self.registered.cmp(&other.registered)
    }
}

#[transition::impl_version(versions("0", "1", "127"))]
impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}{}",
            PUBLIC_PREFIX,
            crate::base58::encode_check(&self.to_bytes())
        )
    }
}

#[transition::impl_version(versions("0", "1", "127"))]
impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

#[transition::impl_version(versions("0"), structures("PublicKey", "Signature"))]
impl PublicKey {
    /// Size of a public key
    pub const PUBLIC_KEY_SIZE_BYTES: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        Self::VERSION_VARINT_SIZE_BYTES + Self::PUBLIC_KEY_SIZE_BYTES
    }

    /// Checks if the `Signature` associated with data bytes
    /// was produced with the `KeyPair` associated to given `PublicKey`
    pub fn verify_signature(
        &self,
        hash: &Hash,
        signature: &Signature,
    ) -> Result<(), CoreSignatureError> {
        self.ed25519
            .verify(hash.to_bytes(), &signature.ed25519)
            .map_err(|err| {
                CoreSignatureError::SignatureError(format!(
                    "Signature verification failed: {}",
                    err
                ))
            })
    }

    /// Return the bytes representing the keypair (should be a reference in the future)
    ///
    /// # Example
    /// ```
    /// # use core_signature::KeyPair;
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let bytes = keypair.to_bytes();
    /// ```
    pub fn to_bytes(&self) -> Vec<u8> {
        let version_serializer = U64VarIntSerializer::new();
        let mut bytes: Vec<u8> =
            Vec::with_capacity(Self::VERSION_VARINT_SIZE_BYTES + Self::PUBLIC_KEY_SIZE_BYTES);
        version_serializer
            .serialize(&Self::VERSION, &mut bytes)
            .unwrap();
        bytes.extend_from_slice(&self.ed25519.to_bytes());
        bytes
    }

    /// Deserialize a `PublicKey` from bytes.
    ///
    /// IMPORTANT: providing more bytes than needed does not result in an error.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::{PublicKey, KeyPair};
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    ///
    /// let serialized = keypair.get_public_key().to_bytes();
    /// let deserialized: PublicKey = PublicKey::from_bytes(&serialized).unwrap();
    /// ```
    pub fn from_bytes(data: &[u8]) -> Result<PublicKey, CoreSignatureError> {
        if data.len() < Self::PUBLIC_KEY_SIZE_BYTES {
            return Err(CoreSignatureError::ParsingError(
                "public key byte array is of invalid size".to_string(),
            ));
        }
        ed25519_dalek::VerifyingKey::from_bytes(
            &data[..Self::PUBLIC_KEY_SIZE_BYTES].try_into().unwrap(),
        )
        .map(|ed25519| Self { ed25519 })
        .map_err(|err| CoreSignatureError::ParsingError(err.to_string()))
    }
}

#[transition::impl_version(versions("1"), structures("PublicKey", "Signature"))]
impl PublicKey {
    /// Size of a public key: the composite public key, `mldsaPK || ecPoint`
    pub const PUBLIC_KEY_SIZE_BYTES: usize = COMPOSITE_PUBLIC_KEY_SIZE;

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        Self::VERSION_VARINT_SIZE_BYTES + Self::PUBLIC_KEY_SIZE_BYTES
    }

    /// Checks that `signature` is the composite ML-DSA-65 + P-384 signature (RFC 10073, empty
    /// application context) of the hash bytes under this public key:
    /// both components must verify.
    pub fn verify_signature(
        &self,
        hash: &Hash,
        signature: &Signature,
    ) -> Result<(), CoreSignatureError> {
        let representative = composite_message_representative(hash.to_bytes(), &[]);
        self.composite
            .verify_representative(&representative, &signature.composite)
    }

    /// Return the bytes representing the public key: the version, then the composite key
    pub fn to_bytes(&self) -> Vec<u8> {
        let version_serializer = U64VarIntSerializer::new();
        let mut bytes: Vec<u8> =
            Vec::with_capacity(Self::VERSION_VARINT_SIZE_BYTES + Self::PUBLIC_KEY_SIZE_BYTES);
        version_serializer
            .serialize(&Self::VERSION, &mut bytes)
            .unwrap();
        bytes.extend_from_slice(&self.composite.0);
        bytes
    }

    /// Deserialize a `PublicKey` from bytes, without the version. The P-384 component must
    /// be a valid point encoding, as a version 0 key.
    ///
    /// IMPORTANT: providing more bytes than needed does not result in an error.
    pub fn from_bytes(data: &[u8]) -> Result<PublicKey, CoreSignatureError> {
        Ok(PublicKey {
            composite: CompositePublicKey::from_bytes(data)?,
        })
    }
}

#[transition::impl_version(versions("127"), structures("PublicKey"))]
impl PublicKey {
    /// Size of the reference: the hash of the bytes of the registered key
    pub const PUBLIC_KEY_SIZE_BYTES: usize = HASH_SIZE_BYTES;

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        Self::VERSION_VARINT_SIZE_BYTES + Self::PUBLIC_KEY_SIZE_BYTES
    }

    /// Return the bytes representing the reference: the version, then the hash
    pub fn to_bytes(&self) -> Vec<u8> {
        let version_serializer = U64VarIntSerializer::new();
        let mut bytes: Vec<u8> =
            Vec::with_capacity(Self::VERSION_VARINT_SIZE_BYTES + Self::PUBLIC_KEY_SIZE_BYTES);
        version_serializer
            .serialize(&Self::VERSION, &mut bytes)
            .unwrap();
        bytes.extend_from_slice(self.registered.to_bytes());
        bytes
    }

    /// Deserialize a reference from bytes, without the version.
    ///
    /// IMPORTANT: providing more bytes than needed does not result in an error.
    pub fn from_bytes(data: &[u8]) -> Result<PublicKey, CoreSignatureError> {
        if data.len() < Self::PUBLIC_KEY_SIZE_BYTES {
            return Err(CoreSignatureError::ParsingError(
                "public key registry reference byte array is of invalid size".to_string(),
            ));
        }
        let bytes: [u8; HASH_SIZE_BYTES] = data[..Self::PUBLIC_KEY_SIZE_BYTES].try_into().unwrap();
        Ok(PublicKey {
            registered: Hash::from_bytes(&bytes),
        })
    }
}

/// Deserializer for `PublicKey`
#[derive(Default, Clone)]
pub struct PublicKeyDeserializer;

impl PublicKeyDeserializer {
    /// Creates a `PublicKeyDeserializer`
    pub const fn new() -> Self {
        Self
    }
}

impl Deserializer<PublicKey> for PublicKeyDeserializer {
    /// ```
    /// use core_signature::{PublicKey, PublicKeyDeserializer, KeyPair};
    /// use core_serialization::{DeserializeError, Deserializer};
    /// use core_hash::Hash;
    ///
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let public_key = keypair.get_public_key();
    /// let serialized = public_key.to_bytes();
    /// let (rest, deser_public_key) = PublicKeyDeserializer::new().deserialize::<DeserializeError>(&serialized).unwrap();
    /// assert!(rest.is_empty());
    /// assert_eq!(keypair.get_public_key(), deser_public_key);
    /// ```
    fn deserialize<'a, E: ParseError<&'a [u8]> + ContextError<&'a [u8]>>(
        &self,
        buffer: &'a [u8],
    ) -> IResult<&'a [u8], PublicKey, E> {
        let public_key = PublicKey::from_bytes(buffer).map_err(|_| {
            nom::Err::Error(ParseError::from_error_kind(
                buffer,
                nom::error::ErrorKind::Fail,
            ))
        })?;
        // Safe because the signature deserialization succeeded
        Ok((&buffer[public_key.get_ser_len()..], public_key))
    }
}

impl ::serde::Serialize for PublicKey {
    /// `::serde::Serialize` trait for `PublicKey`
    /// if the serializer is human readable,
    /// serialization is done using `serialize_bs58_check`
    /// else, it uses `serialize_binary`
    ///
    /// # Example
    ///
    /// Human readable serialization :
    /// ```
    /// # use core_signature::KeyPair;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let serialized: String = serde_json::to_string(&keypair.get_public_key()).unwrap();
    /// ```
    ///
    fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.to_string())
    }
}

impl<'de> ::serde::Deserialize<'de> for PublicKey {
    /// `::serde::Deserialize` trait for `PublicKey`
    /// if the deserializer is human readable,
    /// deserialization is done using `deserialize_bs58_check`
    /// else, it uses `deserialize_binary`
    ///
    /// # Example
    ///
    /// Human readable deserialization :
    /// ```
    /// # use core_signature::{PublicKey, KeyPair};
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    ///
    /// let serialized = serde_json::to_string(&keypair.get_public_key()).unwrap();
    /// let deserialized: PublicKey = serde_json::from_str(&serialized).unwrap();
    /// ```
    ///
    fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<PublicKey, D::Error> {
        struct Base58CheckVisitor;

        impl<'de> ::serde::de::Visitor<'de> for Base58CheckVisitor {
            type Value = PublicKey;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("an ASCII base58check string")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: ::serde::de::Error,
            {
                if let Ok(v_str) = std::str::from_utf8(v) {
                    PublicKey::from_str(v_str).map_err(E::custom)
                } else {
                    Err(E::invalid_value(::serde::de::Unexpected::Bytes(v), &self))
                }
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: ::serde::de::Error,
            {
                PublicKey::from_str(v).map_err(E::custom)
            }
        }
        d.deserialize_str(Base58CheckVisitor)
    }
}

#[allow(missing_docs)]
/// Signature generated from a message and a `KeyPair`.
///
/// * version 0: Ed25519
/// * version 1: ML-DSA-65 + ECDSA P-384, composite (RFC 10073), hybrid post-quantum
#[transition::versioned(versions("0", "1"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    #[transition::field(versions("0"))]
    ed25519: ed25519_dalek::Signature,
    #[transition::field(versions("1"))]
    composite: CompositeSignatureBytes,
}

#[transition::impl_version(versions("0"), structures("Signature"))]
impl Signature {
    /// Size of a signature
    pub const SIGNATURE_SIZE_BYTES: usize = ed25519_dalek::SIGNATURE_LENGTH;
}

#[transition::impl_version(versions("1"), structures("Signature"))]
impl Signature {
    /// Size of a signature: the composite signature, `mldsaSig || r || s`
    pub const SIGNATURE_SIZE_BYTES: usize = COMPOSITE_SIGNATURE_SIZE;

    /// Serialize a `Signature` using `bs58` encoding with checksum.
    pub fn to_bs58_check(&self) -> String {
        crate::base58::encode_check(&self.to_bytes())
    }

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        Self::VERSION_VARINT_SIZE_BYTES + Self::SIGNATURE_SIZE_BYTES
    }

    /// Serialize a Signature into bytes: the version, then the composite signature
    pub fn to_bytes(&self) -> Vec<u8> {
        let version_serializer = U64VarIntSerializer::new();
        let mut bytes: Vec<u8> =
            Vec::with_capacity(Self::VERSION_VARINT_SIZE_BYTES + Self::SIGNATURE_SIZE_BYTES);
        version_serializer
            .serialize(&Self::VERSION, &mut bytes)
            .unwrap();
        bytes.extend_from_slice(&self.composite.0);
        bytes
    }

    /// Deserialize a Signature from bytes, without the version.
    ///
    /// IMPORTANT: providing more bytes than needed does not result in an error.
    pub fn from_bytes(data: &[u8]) -> Result<Signature, CoreSignatureError> {
        if data.len() < Self::SIGNATURE_SIZE_BYTES {
            return Err(CoreSignatureError::ParsingError(
                "signature byte array is of invalid size".to_string(),
            ));
        }
        Ok(Signature {
            composite: CompositeSignatureBytes(Arc::from(&data[..Self::SIGNATURE_SIZE_BYTES])),
        })
    }
}

impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Signature::SignatureV0(signature) => signature.fmt(f),
            Signature::SignatureV1(signature) => signature.fmt(f),
        }
    }
}

impl FromStr for Signature {
    type Err = CoreSignatureError;

    /// # Example
    /// ```
    /// # use core_signature::{KeyPair, Signature};
    /// # use core_hash::Hash;
    /// # use std::str::FromStr;
    ///
    /// let hash = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = KeyPair::generate(0).unwrap().sign(&hash).unwrap();
    /// let string = signature.to_string();
    /// let signature_2 = Signature::from_str(&string).unwrap();
    /// assert_eq!(signature, signature_2);
    /// ```
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let data = s.chars().collect::<String>();
        let decoded_bs58_check = crate::base58::decode_check(&data, MAX_SIGNATURE_BYTES)
            .map_err(|_| CoreSignatureError::ParsingError("bad signature bs58".to_owned()))?;
        Signature::from_bytes(&decoded_bs58_check)
    }
}

impl Signature {
    /// Get the version of the given Signature
    pub fn get_version(&self) -> u64 {
        match self {
            Signature::SignatureV0(_) => <Signature!["0"]>::VERSION,
            Signature::SignatureV1(_) => <Signature!["1"]>::VERSION,
        }
    }

    /// Serialize a `Signature` using `bs58` encoding with checksum.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::KeyPair;
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized: String = signature.to_bs58_check();
    /// ```
    pub fn to_bs58_check(&self) -> String {
        match self {
            Signature::SignatureV0(signature) => signature.to_bs58_check(),
            Signature::SignatureV1(signature) => signature.to_bs58_check(),
        }
    }

    /// Deserialize a `Signature` using `bs58` encoding with checksum.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::{KeyPair, Signature};
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized: String = signature.to_bs58_check();
    /// let deserialized: Signature = Signature::from_bs58_check(&serialized).unwrap();
    /// ```
    pub fn from_bs58_check(data: &str) -> Result<Signature, CoreSignatureError> {
        crate::base58::decode_check(data, MAX_SIGNATURE_BYTES)
            .map_err(|err| {
                CoreSignatureError::ParsingError(format!(
                    "signature bs58_check parsing error: {}",
                    err
                ))
            })
            .and_then(|signature| Signature::from_bytes(signature.as_slice()))
    }

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        match self {
            Signature::SignatureV0(signature) => signature.get_ser_len(),
            Signature::SignatureV1(signature) => signature.get_ser_len(),
        }
    }

    /// Serialize a Signature into bytes.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::KeyPair;
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized = signature.to_bytes();
    /// ```
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Signature::SignatureV0(signature) => signature.to_bytes(),
            Signature::SignatureV1(signature) => signature.to_bytes(),
        }
    }

    /// Deserialize a Signature from bytes.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::{KeyPair, Signature};
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized = signature.to_bytes();
    /// let deserialized: Signature = Signature::from_bytes(&serialized).unwrap();
    /// ```
    pub fn from_bytes(data: &[u8]) -> Result<Self, CoreSignatureError> {
        let u64_deserializer = U64VarIntDeserializer::new(Included(0), Included(u64::MAX));
        let (rest, version) = u64_deserializer
            .deserialize::<DeserializeError>(data)
            .map_err(|err| CoreSignatureError::ParsingError(err.to_string()))?;
        match version {
            <Signature!["0"]>::VERSION => {
                Ok(SignatureVariant!["0"](<Signature!["0"]>::from_bytes(rest)?))
            }
            <Signature!["1"]>::VERSION => {
                Ok(SignatureVariant!["1"](<Signature!["1"]>::from_bytes(rest)?))
            }
            _ => Err(CoreSignatureError::InvalidVersionError(format!(
                "Unknown signature version: {}",
                version
            ))),
        }
    }
}

#[transition::impl_version(versions("0", "1"))]
impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.to_bs58_check())
    }
}

#[transition::impl_version(versions("0"), structures("Signature"))]
impl Signature {
    /// Serialize a `Signature` using `bs58` encoding with checksum.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::KeyPair;
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized: String = signature.to_bs58_check();
    /// ```
    pub fn to_bs58_check(&self) -> String {
        crate::base58::encode_check(&self.to_bytes())
    }

    /// Return the total length after serialization
    pub fn get_ser_len(&self) -> usize {
        Self::VERSION_VARINT_SIZE_BYTES + Self::SIGNATURE_SIZE_BYTES
    }

    /// Serialize a Signature into bytes.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::KeyPair;
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized = signature.to_bytes();
    /// ```
    pub fn to_bytes(&self) -> Vec<u8> {
        let version_serializer = U64VarIntSerializer::new();
        let mut bytes: Vec<u8> =
            Vec::with_capacity(Self::VERSION_VARINT_SIZE_BYTES + Self::SIGNATURE_SIZE_BYTES);
        version_serializer
            .serialize(&Self::VERSION, &mut bytes)
            .unwrap();
        bytes.extend_from_slice(&self.ed25519.to_bytes());
        bytes
    }

    /// Deserialize a Signature from bytes.
    ///
    /// IMPORTANT: providing more bytes than needed does not result in an error.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::{KeyPair, Signature};
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized = signature.to_bytes();
    /// let deserialized: Signature = Signature::from_bytes(&serialized).unwrap();
    /// ```
    pub fn from_bytes(data: &[u8]) -> Result<Signature, CoreSignatureError> {
        if data.len() < Self::SIGNATURE_SIZE_BYTES {
            return Err(CoreSignatureError::ParsingError(
                "signature byte array is of invalid size".to_string(),
            ));
        }
        Ok(Signature {
            ed25519: ed25519_dalek::Signature::from_bytes(
                &data[..Self::SIGNATURE_SIZE_BYTES].try_into().unwrap(),
            ),
        })
    }

    /// Deserialize a `Signature` using `bs58` encoding with checksum.
    ///
    /// # Example
    ///  ```
    /// # use core_signature::{KeyPair, Signature};
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized: String = signature.to_bs58_check();
    /// let deserialized: Signature = Signature::from_bs58_check(&serialized).unwrap();
    /// ```
    pub fn from_bs58_check(data: &str) -> Result<Signature, CoreSignatureError> {
        crate::base58::decode_check(data, MAX_SIGNATURE_BYTES)
            .map_err(|err| {
                CoreSignatureError::ParsingError(format!(
                    "signature bs58_check parsing error: {}",
                    err
                ))
            })
            .and_then(|signature_bytes: Vec<u8>| Signature::from_bytes(&signature_bytes))
    }
}

impl ::serde::Serialize for Signature {
    /// `::serde::Serialize` trait for `Signature`
    /// if the serializer is human readable,
    /// serialization is done using `to_bs58_check`
    /// else, it uses `to_bytes`
    ///
    /// # Example
    ///
    /// Human readable serialization :
    /// ```
    /// # use core_signature::{KeyPair, Signature};
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized: String = serde_json::to_string(&signature).unwrap();
    /// ```
    ///
    fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(&self.to_bs58_check())
        } else {
            s.serialize_bytes(self.to_bytes().as_ref())
        }
    }
}

impl<'de> ::serde::Deserialize<'de> for Signature {
    /// `::serde::Deserialize` trait for `Signature`
    /// if the deserializer is human readable,
    /// deserialization is done using `from_bs58_check`
    /// else, it uses `from_bytes`
    ///
    /// # Example
    ///
    /// Human readable deserialization :
    /// ```
    /// # use core_signature::{KeyPair, Signature};
    /// # use core_hash::Hash;
    /// # use serde::{Deserialize, Serialize};
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    ///
    /// let serialized = serde_json::to_string(&signature).unwrap();
    /// let deserialized: Signature = serde_json::from_str(&serialized).unwrap();
    /// ```
    ///
    fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Signature, D::Error> {
        if d.is_human_readable() {
            struct SignatureVisitor;

            impl<'de> ::serde::de::Visitor<'de> for SignatureVisitor {
                type Value = Signature;

                fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                    formatter.write_str("an ASCII base58check string")
                }

                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: ::serde::de::Error,
                {
                    if let Ok(v_str) = std::str::from_utf8(v) {
                        Signature::from_str(v_str).map_err(E::custom)
                    } else {
                        Err(E::invalid_value(::serde::de::Unexpected::Bytes(v), &self))
                    }
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
                where
                    E: ::serde::de::Error,
                {
                    Signature::from_str(v).map_err(E::custom)
                }
            }
            d.deserialize_str(SignatureVisitor)
        } else {
            struct BytesVisitor;

            impl<'de> ::serde::de::Visitor<'de> for BytesVisitor {
                type Value = Signature;

                fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                    formatter.write_str("a bytestring")
                }

                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: ::serde::de::Error,
                {
                    Signature::from_bytes(v).map_err(E::custom)
                }
            }

            d.deserialize_bytes(BytesVisitor)
        }
    }
}

/// Serializer for `Signature`
#[derive(Default)]
pub struct SignatureDeserializer;

impl SignatureDeserializer {
    /// Creates a `SignatureDeserializer`
    pub const fn new() -> Self {
        Self
    }
}

impl Deserializer<Signature> for SignatureDeserializer {
    /// ```
    /// use core_signature::{Signature, SignatureDeserializer, KeyPair};
    /// use core_serialization::{DeserializeError, Deserializer};
    /// use core_hash::Hash;
    ///
    /// let keypair = KeyPair::generate(0).unwrap();
    /// let data = Hash::compute_from("Hello World!".as_bytes());
    /// let signature = keypair.sign(&data).unwrap();
    /// let serialized = signature.to_bytes();
    /// let (rest, deser_signature) = SignatureDeserializer::new().deserialize::<DeserializeError>(&serialized).unwrap();
    /// assert!(rest.is_empty());
    /// assert_eq!(signature, deser_signature);
    /// ```
    fn deserialize<'a, E: ParseError<&'a [u8]> + ContextError<&'a [u8]>>(
        &self,
        buffer: &'a [u8],
    ) -> IResult<&'a [u8], Signature, E> {
        let signature = Signature::from_bytes(buffer).map_err(|_| {
            nom::Err::Error(ParseError::from_error_kind(
                buffer,
                nom::error::ErrorKind::Fail,
            ))
        })?;
        // Safe because the signature deserialization succeeded
        Ok((&buffer[signature.get_ser_len()..], signature))
    }
}

/// Verifies a batch of signatures.
///
/// The signatures of the version 0 (Ed25519) entries are verified together, as one batch. Those
/// of version 1 (ML-DSA-65+P-384) are verified one by one: neither component has a batch check.
///
/// The batch equation of ed25519-dalek draws its coefficients from the whole batch,
/// deterministically: the same batch gets the same verdict on every machine, but a crafted
/// signature (with a small-order component) can pass in one batch and fail alone or in
/// another. A caller whose verdicts must agree between nodes builds the same batches on every
/// node.
pub fn verify_signature_batch(
    batch: &[(Hash, Signature, PublicKey)],
) -> Result<(), CoreSignatureError> {
    // nothing to verify
    if batch.is_empty() {
        return Ok(());
    }

    // normal verif is fastest for size 1 batches
    if batch.len() == 1 {
        let (hash, signature, public_key) = &batch[0];
        return public_key.verify_signature(hash, signature);
    }

    // otherwise, use batch verification for the Ed25519 signatures
    let mut hashes: Vec<&[u8]> = Vec::with_capacity(batch.len());
    let mut signatures = Vec::with_capacity(batch.len());
    let mut public_keys = Vec::with_capacity(batch.len());

    for (hash, signature_, public_key_) in batch.iter() {
        match (signature_, public_key_) {
            (Signature::SignatureV0(s), PublicKey::PublicKeyV0(pk)) => {
                hashes.push(hash.to_bytes().as_slice());
                signatures.push(s.ed25519);
                public_keys.push(pk.ed25519);
            }
            // version 1, and a signature and a key of different versions, which is refused
            _ => public_key_.verify_signature(hash, signature_)?,
        }
    }

    match hashes.len() {
        0 => Ok(()),
        1 => public_keys[0]
            .verify(hashes[0], &signatures[0])
            .map_err(|err| {
                CoreSignatureError::SignatureError(format!(
                    "Signature verification failed: {}",
                    err
                ))
            }),
        _ => ed25519_dalek::verify_batch(&hashes, signatures.as_slice(), public_keys.as_slice())
            .map_err(|err| {
                CoreSignatureError::SignatureError(format!(
                    "Batch signature verification failed: {}",
                    err
                ))
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_hash::Hash;
    use serial_test::serial;

    /// The texts of the longest key and signature are read, and one no version can have is
    /// refused before it is decoded: decoding takes a time that grows with the square of the
    /// length.
    #[test]
    #[serial]
    fn a_text_longer_than_any_key_or_signature_is_refused_at_once() {
        let keypair = KeyPair::generate(1).unwrap();
        let public_key = keypair.get_public_key();
        let signature = keypair.sign(&Hash::compute_from(b"message")).unwrap();
        assert_eq!(public_key.to_bytes().len(), MAX_PUBLIC_KEY_BYTES);
        assert_eq!(signature.to_bytes().len(), MAX_SIGNATURE_BYTES);
        assert_eq!(
            PublicKey::from_str(&public_key.to_string()).unwrap(),
            public_key
        );
        assert_eq!(
            Signature::from_str(&signature.to_string()).unwrap(),
            signature
        );

        let long = "2".repeat(4 << 20);
        let started = std::time::Instant::now();
        assert!(PublicKey::from_str(&format!("P{long}")).is_err());
        assert!(KeyPair::from_str(&format!("S{long}")).is_err());
        assert!(Signature::from_str(&long).is_err());
        assert!(Signature::from_bs58_check(&long).is_err());
        // decoding one of them would take more than half an hour: the bound is far from both
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    /// A secret key that does not parse is not repeated in the error: with one wrong character
    /// it is still nearly the key.
    #[test]
    #[serial]
    fn a_secret_key_that_does_not_parse_is_not_echoed() {
        for version in [0, 1] {
            let text = KeyPair::generate(version).unwrap().to_string();
            let mut mistyped = text.clone().into_bytes();
            let last = mistyped.len() - 1;
            mistyped[last] = if mistyped[last] == b'2' { b'3' } else { b'2' };
            let mistyped = String::from_utf8(mistyped).unwrap();
            for wrong in [mistyped.clone(), format!("X{}", &text[1..])] {
                let error = KeyPair::from_str(&wrong).unwrap_err().to_string();
                assert!(!error.contains(&wrong[1..]), "{error}");
            }
        }
    }

    #[test]
    #[serial]
    fn test_example() {
        let keypair = KeyPair::generate(0).unwrap();
        let message = "Hello World!".as_bytes();
        let hash = Hash::compute_from(message);
        let signature = keypair.sign(&hash).unwrap();
        assert!(keypair
            .get_public_key()
            .verify_signature(&hash, &signature)
            .is_ok())
    }

    #[test]
    #[serial]
    fn test_serde_keypair() {
        let keypair = KeyPair::generate(0).unwrap();
        let serialized = serde_json::to_string(&keypair).expect("could not serialize keypair");
        let deserialized: KeyPair =
            serde_json::from_str(&serialized).expect("could not deserialize keypair");

        match (keypair, deserialized) {
            (KeyPair::KeyPairV0(keypair), KeyPair::KeyPairV0(deserialized)) => {
                assert_eq!(
                    keypair.ed25519.to_keypair_bytes(),
                    deserialized.ed25519.to_keypair_bytes()
                );
            }
            _ => panic!("unexpected keypair version"),
        }
    }

    #[test]
    #[serial]
    fn test_serde_public_key() {
        let keypair = KeyPair::generate(0).unwrap();
        let public_key = keypair.get_public_key();
        let serialized =
            serde_json::to_string(&public_key).expect("Could not serialize public key");
        let deserialized =
            serde_json::from_str(&serialized).expect("could not deserialize public key");
        assert_eq!(public_key, deserialized);
    }

    #[test]
    #[serial]
    fn test_serde_signature() {
        let keypair = KeyPair::generate(0).unwrap();
        let message = "Hello World!".as_bytes();
        let hash = Hash::compute_from(message);
        let signature = keypair.sign(&hash).unwrap();
        let serialized =
            serde_json::to_string(&signature).expect("could not serialize signature key");
        let deserialized =
            serde_json::from_str(&serialized).expect("could not deserialize signature key");
        assert_eq!(signature, deserialized);
    }

    fn to_hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn from_hex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// The key pair of `version` whose serialized secret is `secret`
    fn keypair_of(version: u8, secret: [u8; 32]) -> KeyPair {
        let mut bytes = vec![version];
        bytes.extend_from_slice(&secret);
        KeyPair::from_bytes(&bytes).unwrap()
    }

    /// Signs and verifies with a version 1 key pair, and checks the serialized sizes: the
    /// version byte, then the sizes of ML-DSA-65 + P-384.
    #[test]
    #[serial]
    fn test_v1_sign_verify_and_sizes() {
        // ML-DSA-65 + P-384: 1952 + 97 and 3309 + 96 bytes
        let (version, public_key_size, signature_size) = (1u64, 2049, 3405);
        let keypair = KeyPair::generate(version).unwrap();
        assert_eq!(keypair.get_version(), version);
        let hash = Hash::compute_from("Hello World!".as_bytes());
        let signature = keypair.sign(&hash).unwrap();
        let public_key = keypair.get_public_key();
        assert!(public_key.verify_signature(&hash, &signature).is_ok());
        assert_eq!(public_key.get_version(), version);
        assert_eq!(signature.get_version(), version);

        // the signature does not verify another message
        let other_hash = Hash::compute_from("Hello World?".as_bytes());
        assert!(public_key
            .verify_signature(&other_hash, &signature)
            .is_err());
        // nor under another key
        let other_public_key = KeyPair::generate(version).unwrap().get_public_key();
        assert!(other_public_key
            .verify_signature(&hash, &signature)
            .is_err());

        // serialized sizes: the version, then the sizes of the scheme
        assert_eq!(keypair.to_bytes().len(), 1 + 32);
        assert_eq!(keypair.get_ser_len(), 1 + 32);
        assert_eq!(public_key.to_bytes().len(), 1 + public_key_size);
        assert_eq!(public_key.get_ser_len(), 1 + public_key_size);
        assert_eq!(signature.to_bytes().len(), 1 + signature_size);
        assert_eq!(signature.get_ser_len(), 1 + signature_size);
        assert_eq!(keypair.to_bytes()[0] as u64, version);
        assert_eq!(public_key.to_bytes()[0] as u64, version);
        assert_eq!(signature.to_bytes()[0] as u64, version);
    }

    #[test]
    #[serial]
    fn the_table_of_sizes_is_the_one_of_the_serialized_values() {
        for version in [0, 1] {
            let keypair = KeyPair::generate(version).unwrap();
            let signature = keypair.sign(&Hash::compute_from(b"sizes")).unwrap();
            assert_eq!(
                serialized_sizes(version),
                Some(SerializedSizes {
                    key_pair: keypair.to_bytes().len(),
                    public_key: keypair.get_public_key().to_bytes().len(),
                    signature: signature.to_bytes().len(),
                })
            );
        }
        // every version that makes key pairs is in the table
        for version in 2..=127 {
            assert!(serialized_sizes(version).is_none());
            assert!(KeyPair::generate(version).is_err());
        }
    }

    #[test]
    #[serial]
    fn test_mldsa65_component_known_answer_key_generation() {
        // FIPS 204 key generation is deterministic in the seed: any implementation must
        // derive this public key. Seed and public key (its first and last 32 bytes) are
        // from the Wycheproof vectors, `mldsa_65_sign_seed_test.json`, first group.
        let keypair = MlDsaKeyPair::from_seed(COMPOSITE_MLDSA, &[0x2a; 32]).unwrap();
        let public_key = keypair.key.public_key().as_ref();
        assert_eq!(public_key.len(), 1952);
        assert_eq!(
            to_hex(&public_key[..32]),
            "f5408337d0fee65c28851226a5fa81b58464632c78e2a9bef70d330f2e3a5f74"
        );
        assert_eq!(
            to_hex(&public_key[1952 - 32..]),
            "f47c4f219d3a2cb0176bc2236455123c1c5da714ad29d580fb194f87173a18dc"
        );
    }

    /// Round trips of a version 1 key pair, public key and signature: bytes, strings, serde,
    /// deserializers with trailing data; truncated data is refused.
    #[test]
    #[serial]
    fn test_v1_round_trips() {
        let version = 1u64;
        let keypair = KeyPair::generate(version).unwrap();
        let public_key = keypair.get_public_key();
        let hash = Hash::compute_from("Hello World!".as_bytes());
        let signature = keypair.sign(&hash).unwrap();
        let public_key_len = public_key.to_bytes().len() - 1;
        let signature_len = signature.to_bytes().len() - 1;

        // keypair: bytes, string, serde. The secret is 32 bytes, as short as a version 0 one.
        let from_bytes = KeyPair::from_bytes(&keypair.to_bytes()).unwrap();
        assert_eq!(from_bytes.get_public_key(), public_key);
        let from_string = KeyPair::from_str(&keypair.to_string()).unwrap();
        assert_eq!(from_string.get_public_key(), public_key);
        assert_eq!(from_string.get_version(), version);
        assert_eq!(
            keypair.to_bytes().len(),
            KeyPair::generate(0).unwrap().to_bytes().len()
        );
        let from_serde: KeyPair =
            serde_json::from_str(&serde_json::to_string(&keypair).unwrap()).unwrap();
        assert_eq!(from_serde.get_public_key(), public_key);
        // a key pair rebuilt from the secret signs for the same public key
        let other_signature = from_serde.sign(&hash).unwrap();
        assert!(public_key.verify_signature(&hash, &other_signature).is_ok());

        // public key: bytes, deserializer with trailing data, string, serde
        assert_eq!(
            PublicKey::from_bytes(&public_key.to_bytes()).unwrap(),
            public_key
        );
        let mut buffer = public_key.to_bytes();
        buffer.extend_from_slice(&[7, 7, 7]);
        let (rest, deserialized) = PublicKeyDeserializer::new()
            .deserialize::<DeserializeError>(&buffer)
            .unwrap();
        assert_eq!(rest, &[7, 7, 7]);
        assert_eq!(deserialized, public_key);
        assert_eq!(
            PublicKey::from_str(&public_key.to_string()).unwrap(),
            public_key
        );
        let from_serde: PublicKey =
            serde_json::from_str(&serde_json::to_string(&public_key).unwrap()).unwrap();
        assert_eq!(from_serde, public_key);

        // signature: bytes, deserializer with trailing data, string, serde
        assert_eq!(
            Signature::from_bytes(&signature.to_bytes()).unwrap(),
            signature
        );
        let mut buffer = signature.to_bytes();
        buffer.extend_from_slice(&[7, 7, 7]);
        let (rest, deserialized) = SignatureDeserializer::new()
            .deserialize::<DeserializeError>(&buffer)
            .unwrap();
        assert_eq!(rest, &[7, 7, 7]);
        assert_eq!(deserialized, signature);
        assert_eq!(
            Signature::from_str(&signature.to_string()).unwrap(),
            signature
        );
        assert_eq!(
            Signature::from_bs58_check(&signature.to_bs58_check()).unwrap(),
            signature
        );
        let from_serde: Signature =
            serde_json::from_str(&serde_json::to_string(&signature).unwrap()).unwrap();
        assert_eq!(from_serde, signature);

        // truncated data is refused
        assert!(PublicKey::from_bytes(&public_key.to_bytes()[..public_key_len]).is_err());
        assert!(Signature::from_bytes(&signature.to_bytes()[..signature_len]).is_err());
        assert!(KeyPair::from_bytes(&keypair.to_bytes()[..32]).is_err());
    }

    #[test]
    #[serial]
    fn test_versions_do_not_mix() {
        let hash = Hash::compute_from("Hello World!".as_bytes());
        let keypairs: Vec<KeyPair> = (0..=1).map(|v| KeyPair::generate(v).unwrap()).collect();
        let signatures: Vec<Signature> = keypairs.iter().map(|k| k.sign(&hash).unwrap()).collect();
        for (key_version, keypair) in keypairs.iter().enumerate() {
            for (signature_version, signature) in signatures.iter().enumerate() {
                let verified = keypair.get_public_key().verify_signature(&hash, signature);
                assert_eq!(
                    verified.is_ok(),
                    key_version == signature_version,
                    "key version {key_version}, signature version {signature_version}"
                );
            }
        }
        assert_ne!(keypairs[0].get_public_key(), keypairs[1].get_public_key());

        // public keys of different versions sort by version first
        let mut keys = std::collections::BTreeSet::new();
        keys.insert(keypairs[1].get_public_key());
        keys.insert(keypairs[0].get_public_key());
        let sorted: Vec<u64> = keys.iter().map(|key| key.get_version()).collect();
        assert_eq!(sorted, vec![0, 1]);
    }

    #[test]
    #[serial]
    fn test_unknown_version_is_refused() {
        for version in [2u8, 3, 4] {
            assert!(KeyPair::generate(version as u64).is_err());
            let mut bytes = vec![version];
            bytes.extend_from_slice(&[0u8; 4000]);
            assert!(KeyPair::from_bytes(&bytes).is_err());
            assert!(PublicKey::from_bytes(&bytes).is_err());
            assert!(Signature::from_bytes(&bytes).is_err());
        }
    }

    #[test]
    #[serial]
    fn test_public_key_registry_reference() {
        let hash = Hash::compute_from("Hello World!".as_bytes());
        for version in [0u64, 1] {
            let keypair = KeyPair::generate(version).unwrap();
            let public_key = keypair.get_public_key();
            let reference = public_key.registry_reference();

            // the reference is the hash of the bytes of the key, behind its own version
            assert!(!public_key.is_registry_reference());
            assert!(public_key.registry_reference_hash().is_none());
            assert!(reference.is_registry_reference());
            assert_eq!(
                reference.get_version(),
                PUBLIC_KEY_REGISTRY_REFERENCE_VERSION
            );
            assert_eq!(
                reference.registry_reference_hash(),
                Some(Hash::compute_from(&public_key.to_bytes()))
            );
            let bytes = reference.to_bytes();
            assert_eq!(bytes.len(), 1 + HASH_SIZE_BYTES);
            assert_eq!(bytes.len(), reference.get_ser_len());
            assert_eq!(bytes[0], PUBLIC_KEY_REGISTRY_REFERENCE_VERSION as u8);
            assert_eq!(
                &bytes[1..],
                Hash::compute_from(&public_key.to_bytes()).to_bytes()
            );

            // it refers to that key only, and the reference of a reference is itself
            assert!(reference.is_registry_reference_to(&public_key));
            assert!(!reference
                .is_registry_reference_to(&KeyPair::generate(version).unwrap().get_public_key()));
            assert!(!reference.is_registry_reference_to(&reference));
            assert!(!public_key.is_registry_reference_to(&public_key));
            assert_eq!(reference.registry_reference(), reference);
            assert_ne!(reference, public_key);

            // round trips: bytes, deserializer, string, JSON
            assert_eq!(PublicKey::from_bytes(&bytes).unwrap(), reference);
            let mut buffer = bytes.clone();
            buffer.extend_from_slice(&[7u8; 3]);
            let (rest, deserialized) = PublicKeyDeserializer::new()
                .deserialize::<DeserializeError>(&buffer)
                .unwrap();
            assert_eq!(rest, &[7u8; 3]);
            assert_eq!(deserialized, reference);
            assert_eq!(
                PublicKey::from_str(&reference.to_string()).unwrap(),
                reference
            );
            let json = serde_json::to_string(&reference).unwrap();
            assert_eq!(serde_json::from_str::<PublicKey>(&json).unwrap(), reference);
            assert!(PublicKey::from_bytes(&bytes[..bytes.len() - 1]).is_err());

            // a reference verifies nothing, alone or in a batch
            let signature = keypair.sign(&hash).unwrap();
            public_key.verify_signature(&hash, &signature).unwrap();
            assert!(reference.verify_signature(&hash, &signature).is_err());
            assert!(verify_signature_batch(&[
                (hash, signature.clone(), public_key.clone()),
                (hash, signature.clone(), reference.clone()),
                (hash, signature.clone(), public_key.clone()),
            ])
            .is_err());
        }
    }

    #[test]
    #[serial]
    fn test_batch_with_both_versions() {
        let entry = |version: u64, message: &str| {
            let keypair = KeyPair::generate(version).unwrap();
            let hash = Hash::compute_from(message.as_bytes());
            let signature = keypair.sign(&hash).unwrap();
            (hash, signature, keypair.get_public_key())
        };
        let batch = vec![
            entry(0, "a"),
            entry(1, "b"),
            entry(0, "c"),
            entry(1, "d"),
            entry(0, "e"),
        ];
        assert!(verify_signature_batch(&batch).is_ok());
        // batches of one version, and of one entry
        assert!(verify_signature_batch(&[entry(1, "f"), entry(1, "g")]).is_ok());
        assert!(verify_signature_batch(&[entry(1, "h"), entry(0, "i")]).is_ok());
        assert!(verify_signature_batch(&[entry(1, "j")]).is_ok());

        // one wrong version 1 entry fails the batch
        let mut wrong = batch.clone();
        wrong[1].0 = Hash::compute_from("z".as_bytes());
        assert!(verify_signature_batch(&wrong).is_err());
        // one wrong version 0 entry fails the batch
        let mut wrong = batch.clone();
        wrong[2].0 = Hash::compute_from("z".as_bytes());
        assert!(verify_signature_batch(&wrong).is_err());
        // a version 1 entry with only one wrong component fails the batch
        let flip = |signature: &Signature, at: usize| {
            let mut bytes = signature.to_bytes();
            bytes[at] ^= 1;
            Signature::from_bytes(&bytes).unwrap()
        };
        // the version varint is one byte; the last byte is in the `s` of the P-384 component
        for at in [1 + 100, 1 + COMPOSITE_SIGNATURE_SIZE - 1] {
            let mut wrong = batch.clone();
            wrong[3].1 = flip(&batch[3].1, at);
            assert!(batch[3]
                .2
                .verify_signature(&batch[3].0, &wrong[3].1)
                .is_err());
            assert!(verify_signature_batch(&wrong).is_err());
            // and next to version 0 entries only
            let wrong = vec![
                entry(0, "q"),
                (batch[3].0, wrong[3].1.clone(), batch[3].2.clone()),
            ];
            assert!(verify_signature_batch(&wrong).is_err());
        }
        // a version 1 signature under a version 0 key, and the reverse, fail the batch
        let mut wrong = batch.clone();
        wrong[1].2 = batch[0].2.clone();
        assert!(verify_signature_batch(&wrong).is_err());
        let mut wrong = batch.clone();
        wrong[0].2 = batch[1].2.clone();
        assert!(verify_signature_batch(&wrong).is_err());
        // a single wrong version 0 entry among version 1 entries fails the batch
        let mut wrong = vec![entry(1, "k"), entry(0, "l"), entry(1, "m")];
        wrong[1].0 = Hash::compute_from("z".as_bytes());
        assert!(verify_signature_batch(&wrong).is_err());
    }

    #[test]
    #[serial]
    fn test_v1_rfc10073_test_vectors() {
        // RFC 10073, Appendix E, test case id-MLDSA65-ECDSA-P384-SHA512
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../test_vectors/rfc10073_mldsa65_p384.json"))
                .unwrap();
        let field = |name: &str| from_hex(vectors[name].as_str().unwrap());
        let (message, ctx, pk, sk) = (field("m"), field("ctx"), field("pk"), field("sk"));
        assert_eq!(message, b"The quick brown fox jumps over the lazy dog.");

        // The RFC private key is `mldsaSeed || ECPrivateKey`: the key pair of these two component
        // secrets has the RFC public key, `mldsaPK || ecPoint`.
        let (head, tail) = P384_PRIVATE_KEY_DER;
        assert_eq!(sk.len(), 32 + 7 + 48 + 9);
        assert_eq!((&sk[32..39], &sk[87..]), (&head[..], &tail[..]));
        let keypair = CompositeKeyPair::from_components(
            &[0; 32],
            sk[..32].try_into().unwrap(),
            sk[39..87].try_into().unwrap(),
        )
        .unwrap();
        let public_key = keypair.public_key();
        assert_eq!(public_key.0[..], pk[..]);
        assert!(CompositePublicKey::from_bytes(&pk).unwrap() == public_key);

        // `r || s` of the DER encoding of the RFC
        let fixed_size = |der: &[u8]| {
            assert_eq!((der[0], der[1] as usize), (0x30, der.len() - 2));
            let mut fixed = vec![0u8; P384_SIGNATURE_SIZE];
            let mut rest = &der[2..];
            for scalar in fixed.chunks_mut(P384_SCALAR_SIZE) {
                let (tag, size) = (rest[0], rest[1] as usize);
                assert_eq!(tag, 0x02);
                let digits = &rest[2..2 + size];
                let digits = digits.strip_prefix(&[0]).unwrap_or(digits);
                scalar[P384_SCALAR_SIZE - digits.len()..].copy_from_slice(digits);
                rest = &rest[2 + size..];
            }
            assert!(rest.is_empty());
            fixed
        };
        let mldsa_key =
            PqdsaVerifier::new(&ParsedPublicKey::new(&ML_DSA_65, &pk[..1952]).unwrap()).unwrap();
        let mut in_the_low_form = Vec::new();
        for (signature_field, ctx) in [("s", &[][..]), ("sWithContext", &ctx[..])] {
            let rfc_signature = field(signature_field);
            let representative = composite_message_representative(&message, ctx);
            assert_eq!(representative.len(), 32 + 33 + 1 + ctx.len() + 64);

            // The ML-DSA component verifies with the Label as its context, as Section 3.2 signs
            // it, not with the empty context nor with another one.
            let (mldsa, der) = rfc_signature.split_at(3309);
            assert!(mldsa_key
                .verify_with_context(&representative, COMPOSITE_LABEL, mldsa)
                .is_ok());
            assert!(mldsa_key.verify(&representative, mldsa).is_err());
            assert!(mldsa_key
                .verify_with_context(&representative, b"another", mldsa)
                .is_err());

            // The RFC's signature, its P-384 component in the fixed size and the low form,
            // verifies here. In the other form it is a signature for the RFC, not here.
            let composite = |p384: &[u8]| CompositeSignatureBytes([mldsa, p384].concat().into());
            let as_given = fixed_size(der);
            assert!(
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &pk[1952..])
                    .verify(&representative, &as_given)
                    .is_ok()
            );
            let mut low = as_given.clone();
            p384_to_low_s(&mut low);
            in_the_low_form.push(low == as_given);
            assert_eq!(
                public_key
                    .verify_representative(&representative, &composite(&as_given))
                    .is_ok(),
                low == as_given
            );
            assert!(
                public_key
                    .verify_representative(&representative, &composite(&low))
                    .is_ok(),
                "{signature_field} of RFC 10073 verifies"
            );

            // ours verifies under the RFC key, both components
            let ours = keypair.sign_representative(&representative).unwrap();
            assert!(public_key
                .verify_representative(&representative, &ours)
                .is_ok());
        }
        // the two signatures of the RFC cover both cases
        assert_eq!(in_the_low_form, [true, false]);
    }

    /// For any ECDSA signature (r, s), (r, n - s) verifies too and anyone can compute it. Only
    /// the low one is accepted, and it is the one that signing gives.
    #[test]
    #[serial]
    fn a_relayed_version_1_signature_cannot_be_changed_into_another() {
        let keypair = KeyPair::generate(1).unwrap();
        let public_key = keypair.get_public_key();
        let key = public_key.to_bytes();
        for i in 0..64u8 {
            let hash = Hash::compute_from(&[i]);
            let signature = keypair.sign(&hash).unwrap();
            assert!(public_key.verify_signature(&hash, &signature).is_ok());
            let mut bytes = signature.to_bytes();
            let s = 1 + COMPOSITE_SIGNATURE_SIZE - P384_SCALAR_SIZE;
            assert!(bytes[s..] <= P384_HALF_ORDER[..]);

            // n - s: a valid ECDSA signature, refused here, in a batch as alone
            let mut borrow = 0i16;
            for at in (0..P384_SCALAR_SIZE).rev() {
                let difference = P384_ORDER[at] as i16 - bytes[s + at] as i16 - borrow;
                borrow = (difference < 0) as i16;
                bytes[s + at] = difference.rem_euclid(256) as u8;
            }
            assert!(bytes[s..] > P384_HALF_ORDER[..]);
            assert!(
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &key[1 + 1952..])
                    .verify(
                        &composite_message_representative(hash.to_bytes(), &[]),
                        &bytes[1 + 3309..]
                    )
                    .is_ok()
            );
            let changed = Signature::from_bytes(&bytes).unwrap();
            let error = public_key.verify_signature(&hash, &changed).unwrap_err();
            assert!(error.to_string().contains("low form"), "{error}");
            let entry = (hash, changed, public_key.clone());
            assert!(verify_signature_batch(&[entry.clone(), entry]).is_err());

            // and back
            p384_to_low_s(&mut bytes[1 + 3309..]);
            assert_eq!(bytes, signature.to_bytes());
        }

        // the bounds: (n - 1) / 2 stays, (n + 1) / 2 becomes it
        let mut signature = [0u8; P384_SIGNATURE_SIZE];
        signature[P384_SCALAR_SIZE..].copy_from_slice(&P384_HALF_ORDER);
        let largest_low = signature;
        p384_to_low_s(&mut signature);
        assert_eq!(signature, largest_low);
        signature[P384_SIGNATURE_SIZE - 1] += 1;
        p384_to_low_s(&mut signature);
        assert_eq!(signature, largest_low);
    }

    /// A P-384 scalar out of [1, n - 1] is not a key
    #[test]
    #[serial]
    fn a_p384_scalar_out_of_range_is_refused() {
        let mut largest = P384_ORDER;
        largest[P384_SCALAR_SIZE - 1] -= 1;
        assert!(p384_key_pair(&largest).is_ok());
        assert!(p384_key_pair(&P384_ORDER).is_err());
        assert!(p384_key_pair(&[0xff; P384_SCALAR_SIZE]).is_err());
        assert!(p384_key_pair(&[0; P384_SCALAR_SIZE]).is_err());
    }

    #[test]
    #[serial]
    fn test_v1_key_derivation() {
        // the 32-byte secret gives ML-DSA-65 seed = SHA-512("massa/key-v1/ML-DSA-65 seed" ||
        // secret)[..32] and P-384 scalar = SHA-512("massa/key-v1/P-384 secret" ||
        // secret)[..48]; the public key is the ML-DSA-65 key, then the P-384 point
        let secret = [0x2au8; 32];
        let keypair = keypair_of(1, secret);
        assert_eq!(keypair.get_version(), 1);
        assert_eq!(keypair.to_bytes()[1..], secret);
        let public_key = keypair.get_public_key().to_bytes();
        assert_eq!(public_key.len(), 1 + 1952 + 97);
        let derived = |label: &[u8]| {
            let mut data = label.to_vec();
            data.extend_from_slice(&secret);
            aws_lc_rs::digest::digest(&SHA512, &data).as_ref().to_vec()
        };
        let mldsa = PqdsaKeyPair::from_seed(
            &ML_DSA_65_SIGNING,
            &derived(b"massa/key-v1/ML-DSA-65 seed")[..32],
        )
        .unwrap();
        assert_eq!(public_key[1..1 + 1952], *mldsa.public_key().as_ref());
        let point = public_key[1 + 1952..].to_vec();
        assert_eq!(point[0], 0x04, "uncompressed");
        // imported with its public key, which AWS-LC checks against the scalar
        assert!(EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            &derived(b"massa/key-v1/P-384 secret")[..48],
            &point,
        )
        .is_ok());

        // The same 32 bytes directly as an ML-DSA-65 seed give another key: no component of the
        // version 1 key is reused (RFC 10073, Sections 3.1 and 9.3).
        let mldsa_of_secret = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &secret).unwrap();
        assert_ne!(
            *mldsa_of_secret.public_key().as_ref(),
            public_key[1..1 + 1952]
        );
        // and a version 1 key from another secret differs in both components
        let other = keypair_of(1, [0x2b; 32]).get_public_key().to_bytes();
        assert_ne!(other[1..1 + 1952], public_key[1..1 + 1952]);
        assert_ne!(other[1 + 1952..], public_key[1 + 1952..]);
    }

    #[test]
    #[serial]
    fn test_v1_both_components_must_verify() {
        let keypair = KeyPair::generate(1).unwrap();
        let public_key = keypair.get_public_key();
        let hash = Hash::compute_from("Hello World!".as_bytes());
        let other_hash = Hash::compute_from("Hello World?".as_bytes());
        let signature = keypair.sign(&hash).unwrap();
        let bytes = signature.to_bytes();
        let verifies = |hash: &Hash, signature: &[u8]| {
            public_key
                .verify_signature(hash, &Signature::from_bytes(signature).unwrap())
                .is_ok()
        };
        assert!(verifies(&hash, &bytes));

        // one bit flipped in the ML-DSA-65 component (first, middle, last byte), or in the
        // P-384 component (r, s, last byte)
        for index in [1, 1 + 1654, 1 + 3308, 1 + 3309, 1 + 3309 + 48, 1 + 3404] {
            let mut damaged = bytes.clone();
            damaged[index] ^= 0x01;
            assert!(!verifies(&hash, &damaged), "byte {index} damaged");
        }

        // the components of two valid signatures of different messages do not combine
        let other = keypair.sign(&other_hash).unwrap().to_bytes();
        for (mldsa_part, p384_part) in [(&bytes, &other), (&other, &bytes)] {
            let mut mixed = mldsa_part[..1 + 3309].to_vec();
            mixed.extend_from_slice(&p384_part[1 + 3309..]);
            assert!(!verifies(&hash, &mixed));
            assert!(!verifies(&other_hash, &mixed));
        }

        // a key that shares one component only does not verify
        let key = public_key.to_bytes();
        let other_key = KeyPair::generate(1).unwrap().get_public_key().to_bytes();
        for (mldsa_part, p384_part) in [(&key, &other_key), (&other_key, &key)] {
            let mut half = mldsa_part[..1 + 1952].to_vec();
            half.extend_from_slice(&p384_part[1 + 1952..]);
            assert!(PublicKey::from_bytes(&half)
                .unwrap()
                .verify_signature(&hash, &signature)
                .is_err());
        }

        // Stripping: each component taken out on its own verifies nothing elsewhere. The
        // ML-DSA-65 component is a signature of M' with the Label as context: as a pure
        // ML-DSA-65 signature with the empty context it verifies neither M' nor the hash. The
        // P-384 component is one of M', not of the hash.
        let mldsa_key =
            PqdsaVerifier::new(&ParsedPublicKey::new(&ML_DSA_65, &key[1..1 + 1952]).unwrap())
                .unwrap();
        let representative = composite_message_representative(hash.to_bytes(), &[]);
        assert!(mldsa_key
            .verify_with_context(&representative, COMPOSITE_LABEL, &bytes[1..1 + 3309])
            .is_ok());
        assert!(mldsa_key
            .verify(&representative, &bytes[1..1 + 3309])
            .is_err());
        assert!(mldsa_key
            .verify(hash.to_bytes(), &bytes[1..1 + 3309])
            .is_err());
        let p384_key = UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &key[1 + 1952..]);
        assert!(p384_key.verify(&representative, &bytes[1 + 3309..]).is_ok());
        assert!(p384_key
            .verify(hash.to_bytes(), &bytes[1 + 3309..])
            .is_err());

        // a version 0 signature padded to the length of a version 1 one and relabelled does
        // not verify either
        let v0 = KeyPair::generate(0).unwrap();
        let mut relabelled = v0.sign(&hash).unwrap().to_bytes();
        relabelled[0] = 1;
        relabelled.resize(1 + 3405, 0);
        assert!(!verifies(&hash, &relabelled));
    }

    #[test]
    #[serial]
    fn test_v1_public_key_with_an_invalid_p384_component_is_refused() {
        let bytes = KeyPair::generate(1).unwrap().get_public_key().to_bytes();
        let refused = |change: &dyn Fn(&mut [u8])| {
            let mut bytes = bytes.clone();
            change(&mut bytes[1 + 1952..]);
            assert!(PublicKey::from_bytes(&bytes).is_err());
            assert!(PublicKeyDeserializer::new()
                .deserialize::<DeserializeError>(&bytes)
                .is_err());
        };
        // not on the curve
        refused(&|point| point[96] ^= 1);
        // the point at infinity, coordinates out of the field
        refused(&|point| point.fill(0));
        refused(&|point| point[1..].fill(0xff));
        // the other encodings of the same point: compressed, "hybrid" (with its right parity)
        let parity = bytes[1 + 1952 + 96] & 1;
        refused(&|point| point[0] = 0x02 | parity);
        refused(&|point| point[0] = 0x06 | parity);
        // truncated by one byte
        let bytes = KeyPair::generate(1).unwrap().get_public_key().to_bytes();
        assert!(PublicKey::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    /// The cross-check vectors: for each 32-byte secret, the version 1 public key that this
    /// crate and an independent implementation (node:crypto, `test_vectors/sign_with_node.mjs`)
    /// both derive, a signature made here and one made there, both verifying in both.
    const KEY_V1_CROSS_CHECK: &str = include_str!("../test_vectors/mldsa65_p384_cross_check.json");

    #[test]
    #[serial]
    fn test_v1_cross_check_with_node_crypto() {
        let vectors: serde_json::Value = serde_json::from_str(KEY_V1_CROSS_CHECK).unwrap();
        let cases = vectors["cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let field = |name: &str| case[name].as_str().unwrap();
            let keypair = keypair_of(1, from_hex(field("secret")).try_into().unwrap());
            assert_eq!(keypair.to_string(), field("secretKey"));
            let public_key = keypair.get_public_key();
            assert_eq!(to_hex(&public_key.to_bytes()), field("publicKey"));
            assert_eq!(public_key.to_string(), field("publicKeyString"));
            let hash = Hash::compute_from(&from_hex(field("message")));
            assert_eq!(to_hex(hash.to_bytes()), field("hash"));
            assert_eq!(
                to_hex(&composite_message_representative(hash.to_bytes(), &[])),
                field("messageRepresentative")
            );
            for by in ["signatureRust", "signatureNode"] {
                let signature = Signature::from_bytes(&from_hex(field(by))).unwrap();
                assert_eq!(signature.get_version(), 1);
                assert!(
                    public_key.verify_signature(&hash, &signature).is_ok(),
                    "{by} of {}",
                    field("secret")
                );
                // not of another message
                let other = Hash::compute_from(b"another message");
                assert!(public_key.verify_signature(&other, &signature).is_err());
            }
        }
    }

    /// Writes the Rust part of the cross-check vectors, completed by
    /// `test_vectors/sign_with_node.mjs` with its own signatures: `KEY_V1_VECTORS_OUT=<file>
    /// cargo test -p core_signature write_key_v1_cross_check_vectors -- --ignored`.
    #[test]
    #[ignore]
    fn write_key_v1_cross_check_vectors() {
        let out = std::env::var("KEY_V1_VECTORS_OUT").expect("KEY_V1_VECTORS_OUT=<file>");
        let cases: Vec<serde_json::Value> = [
            // the messages are arbitrary bytes: these are the ones the vectors were signed with
            ([0x2au8; 32], &b"key version 1 cross-check"[..]),
            ([0x00u8; 32], &b""[..]),
            (
                core::array::from_fn(|i| i as u8),
                &b"TransferFunds, sender DECC 7, 1 unit"[..],
            ),
        ]
        .into_iter()
        .map(|(secret, message)| {
            let keypair = keypair_of(1, secret);
            let public_key = keypair.get_public_key();
            let hash = Hash::compute_from(message);
            let signature = keypair.sign(&hash).unwrap();
            serde_json::json!({
                "secret": to_hex(&secret),
                "secretKey": keypair.to_string(),
                "publicKey": to_hex(&public_key.to_bytes()),
                "publicKeyString": public_key.to_string(),
                "message": to_hex(message),
                "hash": to_hex(hash.to_bytes()),
                "messageRepresentative":
                    to_hex(&composite_message_representative(hash.to_bytes(), &[])),
                "signatureRust": to_hex(&signature.to_bytes()),
            })
        })
        .collect();
        let vectors = serde_json::json!({
            "about": "Key version 1 (ML-DSA-65 + P-384, the composite of RFC 10073, \
                      id-MLDSA65-ECDSA-P384-SHA512): public keys derived from 32-byte test secrets, and \
                      signatures by core_signature (Rust) and by node:crypto (sign_with_node.mjs). \
                      Test keys only.",
            "cases": cases,
        });
        std::fs::write(&out, serde_json::to_string_pretty(&vectors).unwrap()).unwrap();
    }
}
