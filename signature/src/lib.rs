// Copyright (c) 2022 MASSA LABS <info@massa.net>
//! Signature management

#![warn(missing_docs)]
#![warn(unused_crate_dependencies)]
pub mod base58;
mod error;
mod signature_impl;

pub use error::CoreSignatureError;
pub use signature_impl::{
    serialized_sizes, verify_signature_batch, KeyPair, PublicKey, PublicKeyDeserializer,
    PublicKeyV0, SerializedSizes, Signature, SignatureDeserializer, MAX_PUBLIC_KEY_BYTES,
    MAX_SIGNATURE_BYTES, PUBLIC_KEY_REGISTRY_REFERENCE_VERSION,
};
