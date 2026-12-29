// Copyright (c) 2022 MASSA LABS <info@massa.net>
//! Hash management crate

#![warn(missing_docs)]
#![warn(unused_crate_dependencies)]
pub use error::CoreHashError;
pub use settings::HASH_SIZE_BYTES;
pub use settings::HASH_XOF_SIZE_BYTES;

mod base58;
mod error;
mod hash;
mod hash_xof;
pub use base58::{decode_bs58_check, max_bs58_text_length, MAX_ID_BYTES};
pub use hash::*;
pub use hash_xof::*;
mod settings;
