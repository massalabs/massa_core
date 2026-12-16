//! Copyright (c) 2022 MASSA LABS <info@massa.net>
//! Base data structures shared by the chains: slots, amounts, addresses, operations...
//!
//! Chain-specific models (network constants, blocks, endorsements, gRPC mapping) stay in each
//! chain's own models crate, which re-exports these modules.
#![warn(missing_docs)]
#![warn(unused_crate_dependencies)]

/// active blocks related structures
pub mod active_block;
/// address related structures
pub mod address;
/// amount related structures
pub mod amount;
/// block-related structure: block_id
pub mod block_id;
/// bytecode structures
pub mod bytecode;
/// clique
pub mod clique;
/// various structures
pub mod composite;
/// datastore serialization / deserialization
pub mod datastore;
/// models error
pub mod error;
/// execution related structures
pub mod execution;
/// ledger related structures
pub mod ledger;
/// node related structure
pub mod node;
/// operations
pub mod operation;
/// identity of a node on the peer-to-peer network
pub mod peer_id;
/// pre-hashed trait, for hash less hashmap/set
pub mod prehash;
/// rolls
pub mod rolls;
/// trait for [core_signature::Signature] secured data-structs
pub mod secure_share;
/// serialization
pub mod serialization;
/// slots
pub mod slot;
/// various statistics
pub mod stats;
/// bootstrap streaming cursor
pub mod streaming_step;
/// management of the relation between time and slots
pub mod timeslots;
/// types
pub mod types;
