# massa_core

Generic libraries shared by the Massa, C-layer and P-layer blockchains.

| Crate | Directory | Purpose |
|-------|-----------|---------|
| `core_serialization` | `serialization` | `Serializer` / `Deserializer` traits and varint, bytes, collection (de)serializers |
| `core_hash` | `hash` | BLAKE3 `Hash` and `HashXof` |
| `core_signature` | `signature` | versioned keys and signatures: Ed25519 (version 0) and the hybrid ML-DSA-65 + ECDSA P-384 (version 1), batch verification |
| `core_time` | `time` | `CoreTime`, unsigned milliseconds since the Unix epoch |
| `core_primitives` | `primitives` | base models: `Slot`, `Amount`, `Address`, `BlockId`, `Operation`, `SecureShare`, `PreHashMap`, `ModelsError`... |
| `core_cipher` | `cipher` | AES-GCM encryption with a PBKDF2-derived key |
| `core_tls` | `tls` | rustls provider with the hybrid X25519 + ML-KEM-768 key exchange first |
| `core_logging` | `logging` | `core_trace!` macro |
| `core_channel` | `channel` | crossbeam channel with prometheus metrics |
| `mockall_wrap` | `mockall-wrap` | test-only proc-macro sharing mockall expectations between clones |

These crates do not depend on any network configuration or on the gRPC protobuf crates: chain
specific code (network constants, blocks, endorsements, gRPC mappings, metrics) stays in each
blockchain repository. A chain whose base models diverge from `core_primitives` keeps its own
version of the module instead of re-exporting it.

## Usage

```toml
[workspace.dependencies]
core_hash = { git = "https://github.com/massalabs/massa_core.git", rev = "<commit>" }
```

To work against a local checkout, add to the blockchain workspace `Cargo.toml`:

```toml
[patch."https://github.com/massalabs/massa_core.git"]
core_hash = { path = "../massa_core/hash" }
```

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --all-features
```
