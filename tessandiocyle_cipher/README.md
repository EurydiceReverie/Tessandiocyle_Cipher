# TessanDioCyle Cipher — Rust Implementation

![Rust](https://img.shields.io/badge/Rust-1.70+-orange)
![Tests](https://img.shields.io/badge/tests-57-green)

[Build](#build) | [Test](#test) | [CLI](#cli) | [Analysis](#analysis) | [API](#api)

## Features

- Full cipher engine (encrypt/decrypt)
- DDT-optimized S-boxes (DP=0.015625, matches AES)
- Constant-time S-box lookup (cache-safe)
- First-order Boolean masking (power analysis resistance)
- Branchless GF(2^8) operations
- Graph-SPN hybrid structure (32 rounds)
- Dynamic S-box selection (position + round dependent)
- ECB, CBC, CTR modes with PKCS#7 padding
- Comprehensive security analysis suite (6 modules, 57 tests)

## Build

```
cargo build --release
```

## Test

```
cargo test
```

Expected: `test result: ok. 57 passed; 0 failed`

## CLI

```
cargo run --bin cli_test -- "Hello World"
```

Expected output:
```
Key:       6c9e809b4684e499...
Plaintext: Hello World
Encrypted: 0ff34948bc24aa47...
Decrypted: Hello World

Match: YES
CBC mode: PASS
```

## Analysis

```
cargo run --bin analysis_runner
```

Runs 6 suites: basic cryptanalysis, production security, side-channel, graph cipher, formal security, comprehensive cryptanalysis (11 attack types).

## API

```rust
use tessandiocyle_cipher::{TessanDioCyle, Key, Block, ecb_encrypt, ecb_decrypt, cbc_encrypt, cbc_decrypt};

let key = Key::from_bytes(&[0x42u8; 64]);
let cipher = TessanDioCyle::new(&key);

let ct = ecb_encrypt(&key, b"plaintext");
let pt = ecb_decrypt(&key, &ct);

let iv = Block::from_bytes(&[0x00u8; 32]);
let ct_cbc = cbc_encrypt(&key, &iv, b"plaintext");
let pt_cbc = cbc_decrypt(&key, &iv, &ct_cbc);
```

## Implementation Details

| Component | File | Purpose |
|-----------|------|---------|
| Core engine | `cipher.rs` | Encrypt/decrypt, Block/Key types |
| S-box | `sbox.rs` | Branchless GF ops, DDT optimization, masking |
| Mixing | `mixing.rs` | ARX, cross-branch, linear diffusion, DioCyclic |
| Key schedule | `key_schedule.rs` | 512-bit key expansion to 32 round keys |
| Modes | `modes.rs` | ECB, CBC, CTR with PKCS#7 |
| Graph cipher | `graph_cipher.rs` | Graph-SPN hybrid (what C/C++ implement) |
| Analysis | `analysis.rs`, `security_analysis.rs`, etc. | Full cryptanalysis suite |
