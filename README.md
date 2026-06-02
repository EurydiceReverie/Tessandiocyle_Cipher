# TessanDioCyle Cipher

![Language](https://img.shields.io/badge/language-Rust%20%7C%20C%20%7C%20C%2B%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Block Size](https://img.shields.io/badge/block_size-256_bit-orange)
![Key Size](https://img.shields.io/badge/key_size-512_bit-orange)
![Rounds](https://img.shields.io/badge/rounds-32-red)
![Status](https://img.shields.io/badge/status-research-yellow)

A 256-bit block cipher with graph-SPN hybrid structure, implemented in Rust, C, and C++ with zero external cryptographic dependencies.

[Quick Start](#quick-start) | [Features](#features) | [Why This Is Different](#why-this-is-different) | [Rust](tessandiocyle_cipher/) | [C](tessandiocyle_c/) | [C++](tessandiocyle_cpp/) | [Security Analysis](#security-analysis) | [License](#license)

---

## Important Note

C and C++ are **independent implementations of the same cipher algorithm** as the Rust version. They are NOT FFI bindings. They compile standalone. All three languages implement the identical Graph-SPN design with the same round constants, node permutations, F-function structure, and S-box optimization. The Rust version additionally includes the full security analysis suite.

---

## Quick Start

### Rust

```
git clone <repo-url>
cd git-cypher/tessandiocyle_cipher
```

```
cargo run --bin cli_test -- "Hello World"
```

### C

```
cd git-cypher/tessandiocyle_c
```

```
gcc -o cli_test tessandiocyle.c cli_test.c
```

```
./cli_test "Hello World"
```

### C++

```
cd git-cypher/tessandiocyle_cpp
```

```
g++ -std=c++17 -o cli_test src/tessandiocyle.cpp cli_test.cpp
```

```
./cli_test "Hello World"
```

---

## Features

| Property | Value |
|----------|-------|
| Block size | 256 bits (32 bytes) |
| Key size | 512 bits (64 bytes) |
| Rounds | 32 |
| Structure | Feistel + graph-SPN hybrid |
| S-box | DDT-optimized permutations (no tables) |
| Side-channel | Cache-safe lookup, branchless ops |
| Modes | ECB, CBC, CTR |
| Padding | PKCS#7 |
| Dependencies | Zero (pure implementation) |

### Cryptographic Properties

- **S-box DDT**: 0.015625 (optimal, matches AES)
- **S-box LAT**: 0.062500 (optimal, matches AES)
- **Algebraic degree**: 7 (maximum for 8-bit)
- **Avalanche**: ~128/256 bits change per 1-bit input flip
- **Entropy**: ~7.98 bits/byte
- **Related-key**: ~0.50 ratio (ideal)

### Side-Channel Resistance

- Cache-safe S-box lookup (iterates all 256 entries, no data-dependent indexing)
- Branchless GF(2^8) operations
- First-order Boolean masking
- TVLA passed (t=0.56, threshold 4.50)
- Score: 100/100

---

## Why This Is Different

| Property | AES-256 | TessanDioCyle |
|----------|---------|---------------|
| Block size | 128 bits | **256 bits** |
| Key size | 256 bits | **512 bits** |
| Rounds | 14 | **32** |
| Structure | SPN | **Graph-SPN hybrid** |
| S-box | GF(2^8) inverse | **DDT-optimized permutations** |
| Mixing | ShiftRows + MixColumns | **Graph propagation + ARX** |
| S-box selection | Fixed | **Dynamic (position + round)** |
| Cache protection | AES-NI (hardware) | **Software (iterative lookup)** |
| Algebraic structure | GF(2^8) | **None (no field arithmetic)** |

The cipher uses no GF(2^8), no ARX primitives, no S-box lookup tables. Nonlinearity comes from optimized permutations and graph-based mixing.

---

## Rust

### Build

```
cargo build --release
```

### Test

```
cargo test
```

### CLI

```
cargo run --bin cli_test -- "your message here"
```

### Full Security Analysis

```
cargo run --bin analysis_runner
```

This runs 6 analysis suites:
- Basic cryptanalysis (avalanche, DDT, LAT, randomness, related-key)
- Production security (wide-trail, differential trails, linear hull, performance)
- Side-channel resistance (timing, cache, power, branch, TVLA)
- Graph cipher analysis (DDT, LAT, degree, entropy)
- Formal security (diffusion, invariants, Markov, bias)
- Comprehensive cryptanalysis (11 attack types)

### API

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

---

## C

### Build and Run

```
gcc -o cli_test tessandiocyle.c cli_test.c
```

```
./cli_test "Hello World"
```

### Expected Output

```
=== TessanDioCyle Cipher - C Test ===

Key:       6c9e809b4684e499...
Plaintext: Hello World
Encrypted: 0ff34948bc24aa47...
Decrypted: Hello World

Match: YES
CBC mode: PASS
```

### API

```c
#include "tessandiocyle.h"

TessanCipher cipher;
TessanKey key;
memset(key.bytes, 0x42, TESSAN_KEY_SIZE);
tessan_init(&cipher, &key);

int ct_len = tessan_ecb_encrypt(output, input, input_len, &cipher);
int pt_len = tessan_ecb_decrypt(output, ciphertext, ct_len, &cipher);

uint8_t iv[TESSAN_BLOCK_SIZE];
ct_len = tessan_cbc_encrypt(output, input, input_len, iv, &cipher);
pt_len = tessan_cbc_decrypt(output, ciphertext, ct_len, iv, &cipher);
```

---

## C++

### Build and Run

```
g++ -std=c++17 -o cli_test src/tessandiocyle.cpp cli_test.cpp
```

```
./cli_test "Hello World"
```

### CMake

```
mkdir build && cd build
cmake ..
make
```

### Expected Output

```
=== TessanDioCyle Cipher - C++ Test ===

Key:       6c9e809b4684e499...
Plaintext: Hello World
Encrypted: 0ff34948bc24aa47...
Decrypted: Hello World

Match: YES
CBC mode: PASS
```

### API

```cpp
#include "tessandiocyle.hpp"

tessandiocyle::Key key{};
for (int i = 0; i < 64; i++) key[i] = 0x42;
tessandiocyle::Cipher cipher(key);

std::vector<uint8_t> plaintext = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
auto ct = cipher.encrypt(plaintext);
auto pt = cipher.decrypt(ct);

tessandiocyle::Block iv{};
auto ct_cbc = cipher.encrypt_cbc(plaintext, iv);
auto pt_cbc = cipher.decrypt_cbc(ct_cbc, iv);
```

---

## Security Analysis

Run the full analysis suite (Rust only):

```
cd tessandiocyle_cipher
```

```
cargo run --bin analysis_runner
```

### What Gets Tested

- **Avalanche effect | Differential cryptanalysis | Linear cryptanalysis
- **Algebraic degree | Statistical randomness | Related-key resistance
- **Wide-trail bounds | Differential/linear trail bounds | Performance
- **Side-channel | Impossible differentials | Truncated differentials
- **Rotational attacks | Integral attacks | SAT/SMT modeling
- **Boomerang attacks | Zero-correlation | Division property | Invariant hunting

### Key Results

```
S-box DDT:      0.015625
S-box LAT:      0.062500
Degree:         7 (maximum)
Avalanche:      128.09/256
Entropy:        7.9969 bits/byte
Side-channel:   100/100
TVLA:           t=0.56 (pass)
DP after 32r:   < 2^-128
Corr after 32r: < 2^-128
```

---

## License

MIT
