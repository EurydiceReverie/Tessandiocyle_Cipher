# TessanDioCyle Cipher — C++ Implementation

![C++](https://img.shields.io/badge/C%2B%2B-17+-blue)
![Deps](https://img.shields.io/badge/dependencies-zero-green)

[Build](#build) | [CMake](#cmake) | [CLI](#cli) | [API](#api) | [Expected Output](#expected-output)

## Features

- Graph-SPN hybrid cipher (32-round Feistel)
- DDT-optimized S-boxes
- ECB and CBC modes with PKCS#7 padding
- Zero external dependencies
- C++17, self-contained

## Build

```
g++ -std=c++17 -o cli_test src/tessandiocyle.cpp cli_test.cpp
```

## CMake

```
mkdir build && cd build
cmake ..
make
```

## CLI

```
./cli_test "Hello World"
```

## Expected Output

```
Key:       6c9e809b4684e499...
Plaintext: Hello World
Encrypted: 0ff34948bc24aa47...
Decrypted: Hello World

Match: YES
CBC mode: PASS
```

## API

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

## Types

- `tessandiocyle::Key` — 64-byte key (std::array)
- `tessandiocyle::Block` — 32-byte block (std::array)
- `tessandiocyle::Cipher` — cipher class with encrypt/decrypt
