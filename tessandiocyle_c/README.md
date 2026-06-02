# TessanDioCyle Cipher — C Implementation

![C](https://img.shields.io/badge/C-C99+-blue)
![Deps](https://img.shields.io/badge/dependencies-zero-green)

[Build](#build) | [CLI](#cli) | [API](#api) | [Expected Output](#expected-output)

## Features

- Graph-SPN hybrid cipher (32-round Feistel)
- DDT-optimized S-boxes
- ECB and CBC modes with PKCS#7 padding
- Zero external dependencies
- ~490 lines of C

## Build

```
gcc -o cli_test tessandiocyle.c cli_test.c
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

```c
#include "tessandiocyle.h"

TessanCipher cipher;
TessanKey key;
memset(key.bytes, 0x42, TESSAN_KEY_SIZE);
tessan_init(&cipher, &key);

// ECB
int ct_len = tessan_ecb_encrypt(output, input, input_len, &cipher);
int pt_len = tessan_ecb_decrypt(output, ciphertext, ct_len, &cipher);

// CBC
uint8_t iv[TESSAN_BLOCK_SIZE];
ct_len = tessan_cbc_encrypt(output, input, input_len, iv, &cipher);
pt_len = tessan_cbc_decrypt(output, ciphertext, ct_len, iv, &cipher);
```

## Types

- `TessanKey` — 64-byte key
- `TessanBlock` — 32-byte block
- `TessanCipher` — cipher state (round keys + S-boxes)
