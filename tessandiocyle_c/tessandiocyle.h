/**
 * TessanDioCyle Cipher - C Header
 * 
 * A novel 256-bit block cipher with 512-bit key.
 */

#ifndef TESSANDIOCYLE_H
#define TESSANDIOCYLE_H

#include <stdint.h>

#define TESSAN_BLOCK_SIZE 32
#define TESSAN_KEY_SIZE 64
#define TESSAN_ROUNDS 32

typedef struct {
    uint8_t bytes[TESSAN_BLOCK_SIZE];
} TessanBlock;

typedef struct {
    uint8_t bytes[TESSAN_KEY_SIZE];
} TessanKey;

typedef struct {
    uint8_t rotation;
    uint8_t round_constant;
    uint8_t perm_index;
    uint8_t asymmetry;
    uint8_t key_bytes[32];
    uint8_t sbox[256];
    uint8_t sbox_inv[256];
} TessanRoundKey;

typedef struct {
    TessanRoundKey round_keys[TESSAN_ROUNDS];
} TessanCipher;

/**
 * Initialize cipher with key.
 * Must be called before encrypt/decrypt.
 */
void tessan_init(TessanCipher *cipher, const TessanKey *key);

/**
 * Encrypt a single 256-bit block.
 */
void tessan_encrypt(uint8_t *output, const uint8_t *input, const TessanCipher *cipher);

/**
 * Decrypt a single 256-bit block.
 */
void tessan_decrypt(uint8_t *output, const uint8_t *input, const TessanCipher *cipher);

/**
 * ECB mode encrypt (with PKCS#7 padding).
 * Returns output length.
 */
int tessan_ecb_encrypt(uint8_t *output, const uint8_t *input, int input_len, const TessanCipher *cipher);

/**
 * ECB mode decrypt (with PKCS#7 unpadding).
 * Returns output length, or -1 on error.
 */
int tessan_ecb_decrypt(uint8_t *output, const uint8_t *input, int input_len, const TessanCipher *cipher);

/**
 * CBC mode encrypt (with PKCS#7 padding).
 * iv must be TESSAN_BLOCK_SIZE bytes.
 * Returns output length.
 */
int tessan_cbc_encrypt(uint8_t *output, const uint8_t *input, int input_len, 
                        const uint8_t *iv, const TessanCipher *cipher);

/**
 * CBC mode decrypt (with PKCS#7 unpadding).
 * iv must be TESSAN_BLOCK_SIZE bytes.
 * Returns output length, or -1 on error.
 */
int tessan_cbc_decrypt(uint8_t *output, const uint8_t *input, int input_len,
                        const uint8_t *iv, const TessanCipher *cipher);

#endif // TESSANDIOCYLE_H
