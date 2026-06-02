/**
 * TessanDioCyle Cipher - C Implementation
 * 
 * A novel 256-bit block cipher with 512-bit key.
 * Graph-SPN hybrid with optimized S-boxes.
 * 
 * No external dependencies. No AES. No GF(2^8) inverse.
 */

#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#define BLOCK_SIZE 32
#define KEY_SIZE 64
#define HALF_NODES 16
#define NUM_ROUNDS 32

typedef struct {
    uint8_t bytes[BLOCK_SIZE];
} Block;

typedef struct {
    uint8_t bytes[KEY_SIZE];
} CipherKey;

typedef struct {
    uint8_t rotation;
    uint8_t round_constant;
    uint8_t perm_index;
    uint8_t asymmetry;
    uint8_t key_bytes[32];
    uint8_t sbox[256];
    uint8_t sbox_inv[256];
} RoundKey;

typedef struct {
    RoundKey round_keys[NUM_ROUNDS];
} CipherState;

// Aliases for header compatibility
typedef CipherKey TessanKey;
typedef CipherState TessanCipher;
typedef Block TessanBlock;

// Round constants (SHA-256 initial hash values)
static const uint8_t ROUND_CONSTANTS[32] = {
    0x6A, 0x09, 0xE6, 0x67, 0xBB, 0x67, 0xAE, 0x85,
    0x3C, 0x6E, 0xF3, 0x72, 0xA5, 0x4F, 0xF5, 0x3A,
    0x51, 0x0E, 0x52, 0x7F, 0x9B, 0x05, 0x68, 0x8C,
    0x1F, 0x83, 0xD9, 0xAB, 0x5B, 0xE0, 0xCD, 0x19,
};

// Node permutations
static const uint8_t NODE_PERMUTATIONS[32][16] = {
    {1,3,5,7,9,11,13,15,0,2,4,6,8,10,12,14},
    {2,5,8,11,14,1,4,7,10,13,0,3,6,9,12,15},
    {4,9,14,3,8,13,2,7,12,1,6,11,0,5,10,15},
    {8,1,10,3,12,5,14,7,0,9,2,11,4,13,6,15},
    {0,7,14,5,12,3,10,1,8,15,6,13,4,11,2,9},
    {1,8,15,6,13,4,11,2,9,0,7,14,5,12,3,10},
    {3,10,1,8,15,6,13,4,11,2,9,0,7,14,5,12},
    {6,13,4,11,2,9,0,7,14,5,12,3,10,1,8,15},
    {12,3,14,5,0,11,2,13,4,15,6,1,8,9,10,7},
    {8,15,6,13,4,11,2,9,0,7,14,5,12,3,10,1},
    {0,9,2,11,4,13,6,15,8,1,10,3,12,5,14,7},
    {2,11,4,13,6,15,8,1,10,3,12,5,14,7,0,9},
    {5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12},
    {10,3,12,5,14,7,0,9,2,11,4,13,6,15,8,1},
    {4,13,6,15,8,1,10,3,12,5,14,7,0,9,2,11},
    {8,1,10,3,12,5,14,7,0,9,2,11,4,13,6,15},
    {0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11},
    {1,6,11,0,5,10,15,4,9,14,3,8,13,2,7,12},
    {2,7,12,1,6,11,0,5,10,15,4,9,14,3,8,13},
    {3,8,13,2,7,12,1,6,11,0,5,10,15,4,9,14},
    {7,14,5,12,3,10,1,8,15,6,13,4,11,2,9,0},
    {14,5,12,3,10,1,8,15,6,13,4,11,2,9,0,7},
    {12,3,10,1,8,15,6,13,4,11,2,9,0,7,14,5},
    {8,15,6,13,4,11,2,9,0,7,14,5,12,3,10,1},
    {0,11,6,13,2,9,14,5,12,3,8,15,10,1,4,7},
    {3,14,9,4,15,10,5,0,11,6,1,12,7,2,13,8},
    {6,1,12,7,2,13,8,3,14,9,4,15,10,5,0,11},
    {12,7,2,13,8,3,14,9,4,15,10,5,0,11,6,1},
    {8,13,2,7,12,1,6,11,0,5,10,15,4,9,14,3},
    {0,9,2,11,4,13,6,15,8,1,10,3,12,5,14,7},
    {5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12},
    {10,3,12,5,14,7,0,9,2,11,4,13,6,15,8,1},
};

// ============================================================================
// PRNG for S-box optimization
// ============================================================================

static uint64_t prng_next(uint64_t *state) {
    *state = (*state) * 6364136223846793005ULL + 1442695040888963407ULL;
    return *state;
}

// ============================================================================
// S-box optimization
// ============================================================================

static void generate_random_permutation(uint8_t *perm, uint64_t seed) {
    for (int i = 0; i < 256; i++) perm[i] = (uint8_t)i;
    
    uint64_t state = seed;
    for (int i = 255; i > 0; i--) {
        prng_next(&state);
        int j = (int)((state >> 32) % (i + 1));
        uint8_t tmp = perm[i];
        perm[i] = perm[j];
        perm[j] = tmp;
    }
}

static void compute_ddt(uint16_t ddt[256][256], const uint8_t *sbox) {
    memset(ddt, 0, 256 * 256 * sizeof(uint16_t));
    for (int diff = 0; diff < 256; diff++) {
        for (int x = 0; x < 256; x++) {
            int x_flip = x ^ diff;
            int out_diff = sbox[x] ^ sbox[x_flip];
            ddt[diff][out_diff]++;
        }
    }
}

static uint16_t max_ddt_entry(const uint16_t ddt[256][256]) {
    uint16_t max_val = 0;
    for (int i = 1; i < 256; i++) {
        for (int j = 0; j < 256; j++) {
            if (ddt[i][j] > max_val) max_val = ddt[i][j];
        }
    }
    return max_val;
}

static void incremental_ddt_update(uint16_t ddt[256][256], const uint8_t *sbox, int a, int b) {
    uint8_t old_a = sbox[a], old_b = sbox[b];
    uint8_t new_a = old_b, new_b = old_a;
    
    for (int d = 0; d < 256; d++) {
        for (int x = 0; x < 256; x++) {
            int x_d = x ^ d;
            if (x != a && x != b && x_d != a && x_d != b) continue;
            
            uint8_t old_out = sbox[x] ^ sbox[x_d];
            ddt[d][old_out] = ddt[d][old_out] > 0 ? ddt[d][old_out] - 1 : 0;
            
            uint8_t sx = (x == a) ? new_a : ((x == b) ? new_b : sbox[x]);
            uint8_t sx_d = (x_d == a) ? new_a : ((x_d == b) ? new_b : sbox[x_d]);
            uint8_t new_out = sx ^ sx_d;
            ddt[d][new_out]++;
        }
    }
}

static void generate_optimized_sbox(uint8_t *sbox, uint8_t *sbox_inv, uint64_t seed) {
    generate_random_permutation(sbox, seed);
    
    uint16_t ddt[256][256];
    compute_ddt(ddt, sbox);
    uint16_t max_ddt = max_ddt_entry(ddt);
    
    uint16_t target = 4;
    int max_iter = 1000;
    
    for (int iter = 0; iter < max_iter && max_ddt > target; iter++) {
        uint64_t rng = seed + iter;
        int improved = 0;
        
        for (int attempt = 0; attempt < 200; attempt++) {
            prng_next(&rng);
            int a = (int)((rng >> 32) % 256);
            prng_next(&rng);
            int b = (int)((rng >> 32) % 256);
            if (a == b) continue;
            
            // Swap
            uint8_t tmp = sbox[a]; sbox[a] = sbox[b]; sbox[b] = tmp;
            
            uint16_t new_ddt[256][256];
            memcpy(new_ddt, ddt, sizeof(new_ddt));
            incremental_ddt_update(new_ddt, sbox, a, b);
            uint16_t new_max = max_ddt_entry(new_ddt);
            
            if (new_max < max_ddt) {
                memcpy(ddt, new_ddt, sizeof(ddt));
                max_ddt = new_max;
                improved = 1;
                break;
            } else {
                // Revert
                tmp = sbox[a]; sbox[a] = sbox[b]; sbox[b] = tmp;
            }
        }
        if (!improved) break;
    }
    
    // Compute inverse
    for (int i = 0; i < 256; i++) sbox_inv[sbox[i]] = (uint8_t)i;
}

// ============================================================================
// Key schedule
// ============================================================================

static uint64_t read_u64_le(const uint8_t *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

void tessan_expand_key(CipherState *state, const CipherKey *key) {
    for (int round = 0; round < NUM_ROUNDS; round++) {
        RoundKey *rk = &state->round_keys[round];
        
        rk->rotation = (key->bytes[(round + 48) % 64] & 0x07) + 1;
        rk->round_constant = ROUND_CONSTANTS[round % 32];
        rk->perm_index = round % 32;
        rk->asymmetry = key->bytes[(round + 56) % 64];
        
        for (int i = 0; i < 32; i++) {
            rk->key_bytes[i] = key->bytes[(round * 2 + i) % 64];
        }
        
        uint64_t seed = read_u64_le(key->bytes) + (uint64_t)round * 0x9E3779B97F4A7C15ULL;
        generate_optimized_sbox(rk->sbox, rk->sbox_inv, seed);
    }
}

// ============================================================================
// F-function
// ============================================================================

static uint8_t state_hash(const uint8_t *state) {
    uint8_t h = 0;
    for (int i = 0; i < HALF_NODES; i++) {
        h = (uint8_t)((h + state[i]) << 3 | (h + state[i]) >> 5);
        h ^= state[(i + 7) % HALF_NODES];
    }
    return h;
}

static void global_coupling(uint8_t *state) {
    uint8_t hash = state_hash(state);
    uint8_t old[HALF_NODES];
    memcpy(old, state, HALF_NODES);
    
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t f_hash = (hash << (i & 7)) | (hash >> (8 - (i & 7)));
        uint8_t g_rot = (old[i] << 5) | (old[i] >> 3);
        state[i] = old[i] ^ f_hash ^ g_rot;
    }
}

static uint8_t bit_interaction(uint8_t x, uint8_t key, uint8_t rotation) {
    uint8_t r1 = rotation;
    uint8_t r2 = (rotation + 3) & 7;
    uint8_t r3 = (rotation + 5) & 7;
    
    uint8_t x1 = (x << r1) | (x >> (8 - r1));
    uint8_t x2 = (x << r2) | (x >> (8 - r2));
    uint8_t x3 = (x << r3) | (x >> (8 - r3));
    
    uint8_t t1 = x1 & x2;
    uint8_t t2 = x3 & ((x << ((rotation + 1) & 7)) | (x >> (8 - ((rotation + 1) & 7))));
    
    return x ^ t1 ^ t2 ^ key;
}

static void state_fold(uint8_t *state, uint8_t rc) {
    uint8_t old[HALF_NODES];
    memcpy(old, state, HALF_NODES);
    
    // Forward fold
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t fold = 0;
        for (int j = 0; j <= i; j++) {
            uint8_t r = (j + 3) & 7;
            fold ^= (old[j] << r) | (old[j] >> (8 - r));
        }
        state[i] ^= fold;
    }
    
    memcpy(old, state, HALF_NODES);
    
    // Backward fold
    for (int i = HALF_NODES - 1; i >= 0; i--) {
        uint8_t fold = 0;
        for (int j = i; j < HALF_NODES; j++) {
            uint8_t r = (j + 5) & 7;
            fold ^= (old[j] << r) | (old[j] >> (8 - r));
        }
        state[i] ^= fold;
    }
    
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t r = i & 7;
        state[i] ^= (rc << r) | (rc >> (8 - r));
    }
}

static void graph_f_function(uint8_t *output, const uint8_t *input, const RoundKey *rk) {
    uint8_t state[HALF_NODES];
    memcpy(state, input, HALF_NODES);
    
    // Pre-mixing
    for (int i = 0; i < HALF_NODES; i++) {
        state[i] ^= rk->round_constant ^ rk->asymmetry;
    }
    
    // Bit interaction
    for (int i = 0; i < HALF_NODES; i++) {
        state[i] = bit_interaction(state[i], rk->key_bytes[i], rk->rotation);
    }
    
    // Global coupling + state fold
    global_coupling(state);
    state_fold(state, rk->round_constant);
    
    // Node permutation
    uint8_t new_state[HALF_NODES];
    const uint8_t *perm = NODE_PERMUTATIONS[rk->perm_index];
    for (int i = 0; i < HALF_NODES; i++) {
        new_state[perm[i]] = state[i];
    }
    memcpy(state, new_state, HALF_NODES);
    
    // More mixing
    global_coupling(state);
    state_fold(state, rk->round_constant + 0x55);
    
    // S-box (cache-safe: access all entries)
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t result = 0;
        uint8_t idx = state[i];
        for (int j = 0; j < 256; j++) {
            uint8_t mask = (uint8_t)(0 - ((j ^ idx) == 0));
            result |= rk->sbox[j] & mask;
        }
        state[i] = result;
    }
    
    // Second S-box application
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t result = 0;
        uint8_t idx = state[i];
        for (int j = 0; j < 256; j++) {
            uint8_t mask = (uint8_t)(0 - ((j ^ idx) == 0));
            result |= rk->sbox[j] & mask;
        }
        state[i] = result;
    }
    
    // Post-mixing
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t rc_rot = (rk->round_constant << 3) | (rk->round_constant >> 5);
        uint8_t asym_rot = (rk->asymmetry << 5) | (rk->asymmetry >> 3);
        state[i] ^= rc_rot ^ asym_rot;
    }
    
    memcpy(output, state, HALF_NODES);
}

// ============================================================================
// Encrypt / Decrypt
// ============================================================================

void tessan_encrypt_block(uint8_t *output, const uint8_t *input, const CipherState *state) {
    uint8_t left[HALF_NODES], right[HALF_NODES];
    memcpy(left, input, HALF_NODES);
    memcpy(right, input + HALF_NODES, HALF_NODES);
    
    for (int round = 0; round < NUM_ROUNDS; round++) {
        uint8_t f_out[HALF_NODES];
        graph_f_function(f_out, right, &state->round_keys[round]);
        
        uint8_t new_left[HALF_NODES];
        memcpy(new_left, right, HALF_NODES);
        
        uint8_t new_right[HALF_NODES];
        for (int i = 0; i < HALF_NODES; i++) {
            new_right[i] = left[i] ^ f_out[i];
        }
        
        memcpy(left, new_left, HALF_NODES);
        memcpy(right, new_right, HALF_NODES);
    }
    
    memcpy(output, left, HALF_NODES);
    memcpy(output + HALF_NODES, right, HALF_NODES);
}

void tessan_decrypt_block(uint8_t *output, const uint8_t *input, const CipherState *state) {
    uint8_t left[HALF_NODES], right[HALF_NODES];
    memcpy(left, input, HALF_NODES);
    memcpy(right, input + HALF_NODES, HALF_NODES);
    
    for (int round = NUM_ROUNDS - 1; round >= 0; round--) {
        uint8_t f_out[HALF_NODES];
        graph_f_function(f_out, left, &state->round_keys[round]);
        
        uint8_t new_right[HALF_NODES];
        memcpy(new_right, left, HALF_NODES);
        
        uint8_t new_left[HALF_NODES];
        for (int i = 0; i < HALF_NODES; i++) {
            new_left[i] = right[i] ^ f_out[i];
        }
        
        memcpy(left, new_left, HALF_NODES);
        memcpy(right, new_right, HALF_NODES);
    }
    
    memcpy(output, left, HALF_NODES);
    memcpy(output + HALF_NODES, right, HALF_NODES);
}

// ============================================================================
// Public API
// ============================================================================

void tessan_init(TessanCipher *cipher, const TessanKey *key) {
    tessan_expand_key(cipher, key);
}

void tessan_encrypt(uint8_t *output, const uint8_t *input, const TessanCipher *cipher) {
    tessan_encrypt_block(output, input, cipher);
}

void tessan_decrypt(uint8_t *output, const uint8_t *input, const TessanCipher *cipher) {
    tessan_decrypt_block(output, input, cipher);
}

static int pkcs7_pad(uint8_t *output, const uint8_t *input, int input_len) {
    int padding = BLOCK_SIZE - (input_len % BLOCK_SIZE);
    memcpy(output, input, input_len);
    for (int i = 0; i < padding; i++) output[input_len + i] = (uint8_t)padding;
    return input_len + padding;
}

static int pkcs7_unpad(uint8_t *output, const uint8_t *input, int input_len) {
    if (input_len == 0) return -1;
    int padding = input[input_len - 1];
    if (padding == 0 || padding > BLOCK_SIZE || padding > input_len) return -1;
    for (int i = input_len - padding; i < input_len; i++) {
        if (input[i] != padding) return -1;
    }
    memcpy(output, input, input_len - padding);
    return input_len - padding;
}

int tessan_ecb_encrypt(uint8_t *output, const uint8_t *input, int input_len, const TessanCipher *cipher) {
    int padded_len = input_len + BLOCK_SIZE;
    uint8_t *padded = (uint8_t *)malloc(padded_len);
    padded_len = pkcs7_pad(padded, input, input_len);
    for (int i = 0; i < padded_len; i += BLOCK_SIZE) tessan_encrypt_block(output + i, padded + i, cipher);
    free(padded);
    return padded_len;
}

int tessan_ecb_decrypt(uint8_t *output, const uint8_t *input, int input_len, const TessanCipher *cipher) {
    if (input_len % BLOCK_SIZE != 0) return -1;
    uint8_t *temp = (uint8_t *)malloc(input_len);
    for (int i = 0; i < input_len; i += BLOCK_SIZE) tessan_decrypt_block(temp + i, input + i, cipher);
    int result = pkcs7_unpad(output, temp, input_len);
    free(temp);
    return result;
}

int tessan_cbc_encrypt(uint8_t *output, const uint8_t *input, int input_len, const uint8_t *iv, const TessanCipher *cipher) {
    int padded_len = input_len + BLOCK_SIZE;
    uint8_t *padded = (uint8_t *)malloc(padded_len);
    padded_len = pkcs7_pad(padded, input, input_len);
    uint8_t prev[BLOCK_SIZE];
    memcpy(prev, iv, BLOCK_SIZE);
    for (int i = 0; i < padded_len; i += BLOCK_SIZE) {
        uint8_t block[BLOCK_SIZE];
        for (int j = 0; j < BLOCK_SIZE; j++) block[j] = padded[i + j] ^ prev[j];
        tessan_encrypt_block(output + i, block, cipher);
        memcpy(prev, output + i, BLOCK_SIZE);
    }
    free(padded);
    return padded_len;
}

int tessan_cbc_decrypt(uint8_t *output, const uint8_t *input, int input_len, const uint8_t *iv, const TessanCipher *cipher) {
    if (input_len % BLOCK_SIZE != 0) return -1;
    uint8_t *temp = (uint8_t *)malloc(input_len);
    uint8_t prev[BLOCK_SIZE];
    memcpy(prev, iv, BLOCK_SIZE);
    for (int i = 0; i < input_len; i += BLOCK_SIZE) {
        uint8_t decrypted[BLOCK_SIZE];
        tessan_decrypt_block(decrypted, input + i, cipher);
        for (int j = 0; j < BLOCK_SIZE; j++) temp[i + j] = decrypted[j] ^ prev[j];
        memcpy(prev, input + i, BLOCK_SIZE);
    }
    int result = pkcs7_unpad(output, temp, input_len);
    free(temp);
    return result;
}
