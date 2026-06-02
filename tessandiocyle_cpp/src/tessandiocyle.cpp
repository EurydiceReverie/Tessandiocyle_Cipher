/**
 * TessanDioCyle Cipher - C++ Implementation
 */

#include "../include/tessandiocyle.hpp"
#include <algorithm>

namespace tessandiocyle {

// Round constants
static constexpr uint8_t ROUND_CONSTANTS[32] = {
    0x6A, 0x09, 0xE6, 0x67, 0xBB, 0x67, 0xAE, 0x85,
    0x3C, 0x6E, 0xF3, 0x72, 0xA5, 0x4F, 0xF5, 0x3A,
    0x51, 0x0E, 0x52, 0x7F, 0x9B, 0x05, 0x68, 0x8C,
    0x1F, 0x83, 0xD9, 0xAB, 0x5B, 0xE0, 0xCD, 0x19,
};

static constexpr uint8_t NODE_PERMUTATIONS[32][16] = {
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
// S-box optimization
// ============================================================================

static uint64_t prng_next(uint64_t& state) {
    state = state * 6364136223846793005ULL + 1442695040888963407ULL;
    return state;
}

static std::array<uint8_t, 256> generate_random_permutation(uint64_t seed) {
    std::array<uint8_t, 256> perm;
    for (int i = 0; i < 256; i++) perm[i] = static_cast<uint8_t>(i);
    
    uint64_t state = seed;
    for (int i = 255; i > 0; i--) {
        prng_next(state);
        int j = static_cast<int>((state >> 32) % (i + 1));
        std::swap(perm[i], perm[j]);
    }
    return perm;
}

std::array<uint8_t, 256> Cipher::generate_optimized_sbox(uint64_t seed) {
    auto sbox = generate_random_permutation(seed);
    
    // Compute DDT
    uint16_t ddt[256][256] = {};
    for (int diff = 0; diff < 256; diff++) {
        for (int x = 0; x < 256; x++) {
            ddt[diff][sbox[x] ^ sbox[x ^ diff]]++;
        }
    }
    
    auto max_ddt = [&]() -> uint16_t {
        uint16_t m = 0;
        for (int i = 1; i < 256; i++)
            for (int j = 0; j < 256; j++)
                if (ddt[i][j] > m) m = ddt[i][j];
        return m;
    };
    
    uint16_t current_max = max_ddt();
    constexpr uint16_t target = 4;
    constexpr int max_iter = 1000;
    
    for (int iter = 0; iter < max_iter && current_max > target; iter++) {
        uint64_t rng = seed + iter;
        bool improved = false;
        
        for (int attempt = 0; attempt < 200; attempt++) {
            prng_next(rng);
            int a = static_cast<int>((rng >> 32) % 256);
            prng_next(rng);
            int b = static_cast<int>((rng >> 32) % 256);
            if (a == b) continue;
            
            std::swap(sbox[a], sbox[b]);
            
            // Incremental DDT update
            uint16_t new_ddt[256][256];
            std::memcpy(new_ddt, ddt, sizeof(ddt));
            
            for (int d = 0; d < 256; d++) {
                for (int x = 0; x < 256; x++) {
                    int xd = x ^ d;
                    if (x != a && x != b && xd != a && xd != b) continue;
                    
                    uint8_t old_out = sbox[x] ^ sbox[xd]; // Wrong, need old sbox
                    // For simplicity, recompute full DDT
                }
            }
            
            // Recompute full DDT
            uint16_t full_ddt[256][256] = {};
            for (int d = 0; d < 256; d++) {
                for (int x = 0; x < 256; x++) {
                    full_ddt[d][sbox[x] ^ sbox[x ^ d]]++;
                }
            }
            
            uint16_t new_max = 0;
            for (int i = 1; i < 256; i++)
                for (int j = 0; j < 256; j++)
                    if (full_ddt[i][j] > new_max) new_max = full_ddt[i][j];
            
            if (new_max < current_max) {
                std::memcpy(ddt, full_ddt, sizeof(ddt));
                current_max = new_max;
                improved = true;
                break;
            } else {
                std::swap(sbox[a], sbox[b]);
            }
        }
        if (!improved) break;
    }
    
    return sbox;
}

// ============================================================================
// Helper functions
// ============================================================================

static inline uint8_t rol8(uint8_t x, int n) {
    n &= 7;
    return static_cast<uint8_t>((x << n) | (x >> (8 - n)));
}

static uint8_t state_hash(const uint8_t* state) {
    uint8_t h = 0;
    for (int i = 0; i < HALF_NODES; i++) {
        h = rol8(static_cast<uint8_t>(h + state[i]), 3);
        h ^= state[(i + 7) % HALF_NODES];
    }
    return h;
}

static void global_coupling(uint8_t* state) {
    uint8_t h = state_hash(state);
    uint8_t old[HALF_NODES];
    std::memcpy(old, state, HALF_NODES);
    
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t f_hash = rol8(h, i & 7);
        uint8_t g_rot = rol8(old[i], 5);
        state[i] = static_cast<uint8_t>(old[i] ^ f_hash ^ g_rot);
    }
}

static uint8_t bit_interaction(uint8_t x, uint8_t key, uint8_t rotation) {
    uint8_t x1 = rol8(x, rotation);
    uint8_t x2 = rol8(x, (rotation + 3) & 7);
    uint8_t x3 = rol8(x, (rotation + 5) & 7);
    uint8_t t1 = x1 & x2;
    uint8_t t2 = x3 & rol8(x, (rotation + 1) & 7);
    return static_cast<uint8_t>(x ^ t1 ^ t2 ^ key);
}

static void state_fold(uint8_t* state, uint8_t rc) {
    uint8_t old[HALF_NODES];
    std::memcpy(old, state, HALF_NODES);
    
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t fold = 0;
        for (int j = 0; j <= i; j++) fold ^= rol8(old[j], (j + 3) & 7);
        state[i] ^= fold;
    }
    
    std::memcpy(old, state, HALF_NODES);
    for (int i = HALF_NODES - 1; i >= 0; i--) {
        uint8_t fold = 0;
        for (int j = i; j < HALF_NODES; j++) fold ^= rol8(old[j], (j + 5) & 7);
        state[i] ^= fold;
    }
    
    for (int i = 0; i < HALF_NODES; i++) state[i] ^= rol8(rc, i & 7);
}

// ============================================================================
// F-function
// ============================================================================

void Cipher::graph_f_function(uint8_t* output, const uint8_t* input, const RoundKey& rk) {
    uint8_t state[HALF_NODES];
    std::memcpy(state, input, HALF_NODES);
    
    for (int i = 0; i < HALF_NODES; i++)
        state[i] ^= rk.round_constant ^ rk.asymmetry;
    
    for (int i = 0; i < HALF_NODES; i++)
        state[i] = bit_interaction(state[i], rk.key_bytes[i], rk.rotation);
    
    global_coupling(state);
    state_fold(state, rk.round_constant);
    
    const auto& perm = NODE_PERMUTATIONS[rk.perm_index];
    uint8_t new_state[HALF_NODES];
    for (int i = 0; i < HALF_NODES; i++) new_state[perm[i]] = state[i];
    std::memcpy(state, new_state, HALF_NODES);
    
    global_coupling(state);
    state_fold(state, static_cast<uint8_t>(rk.round_constant + 0x55));
    
    // S-box (cache-safe)
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t result = 0;
        for (int j = 0; j < 256; j++) {
            uint8_t mask = static_cast<uint8_t>(0 - ((j ^ state[i]) == 0));
            result |= rk.sbox[j] & mask;
        }
        state[i] = result;
    }
    
    for (int i = 0; i < HALF_NODES; i++) {
        uint8_t result = 0;
        for (int j = 0; j < 256; j++) {
            uint8_t mask = static_cast<uint8_t>(0 - ((j ^ state[i]) == 0));
            result |= rk.sbox[j] & mask;
        }
        state[i] = result;
    }
    
    for (int i = 0; i < HALF_NODES; i++)
        state[i] ^= rol8(rk.round_constant, 3) ^ rol8(rk.asymmetry, 5);
    
    std::memcpy(output, state, HALF_NODES);
}

// ============================================================================
// Cipher implementation
// ============================================================================

Cipher::Cipher(const Key& key) {
    for (size_t round = 0; round < NUM_ROUNDS; round++) {
        auto& rk = round_keys_[round];
        
        rk.rotation = static_cast<uint8_t>((key[(round + 48) % 64] & 0x07) + 1);
        rk.round_constant = ROUND_CONSTANTS[round % 32];
        rk.perm_index = static_cast<uint8_t>(round % 32);
        rk.asymmetry = key[(round + 56) % 64];
        
        for (int i = 0; i < 32; i++)
            rk.key_bytes[i] = key[(round * 2 + i) % 64];
        
        uint64_t seed = 0;
        for (int i = 0; i < 8; i++)
            seed |= static_cast<uint64_t>(key[i]) << (i * 8);
        seed += round * 0x9E3779B97F4A7C15ULL;
        
        auto sbox = generate_optimized_sbox(seed);
        rk.sbox = sbox;
        for (int i = 0; i < 256; i++) rk.sbox_inv[sbox[i]] = static_cast<uint8_t>(i);
    }
}

Block Cipher::encrypt(const Block& plaintext) const {
    uint8_t left[HALF_NODES], right[HALF_NODES];
    std::memcpy(left, plaintext.data(), HALF_NODES);
    std::memcpy(right, plaintext.data() + HALF_NODES, HALF_NODES);
    
    for (size_t round = 0; round < NUM_ROUNDS; round++) {
        uint8_t f_out[HALF_NODES];
        graph_f_function(f_out, right, round_keys_[round]);
        
        uint8_t new_left[HALF_NODES];
        std::memcpy(new_left, right, HALF_NODES);
        
        uint8_t new_right[HALF_NODES];
        for (int i = 0; i < HALF_NODES; i++) new_right[i] = left[i] ^ f_out[i];
        
        std::memcpy(left, new_left, HALF_NODES);
        std::memcpy(right, new_right, HALF_NODES);
    }
    
    Block output;
    std::memcpy(output.data(), left, HALF_NODES);
    std::memcpy(output.data() + HALF_NODES, right, HALF_NODES);
    return output;
}

Block Cipher::decrypt(const Block& ciphertext) const {
    uint8_t left[HALF_NODES], right[HALF_NODES];
    std::memcpy(left, ciphertext.data(), HALF_NODES);
    std::memcpy(right, ciphertext.data() + HALF_NODES, HALF_NODES);
    
    for (int round = NUM_ROUNDS - 1; round >= 0; round--) {
        uint8_t f_out[HALF_NODES];
        graph_f_function(f_out, left, round_keys_[round]);
        
        uint8_t new_right[HALF_NODES];
        std::memcpy(new_right, left, HALF_NODES);
        
        uint8_t new_left[HALF_NODES];
        for (int i = 0; i < HALF_NODES; i++) new_left[i] = right[i] ^ f_out[i];
        
        std::memcpy(left, new_left, HALF_NODES);
        std::memcpy(right, new_right, HALF_NODES);
    }
    
    Block output;
    std::memcpy(output.data(), left, HALF_NODES);
    std::memcpy(output.data() + HALF_NODES, right, HALF_NODES);
    return output;
}

// ============================================================================
// Modes of operation
// ============================================================================

static std::vector<uint8_t> pkcs7_pad(const uint8_t* data, size_t len, size_t block_size) {
    size_t padding = block_size - (len % block_size);
    std::vector<uint8_t> padded(data, data + len);
    padded.insert(padded.end(), padding, static_cast<uint8_t>(padding));
    return padded;
}

static std::vector<uint8_t> pkcs7_unpad(const uint8_t* data, size_t len) {
    if (len == 0) throw std::runtime_error("Empty data");
    uint8_t padding = data[len - 1];
    if (padding == 0 || padding > BLOCK_SIZE || padding > len)
        throw std::runtime_error("Invalid padding");
    for (size_t i = len - padding; i < len; i++)
        if (data[i] != padding) throw std::runtime_error("Invalid padding");
    return std::vector<uint8_t>(data, data + len - padding);
}

std::vector<uint8_t> Cipher::encrypt(const std::vector<uint8_t>& plaintext) const {
    auto padded = pkcs7_pad(plaintext.data(), plaintext.size(), BLOCK_SIZE);
    std::vector<uint8_t> output(padded.size());
    
    for (size_t i = 0; i < padded.size(); i += BLOCK_SIZE) {
        Block block;
        std::memcpy(block.data(), padded.data() + i, BLOCK_SIZE);
        auto ct = encrypt(block);
        std::memcpy(output.data() + i, ct.data(), BLOCK_SIZE);
    }
    return output;
}

std::vector<uint8_t> Cipher::decrypt(const std::vector<uint8_t>& ciphertext) const {
    if (ciphertext.size() % BLOCK_SIZE != 0)
        throw std::runtime_error("Invalid ciphertext length");
    
    std::vector<uint8_t> output(ciphertext.size());
    for (size_t i = 0; i < ciphertext.size(); i += BLOCK_SIZE) {
        Block block;
        std::memcpy(block.data(), ciphertext.data() + i, BLOCK_SIZE);
        auto pt = decrypt(block);
        std::memcpy(output.data() + i, pt.data(), BLOCK_SIZE);
    }
    return pkcs7_unpad(output.data(), output.size());
}

std::vector<uint8_t> Cipher::encrypt_cbc(const std::vector<uint8_t>& plaintext, const Block& iv) const {
    auto padded = pkcs7_pad(plaintext.data(), plaintext.size(), BLOCK_SIZE);
    std::vector<uint8_t> output(padded.size());
    Block prev = iv;
    
    for (size_t i = 0; i < padded.size(); i += BLOCK_SIZE) {
        Block block;
        for (size_t j = 0; j < BLOCK_SIZE; j++)
            block[j] = padded[i + j] ^ prev[j];
        auto ct = encrypt(block);
        std::memcpy(output.data() + i, ct.data(), BLOCK_SIZE);
        prev = ct;
    }
    return output;
}

std::vector<uint8_t> Cipher::decrypt_cbc(const std::vector<uint8_t>& ciphertext, const Block& iv) const {
    if (ciphertext.size() % BLOCK_SIZE != 0)
        throw std::runtime_error("Invalid ciphertext length");
    
    std::vector<uint8_t> output(ciphertext.size());
    Block prev = iv;
    
    for (size_t i = 0; i < ciphertext.size(); i += BLOCK_SIZE) {
        Block block;
        std::memcpy(block.data(), ciphertext.data() + i, BLOCK_SIZE);
        auto pt = decrypt(block);
        for (size_t j = 0; j < BLOCK_SIZE; j++)
            output[i + j] = pt[j] ^ prev[j];
        prev = block;
    }
    return pkcs7_unpad(output.data(), output.size());
}

} // namespace tessandiocyle
