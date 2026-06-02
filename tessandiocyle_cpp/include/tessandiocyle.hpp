/**
 * TessanDioCyle Cipher - C++ Header
 * 
 * A novel 256-bit block cipher with 512-bit key.
 * Graph-SPN hybrid with optimized S-boxes.
 */

#pragma once

#include <array>
#include <vector>
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace tessandiocyle {

constexpr size_t BLOCK_SIZE = 32;
constexpr size_t KEY_SIZE = 64;
constexpr size_t HALF_NODES = 16;
constexpr size_t NUM_ROUNDS = 32;

using Block = std::array<uint8_t, BLOCK_SIZE>;
using Key = std::array<uint8_t, KEY_SIZE>;

struct RoundKey {
    uint8_t rotation;
    uint8_t round_constant;
    uint8_t perm_index;
    uint8_t asymmetry;
    std::array<uint8_t, 32> key_bytes;
    std::array<uint8_t, 256> sbox;
    std::array<uint8_t, 256> sbox_inv;
};

class Cipher {
public:
    explicit Cipher(const Key& key);
    
    Block encrypt(const Block& plaintext) const;
    Block decrypt(const Block& ciphertext) const;
    
    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& plaintext) const;
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& ciphertext) const;
    
    std::vector<uint8_t> encrypt_cbc(const std::vector<uint8_t>& plaintext, const Block& iv) const;
    std::vector<uint8_t> decrypt_cbc(const std::vector<uint8_t>& ciphertext, const Block& iv) const;

private:
    std::array<RoundKey, NUM_ROUNDS> round_keys_;
    
    static std::array<uint8_t, 256> generate_optimized_sbox(uint64_t seed);
    static void graph_f_function(uint8_t* output, const uint8_t* input, const RoundKey& rk);
};

} // namespace tessandiocyle
