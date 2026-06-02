use crate::key_schedule::{self, KeySchedule, NUM_ROUNDS};
use crate::mixing;
/// Core TessanDioCyle Cipher engine.
///
/// Block size: 256 bits (32 bytes)
/// Key size: 512 bits (64 bytes)
/// Rounds: 32
///
/// Structure: Modified SPN with dual-branch cyclic processing
///
/// Each round:
///   1. S-box substitution (tessellation-based, key-dependent)
///   2. Full mixing round (ARX + cross-mix + linear diffusion + cyclic shift)
///   3. Round key injection
///
/// The cipher uses:
/// - Tessellation S-boxes for nonlinear confusion
/// - ARX operations for timing-attack resistance
/// - Dual-branch processing (alpha/beta) for parallelism
/// - DioCyclic shifts for bit-level diffusion
use crate::sbox::{self, Tessellation, TESSERA_COUNT};

/// Block size in bytes
pub const BLOCK_SIZE: usize = 32;

/// Key size in bytes
pub const KEY_SIZE: usize = 64;

/// A 256-bit cipher block
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub bytes: [u8; BLOCK_SIZE],
}

/// A 512-bit cipher key
#[derive(Clone, Copy, Debug)]
pub struct Key {
    pub bytes: [u8; KEY_SIZE],
}

/// The TessanDioCyle Cipher instance
pub struct TessanDioCyle {
    key_schedule: KeySchedule,
    tessellation: Tessellation,
    inv_tessellation: Tessellation,
    /// S-box parameters for on-the-fly constant-time computation
    sbox_params: [(u16, u8); TESSERA_COUNT],
    key_bytes: [u8; KEY_SIZE],
}

impl Block {
    /// Create a block from a byte slice (must be exactly 32 bytes).
    pub fn from_bytes(bytes: &[u8; BLOCK_SIZE]) -> Self {
        Block { bytes: *bytes }
    }

    /// Get the bytes as a slice.
    pub fn as_bytes(&self) -> &[u8; BLOCK_SIZE] {
        &self.bytes
    }

    /// Get mutable access to bytes.
    pub fn as_mut(&mut self) -> &mut [u8; BLOCK_SIZE] {
        &mut self.bytes
    }

    /// Convert block to four u64 words (little-endian).
    fn to_words(&self) -> [u64; 4] {
        let mut words = [0u64; 4];
        for i in 0..4 {
            let offset = i * 8;
            words[i] = (self.bytes[offset] as u64)
                | ((self.bytes[offset + 1] as u64) << 8)
                | ((self.bytes[offset + 2] as u64) << 16)
                | ((self.bytes[offset + 3] as u64) << 24)
                | ((self.bytes[offset + 4] as u64) << 32)
                | ((self.bytes[offset + 5] as u64) << 40)
                | ((self.bytes[offset + 6] as u64) << 48)
                | ((self.bytes[offset + 7] as u64) << 56);
        }
        words
    }

    /// Convert four u64 words back to block bytes (little-endian).
    fn from_words(words: &[u64; 4]) -> Self {
        let mut bytes = [0u8; BLOCK_SIZE];
        for i in 0..4 {
            let offset = i * 8;
            let w = words[i];
            bytes[offset] = (w & 0xFF) as u8;
            bytes[offset + 1] = ((w >> 8) & 0xFF) as u8;
            bytes[offset + 2] = ((w >> 16) & 0xFF) as u8;
            bytes[offset + 3] = ((w >> 24) & 0xFF) as u8;
            bytes[offset + 4] = ((w >> 32) & 0xFF) as u8;
            bytes[offset + 5] = ((w >> 40) & 0xFF) as u8;
            bytes[offset + 6] = ((w >> 48) & 0xFF) as u8;
            bytes[offset + 7] = ((w >> 56) & 0xFF) as u8;
        }
        Block { bytes }
    }

    /// XOR this block with another block.
    pub fn xor(&self, other: &Block) -> Block {
        let mut result = [0u8; BLOCK_SIZE];
        for i in 0..BLOCK_SIZE {
            result[i] = self.bytes[i] ^ other.bytes[i];
        }
        Block { bytes: result }
    }
}

impl Key {
    /// Create a key from a byte slice (must be exactly 64 bytes).
    pub fn from_bytes(bytes: &[u8; KEY_SIZE]) -> Self {
        Key { bytes: *bytes }
    }

    /// Get the bytes as a slice.
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }
}

impl TessanDioCyle {
    /// Create a new cipher instance with the given key.
    ///
    /// This expands the key and generates the tessellation S-boxes.
    /// Call this once and reuse the instance for multiple encrypt/decrypt operations.
    pub fn new(key: &Key) -> Self {
        let key_schedule = key_schedule::expand_key(&key.bytes);
        let tessellation = sbox::generate_tessellation(&key.bytes);
        let inv_tessellation = sbox::invert_tessellation(&tessellation);

        // Pre-compute S-box parameters for on-the-fly constant-time lookup
        let mut sbox_params = [(0u16, 0u8); TESSERA_COUNT];
        for idx in 0..TESSERA_COUNT {
            sbox_params[idx] = sbox::get_sbox_params(&key.bytes, idx);
        }

        TessanDioCyle {
            key_schedule,
            tessellation,
            inv_tessellation,
            sbox_params,
            key_bytes: key.bytes,
        }
    }

    /// Encrypt a single block.
    pub fn encrypt_block(&self, plaintext: &Block) -> Block {
        let mut words = plaintext.to_words();

        // Pre-whitening: XOR with first round key
        let rk0 = &self.key_schedule.round_keys[0];
        words[0] ^= rk0.alpha;
        words[1] ^= rk0.beta;
        words[2] ^= rk0.alpha.rotate_left(17);
        words[3] ^= rk0.beta.rotate_left(31);

        // Apply S-box substitution (round 0)
        self.apply_sbox_encrypt(&mut words, 0);

        // Main rounds
        for round in 0..NUM_ROUNDS {
            // Full mixing round
            let rk = &self.key_schedule.round_keys[round];
            mixing::full_round_encrypt(&mut words, rk.alpha, rk.beta, round);

            // S-box substitution (except last round)
            if round < NUM_ROUNDS - 1 {
                self.apply_sbox_encrypt(&mut words, round + 1);
            }
        }

        // Post-whitening: XOR with last round key
        let rk_last = &self.key_schedule.round_keys[NUM_ROUNDS - 1];
        words[0] ^= rk_last.alpha;
        words[1] ^= rk_last.beta;
        words[2] ^= rk_last.alpha.rotate_left(17);
        words[3] ^= rk_last.beta.rotate_left(31);

        Block::from_words(&words)
    }

    /// Decrypt a single block.
    pub fn decrypt_block(&self, ciphertext: &Block) -> Block {
        let mut words = ciphertext.to_words();

        // Reverse post-whitening
        let rk_last = &self.key_schedule.round_keys[NUM_ROUNDS - 1];
        words[0] ^= rk_last.alpha;
        words[1] ^= rk_last.beta;
        words[2] ^= rk_last.alpha.rotate_left(17);
        words[3] ^= rk_last.beta.rotate_left(31);

        // Main rounds (reverse)
        for round in (0..NUM_ROUNDS).rev() {
            // S-box substitution (except last round, which is first in reverse)
            if round < NUM_ROUNDS - 1 {
                self.apply_sbox_decrypt(&mut words, round + 1);
            }

            // Full mixing round (inverse)
            let rk = &self.key_schedule.round_keys[round];
            mixing::full_round_decrypt(&mut words, rk.alpha, rk.beta, round);
        }

        // Reverse S-box substitution (round 0)
        self.apply_sbox_decrypt(&mut words, 0);

        // Reverse pre-whitening
        let rk0 = &self.key_schedule.round_keys[0];
        words[0] ^= rk0.alpha;
        words[1] ^= rk0.beta;
        words[2] ^= rk0.alpha.rotate_left(17);
        words[3] ^= rk0.beta.rotate_left(31);

        Block::from_words(&words)
    }

    /// Apply tessellation S-boxes to words (encryption direction).
    /// CONSTANT-TIME + MASKED: on-the-fly GF(2^8) with first-order masking.
    fn apply_sbox_encrypt(&self, words: &mut [u64; 4], round: usize) {
        for word_idx in 0..4 {
            let w = words[word_idx];
            let mut result = 0u64;
            for byte_idx in 0..8 {
                let byte = ((w >> (byte_idx * 8)) & 0xFF) as u8;
                let pos = word_idx * 8 + byte_idx;
                let sbox_idx = (pos.wrapping_add(round * 3)) % TESSERA_COUNT;
                let (d, constant) = self.sbox_params[sbox_idx];
                let substituted = sbox::sbox_lookup_ct(byte, d, constant);
                result |= (substituted as u64) << (byte_idx * 8);
            }
            words[word_idx] = result;
        }
    }

    fn apply_sbox_decrypt(&self, words: &mut [u64; 4], round: usize) {
        for word_idx in 0..4 {
            let w = words[word_idx];
            let mut result = 0u64;
            for byte_idx in 0..8 {
                let byte = ((w >> (byte_idx * 8)) & 0xFF) as u8;
                let pos = word_idx * 8 + byte_idx;
                let sbox_idx = (pos.wrapping_add(round * 3)) % TESSERA_COUNT;
                let (d, constant) = self.sbox_params[sbox_idx];
                let substituted = sbox::inv_sbox_lookup_ct(byte, d, constant);
                result |= (substituted as u64) << (byte_idx * 8);
            }
            words[word_idx] = result;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_single_block() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let cipher = TessanDioCyle::new(&key);

        let plaintext = Block::from_bytes(&[0x01u8; 32]);
        let ciphertext = cipher.encrypt_block(&plaintext);
        let decrypted = cipher.decrypt_block(&ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn test_encrypt_changes_plaintext() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let cipher = TessanDioCyle::new(&key);

        let plaintext = Block::from_bytes(&[0x01u8; 32]);
        let ciphertext = cipher.encrypt_block(&plaintext);

        assert_ne!(plaintext.bytes, ciphertext.bytes);
    }

    #[test]
    fn test_avalanche_effect() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let cipher = TessanDioCyle::new(&key);

        let block1 = Block::from_bytes(&[0x00u8; 32]);
        let mut block2_bytes = [0x00u8; 32];
        block2_bytes[0] = 0x01;
        let block2 = Block::from_bytes(&block2_bytes);

        let ct1 = cipher.encrypt_block(&block1);
        let ct2 = cipher.encrypt_block(&block2);

        let diff_bits: u32 = ct1
            .bytes
            .iter()
            .zip(ct2.bytes.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();

        // Should have roughly 50% different bits (128 out of 256)
        assert!(
            diff_bits > 64 && diff_bits < 192,
            "Poor avalanche: {} bits differ",
            diff_bits
        );
    }

    #[test]
    fn test_different_keys_produce_different_ciphertext() {
        let key1 = Key::from_bytes(&[0x00u8; 64]);
        let key2 = Key::from_bytes(&[0xFFu8; 64]);

        let cipher1 = TessanDioCyle::new(&key1);
        let cipher2 = TessanDioCyle::new(&key2);

        let plaintext = Block::from_bytes(&[0x42u8; 32]);

        let ct1 = cipher1.encrypt_block(&plaintext);
        let ct2 = cipher2.encrypt_block(&plaintext);

        assert_ne!(ct1.bytes, ct2.bytes);
    }

    #[test]
    fn test_block_word_conversion() {
        let bytes = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20,
        ];

        let block = Block::from_bytes(&bytes);
        let words = block.to_words();
        let recovered = Block::from_words(&words);

        assert_eq!(block, recovered);
    }
}
