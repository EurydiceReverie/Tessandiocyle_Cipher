//! # TessanDioCyle Cipher
//!
//! A novel 256-bit block cipher with 512-bit key, designed from scratch
//! with zero external cryptographic dependencies.
//!
//! ## Algorithm Overview
//!
//! **TessanDioCyle** combines three novel design concepts:
//!
//! 1. **Tessellation S-boxes**: A 4x4 grid of key-dependent 8-bit S-boxes
//!    generated via golden-ratio-seeded Fisher-Yates shuffles with inter-cell
//!    diffusion, providing strong nonlinear confusion.
//!
//! 2. **Dual-branch processing**: The 256-bit block is split into two 128-bit
//!    branches (alpha/beta), each containing two 64-bit words. Branches are
//!    processed in parallel and mixed via cross-branch operations.
//!
//! 3. **DioCyclic operations**: A combination of ARX (Add-Rotate-XOR) primitives,
//!    cyclic permutations, and linear diffusion layers that provide bit-level
//!    mixing and timing-attack resistance.
//!
//! ## Security Properties
//!
//! - **Block size**: 256 bits
//! - **Key size**: 512 bits
//! - **Rounds**: 32
//! - **Structure**: Modified SPN with dual-branch cyclic processing
//! - **S-boxes**: Key-dependent tessellation (16 linked S-boxes)
//! - **Diffusion**: Full diffusion within 2 rounds
//! - **Resistance**: Timing attacks (ARX), precomputation (key-dep S-boxes),
//!   slide attacks (round constants)
//!
//! ## Usage
//!
//! ```rust
//! use tessandiocyle_cipher::{TessanDioCyle, Key, Block};
//!
//! // Create cipher instance
//! let key = Key::from_bytes(&[0x42u8; 64]);
//! let cipher = TessanDioCyle::new(&key);
//!
//! // Encrypt a block
//! let plaintext = Block::from_bytes(&[0x01u8; 32]);
//! let ciphertext = cipher.encrypt_block(&plaintext);
//!
//! // Decrypt
//! let decrypted = cipher.decrypt_block(&ciphertext);
//! assert_eq!(plaintext, decrypted);
//! ```
//!
//! ## Modes of Operation
//!
//! The library provides ECB, CBC, and CTR modes:
//!
//! ```rust
//! use tessandiocyle_cipher::{Key, Block, cbc_encrypt, cbc_decrypt};
//!
//! let key = Key::from_bytes(&[0x42u8; 64]);
//! let iv = Block::from_bytes(&[0x33u8; 32]);
//! let plaintext = b"Secret message";
//!
//! let ciphertext = cbc_encrypt(&key, &iv, plaintext);
//! let decrypted = cbc_decrypt(&key, &iv, &ciphertext).unwrap();
//! assert_eq!(plaintext.to_vec(), decrypted);
//! ```

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod analysis;
mod cipher;
pub mod cryptanalysis;
pub mod graph_analysis;
pub mod graph_cipher;
pub mod graph_security;
mod key_schedule;
pub mod mixing;
pub mod modes;
mod sbox;
pub mod security_analysis;
pub mod side_channel;

// Re-export main types
pub use cipher::{Block, Key, TessanDioCyle, BLOCK_SIZE, KEY_SIZE};
pub use key_schedule::{KeySchedule, RoundKey, NUM_ROUNDS};
pub use modes::{
    cbc_decrypt, cbc_encrypt, ctr_decrypt, ctr_encrypt, ctr_process, decrypt_block, ecb_decrypt,
    ecb_encrypt, encrypt_block,
};

#[cfg(test)]
mod integration_tests {
    use super::*;

    #[test]
    fn test_full_encrypt_decrypt_cycle() {
        let key = Key::from_bytes(&[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A,
            0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
            0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
        ]);
        let cipher = TessanDioCyle::new(&key);

        let plaintext = Block::from_bytes(&[
            0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB,
            0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF, 0x00, 0x11,
        ]);

        let ciphertext = cipher.encrypt_block(&plaintext);
        let decrypted = cipher.decrypt_block(&ciphertext);

        assert_eq!(plaintext, decrypted);
        assert_ne!(plaintext.bytes, ciphertext.bytes);
    }

    #[test]
    fn test_cbc_with_real_data() {
        let key = Key::from_bytes(&[0xABu8; 64]);
        let iv = Block::from_bytes(&[0x12u8; 32]);

        let plaintext = b"The TessanDioCyle Cipher is a novel block cipher designed for security research and education.";

        let ciphertext = cbc_encrypt(&key, &iv, plaintext);
        let decrypted = cbc_decrypt(&key, &iv, &ciphertext).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_ctr_stream_mode() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let nonce = Block::from_bytes(&[0x01u8; 32]);

        // Test with non-block-aligned data
        let plaintext = b"Short";

        let ciphertext = ctr_encrypt(&key, &nonce, plaintext);
        assert_eq!(ciphertext.len(), plaintext.len()); // No padding in CTR

        let decrypted = ctr_decrypt(&key, &nonce, &ciphertext);
        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_avalanche_integration() {
        let key = Key::from_bytes(&[0x42u8; 64]);
        let cipher = TessanDioCyle::new(&key);

        let block1 = [0u8; 32];
        let mut block2 = [0u8; 32];
        block2[0] = 0x80; // Flip one bit

        let ct1 = cipher.encrypt_block(&Block::from_bytes(&block1));
        let ct2 = cipher.encrypt_block(&Block::from_bytes(&block2));

        let diff_bits: u32 = ct1
            .bytes
            .iter()
            .zip(ct2.bytes.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();

        // Good cipher should have ~50% bit difference
        assert!(
            diff_bits > 80 && diff_bits < 176,
            "Weak avalanche: {} bits differ",
            diff_bits
        );
    }

    #[test]
    fn test_key_sensitivity() {
        let plaintext = Block::from_bytes(&[0x42u8; 32]);

        let key1 = Key::from_bytes(&[0x00u8; 64]);
        // Change one byte
        let mut key2_bytes = [0x00u8; 64];
        key2_bytes[0] = 0x01;
        let key2 = Key::from_bytes(&key2_bytes);

        let cipher1 = TessanDioCyle::new(&key1);
        let cipher2 = TessanDioCyle::new(&key2);

        let ct1 = cipher1.encrypt_block(&plaintext);
        let ct2 = cipher2.encrypt_block(&plaintext);

        assert_ne!(ct1.bytes, ct2.bytes);
    }
}
