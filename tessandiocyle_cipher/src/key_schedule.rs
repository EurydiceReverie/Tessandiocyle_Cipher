/// Key schedule for TessanDioCyle Cipher.
///
/// Generates round keys from the 512-bit (64-byte) master key.
///
/// Design principles:
/// - Cyclic expansion: key material is reused with different transformations
/// - Each round gets two 64-bit subkeys (alpha and beta)
/// - Key schedule itself uses ARX operations for diffusion
/// - Round-dependent constants prevent related-key attacks
/// - 32 rounds * 2 subkeys = 64 subkeys total
use crate::mixing::{PHI, ROUND_CONSTANTS};

/// Number of cipher rounds
pub const NUM_ROUNDS: usize = 32;

/// A pair of round subkeys (alpha branch, beta branch)
#[derive(Clone, Copy)]
pub struct RoundKey {
    pub alpha: u64,
    pub beta: u64,
}

/// The full expanded key schedule
pub struct KeySchedule {
    pub round_keys: [RoundKey; NUM_ROUNDS],
}

/// Expand a 64-byte master key into the full key schedule.
///
/// Algorithm:
/// 1. Split master key into 8 x 64-bit words: k[0..8]
/// 2. Initialize a 16-word state array by mixing key words with constants
/// 3. For each round i (0..32):
///    a. Apply ARX diffusion to the state
///    b. Extract round_key.alpha = state[i % 16]
///    c. Extract round_key.beta = state[(i + 8) % 16]
///    d. Mix in round constant and round index
pub fn expand_key(master_key: &[u8; 64]) -> KeySchedule {
    // Step 1: Load key into 8 words
    let mut k = [0u64; 8];
    for i in 0..8 {
        let offset = i * 8;
        k[i] = (master_key[offset] as u64)
            | ((master_key[offset + 1] as u64) << 8)
            | ((master_key[offset + 2] as u64) << 16)
            | ((master_key[offset + 3] as u64) << 24)
            | ((master_key[offset + 4] as u64) << 32)
            | ((master_key[offset + 5] as u64) << 40)
            | ((master_key[offset + 6] as u64) << 48)
            | ((master_key[offset + 7] as u64) << 56);
    }

    // Step 2: Initialize 16-word state with key material and constants
    let mut state = [0u64; 16];
    for i in 0..8 {
        state[i] = k[i] ^ ROUND_CONSTANTS[i];
        state[i + 8] = k[i].wrapping_add(PHI) ^ ROUND_CONSTANTS[i + 8];
    }

    // Initial diffusion pass
    for i in 0..16 {
        state[i] = state[i].wrapping_mul(PHI);
        state[i] ^= state[i] >> 31;
        state[i] = state[i].wrapping_mul(0x779B3F29E1576892);
    }

    // Step 3: Generate round keys
    let mut round_keys = [RoundKey { alpha: 0, beta: 0 }; NUM_ROUNDS];

    for round in 0..NUM_ROUNDS {
        // ARX diffusion on state
        ks_diffusion_round(&mut state, round);

        // FIX 3: Extra mixing layers for better related-key diffusion
        // Rotate and XOR between different state words
        for i in 0..16 {
            state[i] = state[i].rotate_left(17);
            state[i] ^= state[(i + 7) % 16];
            state[i] = state[i].wrapping_add(PHI.wrapping_add(round as u64));
        }

        // Extract subkeys from MORE positions (not just round%16 and round+8%16)
        let idx_alpha = (round * 3 + 5) % 16;
        let idx_beta = (round * 7 + 11) % 16;

        round_keys[round] = RoundKey {
            alpha: state[idx_alpha],
            beta: state[idx_beta],
        };

        // Mix round index aggressively
        state[round % 16] ^= (round as u64).wrapping_mul(PHI);
        state[(round + 1) % 16] = state[(round + 1) % 16].wrapping_add(round as u64);
        state[(round + 3) % 16] ^= state[(round + 5) % 16].rotate_left(31);
    }

    // Final whitening keys stored in last two positions
    // (We use round 31's keys for final key addition)

    KeySchedule { round_keys }
}

/// Key schedule diffusion round.
///
/// Applies a series of ARX operations across the 16-word state
/// to ensure full diffusion of key material.
fn ks_diffusion_round(state: &mut [u64; 16], round: usize) {
    let rc = ROUND_CONSTANTS[round % 32];

    // Column mixing: ARX on pairs
    for i in (0..16).step_by(2) {
        let a = state[i];
        let b = state[i + 1];

        state[i] = a.wrapping_add(b) ^ rc;
        state[i] ^= state[i].rotate_left(13);

        state[i + 1] = b.wrapping_add(state[i]) ^ PHI;
        state[i + 1] ^= state[i + 1].rotate_left(17);
    }

    // Row mixing: XOR with non-adjacent words
    for i in 0..8 {
        state[i] ^= state[(i + 7) % 16].rotate_left(11);
        state[i + 8] ^= state[(i + 3) % 16].rotate_left(19);
    }

    // Diagonal mixing
    let tmp = state[0];
    for i in 0..15 {
        state[i] = state[i].wrapping_add(state[i + 1].rotate_left((i as u32 * 3 + 5) % 64));
    }
    state[15] = state[15].wrapping_add(tmp.rotate_left(23));
}

/// Get the pre-whitening key (first round key addition before rounds begin).
#[inline(always)]
pub fn pre_whitening_key(ks: &KeySchedule) -> &RoundKey {
    &ks.round_keys[0]
}

/// Get the post-whitening key (last round key addition after rounds complete).
#[inline(always)]
pub fn post_whitening_key(ks: &KeySchedule) -> &RoundKey {
    &ks.round_keys[NUM_ROUNDS - 1]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_schedule_deterministic() {
        let key = [0x42u8; 64];
        let ks1 = expand_key(&key);
        let ks2 = expand_key(&key);

        for i in 0..NUM_ROUNDS {
            assert_eq!(ks1.round_keys[i].alpha, ks2.round_keys[i].alpha);
            assert_eq!(ks1.round_keys[i].beta, ks2.round_keys[i].beta);
        }
    }

    #[test]
    fn test_key_schedule_different_keys() {
        let key1 = [0x00u8; 64];
        let key2 = [0xFFu8; 64];

        let ks1 = expand_key(&key1);
        let ks2 = expand_key(&key2);

        // At least some round keys must differ
        let any_differs = (0..NUM_ROUNDS).any(|i| {
            ks1.round_keys[i].alpha != ks2.round_keys[i].alpha
                || ks1.round_keys[i].beta != ks2.round_keys[i].beta
        });
        assert!(any_differs);
    }

    #[test]
    fn test_key_schedule_nonzero() {
        let key = [0x01u8; 64];
        let ks = expand_key(&key);

        // Round keys should not all be zero
        let all_zero = ks.round_keys.iter().all(|rk| rk.alpha == 0 && rk.beta == 0);
        assert!(!all_zero);
    }
}
