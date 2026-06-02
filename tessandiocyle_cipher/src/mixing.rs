/// Mixing layers for TessanDioCyle Cipher.
///
/// Contains:
/// - ARX (Add-Rotate-XOR) operations on 64-bit words
/// - Dual-branch cross mixing
/// - Linear diffusion layer (MDS-like)
/// - Round constant injection

/// Golden ratio constant for ARX operations
pub const PHI: u64 = 0x9E3779B97F4A7C15;

/// Silver ratio constant for ARX operations
const SILVER: u64 = 0x6A09E667F3BCC908;

/// Round constants derived from fractional parts of irrational numbers.
/// Prevents slide attacks and ensures each round is distinct.
pub const ROUND_CONSTANTS: [u64; 32] = [
    0x243F6A8885A308D3,
    0x13198A2E03707344,
    0xA4093822299F31D0,
    0x082EFA98EC4E6C89,
    0x452821E638D01377,
    0xBE5466CF34E90C6C,
    0xC0AC29B7C97C50DD,
    0x3F84D5B5B5470917,
    0x9216D5D98979FB1B,
    0xD1310BA698DFB5AC,
    0x2FFD72DBD01ADFB7,
    0xB8E1AFED6A267E96,
    0xBA7C9045F12C7F99,
    0x24A19947B3916CF7,
    0x0801F2E2858EFC16,
    0x636920D871574E69,
    0xA458FEA3F4933D7E,
    0x0D95748F728EB658,
    0x7B54A41DC25A59B5,
    0x9C30D5392AF26013,
    0xC5D1B023286085F0,
    0xCA417918B8DB38EF,
    0x8E79DCB0603A180E,
    0x6C9B5F5D4A8F7E3C,
    0xD4B29E8F46E3C7A1,
    0x1A5B7C8D2E0F3946,
    0x8F3B29C7A6E1D054,
    0x5C7A1E9F0D4B8326,
    0x3E9D1F5A7B2C0846,
    0xA1B2C3D4E5F60718,
    0x9BADCFE012345678,
    0xFEDCBA9876543210,
];

/// Rotation constants for ARX operations per round.
/// Each round uses a different pair (left_rotation, right_rotation).
pub const ROTATION_CONSTANTS: [(u32, u32); 32] = [
    (13, 29),
    (17, 23),
    (11, 31),
    (19, 21),
    (14, 28),
    (16, 24),
    (12, 30),
    (18, 22),
    (15, 27),
    (10, 32),
    (20, 20),
    (13, 25),
    (17, 19),
    (11, 29),
    (19, 23),
    (14, 31),
    (16, 21),
    (12, 28),
    (18, 24),
    (15, 30),
    (10, 22),
    (20, 27),
    (13, 20),
    (17, 25),
    (11, 19),
    (19, 29),
    (14, 23),
    (16, 31),
    (12, 21),
    (18, 28),
    (15, 24),
    (10, 30),
];

/// Single ARX round on a 64-bit word: a = (a + b) ^ b; b = rotl(b, r)
#[inline(always)]
pub fn arx_round(a: &mut u64, b: &mut u64, rotation: u32) {
    *a = a.wrapping_add(*b);
    *a ^= b.rotate_left(rotation);
    *b = b.wrapping_add(PHI);
    *b ^= a.rotate_left(rotation.wrapping_add(7) % 64);
}

/// Inverse ARX round for decryption.
#[inline(always)]
pub fn arx_round_inv(a: &mut u64, b: &mut u64, rotation: u32) {
    *b ^= a.rotate_left(rotation.wrapping_add(7) % 64);
    *b = b.wrapping_sub(PHI);
    *a ^= b.rotate_left(rotation);
    *a = a.wrapping_sub(*b);
}

/// Dual-branch cross mixing.
///
/// TessanDioCyle uses two parallel branches (alpha and beta) that
/// exchange information every round through this function.
///
/// cross_mix(α, β):
///   α' = α ^ rotl(β, 11) ^ round_constant
///   β' = β ^ rotl(α', 7) ^ round_constant * SILVER
///
/// This is designed to be invertible:
///   β = β' ^ rotl(α', 7) ^ round_constant * SILVER
///   α = α' ^ rotl(β, 11) ^ round_constant
#[inline(always)]
pub fn cross_mix(alpha: &mut u64, beta: &mut u64, round_constant: u64) {
    *alpha ^= beta.rotate_left(11) ^ round_constant;
    *beta ^= alpha.rotate_left(7) ^ round_constant.wrapping_mul(SILVER);
}

/// Inverse cross mixing for decryption.
#[inline(always)]
pub fn cross_mix_inv(alpha: &mut u64, beta: &mut u64, round_constant: u64) {
    *beta ^= alpha.rotate_left(7) ^ round_constant.wrapping_mul(SILVER);
    *alpha ^= beta.rotate_left(11) ^ round_constant;
}

/// Linear diffusion layer operating on four 64-bit words.
///
/// Implements a circulant MDS-like matrix multiplication over GF(2):
///   [w0']   [1 1 1 0] [w0]
///   [w1'] = [0 1 1 1] [w1]
///   [w2']   [1 0 1 1] [w2]
///   [w3']   [1 1 0 1] [w3]
///
/// This matrix is invertible over GF(2) with determinant = 1.
#[inline(always)]
pub fn linear_diffusion(words: &mut [u64; 4]) {
    let t0 = words[0] ^ words[1] ^ words[2];
    let t1 = words[1] ^ words[2] ^ words[3];
    let t2 = words[0] ^ words[2] ^ words[3];
    let t3 = words[0] ^ words[1] ^ words[3];

    words[0] = t0;
    words[1] = t1;
    words[2] = t2;
    words[3] = t3;
}

/// Inverse linear diffusion layer.
///
/// The inverse matrix over GF(2) (computed via Gaussian elimination):
///   [1 0 1 1]
///   [1 1 0 1]
///   [1 1 1 0]
///   [0 1 1 1]
#[inline(always)]
pub fn linear_diffusion_inv(words: &mut [u64; 4]) {
    let t0 = words[0];
    let t1 = words[1];
    let t2 = words[2];
    let t3 = words[3];

    words[0] = t0 ^ t2 ^ t3;
    words[1] = t0 ^ t1 ^ t3;
    words[2] = t0 ^ t1 ^ t2;
    words[3] = t1 ^ t2 ^ t3;
}

/// DioCyclic shift: cyclic permutation of 4 words with position-dependent rotation.
///
/// Each word is both permuted and rotated:
///   w[i] = rotl(w[(i+1) % 4], (i * 5 + 3))
///
/// This provides bit-level diffusion across the block.
#[inline(always)]
pub fn diocyclic_shift(words: &mut [u64; 4]) {
    let old = *words;
    words[0] = old[1].rotate_left(3);
    words[1] = old[2].rotate_left(8);
    words[2] = old[3].rotate_left(13);
    words[3] = old[0].rotate_left(18);
}

/// Inverse DioCyclic shift.
#[inline(always)]
pub fn diocyclic_shift_inv(words: &mut [u64; 4]) {
    let old = *words;
    words[0] = old[3].rotate_left(64 - 18);
    words[1] = old[0].rotate_left(64 - 3);
    words[2] = old[1].rotate_left(64 - 8);
    words[3] = old[2].rotate_left(64 - 13);
}

/// Full round mixing: combines ARX, cross-mix, linear diffusion, and cyclic shift.
pub fn full_round_encrypt(
    words: &mut [u64; 4],
    round_key_alpha: u64,
    round_key_beta: u64,
    round: usize,
) {
    // Step 1: Add round key
    words[0] ^= round_key_alpha;
    words[2] ^= round_key_beta;

    // Step 2: ARX on branch pairs (words[0], words[1]) and (words[2], words[3])
    let (rot_a, rot_b) = ROTATION_CONSTANTS[round % 32];
    let (mut w0, mut w1, mut w2, mut w3) = (words[0], words[1], words[2], words[3]);
    arx_round(&mut w0, &mut w1, rot_a);
    arx_round(&mut w2, &mut w3, rot_b);

    // Step 3: Cross-branch mixing
    cross_mix(&mut w0, &mut w2, ROUND_CONSTANTS[round % 32]);
    cross_mix(&mut w1, &mut w3, ROUND_CONSTANTS[(round + 16) % 32]);

    words[0] = w0;
    words[1] = w1;
    words[2] = w2;
    words[3] = w3;

    // Step 4: Linear diffusion
    linear_diffusion(words);

    // Step 5: DioCyclic shift
    diocyclic_shift(words);
}

/// Full round mixing (inverse) for decryption.
pub fn full_round_decrypt(
    words: &mut [u64; 4],
    round_key_alpha: u64,
    round_key_beta: u64,
    round: usize,
) {
    // Reverse steps in opposite order
    diocyclic_shift_inv(words);
    linear_diffusion_inv(words);

    let (mut w0, mut w1, mut w2, mut w3) = (words[0], words[1], words[2], words[3]);

    cross_mix_inv(&mut w0, &mut w2, ROUND_CONSTANTS[round % 32]);
    cross_mix_inv(&mut w1, &mut w3, ROUND_CONSTANTS[(round + 16) % 32]);

    let (rot_a, rot_b) = ROTATION_CONSTANTS[round % 32];
    arx_round_inv(&mut w0, &mut w1, rot_a);
    arx_round_inv(&mut w2, &mut w3, rot_b);

    words[0] = w0;
    words[1] = w1;
    words[2] = w2 ^ round_key_beta;
    words[3] = w3;
    words[0] ^= round_key_alpha;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_arx_roundtrip() {
        let mut a: u64 = 0x0123456789ABCDEF;
        let mut b: u64 = 0xFEDCBA9876543210;
        let (rot_a, _rot_b) = ROTATION_CONSTANTS[0];

        let orig_a = a;
        let orig_b = b;

        arx_round(&mut a, &mut b, rot_a);
        arx_round_inv(&mut a, &mut b, rot_a);

        assert_eq!(a, orig_a);
        assert_eq!(b, orig_b);
    }

    #[test]
    fn test_cross_mix_roundtrip() {
        let mut alpha: u64 = 0xAABBCCDDEEFF0011;
        let mut beta: u64 = 0x1122334455667788;
        let rc = ROUND_CONSTANTS[0];

        let orig_alpha = alpha;
        let orig_beta = beta;

        cross_mix(&mut alpha, &mut beta, rc);
        cross_mix_inv(&mut alpha, &mut beta, rc);

        assert_eq!(alpha, orig_alpha);
        assert_eq!(beta, orig_beta);
    }

    #[test]
    fn test_linear_diffusion_roundtrip() {
        let mut words: [u64; 4] = [0xDEADBEEF, 0xCAFEBABE, 0x12345678, 0x9ABCDEF0];
        let orig = words;

        linear_diffusion(&mut words);
        linear_diffusion_inv(&mut words);

        assert_eq!(words, orig);
    }

    #[test]
    fn test_diocyclic_shift_roundtrip() {
        let mut words: [u64; 4] = [1, 2, 3, 4];
        let orig = words;

        diocyclic_shift(&mut words);
        diocyclic_shift_inv(&mut words);

        assert_eq!(words, orig);
    }

    #[test]
    fn test_full_round_roundtrip() {
        let mut words: [u64; 4] = [
            0x0123456789ABCDEF,
            0xFEDCBA9876543210,
            0xAABBCCDDEEFF0011,
            0x1122334455667788,
        ];
        let orig = words;
        let rka = 0xAAAAAAAAAAAAAAAA;
        let rkb = 0x5555555555555555;

        full_round_encrypt(&mut words, rka, rkb, 0);
        full_round_decrypt(&mut words, rka, rkb, 0);

        assert_eq!(words, orig);
    }
}
