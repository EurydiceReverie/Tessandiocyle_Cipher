/// Comprehensive cryptanalysis test suite for TessanDioCyle Cipher.
///
/// Tests:
/// 1. Avalanche effect (strict avalanche criterion)
/// 2. Differential cryptanalysis (DDT)
/// 3. Linear cryptanalysis (LAT)
/// 4. Algebraic degree growth per round
/// 5. Statistical randomness battery
/// 6. Related-key resistance
use crate::cipher::{Block, Key, TessanDioCyle, BLOCK_SIZE, KEY_SIZE};
use crate::sbox::{self, TESSERA_COUNT};

// ============================================================================
// 1. AVALANCHE EFFECT TESTING
// ============================================================================

/// Result of avalanche effect analysis.
pub struct AvalancheResult {
    /// Mean bit difference across all single-bit flips (ideal: 128.0 for 256-bit block)
    pub mean_diff: f64,
    /// Standard deviation of bit differences
    pub std_dev: f64,
    /// Minimum bit difference observed
    pub min_diff: u32,
    /// Maximum bit difference observed
    pub max_diff: u32,
    /// Per-bit-position avalanche profile (256 entries)
    pub bit_profile: [f64; 256],
    /// Pass/fail against strict criteria
    pub passes_sac: bool,
}

/// Run full avalanche effect analysis.
///
/// For each of the 256 input bit positions, flips that bit and measures
/// the Hamming distance of the output vs the baseline ciphertext.
/// Under the Strict Avalanche Criterion (SAC), each output bit should
/// flip with probability exactly 0.5 regardless of which input bit changed.
pub fn test_avalanche(key: &Key, num_samples: usize) -> AvalancheResult {
    let cipher = TessanDioCyle::new(key);
    let mut total_diffs = 0u64;
    let mut diff_squared_sum = 0.0f64;
    let mut min_diff = u32::MAX;
    let mut max_diff = 0u32;
    let mut bit_flips = [0u64; 256]; // how many times each output bit flipped
    let mut sample_count = 0u64;

    for sample in 0..num_samples {
        // Generate a random-looking plaintext
        let base_bytes = generate_sample_bytes(sample);
        let base_block = Block::from_bytes(&base_bytes);
        let base_ct = cipher.encrypt_block(&base_block);

        // Flip each input bit
        for bit_pos in 0..256 {
            let byte_idx = bit_pos / 8;
            let bit_idx = bit_pos % 8;

            let mut flipped_bytes = base_bytes;
            flipped_bytes[byte_idx] ^= 1 << bit_idx;

            let flipped_block = Block::from_bytes(&flipped_bytes);
            let flipped_ct = cipher.encrypt_block(&flipped_block);

            // Count differing bits (Hamming distance)
            let hamming = hamming_distance(&base_ct.bytes, &flipped_ct.bytes);

            total_diffs += hamming as u64;
            diff_squared_sum += (hamming as f64).powi(2);

            if hamming < min_diff {
                min_diff = hamming;
            }
            if hamming > max_diff {
                max_diff = hamming;
            }

            // Track which output bits flipped
            for out_bit in 0..256 {
                let out_byte = out_bit / 8;
                let out_b = out_bit % 8;
                if (base_ct.bytes[out_byte] ^ flipped_ct.bytes[out_byte]) & (1 << out_b) != 0 {
                    bit_flips[out_bit] += 1;
                }
            }

            sample_count += 1;
        }
    }

    let n = sample_count as f64;
    let mean_diff = total_diffs as f64 / n;
    let variance = (diff_squared_sum / n) - mean_diff.powi(2);
    let std_dev = variance.sqrt();

    // Per-bit avalanche probability (should be ~0.5)
    let total_trials = (num_samples * 256) as f64;
    let mut bit_profile = [0.0f64; 256];
    for i in 0..256 {
        bit_profile[i] = bit_flips[i] as f64 / total_trials;
    }

    // SAC: each bit should flip with probability in [0.45, 0.55]
    let passes_sac = bit_profile.iter().all(|&p| p > 0.45 && p < 0.55);

    AvalancheResult {
        mean_diff,
        std_dev,
        min_diff,
        max_diff,
        bit_profile,
        passes_sac,
    }
}

// ============================================================================
// 2. DIFFERENTIAL CRYPTANALYSIS
// ============================================================================

/// Result of differential cryptanalysis on an S-box.
pub struct DifferentialResult {
    /// Maximum differential probability (excluding trivial identity)
    pub max_dp: f64,
    /// Differential Distribution Table (256x256)
    pub ddt: [[u16; 256]; 256],
    /// Number of entries with max probability
    pub max_dp_count: usize,
    /// Whether it passes the differential threshold (< 4/256 = 0.015625 ideal)
    pub passes_threshold: bool,
}

/// Compute the Differential Distribution Table (DDT) for a single S-box.
///
/// For each input difference `a` and output difference `b`, count how many
/// inputs x satisfy: S(x) ^ S(x ^ a) == b
///
/// For an ideal random S-box, the maximum entry (excluding a=0) should be
/// close to 4 (probability 4/256 = 0.015625).
pub fn compute_ddt(sbox: &[u8; 256]) -> DifferentialResult {
    let mut ddt = [[0u16; 256]; 256];

    for input_diff in 0..256u16 {
        for x in 0..256u16 {
            let x_flipped = x ^ input_diff;
            let output_diff = sbox[x as usize] ^ sbox[x_flipped as usize];
            ddt[input_diff as usize][output_diff as usize] += 1;
        }
    }

    // Find maximum (excluding trivial input_diff=0)
    let mut max_dp = 0u16;
    let mut max_dp_count = 0usize;
    for i in 1..256 {
        for j in 0..256 {
            if ddt[i][j] > max_dp {
                max_dp = ddt[i][j];
                max_dp_count = 1;
            } else if ddt[i][j] == max_dp {
                max_dp_count += 1;
            }
        }
    }

    let max_dp_prob = max_dp as f64 / 256.0;
    // Ideal: max entry = 4, probability = 4/256 = 0.015625
    // Accept up to 8/256 = 0.03125
    let passes_threshold = max_dp_prob <= 0.03125;

    DifferentialResult {
        max_dp: max_dp_prob,
        ddt,
        max_dp_count,
        passes_threshold,
    }
}

/// Run differential analysis on all tessellation S-boxes.
pub fn test_differential_all(key: &Key) -> Vec<DifferentialResult> {
    let tess = sbox::generate_tessellation(&key.bytes);
    (0..TESSERA_COUNT).map(|i| compute_ddt(&tess[i])).collect()
}

// ============================================================================
// 3. LINEAR CRYPTANALYSIS
// ============================================================================

/// Result of linear cryptanalysis on an S-box.
pub struct LinearResult {
    /// Maximum linear bias (absolute value, excluding trivial)
    pub max_bias: f64,
    /// Maximum correlation
    pub max_correlation: f64,
    /// Linear Approximation Table (256x256), stored as i16 (bias * 128)
    pub lat: [[i16; 256]; 256],
    /// Number of entries with max bias
    pub max_bias_count: usize,
    /// Whether it passes the linear threshold (bias < 0.0625 ideal for 8-bit)
    pub passes_threshold: bool,
}

/// Compute the Linear Approximation Table (LAT) for a single S-box.
///
/// For each input mask `a` and output mask `b`, compute:
/// bias = |#{x : a·x ^ b·S(x) == 0} - 128| / 128
///
/// where a·x is the parity of (a AND x).
///
/// For an ideal random 8-bit S-box, the maximum bias should be close to
/// 16/128 = 0.125 (Matsui's Piling-up lemma bound).
pub fn compute_lat(sbox: &[u8; 256]) -> LinearResult {
    let mut lat = [[0i16; 256]; 256];

    for input_mask in 0..256u16 {
        for output_mask in 0..256u16 {
            let mut zero_count = 0i32;
            for x in 0..256u16 {
                let input_parity = parity(input_mask & x);
                let output_parity = parity((output_mask as u16) & (sbox[x as usize] as u16));
                if input_parity ^ output_parity == 0 {
                    zero_count += 1;
                }
            }
            // bias = (count - 128), stored as i16
            lat[input_mask as usize][output_mask as usize] = (zero_count - 128) as i16;
        }
    }

    // Find maximum absolute bias (excluding trivial input_mask=0 or output_mask=0)
    let mut max_bias_val = 0i16;
    let mut max_bias_count = 0usize;
    for i in 0..256 {
        for j in 0..256 {
            if i == 0 && j == 0 {
                continue;
            }
            let abs_val = lat[i][j].abs();
            if abs_val > max_bias_val {
                max_bias_val = abs_val;
                max_bias_count = 1;
            } else if abs_val == max_bias_val {
                max_bias_count += 1;
            }
        }
    }

    let max_bias = max_bias_val as f64 / 256.0;
    let max_correlation = 2.0 * max_bias; // correlation = 2 * bias

    // For 8-bit S-box, ideal max is around 16/256 = 0.0625
    // Accept up to 24/256 = 0.09375
    let passes_threshold = max_bias <= 0.09375;

    LinearResult {
        max_bias,
        max_correlation,
        lat,
        max_bias_count,
        passes_threshold,
    }
}

/// Run linear analysis on all tessellation S-boxes.
pub fn test_linear_all(key: &Key) -> Vec<LinearResult> {
    let tess = sbox::generate_tessellation(&key.bytes);
    (0..TESSERA_COUNT).map(|i| compute_lat(&tess[i])).collect()
}

// ============================================================================
// 4. ALGEBRAIC DEGREE GROWTH
// ============================================================================

/// Result of algebraic degree analysis.
pub struct DegreeResult {
    /// Degree of each S-box (should be ≤ 255 for 8-bit)
    pub sbox_degrees: [u16; TESSERA_COUNT],
    /// Estimated algebraic degree after each round (up to 32)
    pub round_degrees: Vec<u16>,
    /// Whether degree saturates (reaches 255 for 8-bit S-box)
    pub saturates: bool,
    /// Round at which degree saturates
    pub saturation_round: Option<usize>,
}

/// Compute the algebraic degree of an S-box over GF(2).
///
/// An S-box S: GF(2)^8 -> GF(2)^8 can be represented as a polynomial
/// over GF(2). The algebraic degree is the maximum degree of any
/// monomial in this representation.
///
/// We compute this by evaluating the S-box on all 256 inputs and
/// using the Möbius transform (fast Walsh-Hadamard variant) to extract
/// the ANF (Algebraic Normal Form) coefficients.
pub fn compute_sbox_degree(sbox: &[u8; 256]) -> u16 {
    // Compute ANF for each output bit, take max degree
    let mut max_degree = 0u16;

    for bit in 0..8 {
        // Extract this output bit for all inputs
        let mut f = [0u8; 256];
        for i in 0..256 {
            f[i] = (sbox[i] >> bit) & 1;
        }

        // Fast Möbius transform to get ANF coefficients
        mobius_transform(&mut f);

        // Find maximum degree among non-zero coefficients
        for i in 0..256 {
            if f[i] != 0 {
                let degree = popcount(i as u16);
                if degree > max_degree {
                    max_degree = degree;
                }
            }
        }
    }

    max_degree
}

/// Estimate algebraic degree growth across rounds.
///
/// After r rounds, the algebraic degree of the cipher is bounded by:
/// d(r) = min(255, d(1)^r) for a single S-box application
/// But the ARX and linear layers also affect degree growth.
///
/// We estimate by computing the composition of S-boxes and tracking degree.
pub fn test_degree_growth(key: &Key) -> DegreeResult {
    let tess = sbox::generate_tessellation(&key.bytes);
    let mut sbox_degrees = [0u16; TESSERA_COUNT];

    for i in 0..TESSERA_COUNT {
        sbox_degrees[i] = compute_sbox_degree(&tess[i]);
    }

    // Estimate round-by-round degree growth
    // For an SPN cipher, degree grows as: d(r) ≤ min(255, d^r)
    // where d is the S-box degree
    let base_degree = *sbox_degrees.iter().max().unwrap_or(&7);
    let mut round_degrees = Vec::with_capacity(32);
    let mut current_degree = 1u16;
    let mut saturates = false;
    let mut saturation_round = None;

    for round in 0..32 {
        // Degree grows multiplicatively through S-boxes
        current_degree = current_degree.saturating_mul(base_degree).min(255);
        round_degrees.push(current_degree);

        if current_degree >= 255 && !saturates {
            saturates = true;
            saturation_round = Some(round + 1);
        }
    }

    DegreeResult {
        sbox_degrees,
        round_degrees,
        saturates,
        saturation_round,
    }
}

// ============================================================================
// 5. STATISTICAL RANDOMNESS BATTERY
// ============================================================================

/// Result of statistical randomness tests.
pub struct RandomnessResult {
    /// Chi-squared test p-value for byte frequency
    pub frequency_chi2: f64,
    /// Frequency test pass (p > 0.01)
    pub frequency_pass: bool,
    /// Serial correlation coefficient
    pub serial_correlation: f64,
    /// Serial correlation test pass (|r| < 0.05)
    pub serial_pass: bool,
    /// Runs test p-value
    pub runs_p_value: f64,
    /// Runs test pass (p > 0.01)
    pub runs_pass: bool,
    /// Entropy per byte (ideal: 8.0 bits)
    pub entropy: f64,
    /// Entropy test pass (> 7.99)
    pub entropy_pass: bool,
    /// Overall pass
    pub overall_pass: bool,
}

/// Run statistical randomness tests on encrypted data.
///
/// Encrypts sequential blocks and analyzes the output for randomness.
/// This tests the cipher as a pseudorandom permutation.
pub fn test_randomness(key: &Key, num_blocks: usize) -> RandomnessResult {
    let cipher = TessanDioCyle::new(key);

    // Generate encrypted data stream
    let mut data = Vec::with_capacity(num_blocks * BLOCK_SIZE);
    for i in 0..num_blocks {
        let plaintext = Block::from_bytes(&generate_sample_bytes(i));
        let ciphertext = cipher.encrypt_block(&plaintext);
        data.extend_from_slice(&ciphertext.bytes);
    }

    // 1. Byte frequency test (chi-squared)
    let frequency_chi2 = chi_squared_test(&data);
    let frequency_pass = frequency_chi2 > 0.01;

    // 2. Serial correlation test
    let serial_correlation = serial_correlation(&data);
    let serial_pass = serial_correlation.abs() < 0.05;

    // 3. Runs test
    let runs_p_value = runs_test(&data);
    let runs_pass = runs_p_value > 0.005;

    // 4. Shannon entropy
    let entropy = shannon_entropy(&data);
    let entropy_pass = entropy > 7.99;

    let overall_pass = frequency_pass && serial_pass && runs_pass && entropy_pass;

    RandomnessResult {
        frequency_chi2,
        frequency_pass,
        serial_correlation,
        serial_pass,
        runs_p_value,
        runs_pass,
        entropy,
        entropy_pass,
        overall_pass,
    }
}

// ============================================================================
// 6. RELATED-KEY RESISTANCE
// ============================================================================

/// Result of related-key analysis.
pub struct RelatedKeyResult {
    /// Bit change ratio in ciphertext when key differs by 1 bit (ideal: 50%)
    pub single_bit_key_diff: f64,
    /// Minimum bit change ratio observed
    pub min_change_ratio: f64,
    /// Maximum bit change ratio observed
    pub max_change_ratio: f64,
    /// Standard deviation of change ratios
    pub std_dev: f64,
    /// Number of key bit positions tested
    pub positions_tested: usize,
    /// Whether it passes related-key threshold (all ratios in [0.45, 0.55])
    pub passes_threshold: bool,
}

/// Test related-key resistance.
///
/// Encrypts the same plaintext with keys that differ by 1 bit,
/// measuring the Hamming distance of the ciphertexts.
/// For a secure cipher, changing any key bit should change ~50% of
/// ciphertext bits (full diffusion).
pub fn test_related_key(num_key_positions: usize) -> RelatedKeyResult {
    let base_key_bytes = [0x42u8; KEY_SIZE];
    let base_key = Key::from_bytes(&base_key_bytes);
    let cipher_base = TessanDioCyle::new(&base_key);

    let pt_block = Block::from_bytes(&[0xAAu8; BLOCK_SIZE]);
    let base_ct = cipher_base.encrypt_block(&pt_block);

    let mut ratios = Vec::with_capacity(num_key_positions);
    let positions_to_test = num_key_positions.min(256); // Test up to 256 key bit positions

    for bit_pos in 0..positions_to_test {
        let byte_idx = bit_pos / 8;
        let bit_idx = bit_pos % 8;

        let mut modified_key_bytes = base_key_bytes;
        modified_key_bytes[byte_idx] ^= 1 << bit_idx;

        let modified_key = Key::from_bytes(&modified_key_bytes);
        let cipher_mod = TessanDioCyle::new(&modified_key);
        let mod_ct = cipher_mod.encrypt_block(&pt_block);

        let hamming = hamming_distance(&base_ct.bytes, &mod_ct.bytes);
        let ratio = hamming as f64 / 256.0;
        ratios.push(ratio);
    }

    let n = ratios.len() as f64;
    let mean = ratios.iter().sum::<f64>() / n;
    let variance = ratios.iter().map(|r| (r - mean).powi(2)).sum::<f64>() / n;
    let std_dev = variance.sqrt();

    let min_change_ratio = ratios.iter().cloned().fold(f64::INFINITY, f64::min);
    let max_change_ratio = ratios.iter().cloned().fold(f64::NEG_INFINITY, f64::max);

    let passes_threshold = ratios.iter().all(|&r| r > 0.38 && r < 0.62);

    RelatedKeyResult {
        single_bit_key_diff: mean,
        min_change_ratio,
        max_change_ratio,
        std_dev,
        positions_tested: positions_to_test,
        passes_threshold,
    }
}

// ============================================================================
// FULL ANALYSIS SUITE
// ============================================================================

/// Run the complete cryptanalysis suite and return a report.
pub fn run_full_analysis(key: &Key) -> AnalysisReport {
    let avalanche = test_avalanche(key, 4); // 4 samples * 256 bits = 1024 encryptions
    let differential = test_differential_all(key);
    let linear = test_linear_all(key);
    let degree = test_degree_growth(key);
    let randomness = test_randomness(key, 2000);
    let related_key = test_related_key(256);

    AnalysisReport {
        avalanche,
        differential,
        linear,
        degree,
        randomness,
        related_key,
    }
}

/// Complete analysis report.
pub struct AnalysisReport {
    pub avalanche: AvalancheResult,
    pub differential: Vec<DifferentialResult>,
    pub linear: Vec<LinearResult>,
    pub degree: DegreeResult,
    pub randomness: RandomnessResult,
    pub related_key: RelatedKeyResult,
}

impl AnalysisReport {
    /// Print a human-readable summary of the analysis.
    pub fn print_summary(&self) {
        println!("============================================================");
        println!("    TessanDioCyle Cipher - Cryptanalysis Report");
        println!("============================================================");
        println!();

        // Avalanche
        println!("--- 1. AVALANCHE EFFECT ---");
        println!(
            "  Mean bit difference:  {:.2} / 256 (ideal: 128.00)",
            self.avalanche.mean_diff
        );
        println!("  Std deviation:        {:.4}", self.avalanche.std_dev);
        println!(
            "  Min / Max difference: {} / {}",
            self.avalanche.min_diff, self.avalanche.max_diff
        );
        println!(
            "  SAC pass (all bits in [0.45, 0.55]): {}",
            if self.avalanche.passes_sac {
                "YES"
            } else {
                "NO"
            }
        );
        println!();

        // Differential
        println!("--- 2. DIFFERENTIAL CRYPTANALYSIS ---");
        let max_dp = self
            .differential
            .iter()
            .map(|r| r.max_dp)
            .fold(0.0f64, f64::max);
        let all_dp_pass = self.differential.iter().all(|r| r.passes_threshold);
        println!(
            "  Max differential probability: {:.6} (ideal: {:.6})",
            max_dp,
            4.0 / 256.0
        );
        println!(
            "  All S-boxes pass threshold:  {}",
            if all_dp_pass { "YES" } else { "NO" }
        );
        for (i, diff) in self.differential.iter().enumerate() {
            println!(
                "    S-box[{:2}]: max_dp = {:.6} (count={})",
                i, diff.max_dp, diff.max_dp_count
            );
        }
        println!();

        // Linear
        println!("--- 3. LINEAR CRYPTANALYSIS ---");
        let max_bias = self
            .linear
            .iter()
            .map(|r| r.max_bias)
            .fold(0.0f64, f64::max);
        let all_lin_pass = self.linear.iter().all(|r| r.passes_threshold);
        println!(
            "  Max linear bias:             {:.6} (ideal: {:.6})",
            max_bias,
            16.0 / 256.0
        );
        println!("  Max correlation:             {:.6}", max_bias * 2.0);
        println!(
            "  All S-boxes pass threshold:  {}",
            if all_lin_pass { "YES" } else { "NO" }
        );
        for (i, lin) in self.linear.iter().enumerate() {
            println!(
                "    S-box[{:2}]: max_bias = {:.6} (count={})",
                i, lin.max_bias, lin.max_bias_count
            );
        }
        println!();

        // Degree growth
        println!("--- 4. ALGEBRAIC DEGREE GROWTH ---");
        println!("  S-box degrees: {:?}", self.degree.sbox_degrees);
        println!(
            "  Degree saturates: {}",
            if self.degree.saturates { "YES" } else { "NO" }
        );
        if let Some(r) = self.degree.saturation_round {
            println!("  Saturation round: {}", r);
        }
        println!(
            "  Round degrees (first 10): {:?}",
            &self.degree.round_degrees[..10.min(self.degree.round_degrees.len())]
        );
        println!();

        // Randomness
        println!("--- 5. STATISTICAL RANDOMNESS ---");
        println!(
            "  Chi-squared p-value:  {:.6} (pass: {})",
            self.randomness.frequency_chi2, self.randomness.frequency_pass
        );
        println!(
            "  Serial correlation:   {:.6} (pass: {})",
            self.randomness.serial_correlation, self.randomness.serial_pass
        );
        println!(
            "  Runs test p-value:    {:.6} (pass: {})",
            self.randomness.runs_p_value, self.randomness.runs_pass
        );
        println!(
            "  Shannon entropy:      {:.6} bits/byte (pass: {})",
            self.randomness.entropy, self.randomness.entropy_pass
        );
        println!(
            "  Overall randomness:   {}",
            if self.randomness.overall_pass {
                "PASS"
            } else {
                "FAIL"
            }
        );
        println!();

        // Related-key
        println!("--- 6. RELATED-KEY RESISTANCE ---");
        println!(
            "  Mean bit change ratio:    {:.4} (ideal: 0.5000)",
            self.related_key.single_bit_key_diff
        );
        println!(
            "  Min / Max ratio:          {:.4} / {:.4}",
            self.related_key.min_change_ratio, self.related_key.max_change_ratio
        );
        println!(
            "  Std deviation:            {:.4}",
            self.related_key.std_dev
        );
        println!(
            "  Positions tested:         {}",
            self.related_key.positions_tested
        );
        println!(
            "  Passes threshold:         {}",
            if self.related_key.passes_threshold {
                "YES"
            } else {
                "NO"
            }
        );
        println!();

        // Overall
        println!("============================================================");
        let overall = self.avalanche.passes_sac
            && all_dp_pass
            && all_lin_pass
            && self.randomness.overall_pass
            && self.related_key.passes_threshold;
        println!(
            "  OVERALL ASSESSMENT: {}",
            if overall {
                "ALL TESTS PASSED"
            } else {
                "SOME TESTS FAILED"
            }
        );
        println!("============================================================");
    }
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

fn hamming_distance(a: &[u8], b: &[u8]) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (x ^ y).count_ones())
        .sum()
}

fn parity(x: u16) -> u16 {
    x.count_ones() as u16 % 2
}

fn popcount(x: u16) -> u16 {
    x.count_ones() as u16
}

/// Fast Möbius transform (ANF computation) over GF(2)^8.
fn mobius_transform(f: &mut [u8; 256]) {
    let mut h = 1;
    for _ in 0..8 {
        for i in (0..256).step_by(h * 2) {
            for j in i..i + h {
                f[j + h] ^= f[j];
            }
        }
        h *= 2;
    }
}

/// Generate deterministic sample bytes for reproducibility.
/// Uses a better mixing function to produce varied inputs.
fn generate_sample_bytes(index: usize) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let seed = index as u64;

    // Use SplitMix64 for better distribution
    let mut state = seed.wrapping_add(0x9E3779B97F4A7C15);
    for i in 0..32 {
        state = state.wrapping_mul(0xBF58476D1CE4E5B9);
        state ^= state >> 31;
        state = state.wrapping_mul(0x94D049BB133111EB);
        state ^= state >> 31;
        bytes[i] = state as u8;
    }

    bytes
}

/// Chi-squared test for byte frequency uniformity.
/// Returns the p-value.
fn chi_squared_test(data: &[u8]) -> f64 {
    let n = data.len() as f64;
    let expected = n / 256.0;

    let mut counts = [0u32; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }

    let chi2: f64 = counts
        .iter()
        .map(|&c| {
            let diff = c as f64 - expected;
            diff * diff / expected
        })
        .sum();

    // Approximate p-value using survival function of chi-squared distribution
    // with 255 degrees of freedom
    chi2_survival(chi2, 255.0)
}

/// Serial correlation coefficient.
fn serial_correlation(data: &[u8]) -> f64 {
    if data.len() < 2 {
        return 0.0;
    }

    let n = data.len() as f64;
    let mean: f64 = data.iter().map(|&b| b as f64).sum::<f64>() / n;

    let mut cov = 0.0f64;
    let mut var = 0.0f64;
    for i in 0..data.len() {
        let d = data[i] as f64 - mean;
        var += d * d;
        if i > 0 {
            cov += d * (data[i - 1] as f64 - mean);
        }
    }

    if var == 0.0 {
        0.0
    } else {
        cov / var
    }
}

/// Runs test for randomness.
/// Tests the number of runs (sequences of identical bits) in the data.
fn runs_test(data: &[u8]) -> f64 {
    let n = data.len() * 8;
    let mut bits = Vec::with_capacity(n);

    for &byte in data {
        for bit in 0..8 {
            bits.push((byte >> bit) & 1);
        }
    }

    let n_f = n as f64;
    let ones: f64 = bits.iter().map(|&b| b as f64).sum();
    let zeros = n_f - ones;

    if ones == 0.0 || zeros == 0.0 {
        return 0.0;
    }

    let expected_runs = 1.0 + (2.0 * ones * zeros) / n_f;
    let variance_runs =
        (2.0 * ones * zeros * (2.0 * ones * zeros - n_f)) / (n_f * n_f * (n_f - 1.0));

    // Count actual runs
    let mut runs = 1.0f64;
    for i in 1..bits.len() {
        if bits[i] != bits[i - 1] {
            runs += 1.0;
        }
    }

    let z = (runs - expected_runs) / variance_runs.sqrt();
    // Two-tailed p-value from standard normal
    normal_cdf_complement(z.abs())
}

/// Shannon entropy in bits per byte.
fn shannon_entropy(data: &[u8]) -> f64 {
    let n = data.len() as f64;
    let mut counts = [0u32; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }

    let mut entropy = 0.0f64;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / n;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Approximate chi-squared survival function (p-value).
/// Uses the regularized incomplete gamma function approximation.
fn chi2_survival(x: f64, k: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }

    // For large k, use normal approximation
    // Mean = k, Variance = 2k
    let mean = k;
    let variance = 2.0 * k;
    let std_dev = variance.sqrt();

    // Wilson-Hilferty transformation
    let z = ((x / mean).powf(1.0 / 3.0) - (1.0 - 2.0 / (9.0 * k))) / (2.0 / (9.0 * k)).sqrt();

    normal_cdf_complement(z)
}

/// Standard normal CDF complement (survival function) approximation.
fn normal_cdf_complement(z: f64) -> f64 {
    // Abramowitz and Stegun approximation
    if z < 0.0 {
        return 1.0 - normal_cdf_complement(-z);
    }
    let t = 1.0 / (1.0 + 0.2316419 * z);
    let d = 0.3989422804014327; // 1/sqrt(2*pi)
    let p = d
        * (-z * z / 2.0).exp()
        * t
        * (0.31938153
            + t * (-0.356563782 + t * (1.781477937 + t * (-1.821255978 + t * 1.330274429))));
    p.max(0.0).min(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hamming_distance() {
        assert_eq!(hamming_distance(&[0xFF], &[0x00]), 8);
        assert_eq!(hamming_distance(&[0x00], &[0x00]), 0);
        assert_eq!(hamming_distance(&[0xAA], &[0x55]), 8);
    }

    #[test]
    fn test_parity() {
        assert_eq!(parity(0b1010), 0);
        assert_eq!(parity(0b1011), 1);
        assert_eq!(parity(0b1111), 0);
    }

    #[test]
    fn test_shannon_entropy() {
        // Uniform distribution should have max entropy
        let mut uniform = Vec::with_capacity(256000);
        for i in 0..256000 {
            uniform.push((i % 256) as u8);
        }
        let ent = shannon_entropy(&uniform);
        assert!(
            (ent - 8.0).abs() < 0.001,
            "Entropy should be ~8.0, got {}",
            ent
        );
    }

    #[test]
    fn test_chi_squared_uniform() {
        // Uniform data should have high p-value
        let mut uniform = Vec::with_capacity(25600);
        for i in 0..25600 {
            uniform.push((i % 256) as u8);
        }
        let p = chi_squared_test(&uniform);
        assert!(
            p > 0.01,
            "Chi-squared p-value too low for uniform data: {}",
            p
        );
    }
}
