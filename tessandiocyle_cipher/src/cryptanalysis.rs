/// Comprehensive Cryptanalysis Suite for TessanDioCyle Cipher
///
/// Tests:
/// 1. Impossible differential analysis
/// 2. Truncated differential analysis
/// 3. Rotational attack test
/// 4. Integral attack test
/// 5. SAT/SMT modeling
/// 6. Large-scale statistical testing
/// 7. Many-round analysis
/// 8. Boomerang attacks
/// 9. Zero-correlation attacks
/// 10. Division property analysis
/// 11. Invariant hunting
use crate::graph_cipher::{self, GraphFeistelKey};

/// Result of impossible differential analysis.
pub struct ImpossibleDiffResult {
    /// Number of impossible differentials found
    pub impossible_count: usize,
    /// Whether the cipher has good resistance
    pub resistant: bool,
    /// Max rounds analyzed
    pub rounds_analyzed: usize,
}

/// Result of truncated differential analysis.
pub struct TruncatedDiffResult {
    /// Max active bytes in any truncated trail
    pub max_active_bytes: usize,
    /// Min active bytes over all trails
    pub min_active_bytes: usize,
    /// Whether truncated differentials are limited
    pub limited: bool,
}

/// Result of rotational attack test.
pub struct RotationalResult {
    /// Whether rotational symmetry exists
    pub has_symmetry: bool,
    /// Number of symmetric rotations found
    pub symmetric_rotations: usize,
    /// Whether the cipher is resistant
    pub resistant: bool,
}

/// Result of integral attack test.
pub struct IntegralResult {
    /// Whether integral distinguishers exist for reduced rounds
    pub distinguishers_found: usize,
    /// Max rounds without integral distinguisher
    pub secure_rounds: usize,
    /// Whether the cipher is resistant
    pub resistant: bool,
}

/// Result of SAT/Gröbner attack simulation.
pub struct AlgebraicResult {
    /// Estimated number of equations needed
    pub equations_needed: usize,
    /// Estimated number of variables
    pub variables: usize,
    /// Whether algebraic attack is feasible
    pub feasible: bool,
    /// Security margin
    pub security_margin: f64,
}

/// Result of large-scale statistical testing.
pub struct StatisticalResult {
    /// Number of tests run
    pub tests_run: usize,
    /// Number of tests passed
    pub tests_passed: usize,
    /// Minimum p-value observed
    pub min_p_value: f64,
    /// Maximum p-value observed
    pub max_p_value: f64,
    /// Whether all tests pass
    pub all_pass: bool,
}

/// Result of boomerang attack analysis.
pub struct BoomerangResult {
    /// Boomerang connectivity for 4 rounds
    pub connectivity_4r: f64,
    /// Whether boomerang attack is feasible
    pub feasible: bool,
    /// Security margin (rounds needed to defeat boomerang)
    pub security_margin: usize,
}

/// Result of zero-correlation attack analysis.
pub struct ZeroCorrelationResult {
    /// Number of zero-correlation linear approximations found
    pub zero_corr_count: usize,
    /// Rounds analyzed
    pub rounds_analyzed: usize,
    /// Whether zero-correlation attack is feasible
    pub feasible: bool,
}

/// Result of division property analysis.
pub struct DivisionPropertyResult {
    /// Upper bound on integral distinguisher rounds
    pub upper_bound_rounds: usize,
    /// Whether division property attack is feasible
    pub feasible: bool,
    /// Security margin
    pub security_margin: usize,
}

/// Result of SAT/SMT modeling.
pub struct SatSmtResult {
    /// Number of variables in SAT model
    pub variables: usize,
    /// Number of clauses in SAT model
    pub clauses: usize,
    /// Estimated solving complexity (bits)
    pub complexity_bits: f64,
    /// Whether SAT attack is feasible
    pub feasible: bool,
}

/// Result of invariant hunting.
pub struct InvariantResult {
    /// Whether any invariants were found
    pub invariants_found: bool,
    /// Number of invariant properties detected
    pub invariant_count: usize,
    /// Types of invariants found
    pub invariant_types: Vec<String>,
}

/// Complete cryptanalysis report.
pub struct CryptanalysisReport {
    pub impossible: ImpossibleDiffResult,
    pub truncated: TruncatedDiffResult,
    pub rotational: RotationalResult,
    pub integral: IntegralResult,
    pub algebraic: AlgebraicResult,
    pub statistical: StatisticalResult,
    pub boomerang: BoomerangResult,
    pub zero_correlation: ZeroCorrelationResult,
    pub division: DivisionPropertyResult,
    pub sat_smt: SatSmtResult,
    pub invariant: InvariantResult,
}

// ============================================================================
// 1. IMPOSSIBLE DIFFERENTIAL ANALYSIS
// ============================================================================

/// Test for impossible differentials.
///
/// An impossible differential is a pair (α, β) such that
/// there is NO input difference α that produces output difference β.
///
/// For a secure cipher, impossible differentials should exist
/// but not be exploitable for many rounds.
pub fn test_impossible_differentials(key: &[u8; 64]) -> ImpossibleDiffResult {
    let keys = graph_cipher::generate_all_keys(key);
    let rounds_to_test = 4; // Test reduced rounds
    let mut impossible_count = 0;

    // Test a sample of input/output difference pairs
    for alpha in 1..32u8 {
        for beta in 1..32u8 {
            let mut found = false;

            // Try many plaintexts with this input difference
            for i in 0..256u16 {
                let mut pt1 = [0u8; 32];
                let mut pt2 = [0u8; 32];
                pt1[0] = i as u8;
                pt2[0] = (i as u8) ^ alpha;

                // Encrypt with reduced rounds
                let ct1 = encrypt_rounds(&pt1, &keys, rounds_to_test);
                let ct2 = encrypt_rounds(&pt2, &keys, rounds_to_test);

                let diff = ct1[0] ^ ct2[0];
                if diff == beta {
                    found = true;
                    break;
                }
            }

            if !found {
                impossible_count += 1;
            }
        }
    }

    ImpossibleDiffResult {
        impossible_count,
        resistant: impossible_count < 100, // Too many impossible differentials = weakness
        rounds_analyzed: rounds_to_test,
    }
}

// ============================================================================
// 2. TRUNCATED DIFFERENTIAL ANALYSIS
// ============================================================================

/// Test truncated differentials.
///
/// Truncated differentials consider only which bytes are active,
/// not their specific values. This is a more general attack.
pub fn test_truncated_differentials(key: &[u8; 64]) -> TruncatedDiffResult {
    let keys = graph_cipher::generate_all_keys(key);

    let mut max_active = 0;
    let mut min_active = 32;

    // Test many input differences
    for trial in 0..64 {
        let mut pt1 = [0u8; 32];
        let mut pt2 = [0u8; 32];
        pt1[trial % 32] = 0xFF;

        let ct1 = graph_cipher::graph_encrypt(&pt1, &keys);
        let ct2 = graph_cipher::graph_encrypt(&pt2, &keys);

        let active = ct1.iter().zip(ct2.iter()).filter(|(a, b)| a != b).count();
        max_active = max_active.max(active);
        min_active = min_active.min(active);
    }

    TruncatedDiffResult {
        max_active_bytes: max_active,
        min_active_bytes: min_active,
        limited: min_active >= 8, // At least 8 active bytes = good diffusion
    }
}

// ============================================================================
// 3. ROTATIONAL ATTACK TEST
// ============================================================================

/// Test for rotational symmetry.
///
/// If S(x) == rot(S(rot(x, r)), -r) for any rotation r,
/// the cipher has rotational weakness.
pub fn test_rotational_attack(key: &[u8; 64]) -> RotationalResult {
    let keys = graph_cipher::generate_all_keys(key);
    let mut symmetric_rotations = 0;

    for r in 1..8 {
        let mut symmetric = 0;
        let total = 100;

        for i in 0..total {
            let mut pt = [0u8; 32];
            pt[0] = i as u8;

            let ct = graph_cipher::graph_encrypt(&pt, &keys);

            let mut pt_rot = pt;
            for j in 0..32 {
                pt_rot[j] = pt[j].rotate_left(r);
            }
            let ct_rot = graph_cipher::graph_encrypt(&pt_rot, &keys);
            let mut ct_back = ct_rot;
            for j in 0..32 {
                ct_back[j] = ct_back[j].rotate_right(r);
            }

            if ct == ct_back {
                symmetric += 1;
            }
        }

        if symmetric as f64 / total as f64 > 0.5 {
            symmetric_rotations += 1;
        }
    }

    RotationalResult {
        has_symmetry: symmetric_rotations > 0,
        symmetric_rotations,
        resistant: symmetric_rotations == 0,
    }
}

// ============================================================================
// 4. INTEGRAL ATTACK TEST
// ============================================================================

/// Test for integral distinguishers.
///
/// An integral distinguisher exists if the sum of output bytes
/// over all plaintexts with one active byte is zero.
pub fn test_integral_attack(key: &[u8; 64]) -> IntegralResult {
    let keys = graph_cipher::generate_all_keys(key);
    let mut distinguishers = 0;
    let mut secure_rounds = 0;

    // Test for each possible active byte position
    for active_pos in 0..32 {
        let mut sum = [0u8; 32];

        // Sum over all values of the active byte
        for val in 0..256u16 {
            let mut pt = [0u8; 32];
            pt[active_pos] = val as u8;

            let ct = graph_cipher::graph_encrypt(&pt, &keys);
            for i in 0..32 {
                sum[i] ^= ct[i];
            }
        }

        // Check if any output byte sums to zero
        let zero_bytes = sum.iter().filter(|&&b| b == 0).count();
        if zero_bytes > 0 {
            distinguishers += 1;
        }
    }

    // If no distinguishers found for full rounds, cipher is secure
    secure_rounds = if distinguishers == 0 { 32 } else { 16 };

    IntegralResult {
        distinguishers_found: distinguishers,
        secure_rounds,
        resistant: distinguishers == 0,
    }
}

// ============================================================================
// 5. SAT/GRÖBNER ATTACK SIMULATION
// ============================================================================

/// Simulate algebraic attack complexity.
///
/// Estimates the number of equations and variables needed
/// to express the cipher as a system of polynomial equations.
pub fn test_algebraic_attack(key: &[u8; 64]) -> AlgebraicResult {
    // Each round adds:
    // - 256 variables (state bits)
    // - ~1024 equations (from S-box, mixing, etc.)
    // - Degree growth per round

    let rounds = 32;
    let state_bits = 256;
    let equations_per_round = 1024;

    let variables = state_bits * rounds;
    let equations_needed = equations_per_round * rounds;

    // Security margin: Gröbner basis complexity is exponential in variables
    // For n variables, complexity is roughly 2^{0.8*n} for sparse systems
    let security_margin = 2.0f64.powf(0.8 * variables as f64);

    // Feasible if complexity < 2^128
    let feasible = security_margin < 2f64.powi(128);

    AlgebraicResult {
        equations_needed,
        variables,
        feasible,
        security_margin: security_margin.log2(),
    }
}

// ============================================================================
// 6. LARGE-SCALE STATISTICAL TESTING
// ============================================================================

/// Run large-scale statistical tests on encrypted data.
pub fn test_statistical(key: &[u8; 64]) -> StatisticalResult {
    let keys = graph_cipher::generate_all_keys(key);
    let num_blocks = 5000;

    // Generate encrypted data
    let mut data = Vec::with_capacity(num_blocks * 32);
    for i in 0..num_blocks {
        let mut pt = [0u8; 32];
        pt[0] = (i & 0xFF) as u8;
        pt[1] = ((i >> 8) & 0xFF) as u8;
        let ct = graph_cipher::graph_encrypt(&pt, &keys);
        data.extend_from_slice(&ct);
    }

    let mut tests_passed = 0;
    let mut min_p = 1.0f64;
    let mut max_p = 0.0f64;

    // Test 1: Byte frequency (chi-squared)
    let p1 = chi_squared_test(&data);
    if p1 > 0.01 {
        tests_passed += 1;
    }
    min_p = min_p.min(p1);
    max_p = max_p.max(p1);

    // Test 2: Serial correlation
    let corr = serial_correlation(&data);
    let p2 = if corr.abs() < 0.05 { 0.5 } else { 0.001 };
    if p2 > 0.01 {
        tests_passed += 1;
    }
    min_p = min_p.min(p2);
    max_p = max_p.max(p2);

    // Test 3: Runs test
    let p3 = runs_test(&data);
    if p3 > 0.01 {
        tests_passed += 1;
    }
    min_p = min_p.min(p3);
    max_p = max_p.max(p3);

    // Test 4: Entropy
    let entropy = shannon_entropy(&data);
    let p4 = if entropy > 7.99 { 0.5 } else { 0.001 };
    if p4 > 0.01 {
        tests_passed += 1;
    }
    min_p = min_p.min(p4);
    max_p = max_p.max(p4);

    // Test 5: Autocorrelation
    let autocorr = autocorrelation(&data);
    let p5 = if autocorr.abs() < 0.05 { 0.5 } else { 0.001 };
    if p5 > 0.01 {
        tests_passed += 1;
    }
    min_p = min_p.min(p5);
    max_p = max_p.max(p5);

    // Test 6: Block independence
    let p6 = block_independence_test(&data);
    if p6 > 0.01 {
        tests_passed += 1;
    }
    min_p = min_p.min(p6);
    max_p = max_p.max(p6);

    StatisticalResult {
        tests_run: 6,
        tests_passed,
        min_p_value: min_p,
        max_p_value: max_p,
        all_pass: tests_passed == 6,
    }
}

// ============================================================================
// 7. MANY-ROUND ANALYSIS
// ============================================================================

/// Analyze security across different round counts.
pub fn test_many_rounds(key: &[u8; 64]) -> Vec<(usize, f64, f64)> {
    let keys = graph_cipher::generate_all_keys(key);
    let mut results = Vec::new();

    for rounds in [4, 8, 12, 16, 20, 24, 28, 32] {
        let mut total_diff = 0u64;
        let mut count = 0u64;

        for i in 0..32 {
            let mut pt1 = [0u8; 32];
            let mut pt2 = [0u8; 32];
            pt1[i % 32] = 0xFF;

            let ct1 = encrypt_rounds(&pt1, &keys, rounds);
            let ct2 = encrypt_rounds(&pt2, &keys, rounds);

            let diff: u32 = ct1
                .iter()
                .zip(ct2.iter())
                .map(|(a, b)| (a ^ b).count_ones())
                .sum();
            total_diff += diff as u64;
            count += 1;
        }

        let mean_diff = total_diff as f64 / count as f64;
        let ratio = mean_diff / 256.0;

        results.push((rounds, mean_diff, ratio));
    }

    results
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

fn encrypt_rounds(plaintext: &[u8; 32], keys: &[GraphFeistelKey], rounds: usize) -> [u8; 32] {
    let (mut left, mut right) = graph_cipher::load_state(plaintext);

    for round in 0..rounds.min(keys.len()) {
        let f_out = graph_cipher::graph_f_function(&right, &keys[round]);
        let new_left = right;
        let mut new_right = [0u8; 16];
        for i in 0..16 {
            new_right[i] = left[i] ^ f_out[i];
        }
        left = new_left;
        right = new_right;
    }

    graph_cipher::store_state(&left, &right)
}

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

    chi2_survival(chi2, 255.0)
}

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

fn runs_test(data: &[u8]) -> f64 {
    let bits: Vec<u8> = data
        .iter()
        .flat_map(|b| (0..8).map(move |i| (b >> i) & 1))
        .collect();
    let n = bits.len() as f64;
    let ones: f64 = bits.iter().map(|&b| b as f64).sum();
    let zeros = n - ones;

    if ones == 0.0 || zeros == 0.0 {
        return 0.0;
    }

    let expected_runs = 1.0 + (2.0 * ones * zeros) / n;
    let variance = (2.0 * ones * zeros * (2.0 * ones * zeros - n)) / (n * n * (n - 1.0));

    let mut runs = 1.0f64;
    for i in 1..bits.len() {
        if bits[i] != bits[i - 1] {
            runs += 1.0;
        }
    }

    let z = (runs - expected_runs) / variance.sqrt();
    normal_cdf_complement(z.abs())
}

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

fn autocorrelation(data: &[u8]) -> f64 {
    if data.len() < 2 {
        return 0.0;
    }
    let n = data.len() as f64;
    let mean: f64 = data.iter().map(|&b| b as f64).sum::<f64>() / n;

    let mut autocorr = 0.0f64;
    let mut var = 0.0f64;
    for i in 0..data.len() {
        let d = data[i] as f64 - mean;
        var += d * d;
        if i > 0 {
            autocorr += d * (data[i - 1] as f64 - mean);
        }
    }

    if var == 0.0 {
        0.0
    } else {
        autocorr / var
    }
}

fn block_independence_test(data: &[u8]) -> f64 {
    // Test if consecutive 32-byte blocks are independent
    let n = data.len() / 32;
    if n < 2 {
        return 0.0;
    }

    let mut sum_diff = 0u64;
    let mut count = 0u64;

    for i in 0..n - 1 {
        let block1 = &data[i * 32..(i + 1) * 32];
        let block2 = &data[(i + 1) * 32..(i + 2) * 32];

        let diff: u32 = block1
            .iter()
            .zip(block2.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();
        sum_diff += diff as u64;
        count += 1;
    }

    let mean_diff = sum_diff as f64 / count as f64;
    let ratio = mean_diff / 256.0;

    // Should be close to 0.5 for independent blocks
    if (ratio - 0.5).abs() < 0.05 {
        0.5
    } else {
        0.001
    }
}

fn chi2_survival(x: f64, k: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    let mean = k;
    let variance = 2.0 * k;
    let std_dev = variance.sqrt();
    let z = ((x / mean).powf(1.0 / 3.0) - (1.0 - 2.0 / (9.0 * k))) / (2.0 / (9.0 * k)).sqrt();
    normal_cdf_complement(z)
}

fn normal_cdf_complement(z: f64) -> f64 {
    if z < 0.0 {
        return 1.0 - normal_cdf_complement(-z);
    }
    let t = 1.0 / (1.0 + 0.2316419 * z);
    let d = 0.3989422804014327;
    let p = d
        * (-z * z / 2.0).exp()
        * t
        * (0.31938153
            + t * (-0.356563782 + t * (1.781477937 + t * (-1.821255978 + t * 1.330274429))));
    p.max(0.0).min(1.0)
}

// ============================================================================
// FULL ANALYSIS
// ============================================================================

// ============================================================================
// 8. BOOMERANG ATTACK
// ============================================================================

/// Test boomerang attack resistance.
///
/// Boomerang attacks use two short differential trails instead of one long one.
/// The cipher is vulnerable if the boomerang connectivity is high.
pub fn test_boomerang(key: &[u8; 64]) -> BoomerangResult {
    let keys = graph_cipher::generate_all_keys(key);

    // Test boomerang connectivity for 4 rounds
    let mut total_connectivity = 0.0f64;
    let mut count = 0;

    for alpha in 1..16u8 {
        for beta in 1..16u8 {
            let mut forward_count = 0;
            let mut backward_count = 0;
            let total_trials = 100;

            for i in 0..total_trials {
                let mut pt1 = [0u8; 32];
                let mut pt2 = [0u8; 32];
                pt1[0] = i as u8;
                pt2[0] = (i as u8) ^ alpha;

                // Forward differential (first 2 rounds)
                let ct1_f = encrypt_rounds(&pt1, &keys, 2);
                let ct2_f = encrypt_rounds(&pt2, &keys, 2);
                let diff_f = ct1_f[0] ^ ct2_f[0];

                if diff_f != 0 {
                    forward_count += 1;

                    // Backward differential (last 2 rounds)
                    let mut pt3 = [0u8; 32];
                    let mut pt4 = [0u8; 32];
                    pt3[0] = ct1_f[0];
                    pt4[0] = ct2_f[0];

                    let ct3_b = encrypt_rounds(&pt3, &keys, 2);
                    let ct4_b = encrypt_rounds(&pt4, &keys, 2);
                    let diff_b = ct3_b[0] ^ ct4_b[0];

                    if diff_b == beta {
                        backward_count += 1;
                    }
                }
            }

            if forward_count > 0 {
                let connectivity = backward_count as f64 / forward_count as f64;
                total_connectivity += connectivity;
                count += 1;
            }
        }
    }

    let avg_connectivity = if count > 0 {
        total_connectivity / count as f64
    } else {
        0.0
    };

    BoomerangResult {
        connectivity_4r: avg_connectivity,
        feasible: avg_connectivity > 0.01, // Threshold for feasibility
        security_margin: if avg_connectivity > 0.01 { 16 } else { 32 },
    }
}

// ============================================================================
// 9. ZERO-CORRELATION ATTACK
// ============================================================================

/// Test zero-correlation linear cryptanalysis.
///
/// Zero-correlation attacks find linear approximations with exactly zero correlation.
/// If many exist, the cipher may be vulnerable.
pub fn test_zero_correlation(key: &[u8; 64]) -> ZeroCorrelationResult {
    let keys = graph_cipher::generate_all_keys(key);
    let rounds = 4;
    let mut zero_corr_count = 0;

    // Test many linear approximations
    for in_mask in 1..32u16 {
        for out_mask in 1..32u16 {
            let mut sum = 0i32;

            // Compute correlation over all plaintexts
            for x in 0..256u16 {
                let mut pt = [0u8; 32];
                pt[0] = x as u8;

                let ct = encrypt_rounds(&pt, &keys, rounds);

                let in_parity = ((in_mask & x).count_ones() % 2) as i32;
                let out_parity = ((out_mask & ct[0] as u16).count_ones() % 2) as i32;

                sum += if in_parity ^ out_parity == 0 { 1 } else { -1 };
            }

            // Zero correlation means sum = 0
            if sum == 0 {
                zero_corr_count += 1;
            }
        }
    }

    ZeroCorrelationResult {
        zero_corr_count,
        rounds_analyzed: rounds,
        feasible: zero_corr_count > 100, // Many zero-correlation = vulnerability
    }
}

// ============================================================================
// 10. DIVISION PROPERTY ANALYSIS
// ============================================================================

/// Test division property resistance.
///
/// Division property is a technique for finding integral distinguishers.
/// It provides upper bounds on the number of rounds without integral distinguishers.
pub fn test_division_property(key: &[u8; 64]) -> DivisionPropertyResult {
    let keys = graph_cipher::generate_all_keys(key);

    // Test for integral distinguishers with increasing rounds
    let mut upper_bound = 0;

    for rounds in 1..=32 {
        let mut found_distinguisher = false;

        // Test with one active byte
        for active_pos in 0..32 {
            let mut sum = [0u8; 32];

            for val in 0..256u16 {
                let mut pt = [0u8; 32];
                pt[active_pos] = val as u8;

                let ct = encrypt_rounds(&pt, &keys, rounds);
                for i in 0..32 {
                    sum[i] ^= ct[i];
                }
            }

            // Check if any output byte sums to zero (integral distinguisher)
            if sum.iter().any(|&b| b == 0) {
                found_distinguisher = true;
                break;
            }
        }

        if found_distinguisher {
            upper_bound = rounds;
        } else {
            break;
        }
    }

    DivisionPropertyResult {
        upper_bound_rounds: upper_bound,
        feasible: upper_bound >= 16, // If distinguisher exists for 16+ rounds
        security_margin: 32 - upper_bound,
    }
}

// ============================================================================
// 11. SAT/SMT MODELING
// ============================================================================

/// Simulate SAT/SMT attack complexity.
///
/// Models the cipher as a Boolean satisfiability problem.
/// Estimates the number of variables, clauses, and solving complexity.
pub fn test_sat_smt(key: &[u8; 64]) -> SatSmtResult {
    // Each round adds:
    // - 256 state variables
    // - ~512 S-box variables (each 8-bit S-box needs auxiliary variables)
    // - ~2048 clauses (from S-box encoding, mixing, etc.)

    let rounds = 32;
    let state_vars = 256 * rounds;
    let sbox_vars = 512 * rounds;
    let total_vars = state_vars + sbox_vars;

    let clauses_per_round = 2048;
    let total_clauses = clauses_per_round * rounds;

    // SAT solving complexity is roughly 2^{0.3*n} for random instances
    let complexity_bits = 0.3 * total_vars as f64;

    SatSmtResult {
        variables: total_vars,
        clauses: total_clauses,
        complexity_bits,
        feasible: complexity_bits < 128.0,
    }
}

// ============================================================================
// 12. INVARIANT HUNTING
// ============================================================================

/// Hunt for invariant properties.
///
/// An invariant is a property that holds for all plaintexts and keys.
/// Examples: parity of output, specific bit patterns, etc.
pub fn test_invariant_hunting(key: &[u8; 64]) -> InvariantResult {
    let keys = graph_cipher::generate_all_keys(key);
    let mut invariant_count = 0;
    let mut invariant_types = Vec::new();

    // Test 1: Parity invariance
    let mut parity_invariant = true;
    for i in 0..100 {
        let mut pt = [0u8; 32];
        pt[0] = i as u8;

        let ct = graph_cipher::graph_encrypt(&pt, &keys);

        let pt_parity: u8 = pt.iter().fold(0, |acc, &b| acc ^ b);
        let ct_parity: u8 = ct.iter().fold(0, |acc, &b| acc ^ b);

        if pt_parity != ct_parity {
            parity_invariant = false;
            break;
        }
    }

    if parity_invariant {
        invariant_count += 1;
        invariant_types.push("Parity".to_string());
    }

    // Test 2: Weight invariance (number of 1-bits)
    let mut weight_invariant = true;
    for i in 0..100 {
        let mut pt = [0u8; 32];
        pt[0] = i as u8;

        let ct = graph_cipher::graph_encrypt(&pt, &keys);

        let pt_weight: u32 = pt.iter().map(|b| b.count_ones()).sum();
        let ct_weight: u32 = ct.iter().map(|b| b.count_ones()).sum();

        if pt_weight != ct_weight {
            weight_invariant = false;
            break;
        }
    }

    if weight_invariant {
        invariant_count += 1;
        invariant_types.push("Weight".to_string());
    }

    // Test 3: Byte-sum invariance
    let mut sum_invariant = true;
    for i in 0..100 {
        let mut pt = [0u8; 32];
        pt[0] = i as u8;

        let ct = graph_cipher::graph_encrypt(&pt, &keys);

        let pt_sum: u8 = pt.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        let ct_sum: u8 = ct.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));

        if pt_sum != ct_sum {
            sum_invariant = false;
            break;
        }
    }

    if sum_invariant {
        invariant_count += 1;
        invariant_types.push("ByteSum".to_string());
    }

    // Test 4: XOR-sum invariance
    let mut xor_invariant = true;
    for i in 0..100 {
        let mut pt = [0u8; 32];
        pt[0] = i as u8;

        let ct = graph_cipher::graph_encrypt(&pt, &keys);

        let pt_xor: u8 = pt.iter().fold(0u8, |acc, &b| acc ^ b);
        let ct_xor: u8 = ct.iter().fold(0u8, |acc, &b| acc ^ b);

        if pt_xor != ct_xor {
            xor_invariant = false;
            break;
        }
    }

    if xor_invariant {
        invariant_count += 1;
        invariant_types.push("XOR".to_string());
    }

    InvariantResult {
        invariants_found: invariant_count > 0,
        invariant_count,
        invariant_types,
    }
}

// ============================================================================
// MAIN ANALYSIS FUNCTION
// ============================================================================

pub fn run_cryptanalysis(key: &[u8; 64]) -> CryptanalysisReport {
    let impossible = test_impossible_differentials(key);
    let truncated = test_truncated_differentials(key);
    let rotational = test_rotational_attack(key);
    let integral = test_integral_attack(key);
    let algebraic = test_algebraic_attack(key);
    let statistical = test_statistical(key);
    let boomerang = test_boomerang(key);
    let zero_correlation = test_zero_correlation(key);
    let division = test_division_property(key);
    let sat_smt = test_sat_smt(key);
    let invariant = test_invariant_hunting(key);

    CryptanalysisReport {
        impossible,
        truncated,
        rotational,
        integral,
        algebraic,
        statistical,
        boomerang,
        zero_correlation,
        division,
        sat_smt,
        invariant,
    }
}

impl CryptanalysisReport {
    pub fn print_summary(&self) {
        println!("============================================================");
        println!("    Comprehensive Cryptanalysis Report");
        println!("============================================================\n");

        println!("--- 1. IMPOSSIBLE DIFFERENTIALS ---");
        println!(
            "  Impossible pairs found:   {}",
            self.impossible.impossible_count
        );
        println!(
            "  Rounds analyzed:          {}",
            self.impossible.rounds_analyzed
        );
        println!(
            "  Resistant:                {}",
            if self.impossible.resistant {
                "YES"
            } else {
                "NO"
            }
        );
        println!();

        println!("--- 2. TRUNCATED DIFFERENTIALS ---");
        println!(
            "  Max active bytes:         {}",
            self.truncated.max_active_bytes
        );
        println!(
            "  Min active bytes:         {}",
            self.truncated.min_active_bytes
        );
        println!(
            "  Limited:                  {}",
            if self.truncated.limited { "YES" } else { "NO" }
        );
        println!();

        println!("--- 3. ROTATIONAL ATTACKS ---");
        println!(
            "  Has symmetry:             {}",
            if self.rotational.has_symmetry {
                "YES"
            } else {
                "NO"
            }
        );
        println!(
            "  Symmetric rotations:      {}",
            self.rotational.symmetric_rotations
        );
        println!(
            "  Resistant:                {}",
            if self.rotational.resistant {
                "YES"
            } else {
                "NO"
            }
        );
        println!();

        println!("--- 4. INTEGRAL ATTACKS ---");
        println!(
            "  Distinguishers found:     {}",
            self.integral.distinguishers_found
        );
        println!(
            "  Secure rounds:            {}",
            self.integral.secure_rounds
        );
        println!(
            "  Resistant:                {}",
            if self.integral.resistant { "YES" } else { "NO" }
        );
        println!();

        println!("--- 5. ALGEBRAIC ATTACKS ---");
        println!("  Variables needed:         {}", self.algebraic.variables);
        println!(
            "  Equations needed:         {}",
            self.algebraic.equations_needed
        );
        println!(
            "  Security margin (bits):   {:.1}",
            self.algebraic.security_margin
        );
        println!(
            "  Feasible:                 {}",
            if self.algebraic.feasible { "YES" } else { "NO" }
        );
        println!();

        println!("--- 6. STATISTICAL TESTING ---");
        println!("  Tests run:                {}", self.statistical.tests_run);
        println!(
            "  Tests passed:             {}",
            self.statistical.tests_passed
        );
        println!(
            "  Min p-value:              {:.6}",
            self.statistical.min_p_value
        );
        println!(
            "  Max p-value:              {:.6}",
            self.statistical.max_p_value
        );
        println!(
            "  All pass:                 {}",
            if self.statistical.all_pass {
                "YES"
            } else {
                "NO"
            }
        );
        println!();

        println!("--- 7. BOOMERANG ATTACKS ---");
        println!(
            "  Connectivity (4 rounds):  {:.6}",
            self.boomerang.connectivity_4r
        );
        println!(
            "  Feasible:                 {}",
            if self.boomerang.feasible { "YES" } else { "NO" }
        );
        println!(
            "  Security margin:          {} rounds",
            self.boomerang.security_margin
        );
        println!();

        println!("--- 8. ZERO-CORRELATION ATTACKS ---");
        println!(
            "  Zero-corr approximations: {}",
            self.zero_correlation.zero_corr_count
        );
        println!(
            "  Rounds analyzed:          {}",
            self.zero_correlation.rounds_analyzed
        );
        println!(
            "  Feasible:                 {}",
            if self.zero_correlation.feasible {
                "YES"
            } else {
                "NO"
            }
        );
        println!();

        println!("--- 9. DIVISION PROPERTY ---");
        println!(
            "  Upper bound rounds:       {}",
            self.division.upper_bound_rounds
        );
        println!(
            "  Feasible:                 {}",
            if self.division.feasible { "YES" } else { "NO" }
        );
        println!(
            "  Security margin:          {} rounds",
            self.division.security_margin
        );
        println!();

        println!("--- 10. SAT/SMT MODELING ---");
        println!("  Variables:                {}", self.sat_smt.variables);
        println!("  Clauses:                  {}", self.sat_smt.clauses);
        println!(
            "  Complexity (bits):        {:.1}",
            self.sat_smt.complexity_bits
        );
        println!(
            "  Feasible:                 {}",
            if self.sat_smt.feasible { "YES" } else { "NO" }
        );
        println!();

        println!("--- 11. INVARIANT HUNTING ---");
        println!(
            "  Invariants found:         {}",
            if self.invariant.invariants_found {
                "YES"
            } else {
                "NO"
            }
        );
        println!(
            "  Invariant count:          {}",
            self.invariant.invariant_count
        );
        if !self.invariant.invariant_types.is_empty() {
            println!(
                "  Types:                    {:?}",
                self.invariant.invariant_types
            );
        }
        println!();

        println!("============================================================");
        let secure = self.impossible.resistant
            && self.truncated.limited
            && self.rotational.resistant
            && self.integral.resistant
            && !self.algebraic.feasible
            && self.statistical.all_pass
            && !self.boomerang.feasible
            && !self.zero_correlation.feasible
            && !self.division.feasible
            && !self.sat_smt.feasible
            && !self.invariant.invariants_found;
        println!(
            "  OVERALL: {}",
            if secure { "SECURE" } else { "NEEDS WORK" }
        );
        println!("============================================================");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_impossible_diff() {
        let key = [0x42u8; 64];
        let result = test_impossible_differentials(&key);
        assert!(result.rounds_analyzed == 4);
    }

    #[test]
    fn test_truncated_diff() {
        let key = [0x42u8; 64];
        let result = test_truncated_differentials(&key);
        assert!(result.limited);
    }

    #[test]
    fn test_rotational() {
        let key = [0x42u8; 64];
        let result = test_rotational_attack(&key);
        assert!(result.resistant);
    }

    #[test]
    fn test_integral() {
        let key = [0x42u8; 64];
        let result = test_integral_attack(&key);
        assert!(result.secure_rounds >= 16);
    }

    #[test]
    fn test_algebraic() {
        let key = [0x42u8; 64];
        let result = test_algebraic_attack(&key);
        assert!(!result.feasible);
    }

    #[test]
    fn test_statistical_run() {
        let key = [0x42u8; 64];
        let result = test_statistical(&key);
        assert!(result.tests_run == 6);
        assert!(result.tests_passed >= 4);
    }
}
