/// Cryptanalysis suite for Graph-Driven Cipher
use crate::graph_cipher;

pub struct GraphAnalysisReport {
    pub avalanche_mean: f64,
    pub avalanche_pass: bool,
    pub max_dp: f64,
    pub max_bias: f64,
    pub algebraic_degree: u16,
    pub entropy: f64,
    pub randomness_pass: bool,
    pub related_key_mean: f64,
    pub related_key_pass: bool,
}

pub fn run_graph_analysis(key: &[u8; 64]) -> GraphAnalysisReport {
    let keys = graph_cipher::generate_all_keys(key);

    let mut total_diffs = 0u64;
    for i in 0..64 {
        let mut pt1 = [0u8; 32];
        let mut pt2 = [0u8; 32];
        pt2[i % 32] = 0xFF;
        let ct1 = graph_cipher::graph_encrypt(&pt1, &keys);
        let ct2 = graph_cipher::graph_encrypt(&pt2, &keys);
        total_diffs += ct1
            .iter()
            .zip(ct2.iter())
            .map(|(a, b)| (a ^ b).count_ones() as u64)
            .sum::<u64>();
    }
    let avalanche_mean = total_diffs as f64 / 64.0;
    let avalanche_pass = avalanche_mean > 100.0 && avalanche_mean < 156.0;

    let max_dp = graph_cipher::compute_f_function_ddt(key);
    let max_bias = graph_cipher::compute_f_function_lat(key);
    let algebraic_degree = graph_cipher::compute_f_function_degree(key);

    let mut byte_counts = [0u32; 256];
    for i in 0..1000 {
        let pt = generate_sample(i);
        let ct = graph_cipher::graph_encrypt(&pt, &keys);
        for &b in ct.iter() {
            byte_counts[b as usize] += 1;
        }
    }
    let mut entropy = 0.0f64;
    for &c in byte_counts.iter() {
        if c > 0 {
            let p = c as f64 / 32000.0;
            entropy -= p * p.log2();
        }
    }
    let randomness_pass = entropy > 7.9;

    let pt = [0x42u8; 32];
    let ct_base = graph_cipher::graph_encrypt(&pt, &keys);
    let mut related_diffs = 0u64;
    for i in 0..64 {
        let mut mk = *key;
        mk[i % 64] ^= 0x01;
        let mk_keys = graph_cipher::generate_all_keys(&mk);
        let ct_mod = graph_cipher::graph_encrypt(&pt, &mk_keys);
        related_diffs += ct_base
            .iter()
            .zip(ct_mod.iter())
            .map(|(a, b)| (a ^ b).count_ones() as u64)
            .sum::<u64>();
    }
    let related_key_mean = related_diffs as f64 / 64.0 / 256.0;
    let related_key_pass = related_key_mean > 0.4 && related_key_mean < 0.6;

    GraphAnalysisReport {
        avalanche_mean,
        avalanche_pass,
        max_dp,
        max_bias,
        algebraic_degree,
        entropy,
        randomness_pass,
        related_key_mean,
        related_key_pass,
    }
}

fn generate_sample(i: usize) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let mut s = i as u64;
    for j in 0..32 {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        bytes[j] = s as u8;
    }
    bytes
}

impl GraphAnalysisReport {
    pub fn print_summary(&self) {
        println!("============================================================");
        println!("    Graph-Driven Cipher v3 — Cryptanalysis Report");
        println!("============================================================\n");
        println!("--- 1. AVALANCHE ---");
        println!(
            "  Mean:  {:.2} / 256  {}",
            self.avalanche_mean,
            if self.avalanche_pass { "PASS" } else { "FAIL" }
        );
        println!();
        println!("--- 2. DIFFERENTIAL (DDT) ---");
        println!(
            "  Max DP:  {:.6}  {}",
            self.max_dp,
            if self.max_dp < 0.0625 {
                "AES-LEVEL"
            } else if self.max_dp < 0.125 {
                "EXCELLENT"
            } else if self.max_dp < 0.25 {
                "GOOD"
            } else {
                "WEAK"
            }
        );
        println!();
        println!("--- 3. LINEAR (LAT) ---");
        println!(
            "  Max bias: {:.6}  {}",
            self.max_bias,
            if self.max_bias < 0.0625 {
                "AES-LEVEL"
            } else if self.max_bias < 0.125 {
                "EXCELLENT"
            } else if self.max_bias < 0.25 {
                "GOOD"
            } else {
                "WEAK"
            }
        );
        println!();
        println!("--- 4. ALGEBRAIC DEGREE ---");
        println!(
            "  Degree:  {}  {}",
            self.algebraic_degree,
            if self.algebraic_degree >= 7 {
                "MAXIMUM"
            } else if self.algebraic_degree >= 4 {
                "GOOD"
            } else {
                "LOW"
            }
        );
        println!();
        println!("--- 5. ENTROPY ---");
        println!(
            "  Shannon: {:.4} bits/byte  {}",
            self.entropy,
            if self.randomness_pass { "PASS" } else { "FAIL" }
        );
        println!();
        println!("--- 6. RELATED-KEY ---");
        println!(
            "  Mean ratio: {:.4}  {}",
            self.related_key_mean,
            if self.related_key_pass {
                "PASS"
            } else {
                "FAIL"
            }
        );
        println!();
        println!("============================================================");
        let ok = self.avalanche_pass
            && self.randomness_pass
            && self.related_key_pass
            && self.max_dp < 0.5
            && self.max_bias < 0.5;
        println!("  OVERALL: {}", if ok { "PASS" } else { "FAIL" });
        println!("============================================================");
    }
}
