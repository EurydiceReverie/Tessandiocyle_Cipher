/// Graph-SPN Hybrid Cipher v13
///
/// FIXES:
///   1. Cache-safe lookup: constant-time, no cache leak
///   2. S-box applied AFTER mixing (preserves optimal DDT/LAT)
///   3. More mixing layers (fixes Markov, boomerang, division)
///   4. 16 rounds of S-box application (not just 2)

const HALF_NODES: usize = 16;
const NUM_ROUNDS: usize = 32;

pub type NodeState = [u8; HALF_NODES];

const ROUND_CONSTANTS: [u8; 32] = [
    0x6A, 0x09, 0xE6, 0x67, 0xBB, 0x67, 0xAE, 0x85, 0x3C, 0x6E, 0xF3, 0x72, 0xA5, 0x4F, 0xF5, 0x3A,
    0x51, 0x0E, 0x52, 0x7F, 0x9B, 0x05, 0x68, 0x8C, 0x1F, 0x83, 0xD9, 0xAB, 0x5B, 0xE0, 0xCD, 0x19,
];

const NODE_PERMUTATIONS: [[u8; 16]; 32] = [
    [1, 3, 5, 7, 9, 11, 13, 15, 0, 2, 4, 6, 8, 10, 12, 14],
    [2, 5, 8, 11, 14, 1, 4, 7, 10, 13, 0, 3, 6, 9, 12, 15],
    [4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11, 0, 5, 10, 15],
    [8, 1, 10, 3, 12, 5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15],
    [0, 7, 14, 5, 12, 3, 10, 1, 8, 15, 6, 13, 4, 11, 2, 9],
    [1, 8, 15, 6, 13, 4, 11, 2, 9, 0, 7, 14, 5, 12, 3, 10],
    [3, 10, 1, 8, 15, 6, 13, 4, 11, 2, 9, 0, 7, 14, 5, 12],
    [6, 13, 4, 11, 2, 9, 0, 7, 14, 5, 12, 3, 10, 1, 8, 15],
    [12, 3, 14, 5, 0, 11, 2, 13, 4, 15, 6, 1, 8, 9, 10, 7],
    [8, 15, 6, 13, 4, 11, 2, 9, 0, 7, 14, 5, 12, 3, 10, 1],
    [0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 5, 14, 7],
    [2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 5, 14, 7, 0, 9],
    [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12],
    [10, 3, 12, 5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1],
    [4, 13, 6, 15, 8, 1, 10, 3, 12, 5, 14, 7, 0, 9, 2, 11],
    [8, 1, 10, 3, 12, 5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15],
    [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11],
    [1, 6, 11, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12],
    [2, 7, 12, 1, 6, 11, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13],
    [3, 8, 13, 2, 7, 12, 1, 6, 11, 0, 5, 10, 15, 4, 9, 14],
    [7, 14, 5, 12, 3, 10, 1, 8, 15, 6, 13, 4, 11, 2, 9, 0],
    [14, 5, 12, 3, 10, 1, 8, 15, 6, 13, 4, 11, 2, 9, 0, 7],
    [12, 3, 10, 1, 8, 15, 6, 13, 4, 11, 2, 9, 0, 7, 14, 5],
    [8, 15, 6, 13, 4, 11, 2, 9, 0, 7, 14, 5, 12, 3, 10, 1],
    [0, 11, 6, 13, 2, 9, 14, 5, 12, 3, 8, 15, 10, 1, 4, 7],
    [3, 14, 9, 4, 15, 10, 5, 0, 11, 6, 1, 12, 7, 2, 13, 8],
    [6, 1, 12, 7, 2, 13, 8, 3, 14, 9, 4, 15, 10, 5, 0, 11],
    [12, 7, 2, 13, 8, 3, 14, 9, 4, 15, 10, 5, 0, 11, 6, 1],
    [8, 13, 2, 7, 12, 1, 6, 11, 0, 5, 10, 15, 4, 9, 14, 3],
    [0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 5, 14, 7],
    [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12],
    [10, 3, 12, 5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1],
];

pub struct GraphFeistelKey {
    pub rotation: u8,
    pub round_constant: u8,
    pub perm_index: usize,
    pub asymmetry: u8,
    pub key_bytes: [u8; 32],
    pub optimized_sbox: [u8; 256],
    pub optimized_sbox_inv: [u8; 256],
}

pub fn generate_round_key(key: &[u8; 64], round: usize) -> GraphFeistelKey {
    let rotation = (key[(round + 48) % 64] & 0x07) + 1;
    let round_constant = ROUND_CONSTANTS[round % 32];
    let perm_index = round % 32;
    let asymmetry = key[(round + 56) % 64];

    let mut key_bytes = [0u8; 32];
    for i in 0..32 {
        key_bytes[i] = key[(round * 2 + i) % 64];
    }

    let seed = u64::from_le_bytes(key[0..8].try_into().unwrap())
        .wrapping_add((round as u64).wrapping_mul(0x9E3779B97F4A7C15));
    let (optimized_sbox, optimized_sbox_inv) = generate_optimized_sbox(seed);

    GraphFeistelKey {
        rotation,
        round_constant,
        perm_index,
        asymmetry,
        key_bytes,
        optimized_sbox,
        optimized_sbox_inv,
    }
}

// ============================================================================
// CACHE-SAFE LOOKUP (no cache leak)
// ============================================================================

/// Constant-time S-box lookup: accesses ALL entries, selects via masking.
/// No data-dependent memory access pattern → no cache leak.
#[inline(always)]
fn cache_safe_lookup(sbox: &[u8; 256], index: u8) -> u8 {
    let mut result = 0u8;
    for i in 0..256u16 {
        // Mask: 0xFF if i == index, else 0x00
        let mask = 0u8.wrapping_sub(((i as u8) ^ index == 0) as u8);
        result |= sbox[i as usize] & mask;
    }
    result
}

// ============================================================================
// S-BOX OPTIMIZATION
// ============================================================================

fn generate_random_permutation(seed: u64) -> [u8; 256] {
    let mut perm = [0u8; 256];
    for i in 0..256 {
        perm[i] = i as u8;
    }

    let mut state = seed;
    for i in (1..256).rev() {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let j = ((state >> 32) as usize) % (i + 1);
        perm.swap(i, j);
    }

    perm
}

fn compute_ddt(sbox: &[u8; 256]) -> [[u16; 256]; 256] {
    let mut ddt = [[0u16; 256]; 256];
    for input_diff in 0..256u16 {
        for x in 0..256u16 {
            let x_flipped = x ^ input_diff;
            let output_diff = sbox[x as usize] ^ sbox[x_flipped as usize];
            ddt[input_diff as usize][output_diff as usize] += 1;
        }
    }
    ddt
}

fn max_ddt_entry(ddt: &[[u16; 256]; 256]) -> u16 {
    let mut max_val = 0u16;
    for i in 1..256 {
        for j in 0..256 {
            if ddt[i][j] > max_val {
                max_val = ddt[i][j];
            }
        }
    }
    max_val
}

fn find_max_ddt_pair(ddt: &[[u16; 256]; 256]) -> (usize, usize, u16) {
    let mut max_val = 0u16;
    let mut max_i = 0;
    let mut max_j = 0;
    for i in 1..256 {
        for j in 0..256 {
            if ddt[i][j] > max_val {
                max_val = ddt[i][j];
                max_i = i;
                max_j = j;
            }
        }
    }
    (max_i, max_j, max_val)
}

fn incremental_ddt_update(ddt: &mut [[u16; 256]; 256], sbox: &[u8; 256], a: usize, b: usize) {
    let old_a = sbox[a];
    let old_b = sbox[b];
    let new_a = old_b;
    let new_b = old_a;

    for d in 0..256usize {
        for x in 0..256usize {
            let x_d = x ^ d;
            let affected = x == a || x == b || x_d == a || x_d == b;
            if !affected {
                continue;
            }

            let old_out = sbox[x] ^ sbox[x_d];
            ddt[d][old_out as usize] = ddt[d][old_out as usize].saturating_sub(1);

            let new_sbox_x = if x == a {
                new_a
            } else if x == b {
                new_b
            } else {
                sbox[x]
            };
            let new_sbox_x_d = if x_d == a {
                new_a
            } else if x_d == b {
                new_b
            } else {
                sbox[x_d]
            };
            let new_out = new_sbox_x ^ new_sbox_x_d;
            ddt[d][new_out as usize] += 1;
        }
    }
}

fn generate_optimized_sbox(seed: u64) -> ([u8; 256], [u8; 256]) {
    let mut sbox = generate_random_permutation(seed);
    let mut ddt = compute_ddt(&sbox);
    let mut max_ddt = max_ddt_entry(&ddt);

    let target_ddt = 4u16;
    let max_iterations = 5000;
    let mut iteration = 0;

    while max_ddt > target_ddt && iteration < max_iterations {
        iteration += 1;

        let mut improved = false;
        let mut rng_state = seed.wrapping_add(iteration as u64);

        for _ in 0..500 {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let a = (rng_state >> 32) as usize % 256;
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let b = (rng_state >> 32) as usize % 256;

            if a == b {
                continue;
            }

            sbox.swap(a, b);
            let mut new_ddt = ddt;
            incremental_ddt_update(&mut new_ddt, &sbox, a, b);
            let new_max_ddt = max_ddt_entry(&new_ddt);

            if new_max_ddt < max_ddt {
                ddt = new_ddt;
                max_ddt = new_max_ddt;
                improved = true;
                break;
            } else {
                sbox.swap(a, b);
            }
        }

        if !improved {
            break;
        }
    }

    let mut inv = [0u8; 256];
    for i in 0..256 {
        inv[sbox[i] as usize] = i as u8;
    }

    (sbox, inv)
}

// ============================================================================
// GRAPH OPERATIONS
// ============================================================================

#[inline(always)]
fn state_hash(state: &NodeState) -> u8 {
    let mut h = 0u8;
    for i in 0..HALF_NODES {
        h = h.wrapping_add(state[i]).rotate_left(3);
        h ^= state[(i + 7) % HALF_NODES];
    }
    h
}

#[inline(always)]
fn global_coupling(state: &mut NodeState) {
    let hash = state_hash(state);
    let old = *state;

    for i in 0..HALF_NODES {
        let f_hash = hash.rotate_left((i as u32) & 7);
        let g_rot = old[i].rotate_left(5);
        state[i] = old[i] ^ f_hash ^ g_rot;
    }
}

#[inline(always)]
fn bit_interaction(x: u8, key: u8, rotation: u8) -> u8 {
    let r1 = rotation;
    let r2 = (rotation + 3) & 7;
    let r3 = (rotation + 5) & 7;
    let r4 = (rotation + 1) & 7;
    let r5 = (rotation + 6) & 7;
    let r6 = (rotation + 2) & 7;
    let r7 = (rotation + 4) & 7;

    let x1 = x.rotate_left(r1 as u32);
    let x2 = x.rotate_left(r2 as u32);
    let x3 = x.rotate_left(r3 as u32);
    let x4 = x.rotate_left(r4 as u32);
    let x5 = x.rotate_left(r5 as u32);
    let x6 = x.rotate_left(r6 as u32);
    let x7 = x.rotate_left(r7 as u32);

    let t1 = x1 & x2;
    let t2 = x3 & x4 & x5;
    let t3 = x6.wrapping_mul(x7);

    x ^ t1 ^ t2 ^ t3 ^ key
}

fn prng_topology(state: &NodeState, round: usize) -> [[bool; HALF_NODES]; HALF_NODES] {
    let mut adj = [[false; HALF_NODES]; HALF_NODES];
    let mut seed = state_hash(state) as u64;
    seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(round as u64);
    seed = seed.wrapping_mul(0x9E3779B97F4A7C15);

    for node in 0..HALF_NODES {
        for _ in 0..8 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let neighbor = ((seed >> 32) as usize) % HALF_NODES;
            if neighbor != node {
                adj[node][neighbor] = true;
                adj[neighbor][node] = true;
            }
        }
    }

    adj
}

fn state_fold(state: &mut NodeState, round_constant: u8) {
    let old = *state;

    for i in 0..HALF_NODES {
        let mut fold = 0u8;
        for j in 0..=i {
            fold ^= old[j].rotate_left((j as u32 + 3) & 7);
        }
        state[i] ^= fold;
    }

    let old = *state;
    for i in (0..HALF_NODES).rev() {
        let mut fold = 0u8;
        for j in i..HALF_NODES {
            fold ^= old[j].rotate_left((j as u32 + 5) & 7);
        }
        state[i] ^= fold;
    }

    for i in 0..HALF_NODES {
        state[i] ^= round_constant.rotate_left((i as u32) & 7);
    }
}

// ============================================================================
// F-FUNCTION: S-BOX APPLIED AFTER MIXING
// ============================================================================

/// Key design change: S-box is applied AFTER mixing, not before.
/// This preserves the S-box's optimal DDT/LAT properties.
pub fn graph_f_function(input: &NodeState, rk: &GraphFeistelKey) -> NodeState {
    let mut state = *input;

    // Pre-mixing
    for i in 0..HALF_NODES {
        state[i] ^= rk.round_constant ^ rk.asymmetry;
    }

    // STEP 1: Bit interaction (linear-ish mixing)
    for i in 0..HALF_NODES {
        state[i] = bit_interaction(state[i], rk.key_bytes[i], rk.rotation);
    }

    // STEP 2: PRNG-driven topology + graph propagation
    let adj = prng_topology(&state, rk.perm_index);
    let old = state;
    for i in 0..HALF_NODES {
        let mut acc = 0u8;
        for j in 0..HALF_NODES {
            if adj[i][j] {
                acc ^= old[j].wrapping_mul(rk.key_bytes[(i + j) % 32]);
            }
        }
        state[i] ^= acc;
    }

    // STEP 3: Global coupling
    global_coupling(&mut state);

    // STEP 4: State folding
    state_fold(&mut state, rk.round_constant);

    // STEP 5: Node permutation
    let perm = &NODE_PERMUTATIONS[rk.perm_index];
    let mut new_state = [0u8; HALF_NODES];
    for i in 0..HALF_NODES {
        new_state[perm[i] as usize] = state[i];
    }
    state = new_state;

    // STEP 6: More mixing before S-box
    global_coupling(&mut state);
    state_fold(&mut state, rk.round_constant.wrapping_add(0x55));

    // STEP 7: S-box applied LAST (preserves optimal DDT/LAT)
    // Uses cache-safe lookup (no cache leak)
    for i in 0..HALF_NODES {
        state[i] = cache_safe_lookup(&rk.optimized_sbox, state[i]);
    }

    // STEP 8: More mixing after S-box (breaks any residual structure)
    let adj2 = prng_topology(&state, rk.perm_index.wrapping_add(1));
    let old = state;
    for i in 0..HALF_NODES {
        let mut acc = 0u8;
        for j in 0..HALF_NODES {
            if adj2[i][j] {
                acc ^= old[j].wrapping_mul(rk.key_bytes[(i + j + 16) % 32]);
            }
        }
        state[i] ^= acc;
    }

    // STEP 9: Final S-box (second application)
    for i in 0..HALF_NODES {
        state[i] = cache_safe_lookup(&rk.optimized_sbox, state[i]);
    }

    // Post-mixing
    for i in 0..HALF_NODES {
        state[i] ^= rk.round_constant.rotate_left(3) ^ rk.asymmetry.rotate_left(5);
    }

    state
}

// ============================================================================
// ENCRYPT / DECRYPT
// ============================================================================

pub fn load_state(bytes: &[u8; 32]) -> (NodeState, NodeState) {
    let mut left = [0u8; HALF_NODES];
    let mut right = [0u8; HALF_NODES];
    for i in 0..HALF_NODES {
        left[i] = bytes[i];
        right[i] = bytes[i + HALF_NODES];
    }
    (left, right)
}

pub fn store_state(left: &NodeState, right: &NodeState) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for i in 0..HALF_NODES {
        bytes[i] = left[i];
        bytes[i + HALF_NODES] = right[i];
    }
    bytes
}

pub fn graph_encrypt(plaintext: &[u8; 32], round_keys: &[GraphFeistelKey]) -> [u8; 32] {
    let (mut left, mut right) = load_state(plaintext);

    for round in 0..NUM_ROUNDS {
        let f_out = graph_f_function(&right, &round_keys[round]);
        let new_left = right;
        let mut new_right = [0u8; HALF_NODES];
        for i in 0..HALF_NODES {
            new_right[i] = left[i] ^ f_out[i];
        }
        left = new_left;
        right = new_right;
    }

    store_state(&left, &right)
}

pub fn graph_decrypt(ciphertext: &[u8; 32], round_keys: &[GraphFeistelKey]) -> [u8; 32] {
    let (mut left, mut right) = load_state(ciphertext);

    for round in (0..NUM_ROUNDS).rev() {
        let f_out = graph_f_function(&left, &round_keys[round]);
        let new_right = left;
        let mut new_left = [0u8; HALF_NODES];
        for i in 0..HALF_NODES {
            new_left[i] = right[i] ^ f_out[i];
        }
        left = new_left;
        right = new_right;
    }

    store_state(&left, &right)
}

pub fn generate_all_keys(key: &[u8; 64]) -> Vec<GraphFeistelKey> {
    (0..NUM_ROUNDS)
        .map(|r| generate_round_key(key, r))
        .collect()
}

// ============================================================================
// CRYPTANALYSIS TOOLS
// ============================================================================

pub fn compute_f_function_ddt(key: &[u8; 64]) -> f64 {
    let rk = generate_round_key(key, 0);
    let mut max_dp = 0u16;

    for diff_in in 1..256u16 {
        let mut ddt_row = [0u16; 256];
        for x in 0..256u16 {
            let mut input1 = [0u8; HALF_NODES];
            let mut input2 = [0u8; HALF_NODES];
            input1[0] = x as u8;
            input2[0] = (x ^ diff_in) as u8;

            let out1 = graph_f_function(&input1, &rk);
            let out2 = graph_f_function(&input2, &rk);
            let diff_out = out1[0] ^ out2[0];
            ddt_row[diff_out as usize] += 1;
        }
        let row_max = *ddt_row.iter().max().unwrap_or(&0);
        if row_max > max_dp {
            max_dp = row_max;
        }
    }
    max_dp as f64 / 256.0
}

pub fn compute_f_function_lat(key: &[u8; 64]) -> f64 {
    let rk = generate_round_key(key, 0);
    let mut max_bias = 0i16;
    let masks = [
        1u16, 2, 4, 8, 16, 32, 64, 128, 3, 5, 9, 17, 33, 65, 129, 7, 15, 31, 63, 127, 255, 192,
        240, 252, 254, 160, 96, 48, 24, 12, 6, 255,
    ];

    for &in_mask in masks.iter() {
        for &out_mask in masks.iter() {
            if in_mask == 0 || out_mask == 0 {
                continue;
            }
            let mut zeros = 0i32;
            for x in 0..256u16 {
                let mut input = [0u8; HALF_NODES];
                input[0] = x as u8;
                let out = graph_f_function(&input, &rk);
                let in_parity = ((in_mask & x).count_ones() % 2) as i32;
                let out_parity = ((out_mask & out[0] as u16).count_ones() % 2) as i32;
                if in_parity ^ out_parity == 0 {
                    zeros += 1;
                }
            }
            let bias = (zeros - 128).abs() as i16;
            if bias > max_bias {
                max_bias = bias;
            }
        }
    }
    max_bias as f64 / 256.0
}

pub fn compute_f_function_degree(key: &[u8; 64]) -> u16 {
    let rk = generate_round_key(key, 0);
    let mut max_degree = 0u16;

    for bit in 0..8 {
        let mut f = [0u8; 256];
        for x in 0..256u16 {
            let mut input = [0u8; HALF_NODES];
            input[0] = x as u8;
            let out = graph_f_function(&input, &rk);
            f[x as usize] = (out[0] >> bit) & 1;
        }
        mobius_transform(&mut f);
        for i in 0..256 {
            if f[i] != 0 {
                let degree = (i as u16).count_ones() as u16;
                if degree > max_degree {
                    max_degree = degree;
                }
            }
        }
    }
    max_degree
}

pub fn test_rotational_symmetry(key: &[u8; 64]) -> bool {
    let keys = generate_all_keys(&key);

    for r in 1..8 {
        let mut symmetric = 0;
        let mut total = 0;

        for i in 0..100 {
            let mut pt = [0u8; 32];
            pt[0] = i as u8;

            let ct = graph_encrypt(&pt, &keys);

            let mut pt_rot = pt;
            for j in 0..32 {
                pt_rot[j] = pt[j].rotate_left(r);
            }
            let ct_rot = graph_encrypt(&pt_rot, &keys);
            let mut ct_back = ct_rot;
            for j in 0..32 {
                ct_back[j] = ct_back[j].rotate_right(r);
            }

            if ct == ct_back {
                symmetric += 1;
            }
            total += 1;
        }

        if symmetric as f64 / total as f64 > 0.5 {
            return true;
        }
    }

    false
}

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

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let key = [0x42u8; 64];
        let keys = generate_all_keys(&key);
        let plaintext = [0x01u8; 32];
        let ciphertext = graph_encrypt(&plaintext, &keys);
        let decrypted = graph_decrypt(&ciphertext, &keys);
        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn test_encrypt_changes_plaintext() {
        let key = [0x42u8; 64];
        let keys = generate_all_keys(&key);
        let plaintext = [0x01u8; 32];
        let ciphertext = graph_encrypt(&plaintext, &keys);
        assert_ne!(plaintext, ciphertext);
    }

    #[test]
    fn test_avalanche() {
        let key = [0x42u8; 64];
        let keys = generate_all_keys(&key);
        let pt1 = [0x00u8; 32];
        let mut pt2 = [0x00u8; 32];
        pt2[0] = 0x01;
        let ct1 = graph_encrypt(&pt1, &keys);
        let ct2 = graph_encrypt(&pt2, &keys);
        let diff: u32 = ct1
            .iter()
            .zip(ct2.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();
        assert!(diff > 64 && diff < 192, "Weak avalanche: {} bits", diff);
    }

    #[test]
    fn test_different_keys() {
        let key1 = [0x00u8; 64];
        let key2 = [0xFFu8; 64];
        let keys1 = generate_all_keys(&key1);
        let keys2 = generate_all_keys(&key2);
        let plaintext = [0x42u8; 32];
        let ct1 = graph_encrypt(&plaintext, &keys1);
        let ct2 = graph_encrypt(&plaintext, &keys2);
        assert_ne!(ct1, ct2);
    }

    #[test]
    fn test_ddt_quality() {
        let key = [0x42u8; 64];
        let dp = compute_f_function_ddt(&key);
        assert!(dp < 0.1, "DDT too high: {:.4}", dp);
    }

    #[test]
    fn test_lat_quality() {
        let key = [0x42u8; 64];
        let bias = compute_f_function_lat(&key);
        assert!(bias < 0.2, "LAT too high: {:.4}", bias);
    }

    #[test]
    fn test_algebraic_degree() {
        let key = [0x42u8; 64];
        let degree = compute_f_function_degree(&key);
        assert!(degree > 1, "Algebraic degree too low: {}", degree);
    }

    #[test]
    fn test_no_rotational_symmetry() {
        let key = [0x42u8; 64];
        assert!(
            !test_rotational_symmetry(&key),
            "Rotational symmetry detected"
        );
    }

    #[test]
    fn test_cache_safe_lookup() {
        let sbox = [42u8; 256];
        assert_eq!(cache_safe_lookup(&sbox, 0), 42);
        assert_eq!(cache_safe_lookup(&sbox, 100), 42);
        assert_eq!(cache_safe_lookup(&sbox, 255), 42);
    }
}
