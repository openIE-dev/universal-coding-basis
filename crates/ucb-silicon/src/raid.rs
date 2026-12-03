//! `#![no_std]` Computational RAID Policy Compiler, Landauer Cost Rule (`Eqs. 1-2`),
//! Exact Mersenne Prime-Field ($p = 2^{61} - 1$) Freivalds $O(n^2)$ Matmul Verifier, and
//! Exact MDS Lagrange Coded Computing (`LCC` / `RAID 6`, $K = 4, N = 8, f = 2$) Matmul Healer.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::{EnergyClass, FormalProofProvenance, QuorumReceiptScope, resolve_bft_quorum_5};

/// 9th Mersenne prime $p = 2^{61} - 1 = 2,305,843,009,213,693,951$.
pub const MERSENNE_P61: u64 = (1u64 << 61) - 1;

/// Exact CODATA 2019 `300 K * k_B * ln(2)` in rontojoules (`10^-27 J`): `2,870,979 rJ/bit`.
/// Dividing by `3` gives `100 K * k_B * ln(2) = 956,993 rJ/bit`.
const HUNDRED_K_LANDAUER_RJ_PER_BIT: u128 = 956_993;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaidError {
    InvalidZeroTemperature,
    ZeroOutputBits,
    BrokenMeterBelowLandauer {
        lambda_milli: u128,
        minimum_required_milli: u128,
    },
    DimensionMismatch {
        detail: String,
    },
    IllegalCapabilityOrSandboxEscape {
        requested_cap_mask: u64,
        granted_cap_mask: u64,
        sandbox_confined: bool,
    },
    EmptyWorkerPool,
    ZeroAggregateThroughput,
    InsufficientWorkersForFaultBudget {
        available_workers: usize,
        required_workers: usize,
    },
    DeadlineInfeasible {
        lp_makespan_ms: u64,
        deadline_ms: u64,
    },
    UnrecoverableByzantineCorruption {
        max_agreeing_shards: usize,
        required_honest_quorum: usize,
    },
}

// ============================================================================
// 1. Landauer Cost Rule (Eqs. 1-2): Ambient Cryogenic Pricing & Meter Sanity
// ============================================================================

/// Computes the dimensionless Landauer dissipation multiple $\Lambda_s \times 1,000$ (`milli`-units):
///
/// $$\Lambda_s = \frac{E_{\text{op}}}{N_{\text{bits}} \cdot k_B \cdot T_{\text{amb}} \cdot \ln 2}$$
///
/// Prices energy against ambient heat-rejection temperature `temp_kelvin` ($T_{\text{amb}}$ in Kelvin)
/// and returns `Err(RaidError::BrokenMeterBelowLandauer)` whenever $\Lambda_s < 1.0$ (`lambda_milli < 1_000`).
pub fn compute_landauer_lambda_milli(
    energy_pj: u64,
    output_bits: u64,
    temp_kelvin: u32,
) -> Result<u128, RaidError> {
    if temp_kelvin == 0 {
        return Err(RaidError::InvalidZeroTemperature);
    }
    if output_bits == 0 {
        return Err(RaidError::ZeroOutputBits);
    }
    // 1 pJ = 10^15 rJ; with * 100 (from 100 K constant) and * 1_000 (milli) => 10^20 scale factor.
    let den = u128::from(output_bits)
        .saturating_mul(HUNDRED_K_LANDAUER_RJ_PER_BIT)
        .saturating_mul(u128::from(temp_kelvin));
    if den == 0 {
        return Err(RaidError::ZeroOutputBits);
    }
    let scale: u128 = 100_000_000_000_000_000_000; // 10^20
    let lambda_milli = match u128::from(energy_pj).checked_mul(scale) {
        Some(num) => num / den,
        None => {
            // Overflow-safe fallback for multi-megajoule inputs (`energy_pj > 3.4e18`)
            let reduced_den = (den / 1_000_000).max(1);
            (u128::from(energy_pj) * (scale / 1_000_000)) / reduced_den
        }
    };

    if lambda_milli < 1_000 {
        return Err(RaidError::BrokenMeterBelowLandauer {
            lambda_milli,
            minimum_required_milli: 1_000,
        });
    }
    Ok(lambda_milli)
}

/// Prices cryogenic cold-stage heat `q_cold_pj` dissipated at `t_cold_kelvin` by the mandatory
/// ideal Carnot heat-pump work to reject that entropy into `t_amb_kelvin` ($E_{\text{amb}} \ge Q_{\text{cold}} \cdot \frac{T_{\text{amb}}}{T_{\text{cold}}}$).
pub fn price_cryogenic_carnot_ambient_pj(
    q_cold_pj: u64,
    t_cold_kelvin: u32,
    t_amb_kelvin: u32,
) -> Result<u64, RaidError> {
    if t_cold_kelvin == 0 || t_amb_kelvin == 0 {
        return Err(RaidError::InvalidZeroTemperature);
    }
    let eff_t_amb = t_amb_kelvin.max(t_cold_kelvin);
    let num = u128::from(q_cold_pj)
        .saturating_mul(u128::from(eff_t_amb))
        .saturating_add(u128::from(t_cold_kelvin) - 1);
    let wall_pj = num / u128::from(t_cold_kelvin);
    Ok(u64::try_from(wall_pj).unwrap_or(u64::MAX))
}

// ============================================================================
// 2. Mersenne Prime Field F_{2^61 - 1} Arithmetic & O(n^2) Freivalds Checker
// ============================================================================

/// Fast division-free Mersenne reduction modulo $p = 2^{61} - 1$ via `(x & P) + (x >> 61)`.
#[inline]
pub fn fp61_reduce_u128(x: u128) -> u64 {
    let p = u128::from(MERSENNE_P61);
    let s1 = (x & p) + (x >> 61);
    let s2 = (s1 & p) + (s1 >> 61);
    let r = s2 as u64;
    if r >= MERSENNE_P61 {
        r - MERSENNE_P61
    } else {
        r
    }
}

#[inline]
pub fn fp61_add(a: u64, b: u64) -> u64 {
    let s = a + b;
    let folded = (s & MERSENNE_P61) + (s >> 61);
    if folded >= MERSENNE_P61 {
        folded - MERSENNE_P61
    } else {
        folded
    }
}

#[inline]
pub fn fp61_sub(a: u64, b: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        MERSENNE_P61 - (b - a)
    }
}

#[inline]
pub fn fp61_mul(a: u64, b: u64) -> u64 {
    fp61_reduce_u128(u128::from(a) * u128::from(b))
}

pub fn fp61_pow(mut base: u64, mut exp: u64) -> u64 {
    let mut acc = 1u64;
    base = fp61_reduce_u128(u128::from(base));
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = fp61_mul(acc, base);
        }
        base = fp61_mul(base, base);
        exp >>= 1;
    }
    acc
}

/// Multiplicative inverse in $\mathbb{F}_{2^{61}-1}^\times$ by Fermat's Little Theorem ($a^{p-2} \bmod p$).
pub fn fp61_inv(a: u64) -> u64 {
    debug_assert!(a != 0 && a < MERSENNE_P61);
    fp61_pow(a, MERSENNE_P61 - 2)
}

#[inline]
pub fn fp61_from_i64(v: i64) -> u64 {
    if v >= 0 {
        fp61_reduce_u128(u128::from(v as u64))
    } else {
        let mag = v.unsigned_abs();
        let rem = fp61_reduce_u128(u128::from(mag));
        if rem == 0 { 0 } else { MERSENNE_P61 - rem }
    }
}

/// Balanced signed lift from $\mathbb{F}_{2^{61}-1}$ back to exact `i64` for $|v| \le (p - 1)/2$.
#[inline]
pub fn fp61_to_balanced_i64(x: u64) -> i64 {
    let half = MERSENNE_P61 / 2;
    if x <= half {
        x as i64
    } else {
        -((MERSENNE_P61 - x) as i64)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreivaldsCheckReport {
    pub m: usize,
    pub k: usize,
    pub n: usize,
    pub scalar_mul_ops_performed: usize,
    pub dense_gemm_ops_avoided: usize,
    pub verified_equal_mod_p61: bool,
    pub first_mismatch_row: Option<usize>,
}

/// Exact prime-field Freivalds matrix-multiplication verifier over $p = 2^{61} - 1$:
/// checks $A \cdot (B \cdot r) \equiv C \cdot r \pmod{2^{61} - 1}$ in $O(mk + kn + mn) = O(n^2)$
/// scalar multiplications instead of $O(mkn) = O(n^3)$.
///
/// The challenge vector $r \in \mathbb{F}_p^n$ is derived *after* `c` is committed using
/// `BLAKE3(verifier_seed || c_bytes)` so an untrusted worker cannot pre-aim a zero-sum delta into $\ker(r^T)$.
pub fn verify_matmul_freivalds_fp61(
    a: &[i64],
    b: &[i64],
    c: &[i64],
    m: usize,
    k: usize,
    n: usize,
    verifier_seed: &[u8; 32],
) -> Result<FreivaldsCheckReport, RaidError> {
    if m == 0 || k == 0 || n == 0 || a.len() != m * k || b.len() != k * n || c.len() != m * n {
        return Err(RaidError::DimensionMismatch {
            detail: format!(
                "expected A={}x{} ({}), B={}x{} ({}), C={}x{} ({}); got {}, {}, {}",
                m,
                k,
                m * k,
                k,
                n,
                k * n,
                m,
                n,
                m * n,
                a.len(),
                b.len(),
                c.len()
            ),
        });
    }

    // Bind post-commit challenge vector `r` over F_{2^61 - 1}
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"openie.ucb.raid.freivalds.fp61.v1|");
    hasher.update(verifier_seed);
    for &cell in c {
        hasher.update(&cell.to_le_bytes());
    }
    let mut xof = hasher.finalize_xof();
    let mut r = Vec::with_capacity(n);
    for _ in 0..n {
        let mut buf = [0u8; 8];
        xof.fill(&mut buf);
        let raw = u64::from_le_bytes(buf) & MERSENNE_P61;
        // Map into [1, p - 1] so no coordinate is trivially zeroed
        let elem = if raw == 0 || raw == MERSENNE_P61 {
            1
        } else {
            raw
        };
        r.push(elem);
    }

    // 1. w = B * r (mod p)  [k * n muls]
    let mut w = vec![0u64; k];
    for (row, w_row) in w.iter_mut().enumerate().take(k) {
        let mut acc = 0u64;
        let base = row * n;
        for col in 0..n {
            let prod = fp61_mul(fp61_from_i64(b[base + col]), r[col]);
            acc = fp61_add(acc, prod);
        }
        *w_row = acc;
    }

    // 2. Compare (A * w)_i vs (C * r)_i row by row [m * k + m * n muls]
    let mut first_mismatch_row = None;
    for row in 0..m {
        let mut lhs = 0u64;
        let a_base = row * k;
        for inner in 0..k {
            let prod = fp61_mul(fp61_from_i64(a[a_base + inner]), w[inner]);
            lhs = fp61_add(lhs, prod);
        }

        let mut rhs = 0u64;
        let c_base = row * n;
        for col in 0..n {
            let prod = fp61_mul(fp61_from_i64(c[c_base + col]), r[col]);
            rhs = fp61_add(rhs, prod);
        }

        if lhs != rhs && first_mismatch_row.is_none() {
            first_mismatch_row = Some(row);
        }
    }

    let ops = k * n + m * k + m * n;
    let dense = m * k * n;
    Ok(FreivaldsCheckReport {
        m,
        k,
        n,
        scalar_mul_ops_performed: ops,
        dense_gemm_ops_avoided: dense.saturating_sub(ops),
        verified_equal_mod_p61: first_mismatch_row.is_none(),
        first_mismatch_row,
    })
}

/// Evaluates classic Huang-Abraham (1984) fixed-vector `e = (1, 1, ..., 1)` row AND column
/// ABFT checksums: checks `C * e == A * (B * e)` and `e^T * C == (e^T * A) * B`.
///
/// Vulnerable to any rank-1 zero-row-sum, zero-col-sum Byzantine perturbation
/// ($\Delta_{0,0}=+\delta, \Delta_{0,1}=-\delta, \Delta_{1,0}=-\delta, \Delta_{1,1}=+\delta$).
pub fn verify_abft_fixed_ones_checksums(
    a: &[i64],
    b: &[i64],
    c: &[i64],
    m: usize,
    k: usize,
    n: usize,
) -> bool {
    if m == 0 || k == 0 || n == 0 || a.len() != m * k || b.len() != k * n || c.len() != m * n {
        return false;
    }
    // b_row_sums[j] = sum_col B[j, col]
    let mut b_row_sums = vec![0i128; k];
    for j in 0..k {
        b_row_sums[j] = (0..n).map(|col| i128::from(b[j * n + col])).sum();
    }
    // Check row checksums: sum_col C[i, col] == sum_j A[i, j] * b_row_sums[j]
    for i in 0..m {
        let c_sum: i128 = (0..n).map(|col| i128::from(c[i * n + col])).sum();
        let ab_sum: i128 = (0..k)
            .map(|j| i128::from(a[i * k + j]) * b_row_sums[j])
            .sum();
        if c_sum != ab_sum {
            return false;
        }
    }
    // a_col_sums[j] = sum_i A[i, j]
    let mut a_col_sums = vec![0i128; k];
    for j in 0..k {
        a_col_sums[j] = (0..m).map(|i| i128::from(a[i * k + j])).sum();
    }
    // Check column checksums: sum_i C[i, col] == sum_j a_col_sums[j] * B[j, col]
    for col in 0..n {
        let c_col_sum: i128 = (0..m).map(|i| i128::from(c[i * n + col])).sum();
        let ab_col_sum: i128 = (0..k)
            .map(|j| a_col_sums[j] * i128::from(b[j * n + col]))
            .sum();
        if c_col_sum != ab_col_sum {
            return false;
        }
    }
    true
}

/// Exact reference integer matrix multiplication `C = A * B`.
pub fn matmul_i64_exact(a: &[i64], b: &[i64], m: usize, k: usize, n: usize) -> Vec<i64> {
    let mut c = vec![0i64; m * n];
    for i in 0..m {
        for col in 0..n {
            let mut acc = 0i128;
            for j in 0..k {
                acc += i128::from(a[i * k + j]) * i128::from(b[j * n + col]);
            }
            c[i * n + col] = acc as i64;
        }
    }
    c
}

// ============================================================================
// 3. Exact MDS Lagrange Coded Matmul (`LCC` / `RAID 6`: K = 4, N = 8, f = 2)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LccCodedShard {
    pub worker_index: usize,
    pub eval_point_alpha: u64,
    pub block_rows: usize,
    pub cols: usize,
    pub coded_c_fp61: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LccMatmulHealReport {
    pub k_data_blocks: usize,
    pub n_total_shards: usize,
    pub f_byzantine_corrupted: usize,
    pub identified_corrupted_workers: Vec<usize>,
    pub agreeing_honest_shards: usize,
    pub reconstructed_c: Vec<i64>,
    pub exact_bit_identical_recovery: bool,
}

/// Evaluates Lagrange basis weight $\ell_j(x) = \prod_{m \neq j} \frac{x - \beta_m}{\beta_j - \beta_m} \pmod{2^{61}-1}$
/// for canonical interpolation nodes $\beta = [1, 2, 3, 4]$.
fn lagrange_basis_k4_fp61(betas: &[u64; 4], j: usize, x: u64) -> u64 {
    let mut num = 1u64;
    let mut den = 1u64;
    for (m, &bm) in betas.iter().enumerate() {
        if m != j {
            num = fp61_mul(num, fp61_sub(x, bm));
            den = fp61_mul(den, fp61_sub(betas[j], bm));
        }
    }
    fp61_mul(num, fp61_inv(den))
}

/// Evaluates general 4-point Lagrange interpolation at `target_x` from arbitrary distinct support `xs`.
fn lagrange_interp_4_at(xs: &[u64; 4], ys: &[u64; 4], target_x: u64) -> u64 {
    for idx in 0..4 {
        if xs[idx] == target_x {
            return ys[idx];
        }
    }
    let mut sum = 0u64;
    for (j, &y_j) in ys.iter().enumerate().take(4) {
        let w = lagrange_basis_k4_fp61(xs, j, target_x);
        sum = fp61_add(sum, fp61_mul(y_j, w));
    }
    sum
}

/// Encodes an $M \times D$ matrix `A` ($M$ divisible by $K = 4$) into $N = 8$ systematic + MDS parity
/// `LCC` row-block shards over $\mathbb{F}_{2^{61}-1}$, executes distributed shard matmuls $\tilde{C}_i = \tilde{A}_i \cdot B$,
/// injects arbitrary Byzantine corruptions on `corrupt_workers`, and blind-decodes the exact integer
/// product `C = A * B` (`N = K + 2f = 8` heals any `f = 2` Byzantine vendor corruptions!).
pub fn run_lcc_mds_coded_matmul_k4_n8(
    a: &[i64],
    b: &[i64],
    m: usize,
    d: usize,
    n_cols: usize,
    corrupt_workers: &[usize],
) -> Result<LccMatmulHealReport, RaidError> {
    if m == 0 || !m.is_multiple_of(4) || d == 0 || n_cols == 0 || a.len() != m * d || b.len() != d * n_cols {
        return Err(RaidError::DimensionMismatch {
            detail: "LCC K=4 requires M > 0 divisible by 4 and matching A (M x D), B (D x N) slices".to_string(),
        });
    }
    let block_rows = m / 4;
    let block_elems_a = block_rows * d;
    let block_elems_c = block_rows * n_cols;
    let betas: [u64; 4] = [1, 2, 3, 4];
    let alphas: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    // 1. Encode K=4 row blocks A_0..A_3 into N=8 coded shards A_tilde_0..A_tilde_7 at alpha_i = i + 1
    let mut shards = Vec::with_capacity(8);
    for (w_idx, &alpha) in alphas.iter().enumerate() {
        let mut coded_a = vec![0u64; block_elems_a];
        let weights: [u64; 4] = core::array::from_fn(|j| lagrange_basis_k4_fp61(&betas, j, alpha));
        for cell_idx in 0..block_elems_a {
            let mut acc = 0u64;
            for j in 0..4 {
                let a_val = fp61_from_i64(a[j * block_elems_a + cell_idx]);
                acc = fp61_add(acc, fp61_mul(weights[j], a_val));
            }
            coded_a[cell_idx] = acc;
        }

        // 2. Worker w_idx computes coded_c = coded_a * B (mod 2^61 - 1)
        let mut coded_c = vec![0u64; block_elems_c];
        for r in 0..block_rows {
            for col in 0..n_cols {
                let mut acc = 0u64;
                for inner in 0..d {
                    let b_val = fp61_from_i64(b[inner * n_cols + col]);
                    acc = fp61_add(acc, fp61_mul(coded_a[r * d + inner], b_val));
                }
                coded_c[r * n_cols + col] = acc;
            }
        }

        // 3. Inject arbitrary Byzantine corruption if w_idx is in corrupt_workers
        if corrupt_workers.contains(&w_idx) {
            for (idx, cell) in coded_c.iter_mut().enumerate() {
                let byz_delta = 0x1337_CAFE_u64
                    .wrapping_mul((w_idx as u64 + 3) * (idx as u64 + 11))
                    % (MERSENNE_P61 - 1)
                    + 1;
                *cell = fp61_add(*cell, byz_delta);
            }
        }

        shards.push(LccCodedShard {
            worker_index: w_idx,
            eval_point_alpha: alpha,
            block_rows,
            cols: n_cols,
            coded_c_fp61: coded_c,
        });
    }

    decode_lcc_k4_n8_blind(&shards, a, b, m, d, n_cols)
}

fn decode_lcc_k4_n8_blind(
    shards: &[LccCodedShard],
    a_ref: &[i64],
    b_ref: &[i64],
    m: usize,
    d: usize,
    n_cols: usize,
) -> Result<LccMatmulHealReport, RaidError> {
    let block_elems_c = shards[0].coded_c_fp61.len();
    let betas: [u64; 4] = [1, 2, 3, 4];

    // Unique MDS decoding (d_min = N - K + 1 = 5 >= 2f + 1 for f = 2):
    // Find a 4-shard subset S whose degree-<4 interpolant agrees with >= 6 of the 8 shards
    // across ALL matrix entries!
    let mut winning_subset: Option<[usize; 4]> = None;
    let mut max_agree = 0usize;

    'search: for i0 in 0..5 {
        for i1 in (i0 + 1)..6 {
            for i2 in (i1 + 1)..7 {
                for i3 in (i2 + 1)..8 {
                    let sub = [i0, i1, i2, i3];
                    let xs = [
                        shards[i0].eval_point_alpha,
                        shards[i1].eval_point_alpha,
                        shards[i2].eval_point_alpha,
                        shards[i3].eval_point_alpha,
                    ];
                    let mut agree_count = 0usize;
                    for w in 0..8 {
                        if sub.contains(&w) {
                            agree_count += 1;
                            continue;
                        }
                        let target_x = shards[w].eval_point_alpha;
                        let mut all_cells_match = true;
                        for cell in 0..block_elems_c {
                            let ys = [
                                shards[i0].coded_c_fp61[cell],
                                shards[i1].coded_c_fp61[cell],
                                shards[i2].coded_c_fp61[cell],
                                shards[i3].coded_c_fp61[cell],
                            ];
                            if lagrange_interp_4_at(&xs, &ys, target_x)
                                != shards[w].coded_c_fp61[cell]
                            {
                                all_cells_match = false;
                                break;
                            }
                        }
                        if all_cells_match {
                            agree_count += 1;
                        }
                    }
                    if agree_count > max_agree {
                        max_agree = agree_count;
                    }
                    if agree_count >= 6 {
                        winning_subset = Some(sub);
                        break 'search;
                    }
                }
            }
        }
    }

    let Some(sub) = winning_subset else {
        return Err(RaidError::UnrecoverableByzantineCorruption {
            max_agreeing_shards: max_agree,
            required_honest_quorum: 6,
        });
    };

    let xs = [
        shards[sub[0]].eval_point_alpha,
        shards[sub[1]].eval_point_alpha,
        shards[sub[2]].eval_point_alpha,
        shards[sub[3]].eval_point_alpha,
    ];

    // Identify which workers deviated from the unique degree-<4 polynomial
    let mut corrupted_workers = Vec::new();
    for w in 0..8 {
        let target_x = shards[w].eval_point_alpha;
        let matches = (0..block_elems_c).all(|cell| {
            let ys = [
                shards[sub[0]].coded_c_fp61[cell],
                shards[sub[1]].coded_c_fp61[cell],
                shards[sub[2]].coded_c_fp61[cell],
                shards[sub[3]].coded_c_fp61[cell],
            ];
            lagrange_interp_4_at(&xs, &ys, target_x) == shards[w].coded_c_fp61[cell]
        });
        if !matches {
            corrupted_workers.push(w);
        }
    }

    // Reconstruct systematic blocks C_0..C_3 at beta = [1, 2, 3, 4] and lift to signed i64
    let mut reconstructed_c = Vec::with_capacity(m * n_cols);
    for &beta in &betas {
        for cell in 0..block_elems_c {
            let ys = [
                shards[sub[0]].coded_c_fp61[cell],
                shards[sub[1]].coded_c_fp61[cell],
                shards[sub[2]].coded_c_fp61[cell],
                shards[sub[3]].coded_c_fp61[cell],
            ];
            let c_fp = lagrange_interp_4_at(&xs, &ys, beta);
            reconstructed_c.push(fp61_to_balanced_i64(c_fp));
        }
    }

    let expected_c = matmul_i64_exact(a_ref, b_ref, m, d, n_cols);
    let exact = reconstructed_c == expected_c;

    Ok(LccMatmulHealReport {
        k_data_blocks: 4,
        n_total_shards: 8,
        f_byzantine_corrupted: corrupted_workers.len(),
        identified_corrupted_workers: corrupted_workers,
        agreeing_honest_shards: 8 - max_agree.abs_diff(8).min(2),
        reconstructed_c,
        exact_bit_identical_recovery: exact,
    })
}

// ============================================================================
// 4. Seven-Step Ordered Computational RAID Policy Compiler (`compile_raid_schedule`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaidKernelClass {
    /// Linear or bounded-degree polynomial map (GEMM, NTT, convolution, attention projection).
    LinearPolynomial { algebraic_degree: u8 },
    /// Data-dependent branchy / irregular state transition (parsers, tree search, general code).
    BranchyIrregular,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParityEligibility {
    ParityEligible { algebraic_degree: u8 },
    MirrorOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedundancyStrategy {
    SingleVerifiedExecution,
    VerifyFirstErasureLcc { k_data: u8, n_shards: u8 },
    BlindByzantineLcc { k_data: u8, n_shards: u8 },
    EscalatingMirror {
        initial_fast_replicas: u8,
        max_conflict_replicas: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustBoundaryCryptoGate {
    NoneInternalCapabilityRealm,
    AlgebraicFreivaldsDischarged,
    ZkpSuccinctReceiptRequired,
    FheOrMpcConfidentialEnvelopeRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaidWorkerCapability {
    pub worker_id: String,
    pub vendor: String,
    pub throughput_units_per_ms: u64,
    pub energy_class: EnergyClass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaidStripeAllocation {
    pub worker_id: String,
    pub vendor: String,
    pub rate_units_per_ms: u64,
    pub assigned_work_units: u64,
    pub estimated_finish_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaidPolicyInput {
    pub requested_cap_mask: u64,
    pub granted_cap_mask: u64,
    pub sandbox_confined: bool,
    pub kernel_class: RaidKernelClass,
    pub freivalds_verifier_available: bool,
    pub zero_retry_hard_realtime: bool,
    pub byzantine_fault_budget_f: u8,
    pub data_blocks_k: u8,
    pub total_work_units: u64,
    pub deadline_ms: u64,
    pub crosses_untrusted_boundary: bool,
    pub confidential_inputs_required: bool,
    pub workers: Vec<RaidWorkerCapability>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaidCompilerStepId {
    Step1CapabilitySandboxGate,
    Step2KernelClassGate,
    Step3VerifyFirstFreivaldsGate,
    Step4CodedParityLccGate,
    Step5EscalatingMirrorGate,
    Step6CapabilitySizedLpStripeGate,
    Step7TrustBoundaryZkpFheGate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaidCompiledSchedule {
    pub ordered_steps_executed: [RaidCompilerStepId; 7],
    pub parity_eligibility: ParityEligibility,
    pub verify_first_freivalds_enabled: bool,
    pub redundancy_strategy: RedundancyStrategy,
    pub stripe_allocations: Vec<RaidStripeAllocation>,
    pub lp_makespan_ms: u64,
    pub naive_equal_stripe_bottleneck_ms: u64,
    pub lp_strictly_beats_min_rate_bottleneck: bool,
    pub trust_boundary_gate: TrustBoundaryCryptoGate,
}

/// Executes the **7-Step Ordered Computational RAID Policy Compiler**:
/// 1. `Capability/Sandbox Grant Gate` (refuse illegal capabilities or unconfined sandboxes),
/// 2. `Kernel Class Gate` (`BranchyIrregular => MirrorOnly`, `LinearPolynomial => ParityEligible`),
/// 3. `Verify-First Freivalds Gate` ($O(n^2)$ algebraic verification over $p = 2^{61} - 1$),
/// 4. `Coded Parity LCC Gate` (`K + f` under Verify-First erasure or `K + 2f` blind BFT),
/// 5. `Escalating Mirror Gate` (`f + 1` initial replicas escalating to `2f + 1` only on mismatch),
/// 6. `Capability-Sized LP Stripe Gate` ($x_i \propto r_i$ under deadline $D$, never bottlenecked to $\min_i r_i$),
/// 7. `Trust-Boundary ZKP/FHE Gate` (cryptographic proof/confidentiality only when needed across trust seams).
pub fn compile_raid_schedule(input: &RaidPolicyInput) -> Result<RaidCompiledSchedule, RaidError> {
    // Step 1: Capability / Sandbox Grant Gate (mandatory first check — refuse illegal immediately)
    if !input.sandbox_confined || (input.requested_cap_mask & !input.granted_cap_mask) != 0 {
        return Err(RaidError::IllegalCapabilityOrSandboxEscape {
            requested_cap_mask: input.requested_cap_mask,
            granted_cap_mask: input.granted_cap_mask,
            sandbox_confined: input.sandbox_confined,
        });
    }
    if input.workers.is_empty() {
        return Err(RaidError::EmptyWorkerPool);
    }

    // Step 2: Kernel Algebraic Class Gate
    let parity_eligibility = match input.kernel_class {
        RaidKernelClass::BranchyIrregular => ParityEligibility::MirrorOnly,
        RaidKernelClass::LinearPolynomial { algebraic_degree } => {
            ParityEligibility::ParityEligible {
                algebraic_degree: algebraic_degree.max(1),
            }
        }
    };

    // Step 3: Verify-First Freivalds Gate
    let verify_first_freivalds_enabled = matches!(
        parity_eligibility,
        ParityEligibility::ParityEligible { .. }
    ) && input.freivalds_verifier_available;

    // Step 4 & Step 5: Coded Parity LCC vs Escalating Mirror (f+1 -> 2f+1)
    let f = input.byzantine_fault_budget_f;
    let k = input.data_blocks_k.max(1);
    let redundancy_strategy = if f == 0 {
        RedundancyStrategy::SingleVerifiedExecution
    } else {
        match parity_eligibility {
            ParityEligibility::ParityEligible { algebraic_degree } => {
                let base_coded = k.saturating_mul(algebraic_degree).saturating_sub(algebraic_degree - 1);
                if verify_first_freivalds_enabled && !input.zero_retry_hard_realtime {
                    // Verify-First turns Byzantine faults into detected erasures: N = base + f
                    RedundancyStrategy::VerifyFirstErasureLcc {
                        k_data: k,
                        n_shards: base_coded.saturating_add(f),
                    }
                } else {
                    // Blind zero-retry BFT MDS code: N = base + 2f (e.g. K=4, deg=1, f=2 => N=8)
                    RedundancyStrategy::BlindByzantineLcc {
                        k_data: k,
                        n_shards: base_coded.saturating_add(2 * f),
                    }
                }
            }
            ParityEligibility::MirrorOnly => {
                // Step 5: Escalating Mirror (start with f + 1; escalate up to 2f + 1 only on digest disagreement)
                RedundancyStrategy::EscalatingMirror {
                    initial_fast_replicas: f.saturating_add(1),
                    max_conflict_replicas: (2 * f).saturating_add(1),
                }
            }
        }
    };

    let min_workers_needed = match redundancy_strategy {
        RedundancyStrategy::SingleVerifiedExecution => 1usize,
        RedundancyStrategy::VerifyFirstErasureLcc { n_shards, .. }
        | RedundancyStrategy::BlindByzantineLcc { n_shards, .. } => usize::from(n_shards),
        RedundancyStrategy::EscalatingMirror {
            max_conflict_replicas,
            ..
        } => usize::from(max_conflict_replicas),
    };
    if input.workers.len() < min_workers_needed {
        return Err(RaidError::InsufficientWorkersForFaultBudget {
            available_workers: input.workers.len(),
            required_workers: min_workers_needed,
        });
    }

    // Step 6: Capability-Sized LP Stripe (size x_i proportional to r_i under deadline D)
    let sum_rates: u128 = input
        .workers
        .iter()
        .map(|w| u128::from(w.throughput_units_per_ms))
        .sum();
    if sum_rates == 0 {
        return Err(RaidError::ZeroAggregateThroughput);
    }

    let total_w = u128::from(input.total_work_units);
    let mut allocations = Vec::with_capacity(input.workers.len());
    let mut assigned_sum = 0u64;
    let mut remainders: Vec<(usize, u128)> = Vec::with_capacity(input.workers.len());

    for (idx, w) in input.workers.iter().enumerate() {
        let num = total_w * u128::from(w.throughput_units_per_ms);
        let base_x = (num / sum_rates) as u64;
        let rem = num % sum_rates;
        assigned_sum += base_x;
        remainders.push((idx, rem));
        allocations.push(RaidStripeAllocation {
            worker_id: w.worker_id.clone(),
            vendor: w.vendor.clone(),
            rate_units_per_ms: w.throughput_units_per_ms,
            assigned_work_units: base_x,
            estimated_finish_ms: 0,
        });
    }

    let mut leftover = input.total_work_units.saturating_sub(assigned_sum);
    remainders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for &(idx, _) in &remainders {
        if leftover == 0 {
            break;
        }
        if allocations[idx].rate_units_per_ms > 0 {
            allocations[idx].assigned_work_units += 1;
            leftover -= 1;
        }
    }

    let mut lp_makespan_ms = 0u64;
    for alloc in &mut allocations {
        alloc.estimated_finish_ms = if alloc.assigned_work_units == 0 {
            0
        } else {
            alloc
                .assigned_work_units
                .div_ceil(alloc.rate_units_per_ms.max(1))
        };
        if alloc.estimated_finish_ms > lp_makespan_ms {
            lp_makespan_ms = alloc.estimated_finish_ms;
        }
    }

    // Naive equal-stripe makespan (bottlenecked by the slowest active worker `min_i r_i`)
    let min_rate = input
        .workers
        .iter()
        .map(|w| w.throughput_units_per_ms)
        .filter(|&r| r > 0)
        .min()
        .unwrap_or(1);
    let equal_per_worker = input
        .total_work_units
        .div_ceil(input.workers.len() as u64);
    let naive_equal_ms = equal_per_worker.div_ceil(min_rate);

    if lp_makespan_ms > input.deadline_ms {
        return Err(RaidError::DeadlineInfeasible {
            lp_makespan_ms,
            deadline_ms: input.deadline_ms,
        });
    }

    // Step 7: Trust-Boundary Cryptographic Gate (ZKP / FHE only when required across untrusted seam)
    let trust_boundary_gate = if input.confidential_inputs_required {
        TrustBoundaryCryptoGate::FheOrMpcConfidentialEnvelopeRequired
    } else if !input.crosses_untrusted_boundary {
        TrustBoundaryCryptoGate::NoneInternalCapabilityRealm
    } else if verify_first_freivalds_enabled {
        TrustBoundaryCryptoGate::AlgebraicFreivaldsDischarged
    } else {
        TrustBoundaryCryptoGate::ZkpSuccinctReceiptRequired
    };

    Ok(RaidCompiledSchedule {
        ordered_steps_executed: [
            RaidCompilerStepId::Step1CapabilitySandboxGate,
            RaidCompilerStepId::Step2KernelClassGate,
            RaidCompilerStepId::Step3VerifyFirstFreivaldsGate,
            RaidCompilerStepId::Step4CodedParityLccGate,
            RaidCompilerStepId::Step5EscalatingMirrorGate,
            RaidCompilerStepId::Step6CapabilitySizedLpStripeGate,
            RaidCompilerStepId::Step7TrustBoundaryZkpFheGate,
        ],
        parity_eligibility,
        verify_first_freivalds_enabled,
        redundancy_strategy,
        stripe_allocations: allocations,
        lp_makespan_ms,
        naive_equal_stripe_bottleneck_ms: naive_equal_ms,
        lp_strictly_beats_min_rate_bottleneck: lp_makespan_ms < naive_equal_ms,
        trust_boundary_gate,
    })
}

// ============================================================================
// 5. Computational RAID Conformance Suite (`data/computational-raid-conformance.json`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputationalRaidConformanceReport {
    pub schema: &'static str,
    pub receipt_scope: QuorumReceiptScope,
    pub proof_provenance: FormalProofProvenance,
    pub landauer_300k_valid_lambda_milli: u128,
    pub landauer_sub_unity_broken_meter_refused: bool,
    pub cryo_carnot_ambient_priced_pj: u64,
    pub abft_fixed_passes_on_adversarial_delta: bool,
    pub freivalds_fp61_catches_abft_bypass: bool,
    pub lcc_k4_n8_all_28_two_fault_pairs_healed: bool,
    pub bft_quorum_5_heals_two_faults: bool,
    pub illegal_capability_refused_at_step1: bool,
    pub branchy_kernel_routed_to_escalating_mirror: bool,
    pub linear_kernel_routed_to_verify_first_lcc: bool,
    pub lp_stripe_makespan_ms: u64,
    pub naive_equal_bottleneck_ms: u64,
    pub lp_beats_slowest_worker_bottleneck: bool,
    pub untrusted_branchy_requires_zkp_gate: bool,
    pub all_raid_gates_admitted: bool,
}

pub fn evaluate_computational_raid_conformance() -> ComputationalRaidConformanceReport {
    // 1. Landauer cost rule + sub-Landauer broken-meter refusal + cryogenic Carnot pricing
    let valid_lambda = compute_landauer_lambda_milli(43, 256, 300).unwrap_or(0);
    let broken_refused = matches!(
        compute_landauer_lambda_milli(1, 1_000_000_000, 300),
        Err(RaidError::BrokenMeterBelowLandauer { .. })
    );
    let cryo_wall_pj = price_cryogenic_carnot_ambient_pj(10, 4, 300).unwrap_or(0);

    // 2. Adversarial zero-row/col-sum corruption C' bypassing Huang-Abraham (1,1,...,1) ABFT vs Freivalds F_{2^61-1}
    let a = [3i64, -2, 5, 1, 4, 7, -1, 2, 6, 0, -3, 4, 2, 5, 1, -2];
    let b = [2i64, 1, -4, 3, 0, 5, 2, -1, -3, 2, 6, 1, 4, -2, 1, 3];
    let c_true = matmul_i64_exact(&a, &b, 4, 4, 4);
    let mut c_adv = c_true.clone();
    // Rank-1 zero-sum 2x2 block: +1337, -1337; -1337, +1337
    c_adv[0] += 1337;
    c_adv[1] -= 1337;
    c_adv[4] -= 1337;
    c_adv[5] += 1337;

    let abft_fixed_passes = verify_abft_fixed_ones_checksums(&a, &b, &c_adv, 4, 4, 4);
    let seed = [0x42u8; 32];
    let freiv_clean = verify_matmul_freivalds_fp61(&a, &b, &c_true, 4, 4, 4, &seed)
        .is_ok_and(|r| r.verified_equal_mod_p61);
    let freiv_catches = verify_matmul_freivalds_fp61(&a, &b, &c_adv, 4, 4, 4, &seed)
        .is_ok_and(|r| !r.verified_equal_mod_p61);

    // 3. Exhaustive all C(8, 2) = 28 two-vendor Byzantine shard corruptions in K=4, N=8 LCC coded matmul
    let a_8x4: [i64; 32] = core::array::from_fn(|i| ((i as i64 * 7) % 19) - 9);
    let b_4x4: [i64; 16] = core::array::from_fn(|i| ((i as i64 * 5 + 3) % 17) - 8);
    let mut healed_pairs = 0usize;
    for w0 in 0..7usize {
        for w1 in (w0 + 1)..8usize {
            if let Ok(rep) = run_lcc_mds_coded_matmul_k4_n8(&a_8x4, &b_4x4, 8, 4, 4, &[w0, w1])
                && rep.exact_bit_identical_recovery
                && rep.identified_corrupted_workers == vec![w0, w1]
            {
                healed_pairs += 1;
            }
        }
    }
    let lcc_all_28_ok = healed_pairs == 28;

    // 4. 5-vendor resolve_bft_quorum_5 parity check
    let q5 = resolve_bft_quorum_5(&[
        "b3:2b27c5fb",
        "b3:deadbeef_rogue1",
        "b3:2b27c5fb",
        "b3:deadbeef_rogue2",
        "b3:2b27c5fb",
    ]);
    let q5_ok = q5.zero_retry_healed && q5.winning_votes == 3;

    // 5. 7-Step Ordered Policy Compiler checks
    let workers = vec![
        RaidWorkerCapability {
            worker_id: "m3-ultra".to_string(),
            vendor: "Apple".to_string(),
            throughput_units_per_ms: 500,
            energy_class: EnergyClass::ReportedCounter,
        },
        RaidWorkerCapability {
            worker_id: "thor-blackwell".to_string(),
            vendor: "NVIDIA".to_string(),
            throughput_units_per_ms: 400,
            energy_class: EnergyClass::MeasuredShunt,
        },
        RaidWorkerCapability {
            worker_id: "zen5-8060s".to_string(),
            vendor: "AMD".to_string(),
            throughput_units_per_ms: 350,
            energy_class: EnergyClass::ReportedCounter,
        },
        RaidWorkerCapability {
            worker_id: "xeon-w2150b-vega64".to_string(),
            vendor: "Intel".to_string(),
            throughput_units_per_ms: 200,
            energy_class: EnergyClass::Unmetered,
        },
        RaidWorkerCapability {
            worker_id: "qcm6490-htp".to_string(),
            vendor: "Qualcomm".to_string(),
            throughput_units_per_ms: 50,
            energy_class: EnergyClass::MeasuredShunt,
        },
        RaidWorkerCapability {
            worker_id: "artix7-0dsp".to_string(),
            vendor: "Xilinx".to_string(),
            throughput_units_per_ms: 25,
            energy_class: EnergyClass::Unmetered,
        },
    ];

    let mut illegal_inp = RaidPolicyInput {
        requested_cap_mask: 0xFF,
        granted_cap_mask: 0x0F,
        sandbox_confined: true,
        kernel_class: RaidKernelClass::LinearPolynomial {
            algebraic_degree: 1,
        },
        freivalds_verifier_available: true,
        zero_retry_hard_realtime: false,
        byzantine_fault_budget_f: 2,
        data_blocks_k: 4,
        total_work_units: 15_250,
        deadline_ms: 15,
        crosses_untrusted_boundary: true,
        confidential_inputs_required: false,
        workers: workers.clone(),
    };
    let step1_refused = matches!(
        compile_raid_schedule(&illegal_inp),
        Err(RaidError::IllegalCapabilityOrSandboxEscape { .. })
    );

    illegal_inp.requested_cap_mask = 0x0F;
    let linear_sched = compile_raid_schedule(&illegal_inp).expect("valid linear RAID schedule");
    let linear_ok = linear_sched.verify_first_freivalds_enabled
        && linear_sched.redundancy_strategy
            == RedundancyStrategy::VerifyFirstErasureLcc {
                k_data: 4,
                n_shards: 6,
            }
        && linear_sched.trust_boundary_gate
            == TrustBoundaryCryptoGate::AlgebraicFreivaldsDischarged
        && linear_sched.lp_strictly_beats_min_rate_bottleneck;

    let mut branchy_inp = illegal_inp.clone();
    branchy_inp.kernel_class = RaidKernelClass::BranchyIrregular;
    branchy_inp.byzantine_fault_budget_f = 2;
    let branchy_sched = compile_raid_schedule(&branchy_inp).expect("valid branchy RAID schedule");
    let branchy_ok = !branchy_sched.verify_first_freivalds_enabled
        && branchy_sched.parity_eligibility == ParityEligibility::MirrorOnly
        && branchy_sched.redundancy_strategy
            == RedundancyStrategy::EscalatingMirror {
                initial_fast_replicas: 3,
                max_conflict_replicas: 5,
            }
        && branchy_sched.trust_boundary_gate == TrustBoundaryCryptoGate::ZkpSuccinctReceiptRequired;

    let all_ok = valid_lambda > 1_000
        && broken_refused
        && cryo_wall_pj == 750
        && abft_fixed_passes
        && freiv_clean
        && freiv_catches
        && lcc_all_28_ok
        && q5_ok
        && step1_refused
        && linear_ok
        && branchy_ok;

    ComputationalRaidConformanceReport {
        schema: "openie.ucb.computational-raid.v2.3",
        receipt_scope: QuorumReceiptScope::HostSoftwareContract,
        proof_provenance: q5.proof_provenance,
        landauer_300k_valid_lambda_milli: valid_lambda,
        landauer_sub_unity_broken_meter_refused: broken_refused,
        cryo_carnot_ambient_priced_pj: cryo_wall_pj,
        abft_fixed_passes_on_adversarial_delta: abft_fixed_passes,
        freivalds_fp61_catches_abft_bypass: freiv_catches,
        lcc_k4_n8_all_28_two_fault_pairs_healed: lcc_all_28_ok,
        bft_quorum_5_heals_two_faults: q5_ok,
        illegal_capability_refused_at_step1: step1_refused,
        branchy_kernel_routed_to_escalating_mirror: branchy_ok,
        linear_kernel_routed_to_verify_first_lcc: linear_ok,
        lp_stripe_makespan_ms: linear_sched.lp_makespan_ms,
        naive_equal_bottleneck_ms: linear_sched.naive_equal_stripe_bottleneck_ms,
        lp_beats_slowest_worker_bottleneck: linear_sched.lp_strictly_beats_min_rate_bottleneck,
        untrusted_branchy_requires_zkp_gate: branchy_sched.trust_boundary_gate
            == TrustBoundaryCryptoGate::ZkpSuccinctReceiptRequired,
        all_raid_gates_admitted: all_ok,
    }
}
