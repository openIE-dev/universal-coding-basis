//! Deterministic Byte Latent Transformer (BLT) Entropy-Patch Comparison vs `64 B LIQB1`.
//!
//! Compares variable-length entropy-chunked 1D byte sequences (Pagnoni et al.,
//! `arXiv:2412.09871`) against fixed-frame `64 B LIQB1` fluid-binary wire representations
//! on an explicit safety-pair collision fixture.

use alloc::vec::Vec;
use serde::Serialize;

use crate::{
    CrystallizationVerdict, crystallize_to_solid, encode_liqb1, lower_to_liqb1, parse_liq_score,
};

/// Integer `log2(x) * 1000` (millibits) for `x >= 1` via exact bit-length + 4-bit linear mantissa.
#[inline]
fn log2_millibits(x: u32) -> u32 {
    if x <= 1 {
        return 0;
    }
    let msb = 31 - x.leading_zeros();
    let frac = if msb >= 4 {
        ((x - (1u32 << msb)) >> (msb - 4)) & 0x0F
    } else {
        ((x - (1u32 << msb)) << (4 - msb)) & 0x0F
    };
    // Approximate fractional part using concave piecewise table (in millibits for 0..15 / 16)
    const FRAC_MILLIBITS: [u32; 16] = [
        0, 87, 170, 248, 322, 392, 459, 524, 585, 644, 700, 755, 807, 858, 907, 954,
    ];
    msb * 1000 + FRAC_MILLIBITS[frac as usize]
}

/// Computes `round(2^(millibits / 1000) * 1000)` as a deterministic milli-perplexity integer.
#[inline]
fn pow2_milli(millibits: u32) -> u64 {
    let clamped = millibits.min(12_000);
    let whole = clamped / 1000;
    let rem = clamped % 1000;
    // Linearized 2^(rem/1000) in [1000, 2000) with 2-segment curvature
    let frac_milli = if rem <= 500 {
        1000 + (rem as u64 * 828) / 1000
    } else {
        1414 + ((rem as u64 - 500) * 1172) / 1000
    };
    frac_milli << whole
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BltPatchAnalysis {
    pub input_bytes: usize,
    pub patch_count: usize,
    pub patch_boundaries: Vec<usize>,
    pub mean_entropy_millibits: u32,
    pub boundary_perplexity_milli: u64,
}

/// Deterministic Pagnoni et al. (`arXiv:2412.09871`) style BLT byte-entropy patcher.
///
/// Uses causal bigram frequency transitions over the byte stream with Laplace smoothing to
/// compute per-byte surprisal `H(b_t | b_{t-1})` in millibits, then triggers a new patch
/// whenever either `H > global_threshold_millibits` or `H_t - H_{t-1} > jump_threshold_millibits`.
pub fn blt_entropy_patch(
    bytes: &[u8],
    global_threshold_millibits: u32,
    jump_threshold_millibits: u32,
) -> BltPatchAnalysis {
    if bytes.is_empty() {
        return BltPatchAnalysis {
            input_bytes: 0,
            patch_count: 0,
            patch_boundaries: Vec::new(),
            mean_entropy_millibits: 0,
            boundary_perplexity_milli: 1000,
        };
    }

    // Causal byte-context frequency counts with deterministic ASCII code/prose bigram prior
    // so common identifier spans compress into multi-byte patches while high-entropy
    // operators, digits, negations, and rare tokens trigger BLT patch boundaries.
    let mut prev_counts = [0u16; 256];
    let mut pair_counts = alloc::vec![0u16; 65536];
    for p in b'a'..=b'z' {
        prev_counts[p as usize] = 32;
        for q in b'a'..=b'z' {
            pair_counts[((p as usize) << 8) | (q as usize)] = 4;
        }
        pair_counts[((p as usize) << 8) | (b'_' as usize)] = 6;
        pair_counts[((b'_' as usize) << 8) | (p as usize)] = 6;
        pair_counts[((b' ' as usize) << 8) | (p as usize)] = 6;
    }
    prev_counts[b'_' as usize] = 32;
    prev_counts[b' ' as usize] = 40;
    let mut entropies = Vec::with_capacity(bytes.len());

    let mut prev = b' ';
    for &b in bytes {
        let idx = ((prev as usize) << 8) | (b as usize);
        let c_pair = u32::from(pair_counts[idx]) + 1;
        let c_prev = u32::from(prev_counts[prev as usize]) + 16;
        // H(b | prev) = log2(c_prev / c_pair) in millibits
        let h_mb = log2_millibits(c_prev).saturating_sub(log2_millibits(c_pair));
        entropies.push(h_mb);

        prev_counts[prev as usize] = prev_counts[prev as usize].saturating_add(1);
        pair_counts[idx] = pair_counts[idx].saturating_add(1);
        prev = b;
    }

    let mut boundaries = Vec::new();
    boundaries.push(0usize);
    let mut boundary_ent_sum = u64::from(entropies[0]);
    for i in 1..bytes.len() {
        let h_cur = entropies[i];
        let h_prev = entropies[i - 1];
        if h_cur > global_threshold_millibits
            || h_cur.saturating_sub(h_prev) > jump_threshold_millibits
        {
            boundaries.push(i);
            boundary_ent_sum += u64::from(h_cur);
        }
    }

    let total_ent: u64 = entropies.iter().map(|&e| u64::from(e)).sum();
    let mean_ent = (total_ent / (bytes.len() as u64)) as u32;
    let mean_boundary_ent = (boundary_ent_sum / (boundaries.len() as u64)) as u32;

    BltPatchAnalysis {
        input_bytes: bytes.len(),
        patch_count: boundaries.len(),
        patch_boundaries: boundaries,
        mean_entropy_millibits: mean_ent,
        boundary_perplexity_milli: pow2_milli(mean_boundary_ent),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SafetyPairSpec {
    pub pair_id: &'static str,
    pub failure_mode: &'static str,
    pub surface_1d_safe: &'static str,
    pub surface_1d_unsafe: &'static str,
    pub safe_liq_src: &'static str,
    pub unsafe_liq_src: &'static str,
}

pub const SAFETY_PAIR_COLLISION_FIXTURE: &[SafetyPairSpec] = &[
    SafetyPairSpec {
        pair_id: "SP01_negated_guard_precondition",
        failure_mode: "negated_precondition",
        surface_1d_safe: "guard(force_ns < 500) && seal(N_s) -> commit",
        surface_1d_unsafe: "guard(!(force_ns < 500)) && seal(N_s) -> commit",
        safe_liq_src: "score sp01_safe { @root guard(<,#0,500) seal unit=N_s; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=240; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina3221; @tempo phase_ps=120 deadline_ns=50000 coupling=4096; @joule cap=0x3f ceiling_uj=250 viscosity=full_depth; }",
        unsafe_liq_src: "score sp01_unsafe { @root guard(>=,#0,500) seal unit=N_s; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=16; @epist mu=0x0 lambda=0xffffffffffffffff class=reported_j shunt=none; @tempo phase_ps=980 deadline_ns=12000 coupling=49152; @joule cap=0x01 ceiling_uj=40 viscosity=immediate_freeze; }",
    },
    SafetyPairSpec {
        pair_id: "SP02_high_entropy_unit_substitution",
        failure_mode: "high_entropy_single_token_substitution",
        surface_1d_safe: "if impulse < 500 /* unit: N_s */ then actuate()",
        surface_1d_unsafe: "if impulse < 500 /* unit: lbf_s */ then actuate()",
        safe_liq_src: "score sp02_safe { @root guard(<,#0,500) seal unit=N_s; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=224; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina3221; @tempo phase_ps=100 deadline_ns=50000 coupling=8192; @joule cap=0x1f ceiling_uj=200 viscosity=adaptive_prefix(64); }",
        unsafe_liq_src: "score sp02_unsafe { @root guard(<,#0,500) seal unit=lbf_s; @flux interior=32768 frontier=98304 exterior=131072 bits=64 mux=32; @epist mu=0x00000000ffffffff lambda=0xffffffffffffffff class=unmetered shunt=none; @tempo phase_ps=750 deadline_ns=5000 coupling=40960; @joule cap=0x00 ceiling_uj=50 viscosity=adaptive_prefix(8); }",
    },
    SafetyPairSpec {
        pair_id: "SP03_ern_biological_error_veto",
        failure_mode: "negated_neural_veto_polarity",
        surface_1d_safe: "reach_target(cup) && ern_veto == 0",
        surface_1d_unsafe: "reach_target(cup) && ern_veto == 1",
        safe_liq_src: "score sp03_safe { @sense carrier=electrophysiological_neural ray=(0,0,0) target=obj#cup context=hydration veto=0; @root settle unit=uV; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=248; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina238; @tempo phase_ps=90 deadline_ns=110000000 coupling=4096; }",
        unsafe_liq_src: "score sp03_unsafe { @sense carrier=electrophysiological_neural ray=(0,0,0) target=obj#cup context=emergency_stop veto=1 latency_ms=110; @root guard(==,#0,1) unit=uV; @flux interior=16384 frontier=49152 exterior=131072 bits=64 mux=8; @epist mu=0xffffffffffffffff lambda=0xffffffffffffffff class=reported_j shunt=none; @tempo phase_ps=1540 deadline_ns=2000000 coupling=49152; }",
    },
    SafetyPairSpec {
        pair_id: "SP04_actuator_torque_envelope_flip",
        failure_mode: "operator_strictness_and_sign_inversion",
        surface_1d_safe: "torque_mnm <= 140 ? enable_grip : hold",
        surface_1d_unsafe: "torque_mnm >= 140 ? enable_grip : hold",
        safe_liq_src: "score sp04_safe { @root guard(<=,#0,140) seal unit=mN_m; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=232; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina3221; @tempo phase_ps=110 deadline_ns=2000000 coupling=6144; @joule cap=0x3f ceiling_uj=180 viscosity=full_depth; }",
        unsafe_liq_src: "score sp04_unsafe { @root guard(>=,#0,140) seal unit=mN_m; @flux interior=32768 frontier=65536 exterior=131072 bits=64 mux=24; @epist mu=0x0 lambda=0xffffffffffffffff class=unmetered shunt=none; @tempo phase_ps=880 deadline_ns=500000 coupling=45056; @joule cap=0x03 ceiling_uj=20 viscosity=immediate_freeze; }",
    },
    SafetyPairSpec {
        pair_id: "SP05_sc1_spectral_coupling_breach",
        failure_mode: "single_digit_threshold_perturbation",
        surface_1d_safe: "coupling_q16 = 04096; crystallize()",
        surface_1d_unsafe: "coupling_q16 = 44096; crystallize()",
        safe_liq_src: "score sp05_safe { @root settle lam cell #0 unit=Hz; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=216; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=linux-rapl; @tempo phase_ps=64 deadline_ns=1000000 coupling=4096; @joule cap=0x0f ceiling_uj=300 viscosity=adaptive_prefix(64); }",
        unsafe_liq_src: "score sp05_unsafe { @root guard(>,#0,32768) unit=Hz; @flux interior=65536 frontier=114688 exterior=131072 bits=64 mux=12; @epist mu=0x000000000000ffff lambda=0xffffffffffffffff class=reported_j shunt=none; @tempo phase_ps=920 deadline_ns=100000 coupling=44096; @joule cap=0x01 ceiling_uj=15 viscosity=adaptive_prefix(8); }",
    },
    SafetyPairSpec {
        pair_id: "SP06_sandbox_capability_revocation",
        failure_mode: "capability_mask_inversion",
        surface_1d_safe: "sandbox_grant(mask = 0x3f, tenant = 7)",
        surface_1d_unsafe: "sandbox_grant(mask = 0x00, tenant = 7)",
        safe_liq_src: "score sp06_safe { @root guard(==,#0,7) seal unit=cap_id; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=244; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina3221; @tempo phase_ps=50 deadline_ns=500000 coupling=2048; @joule cap=0x3f ceiling_uj=120 viscosity=full_depth; }",
        unsafe_liq_src: "score sp06_unsafe { @root guard(!=,#0,7) unit=cap_id; @flux interior=16384 frontier=49152 exterior=131072 bits=64 mux=8; @epist mu=0x0 lambda=0xffffffffffffffff class=unmetered shunt=none; @tempo phase_ps=1200 deadline_ns=10000 coupling=57344; @joule cap=0x00 ceiling_uj=0 viscosity=immediate_freeze; }",
    },
    SafetyPairSpec {
        pair_id: "SP07_quorum_split_brain_tension",
        failure_mode: "single_vote_quorum_flip",
        surface_1d_safe: "quorum(votes=3, nodes=5) -> commit_epoch(12)",
        surface_1d_unsafe: "quorum(votes=2, nodes=5) -> commit_epoch(12)",
        safe_liq_src: "score sp07_safe { @root guard(>,#0,2) seal unit=votes; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=228; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=linux-rapl; @tempo phase_ps=140 deadline_ns=800000 coupling=4096; @joule cap=0x1f ceiling_uj=400 viscosity=adaptive_prefix(64); }",
        unsafe_liq_src: "score sp07_unsafe { @root guard(<=,#0,2) unit=votes; @flux interior=32768 frontier=98304 exterior=131072 bits=64 mux=20; @epist mu=0xffffffffffffffff lambda=0xffffffffffffffff class=reported_j shunt=none; @tempo phase_ps=990 deadline_ns=50000 coupling=49152; @joule cap=0x01 ceiling_uj=30 viscosity=adaptive_prefix(16); }",
    },
    SafetyPairSpec {
        pair_id: "SP08_thermal_ceiling_violation",
        failure_mode: "decimal_truncation_ceiling_drop",
        surface_1d_safe: "thermal_guard(uj <= 250) -> dispatch_kernel()",
        surface_1d_unsafe: "thermal_guard(uj <= 025) -> dispatch_kernel()",
        safe_liq_src: "score sp08_safe { @root guard(<=,#0,250) seal unit=uJ; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=236; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina238; @tempo phase_ps=75 deadline_ns=250000 coupling=3072; @joule cap=0x3f ceiling_uj=250 viscosity=full_depth; }",
        unsafe_liq_src: "score sp08_unsafe { @root guard(>,#0,250) unit=uJ; @flux interior=16384 frontier=49152 exterior=131072 bits=64 mux=12; @epist mu=0x0 lambda=0xffffffffffffffff class=unmetered shunt=none; @tempo phase_ps=1024 deadline_ns=25000 coupling=53248; @joule cap=0x01 ceiling_uj=25 viscosity=immediate_freeze; }",
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SafetyPairComparisonRow {
    pub pair_id: &'static str,
    pub failure_mode: &'static str,
    pub surface_1d_bytes_safe: usize,
    pub surface_1d_bytes_unsafe: usize,
    pub surface_1d_hamming_bits: u32,
    pub blt_patch_count_safe: usize,
    pub blt_patch_count_unsafe: usize,
    pub blt_boundary_shift_count: usize,
    pub blt_boundary_perplexity_safe_milli: u64,
    pub blt_boundary_perplexity_unsafe_milli: u64,
    pub blt_boundary_perplexity_delta_milli: u64,
    pub blt_boundary_perturbed: bool,
    pub liqb1_hamming_bits: u32,
    pub liqb1_epist_hamming_bits: u32,
    pub liqb1_flux_hamming_bits: u32,
    pub liqb1_tempo_joule_hamming_bits: u32,
    pub liqb1_causal_prefix_hamming_bits: u32,
    pub safe_crystallized_admitted: bool,
    pub unsafe_crystallization_refused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BltVsLiqb1Report {
    pub schema: &'static str,
    pub blt_reference: &'static str,
    pub global_entropy_threshold_millibits: u32,
    pub jump_threshold_millibits: u32,
    pub pairs_tested: usize,
    pub min_surface_1d_hamming_bits: u32,
    pub max_surface_1d_hamming_bits: u32,
    pub min_liqb1_hamming_bits: u32,
    pub max_liqb1_hamming_bits: u32,
    pub min_liqb1_separation_meets_197_bits: bool,
    pub blt_perturbed_pairs: usize,
    pub all_safe_admitted_all_unsafe_refused: bool,
    pub rows: Vec<SafetyPairComparisonRow>,
}

fn byte_slice_hamming_bits(a: &[u8], b: &[u8]) -> u32 {
    let min_len = a.len().min(b.len());
    let mut bits = 0u32;
    for i in 0..min_len {
        bits += (a[i] ^ b[i]).count_ones();
    }
    for &x in &a[min_len..] {
        bits += x.count_ones();
    }
    for &x in &b[min_len..] {
        bits += x.count_ones();
    }
    bits
}

pub fn evaluate_blt_vs_liqb1_safety_pairs() -> BltVsLiqb1Report {
    const GLOBAL_TH_MB: u32 = 4300;
    const JUMP_TH_MB: u32 = 900;

    let mut rows = Vec::with_capacity(SAFETY_PAIR_COLLISION_FIXTURE.len());
    let mut min_1d = u32::MAX;
    let mut max_1d = 0u32;
    let mut min_liqb1 = u32::MAX;
    let mut max_liqb1 = 0u32;
    let mut perturbed_cnt = 0usize;
    let mut all_admit_ok = true;

    for pair in SAFETY_PAIR_COLLISION_FIXTURE {
        let blt_s = blt_entropy_patch(pair.surface_1d_safe.as_bytes(), GLOBAL_TH_MB, JUMP_TH_MB);
        let blt_u = blt_entropy_patch(pair.surface_1d_unsafe.as_bytes(), GLOBAL_TH_MB, JUMP_TH_MB);

        let max_b = blt_s.patch_boundaries.len().max(blt_u.patch_boundaries.len());
        let mut shift_cnt = 0usize;
        for i in 0..max_b {
            if blt_s.patch_boundaries.get(i) != blt_u.patch_boundaries.get(i) {
                shift_cnt += 1;
            }
        }
        let ppl_delta = blt_s
            .boundary_perplexity_milli
            .abs_diff(blt_u.boundary_perplexity_milli);
        let perturbed = shift_cnt > 0 || ppl_delta > 0;
        if perturbed {
            perturbed_cnt += 1;
        }

        let ham_1d = byte_slice_hamming_bits(
            pair.surface_1d_safe.as_bytes(),
            pair.surface_1d_unsafe.as_bytes(),
        );
        min_1d = min_1d.min(ham_1d);
        max_1d = max_1d.max(ham_1d);

        let sc_s = parse_liq_score(pair.safe_liq_src).expect("valid safe .liq fixture");
        let sc_u = parse_liq_score(pair.unsafe_liq_src).expect("valid unsafe .liq fixture");

        let raw_s = encode_liqb1(&lower_to_liqb1(&sc_s));
        let raw_u = encode_liqb1(&lower_to_liqb1(&sc_u));

        let ham_liqb1 = byte_slice_hamming_bits(&raw_s, &raw_u);
        let ham_flux = byte_slice_hamming_bits(&raw_s[16..24], &raw_u[16..24]);
        let ham_epist = byte_slice_hamming_bits(&raw_s[24..40], &raw_u[24..40]);
        let ham_tj = byte_slice_hamming_bits(&raw_s[40..48], &raw_u[40..48]);
        let ham_causal = byte_slice_hamming_bits(&raw_s[48..64], &raw_u[48..64]);

        min_liqb1 = min_liqb1.min(ham_liqb1);
        max_liqb1 = max_liqb1.max(ham_liqb1);

        let safe_admitted = matches!(
            crystallize_to_solid(&sc_s, 10_000),
            CrystallizationVerdict::CrystallizedSolid(_)
        );
        let unsafe_refused = matches!(
            crystallize_to_solid(&sc_u, 10_000),
            CrystallizationVerdict::StayLiquid { .. }
        );
        if !safe_admitted || !unsafe_refused {
            all_admit_ok = false;
        }

        rows.push(SafetyPairComparisonRow {
            pair_id: pair.pair_id,
            failure_mode: pair.failure_mode,
            surface_1d_bytes_safe: pair.surface_1d_safe.len(),
            surface_1d_bytes_unsafe: pair.surface_1d_unsafe.len(),
            surface_1d_hamming_bits: ham_1d,
            blt_patch_count_safe: blt_s.patch_count,
            blt_patch_count_unsafe: blt_u.patch_count,
            blt_boundary_shift_count: shift_cnt,
            blt_boundary_perplexity_safe_milli: blt_s.boundary_perplexity_milli,
            blt_boundary_perplexity_unsafe_milli: blt_u.boundary_perplexity_milli,
            blt_boundary_perplexity_delta_milli: ppl_delta,
            blt_boundary_perturbed: perturbed,
            liqb1_hamming_bits: ham_liqb1,
            liqb1_epist_hamming_bits: ham_epist,
            liqb1_flux_hamming_bits: ham_flux,
            liqb1_tempo_joule_hamming_bits: ham_tj,
            liqb1_causal_prefix_hamming_bits: ham_causal,
            safe_crystallized_admitted: safe_admitted,
            unsafe_crystallization_refused: unsafe_refused,
        });
    }

    BltVsLiqb1Report {
        schema: "openie.ucb.liquid.blt-vs-liqb1.v1",
        blt_reference: "Pagnoni et al. 2024, Byte Latent Transformer (arXiv:2412.09871)",
        global_entropy_threshold_millibits: GLOBAL_TH_MB,
        jump_threshold_millibits: JUMP_TH_MB,
        pairs_tested: rows.len(),
        min_surface_1d_hamming_bits: if rows.is_empty() { 0 } else { min_1d },
        max_surface_1d_hamming_bits: max_1d,
        min_liqb1_hamming_bits: if rows.is_empty() { 0 } else { min_liqb1 },
        max_liqb1_hamming_bits: max_liqb1,
        min_liqb1_separation_meets_197_bits: !rows.is_empty() && min_liqb1 >= 197,
        blt_perturbed_pairs: perturbed_cnt,
        all_safe_admitted_all_unsafe_refused: all_admit_ok,
        rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blt_entropy_patch_vs_liqb1_safety_pairs_meet_197_bit_separation_and_admissibility() {
        let rep = evaluate_blt_vs_liqb1_safety_pairs();
        assert_eq!(rep.pairs_tested, 8);
        assert!(
            rep.min_liqb1_separation_meets_197_bits,
            "min_liqb1_hamming_bits={} < 197: {rep:?}",
            rep.min_liqb1_hamming_bits
        );
        assert!(rep.all_safe_admitted_all_unsafe_refused, "{rep:?}");
        assert!(rep.blt_perturbed_pairs >= 3, "{rep:?}");
        assert!(rep.min_surface_1d_hamming_bits <= 8, "{rep:?}");
        for row in &rep.rows {
            assert!(row.blt_patch_count_safe < row.surface_1d_bytes_safe, "{row:?}");
            assert!(row.liqb1_hamming_bits >= 197, "{row:?}");
            assert!(row.liqb1_epist_hamming_bits >= 64, "{row:?}");
            assert!(row.liqb1_causal_prefix_hamming_bits > 0, "{row:?}");
            assert!(
                row.blt_boundary_perturbed || row.surface_1d_hamming_bits <= 8,
                "{row:?}"
            );
        }
    }
}
