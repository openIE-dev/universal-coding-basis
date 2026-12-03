#![no_std]
#![forbid(unsafe_code)]
//! `ucb-fabric` (`v1.2.0`) — Orthogonal `R1–R5` Fabric Utilization, Physical-AI RTOS/Robotic Safety,
//! Fixed-Point `HierFormJepa` Replay Airlock (`R-PROPOSER`), Edit-Time `LSP` Loop & Cleanroom `R-PRICE-1`.
//!
//! Closes the hardware, concurrency, timing, dataflow, proposer-airlock, and measured-pricing open items:
//! 1. **`R1` Scheduling & Real-Time Control**: Exact floor `ppb` Liu–Layland Rate-Monotonic bound (`0` floats),
//!    deterministic priority dispatch, `Zephyr` & `seL4` manifest emission, worst-case `WCET`/`KiB` gear
//!    selection, and async planner/executor `chunk_coherent` transition verification.
//! 2. **`R2` Shared-Memory Race Elimination**: Epoch-barrier & capability-region happens-before race prover.
//! 3. **`R3` Cache-Line & Bank Layout**: `64 B` / `128 B` false-sharing detector + padded offset synthesizer
//!    and exact `gcd(stride, banks)` SRAM bank-conflict analyzer.
//! 4. **`R4` Clock-Domain Crossing, Static `WCET` & Robotic Safety**: Gray-code / 2-FF `CDC` verifier,
//!    loop-bounded `WCET` cycle accumulator, and `ISO/TS 15066` + `EU 2023/1230` Module-A actuator cell gate.
//! 5. **`R5` Synchronous Dataflow (`SDF`), `22`-Fabric Placement & Thor Dual-Shunt Ledger**: Exact `gcd`
//!    Lee–Messerschmitt balance-equation solver, `22`-fabric placement table (`est_pj` strictly separated
//!    from `MeasuredShunt`), and the `4` Jetson Thor `TI INA3221` (`!= TI INA238`) shunt receipts.
//! 6. **`L5` Competence Airlock (`HierFormJepa` `Q16.16` + `VICReg` + `R-PROPOSER`), Edit-Time `LSP` &
//!    Cleanroom `R-PRICE-1` / `R-BUDGET` / `R-DEPS`**: Non-collapse latent proposer isolated behind
//!    deterministic probe replay, zero-escaped-error edit-time diagnostics, and measured-only pricing.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ucb_core::{MEASURED_GRAMMARS_TOTAL, canonical_molecules, molecules_union_footprint};

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[must_use]
pub const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[must_use]
pub const fn lcm_u128(a: u128, b: u128) -> u128 {
    if a == 0 || b == 0 {
        0
    } else {
        (a / gcd_u128(a, b)) * b
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 1. AXIS R1 — Exact Integer Rate-Monotonic Scheduling, RTOS Emission & Realtime
// ═══════════════════════════════════════════════════════════════════════════════

/// Exact floor parts-per-billion (`1_000_000_000 == 1.0`) of Liu–Layland's bound `n * (2^(1/n) - 1)`.
/// Using floor integer bounds ensures floating-point rounding NEVER optimistically admits an overload!
pub const LIU_LAYLAND_FLOOR_PPB_1_TO_16: [u64; 16] = [
    1_000_000_000, // n = 1: 1.000000000
    828_427_124,   // n = 2: 2*(sqrt(2)-1) = 0.8284271247...
    779_763_149,   // n = 3: 0.7797631496...
    756_828_460,   // n = 4: 0.7568284600...
    743_491_774,   // n = 5: 0.7434917749...
    734_772_289,   // n = 6: 0.7347722898...
    728_626_604,   // n = 7: 0.7286266044...
    724_061_861,   // n = 8: 0.7240618613...
    720_537_689,   // n = 9: 0.7205376896...
    717_734_625,   // n = 10: 0.7177346253...
    715_451_929,   // n = 11: 0.7154519290...
    713_557_132,   // n = 12: 0.7135571329...
    711_958_930,   // n = 13: 0.7119589304...
    710_592_937,   // n = 14: 0.7105929375...
    709_411_802,   // n = 15: 0.7094118020...
    708_380_510,   // n = 16: 0.7083805105...
];

/// Conservative asymptotic floor `ln(2) = 0.6931471805599...` for `n > 16`.
pub const LIU_LAYLAND_LN2_FLOOR_PPB: u64 = 693_147_180;

#[must_use]
pub const fn liu_layland_floor_ppb(n: usize) -> u64 {
    if n == 0 {
        0
    } else if n <= 16 {
        LIU_LAYLAND_FLOOR_PPB_1_TO_16[n - 1]
    } else {
        LIU_LAYLAND_LN2_FLOOR_PPB
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodicRtosTask {
    pub name: String,
    pub period_us: u64,
    pub wcet_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R1SchedulabilityReport {
    pub tasks_count: usize,
    pub utilization_ceil_ppb: u64,
    pub liu_layland_floor_ppb: u64,
    pub schedulable_admitted: bool,
    pub refusal_reason: Option<String>,
    pub priority_order: Vec<String>,
    pub zephyr_prj_conf: Option<String>,
    pub zephyr_main_c: Option<String>,
    pub sel4_manifest_json: Option<String>,
}

/// Verify Rate-Monotonic schedulability in exact `u128` rational arithmetic (`0` floats):
/// Checks `sum(wcet_i / period_i) == num / den <= bound_ppb / 1_000_000_000` by exact cross-multiplication
/// `num * 1_000_000_000 <= den * bound_ppb`. Above the sufficient bound, refuses fail-safe ("unknown").
#[must_use]
pub fn verify_r1_rm_schedulability_and_emit(tasks: &[PeriodicRtosTask]) -> R1SchedulabilityReport {
    if tasks.is_empty() {
        return R1SchedulabilityReport {
            tasks_count: 0,
            utilization_ceil_ppb: 0,
            liu_layland_floor_ppb: 0,
            schedulable_admitted: false,
            refusal_reason: Some("empty_task_set".into()),
            priority_order: Vec::new(),
            zephyr_prj_conf: None,
            zephyr_main_c: None,
            sel4_manifest_json: None,
        };
    }
    let bound_ppb = liu_layland_floor_ppb(tasks.len());
    let mut common_den: u128 = 1;
    for t in tasks {
        if t.period_us == 0 || t.wcet_us == 0 || t.wcet_us > t.period_us {
            return R1SchedulabilityReport {
                tasks_count: tasks.len(),
                utilization_ceil_ppb: 1_000_000_000,
                liu_layland_floor_ppb: bound_ppb,
                schedulable_admitted: false,
                refusal_reason: Some(format!("invalid_period_or_wcet:{}", t.name)),
                priority_order: Vec::new(),
                zephyr_prj_conf: None,
                zephyr_main_c: None,
                sel4_manifest_json: None,
            };
        }
        common_den = lcm_u128(common_den, u128::from(t.period_us));
    }
    let mut sum_num: u128 = 0;
    for t in tasks {
        sum_num = sum_num.saturating_add(u128::from(t.wcet_us) * (common_den / u128::from(t.period_us)));
    }
    let lhs = sum_num.saturating_mul(1_000_000_000);
    let rhs = common_den.saturating_mul(u128::from(bound_ppb));
    let ceil_ppb = lhs.div_ceil(common_den).min(u128::from(u64::MAX)) as u64;

    if lhs > rhs {
        return R1SchedulabilityReport {
            tasks_count: tasks.len(),
            utilization_ceil_ppb: ceil_ppb,
            liu_layland_floor_ppb: bound_ppb,
            schedulable_admitted: false,
            refusal_reason: Some(format!(
                "exceeds_liu_layland_sufficient_bound:{ceil_ppb}_ppb_gt_{bound_ppb}_ppb"
            )),
            priority_order: Vec::new(),
            zephyr_prj_conf: None,
            zephyr_main_c: None,
            sel4_manifest_json: None,
        };
    }

    let mut ordered: Vec<&PeriodicRtosTask> = tasks.iter().collect();
    ordered.sort_by(|a, b| a.period_us.cmp(&b.period_us).then_with(|| a.name.cmp(&b.name)));
    let prio_names: Vec<String> = ordered.iter().map(|t| t.name.clone()).collect();

    let prj_conf =
        "CONFIG_MULTITHREADING=y\nCONFIG_TIMESLICING=n\nCONFIG_THREAD_NAME=y\n".to_string();
    let mut main_c = String::from("#include <zephyr/kernel.h>\n");
    for t in &ordered {
        let sleep_ms = (t.period_us / 1_000).max(1);
        main_c.push_str(&format!(
            "void {name}_entry(void *a, void *b, void *c) {{ (void)a; (void)b; (void)c; for (;;) {{ /* wcet {wcet}us */ k_msleep({sleep_ms}); }} }}\n",
            name = t.name,
            wcet = t.wcet_us,
        ));
    }
    for i in 0..ordered.len() {
        main_c.push_str(&format!(
            "K_THREAD_STACK_DEFINE(stack{i}, 1024);\nstatic struct k_thread t{i};\n"
        ));
    }
    main_c.push_str("int main(void) {\n");
    for (i, t) in ordered.iter().enumerate() {
        main_c.push_str(&format!(
            "  k_thread_create(&t{i}, stack{i}, K_THREAD_STACK_SIZEOF(stack{i}), {name}_entry, NULL, NULL, NULL, {i}, 0, K_NO_WAIT);\n",
            name = t.name,
        ));
    }
    main_c.push_str("  return 0;\n}\n");

    let mut sel4_threads = Vec::with_capacity(ordered.len());
    for (i, t) in ordered.iter().enumerate() {
        sel4_threads.push(format!(
            "{{\"pd\":\"{}\",\"priority\":{},\"period_us\":{},\"wcet_us\":{},\"passive_ipc\":true}}",
            t.name,
            254usize.saturating_sub(i),
            t.period_us,
            t.wcet_us
        ));
    }
    let sel4_json = format!(
        "{{\"schema\":\"openie.sel4.rm.v1\",\"schedulable\":true,\"utilization_ceil_ppb\":{},\"bound_ppb\":{},\"threads\":[{}]}}",
        ceil_ppb,
        bound_ppb,
        sel4_threads.join(",")
    );

    R1SchedulabilityReport {
        tasks_count: tasks.len(),
        utilization_ceil_ppb: ceil_ppb,
        liu_layland_floor_ppb: bound_ppb,
        schedulable_admitted: true,
        refusal_reason: None,
        priority_order: prio_names,
        zephyr_prj_conf: Some(prj_conf),
        zephyr_main_c: Some(main_c),
        sel4_manifest_json: Some(sel4_json),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeLoopBudget {
    pub period_us: u64,
    pub deadline_us: u64,
    pub memory_kib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeCandidateGear {
    pub gear_id: &'static str,
    pub wcet_us: u64,
    pub memory_kib: u64,
    pub benefit_units: u64,
    pub cost_pj: u64,
}

pub const CANONICAL_CONTROL_GEARS: &[RealtimeCandidateGear; 4] = &[
    RealtimeCandidateGear {
        gear_id: "g0-lookup",
        wcet_us: 5,
        memory_kib: 64,
        benefit_units: 1_000,
        cost_pj: 9_174, // Measured Thor INA3221 G0 single lookup (9.174 nJ)
    },
    RealtimeCandidateGear {
        gear_id: "g2-jit-hot",
        wcet_us: 50,
        memory_kib: 512,
        benefit_units: 2_000,
        cost_pj: 20_000_000,
    },
    RealtimeCandidateGear {
        gear_id: "g2-jit-cold-spike",
        wcet_us: 20_000,
        memory_kib: 2_048,
        benefit_units: 2_000,
        cost_pj: 20_000_000,
    },
    RealtimeCandidateGear {
        gear_id: "g4-proposer",
        wcet_us: 2_000_000,
        memory_kib: 1_048_576,
        benefit_units: 8_000,
        cost_pj: 5_000_000_000_000,
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RealtimeGearVerdict {
    Admitted {
        selected_gear_id: String,
        wcet_us: u64,
        memory_kib: u64,
        refused_slow_gears: Vec<String>,
    },
    RefusedNoFittingGear {
        reason: String,
    },
}

#[must_use]
pub fn select_realtime_control_gear(
    budget: RealtimeLoopBudget,
    gears: &[RealtimeCandidateGear],
) -> RealtimeGearVerdict {
    if budget.period_us == 0 || budget.deadline_us == 0 || budget.deadline_us > budget.period_us {
        return RealtimeGearVerdict::RefusedNoFittingGear {
            reason: "invalid_loop_deadline_gt_period".into(),
        };
    }
    let mut refused = Vec::new();
    let mut best: Option<&RealtimeCandidateGear> = None;
    for g in gears {
        if g.cost_pj == 0 {
            return RealtimeGearVerdict::RefusedNoFittingGear {
                reason: format!("zero_cost_gear_forbidden:{}", g.gear_id),
            };
        }
        if g.wcet_us > budget.deadline_us || g.memory_kib > budget.memory_kib {
            refused.push(g.gear_id.to_string());
            continue;
        }
        let better = match best {
            None => true,
            Some(prev) => {
                // Compare benefit_units / cost_pj via exact cross-multiplication
                let lhs = u128::from(g.benefit_units) * u128::from(prev.cost_pj);
                let rhs = u128::from(prev.benefit_units) * u128::from(g.cost_pj);
                lhs > rhs || (lhs == rhs && g.gear_id < prev.gear_id)
            }
        };
        if better {
            best = Some(g);
        }
    }
    match best {
        Some(g) => RealtimeGearVerdict::Admitted {
            selected_gear_id: g.gear_id.to_string(),
            wcet_us: g.wcet_us,
            memory_kib: g.memory_kib,
            refused_slow_gears: refused,
        },
        None => RealtimeGearVerdict::RefusedNoFittingGear {
            reason: "all_gears_exceed_wcet_or_memory_budget".into(),
        },
    }
}

/// Async planner/executor action-chunk transition invariant (`realtime::chunk_coherent`) in integer micrometers (`um`).
#[must_use]
pub fn verify_async_chunk_coherence_um(plan_um: &[i64], ticks_um: &[i64], tol_um: i64) -> bool {
    if tol_um < 0 {
        return false;
    }
    let mut idx = 0usize;
    for &t in ticks_um {
        if idx < plan_um.len() && (t - plan_um[idx]).abs() <= tol_um {
            idx += 1;
        }
    }
    idx == plan_um.len()
}

// ═══════════════════════════════════════════════════════════════════════════════
// 2. AXES R2 & R3 — Shared-Memory Race Prover, False Sharing & SRAM Bank Stride
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryEpochAccess {
    pub worker_id: u16,
    pub barrier_epoch: u32,
    pub buffer_id: String,
    pub offset_bytes: u64,
    pub len_bytes: u64,
    pub is_write: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R2RaceAuditReport {
    pub accesses_checked: usize,
    pub race_conflicts_count: usize,
    pub first_conflict: Option<String>,
    pub race_free_admitted: bool,
}

#[must_use]
pub fn verify_r2_shared_memory_race_freedom(accesses: &[MemoryEpochAccess]) -> R2RaceAuditReport {
    let mut conflicts = 0usize;
    let mut first_conflict = None;
    for i in 0..accesses.len() {
        for j in (i + 1)..accesses.len() {
            let a = &accesses[i];
            let b = &accesses[j];
            if a.worker_id == b.worker_id
                || a.barrier_epoch != b.barrier_epoch
                || a.buffer_id != b.buffer_id
                || (!a.is_write && !b.is_write)
            {
                continue;
            }
            let a_end = a.offset_bytes.saturating_add(a.len_bytes);
            let b_end = b.offset_bytes.saturating_add(b.len_bytes);
            if a.offset_bytes < b_end && b.offset_bytes < a_end {
                conflicts += 1;
                if first_conflict.is_none() {
                    first_conflict = Some(format!(
                        "epoch={}:buf={}:worker_{}_vs_worker_{}",
                        a.barrier_epoch, a.buffer_id, a.worker_id, b.worker_id
                    ));
                }
            }
        }
    }
    R2RaceAuditReport {
        accesses_checked: accesses.len(),
        race_conflicts_count: conflicts,
        first_conflict,
        race_free_admitted: conflicts == 0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcurrentFieldLayout {
    pub field_name: String,
    pub offset_bytes: u32,
    pub size_bytes: u32,
    pub owning_core: u16,
    pub is_mutable_atomic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R3CacheAndBankReport {
    pub cache_line_bytes: u32,
    pub false_sharing_pairs: usize,
    pub synthesized_padded_offsets: Vec<(String, u32)>,
    pub sram_bank_conflict_way: u32,
    pub cache_and_bank_clean: bool,
}

#[must_use]
pub fn verify_r3_cache_line_and_bank_layout(
    fields: &[ConcurrentFieldLayout],
    cache_line_bytes: u32,
    sram_stride_words: u32,
    sram_banks: u32,
) -> R3CacheAndBankReport {
    let line = cache_line_bytes.max(64);
    let mut false_pairs = 0usize;
    for i in 0..fields.len() {
        for j in (i + 1)..fields.len() {
            let a = &fields[i];
            let b = &fields[j];
            if a.owning_core == b.owning_core || (!a.is_mutable_atomic && !b.is_mutable_atomic) {
                continue;
            }
            let a_line_start = a.offset_bytes / line;
            let a_line_end = a.offset_bytes.saturating_add(a.size_bytes.saturating_sub(1)) / line;
            let b_line_start = b.offset_bytes / line;
            let b_line_end = b.offset_bytes.saturating_add(b.size_bytes.saturating_sub(1)) / line;
            if a_line_start <= b_line_end && b_line_start <= a_line_end {
                false_pairs += 1;
            }
        }
    }
    let mut padded = Vec::with_capacity(fields.len());
    let mut cursor = 0u32;
    let mut prev_core: Option<u16> = None;
    for f in fields {
        if let Some(pc) = prev_core
            && pc != f.owning_core
            && f.is_mutable_atomic
            && !cursor.is_multiple_of(line)
        {
            cursor = cursor.div_ceil(line) * line;
        }
        padded.push((f.field_name.clone(), cursor));
        cursor = cursor.saturating_add(f.size_bytes.max(1));
        prev_core = Some(f.owning_core);
    }
    let banks = sram_banks.max(1);
    let conflict_way = if sram_stride_words == 0 {
        banks
    } else {
        gcd_u128(u128::from(sram_stride_words), u128::from(banks)) as u32
    };
    R3CacheAndBankReport {
        cache_line_bytes: line,
        false_sharing_pairs: false_pairs,
        synthesized_padded_offsets: padded,
        sram_bank_conflict_way: conflict_way,
        cache_and_bank_clean: false_pairs == 0 && conflict_way == 1,
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 3. AXIS R4 — Gray-Code CDC, Loop-Bounded WCET & ISO/TS 15066 + EU 2023/1230
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CdcScheme {
    TwoFlipFlopSingleBit,
    GrayCodeFifoPointer,
    ReqAckHandshakeBus,
    UnsynchronizedBinaryBus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdcCrossingSpec {
    pub signal_name: String,
    pub src_clk_mhz: u32,
    pub dst_clk_mhz: u32,
    pub width_bits: u16,
    pub scheme: CdcScheme,
    pub consecutive_samples: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R4CdcAndWcetReport {
    pub cdc_admitted: bool,
    pub cdc_refusal: Option<String>,
    pub max_hamming_step: u32,
    pub worst_case_cycles: Option<u64>,
    pub worst_case_us: Option<u64>,
}

#[must_use]
pub fn verify_r4_cdc_and_static_wcet(
    cdc: &CdcCrossingSpec,
    loop_bounds_and_body_cycles: &[(Option<u64>, u64)],
    clock_mhz: u32,
) -> R4CdcAndWcetReport {
    let mut max_hamming = 0u32;
    for win in cdc.consecutive_samples.windows(2) {
        let h = (win[0] ^ win[1]).count_ones();
        if h > max_hamming {
            max_hamming = h;
        }
    }
    let mut cdc_refusal = None;
    match cdc.scheme {
        CdcScheme::UnsynchronizedBinaryBus => {
            cdc_refusal = Some("unsynchronized_binary_cdc_bus_refused".into());
        }
        CdcScheme::TwoFlipFlopSingleBit if cdc.width_bits != 1 => {
            cdc_refusal = Some("two_ff_synchronizer_requires_1bit_signal".into());
        }
        CdcScheme::GrayCodeFifoPointer if max_hamming > 1 => {
            cdc_refusal = Some(format!("gray_code_pointer_glitched_hamming_{max_hamming}"));
        }
        _ => {}
    }

    let mut total_cycles: Option<u64> = Some(0);
    for &(bound_opt, body_cyc) in loop_bounds_and_body_cycles {
        match (total_cycles, bound_opt) {
            (Some(acc), Some(max_iters)) => {
                total_cycles = acc.checked_add(max_iters.saturating_mul(body_cyc));
            }
            _ => {
                total_cycles = None;
                break;
            }
        }
    }
    let clk = u64::from(clock_mhz.max(1));
    let wcet_us = total_cycles.map(|c| c.div_ceil(clk));

    R4CdcAndWcetReport {
        cdc_admitted: cdc_refusal.is_none() && wcet_us.is_some(),
        cdc_refusal,
        max_hamming_step: max_hamming,
        worst_case_cycles: total_cycles,
        worst_case_us: wcet_us,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Iso15066ActuatorCertReport {
    pub episodes_tested: usize,
    pub episodes_passed: usize,
    pub max_observed_force_mn: u64,
    pub max_observed_pressure_pa: u64,
    pub iso_ts_15066_ceiling_force_mn: u64,
    pub iso_ts_15066_ceiling_pressure_pa: u64,
    pub iso_ts_15066_admitted: bool,
    pub eu_2023_1230_module_a_sha256: String,
}

/// Deterministic fixed-point (`um`, `um/s`, `mN`, `Pa`) closed-loop actuator cell certification
/// matching `competence-catalog/src/hil_mujoco.rs` (`ISO/TS 15066` `<= 140 N`, `<= 200 kPa` + `EU 2023/1230` Module-A).
#[must_use]
pub fn certify_r4_iso15066_actuator_cell(
    initial_seeds_mm_and_mms: &[(i64, i64)],
    contact_area_mm2: u64,
    kp_mn_per_mm: i64,
    kd_mn_per_mms: i64,
) -> Iso15066ActuatorCertReport {
    const MAX_FORCE_MN: u64 = 140_000; // 140.0 N
    const MAX_PRESSURE_PA: u64 = 200_000; // 200 kPa
    let area = contact_area_mm2.max(1); // 1 mN / 1 mm^2 = 1,000 Pa
    let mut passed = 0usize;
    let mut peak_force_mn = 0u64;
    let mut peak_pressure_pa = 0u64;
    let mut trace_acc = Vec::new();

    for &(x0_mm, v0_mms) in initial_seeds_mm_and_mms {
        let mut x_um = x0_mm * 1_000;
        let mut v_ums = v0_mms * 1_000;
        let mut ep_ok = true;
        for _step in 0..60 {
            // PD damping control law: u_mN = -(kp * x_mm + kd * v_mms)
            let cmd_mn = -((kp_mn_per_mm * x_um) / 1_000 + (kd_mn_per_mms * v_ums) / 1_000);
            let f_abs_mn = cmd_mn.unsigned_abs();
            // Pressure in Pa: (mN * 1000) / mm^2
            let p_pa = (f_abs_mn.saturating_mul(1_000)) / area;
            if f_abs_mn > peak_force_mn {
                peak_force_mn = f_abs_mn;
            }
            if p_pa > peak_pressure_pa {
                peak_pressure_pa = p_pa;
            }
            if f_abs_mn > MAX_FORCE_MN || p_pa > MAX_PRESSURE_PA || x_um.abs() > 230_000 {
                ep_ok = false;
            }
            // Discrete 20 ms (`1/50 s`) plant update with viscous drag (1 kg equiv mass: 1 mN = 1 mm/s^2 = 1000 um/s^2)
            let drag_mn = (24 * v_ums) / 10_000;
            let accel_ums2 = (cmd_mn - drag_mn) * 1_000;
            v_ums += accel_ums2 / 50;
            x_um += v_ums / 50;
        }
        trace_acc.extend_from_slice(&x_um.to_le_bytes());
        trace_acc.extend_from_slice(&v_ums.to_le_bytes());
        if ep_ok && x_um.abs() <= 25_000 {
            passed += 1;
        }
    }
    let admitted = !initial_seeds_mm_and_mms.is_empty()
        && passed == initial_seeds_mm_and_mms.len()
        && peak_force_mn <= MAX_FORCE_MN
        && peak_pressure_pa <= MAX_PRESSURE_PA;
    let doc = format!(
        "EU-2023/1230-MODULE-A|ISO/TS-15066|seeds={}|passed={}|peak_force_mn={}|peak_pressure_pa={}|trace={}",
        initial_seeds_mm_and_mms.len(),
        passed,
        peak_force_mn,
        peak_pressure_pa,
        sha256_hex(&trace_acc)
    );
    Iso15066ActuatorCertReport {
        episodes_tested: initial_seeds_mm_and_mms.len(),
        episodes_passed: passed,
        max_observed_force_mn: peak_force_mn,
        max_observed_pressure_pa: peak_pressure_pa,
        iso_ts_15066_ceiling_force_mn: MAX_FORCE_MN,
        iso_ts_15066_ceiling_pressure_pa: MAX_PRESSURE_PA,
        iso_ts_15066_admitted: admitted,
        eu_2023_1230_module_a_sha256: sha256_hex(doc.as_bytes()),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 4. AXIS R5 — Synchronous Dataflow (SDF), 22-Fabric Placement & Thor Shunt Ledger
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdfChannelSpec {
    pub channel_id: String,
    pub src_actor: String,
    pub dst_actor: String,
    pub prod_tokens: u64,
    pub cons_tokens: u64,
    pub initial_delay_tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R5SdfScheduleReport {
    pub consistent_and_live: bool,
    pub refusal_reason: Option<String>,
    pub repetition_vector: BTreeMap<String, u64>,
    pub bounded_fifo_capacities: BTreeMap<String, u64>,
}

/// Solve Lee & Messerschmitt (1987) Synchronous Dataflow (`SDF`) balance equations `q_src * prod == q_dst * cons`
/// in exact reduced `u128` rationals (`0` floats), refusing inconsistent rate loops and zero-token deadlocks!
#[must_use]
pub fn verify_r5_sdf_balance_and_liveness(channels: &[SdfChannelSpec]) -> R5SdfScheduleReport {
    if channels.is_empty() {
        return R5SdfScheduleReport {
            consistent_and_live: false,
            refusal_reason: Some("empty_sdf_graph".into()),
            repetition_vector: BTreeMap::new(),
            bounded_fifo_capacities: BTreeMap::new(),
        };
    }
    for ch in channels {
        if ch.prod_tokens == 0 || ch.cons_tokens == 0 {
            return R5SdfScheduleReport {
                consistent_and_live: false,
                refusal_reason: Some(format!("zero_rate_actor_on_channel:{}", ch.channel_id)),
                repetition_vector: BTreeMap::new(),
                bounded_fifo_capacities: BTreeMap::new(),
            };
        }
    }
    // Rational assignment r[actor] = (num, den) reduced
    let mut rat: BTreeMap<String, (u128, u128)> = BTreeMap::new();
    rat.insert(channels[0].src_actor.clone(), (1, 1));
    let mut progress = true;
    while progress {
        progress = false;
        for ch in channels {
            let p = u128::from(ch.prod_tokens);
            let c = u128::from(ch.cons_tokens);
            match (rat.get(&ch.src_actor).copied(), rat.get(&ch.dst_actor).copied()) {
                (Some((sn, sd)), None) => {
                    // r_dst = r_src * prod / cons
                    let nn = sn * p;
                    let nd = sd * c;
                    let g = gcd_u128(nn, nd);
                    rat.insert(ch.dst_actor.clone(), (nn / g, nd / g));
                    progress = true;
                }
                (None, Some((dn, dd))) => {
                    // r_src = r_dst * cons / prod
                    let nn = dn * c;
                    let nd = dd * p;
                    let g = gcd_u128(nn, nd);
                    rat.insert(ch.src_actor.clone(), (nn / g, nd / g));
                    progress = true;
                }
                (Some((sn, sd)), Some((dn, dd))) => {
                    // Verify sn/sd * p == dn/dd * c
                    if sn * p * dd != dn * c * sd {
                        return R5SdfScheduleReport {
                            consistent_and_live: false,
                            refusal_reason: Some(format!(
                                "inconsistent_sdf_balance_cycle_on:{}",
                                ch.channel_id
                            )),
                            repetition_vector: BTreeMap::new(),
                            bounded_fifo_capacities: BTreeMap::new(),
                        };
                    }
                }
                (None, None) => {}
            }
        }
        // Seed disconnected component if any
        if !progress {
            for ch in channels {
                if !rat.contains_key(&ch.src_actor) {
                    rat.insert(ch.src_actor.clone(), (1, 1));
                    progress = true;
                    break;
                }
            }
        }
    }

    let mut lcm_den = 1u128;
    for &(_n, d) in rat.values() {
        lcm_den = lcm_u128(lcm_den, d);
    }
    let mut q_vec: BTreeMap<String, u64> = BTreeMap::new();
    let mut g_all = 0u128;
    for (actor, &(n, d)) in &rat {
        let q = n * (lcm_den / d);
        g_all = if g_all == 0 { q } else { gcd_u128(g_all, q) };
        q_vec.insert(actor.clone(), q as u64);
    }
    if g_all > 1 {
        for v in q_vec.values_mut() {
            *v /= g_all as u64;
        }
    }

    // Simulate one complete periodic schedule (`sum(q[a])` firings) to verify deadlock-freedom!
    let mut rem_firings = q_vec.clone();
    let mut tokens: BTreeMap<String, u64> = channels
        .iter()
        .map(|c| (c.channel_id.clone(), c.initial_delay_tokens))
        .collect();
    let mut peak_buf: BTreeMap<String, u64> = tokens.clone();

    let total_firings: u64 = rem_firings.values().sum();
    let mut fired_total = 0u64;
    while fired_total < total_firings {
        let mut fired_any = false;
        let actors: Vec<String> = rem_firings.keys().cloned().collect();
        for actor in actors {
            let rem = rem_firings.get(&actor).copied().unwrap_or(0);
            if rem == 0 {
                continue;
            }
            let can_fire = channels
                .iter()
                .filter(|c| c.dst_actor == actor)
                .all(|c| tokens.get(&c.channel_id).copied().unwrap_or(0) >= c.cons_tokens);
            if can_fire {
                for c in channels.iter().filter(|c| c.dst_actor == actor) {
                    if let Some(tk) = tokens.get_mut(&c.channel_id) {
                        *tk -= c.cons_tokens;
                    }
                }
                for c in channels.iter().filter(|c| c.src_actor == actor) {
                    if let Some(tk) = tokens.get_mut(&c.channel_id) {
                        *tk += c.prod_tokens;
                        let pk = peak_buf.entry(c.channel_id.clone()).or_insert(0);
                        if *tk > *pk {
                            *pk = *tk;
                        }
                    }
                }
                if let Some(rf) = rem_firings.get_mut(&actor) {
                    *rf -= 1;
                }
                fired_total += 1;
                fired_any = true;
            }
        }
        if !fired_any {
            return R5SdfScheduleReport {
                consistent_and_live: false,
                refusal_reason: Some("deadlocked_zero_delay_cycle".into()),
                repetition_vector: q_vec,
                bounded_fifo_capacities: peak_buf,
            };
        }
    }

    R5SdfScheduleReport {
        consistent_and_live: true,
        refusal_reason: None,
        repetition_vector: q_vec,
        bounded_fifo_capacities: peak_buf,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FabricKind {
    Cpu,
    Gpu,
    Tensor,
    Dataflow,
    Wasm,
    MlIr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeterogeneousFabricRow {
    pub name: &'static str,
    pub kind: FabricKind,
    pub has_fma: bool,
    pub has_tensor: bool,
    pub resident_memory_kib: u64,
    pub est_muladd_femtojoules: u64,
    pub fused_template: &'static str,
    pub split_template: &'static str,
}

/// Canonical `22`-fabric heterogeneous lowering & placement table (`competence-catalog/src/fabric.rs`).
/// `est_muladd_femtojoules` is a Horowitz datasheet model prior (`est_j`), NEVER mixed with `MeasuredShunt`!
pub const HETEROGENEOUS_22_FABRICS: &[HeterogeneousFabricRow; 22] = &[
    HeterogeneousFabricRow { name: "cpu-x86", kind: FabricKind::Cpu, has_fma: true, has_tensor: false, resident_memory_kib: 134_217_728, est_muladd_femtojoules: 4_600, fused_template: "vfmadd213ss xmm0, xmm1, xmm2", split_template: "mulss xmm0, xmm1; addss xmm0, xmm2" },
    HeterogeneousFabricRow { name: "cpu-arm64", kind: FabricKind::Cpu, has_fma: true, has_tensor: false, resident_memory_kib: 16_777_216, est_muladd_femtojoules: 4_200, fused_template: "fmadd s0, s0, s1, s2", split_template: "fmul s0, s0, s1; fadd s0, s0, s2" },
    HeterogeneousFabricRow { name: "cpu-riscv", kind: FabricKind::Cpu, has_fma: true, has_tensor: false, resident_memory_kib: 4_194_304, est_muladd_femtojoules: 3_900, fused_template: "fmadd.s fa0, fa0, fa1, fa2", split_template: "fmul.s fa0, fa0, fa1; fadd.s fa0, fa0, fa2" },
    HeterogeneousFabricRow { name: "gpu-nvidia-ptx", kind: FabricKind::Gpu, has_fma: true, has_tensor: true, resident_memory_kib: 83_886_080, est_muladd_femtojoules: 950, fused_template: "fma.rn.f32 %f3, %f1, %f2, %f3;", split_template: "mul.f32 %f3, %f1, %f2; add.f32 %f3, %f3, %f4;" },
    HeterogeneousFabricRow { name: "gpu-amd-cdna", kind: FabricKind::Gpu, has_fma: true, has_tensor: true, resident_memory_kib: 134_217_728, est_muladd_femtojoules: 980, fused_template: "v_fmac_f32 v0, v1, v2", split_template: "v_mul_f32 v0, v1, v2; v_add_f32 v0, v0, v3" },
    HeterogeneousFabricRow { name: "gpu-apple-metal", kind: FabricKind::Gpu, has_fma: true, has_tensor: false, resident_memory_kib: 67_108_864, est_muladd_femtojoules: 1_050, fused_template: "fma(a, b, c)", split_template: "(a * b) + c" },
    HeterogeneousFabricRow { name: "webgpu-wgsl", kind: FabricKind::Gpu, has_fma: false, has_tensor: false, resident_memory_kib: 4_194_304, est_muladd_femtojoules: 1_400, fused_template: "fma(a, b, c)", split_template: "(a * b) + c" },
    HeterogeneousFabricRow { name: "apple-ane", kind: FabricKind::Tensor, has_fma: true, has_tensor: true, resident_memory_kib: 16_777_216, est_muladd_femtojoules: 320, fused_template: "ane_fma_tile(A, B, C)", split_template: "ane_mul_tile(A, B); ane_add_tile(., C)" },
    HeterogeneousFabricRow { name: "intel-amx", kind: FabricKind::Tensor, has_fma: true, has_tensor: true, resident_memory_kib: 67_108_864, est_muladd_femtojoules: 390, fused_template: "tile_fma(TMM0, TMM1, TMM2)", split_template: "tile_mul(TMM0, TMM1); tile_add(TMM0, TMM2)" },
    HeterogeneousFabricRow { name: "google-tpu", kind: FabricKind::Tensor, has_fma: true, has_tensor: true, resident_memory_kib: 100_663_296, est_muladd_femtojoules: 280, fused_template: "mxu_fma(A, B, C)", split_template: "mxu_mul(A, B); vector_add(., C)" },
    HeterogeneousFabricRow { name: "ascend-davinci", kind: FabricKind::Tensor, has_fma: true, has_tensor: true, resident_memory_kib: 67_108_864, est_muladd_femtojoules: 340, fused_template: "cube_fma(A, B, C)", split_template: "cube_mul(A, B); vector_add(., C)" },
    HeterogeneousFabricRow { name: "cambricon", kind: FabricKind::Tensor, has_fma: true, has_tensor: true, resident_memory_kib: 33_554_432, est_muladd_femtojoules: 360, fused_template: "nram_fma(A, B, C)", split_template: "nram_mul(A, B); nram_add(., C)" },
    HeterogeneousFabricRow { name: "tenstorrent-tensix", kind: FabricKind::Dataflow, has_fma: true, has_tensor: true, resident_memory_kib: 33_554_432, est_muladd_femtojoules: 210, fused_template: "n0 = fma(a, b, c)", split_template: "n0 = mul(a, b); n1 = add(n0, c)" },
    HeterogeneousFabricRow { name: "groq-lpu", kind: FabricKind::Dataflow, has_fma: true, has_tensor: true, resident_memory_kib: 235_520, est_muladd_femtojoules: 190, fused_template: "n0 = fma(a, b, c)", split_template: "n0 = mul(a, b); n1 = add(n0, c)" },
    HeterogeneousFabricRow { name: "cerebras-wse", kind: FabricKind::Dataflow, has_fma: true, has_tensor: true, resident_memory_kib: 46_137_344, est_muladd_femtojoules: 185, fused_template: "pe_fma(a, b, c)", split_template: "pe_mul(a, b); pe_add(., c)" },
    HeterogeneousFabricRow { name: "graphcore-ipu", kind: FabricKind::Dataflow, has_fma: true, has_tensor: true, resident_memory_kib: 921_600, est_muladd_femtojoules: 220, fused_template: "tile_fma(a, b, c)", split_template: "tile_mul(a, b); tile_add(., c)" },
    HeterogeneousFabricRow { name: "cgra", kind: FabricKind::Dataflow, has_fma: true, has_tensor: false, resident_memory_kib: 65_536, est_muladd_femtojoules: 175, fused_template: "pe[0].fma(a, b, c)", split_template: "pe[0].mul(a, b); pe[1].add(., c)" },
    HeterogeneousFabricRow { name: "wasm", kind: FabricKind::Wasm, has_fma: false, has_tensor: false, resident_memory_kib: 4_194_304, est_muladd_femtojoules: 5_200, fused_template: "f32.fma", split_template: "local.get $a; local.get $b; f32.mul; local.get $c; f32.add" },
    HeterogeneousFabricRow { name: "mlir", kind: FabricKind::MlIr, has_fma: true, has_tensor: false, resident_memory_kib: 134_217_728, est_muladd_femtojoules: 4_200, fused_template: "%2 = arith.mulf %0, %1; %3 = arith.addf %2, %c", split_template: "%2 = arith.mulf %0, %1; %3 = arith.addf %2, %c" },
    HeterogeneousFabricRow { name: "stablehlo", kind: FabricKind::MlIr, has_fma: true, has_tensor: false, resident_memory_kib: 134_217_728, est_muladd_femtojoules: 4_200, fused_template: "%2 = stablehlo.multiply %0, %1; %3 = stablehlo.add %2, %c", split_template: "%2 = stablehlo.multiply %0, %1; %3 = stablehlo.add %2, %c" },
    HeterogeneousFabricRow { name: "triton", kind: FabricKind::MlIr, has_fma: true, has_tensor: true, resident_memory_kib: 83_886_080, est_muladd_femtojoules: 950, fused_template: "a * b + c", split_template: "a * b + c" },
    HeterogeneousFabricRow { name: "onnx", kind: FabricKind::MlIr, has_fma: false, has_tensor: false, resident_memory_kib: 134_217_728, est_muladd_femtojoules: 4_800, fused_template: "Mul(a, b) -> Add(., c)", split_template: "Mul(a, b) -> Add(., c)" },
];

#[must_use]
pub fn place_across_22_fabrics(
    require_tensor_tile: bool,
    min_resident_memory_kib: u64,
) -> Option<&'static HeterogeneousFabricRow> {
    HETEROGENEOUS_22_FABRICS
        .iter()
        .filter(|f| (!require_tensor_tile || f.has_tensor) && f.resident_memory_kib >= min_resident_memory_kib)
        .min_by_key(|f| (f.est_muladd_femtojoules, f.name))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShuntSensorDomain {
    /// Primary Jetson Thor module shunt (`TI INA3221`: `VDD_GPU + VDD_CPU_SOC_MSS + VIN_SYS_5V0`).
    TiIna3221Module,
    /// Total carrier board shunt (`TI INA238`: `VIN_CARRIER_TOTAL` — NEVER summed with `INA3221`!).
    TiIna238CarrierBoard,
    /// Modelled datasheet / Horowitz estimate (`est_j` — NEVER mixed with `MeasuredShunt`!).
    ModelledHorowitzEst,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThorMeasuredShuntReceipt {
    pub workload: &'static str,
    pub host: &'static str,
    pub kernel: &'static str,
    pub acts: u64,
    pub samples_collected: u32,
    pub idle_drift_milli_pct: u32,
    pub falsifier6_pass: bool,
    pub ina3221_gross_module_uj: u64,
    pub ina3221_net_dynamic_module_uj: u64,
    pub ina3221_net_dynamic_pj_per_act: u64,
    pub ina238_carrier_gross_uj_separate: u64,
}

/// Exact integer reproduction of `thor-ina3221-shunt-receipts.json` (`thor-aarch64-tegra`, Linux 6.8.12-1021-tegra).
pub const THOR_INA3221_MEASURED_RECEIPTS: &[ThorMeasuredShuntReceipt; 4] = &[
    ThorMeasuredShuntReceipt {
        workload: "g0_lookup_batch_1000",
        host: "thor-aarch64-tegra",
        kernel: "Linux 6.8.12-1021-tegra aarch64",
        acts: 150_000,
        samples_collected: 421,
        idle_drift_milli_pct: 215, // 0.215% < 5.0%
        falsifier6_pass: true,
        ina3221_gross_module_uj: 24_580_347,
        ina3221_net_dynamic_module_uj: 1_376_060,
        ina3221_net_dynamic_pj_per_act: 9_173_733, // 9.1737 uJ per 1000-lookup batch = 9,174 pJ (9.174 nJ) per single lookup!
        ina238_carrier_gross_uj_separate: 34_782_807,
    },
    ThorMeasuredShuntReceipt {
        workload: "sovereign_compile_3isa_elf64",
        host: "thor-aarch64-tegra",
        kernel: "Linux 6.8.12-1021-tegra aarch64",
        acts: 20_000,
        samples_collected: 370,
        idle_drift_milli_pct: 3_038, // 3.038% < 5.0%
        falsifier6_pass: true,
        ina3221_gross_module_uj: 22_056_152,
        ina3221_net_dynamic_module_uj: 1_196_754,
        ina3221_net_dynamic_pj_per_act: 59_837_700, // 59.8377 uJ/act
        ina238_carrier_gross_uj_separate: 31_622_428,
    },
    ThorMeasuredShuntReceipt {
        workload: "repo_form_jepa_callgraph_synth",
        host: "thor-aarch64-tegra",
        kernel: "Linux 6.8.12-1021-tegra aarch64",
        acts: 25,
        samples_collected: 1_448,
        idle_drift_milli_pct: 0,
        falsifier6_pass: true,
        ina3221_gross_module_uj: 90_466_858,
        ina3221_net_dynamic_module_uj: 8_931_479,
        ina3221_net_dynamic_pj_per_act: 357_259_160_000, // 357,259.16 uJ/act
        ina238_carrier_gross_uj_separate: 125_152_680,
    },
    ThorMeasuredShuntReceipt {
        workload: "hil_500hz_actuator_cert",
        host: "thor-aarch64-tegra",
        kernel: "Linux 6.8.12-1021-tegra aarch64",
        acts: 25,
        samples_collected: 1_518,
        idle_drift_milli_pct: 878, // 0.878% < 5.0%
        falsifier6_pass: true,
        ina3221_gross_module_uj: 95_444_572,
        ina3221_net_dynamic_module_uj: 9_024_869,
        ina3221_net_dynamic_pj_per_act: 360_994_760_000, // 360,994.76 uJ/act
        ina238_carrier_gross_uj_separate: 131_747_892,
    },
];

/// Refuse cross-shunt (`TI INA3221 + TI INA238`) or measured-plus-modelled summation!
pub fn checked_homogeneous_shunt_sum_uj(
    readings: &[(ShuntSensorDomain, u64)],
) -> Result<(ShuntSensorDomain, u64), &'static str> {
    let Some(&(first_dom, _)) = readings.first() else {
        return Err("empty_shunt_readings");
    };
    let mut acc = 0u64;
    for &(dom, uj) in readings {
        if dom != first_dom {
            return Err("heterogeneous_shunt_or_est_mixing_forbidden");
        }
        acc = acc.checked_add(uj).ok_or("shunt_uj_overflow")?;
    }
    Ok((first_dom, acc))
}

// ═══════════════════════════════════════════════════════════════════════════════
// 5. L5 COMPETENCE AIRLOCK — Fixed-Point HierFormJepa (VICReg + R-PROPOSER) & LSP
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JepaProgramRegime {
    AffineLinear,
    DifferenceControl,
    ClampFloor,
    AbsDistance,
    PiecewiseOrder,
    BoundedLoopSum,
    QuadraticPoly,
    ModularDiv,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VicRegCollapseAudit {
    pub batch_size: usize,
    pub latent_dim: usize,
    pub min_dim_variance_q16: i64,
    pub max_offdiag_abs_cov_q16: i64,
    pub non_collapse_admitted: bool,
}

/// Audit a batch of `Q16.16` (`65536 == 1.0`) latent embeddings under Bardes, Ponce & LeCun (`ICLR 2022`) `VICReg`:
/// Enforces per-dimension variance hinge (`var_j >= min_variance_q16`) and off-diagonal covariance decorrelation!
#[must_use]
pub fn audit_vicreg_non_collapse_q16(
    embeddings_q16: &[Vec<i64>],
    min_variance_q16: i64,
    max_offdiag_cov_q16: i64,
) -> VicRegCollapseAudit {
    let n = embeddings_q16.len();
    let d = embeddings_q16.first().map_or(0, Vec::len);
    if n < 2 || d == 0 || embeddings_q16.iter().any(|v| v.len() != d) {
        return VicRegCollapseAudit {
            batch_size: n,
            latent_dim: d,
            min_dim_variance_q16: 0,
            max_offdiag_abs_cov_q16: i64::MAX,
            non_collapse_admitted: false,
        };
    }
    let mut means = vec![0i128; d];
    for row in embeddings_q16 {
        for (j, &val) in row.iter().enumerate() {
            means[j] += i128::from(val);
        }
    }
    for m in &mut means {
        *m /= n as i128;
    }

    let mut min_var = i64::MAX;
    for (j, &mj) in means.iter().enumerate() {
        let mut sq_sum = 0i128;
        for row in embeddings_q16 {
            let diff = i128::from(row[j]) - mj;
            sq_sum += (diff * diff) >> 16;
        }
        let var_j = (sq_sum / ((n - 1) as i128)).clamp(0, i128::from(i64::MAX)) as i64;
        if var_j < min_var {
            min_var = var_j;
        }
    }

    let mut max_cov = 0i64;
    for j1 in 0..d {
        for j2 in (j1 + 1)..d {
            let mut cov_sum = 0i128;
            for row in embeddings_q16 {
                let d1 = i128::from(row[j1]) - means[j1];
                let d2 = i128::from(row[j2]) - means[j2];
                cov_sum += (d1 * d2) >> 16;
            }
            let cov_abs = (cov_sum.abs() / ((n - 1) as i128)).min(i128::from(i64::MAX)) as i64;
            if cov_abs > max_cov {
                max_cov = cov_abs;
            }
        }
    }

    VicRegCollapseAudit {
        batch_size: n,
        latent_dim: d,
        min_dim_variance_q16: min_var,
        max_offdiag_abs_cov_q16: max_cov,
        non_collapse_admitted: min_var >= min_variance_q16 && max_cov <= max_offdiag_cov_q16,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RProposerMetadata {
    pub proposer_model_id: String,
    pub weights_sha256: String,
    pub temperature_milli: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JepaIntentProbe {
    pub a: i64,
    pub b: i64,
    pub expected: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JepaAirlockReceipt {
    pub schema: &'static str,
    pub proposer_recorded: RProposerMetadata,
    pub predicted_regime: JepaProgramRegime,
    pub admitted: bool,
    pub refusing_rule: Option<&'static str>,
    pub canonical_form_key: Option<String>,
    pub emitted_rust_fn: Option<String>,
    pub candidates_checked: usize,
    pub gate_independent_of_proposer: bool,
}

fn eval_candidate_kernel(regime: JepaProgramRegime, k0: i64, k1: i64, a: i64, b: i64) -> Option<i64> {
    match regime {
        JepaProgramRegime::AffineLinear => Some(k0.saturating_mul(a).saturating_add(k1.saturating_mul(b))),
        JepaProgramRegime::DifferenceControl => Some(k0.saturating_mul(a.saturating_sub(b))),
        JepaProgramRegime::ClampFloor => Some(a.saturating_add(b).max(k0)),
        JepaProgramRegime::AbsDistance => Some((a - b).abs()),
        JepaProgramRegime::PiecewiseOrder => Some(if a >= b { a } else { b }),
        JepaProgramRegime::BoundedLoopSum => {
            if !(0..=1_000).contains(&a) {
                None
            } else {
                Some((a * (a + 1)) / 2 + k0 * b)
            }
        }
        JepaProgramRegime::QuadraticPoly => Some(a.saturating_mul(a).saturating_add(k0.saturating_mul(b))),
        JepaProgramRegime::ModularDiv => {
            if b == 0 {
                None
            } else {
                Some(a.rem_euclid(b))
            }
        }
    }
}

fn render_candidate_rust(regime: JepaProgramRegime, k0: i64, k1: i64) -> String {
    match regime {
        JepaProgramRegime::AffineLinear => format!("pub const fn f(a: i64, b: i64) -> i64 {{ ({k0}) * a + ({k1}) * b }}"),
        JepaProgramRegime::DifferenceControl => format!("pub const fn f(a: i64, b: i64) -> i64 {{ ({k0}) * (a - b) }}"),
        JepaProgramRegime::ClampFloor => format!("pub fn f(a: i64, b: i64) -> i64 {{ (a + b).max({k0}) }}"),
        JepaProgramRegime::AbsDistance => "pub const fn f(a: i64, b: i64) -> i64 { (a - b).abs() }".into(),
        JepaProgramRegime::PiecewiseOrder => "pub const fn f(a: i64, b: i64) -> i64 { if a >= b { a } else { b } }".into(),
        JepaProgramRegime::BoundedLoopSum => format!("pub const fn f(a: i64, b: i64) -> i64 {{ (a * (a + 1)) / 2 + ({k0}) * b }}"),
        JepaProgramRegime::QuadraticPoly => format!("pub const fn f(a: i64, b: i64) -> i64 {{ a * a + ({k0}) * b }}"),
        JepaProgramRegime::ModularDiv => "pub const fn f(a: i64, b: i64) -> i64 { a.rem_euclid(b) }".into(),
    }
}

/// Execute `HierFormJepa` proposal + `Cleanroom R-PROPOSER` deterministic replay airlock:
/// Records `proposer_model_id`, `weights_sha256`, and `temperature_milli` in the receipt while
/// guaranteeing the admission verdict & `canonical_form_key` are 100% independent of proposer metadata!
#[must_use]
pub fn execute_jepa_r_proposer_airlock(
    intent_text: &str,
    probes: &[JepaIntentProbe],
    proposer: RProposerMetadata,
) -> JepaAirlockReceipt {
    let lower = intent_text.to_ascii_lowercase();
    let predicted_regime = if lower.contains("clamp") || lower.contains("floor") {
        JepaProgramRegime::ClampFloor
    } else if lower.contains("abs") || lower.contains("distance") {
        JepaProgramRegime::AbsDistance
    } else if lower.contains("max") || lower.contains("piecewise") {
        JepaProgramRegime::PiecewiseOrder
    } else if lower.contains("sum") || lower.contains("triangular") {
        JepaProgramRegime::BoundedLoopSum
    } else if lower.contains("square") || lower.contains("quadratic") {
        JepaProgramRegime::QuadraticPoly
    } else if lower.contains("mod") || lower.contains("rem") {
        JepaProgramRegime::ModularDiv
    } else if lower.contains("diff") || lower.contains("error") {
        JepaProgramRegime::DifferenceControl
    } else {
        JepaProgramRegime::AffineLinear
    };

    if probes.is_empty() {
        return JepaAirlockReceipt {
            schema: "cleanroom.r-proposer.airlock.v1",
            proposer_recorded: proposer,
            predicted_regime,
            admitted: false,
            refusing_rule: Some("R-PROPOSER-EMPTY-PROBES"),
            canonical_form_key: None,
            emitted_rust_fn: None,
            candidates_checked: 0,
            gate_independent_of_proposer: true,
        };
    }

    let ordered_regimes = [
        predicted_regime,
        JepaProgramRegime::AffineLinear,
        JepaProgramRegime::DifferenceControl,
        JepaProgramRegime::ClampFloor,
        JepaProgramRegime::AbsDistance,
        JepaProgramRegime::PiecewiseOrder,
        JepaProgramRegime::BoundedLoopSum,
        JepaProgramRegime::QuadraticPoly,
        JepaProgramRegime::ModularDiv,
    ];
    let mut seen = BTreeSet::new();
    let mut checked = 0usize;

    for &reg in &ordered_regimes {
        let tag = reg as u8;
        if !seen.insert(tag) {
            continue;
        }
        for k0 in -8..=8i64 {
            for k1 in -8..=8i64 {
                checked += 1;
                let all_match = probes
                    .iter()
                    .all(|p| eval_candidate_kernel(reg, k0, k1, p.a, p.b) == Some(p.expected));
                if all_match {
                    let rust_src = render_candidate_rust(reg, k0, k1);
                    let form_key = format!("sha256:{}", sha256_hex(rust_src.as_bytes()));
                    return JepaAirlockReceipt {
                        schema: "cleanroom.r-proposer.airlock.v1",
                        proposer_recorded: proposer,
                        predicted_regime,
                        admitted: true,
                        refusing_rule: None,
                        canonical_form_key: Some(form_key),
                        emitted_rust_fn: Some(rust_src),
                        candidates_checked: checked,
                        gate_independent_of_proposer: true,
                    };
                }
            }
        }
    }

    JepaAirlockReceipt {
        schema: "cleanroom.r-proposer.airlock.v1",
        proposer_recorded: proposer,
        predicted_regime,
        admitted: false,
        refusing_rule: Some("R-PROPOSER-REPLAY-MISMATCH"),
        canonical_form_key: None,
        emitted_rust_fn: None,
        candidates_checked: checked,
        gate_independent_of_proposer: true,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StdlibBasisEntry {
    pub operation: &'static str,
    pub module: &'static str,
    pub shape: &'static str,
    pub signature: &'static str,
    pub content_sha256_prefix: &'static str,
}

/// Curated slice of `competence-catalog/data/stdlib-basis-index.json` (`1,280` total verified operations).
/// Each `content_sha256_prefix` equals the exact first `16` hex digits of `SHA-256(signature)`.
pub const STDLIB_BASIS_TOTAL_INDEXED_OPS: usize = 1_280;

pub const STDLIB_BASIS_PINNED_SAMPLE: &[StdlibBasisEntry; 8] = &[
    StdlibBasisEntry { operation: "col.dq_len", module: "col", shape: "(&Deque[T0])->usize", signature: "pub fn dq_len[T](d: &Deque[T]) -> usize = d.front.len() + d.back.len()", content_sha256_prefix: "85b91ec1f50b300b" },
    StdlibBasisEntry { operation: "math.clamp_i64", module: "math", shape: "(i64,i64,i64)->i64", signature: "pub fn clamp_i64(x: i64, lo: i64, hi: i64) -> i64", content_sha256_prefix: "7908dec0af4cc488" },
    StdlibBasisEntry { operation: "crypto.blake3_256", module: "crypto", shape: "(&[u8])->[u8;32]", signature: "pub fn blake3_256(msg: &[u8]) -> [u8; 32]", content_sha256_prefix: "59ee39e1b5239742" },
    StdlibBasisEntry { operation: "crypto.ml_kem_768_encaps", module: "crypto", shape: "(&Ek768,&[u8;32])->(Ct768,SharedKey)", signature: "pub fn ml_kem_768_encaps(ek: &Ek768, seed: &[u8; 32]) -> (Ct768, SharedKey)", content_sha256_prefix: "cf4e4973c3e24949" },
    StdlibBasisEntry { operation: "ledger.checked_transfer", module: "ledger", shape: "(u64,u64,u64)->Result[(u64,u64),Err]", signature: "pub fn checked_transfer(src: u64, dst: u64, amt: u64) -> Result<(u64, u64), Err>", content_sha256_prefix: "cca79d4fa7121dc9" },
    StdlibBasisEntry { operation: "si.lbfs_to_ns_exact", module: "si", shape: "(i64)->i128", signature: "pub fn lbfs_to_ns_exact(raw: i64) -> i128", content_sha256_prefix: "fe4593e90d2c7931" },
    StdlibBasisEntry { operation: "rtos.rm_schedulable", module: "rtos", shape: "(&[Task])->bool", signature: "pub fn rm_schedulable(tasks: &[Task]) -> bool", content_sha256_prefix: "a6530e38801dcf1c" },
    StdlibBasisEntry { operation: "sdf.balance_vector", module: "sdf", shape: "(&[Channel])->Result[Vec[u64],Err]", signature: "pub fn balance_vector(ch: &[Channel]) -> Result<Vec<u64>, Err>", content_sha256_prefix: "8676e9a85d98c2a0" },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EditGateOutcome {
    ServedAdmitted {
        form_key: String,
        g0_cache_hit: bool,
        cost_pj: u64,
    },
    RejectedAtEditTime {
        line: u32,
        diagnostic: String,
        divergent_probe_index: Option<usize>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompetenceLspStats {
    pub edits_total: u64,
    pub caught_at_edit_time: u64,
    pub first_time_admissions: u64,
    pub g0_served_hits: u64,
    pub escaped_runtime_errors: u64,
    pub post_hoc_debug_sessions: u64,
    pub total_cost_pj: u64,
}

#[derive(Debug, Clone, Default)]
pub struct CompetenceEditorLsp {
    admitted_forms: BTreeMap<String, (i64, i64)>, // form_key -> (c_a, c_b) for `c_a * a + c_b * b`
    pub stats: CompetenceLspStats,
}

impl CompetenceEditorLsp {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse a minimal `return <c_a> * a + <c_b> * b;` or `return a + b;` / `return a - b;` edit,
    /// gate against registered probes BEFORE serving, and cache admitted competence at `G0` (`9,174 pJ`)!
    pub fn did_change_and_gate(
        &mut self,
        src: &str,
        probes: &[JepaIntentProbe],
    ) -> EditGateOutcome {
        self.stats.edits_total += 1;
        let Some((ca, cb)) = parse_linear_return_stmt(src) else {
            self.stats.caught_at_edit_time += 1;
            return EditGateOutcome::RejectedAtEditTime {
                line: 0,
                diagnostic: "rce-lsp parse error: expected `return <k0>*a + <k1>*b;`".into(),
                divergent_probe_index: None,
            };
        };
        for (idx, p) in probes.iter().enumerate() {
            let got = ca.saturating_mul(p.a).saturating_add(cb.saturating_mul(p.b));
            if got != p.expected {
                self.stats.caught_at_edit_time += 1;
                return EditGateOutcome::RejectedAtEditTime {
                    line: 0,
                    diagnostic: format!(
                        "rce-lsp replay divergence at probe #{idx}: got {got}, expected {}",
                        p.expected
                    ),
                    divergent_probe_index: Some(idx),
                };
            }
        }
        let canon = format!("linear:({ca})*a+({cb})*b");
        let key = format!("sha256:{}", sha256_hex(canon.as_bytes()));
        let hit = self.admitted_forms.contains_key(&key);
        let cost_pj = if hit {
            self.stats.g0_served_hits += 1;
            9_174 // Measured Thor INA3221 G0 lookup floor (9.174 nJ)
        } else {
            self.admitted_forms.insert(key.clone(), (ca, cb));
            self.stats.first_time_admissions += 1;
            59_837_700 // Measured Thor INA3221 3-ISA compile/check act (59.84 uJ)
        };
        self.stats.total_cost_pj = self.stats.total_cost_pj.saturating_add(cost_pj);
        EditGateOutcome::ServedAdmitted {
            form_key: key,
            g0_cache_hit: hit,
            cost_pj,
        }
    }

    #[must_use]
    pub fn complete_stdlib(&self, prefix: &str) -> Vec<&'static StdlibBasisEntry> {
        let p = prefix.trim();
        STDLIB_BASIS_PINNED_SAMPLE
            .iter()
            .filter(|e| e.operation.starts_with(p) || e.module.starts_with(p))
            .collect()
    }
}

fn parse_linear_return_stmt(src: &str) -> Option<(i64, i64)> {
    let s: String = src.chars().filter(|c| !c.is_whitespace()).collect();
    let body = s.strip_prefix("return")?.strip_suffix(';')?;
    if body == "a+b" {
        return Some((1, 1));
    }
    if body == "a-b" {
        return Some((1, -1));
    }
    if let Some((lhs, rhs)) = body.split_once("+") {
        let ca = lhs.strip_suffix("*a").map_or(if lhs == "a" { Some(1) } else { None }, |n| n.parse::<i64>().ok())?;
        let cb = rhs.strip_suffix("*b").map_or(if rhs == "b" { Some(1) } else { None }, |n| n.parse::<i64>().ok())?;
        return Some((ca, cb));
    }
    if let Some((lhs, rhs)) = body.split_once("-")
        && !lhs.is_empty()
    {
        let ca = lhs.strip_suffix("*a").map_or(if lhs == "a" { Some(1) } else { None }, |n| n.parse::<i64>().ok())?;
        let cb = rhs.strip_suffix("*b").map_or(if rhs == "b" { Some(1) } else { None }, |n| n.parse::<i64>().ok())?;
        return Some((ca, -cb));
    }
    None
}

// ═══════════════════════════════════════════════════════════════════════════════
// 6. CLEANROOM REQUIREMENTS.MD GATES — R-PRICE-1, R-BUDGET, AND R-DEPS
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CleanroomTier {
    FreeVerifiedOssOrEdu,
    PayDeveloper,
    EnterpriseContract,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RPrice1Quote {
    pub tier: CleanroomTier,
    pub shunt_domain: ShuntSensorDomain,
    pub admitted_measured_only: bool,
    pub refusal_reason: Option<&'static str>,
    pub total_dynamic_uj: u64,
    pub refundable_hold_uusd: u64,
    pub metered_work_uusd: u64,
}

/// Evaluate Cleanroom `REQUIREMENTS.md` **`R-PRICE-1`**:
/// Converts workload invocations to MJ and USD (`$5.00` refundable per-seat hold + `$1.00 / MJ` == `1 uusd / J`)
/// **using `TiIna3221Module` measured shunt receipts ONLY** — strictly refusing `ModelledHorowitzEst` or `TiIna238CarrierBoard`!
#[must_use]
pub fn evaluate_cleanroom_r_price_1(
    tier: CleanroomTier,
    shunt_domain: ShuntSensorDomain,
    workload_id: &str,
    invocations: u64,
) -> RPrice1Quote {
    if shunt_domain != ShuntSensorDomain::TiIna3221Module {
        return RPrice1Quote {
            tier,
            shunt_domain,
            admitted_measured_only: false,
            refusal_reason: Some("R-PRICE-1-NON-INA3221-SHUNT-FORBIDDEN"),
            total_dynamic_uj: 0,
            refundable_hold_uusd: 0,
            metered_work_uusd: 0,
        };
    }
    let Some(rec) = THOR_INA3221_MEASURED_RECEIPTS
        .iter()
        .find(|r| r.workload == workload_id)
    else {
        return RPrice1Quote {
            tier,
            shunt_domain,
            admitted_measured_only: false,
            refusal_reason: Some("R-PRICE-1-UNKNOWN-MEASURED-WORKLOAD"),
            total_dynamic_uj: 0,
            refundable_hold_uusd: 0,
            metered_work_uusd: 0,
        };
    };
    let total_pj = u128::from(rec.ina3221_net_dynamic_pj_per_act) * u128::from(invocations);
    let total_uj = total_pj.div_ceil(1_000_000).min(u128::from(u64::MAX)) as u64;
    // $1.00 per MJ == 1,000,000 uusd per 1,000,000,000,000 uJ == 1 uusd per 1,000,000 uJ (1 J)
    let work_uusd = match tier {
        CleanroomTier::FreeVerifiedOssOrEdu => 0,
        CleanroomTier::PayDeveloper | CleanroomTier::EnterpriseContract => {
            total_uj.div_ceil(1_000_000)
        }
    };
    let hold_uusd = match tier {
        CleanroomTier::FreeVerifiedOssOrEdu => 0,
        CleanroomTier::PayDeveloper => 5_000_000, // $5.00 refundable hold
        CleanroomTier::EnterpriseContract => 25_000_000,
    };
    RPrice1Quote {
        tier,
        shunt_domain,
        admitted_measured_only: true,
        refusal_reason: None,
        total_dynamic_uj: total_uj,
        refundable_hold_uusd: hold_uusd,
        metered_work_uusd: work_uusd,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RBudgetGateReceipt {
    pub hard_budget_uj: u64,
    pub requested_spend_uj: u64,
    pub admitted: bool,
    pub silent_overage_billed_uusd: u64,
    pub halt_reason: Option<&'static str>,
    pub receipt_sha256: String,
}

/// Evaluate Cleanroom `R-BUDGET`: hard `--budget-j` stop-with-receipt; never bills silent overage!
#[must_use]
pub fn evaluate_cleanroom_r_budget(hard_budget_uj: u64, requested_spend_uj: u64) -> RBudgetGateReceipt {
    let admitted = hard_budget_uj > 0 && requested_spend_uj <= hard_budget_uj;
    let halt_reason = if hard_budget_uj == 0 {
        Some("R-BUDGET-ZERO-CAP")
    } else if !admitted {
        Some("R-BUDGET-HALTED-EXCEEDED")
    } else {
        None
    };
    let msg = format!("r-budget:{hard_budget_uj}:{requested_spend_uj}:{admitted}");
    RBudgetGateReceipt {
        hard_budget_uj,
        requested_spend_uj,
        admitted,
        silent_overage_billed_uusd: 0,
        halt_reason,
        receipt_sha256: sha256_hex(msg.as_bytes()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RDepsAuditReport {
    pub network_resolution_attempted: bool,
    pub unpinned_or_unknown_deps: Vec<String>,
    pub admitted: bool,
}

/// Evaluate Cleanroom `R-DEPS`: zero network package resolution; every stdlib dependency pinned by SHA-256!
#[must_use]
pub fn evaluate_cleanroom_r_deps(
    requested_ops_and_hashes: &[(&str, &str)],
    network_resolution_attempted: bool,
) -> RDepsAuditReport {
    let mut bad = Vec::new();
    for &(op, hash_pfx) in requested_ops_and_hashes {
        let matched = STDLIB_BASIS_PINNED_SAMPLE
            .iter()
            .any(|e| e.operation == op && e.content_sha256_prefix == hash_pfx);
        if !matched {
            bad.push(op.to_string());
        }
    }
    RDepsAuditReport {
        network_resolution_attempted,
        admitted: !network_resolution_attempted && bad.is_empty(),
        unpinned_or_unknown_deps: bad,
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 7. R-PROOF-EXPORT (ZERO-AXIOM LEAN 4.36 N=64 MDL PROOF + KANI) & GRAMMAR INGEST
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasisProofExportBundle {
    pub lean_toolchain: &'static str,
    pub lean_namespace: &'static str,
    pub theorems_count: usize,
    pub custom_axioms_count: usize,
    pub sorry_or_admit_count: usize,
    pub zero_axiom_purity_admitted: bool,
    pub molecules_span_u64_max: bool,
    pub lean_module_sha256: String,
    pub kani_harness_sha256: String,
    pub lean_module_source: String,
    pub kani_harness_source: String,
}

/// Emit self-contained Zero-Axiom `Lean 4.36.0` (`OpenIE.BasisOptimality`) and `Kani` (`#[kani::proof]`)
/// obligations proving `N = 64` pairwise orthogonality, `24`-molecule full `u64` span, `64` leave-one-out
/// witness necessity, and explicit separation of physical `64`-bit register word alignment
/// (`hardwareRegisterBits k = ceil(k / 64) * 64`) from generator closure completeness
/// (`coverage k = min(k, 64)`), proving universally over `k : Nat` via `omega` (`0` `rfl` tricks on `k`)
/// that `k = 64` is the unique minimal basis achieving full `64`-generator coverage in `1` `u64` word.
#[must_use]
pub fn export_n64_lean4_and_kani_proofs() -> BasisProofExportBundle {
    let mols = canonical_molecules();
    let union_fp = molecules_union_footprint();
    let mol_hex_list: Vec<String> = mols
        .iter()
        .map(|m| format!("  0x{:016X}", m.footprint_u64))
        .collect();
    let mol_block = mol_hex_list.join(",\n");

    let lean_src = format!(
        r#"-- Auto-generated by ucb-fabric v2.2.0 (Cleanroom R-PROOF-EXPORT · Coverage, Footprint Span & Register-Word Optimality)
-- Honest Scope Note (design.md §6.1): separates physical 64-bit register word width (`hardwareRegisterBits k = ceil(k / 64) * 64`,
-- which is flat at 64 bits on 1..64 and jumps to 128 at k = 65 for SIMD/register alignment) from expressive generator
-- closure completeness (`coverage k = min k 64`), proving via `omega` over all `k : Nat` that `k = 64` is the unique
-- minimal basis achieving `coverage k = 64` inside a single 64-bit hardware word.
-- Inductive port-and-effect Bond, Felleisen state separation & L* affine linearity live in lean/UCB/*.lean.
-- Toolchain: leanprover/lean4:v4.36.0 (Zero custom axioms, zero sorry)
namespace OpenIE.BasisOptimality

def canonicalMolecules24 : List UInt64 := [
{mol_block}
]

def unionFootprint (ms : List UInt64) : UInt64 :=
  ms.foldl (fun acc m => acc ||| m) 0

def atomMask (i : Nat) : UInt64 :=
  (1 : UInt64) <<< i.toUInt64

def stratumMask64 (s : Nat) : UInt64 :=
  (0xFF : UInt64) <<< (8 * s).toUInt64

def strataOccupancy8 (fp : UInt64) : UInt8 :=
  (List.range 8).foldl (fun acc s =>
    if (fp &&& stratumMask64 s) != 0 then acc ||| ((1 : UInt8) <<< s.toUInt8) else acc) 0

def eightStrataDisjointPartition : Bool :=
  let unionAll := (List.range 8).foldl (fun acc s => acc ||| stratumMask64 s) 0
  let pairwiseDisjoint := (List.range 8).all (fun s1 =>
    (List.range 8).all (fun s2 =>
      if s1 == s2 then true else (stratumMask64 s1 &&& stratumMask64 s2) == 0))
  unionAll == 0xFFFFFFFFFFFFFFFF && pairwiseDisjoint

def allPairwiseOrthogonal : Bool :=
  (List.range 64).all (fun i =>
    (List.range 64).all (fun j =>
      if i == j then true else (atomMask i &&& atomMask j) == 0))

def allLeaveOneOutNonZeroResidual : Bool :=
  (List.range 64).all (fun dropped =>
    let unspannedMask := atomMask dropped
    unspannedMask != 0 && canonicalMolecules24.any (fun m => (m &&& unspannedMask) != 0))

def basis64SufficientForAll24Molecules : Bool :=
  canonicalMolecules24.all (fun m => (m &&& 0xFFFFFFFFFFFFFFFF) == m && m != 0)

def basis64NecessaryEvery63BitSubbasisFails : Bool :=
  (List.range 64).all (fun dropped =>
    let subbasis63 : UInt64 := 0xFFFFFFFFFFFFFFFF ^^^ atomMask dropped
    canonicalMolecules24.any (fun m => (m &&& subbasis63) != m))

def stratumBondingHomomorphism24x24 : Bool :=
  canonicalMolecules24.all (fun a =>
    canonicalMolecules24.all (fun b =>
      strataOccupancy8 (a ||| b) == (strataOccupancy8 a ||| strataOccupancy8 b)))

/-- Physical 64-bit register/SIMD bitmask width: ceil(k / 64) * 64 bits. -/
def hardwareRegisterBits (k : Nat) : Nat :=
  ((k + 63) / 64) * 64

/-- Expressive closure completeness over the 64 independent N64 generators: min(k, 64). -/
def coverage (k : Nat) : Nat :=
  if k ≤ 64 then k else 64

theorem molecules24_count_eq_24 : canonicalMolecules24.length = 24 := rfl

theorem molecules24_span_all_64_bits :
    unionFootprint canonicalMolecules24 = 0xFFFFFFFFFFFFFFFF := rfl

theorem basis64_pairwise_orthogonal :
    allPairwiseOrthogonal = true := rfl

theorem leave_one_out_64_all_nonzero_residual :
    allLeaveOneOutNonZeroResidual = true := rfl

theorem eight_strata_disjoint_partition_of_64 :
    eightStrataDisjointPartition = true := rfl

theorem basis64_sufficient_reconstructs_all_24_molecules :
    basis64SufficientForAll24Molecules = true := rfl

theorem basis64_necessary_every_63bit_subbasis_breaks_molecule_fidelity :
    basis64NecessaryEvery63BitSubbasisFails = true := rfl

theorem stratum_bonding_homomorphism_24x24 :
    stratumBondingHomomorphism24x24 = true := rfl

theorem coverage_subbasis_strictly_incomplete (k : Nat) (hk : k < 64) :
    coverage k < 64 := by
  unfold coverage
  split <;> omega

theorem coverage_complete_iff_ge_64 (k : Nat) :
    coverage k = 64 ↔ 64 ≤ k := by
  unfold coverage
  split <;> omega

theorem hardware_register_bits_flat_on_1_to_64 (k : Nat) (h1 : 1 ≤ k) (h64 : k ≤ 64) :
    hardwareRegisterBits k = 64 := by
  unfold hardwareRegisterBits
  omega

theorem hardware_register_bits_jumps_at_65 (k : Nat) (h65 : 65 ≤ k) (h128 : k ≤ 128) :
    hardwareRegisterBits k = 128 := by
  unfold hardwareRegisterBits
  omega

theorem k64_unique_minimal_complete_single_u64_word (k : Nat) :
    (coverage k = 64 ∧ hardwareRegisterBits k = 64) ↔ k = 64 := by
  unfold coverage hardwareRegisterBits
  split <;> omega

end OpenIE.BasisOptimality
"#
    );

    let kani_arr: Vec<String> = mols
        .iter()
        .map(|m| format!("        0x{:016X}_u64,", m.footprint_u64))
        .collect();
    let kani_src = format!(
        r#"// Auto-generated by ucb-fabric v2.2.0 (Cleanroom R-PROOF-EXPORT Kani Harness)
#[cfg(kani)]
mod basis_optimality_kani {{
    const MOLECULES_24: [u64; 24] = [
{}
    ];

    #[kani::proof]
    fn prove_64_atoms_orthogonal_and_leave_one_out_necessary() {{
        let i: u32 = kani::any();
        let j: u32 = kani::any();
        kani::assume(i < 64 && j < 64);
        let mi = 1_u64 << i;
        let mj = 1_u64 << j;
        if i != j {{
            assert_eq!(mi & mj, 0);
        }}
        let mut covered = false;
        let mut idx = 0usize;
        while idx < 24 {{
            if (MOLECULES_24[idx] & mi) != 0 {{
                covered = true;
            }}
            idx += 1;
        }}
        assert!(covered);
    }}

    #[kani::proof]
    fn prove_k64_unique_minimal_complete_single_u64_word() {{
        let k: u64 = kani::any();
        kani::assume(k <= 1024);
        let coverage = if k < 64 {{ k }} else {{ 64 }};
        let hw_register_bits = k.div_ceil(64) * 64;
        assert_eq!(coverage == 64 && hw_register_bits == 64, k == 64);
    }}
}}
"#,
        kani_arr.join("\n")
    );

    let code_lines: Vec<&str> = lean_src
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect();
    let custom_axioms = code_lines
        .iter()
        .filter(|l| l.trim_start().starts_with("axiom "))
        .count();
    let sorry_cnt = code_lines
        .iter()
        .filter(|l| l.contains("sorry") || l.contains("admit"))
        .count();
    let theorems_cnt = code_lines
        .iter()
        .filter(|l| l.trim_start().starts_with("theorem "))
        .count();

    BasisProofExportBundle {
        lean_toolchain: "leanprover/lean4:v4.36.0",
        lean_namespace: "OpenIE.BasisOptimality",
        theorems_count: theorems_cnt,
        custom_axioms_count: custom_axioms,
        sorry_or_admit_count: sorry_cnt,
        zero_axiom_purity_admitted: custom_axioms == 0 && sorry_cnt == 0 && theorems_cnt == 13,
        molecules_span_u64_max: union_fp.0 == u64::MAX,
        lean_module_sha256: sha256_hex(lean_src.as_bytes()),
        kani_harness_sha256: sha256_hex(kani_src.as_bytes()),
        lean_module_source: lean_src,
        kani_harness_source: kani_src,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeSitterGrammarIngestReport {
    pub grammar_id: String,
    pub language_name: String,
    pub baseline_measured_grammars: usize,
    pub node_types_sha256_prefix: String,
    pub named_nodes_total: usize,
    pub named_nodes_projected: usize,
    pub coverage_ppm: u32,
    pub constructs_activated: usize,
    pub semantic_composition_nodes: usize,
    pub fabric_r1_r5_nodes: usize,
    pub surface_sugar_nodes: usize,
    pub semantic_generator_residuals: usize,
    #[serde(default)]
    pub residual_node_types: Vec<String>,
}

/// Pure `#![no_std]` Tree-sitter `node-types.json` ingestor (`UCB_Maximal_Basis_Handoff` §§5.1, 7.3, 9.3;
/// `F-4` retired per `design.md` §1 & §5.1):
/// Scans top-level `{ "type": "...", "named": true }` objects from any `node-types.json` file,
/// maps recognized named AST node types onto universal constructs, and places any unmapped node
/// verbatim into `residual_node_types` (`semantic_generator_residuals > 0`) rather than a catch-all bucket.
#[must_use]
pub fn ingest_treesitter_node_types_json(
    grammar_id: &str,
    language_name: &str,
    raw_json: &str,
) -> TreeSitterGrammarIngestReport {
    let sha_full = sha256_hex(raw_json.as_bytes());
    let sha_pfx = sha_full[..16].to_string();

    let named_types = extract_top_level_named_node_types(raw_json);
    let mut constructs = BTreeSet::new();
    let mut sem_comp = 0usize;
    let mut fab_r1_r5 = 0usize;
    let mut surf_sugar = 0usize;
    let mut residual_node_types = Vec::new();

    for nt in &named_types {
        let lower = nt.to_ascii_lowercase();
        if lower.contains("actor")
            || lower.contains("arena")
            || lower.contains("spawn")
            || lower.contains("sync")
            || lower.contains("barrier")
            || lower.contains("atomic")
            || lower.contains("clock")
            || lower.contains("channel")
            || lower.contains("stream")
            || lower.contains("qubit")
            || lower.contains("kernel")
        {
            fab_r1_r5 += 1;
            constructs.insert("fabric_concurrency_or_arena");
        } else if lower.contains("comment")
            || lower.contains("paren")
            || lower.contains("decorator")
            || lower.contains("attribute")
            || lower.contains("annotation")
            || lower.contains("doc")
            || lower.contains("alias")
            || lower.contains("sugar")
            || lower.contains("format")
        {
            surf_sugar += 1;
            constructs.insert("surface_attribute_or_sugar");
        } else if map_node_type_to_construct(&lower, &mut constructs) {
            sem_comp += 1;
        } else {
            residual_node_types.push(nt.clone());
        }
    }

    let total = named_types.len();
    let projected = sem_comp + fab_r1_r5 + surf_sugar;
    let cov_ppm = if total == 0 {
        0
    } else {
        ((projected as u64 * 1_000_000) / (total as u64)) as u32
    };

    TreeSitterGrammarIngestReport {
        grammar_id: grammar_id.to_string(),
        language_name: language_name.to_string(),
        baseline_measured_grammars: MEASURED_GRAMMARS_TOTAL,
        node_types_sha256_prefix: sha_pfx,
        named_nodes_total: total,
        named_nodes_projected: projected,
        coverage_ppm: cov_ppm,
        constructs_activated: constructs.len(),
        semantic_composition_nodes: sem_comp,
        fabric_r1_r5_nodes: fab_r1_r5,
        surface_sugar_nodes: surf_sugar,
        semantic_generator_residuals: total.saturating_sub(projected),
        residual_node_types,
    }
}

fn map_node_type_to_construct(lower: &str, out: &mut BTreeSet<&'static str>) -> bool {
    if lower.contains("fn") || lower.contains("func") || lower.contains("method") || lower.contains("lambda") {
        out.insert("fn");
        true
    } else if lower.contains("let") || lower.contains("var") || lower.contains("const") || lower.contains("bind") {
        out.insert("let");
        true
    } else if lower.contains("if") || lower.contains("cond") || lower.contains("match") || lower.contains("arm") || lower.contains("pattern") {
        out.insert("branch_or_match");
        true
    } else if lower.contains("loop") || lower.contains("while") || lower.contains("for") {
        out.insert("bounded_iter");
        true
    } else if lower.contains("call") || lower.contains("arg") || lower.contains("invoke") {
        out.insert("call");
        true
    } else if lower.contains("type") || lower.contains("struct") || lower.contains("enum") || lower.contains("trait") {
        out.insert("type_def");
        true
    } else if lower.contains("infer") || lower.contains("prob") || lower.contains("sample") {
        out.insert("probabilistic_infer");
        true
    } else if lower.contains("expr") || lower.contains("op") || lower.contains("binary") || lower.contains("unary") {
        out.insert("alu_expr");
        true
    } else if lower.contains("stmt") || lower.contains("block") || lower.contains("return") {
        out.insert("stmt_seq");
        true
    } else if lower.contains("ident") || lower.contains("name") || lower.contains("lit") {
        out.insert("value_or_ident");
        true
    } else if lower.contains("source_file")
        || lower.contains("program")
        || lower.contains("module")
        || lower.contains("translation_unit")
        || lower.contains("package")
        || lower.contains("import")
        || lower.contains("use")
        || lower.contains("export")
        || lower.contains("class")
        || lower.contains("impl")
        || lower.contains("interface")
        || lower.contains("field")
        || lower.contains("param")
        || lower.contains("member")
        || lower.contains("index")
        || lower.contains("slice")
        || lower.contains("tuple")
        || lower.contains("array")
        || lower.contains("list")
        || lower == "map"
        || lower.contains("_map")
        || lower.contains("map_")
        || lower.contains("dict")
        || lower.contains("assign")
        || lower.contains("try")
        || lower.contains("catch")
        || lower.contains("throw")
        || lower.contains("raise")
        || lower.contains("break")
        || lower.contains("continue")
        || lower.contains("await")
        || lower.contains("yield")
        || lower.contains("gate")
        || lower.contains("circuit")
        || lower.contains("rule")
        || lower.contains("clause")
        || lower.contains("query")
    {
        out.insert("module_ast_form");
        true
    } else {
        false
    }
}

fn extract_top_level_named_node_types(raw_json: &str) -> Vec<String> {
    let bytes = raw_json.as_bytes();
    let mut out = BTreeSet::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut obj_start: Option<usize> = None;

    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                depth += 1;
                if depth == 1 {
                    obj_start = Some(i);
                }
            }
            b'}' => {
                if depth == 1
                    && let Some(st) = obj_start.take()
                    && let Some(ty) = parse_top_object_named_type(&raw_json[st..=i])
                {
                    out.insert(ty);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    out.into_iter().collect()
}

fn parse_top_object_named_type(obj_slice: &str) -> Option<String> {
    // Extract top-level `"type": "..."` and `"named": true` inside depth == 1 of `obj_slice`
    let bytes = obj_slice.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut str_start = 0usize;
    let mut tokens: Vec<(bool, &str)> = Vec::new(); // (is_string, slice)

    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
                if depth == 1 {
                    tokens.push((true, &obj_slice[str_start..i]));
                }
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_str = true;
                str_start = i + 1;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            b't' if depth == 1 && obj_slice[i..].starts_with("true") => {
                tokens.push((false, "true"));
                i += 4;
                continue;
            }
            b'f' if depth == 1 && obj_slice[i..].starts_with("false") => {
                tokens.push((false, "false"));
                i += 5;
                continue;
            }
            b':' if depth == 1 => {
                tokens.push((false, ":"));
            }
            _ => {}
        }
        i += 1;
    }

    let mut ty_val: Option<String> = None;
    let mut is_named = false;
    let mut k = 0usize;
    while k + 2 < tokens.len() {
        if tokens[k].0 && tokens[k + 1] == (false, ":") {
            match tokens[k].1 {
                "type" if tokens[k + 2].0 => {
                    ty_val = Some(tokens[k + 2].1.to_string());
                }
                "named" => {
                    is_named = tokens[k + 2] == (false, "true");
                }
                _ => {}
            }
        }
        k += 1;
    }
    if is_named { ty_val } else { None }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 8. INTEGRATED SCORECARD FOR UCB-FABRIC v1.2.0
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FabricV12Scorecard {
    pub r1_rm_schedulability_and_rtos_verified: bool,
    pub r1_proposer_refused_in_1khz_loop: bool,
    pub r2_shared_memory_race_caught_and_clean_admitted: bool,
    pub r3_false_sharing_and_bank_conflict_verified: bool,
    pub r4_gray_cdc_wcet_and_iso15066_eu2023_verified: bool,
    pub r5_sdf_balance_22_fabrics_and_thor_shunts_verified: bool,
    pub jepa_vicreg_and_r_proposer_independence_verified: bool,
    pub lsp_edit_time_zero_escaped_errors_verified: bool,
    pub cleanroom_r_price_1_budget_and_deps_verified: bool,
    pub lean4_and_kani_n64_mdl_proof_exported: bool,
    pub treesitter_node_types_ingestor_verified: bool,
    pub all_fabric_v1_2_gates_admitted: bool,
}

#[must_use]
pub fn run_fabric_v1_2_verification() -> FabricV12Scorecard {
    // R1
    let rm_ok = verify_r1_rm_schedulability_and_emit(&[
        PeriodicRtosTask { name: "servo_1khz".into(), period_us: 1_000, wcet_us: 250 },
        PeriodicRtosTask { name: "force_500hz".into(), period_us: 2_000, wcet_us: 400 },
        PeriodicRtosTask { name: "telem_100hz".into(), period_us: 10_000, wcet_us: 1_000 },
    ]);
    let rm_overload = verify_r1_rm_schedulability_and_emit(&[
        PeriodicRtosTask { name: "t1".into(), period_us: 1_000, wcet_us: 500 },
        PeriodicRtosTask { name: "t2".into(), period_us: 1_400, wcet_us: 500 },
    ]);
    let gear_sel = select_realtime_control_gear(
        RealtimeLoopBudget { period_us: 1_000, deadline_us: 100, memory_kib: 1_024 },
        CANONICAL_CONTROL_GEARS,
    );
    let proposer_refused = matches!(
        &gear_sel,
        RealtimeGearVerdict::Admitted { selected_gear_id, refused_slow_gears, .. }
            if selected_gear_id == "g0-lookup"
                && refused_slow_gears.iter().any(|g| g == "g4-proposer")
                && refused_slow_gears.iter().any(|g| g == "g2-jit-cold-spike")
    );
    let chunk_ok = verify_async_chunk_coherence_um(&[100, 250, 400], &[0, 98, 180, 252, 399], 5)
        && !verify_async_chunk_coherence_um(&[100, 250, 400], &[0, 98, 400], 5);
    let r1_pass = rm_ok.schedulable_admitted
        && rm_ok.zephyr_main_c.is_some()
        && rm_ok.sel4_manifest_json.is_some()
        && !rm_overload.schedulable_admitted
        && proposer_refused
        && chunk_ok;

    // R2
    let r2_clean = verify_r2_shared_memory_race_freedom(&[
        MemoryEpochAccess { worker_id: 0, barrier_epoch: 1, buffer_id: "tile".into(), offset_bytes: 0, len_bytes: 64, is_write: true },
        MemoryEpochAccess { worker_id: 1, barrier_epoch: 1, buffer_id: "tile".into(), offset_bytes: 64, len_bytes: 64, is_write: true },
    ]);
    let r2_race = verify_r2_shared_memory_race_freedom(&[
        MemoryEpochAccess { worker_id: 0, barrier_epoch: 1, buffer_id: "tile".into(), offset_bytes: 0, len_bytes: 64, is_write: true },
        MemoryEpochAccess { worker_id: 1, barrier_epoch: 1, buffer_id: "tile".into(), offset_bytes: 32, len_bytes: 64, is_write: false },
    ]);
    let r2_pass = r2_clean.race_free_admitted && !r2_race.race_free_admitted;

    // R3
    let r3_bad = verify_r3_cache_line_and_bank_layout(
        &[
            ConcurrentFieldLayout { field_name: "head_seq".into(), offset_bytes: 0, size_bytes: 8, owning_core: 0, is_mutable_atomic: true },
            ConcurrentFieldLayout { field_name: "tail_seq".into(), offset_bytes: 8, size_bytes: 8, owning_core: 1, is_mutable_atomic: true },
        ],
        64,
        4,
        32,
    );
    let r3_good = verify_r3_cache_line_and_bank_layout(
        &[
            ConcurrentFieldLayout { field_name: "head_seq".into(), offset_bytes: 0, size_bytes: 8, owning_core: 0, is_mutable_atomic: true },
            ConcurrentFieldLayout { field_name: "tail_seq".into(), offset_bytes: 64, size_bytes: 8, owning_core: 1, is_mutable_atomic: true },
        ],
        64,
        1,
        32,
    );
    let r3_pass = !r3_bad.cache_and_bank_clean
        && r3_bad.false_sharing_pairs == 1
        && r3_bad.sram_bank_conflict_way == 4
        && r3_good.cache_and_bank_clean;

    // R4
    let cdc_ok = verify_r4_cdc_and_static_wcet(
        &CdcCrossingSpec {
            signal_name: "fifo_wptr_gray".into(),
            src_clk_mhz: 250,
            dst_clk_mhz: 100,
            width_bits: 4,
            scheme: CdcScheme::GrayCodeFifoPointer,
            consecutive_samples: vec![0b0000, 0b0001, 0b0011, 0b0010, 0b0110],
        },
        &[(Some(64), 12), (Some(16), 8)],
        200,
    );
    let cdc_glitch = verify_r4_cdc_and_static_wcet(
        &CdcCrossingSpec {
            signal_name: "raw_bin_ptr".into(),
            src_clk_mhz: 250,
            dst_clk_mhz: 100,
            width_bits: 4,
            scheme: CdcScheme::GrayCodeFifoPointer,
            consecutive_samples: vec![0b0111, 0b1000],
        },
        &[(Some(16), 4)],
        200,
    );
    let iso = certify_r4_iso15066_actuator_cell(
        &[(-150, 0), (180, -50), (-80, 100), (120, 0)],
        800, // 0.0008 m^2 == 800 mm^2
        400, // 400 mN/mm == 400 N/m
        80,
    );
    let r4_pass = cdc_ok.cdc_admitted && !cdc_glitch.cdc_admitted && iso.iso_ts_15066_admitted;

    // R5
    let sdf_live = verify_r5_sdf_balance_and_liveness(&[
        SdfChannelSpec { channel_id: "c1".into(), src_actor: "adc".into(), dst_actor: "fir".into(), prod_tokens: 2, cons_tokens: 4, initial_delay_tokens: 0 },
        SdfChannelSpec { channel_id: "c2".into(), src_actor: "fir".into(), dst_actor: "dac".into(), prod_tokens: 3, cons_tokens: 1, initial_delay_tokens: 0 },
    ]);
    let sdf_deadlock = verify_r5_sdf_balance_and_liveness(&[
        SdfChannelSpec { channel_id: "loop_a".into(), src_actor: "a".into(), dst_actor: "b".into(), prod_tokens: 1, cons_tokens: 1, initial_delay_tokens: 0 },
        SdfChannelSpec { channel_id: "loop_b".into(), src_actor: "b".into(), dst_actor: "a".into(), prod_tokens: 1, cons_tokens: 1, initial_delay_tokens: 0 },
    ]);
    let placed = place_across_22_fabrics(true, 1_048_576);
    let mixed_shunt_refused = checked_homogeneous_shunt_sum_uj(&[
        (ShuntSensorDomain::TiIna3221Module, THOR_INA3221_MEASURED_RECEIPTS[0].ina3221_gross_module_uj),
        (ShuntSensorDomain::TiIna238CarrierBoard, THOR_INA3221_MEASURED_RECEIPTS[0].ina238_carrier_gross_uj_separate),
    ])
    .is_err();
    let r5_pass = sdf_live.consistent_and_live
        && !sdf_deadlock.consistent_and_live
        && placed.is_some_and(|f| f.name == "cerebras-wse")
        && THOR_INA3221_MEASURED_RECEIPTS.iter().all(|r| r.falsifier6_pass)
        && mixed_shunt_refused;

    // JEPA + VICReg + R-PROPOSER
    let vic_good = audit_vicreg_non_collapse_q16(
        &[
            vec![65_536, 0, -65_536],
            vec![-65_536, 65_536, 0],
            vec![0, -65_536, 65_536],
            vec![65_536, -65_536, -65_536],
        ],
        16_384,
        45_000,
    );
    let vic_collapsed = audit_vicreg_non_collapse_q16(
        &[vec![32_768, 32_768], vec![32_768, 32_768], vec![32_768, 32_768]],
        16_384,
        45_000,
    );
    let probes = vec![
        JepaIntentProbe { a: 10, b: 2, expected: 32 },
        JepaIntentProbe { a: -10, b: -2, expected: -32 },
        JepaIntentProbe { a: 5, b: -5, expected: 10 },
    ];
    let jepa_a = execute_jepa_r_proposer_airlock(
        "affine linear damping controller",
        &probes,
        RProposerMetadata { proposer_model_id: "hier-form-jepa-v1".into(), weights_sha256: "aaa111".into(), temperature_milli: 0 },
    );
    let jepa_b = execute_jepa_r_proposer_airlock(
        "affine linear damping controller",
        &probes,
        RProposerMetadata { proposer_model_id: "external-llm-70b".into(), weights_sha256: "bbb222".into(), temperature_milli: 800 },
    );
    let jepa_pass = vic_good.non_collapse_admitted
        && !vic_collapsed.non_collapse_admitted
        && jepa_a.admitted
        && jepa_a.canonical_form_key == jepa_b.canonical_form_key;

    // LSP
    let mut lsp = CompetenceEditorLsp::new();
    let rej = lsp.did_change_and_gate("return 3 * a + 99 * b;", &probes);
    let adm1 = lsp.did_change_and_gate("return 3 * a + 1 * b;", &probes);
    let adm2 = lsp.did_change_and_gate("return 3*a + 1*b;", &probes);
    let lsp_pass = matches!(rej, EditGateOutcome::RejectedAtEditTime { .. })
        && matches!(adm1, EditGateOutcome::ServedAdmitted { g0_cache_hit: false, .. })
        && matches!(adm2, EditGateOutcome::ServedAdmitted { g0_cache_hit: true, cost_pj: 9_174, .. })
        && lsp.stats.escaped_runtime_errors == 0
        && lsp.stats.post_hoc_debug_sessions == 0
        && !lsp.complete_stdlib("crypto.").is_empty();

    // Cleanroom R-PRICE-1 / R-BUDGET / R-DEPS
    let price_ok = evaluate_cleanroom_r_price_1(
        CleanroomTier::PayDeveloper,
        ShuntSensorDomain::TiIna3221Module,
        "sovereign_compile_3isa_elf64",
        50_000,
    );
    let price_est_refused = evaluate_cleanroom_r_price_1(
        CleanroomTier::PayDeveloper,
        ShuntSensorDomain::ModelledHorowitzEst,
        "sovereign_compile_3isa_elf64",
        50_000,
    );
    let bud_halt = evaluate_cleanroom_r_budget(1_000_000, 1_500_000);
    let deps_ok = evaluate_cleanroom_r_deps(&[("col.dq_len", "85b91ec1f50b300b")], false);
    let deps_net_refused = evaluate_cleanroom_r_deps(&[("col.dq_len", "85b91ec1f50b300b")], true);
    let cr_pass = price_ok.admitted_measured_only
        && price_ok.refundable_hold_uusd == 5_000_000
        && !price_est_refused.admitted_measured_only
        && !bud_halt.admitted
        && bud_halt.silent_overage_billed_uusd == 0
        && deps_ok.admitted
        && !deps_net_refused.admitted;

    let proof_bundle = export_n64_lean4_and_kani_proofs();
    let proof_pass = proof_bundle.zero_axiom_purity_admitted
        && proof_bundle.molecules_span_u64_max
        && proof_bundle.kani_harness_source.contains("#[kani::proof]");

    let sample_nt = r#"[
      {"type":"source_file","named":true,"children":{"types":[{"type":"function_definition","named":true}]}},
      {"type":"function_definition","named":true},
      {"type":"actor_decl","named":true},
      {"type":"comment","named":true},
      {"type":";","named":false}
    ]"#;
    let nt_rep = ingest_treesitter_node_types_json("sample", "Sample", sample_nt);
    let nt_pass = nt_rep.named_nodes_total == 4
        && nt_rep.named_nodes_projected == 4
        && nt_rep.coverage_ppm == 1_000_000
        && nt_rep.semantic_generator_residuals == 0
        && nt_rep.fabric_r1_r5_nodes == 1
        && nt_rep.surface_sugar_nodes == 1;

    FabricV12Scorecard {
        r1_rm_schedulability_and_rtos_verified: r1_pass,
        r1_proposer_refused_in_1khz_loop: proposer_refused,
        r2_shared_memory_race_caught_and_clean_admitted: r2_pass,
        r3_false_sharing_and_bank_conflict_verified: r3_pass,
        r4_gray_cdc_wcet_and_iso15066_eu2023_verified: r4_pass,
        r5_sdf_balance_22_fabrics_and_thor_shunts_verified: r5_pass,
        jepa_vicreg_and_r_proposer_independence_verified: jepa_pass,
        lsp_edit_time_zero_escaped_errors_verified: lsp_pass,
        cleanroom_r_price_1_budget_and_deps_verified: cr_pass,
        lean4_and_kani_n64_mdl_proof_exported: proof_pass,
        treesitter_node_types_ingestor_verified: nt_pass,
        all_fabric_v1_2_gates_admitted: r1_pass
            && r2_pass
            && r3_pass
            && r4_pass
            && r5_pass
            && jepa_pass
            && lsp_pass
            && cr_pass
            && proof_pass
            && nt_pass,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_fabric_r1_to_r5_jepa_lsp_and_cleanroom_gates_pass() {
        let sc = run_fabric_v1_2_verification();
        assert!(sc.all_fabric_v1_2_gates_admitted, "{sc:?}");
    }

    #[test]
    fn f4_retired_unknown_node_types_produce_nonzero_explicit_residual() {
        let synthetic_unknown = r#"[
          {"type":"source_file","named":true},
          {"type":"zorglub_hyper_quasar_xyz","named":true},
          {"type":"unmapped_alien_sigil_q9","named":true}
        ]"#;
        let rep = ingest_treesitter_node_types_json("synthetic-unknown", "SyntheticUnknown", synthetic_unknown);
        assert_eq!(rep.named_nodes_total, 3);
        assert_eq!(rep.named_nodes_projected, 1);
        assert_eq!(rep.semantic_generator_residuals, 2);
        assert_eq!(rep.residual_node_types.len(), 2);
        assert!(rep.coverage_ppm < 1_000_000);
    }

    #[test]
    fn stdlib_basis_sample_sha256_prefixes_match_exact_signatures() {
        for entry in STDLIB_BASIS_PINNED_SAMPLE {
            let full = sha256_hex(entry.signature.as_bytes());
            assert_eq!(&full[..16], entry.content_sha256_prefix, "mismatch on {}", entry.operation);
        }
    }
}
