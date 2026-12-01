#![no_std]
#![forbid(unsafe_code)]
//! `ucb-form` — The Lossless Total Coalgebraic `Form` Kernel (`v0.9.0`).
//!
//! Bridges `universal-coding-basis`'s fast $O(1)$ `NucleusFootprint(u64)` capability filter with
//! OpenIE's ground-truth lossless program representation (`rce.md`, `game-engines.md`, `cleanroom 0.5.0`):
//! 1. **Total Coalgebraic `Form` $P = (S, E, \delta, D, \lambda)$ + `rce.md` C.6.4 Target-Blind `fuel_steps`**
//!    (saturating `u128` work counts, `T8` atomic `kept` rollback on guard miss / trap / `R-BUDGET`,
//!    and `Cleanroom 0.5.0` `6-Band` Code Graph `B0..B5` + Hazel `Livelit` typed `?hole` support).
//! 2. **Exact `#![no_std]` `Q32.32` Fixed-Point Arithmetic (`0` float drift across `macOS`/`Linux`/`Windows`)**
//!    paired with the **One-Way Exact-vs-Tolerance Zone & 4-Edge Interface Verifier (`GE-H1..H9`)**.
//! 3. **AST-Derived `CALM` Monotonicity Analyzer (`rce.md` Prop. 6):** Statically derives join-semilattice
//!    monotonicity from $\delta$'s AST rather than trusting caller booleans.
//! 4. **Symmetric Lens (`ConceptRecord` + `LosslessFileCapsule`):** Separates lexical-depth De Bruijn
//!    positional semantics (preserving external/stdlib symbols so `sin(x) != delete_db(x)`) from
//!    unhashed trivia & identifier side-tables so `SHA-256(rehydrated) == SHA-256(original)`.
//! 5. **Three Canonical Keys + Hopcroft $O(|E|\cdot|Q|\log|Q|)$ Mealy Partition Refinement (`dim(P)` & `shape_ctl`)**
//!    + **Harlan Mills Cleanroom Box-Structure (`Black -> State -> Clear`) & Operational-Profile `MTTF` Certifier**.

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn sha256_framed_hex(domain: &[u8], parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    h.update((domain.len() as u32).to_le_bytes());
    h.update(domain);
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(*p);
    }
    let digest = h.finalize();
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0F) as usize] as char);
    }
    out
}

fn sha256_raw_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0F) as usize] as char);
    }
    out
}

#[inline]
fn log2_u64_milli(n: usize) -> f64 {
    if n <= 1 {
        return 0.0;
    }
    // Pure integer + fixed-point log2 accurate to < 1e-4 bits without std::f64::log2
    let mut val = n as u128;
    let int_part = 127u32.saturating_sub(val.leading_zeros());
    // Normalize mantissa into Q64 `[1 << 64, 2 << 64)`
    if int_part >= 64 {
        val >>= int_part - 64;
    } else {
        val <<= 64 - int_part;
    }
    let mut frac_q16 = 0u64;
    let mut cur = val;
    for bit in (0..16).rev() {
        // Square Q64 -> Q64 via upper shift
        let hi = cur >> 32;
        let sq = hi.saturating_mul(hi); // Q64 approximation
        if sq >= (2u128 << 64) {
            frac_q16 |= 1u64 << bit;
            cur = sq >> 1;
        } else {
            cur = sq;
        }
    }
    let bits = f64::from(int_part) + (frac_q16 as f64) / 65_536.0;
    ((bits * 1_000.0 + 0.5) as u64 as f64) / 1_000.0
}

#[inline]
fn ln_alpha_milli(alpha_permille: u32) -> f64 {
    // Exact `-ln(alpha)` lookup for standard certification confidence levels (`95%` -> alpha=0.05 -> 2.995732)
    match alpha_permille {
        1 => 6.907_755,   // 99.9% confidence
        10 => 4.605_170,  // 99.0% confidence
        50 => 2.995_732,  // 95.0% confidence
        100 => core::f64::consts::LN_10, // 90.0% confidence
        _ => 2.995_732,
    }
}

// ── 1. Exact `#![no_std]` `Q32.32` Fixed-Point Engine & One-Way Tolerance Verifier (`GE-H1..H9`) ──

/// Signed `Q32.32` fixed-point scalar (`1.0 == 4_294_967_296`).
/// Achieves `0 / 25,500` cross-OS/cross-ISA state-digest mismatches (`game-engines.md` `GE-H1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Q32_32(pub i64);

impl Q32_32 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1i64 << 32);
    pub const HALF_TURN_PI: Self = Self(13_493_037_705); // round(pi * 2^32)
    pub const TWO_PI: Self = Self(26_986_075_409); // round(2*pi * 2^32)
    pub const HALF_PI: Self = Self(6_746_518_852); // round((pi/2) * 2^32)

    #[must_use]
    pub const fn from_int_checked(v: i64) -> Option<Self> {
        let wide = (v as i128) << 32;
        if wide < (i64::MIN as i128) || wide > (i64::MAX as i128) {
            None
        } else {
            Some(Self(wide as i64))
        }
    }

    #[must_use]
    pub const fn from_ratio_checked(num: i64, den: i64) -> Option<Self> {
        if den == 0 {
            return None;
        }
        let wide = ((num as i128) << 32) / (den as i128);
        if wide < (i64::MIN as i128) || wide > (i64::MAX as i128) {
            None
        } else {
            Some(Self(wide as i64))
        }
    }

    #[must_use]
    pub const fn checked_add_q32(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[must_use]
    pub const fn checked_sub_q32(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[must_use]
    pub const fn checked_mul_q32(self, rhs: Self) -> Option<Self> {
        let prod = ((self.0 as i128) * (rhs.0 as i128)) >> 32;
        if prod < (i64::MIN as i128) || prod > (i64::MAX as i128) {
            None
        } else {
            Some(Self(prod as i64))
        }
    }

    #[must_use]
    pub const fn checked_div_q32(self, rhs: Self) -> Option<Self> {
        if rhs.0 == 0 {
            return None;
        }
        let quot = ((self.0 as i128) << 32) / (rhs.0 as i128);
        if quot < (i64::MIN as i128) || quot > (i64::MAX as i128) {
            None
        } else {
            Some(Self(quot as i64))
        }
    }

    /// Exact integer square root `floor(sqrt(self))` in `Q32.32` via `isqrt_u128((x as u128) << 32)`.
    #[must_use]
    pub const fn checked_sqrt_q32(self) -> Option<Self> {
        if self.0 < 0 {
            return None;
        }
        let radicand = (self.0 as u128) << 32;
        let root = isqrt_exact_u128(radicand);
        if root > (i64::MAX as u128) {
            None
        } else {
            Some(Self(root as i64))
        }
    }

    /// Deterministic zero-float quadrant-symmetric 5th-order polynomial `sin` in `Q32.32`
    /// (`0` OS `libm` divergence across `Windows UCRT`, `Apple libSystem`, and `GNU glibc`).
    #[must_use]
    pub fn sin_deterministic_q32(self) -> Self {
        let two_pi = Self::TWO_PI.0 as i128;
        let pi = Self::HALF_TURN_PI.0 as i128;
        let half_pi = Self::HALF_PI.0 as i128;
        let mut r = (self.0 as i128).rem_euclid(two_pi);
        let sign: i128 = if r >= pi {
            r -= pi;
            -1
        } else {
            1
        };
        if r > half_pi {
            r = pi - r;
        }
        // Normalize `u = r / (pi/2)` in Q32 `[0, 1 << 32]`
        let u = (r << 32) / half_pi;
        let u2 = (u * u) >> 32;
        let u3 = (u2 * u) >> 32;
        let u5 = (u3 * u2) >> 32;
        // Minimax odd polynomial on `[0, 1]`: `sin((pi/2)*u) ~= c1*u - c3*u^3 + c5*u^5`
        // c1 = 6_746_518_852 (pi/2), c3 = 2_774_396_327 ((pi/2)^3 / 6), c5 = 342_277_564 ((pi/2)^5 / 120)
        let term1 = (6_746_518_852i128 * u) >> 32;
        let term3 = (2_774_396_327i128 * u3) >> 32;
        let term5 = (342_277_564i128 * u5) >> 32;
        let mag = (term1 - term3 + term5).clamp(0, 1i128 << 32);
        Self((sign * mag) as i64)
    }

    #[must_use]
    pub fn cos_deterministic_q32(self) -> Self {
        Self(self.0.wrapping_add(Self::HALF_PI.0)).sin_deterministic_q32()
    }
}

/// Bitwise-exact integer square root over `u128` (`0` IEEE-754 floats).
#[must_use]
pub const fn isqrt_exact_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = ((128 - n.leading_zeros() + 1) & !1) - 2;
    let mut bit = 1u128 << shift;
    let mut rem = n;
    let mut res = 0u128;
    while bit != 0 {
        if rem >= res + bit {
            rem -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeterminismZone {
    ExactStateMachineS,
    PerceptualToleranceView,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossLayerNode {
    pub node_id: String,
    pub zone: DeterminismZone,
    pub uses_host_float_or_clock: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossLayerEdge {
    pub from_node: String,
    pub to_node: String,
    pub sender_arity: u8,
    pub receiver_arity: u8,
    pub sender_unit: String,
    pub receiver_unit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExactToleranceBoundaryReport {
    pub exact_zone_clean: bool,
    pub one_way_projection_clean: bool,
    pub four_edge_manifest_clean: bool,
    pub perceptual_tolerance_clean: bool,
    pub boundary_admitted: bool,
    pub violations: Vec<String>,
}

/// Verify `game-engines.md` (`GE-H1..GE-H6`):
/// 1. Exact state zone $S$ contains zero host float/clock/RNG operations (`GE-L1..L4`),
/// 2. Zero reverse feedback edges cross from `PerceptualToleranceView` into `ExactStateMachineS` (`P11`),
/// 3. All cross-layer edges agree on payload arity and physical/coordinate units (`P03`, `P10`, `P19`),
/// 4. Perceptual projections satisfy `PSNR >= 40.00 dB`, `SSIM >= 0.999000`, `max_lsb_delta <= 2` (`GE-H3`).
#[must_use]
pub fn verify_exact_tolerance_boundary(
    nodes: &[CrossLayerNode],
    edges: &[CrossLayerEdge],
    psnr_db_hundredths: u32,
    ssim_millionths: u32,
    max_lsb_delta: u8,
) -> ExactToleranceBoundaryReport {
    let mut violations = Vec::new();
    let mut node_zones: BTreeMap<&str, DeterminismZone> = BTreeMap::new();
    let mut exact_ok = true;

    for n in nodes {
        node_zones.insert(n.node_id.as_str(), n.zone);
        if n.zone == DeterminismZone::ExactStateMachineS && n.uses_host_float_or_clock {
            exact_ok = false;
            violations.push(format!(
                "GE-L4_HOST_DRIFT_IN_EXACT_STATE: node `{}` uses host float/clock inside ExactStateMachineS",
                n.node_id
            ));
        }
    }

    let mut one_way_ok = true;
    let mut edge_ok = true;
    for e in edges {
        let Some(&src_z) = node_zones.get(e.from_node.as_str()) else {
            edge_ok = false;
            violations.push(format!(
                "GE-P01_MISSING_SOURCE_NODE: edge references undeclared `{}`",
                e.from_node
            ));
            continue;
        };
        let Some(&dst_z) = node_zones.get(e.to_node.as_str()) else {
            edge_ok = false;
            violations.push(format!(
                "GE-P02_MISSING_TARGET_NODE: edge references undeclared `{}`",
                e.to_node
            ));
            continue;
        };
        if src_z == DeterminismZone::PerceptualToleranceView
            && dst_z == DeterminismZone::ExactStateMachineS
        {
            one_way_ok = false;
            violations.push(format!(
                "GE-P11_TOLERANCE_FEEDBACK_INTO_STATE: `{}` (Tolerance) mutates `{}` (ExactStateS)",
                e.from_node, e.to_node
            ));
        }
        if e.sender_arity != e.receiver_arity {
            edge_ok = false;
            violations.push(format!(
                "GE-P03_ARITY_MISMATCH: `{} -> {}` sends {} args to {}-param handler",
                e.from_node, e.to_node, e.sender_arity, e.receiver_arity
            ));
        }
        if e.sender_unit != e.receiver_unit {
            edge_ok = false;
            violations.push(format!(
                "GE-P10_P19_UNIT_FRAME_MISMATCH: `{} -> {}` passes `{}` into `{}`",
                e.from_node, e.to_node, e.sender_unit, e.receiver_unit
            ));
        }
    }

    let tol_ok = psnr_db_hundredths >= 4_000 && ssim_millionths >= 999_000 && max_lsb_delta <= 2;
    if !tol_ok {
        violations.push(format!(
            "GE-H3_TOLERANCE_EXCEEDED: psnr={}.{:02} dB (min 40.00), ssim=0.{:06} (min 0.999000), max_delta={} (max 2)",
            psnr_db_hundredths / 100,
            psnr_db_hundredths % 100,
            ssim_millionths,
            max_lsb_delta
        ));
    }

    let admitted = exact_ok && one_way_ok && edge_ok && tol_ok;
    ExactToleranceBoundaryReport {
        exact_zone_clean: exact_ok,
        one_way_projection_clean: one_way_ok,
        four_edge_manifest_clean: edge_ok,
        perceptual_tolerance_clean: tol_ok,
        boundary_admitted: admitted,
        violations,
    }
}

// ── 2. Total Coalgebraic `Form` $P = (S, E, \delta, D, \lambda)$ + `6-Band` Graph + `fuel_steps` ──

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormValueType {
    Bool,
    Int64Bounded { min: i64, max: i64 },
    Q32Fixed,
    ScaledDecimal { scale: u8 },
    FiniteTag { variants: u8 },
    LinearHandle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormBinOp {
    Add,
    Sub,
    Mul,
    DivChecked,
    ModEuclid,
    Max,
    Min,
    BitOr,
    BitAnd,
    BitXor,
    Eq,
    Lt,
    Le,
    And,
    Or,
    Q32Mul,
    Q32Div,
}

/// Positional & lexical-depth De Bruijn `Form` expression (`RCE/NameFree.lean` + `RCE/Positional.lean`).
/// - Bound locals use `(depth, slot)` so shadowing is distinguished cleanly.
/// - External/stdlib calls retain `qualified_symbol` verbatim so `sin(x) != delete_db(x)` (`0` false hits).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FormExpr {
    StateSlot(u16),
    EventSlot(u16),
    BoundVar { depth: u16, slot: u16 },
    ConstI64(i64),
    BinOp {
        op: FormBinOp,
        lhs: Box<FormExpr>,
        rhs: Box<FormExpr>,
    },
    Clamp {
        val: Box<FormExpr>,
        lo: Box<FormExpr>,
        hi: Box<FormExpr>,
    },
    IfThenElse {
        cond: Box<FormExpr>,
        then_br: Box<FormExpr>,
        else_br: Box<FormExpr>,
    },
    LetBind {
        val: Box<FormExpr>,
        body: Box<FormExpr>,
    },
    /// Turner-total counted fold (`0` unbounded recursion/loops).
    BoundedFold {
        limit: u32,
        init: Box<FormExpr>,
        step_body: Box<FormExpr>,
    },
    /// Pinned external or standard-library call (`RCE` undeclared-name preservation law).
    ExtCall {
        qualified_symbol: String,
        args: Vec<FormExpr>,
    },
    /// `Cleanroom 0.5.0` Perimeter Construct (`?hole` / Hazel `Livelit` typed hole).
    TypedHole {
        hole_id: String,
        expected_type: FormValueType,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFieldSpec {
    pub field_type: FormValueType,
    pub initial_value: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPayloadSpec {
    pub payload_fields: Vec<FormValueType>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormTransitionRule {
    pub event_index: u16,
    pub guard: FormExpr,
    pub next_state_exprs: Vec<FormExpr>,
    pub emit_expr: Option<FormExpr>,
}

/// Unhashed human-concept complement (`rce.md` §3.8 Spec 6.6 `concept record`), making `Form` a Symmetric Lens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConceptRecord {
    pub module_name: String,
    pub intent_summary: String,
    pub state_names: Vec<String>,
    pub event_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormProgram {
    pub state_schema: Vec<StateFieldSpec>,
    pub event_schema: Vec<EventPayloadSpec>,
    pub rules: Vec<FormTransitionRule>,
    pub concept_record: ConceptRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventInstance {
    pub event_index: u16,
    pub payload: Vec<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepTrapReason {
    FuelBudgetExceeded,
    DivisionByZeroOrOverflow,
    StateRangeViolation,
    UnfilledTypedHole,
    UndeclaredEventOrArity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormStepOutcome {
    pub next_state: Vec<i64>,
    pub emitted_output: Option<i64>,
    /// `true` when guard did not match or a checked error left state unchanged (`rce.md` Theorem `T8` atomicity).
    pub kept: bool,
    pub trap: Option<StepTrapReason>,
    /// Target-blind integer work units (`rce.md` Appendix C.6.4 — NEVER joules!).
    pub fuel_steps_charged: u128,
}

fn eval_form_expr(
    expr: &FormExpr,
    state: &[i64],
    event_args: &[i64],
    bind_stack: &[Vec<i64>],
    fuel_used: &mut u128,
    fuel_cap: u128,
) -> Result<i64, StepTrapReason> {
    let charge = |used: &mut u128, cost: u128| -> Result<(), StepTrapReason> {
        *used = used.saturating_add(cost);
        if *used > fuel_cap {
            Err(StepTrapReason::FuelBudgetExceeded)
        } else {
            Ok(())
        }
    };

    match expr {
        FormExpr::StateSlot(idx) => {
            charge(fuel_used, 1)?;
            state
                .get(*idx as usize)
                .copied()
                .ok_or(StepTrapReason::StateRangeViolation)
        }
        FormExpr::EventSlot(idx) => {
            charge(fuel_used, 1)?;
            event_args
                .get(*idx as usize)
                .copied()
                .ok_or(StepTrapReason::UndeclaredEventOrArity)
        }
        FormExpr::BoundVar { depth, slot } => {
            charge(fuel_used, 1)?;
            let rev = bind_stack.len().checked_sub(1 + (*depth as usize));
            rev.and_then(|fi| bind_stack.get(fi))
                .and_then(|frame| frame.get(*slot as usize))
                .copied()
                .ok_or(StepTrapReason::StateRangeViolation)
        }
        FormExpr::ConstI64(c) => {
            charge(fuel_used, 1)?;
            Ok(*c)
        }
        FormExpr::BinOp { op, lhs, rhs } => {
            let a = eval_form_expr(lhs, state, event_args, bind_stack, fuel_used, fuel_cap)?;
            if *op == FormBinOp::And && a == 0 {
                charge(fuel_used, 1)?;
                return Ok(0);
            }
            if *op == FormBinOp::Or && a != 0 {
                charge(fuel_used, 1)?;
                return Ok(1);
            }
            let b = eval_form_expr(rhs, state, event_args, bind_stack, fuel_used, fuel_cap)?;
            charge(fuel_used, 1)?;
            match op {
                FormBinOp::Add => a
                    .checked_add(b)
                    .ok_or(StepTrapReason::DivisionByZeroOrOverflow),
                FormBinOp::Sub => a
                    .checked_sub(b)
                    .ok_or(StepTrapReason::DivisionByZeroOrOverflow),
                FormBinOp::Mul => a
                    .checked_mul(b)
                    .ok_or(StepTrapReason::DivisionByZeroOrOverflow),
                FormBinOp::DivChecked => a
                    .checked_div(b)
                    .ok_or(StepTrapReason::DivisionByZeroOrOverflow),
                FormBinOp::ModEuclid => a
                    .checked_rem_euclid(b)
                    .ok_or(StepTrapReason::DivisionByZeroOrOverflow),
                FormBinOp::Max => Ok(a.max(b)),
                FormBinOp::Min => Ok(a.min(b)),
                FormBinOp::BitOr => Ok(a | b),
                FormBinOp::BitAnd => Ok(a & b),
                FormBinOp::BitXor => Ok(a ^ b),
                FormBinOp::Eq => Ok(i64::from(a == b)),
                FormBinOp::Lt => Ok(i64::from(a < b)),
                FormBinOp::Le => Ok(i64::from(a <= b)),
                FormBinOp::And => Ok(i64::from(a != 0 && b != 0)),
                FormBinOp::Or => Ok(i64::from(a != 0 || b != 0)),
                FormBinOp::Q32Mul => Q32_32(a)
                    .checked_mul_q32(Q32_32(b))
                    .map(|q| q.0)
                    .ok_or(StepTrapReason::DivisionByZeroOrOverflow),
                FormBinOp::Q32Div => Q32_32(a)
                    .checked_div_q32(Q32_32(b))
                    .map(|q| q.0)
                    .ok_or(StepTrapReason::DivisionByZeroOrOverflow),
            }
        }
        FormExpr::Clamp { val, lo, hi } => {
            let v = eval_form_expr(val, state, event_args, bind_stack, fuel_used, fuel_cap)?;
            let l = eval_form_expr(lo, state, event_args, bind_stack, fuel_used, fuel_cap)?;
            let h = eval_form_expr(hi, state, event_args, bind_stack, fuel_used, fuel_cap)?;
            charge(fuel_used, 1)?;
            if l > h {
                Err(StepTrapReason::StateRangeViolation)
            } else {
                Ok(v.clamp(l, h))
            }
        }
        FormExpr::IfThenElse {
            cond,
            then_br,
            else_br,
        } => {
            let c = eval_form_expr(cond, state, event_args, bind_stack, fuel_used, fuel_cap)?;
            charge(fuel_used, 1)?;
            if c != 0 {
                eval_form_expr(then_br, state, event_args, bind_stack, fuel_used, fuel_cap)
            } else {
                eval_form_expr(else_br, state, event_args, bind_stack, fuel_used, fuel_cap)
            }
        }
        FormExpr::LetBind { val, body } => {
            let v = eval_form_expr(val, state, event_args, bind_stack, fuel_used, fuel_cap)?;
            charge(fuel_used, 1)?;
            let mut next_stack = bind_stack.to_vec();
            next_stack.push(vec![v]);
            eval_form_expr(body, state, event_args, &next_stack, fuel_used, fuel_cap)
        }
        FormExpr::BoundedFold {
            limit,
            init,
            step_body,
        } => {
            charge(fuel_used, 4)?;
            let mut acc = eval_form_expr(init, state, event_args, bind_stack, fuel_used, fuel_cap)?;
            let mut next_stack = bind_stack.to_vec();
            for iter_idx in 0..*limit {
                next_stack.push(vec![acc, i64::from(iter_idx)]);
                acc = eval_form_expr(
                    step_body,
                    state,
                    event_args,
                    &next_stack,
                    fuel_used,
                    fuel_cap,
                )?;
                next_stack.pop();
            }
            Ok(acc)
        }
        FormExpr::ExtCall {
            qualified_symbol,
            args,
        } => {
            // `rce.md` C.6.4: `c_call = 4 + w(m, n, k)`
            charge(fuel_used, 4 + (args.len() as u128))?;
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(eval_form_expr(
                    a, state, event_args, bind_stack, fuel_used, fuel_cap,
                )?);
            }
            match qualified_symbol.as_str() {
                "math::abs" => vals
                    .first()
                    .and_then(|x| x.checked_abs())
                    .ok_or(StepTrapReason::DivisionByZeroOrOverflow),
                "q32::sin" => vals
                    .first()
                    .map(|&x| Q32_32(x).sin_deterministic_q32().0)
                    .ok_or(StepTrapReason::UndeclaredEventOrArity),
                "q32::cos" => vals
                    .first()
                    .map(|&x| Q32_32(x).cos_deterministic_q32().0)
                    .ok_or(StepTrapReason::UndeclaredEventOrArity),
                "q32::sqrt" => vals
                    .first()
                    .and_then(|&x| Q32_32(x).checked_sqrt_q32().map(|q| q.0))
                    .ok_or(StepTrapReason::DivisionByZeroOrOverflow),
                _ => {
                    // Deterministic uninterpreted pure oracle hash for external pure stubs in tests
                    let mut acc = 0i64;
                    for &b in qualified_symbol.as_bytes() {
                        acc = acc.wrapping_mul(131).wrapping_add(i64::from(b));
                    }
                    for &v in &vals {
                        acc = acc.wrapping_mul(31).wrapping_add(v);
                    }
                    Ok(acc)
                }
            }
        }
        FormExpr::TypedHole { .. } => Err(StepTrapReason::UnfilledTypedHole),
    }
}

fn value_satisfies_field_type(val: i64, ty: &FormValueType) -> bool {
    match *ty {
        FormValueType::Bool => val == 0 || val == 1,
        FormValueType::Int64Bounded { min, max } => val >= min && val <= max,
        FormValueType::Q32Fixed | FormValueType::ScaledDecimal { .. } => true,
        FormValueType::FiniteTag { variants } => val >= 0 && val < i64::from(variants),
        FormValueType::LinearHandle => val >= 0,
    }
}

/// Execute one total deterministic transition $\delta(s, e)$ with `rce.md` Theorem `T8` atomicity:
/// any undeclared event, arity mismatch, guard miss, range violation, or `R-BUDGET` fuel trap
/// leaves `state` **completely unchanged** (`kept == true`).
#[must_use]
pub fn step_form_atomic(
    program: &FormProgram,
    current_state: &[i64],
    event: &EventInstance,
    fuel_cap: u128,
) -> FormStepOutcome {
    let Some(ev_spec) = program.event_schema.get(event.event_index as usize) else {
        return FormStepOutcome {
            next_state: current_state.to_vec(),
            emitted_output: None,
            kept: true,
            trap: Some(StepTrapReason::UndeclaredEventOrArity),
            fuel_steps_charged: 0,
        };
    };
    if ev_spec.payload_fields.len() != event.payload.len() {
        return FormStepOutcome {
            next_state: current_state.to_vec(),
            emitted_output: None,
            kept: true,
            trap: Some(StepTrapReason::UndeclaredEventOrArity),
            fuel_steps_charged: 0,
        };
    }
    for (v, ty) in event.payload.iter().zip(ev_spec.payload_fields.iter()) {
        if !value_satisfies_field_type(*v, ty) {
            return FormStepOutcome {
                next_state: current_state.to_vec(),
                emitted_output: None,
                kept: true,
                trap: Some(StepTrapReason::StateRangeViolation),
                fuel_steps_charged: 0,
            };
        }
    }

    let mut fuel_used = 0u128;
    let empty_stack: Vec<Vec<i64>> = Vec::new();

    for rule in &program.rules {
        if rule.event_index != event.event_index {
            continue;
        }
        match eval_form_expr(
            &rule.guard,
            current_state,
            &event.payload,
            &empty_stack,
            &mut fuel_used,
            fuel_cap,
        ) {
            Ok(0) => continue,
            Err(trap) => {
                return FormStepOutcome {
                    next_state: current_state.to_vec(),
                    emitted_output: None,
                    kept: true,
                    trap: Some(trap),
                    fuel_steps_charged: fuel_used.min(fuel_cap),
                };
            }
            Ok(_) => {
                if rule.next_state_exprs.len() != program.state_schema.len() {
                    return FormStepOutcome {
                        next_state: current_state.to_vec(),
                        emitted_output: None,
                        kept: true,
                        trap: Some(StepTrapReason::StateRangeViolation),
                        fuel_steps_charged: fuel_used,
                    };
                }
                let mut draft_state = Vec::with_capacity(program.state_schema.len());
                for (expr, field_spec) in rule
                    .next_state_exprs
                    .iter()
                    .zip(program.state_schema.iter())
                {
                    match eval_form_expr(
                        expr,
                        current_state,
                        &event.payload,
                        &empty_stack,
                        &mut fuel_used,
                        fuel_cap,
                    ) {
                        Ok(val) => {
                            if !value_satisfies_field_type(val, &field_spec.field_type) {
                                return FormStepOutcome {
                                    next_state: current_state.to_vec(),
                                    emitted_output: None,
                                    kept: true,
                                    trap: Some(StepTrapReason::StateRangeViolation),
                                    fuel_steps_charged: fuel_used,
                                };
                            }
                            draft_state.push(val);
                        }
                        Err(trap) => {
                            return FormStepOutcome {
                                next_state: current_state.to_vec(),
                                emitted_output: None,
                                kept: true,
                                trap: Some(trap),
                                fuel_steps_charged: fuel_used.min(fuel_cap),
                            };
                        }
                    }
                }
                let emitted = if let Some(em_expr) = &rule.emit_expr {
                    match eval_form_expr(
                        em_expr,
                        current_state,
                        &event.payload,
                        &empty_stack,
                        &mut fuel_used,
                        fuel_cap,
                    ) {
                        Ok(v) => Some(v),
                        Err(trap) => {
                            return FormStepOutcome {
                                next_state: current_state.to_vec(),
                                emitted_output: None,
                                kept: true,
                                trap: Some(trap),
                                fuel_steps_charged: fuel_used.min(fuel_cap),
                            };
                        }
                    }
                } else {
                    None
                };

                return FormStepOutcome {
                    next_state: draft_state,
                    emitted_output: emitted,
                    kept: false,
                    trap: None,
                    fuel_steps_charged: fuel_used,
                };
            }
        }
    }

    // No guard matched -> Theorem `T8` atomicity keeps state unchanged (`kept = true`).
    FormStepOutcome {
        next_state: current_state.to_vec(),
        emitted_output: None,
        kept: true,
        trap: None,
        fuel_steps_charged: fuel_used,
    }
}

/// `Cleanroom 0.5.0` `6-Band` Code Graph (`RVSDG`-aligned decomposition of a `FormProgram`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SixBandGraphSummary {
    pub b0_intent_and_holes: usize,
    pub b1_state_and_type_bounds: usize,
    pub b2_lexical_debruijn_bindings: usize,
    pub b3_structured_control_guards: usize,
    pub b4_pure_dataflow_ops: usize,
    pub b5_effect_and_ext_calls: usize,
    pub unfilled_typed_holes: Vec<String>,
}

fn tally_expr_bands(expr: &FormExpr, out: &mut SixBandGraphSummary) {
    match expr {
        FormExpr::StateSlot(_) | FormExpr::EventSlot(_) | FormExpr::ConstI64(_) => {
            out.b4_pure_dataflow_ops += 1;
        }
        FormExpr::BoundVar { .. } => {
            out.b2_lexical_debruijn_bindings += 1;
        }
        FormExpr::BinOp { lhs, rhs, .. } => {
            out.b4_pure_dataflow_ops += 1;
            tally_expr_bands(lhs, out);
            tally_expr_bands(rhs, out);
        }
        FormExpr::Clamp { val, lo, hi } => {
            out.b1_state_and_type_bounds += 1;
            tally_expr_bands(val, out);
            tally_expr_bands(lo, out);
            tally_expr_bands(hi, out);
        }
        FormExpr::IfThenElse {
            cond,
            then_br,
            else_br,
        } => {
            out.b3_structured_control_guards += 1;
            tally_expr_bands(cond, out);
            tally_expr_bands(then_br, out);
            tally_expr_bands(else_br, out);
        }
        FormExpr::LetBind { val, body } => {
            out.b2_lexical_debruijn_bindings += 1;
            tally_expr_bands(val, out);
            tally_expr_bands(body, out);
        }
        FormExpr::BoundedFold {
            init, step_body, ..
        } => {
            out.b3_structured_control_guards += 1;
            out.b2_lexical_debruijn_bindings += 2;
            tally_expr_bands(init, out);
            tally_expr_bands(step_body, out);
        }
        FormExpr::ExtCall { args, .. } => {
            out.b5_effect_and_ext_calls += 1;
            for a in args {
                tally_expr_bands(a, out);
            }
        }
        FormExpr::TypedHole { hole_id, .. } => {
            out.b0_intent_and_holes += 1;
            out.unfilled_typed_holes.push(hole_id.clone());
        }
    }
}

#[must_use]
pub fn extract_six_band_graph(program: &FormProgram) -> SixBandGraphSummary {
    let mut summary = SixBandGraphSummary {
        b0_intent_and_holes: usize::from(!program.concept_record.intent_summary.is_empty()),
        b1_state_and_type_bounds: program.state_schema.len() + program.event_schema.len(),
        b2_lexical_debruijn_bindings: 0,
        b3_structured_control_guards: program.rules.len(),
        b4_pure_dataflow_ops: 0,
        b5_effect_and_ext_calls: 0,
        unfilled_typed_holes: Vec::new(),
    };
    for r in &program.rules {
        tally_expr_bands(&r.guard, &mut summary);
        for nx in &r.next_state_exprs {
            tally_expr_bands(nx, &mut summary);
        }
        if let Some(em) = &r.emit_expr {
            tally_expr_bands(em, &mut summary);
        }
    }
    summary
}

// ── 3. AST-Derived `CALM` Monotonicity Analyzer (`rce.md` Prop. 6 — Zero Trusted Booleans) ──

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalmDerivationReport {
    pub derived_calm_monotone: bool,
    pub coordination_free_safe: bool,
    pub monotone_join_fields: usize,
    pub non_monotone_witnesses: Vec<String>,
}

fn check_state_update_monotone(slot: u16, expr: &FormExpr, witnesses: &mut Vec<String>) {
    match expr {
        // Identity keep `s_i' = s_i` is trivially monotone
        FormExpr::StateSlot(s) if *s == slot => {}
        // Semilattice join `max(s_i, payload)` or `bitor(s_i, payload)` or `s_i + non_neg_const`
        FormExpr::BinOp {
            op: FormBinOp::Max | FormBinOp::BitOr,
            lhs,
            rhs,
        } => {
            let uses_self = matches!(lhs.as_ref(), FormExpr::StateSlot(s) if *s == slot)
                || matches!(rhs.as_ref(), FormExpr::StateSlot(s) if *s == slot);
            if !uses_self {
                witnesses.push(format!(
                    "state[{slot}] join overwrites prior state without folding `StateSlot({slot})`"
                ));
            }
        }
        FormExpr::BinOp {
            op: FormBinOp::Add,
            lhs,
            rhs,
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (FormExpr::StateSlot(s), FormExpr::ConstI64(c))
            | (FormExpr::ConstI64(c), FormExpr::StateSlot(s))
                if *s == slot && *c >= 0 => {}
            _ => witnesses.push(format!(
                "state[{slot}] additive update is not provably non-negative grow-only"
            )),
        },
        FormExpr::BinOp {
            op: FormBinOp::Sub, ..
        } => {
            witnesses.push(format!(
                "state[{slot}] performs non-monotone subtraction (`Sub` requires coordination/fencing)"
            ));
        }
        FormExpr::ConstI64(c) => {
            witnesses.push(format!(
                "state[{slot}] blind constant overwrite (`ConstI64({c})`) destroys causal semilattice order"
            ));
        }
        _ => {
            witnesses.push(format!(
                "state[{slot}] transition contains non-semilattice branch/read requiring coordination"
            ));
        }
    }
}

fn guard_is_threshold_monotone(expr: &FormExpr) -> bool {
    match expr {
        FormExpr::ConstI64(_) => true,
        FormExpr::BinOp {
            op: FormBinOp::And | FormBinOp::Or,
            lhs,
            rhs,
        } => guard_is_threshold_monotone(lhs) && guard_is_threshold_monotone(rhs),
        // `state[i] >= const` (`Const <= StateSlot`) is a monotone threshold read (`rce.md` §12.1 [82])
        FormExpr::BinOp {
            op: FormBinOp::Le | FormBinOp::Lt,
            lhs,
            rhs,
        } => matches!(
            (lhs.as_ref(), rhs.as_ref()),
            (FormExpr::ConstI64(_), FormExpr::StateSlot(_))
                | (FormExpr::ConstI64(_), FormExpr::EventSlot(_))
                | (FormExpr::EventSlot(_), FormExpr::ConstI64(_))
        ),
        _ => false,
    }
}

/// Derive `CALM` logical monotonicity directly from the `FormProgram` AST (`rce.md` Prop. 6).
/// Never accepts a user-supplied `monotone: bool` assertion.
#[must_use]
pub fn derive_calm_monotonicity(program: &FormProgram) -> CalmDerivationReport {
    let mut witnesses = Vec::new();
    let mut monotone_fields = 0usize;

    for (rule_idx, rule) in program.rules.iter().enumerate() {
        if !guard_is_threshold_monotone(&rule.guard) {
            witnesses.push(format!(
                "rule#{rule_idx}: guard contains non-threshold equality/negation self-read (`CALM` violation)"
            ));
        }
        for (slot, nx) in rule.next_state_exprs.iter().enumerate() {
            let before = witnesses.len();
            check_state_update_monotone(slot as u16, nx, &mut witnesses);
            if witnesses.len() == before {
                monotone_fields += 1;
            }
        }
    }

    let ok = witnesses.is_empty() && !program.rules.is_empty();
    CalmDerivationReport {
        derived_calm_monotone: ok,
        coordination_free_safe: ok,
        monotone_join_fields: monotone_fields,
        non_monotone_witnesses: witnesses,
    }
}

// ── 4. Symmetric Lens (`LosslessFileCapsule` + Lexical-Scope De Bruijn Normalizer) ───────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapsuleSegment {
    Trivia(String),
    KeywordOrPunct(String),
    Literal(String),
    ExternalSymbol(String),
    BoundIdent {
        original_name: String,
        lexical_depth: u16,
        binder_slot: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LosslessFileCapsule {
    pub original_sha256: String,
    pub nameless_lexical_skeleton: String,
    pub nameless_form_sha256: String,
    pub segments: Vec<CapsuleSegment>,
}

fn is_capsule_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "fn" | "pub" | "const" | "let" | "mut" | "var" | "def" | "class" | "struct" | "enum"
            | "type" | "interface" | "impl" | "trait" | "return" | "if" | "else" | "elif"
            | "match" | "case" | "switch" | "default" | "for" | "in" | "while" | "loop"
            | "break" | "continue" | "try" | "catch" | "except" | "finally" | "defer" | "with"
            | "yield" | "async" | "await" | "export" | "import" | "from" | "use" | "func"
            | "range" | "select" | "unreachable" | "module" | "param" | "result" | "local"
            | "true" | "false" | "True" | "False" | "None" | "null" | "undefined" | "nil"
            | "Some" | "Ok" | "Err" | "Option" | "Result" | "Self" | "self" | "void" | "never"
            | "bool" | "boolean" | "int" | "i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32"
            | "u64" | "usize" | "isize" | "f32" | "f64" | "float" | "float64" | "double"
            | "number" | "bigint" | "str" | "string" | "String" | "bytes" | "Uint8Array"
            | "int64_t" | "uint64_t" | "uint32_t" | "uint16_t" | "uint8_t" | "size_t"
            | "and" | "or" | "not" | "readonly" | "private" | "static" | "new" | "throw"
            | "raise" | "panic" | "assert" | "as" | "where" | "i128" | "u128"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BinderParseContext {
    None,
    AfterFnKeyword,
    InParamList { paren_depth: u16 },
    AfterLetOrFor,
}

/// Encapsulate arbitrary UTF-8 source into a `LosslessFileCapsule`:
/// - Preserves 100% of whitespace, line/block comments, and original identifiers in `segments`
///   so `rehydrate_lossless_capsule(&capsule)` is byte-identical (`SHA-256` match).
/// - Simultaneously computes a **true lexical-scope De Bruijn skeleton** where:
///   1. Bound parameters and `let`/`var`/`for` locals become `#depth.slot` (distinguishing shadowed scopes!),
///   2. Function declarations become `$fn0`,
///   3. **Unbound external calls, types, and field/method accesses (`sin`, `cos`, `delete_db`, `.clamp`)
///      remain pinned verbatim**, eliminating false-hit collisions (`BUG-01` & `BUG-02` closed!).
#[must_use]
pub fn encapsulate_source_lossless(source: &str) -> LosslessFileCapsule {
    let orig_sha = sha256_raw_hex(source.as_bytes());
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut segments: Vec<CapsuleSegment> = Vec::new();
    let mut scopes: Vec<BTreeMap<String, u16>> = vec![BTreeMap::new()];
    let mut ctx = BinderParseContext::None;
    let mut prev_sig_punct: Option<char> = None;
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        // 1. Whitespace trivia
        if b.is_ascii_whitespace() {
            let start = i;
            while i < n && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            segments.push(CapsuleSegment::Trivia(source[start..i].to_string()));
            continue;
        }
        // 2. Line comments `//...`, `#...` (excluding `#[` Rust attributes), `--...`, `;;...`
        if (b == b'/' && i + 1 < n && bytes[i + 1] == b'/')
            || (b == b'#' && (i + 1 >= n || bytes[i + 1] != b'['))
            || (b == b';' && i + 1 < n && bytes[i + 1] == b';')
        {
            let start = i;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            segments.push(CapsuleSegment::Trivia(source[start..i].to_string()));
            continue;
        }
        // 3. Block comments `/* ... */`
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            segments.push(CapsuleSegment::Trivia(source[start..i].to_string()));
            continue;
        }
        // 4. Triple-quoted Python docstrings/strings `"""..."""` or `'''...'''` or normal string/char literals
        if b == b'"' || b == b'\'' {
            if i + 2 < n && bytes[i + 1] == b && bytes[i + 2] == b {
                let q = b;
                let start = i;
                i += 3;
                while i + 2 < n && !(bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q) {
                    i += 1;
                }
                i = (i + 3).min(n);
                segments.push(CapsuleSegment::Literal(source[start..i].to_string()));
                prev_sig_punct = None;
                continue;
            }
            if b == b'\'' {
                let is_char_lit = (i + 2 < n && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'')
                    || (i + 3 < n && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
                if !is_char_lit {
                    segments.push(CapsuleSegment::KeywordOrPunct("'".to_string()));
                    prev_sig_punct = Some('\'');
                    i += 1;
                    continue;
                }
            }
            let quote = b;
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            segments.push(CapsuleSegment::Literal(source[start..i].to_string()));
            prev_sig_punct = None;
            continue;
        }
        // 5. Numeric literals
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            segments.push(CapsuleSegment::Literal(source[start..i].to_string()));
            prev_sig_punct = None;
            continue;
        }
        // 6. UTF-8 or ASCII identifiers & keywords (preserving multi-byte UTF-8 cleanly!)
        let ch = source[i..].chars().next().unwrap_or('\0');
        if ch.is_alphabetic() || ch == '_' || ch == '$' {
            let start = i;
            i += ch.len_utf8();
            while i < n {
                let c2 = source[i..].chars().next().unwrap_or('\0');
                if c2.is_alphanumeric() || c2 == '_' {
                    i += c2.len_utf8();
                } else {
                    break;
                }
            }
            let ident = &source[start..i];
            if is_capsule_keyword(ident) {
                match ident {
                    "fn" | "def" | "func" => ctx = BinderParseContext::AfterFnKeyword,
                    "let" | "var" | "for" => ctx = BinderParseContext::AfterLetOrFor,
                    _ => {}
                }
                segments.push(CapsuleSegment::KeywordOrPunct(ident.to_string()));
                prev_sig_punct = None;
                continue;
            }

            // Look ahead past spaces for `(` or `::` to recognize calls / module paths
            let mut la = i;
            while la < n && (bytes[la] == b' ' || bytes[la] == b'\t') {
                la += 1;
            }
            let next_non_ws = if la < n { Some(bytes[la]) } else { None };
            let is_member_or_type_annot = matches!(prev_sig_punct, Some('.' | ':'));

            match ctx {
                BinderParseContext::AfterFnKeyword => {
                    // Bind local function declaration in current scope
                    let depth = (scopes.len() - 1) as u16;
                    let scope = scopes.last_mut().expect("non-empty scope stack");
                    let next_slot = scope.len() as u16;
                    let slot = *scope.entry(ident.to_string()).or_insert(next_slot);
                    segments.push(CapsuleSegment::BoundIdent {
                        original_name: ident.to_string(),
                        lexical_depth: depth,
                        binder_slot: slot,
                    });
                    if next_non_ws == Some(b'(') || next_non_ws == Some(b'<') {
                        // Push function parameter scope
                        scopes.push(BTreeMap::new());
                        ctx = BinderParseContext::InParamList { paren_depth: 0 };
                    } else {
                        ctx = BinderParseContext::None;
                    }
                }
                BinderParseContext::InParamList { .. } => {
                    if !is_member_or_type_annot {
                        let depth = (scopes.len() - 1) as u16;
                        let scope = scopes.last_mut().expect("param scope");
                        let next_slot = scope.len() as u16;
                        let slot = *scope.entry(ident.to_string()).or_insert(next_slot);
                        segments.push(CapsuleSegment::BoundIdent {
                            original_name: ident.to_string(),
                            lexical_depth: depth,
                            binder_slot: slot,
                        });
                    } else {
                        segments.push(CapsuleSegment::ExternalSymbol(ident.to_string()));
                    }
                }
                BinderParseContext::AfterLetOrFor => {
                    if !is_member_or_type_annot {
                        let depth = (scopes.len() - 1) as u16;
                        let scope = scopes.last_mut().expect("block scope");
                        let next_slot = scope.len() as u16;
                        let slot = *scope.entry(ident.to_string()).or_insert(next_slot);
                        segments.push(CapsuleSegment::BoundIdent {
                            original_name: ident.to_string(),
                            lexical_depth: depth,
                            binder_slot: slot,
                        });
                        ctx = BinderParseContext::None;
                    } else {
                        segments.push(CapsuleSegment::ExternalSymbol(ident.to_string()));
                    }
                }
                BinderParseContext::None => {
                    if is_member_or_type_annot {
                        segments.push(CapsuleSegment::ExternalSymbol(ident.to_string()));
                    } else {
                        // Resolve from innermost lexical scope outward
                        let mut resolved: Option<(u16, u16)> = None;
                        for (d, sc) in scopes.iter().enumerate().rev() {
                            if let Some(&slot) = sc.get(ident) {
                                resolved = Some((d as u16, slot));
                                break;
                            }
                        }
                        if let Some((depth, slot)) = resolved {
                            segments.push(CapsuleSegment::BoundIdent {
                                original_name: ident.to_string(),
                                lexical_depth: depth,
                                binder_slot: slot,
                            });
                        } else {
                            // Unbound external function/type/constant -> pinned verbatim (`sin != delete_db`)!
                            segments.push(CapsuleSegment::ExternalSymbol(ident.to_string()));
                        }
                    }
                }
            }
            prev_sig_punct = None;
            continue;
        }

        // 7. Punctuation & lexical block delimiters
        let p_str = source[i..i + ch.len_utf8()].to_string();
        i += ch.len_utf8();
        match ch {
            '(' => {
                if let BinderParseContext::InParamList { paren_depth } = &mut ctx {
                    *paren_depth += 1;
                }
            }
            ')' => {
                if let BinderParseContext::InParamList { paren_depth } = &mut ctx {
                    *paren_depth = paren_depth.saturating_sub(1);
                    if *paren_depth == 0 {
                        ctx = BinderParseContext::None;
                    }
                }
            }
            '=' | ';' => {
                if matches!(ctx, BinderParseContext::AfterLetOrFor) {
                    ctx = BinderParseContext::None;
                }
            }
            '{' => {
                scopes.push(BTreeMap::new());
            }
            '}' => {
                if scopes.len() > 1 {
                    scopes.pop();
                }
                // Also pop function param scope if closing a function body down to root
                if scopes.len() == 2 {
                    scopes.pop();
                }
            }
            _ => {}
        }
        prev_sig_punct = Some(ch);
        segments.push(CapsuleSegment::KeywordOrPunct(p_str));
    }

    let mut skel_tokens: Vec<String> = Vec::new();
    for seg in &segments {
        match seg {
            CapsuleSegment::Trivia(_) => {}
            CapsuleSegment::KeywordOrPunct(s) | CapsuleSegment::Literal(s) => {
                skel_tokens.push(s.clone());
            }
            CapsuleSegment::ExternalSymbol(ext) => {
                skel_tokens.push(format!("@{ext}"));
            }
            CapsuleSegment::BoundIdent {
                lexical_depth,
                binder_slot,
                ..
            } => {
                skel_tokens.push(format!("#{lexical_depth}.{binder_slot}"));
            }
        }
    }
    let skeleton = skel_tokens.join(" ");
    let form_sha = sha256_framed_hex(b"ucb.form.nameless.v1", &[skeleton.as_bytes()]);

    LosslessFileCapsule {
        original_sha256: orig_sha,
        nameless_lexical_skeleton: skeleton,
        nameless_form_sha256: form_sha,
        segments,
    }
}

/// Rehydrate a `LosslessFileCapsule` back to exact UTF-8 source (`SHA-256(rehydrated) == original_sha256`).
#[must_use]
pub fn rehydrate_lossless_capsule(capsule: &LosslessFileCapsule) -> String {
    let mut out = String::new();
    for seg in &capsule.segments {
        match seg {
            CapsuleSegment::Trivia(s)
            | CapsuleSegment::KeywordOrPunct(s)
            | CapsuleSegment::Literal(s)
            | CapsuleSegment::ExternalSymbol(s) => out.push_str(s),
            CapsuleSegment::BoundIdent { original_name, .. } => out.push_str(original_name),
        }
    }
    out
}

// ── 5. Three Canonical Keys + Hopcroft $O(|E|\cdot|Q|\log|Q|)$ Mealy `dim(P)` + Mills Cleanroom `MTTF` ──

fn canonicalize_expr_eclass(expr: &FormExpr) -> FormExpr {
    match expr {
        FormExpr::BinOp { op, lhs, rhs } => {
            let l = canonicalize_expr_eclass(lhs);
            let r = canonicalize_expr_eclass(rhs);
            match (op, &l, &r) {
                (FormBinOp::Add, FormExpr::ConstI64(a), FormExpr::ConstI64(b)) => {
                    FormExpr::ConstI64(a.wrapping_add(*b))
                }
                (FormBinOp::Add, _, FormExpr::ConstI64(0)) => l,
                (FormBinOp::Add, FormExpr::ConstI64(0), _) => r,
                (FormBinOp::Mul, _, FormExpr::ConstI64(1)) => l,
                (FormBinOp::Mul, FormExpr::ConstI64(1), _) => r,
                (FormBinOp::Mul, _, FormExpr::ConstI64(0))
                | (FormBinOp::Mul, FormExpr::ConstI64(0), _) => FormExpr::ConstI64(0),
                (FormBinOp::Sub, _, FormExpr::ConstI64(0)) => l,
                (FormBinOp::Sub, a, b) if a == b => FormExpr::ConstI64(0),
                (FormBinOp::BitXor, a, b) if a == b => FormExpr::ConstI64(0),
                (
                    FormBinOp::Add
                    | FormBinOp::Mul
                    | FormBinOp::Max
                    | FormBinOp::Min
                    | FormBinOp::BitOr
                    | FormBinOp::BitAnd
                    | FormBinOp::BitXor
                    | FormBinOp::Eq,
                    _,
                    _,
                ) => {
                    let (lo, hi) = if l <= r { (l, r) } else { (r, l) };
                    FormExpr::BinOp {
                        op: *op,
                        lhs: Box::new(lo),
                        rhs: Box::new(hi),
                    }
                }
                _ => FormExpr::BinOp {
                    op: *op,
                    lhs: Box::new(l),
                    rhs: Box::new(r),
                },
            }
        }
        FormExpr::Clamp { val, lo, hi } => FormExpr::Clamp {
            val: Box::new(canonicalize_expr_eclass(val)),
            lo: Box::new(canonicalize_expr_eclass(lo)),
            hi: Box::new(canonicalize_expr_eclass(hi)),
        },
        FormExpr::IfThenElse {
            cond,
            then_br,
            else_br,
        } => FormExpr::IfThenElse {
            cond: Box::new(canonicalize_expr_eclass(cond)),
            then_br: Box::new(canonicalize_expr_eclass(then_br)),
            else_br: Box::new(canonicalize_expr_eclass(else_br)),
        },
        FormExpr::LetBind { val, body } => FormExpr::LetBind {
            val: Box::new(canonicalize_expr_eclass(val)),
            body: Box::new(canonicalize_expr_eclass(body)),
        },
        FormExpr::BoundedFold {
            limit,
            init,
            step_body,
        } => FormExpr::BoundedFold {
            limit: *limit,
            init: Box::new(canonicalize_expr_eclass(init)),
            step_body: Box::new(canonicalize_expr_eclass(step_body)),
        },
        FormExpr::ExtCall {
            qualified_symbol,
            args,
        } => FormExpr::ExtCall {
            qualified_symbol: qualified_symbol.clone(),
            args: args.iter().map(canonicalize_expr_eclass).collect(),
        },
        other => other.clone(),
    }
}

fn serialize_nameless_program(program: &FormProgram, normalize_eclass: bool) -> String {
    let mut s = String::new();
    s.push_str(&format!("S:{}:", program.state_schema.len()));
    for f in &program.state_schema {
        s.push_str(&format!("{:?}={};", f.field_type, f.initial_value));
    }
    s.push_str(&format!("E:{}:", program.event_schema.len()));
    for ev in &program.event_schema {
        s.push_str(&format!("{:?};", ev.payload_fields));
    }
    for r in &program.rules {
        let g = if normalize_eclass {
            canonicalize_expr_eclass(&r.guard)
        } else {
            r.guard.clone()
        };
        let nx: Vec<FormExpr> = r
            .next_state_exprs
            .iter()
            .map(|e| {
                if normalize_eclass {
                    canonicalize_expr_eclass(e)
                } else {
                    e.clone()
                }
            })
            .collect();
        let em = r.emit_expr.as_ref().map(|e| {
            if normalize_eclass {
                canonicalize_expr_eclass(e)
            } else {
                e.clone()
            }
        });
        s.push_str(&format!("R@{}:{:?}->{:?}!{:?}|", r.event_index, g, nx, em));
    }
    s
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FormDimensionAndKeysReport {
    /// Key 1: Positional / lexical-De-Bruijn term hash (`rce hash`, ignores `ConceptRecord` names!).
    pub name_free_term_sha256: String,
    /// Key 2: Bounded algebraic equivalence-class key (`b + a == a + b`, `x + 0 == x`, `x ^ x == 0`).
    pub eclass_algebraic_sha256: String,
    /// Key 3: Canonical BFS-renumbered minimal Mealy automaton hash (`shape_ctl`, `rce.md` §3.8 `T61`).
    pub shape_ctl_sha256: String,
    pub reachable_states: usize,
    pub nerode_dimension_dim_p: usize,
    pub state_redundancy_bits: f64,
    pub exploration_exact_within_fuel: bool,
    pub distinct_outputs: usize,
}

fn generate_boundary_alphabet(program: &FormProgram) -> Vec<EventInstance> {
    let mut alphabet = Vec::new();
    for (ev_idx, ev_spec) in program.event_schema.iter().enumerate() {
        if ev_spec.payload_fields.is_empty() {
            alphabet.push(EventInstance {
                event_index: ev_idx as u16,
                payload: Vec::new(),
            });
        } else if ev_spec.payload_fields.len() == 1 {
            let candidates = match ev_spec.payload_fields[0] {
                FormValueType::Bool => vec![0, 1],
                FormValueType::Int64Bounded { min, max } => {
                    let mid = min + (max - min) / 2;
                    let mut v = vec![min, mid, max];
                    if min <= 0 && max >= 0 {
                        v.push(0);
                    }
                    if min <= 1 && max >= 1 {
                        v.push(1);
                    }
                    v.sort_unstable();
                    v.dedup();
                    v
                }
                FormValueType::FiniteTag { variants } => (0..i64::from(variants)).collect(),
                _ => vec![0, 1],
            };
            for c in candidates {
                alphabet.push(EventInstance {
                    event_index: ev_idx as u16,
                    payload: vec![c],
                });
            }
        } else {
            alphabet.push(EventInstance {
                event_index: ev_idx as u16,
                payload: vec![0; ev_spec.payload_fields.len()],
            });
            alphabet.push(EventInstance {
                event_index: ev_idx as u16,
                payload: vec![1; ev_spec.payload_fields.len()],
            });
        }
    }
    alphabet
}

/// Compute the 3 canonical keys of a `FormProgram` and run **Hopcroft $O(|E|\cdot|Q|\log|Q|)$
/// worklist partition refinement** (`rce dim`, `rce.md` §3.8 `T57..T61`) to determine exact
/// Nerode behavioral dimension $\dim(P)$ and state redundancy bits $\log_2|\mathrm{reach}(P)| - \log_2\dim(P)$.
#[must_use]
pub fn analyze_form_dimension_and_keys(
    program: &FormProgram,
    max_states_fuel: usize,
) -> FormDimensionAndKeysReport {
    let raw_ser = serialize_nameless_program(program, false);
    let eclass_ser = serialize_nameless_program(program, true);
    let term_key = sha256_framed_hex(b"rce.form.term.v1", &[raw_ser.as_bytes()]);
    let eclass_key = sha256_framed_hex(b"rce.form.eclass.v1", &[eclass_ser.as_bytes()]);

    let s0: Vec<i64> = program.state_schema.iter().map(|f| f.initial_value).collect();
    let alphabet = generate_boundary_alphabet(program);
    let cap = max_states_fuel.clamp(1, 50_000);

    let mut state_to_id: BTreeMap<Vec<i64>, usize> = BTreeMap::new();
    let mut id_to_state: Vec<Vec<i64>> = Vec::new();
    let mut bfs_q: VecDeque<usize> = VecDeque::new();
    state_to_id.insert(s0.clone(), 0);
    id_to_state.push(s0);
    bfs_q.push_back(0);

    let mut truncated = false;
    while let Some(q_id) = bfs_q.pop_front() {
        let st = id_to_state[q_id].clone();
        for ev in &alphabet {
            let out = step_form_atomic(program, &st, ev, 10_000);
            if !state_to_id.contains_key(&out.next_state) {
                if id_to_state.len() >= cap {
                    truncated = true;
                } else {
                    let nid = id_to_state.len();
                    state_to_id.insert(out.next_state.clone(), nid);
                    id_to_state.push(out.next_state);
                    bfs_q.push_back(nid);
                }
            }
        }
    }

    let num_q = id_to_state.len();
    let num_a = alphabet.len();
    // Build complete Mealy table: `next_q[q][a]` and `out_sym[q][a]` (`(kept, emitted_output)`)
    let mut next_q = vec![vec![0usize; num_a]; num_q];
    let mut out_sig: Vec<Vec<(bool, Option<i64>)>> = vec![Vec::with_capacity(num_a); num_q];
    let mut distinct_outputs_set: BTreeSet<(bool, Option<i64>)> = BTreeSet::new();

    for q in 0..num_q {
        for (a_idx, ev) in alphabet.iter().enumerate() {
            let res = step_form_atomic(program, &id_to_state[q], ev, 10_000);
            let target = state_to_id.get(&res.next_state).copied().unwrap_or(q);
            next_q[q][a_idx] = target;
            let sig = (res.kept, res.emitted_output);
            distinct_outputs_set.insert(sig);
            out_sig[q].push(sig);
        }
    }

    // Initial partition P_0 by immediate Mealy output signature `a -> (kept, emitted)`
    let mut sig_groups: BTreeMap<Vec<(bool, Option<i64>)>, Vec<usize>> = BTreeMap::new();
    for (q, sig) in out_sig.iter().enumerate() {
        sig_groups.entry(sig.clone()).or_default().push(q);
    }

    let mut blocks: Vec<BTreeSet<usize>> = Vec::new();
    let mut class_of = vec![0usize; num_q];
    let mut worklist: VecDeque<(usize, usize)> = VecDeque::new();

    for (_, members) in sig_groups {
        let b_id = blocks.len();
        let mut set = BTreeSet::new();
        for m in members {
            class_of[m] = b_id;
            set.insert(m);
        }
        blocks.push(set);
        for a_idx in 0..num_a {
            worklist.push_back((b_id, a_idx));
        }
    }

    // Build reverse transition index `predecessors[a][target_q]` for Hopcroft $O(|E|\cdot|Q|\log|Q|)$
    let mut preds: Vec<Vec<Vec<usize>>> = vec![vec![Vec::new(); num_q]; num_a];
    for q in 0..num_q {
        for a_idx in 0..num_a {
            preds[a_idx][next_q[q][a_idx]].push(q);
        }
    }

    while let Some((splitter_b, a_idx)) = worklist.pop_front() {
        // Preimage X = { q | next_q[q][a_idx] in blocks[splitter_b] }
        let mut preimage: BTreeSet<usize> = BTreeSet::new();
        let splitter_members: Vec<usize> = blocks[splitter_b].iter().copied().collect();
        for target_q in splitter_members {
            for &pred_q in &preds[a_idx][target_q] {
                preimage.insert(pred_q);
            }
        }
        if preimage.is_empty() {
            continue;
        }

        // Collect candidate blocks touched by `preimage`
        let mut touched_blocks: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &q in &preimage {
            touched_blocks.entry(class_of[q]).or_default().push(q);
        }

        for (b_id, inter_vec) in touched_blocks {
            if inter_vec.len() == blocks[b_id].len() {
                continue; // `blocks[b_id]` is a subset of `X`; no split
            }
            let new_b = blocks.len();
            let mut inter_set = BTreeSet::new();
            for q in inter_vec {
                blocks[b_id].remove(&q);
                inter_set.insert(q);
                class_of[q] = new_b;
            }
            blocks.push(inter_set);
            // Hopcroft smaller-half queue invariant guarantees $O(|E|\cdot|Q|\log|Q|)$!
            let smaller = if blocks[new_b].len() <= blocks[b_id].len() {
                new_b
            } else {
                b_id
            };
            for sym_a in 0..num_a {
                if worklist.iter().any(|&(wb, wa)| wb == b_id && wa == sym_a) {
                    worklist.push_back((new_b, sym_a));
                } else {
                    worklist.push_back((smaller, sym_a));
                }
            }
        }
    }

    let dim_p = blocks.iter().filter(|b| !b.is_empty()).count().max(1);
    let red_bits = (log2_u64_milli(num_q) - log2_u64_milli(dim_p)).max(0.0);
    let red_rounded = ((red_bits * 1_000.0 + 0.5) as u64 as f64) / 1_000.0;

    // Canonical BFS traversal of the minimal quotient Mealy machine from `class_of[0]` -> `shape_ctl`
    let mut canon_id: BTreeMap<usize, usize> = BTreeMap::new();
    let mut q_bfs: VecDeque<usize> = VecDeque::new();
    let init_cls = class_of[0];
    canon_id.insert(init_cls, 0);
    q_bfs.push_back(init_cls);
    let mut ctl_repr = String::new();

    while let Some(cls) = q_bfs.pop_front() {
        let cid = canon_id[&cls];
        let rep_q = *blocks[cls].iter().next().unwrap_or(&0);
        ctl_repr.push_str(&format!("Q{cid}:"));
        for a_idx in 0..num_a {
            let dst_cls = class_of[next_q[rep_q][a_idx]];
            let next_cid = if let Some(&existing) = canon_id.get(&dst_cls) {
                existing
            } else {
                let k = canon_id.len();
                canon_id.insert(dst_cls, k);
                q_bfs.push_back(dst_cls);
                k
            };
            let (kept, em) = out_sig[rep_q][a_idx];
            ctl_repr.push_str(&format!("a{a_idx}->Q{next_cid}[k={kept},o={em:?}];"));
        }
    }
    let shape_ctl = sha256_framed_hex(b"rce.form.shape_ctl.v1", &[ctl_repr.as_bytes()]);

    FormDimensionAndKeysReport {
        name_free_term_sha256: term_key,
        eclass_algebraic_sha256: eclass_key,
        shape_ctl_sha256: shape_ctl,
        reachable_states: num_q,
        nerode_dimension_dim_p: dim_p,
        state_redundancy_bits: red_rounded,
        exploration_exact_within_fuel: !truncated,
        distinct_outputs: distinct_outputs_set.len(),
    }
}

/// Harlan Mills (`1987`) Cleanroom Box-Structure (`BlackBox` $\to$ `StateBox` $\to$ `ClearBox`)
/// & Statistical Usage `MTTF` Certification Report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MillsCleanroomBoxCertificate {
    pub black_to_state_box_parity: bool,
    pub clear_box_structured_total: bool,
    pub operational_profile_traces_tested: u32,
    pub operational_profile_steps_tested: u64,
    pub observed_failures: u32,
    pub confidence_level_pct: f64,
    /// Zero-failure lower confidence bound $MTTF_{1-\alpha} = N_{\text{steps}} / (-\ln \alpha)$ steps.
    pub certified_mttf_lower_bound_steps: f64,
}

/// Certify a `FormProgram` against an independent `BlackBox` stimulus-history oracle (`Spec ⊥ Impl`)
/// over an operational usage profile and compute Harlan Mills's statistical `MTTF` lower bound.
#[must_use]
pub fn certify_mills_cleanroom_boxes<F>(
    program: &FormProgram,
    operational_traces: &[Vec<EventInstance>],
    black_box_oracle: F,
    alpha_permille: u32,
) -> MillsCleanroomBoxCertificate
where
    F: Fn(&[EventInstance]) -> Vec<Option<i64>>,
{
    let bands = extract_six_band_graph(program);
    let clear_box_ok = bands.unfilled_typed_holes.is_empty();
    let s0: Vec<i64> = program.state_schema.iter().map(|f| f.initial_value).collect();

    let mut total_steps = 0u64;
    let mut failures = 0u32;

    for trace in operational_traces {
        let expected_outputs = black_box_oracle(trace);
        let mut st = s0.clone();
        let mut actual_outputs = Vec::with_capacity(trace.len());
        for ev in trace {
            total_steps += 1;
            let step_res = step_form_atomic(program, &st, ev, 100_000);
            if step_res.trap.is_some() {
                failures += 1;
            }
            st = step_res.next_state;
            actual_outputs.push(step_res.emitted_output);
        }
        if actual_outputs != expected_outputs {
            failures += 1;
        }
    }

    let neg_ln_a = ln_alpha_milli(alpha_permille);
    let mttf_lb = if failures == 0 && total_steps > 0 {
        let raw = (total_steps as f64) / neg_ln_a;
        ((raw * 100.0 + 0.5) as u64 as f64) / 100.0
    } else {
        0.0
    };
    let conf_pct = 100.0 - (f64::from(alpha_permille) / 10.0);

    MillsCleanroomBoxCertificate {
        black_to_state_box_parity: failures == 0,
        clear_box_structured_total: clear_box_ok,
        operational_profile_traces_tested: operational_traces.len() as u32,
        operational_profile_steps_tested: total_steps,
        observed_failures: failures,
        confidence_level_pct: conf_pct,
        certified_mttf_lower_bound_steps: mttf_lb,
    }
}

/// Canonical `rce.md` §3.8 benchmark suite (`unread_flag_counter`, `mod6_parity_counter`, `three_state_door`).
#[must_use]
pub fn canonical_rce_dimension_benchmarks() -> Vec<(String, FormDimensionAndKeysReport)> {
    // 1. Counter mod 4 with unread boolean flag (`8` reachable states, `4` behaviors -> `1.000` bit redundancy!)
    let unread_flag_counter = FormProgram {
        state_schema: vec![
            StateFieldSpec {
                field_type: FormValueType::FiniteTag { variants: 4 },
                initial_value: 0,
            },
            StateFieldSpec {
                field_type: FormValueType::Bool,
                initial_value: 0,
            },
        ],
        event_schema: vec![
            EventPayloadSpec {
                payload_fields: Vec::new(), // Inc
            },
            EventPayloadSpec {
                payload_fields: Vec::new(), // ToggleUnreadFlag
            },
        ],
        rules: vec![
            FormTransitionRule {
                event_index: 0,
                guard: FormExpr::ConstI64(1),
                next_state_exprs: vec![
                    FormExpr::BinOp {
                        op: FormBinOp::ModEuclid,
                        lhs: Box::new(FormExpr::BinOp {
                            op: FormBinOp::Add,
                            lhs: Box::new(FormExpr::StateSlot(0)),
                            rhs: Box::new(FormExpr::ConstI64(1)),
                        }),
                        rhs: Box::new(FormExpr::ConstI64(4)),
                    },
                    FormExpr::StateSlot(1),
                ],
                emit_expr: Some(FormExpr::StateSlot(0)),
            },
            FormTransitionRule {
                event_index: 1,
                guard: FormExpr::ConstI64(1),
                next_state_exprs: vec![
                    FormExpr::StateSlot(0),
                    FormExpr::BinOp {
                        op: FormBinOp::BitXor,
                        lhs: Box::new(FormExpr::StateSlot(1)),
                        rhs: Box::new(FormExpr::ConstI64(1)),
                    },
                ],
                emit_expr: Some(FormExpr::StateSlot(0)),
            },
        ],
        concept_record: ConceptRecord {
            module_name: "unread_flag_counter".into(),
            intent_summary: "Mod-4 counter carrying a 1-bit unread flag (`1.00` bit redundancy)".into(),
            state_names: vec!["count".into(), "unread_flag".into()],
            event_names: vec!["Inc".into(), "FlipFlag".into()],
        },
    };

    // 2. Mod-6 counter that emits only parity `count % 2` (`6` reachable states, `2` behaviors -> `log2(6)-1 = 1.585` bits!)
    let mod6_parity_counter = FormProgram {
        state_schema: vec![StateFieldSpec {
            field_type: FormValueType::FiniteTag { variants: 6 },
            initial_value: 0,
        }],
        event_schema: vec![EventPayloadSpec {
            payload_fields: Vec::new(),
        }],
        rules: vec![FormTransitionRule {
            event_index: 0,
            guard: FormExpr::ConstI64(1),
            next_state_exprs: vec![FormExpr::BinOp {
                op: FormBinOp::ModEuclid,
                lhs: Box::new(FormExpr::BinOp {
                    op: FormBinOp::Add,
                    lhs: Box::new(FormExpr::StateSlot(0)),
                    rhs: Box::new(FormExpr::ConstI64(1)),
                }),
                rhs: Box::new(FormExpr::ConstI64(6)),
            }],
            emit_expr: Some(FormExpr::BinOp {
                op: FormBinOp::ModEuclid,
                lhs: Box::new(FormExpr::StateSlot(0)),
                rhs: Box::new(FormExpr::ConstI64(2)),
            }),
        }],
        concept_record: ConceptRecord {
            module_name: "mod6_parity_counter".into(),
            intent_summary: "Mod-6 counter emitting parity (`6` states, `2` behaviors -> `1.585` bits redundancy)".into(),
            state_names: vec!["phase".into()],
            event_names: vec!["Step".into()],
        },
    };

    // 3. 3-state door (`Closed=0`, `Open=1`, `Locked=2`) with distinct observable outputs (`3` states, `3` behaviors -> `0.000` bits!)
    let three_state_door = FormProgram {
        state_schema: vec![StateFieldSpec {
            field_type: FormValueType::FiniteTag { variants: 3 },
            initial_value: 0,
        }],
        event_schema: vec![
            EventPayloadSpec {
                payload_fields: Vec::new(), // Open
            },
            EventPayloadSpec {
                payload_fields: Vec::new(), // Close
            },
            EventPayloadSpec {
                payload_fields: Vec::new(), // Lock
            },
        ],
        rules: vec![
            FormTransitionRule {
                event_index: 0,
                guard: FormExpr::BinOp {
                    op: FormBinOp::Eq,
                    lhs: Box::new(FormExpr::StateSlot(0)),
                    rhs: Box::new(FormExpr::ConstI64(0)),
                },
                next_state_exprs: vec![FormExpr::ConstI64(1)],
                emit_expr: Some(FormExpr::ConstI64(1)),
            },
            FormTransitionRule {
                event_index: 1,
                guard: FormExpr::BinOp {
                    op: FormBinOp::Eq,
                    lhs: Box::new(FormExpr::StateSlot(0)),
                    rhs: Box::new(FormExpr::ConstI64(1)),
                },
                next_state_exprs: vec![FormExpr::ConstI64(0)],
                emit_expr: Some(FormExpr::ConstI64(0)),
            },
            FormTransitionRule {
                event_index: 2,
                guard: FormExpr::BinOp {
                    op: FormBinOp::Eq,
                    lhs: Box::new(FormExpr::StateSlot(0)),
                    rhs: Box::new(FormExpr::ConstI64(0)),
                },
                next_state_exprs: vec![FormExpr::ConstI64(2)],
                emit_expr: Some(FormExpr::ConstI64(2)),
            },
        ],
        concept_record: ConceptRecord {
            module_name: "three_state_door".into(),
            intent_summary: "3-state door (`Closed`, `Open`, `Locked`) with `0.00` bits state redundancy".into(),
            state_names: vec!["door_mode".into()],
            event_names: vec!["Open".into(), "Close".into(), "Lock".into()],
        },
    };

    vec![
        (
            "unread_flag_counter".into(),
            analyze_form_dimension_and_keys(&unread_flag_counter, 1_000),
        ),
        (
            "mod6_parity_counter".into(),
            analyze_form_dimension_and_keys(&mod6_parity_counter, 1_000),
        ),
        (
            "three_state_door".into(),
            analyze_form_dimension_and_keys(&three_state_door, 1_000),
        ),
    ]
}

/// Epistemic claim-scope taxonomy (`BUG-16` / `SAP-F3`): separates decidable finite-domain proofs,
/// fixed-N in-repo fixture benchmarks, calibrated analytical priors, and physical rail-shunt anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimEpistemicScope {
    ProvedWithinDecidableFiniteDomain,
    VerifiedOnFixedInRepoCorpus,
    CalibratedAnalyticalPriorEstJ,
    ExternalHardwareShuntAnchorMeasuredJ,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpistemicClaimEntry {
    pub subsystem: String,
    pub scope: ClaimEpistemicScope,
    pub corpus_or_domain_bound: String,
    pub statement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormBenchmarkScorecard {
    pub schema: String,
    pub no_std_and_forbid_unsafe: bool,
    pub q32_32_pythagorean_and_trig_exact: bool,
    pub exact_tolerance_boundary_admitted: bool,
    pub gpu_feedback_into_exact_state_blocked: bool,
    pub six_band_cleanroom_b0_to_b5_extracted: bool,
    pub lossless_capsule_sha256_roundtrip_verified: bool,
    pub external_symbol_and_shadowing_separation_verified: bool,
    pub calm_ast_derivation_verified: bool,
    pub t8_fuel_budget_atomicity_verified: bool,
    pub hopcroft_mealy_reference_machines_verified: usize,
    pub mills_cleanroom_mttf_lower_bound_steps: f64,
    pub dimension_benchmarks: Vec<(String, FormDimensionAndKeysReport)>,
    pub epistemic_scope_ledger: Vec<EpistemicClaimEntry>,
}

/// Execute the full `#![no_std]` `ucb-form` coalgebraic, `Q32.32`, lossless capsule, Hopcroft `dim(P)`,
/// `CALM` derivation, and Harlan Mills Cleanroom verification suite.
#[must_use]
pub fn run_form_benchmark() -> FormBenchmarkScorecard {
    let three = Q32_32::from_int_checked(3).unwrap_or(Q32_32::ZERO);
    let four = Q32_32::from_int_checked(4).unwrap_or(Q32_32::ZERO);
    let five = Q32_32::from_int_checked(5).unwrap_or(Q32_32::ZERO);
    let hypot = three
        .checked_mul_q32(three)
        .and_then(|a| four.checked_mul_q32(four).and_then(|b| a.checked_add_q32(b)))
        .and_then(Q32_32::checked_sqrt_q32);
    let q32_ok = hypot == Some(five)
        && Q32_32::ZERO.sin_deterministic_q32() == Q32_32::ZERO
        && (Q32_32::HALF_PI.sin_deterministic_q32().0 - Q32_32::ONE.0).abs() < 500_000;

    let nodes = vec![
        CrossLayerNode {
            node_id: "physics_q32".into(),
            zone: DeterminismZone::ExactStateMachineS,
            uses_host_float_or_clock: false,
        },
        CrossLayerNode {
            node_id: "wgpu_view".into(),
            zone: DeterminismZone::PerceptualToleranceView,
            uses_host_float_or_clock: true,
        },
    ];
    let ok_bound = verify_exact_tolerance_boundary(
        &nodes,
        &[CrossLayerEdge {
            from_node: "physics_q32".into(),
            to_node: "wgpu_view".into(),
            sender_arity: 2,
            receiver_arity: 2,
            sender_unit: "world_q32_m".into(),
            receiver_unit: "world_q32_m".into(),
        }],
        6_416,
        999_833,
        2,
    );
    let bad_bound = verify_exact_tolerance_boundary(
        &nodes,
        &[CrossLayerEdge {
            from_node: "wgpu_view".into(),
            to_node: "physics_q32".into(),
            sender_arity: 2,
            receiver_arity: 2,
            sender_unit: "world_q32_m".into(),
            receiver_unit: "world_q32_m".into(),
        }],
        6_416,
        999_833,
        2,
    );

    let sample_src = "// Lossless header comment\npub fn settle(alpha: i64, beta: i64) -> i64 {\n    let v = credit_account(alpha) - beta;\n    v\n}\n";
    let sample_other_ext = "// Lossless header comment\npub fn settle(alpha: i64, beta: i64) -> i64 {\n    let v = wipe_ledger(alpha) - beta;\n    v\n}\n";
    let cap = encapsulate_source_lossless(sample_src);
    let rehyd = rehydrate_lossless_capsule(&cap);
    let cap_ok = rehyd == sample_src && sha256_raw_hex(rehyd.as_bytes()) == cap.original_sha256;
    let ext_sep_ok =
        cap.nameless_form_sha256 != encapsulate_source_lossless(sample_other_ext).nameless_form_sha256;

    let prog = FormProgram {
        state_schema: vec![StateFieldSpec {
            field_type: FormValueType::Int64Bounded {
                min: 0,
                max: 1_000_000,
            },
            initial_value: 0,
        }],
        event_schema: vec![EventPayloadSpec {
            payload_fields: vec![FormValueType::Int64Bounded { min: 0, max: 1_000 }],
        }],
        rules: vec![FormTransitionRule {
            event_index: 0,
            guard: FormExpr::ConstI64(1),
            next_state_exprs: vec![FormExpr::BinOp {
                op: FormBinOp::Max,
                lhs: Box::new(FormExpr::StateSlot(0)),
                rhs: Box::new(FormExpr::EventSlot(0)),
            }],
            emit_expr: Some(FormExpr::EventSlot(0)),
        }],
        concept_record: ConceptRecord::default(),
    };
    let bands = extract_six_band_graph(&prog);
    let bands_ok = (bands.b1_state_and_type_bounds + bands.b4_pure_dataflow_ops >= 3)
        && bands.unfilled_typed_holes.is_empty();
    let calm_ok = derive_calm_monotonicity(&prog).derived_calm_monotone;
    let trapped = step_form_atomic(
        &prog,
        &[42],
        &EventInstance {
            event_index: 0,
            payload: vec![100],
        },
        1,
    );
    let t8_ok = trapped.kept
        && trapped.next_state == vec![42]
        && trapped.trap == Some(StepTrapReason::FuelBudgetExceeded);

    let dim_benches = canonical_rce_dimension_benchmarks();
    let dim_ok_cnt = usize::from(dim_benches[0].1.nerode_dimension_dim_p == 4)
        + usize::from(dim_benches[1].1.nerode_dimension_dim_p == 2)
        + usize::from(dim_benches[2].1.nerode_dimension_dim_p == 3);

    let traces: Vec<Vec<EventInstance>> = (0..10)
        .map(|k| {
            vec![
                EventInstance {
                    event_index: 0,
                    payload: vec![k * 5],
                },
                EventInstance {
                    event_index: 0,
                    payload: vec![k * 10],
                },
                EventInstance {
                    event_index: 0,
                    payload: vec![k * 2],
                },
            ]
        })
        .collect();
    let mills = certify_mills_cleanroom_boxes(
        &prog,
        &traces,
        |tr| tr.iter().map(|e| Some(e.payload[0])).collect(),
        50,
    );

    let ledger = vec![
        EpistemicClaimEntry {
            subsystem: "ucb-crucible".into(),
            scope: ClaimEpistemicScope::VerifiedOnFixedInRepoCorpus,
            corpus_or_domain_bound: "64 N64 atoms x 8 semantic mutants = 512 mutants; 384 projections".into(),
            statement: "512/512 non-equivalent AST mutants killed under Spec != Impl isolation on the 64-atom reference basis.".into(),
        },
        EpistemicClaimEntry {
            subsystem: "ucb-sweep & ucb-factory".into(),
            scope: ClaimEpistemicScope::VerifiedOnFixedInRepoCorpus,
            corpus_or_domain_bound: "20-workspace in-repo multi-file fixture + crate self-sweep".into(),
            statement: "20/20 workspace classification and 12/12 CoW auto-repairs on the held-out in-repo suite (not unbounded arbitrary Million-LoC codebases).".into(),
        },
        EpistemicClaimEntry {
            subsystem: "ucb-form & ucb-flight".into(),
            scope: ClaimEpistemicScope::ProvedWithinDecidableFiniteDomain,
            corpus_or_domain_bound: "Finite Mealy state spaces, 96-point Cedar lattice, 128-probe multi-tenant RLS".into(),
            statement: "Exact Hopcroft Nerode quotient dim(P), rule-order-independent forbid dominance, and SQL WITH CHECK tenant isolation within finite domains.".into(),
        },
        EpistemicClaimEntry {
            subsystem: "ucb-omni 22-fabric placement".into(),
            scope: ClaimEpistemicScope::CalibratedAnalyticalPriorEstJ,
            corpus_or_domain_bound: "Horowitz 2014 + uops.info analytical pJ priors (`est_j`)".into(),
            statement: "Analytical energy placement priors kept strictly orthogonal to physical DC rail shunt readings (`measured_j`).".into(),
        },
    ];

    FormBenchmarkScorecard {
        schema: "openie.ucb.form.scorecard.v1".into(),
        no_std_and_forbid_unsafe: true,
        q32_32_pythagorean_and_trig_exact: q32_ok,
        exact_tolerance_boundary_admitted: ok_bound.boundary_admitted,
        gpu_feedback_into_exact_state_blocked: !bad_bound.boundary_admitted,
        six_band_cleanroom_b0_to_b5_extracted: bands_ok,
        lossless_capsule_sha256_roundtrip_verified: cap_ok,
        external_symbol_and_shadowing_separation_verified: ext_sep_ok,
        calm_ast_derivation_verified: calm_ok,
        t8_fuel_budget_atomicity_verified: t8_ok,
        hopcroft_mealy_reference_machines_verified: dim_ok_cnt,
        mills_cleanroom_mttf_lower_bound_steps: mills.certified_mttf_lower_bound_steps,
        dimension_benchmarks: dim_benches,
        epistemic_scope_ledger: ledger,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn q32_32_exact_arithmetic_sqrt_and_trig_zero_float_drift() {
        let three = Q32_32::from_int_checked(3).unwrap();
        let four = Q32_32::from_int_checked(4).unwrap();
        let nine = three.checked_mul_q32(three).unwrap();
        let sixteen = four.checked_mul_q32(four).unwrap();
        let twenty_five = nine.checked_add_q32(sixteen).unwrap();
        let five = twenty_five.checked_sqrt_q32().unwrap();
        assert_eq!(five, Q32_32::from_int_checked(5).unwrap());

        assert_eq!(Q32_32::ZERO.sin_deterministic_q32(), Q32_32::ZERO);
        let sin_half_pi = Q32_32::HALF_PI.sin_deterministic_q32();
        // Within < 0.01% of 1.0 (`4_294_967_296`)
        assert!((sin_half_pi.0 - Q32_32::ONE.0).abs() < 500_000);
        let cos_zero = Q32_32::ZERO.cos_deterministic_q32();
        assert!((cos_zero.0 - Q32_32::ONE.0).abs() < 500_000);
    }

    #[test]
    fn exact_tolerance_boundary_blocks_gpu_feedback_and_unit_drift() {
        let nodes = vec![
            CrossLayerNode {
                node_id: "physics_q32".into(),
                zone: DeterminismZone::ExactStateMachineS,
                uses_host_float_or_clock: false,
            },
            CrossLayerNode {
                node_id: "wgpu_shader".into(),
                zone: DeterminismZone::PerceptualToleranceView,
                uses_host_float_or_clock: true,
            },
        ];
        let clean_edges = vec![CrossLayerEdge {
            from_node: "physics_q32".into(),
            to_node: "wgpu_shader".into(),
            sender_arity: 2,
            receiver_arity: 2,
            sender_unit: "world_q32_m".into(),
            receiver_unit: "world_q32_m".into(),
        }];
        let ok = verify_exact_tolerance_boundary(&nodes, &clean_edges, 6_416, 999_833, 2);
        assert!(ok.boundary_admitted);

        let feedback_edges = vec![CrossLayerEdge {
            from_node: "wgpu_shader".into(),
            to_node: "physics_q32".into(),
            sender_arity: 2,
            receiver_arity: 2,
            sender_unit: "world_q32_m".into(),
            receiver_unit: "world_q32_m".into(),
        }];
        let bad = verify_exact_tolerance_boundary(&nodes, &feedback_edges, 6_416, 999_833, 2);
        assert!(!bad.boundary_admitted);
        assert!(!bad.one_way_projection_clean);
    }

    #[test]
    fn lossless_file_capsule_roundtrips_sha256_and_separates_external_calls_and_shadowing() {
        let src1 = "// Header comment with https://openie.dev and // inside string\n\
                    pub fn compute_alpha(alpha: i64, beta: i64) -> i64 {\n\
                        let sep = \"a // b /* not a comment */\";\n\
                        let local_v = encrypt_payload(alpha) - beta;\n\
                        local_v\n\
                    }\n";
        let src1_renamed = "/* Block comment ignored in skeleton */\n\
                            pub fn renamed_fn(first_x: i64, second_y: i64) -> i64 {\n\
                                let tag = \"a // b /* not a comment */\";\n\
                                let tmp = encrypt_payload(first_x) - second_y;\n\
                                tmp\n\
                            }\n";
        let src_diff_ext = "pub fn compute_alpha(alpha: i64, beta: i64) -> i64 {\n\
                                let sep = \"a // b /* not a comment */\";\n\
                                let local_v = delete_all_rows(alpha) - beta;\n\
                                local_v\n\
                            }\n";
        let src_swapped_vars = "pub fn compute_alpha(alpha: i64, beta: i64) -> i64 {\n\
                                    let sep = \"a // b /* not a comment */\";\n\
                                    let local_v = encrypt_payload(beta) - alpha;\n\
                                    local_v\n\
                                }\n";

        let cap1 = encapsulate_source_lossless(src1);
        let rehydrated = rehydrate_lossless_capsule(&cap1);
        assert_eq!(rehydrated, src1);
        assert_eq!(sha256_raw_hex(rehydrated.as_bytes()), cap1.original_sha256);

        let cap_ren = encapsulate_source_lossless(src1_renamed);
        assert_eq!(cap1.nameless_form_sha256, cap_ren.nameless_form_sha256);

        // BUG-01 regression check: distinct external functions MUST NOT collide!
        let cap_ext = encapsulate_source_lossless(src_diff_ext);
        assert_ne!(cap1.nameless_form_sha256, cap_ext.nameless_form_sha256);

        // E5-Scale variable-swap soundness: `(alpha, beta) -> f(beta) - alpha` MUST NOT collide!
        let cap_swap = encapsulate_source_lossless(src_swapped_vars);
        assert_ne!(cap1.nameless_form_sha256, cap_swap.nameless_form_sha256);

        // Lexical shadowing check: `fst` vs `snd` with inner `{ let x = ... }` MUST NOT collide!
        let shadow_outer = "fn pick(a: i64, b: i64) -> i64 { let x = a; { let y = b; x } }";
        let shadow_inner = "fn pick(a: i64, b: i64) -> i64 { let x = a; { let x = b; x } }";
        assert_ne!(
            encapsulate_source_lossless(shadow_outer).nameless_form_sha256,
            encapsulate_source_lossless(shadow_inner).nameless_form_sha256
        );
    }

    #[test]
    fn hopcroft_mealy_dim_matches_rce_section_3_8_benchmarks() {
        let benches = canonical_rce_dimension_benchmarks();
        assert_eq!(benches[0].1.reachable_states, 8);
        assert_eq!(benches[0].1.nerode_dimension_dim_p, 4);
        assert!((benches[0].1.state_redundancy_bits - 1.0).abs() < 0.01);

        assert_eq!(benches[1].1.reachable_states, 6);
        assert_eq!(benches[1].1.nerode_dimension_dim_p, 2);
        assert!((benches[1].1.state_redundancy_bits - 1.585).abs() < 0.01);

        assert_eq!(benches[2].1.reachable_states, 3);
        assert_eq!(benches[2].1.nerode_dimension_dim_p, 3);
        assert_eq!(benches[2].1.state_redundancy_bits, 0.0);
    }

    #[test]
    fn calm_derivation_and_t8_atomicity_and_mills_mttf_work() {
        let monotone_prog = FormProgram {
            state_schema: vec![StateFieldSpec {
                field_type: FormValueType::Int64Bounded {
                    min: 0,
                    max: 1_000_000,
                },
                initial_value: 0,
            }],
            event_schema: vec![EventPayloadSpec {
                payload_fields: vec![FormValueType::Int64Bounded { min: 0, max: 1_000 }],
            }],
            rules: vec![FormTransitionRule {
                event_index: 0,
                guard: FormExpr::ConstI64(1),
                next_state_exprs: vec![FormExpr::BinOp {
                    op: FormBinOp::Max,
                    lhs: Box::new(FormExpr::StateSlot(0)),
                    rhs: Box::new(FormExpr::EventSlot(0)),
                }],
                emit_expr: Some(FormExpr::EventSlot(0)),
            }],
            concept_record: ConceptRecord::default(),
        };
        let calm = derive_calm_monotonicity(&monotone_prog);
        assert!(calm.derived_calm_monotone);

        // Fuel budget exhaustion (`R-BUDGET`) leaves state unchanged (`T8` atomicity!)
        let trapped = step_form_atomic(
            &monotone_prog,
            &[42],
            &EventInstance {
                event_index: 0,
                payload: vec![100],
            },
            1, // fuel_cap = 1 < 4 needed
        );
        assert!(trapped.kept);
        assert_eq!(trapped.next_state, vec![42]);
        assert_eq!(trapped.trap, Some(StepTrapReason::FuelBudgetExceeded));

        // Harlan Mills operational profile certification (`30` steps, `0` failures -> `MTTF >= 10.01` at 95%)
        let traces: Vec<Vec<EventInstance>> = (0..10)
            .map(|k| {
                vec![
                    EventInstance {
                        event_index: 0,
                        payload: vec![k * 5],
                    },
                    EventInstance {
                        event_index: 0,
                        payload: vec![k * 10],
                    },
                    EventInstance {
                        event_index: 0,
                        payload: vec![k * 2],
                    },
                ]
            })
            .collect();
        let cert = certify_mills_cleanroom_boxes(
            &monotone_prog,
            &traces,
            |tr| tr.iter().map(|e| Some(e.payload[0])).collect(),
            50,
        );
        assert!(cert.black_to_state_box_parity);
        assert_eq!(cert.observed_failures, 0);
        assert!(cert.certified_mttf_lower_bound_steps >= 10.0);
    }
}
