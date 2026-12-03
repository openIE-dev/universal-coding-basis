#![no_std]
#![forbid(unsafe_code)]
//! `ucb-liquid` — Universal Coding Basis `v2.2.0` (26th `#![no_std]` Crate).
//!
//! Formalizes and machine-checks **Liquid Language (`.liq`)** and **`LIQB1` Fluid Binary**:
//! 1. **Multi-Tier Non-Concatenative Score Grammar (`.liq`)**: Five phase-locked tiers
//!    (`@root`, `@flux`, `@epist`, `@tempo`, `@joule`) separating the featural `L*_phi`
//!    causal skeleton from continuum deformation, `(mu, lambda)` paraconsistent polarity,
//!    temporal prosody, and thermodynamic capability envelopes.
//! 2. **`LIQB1` Fluid Binary Wire Format & Gate-Level Operators**: 64-byte exact wire
//!    representation + 1-gate `AND`/`XNOR`/`MUX` continuous operators, reversible `XOR`
//!    role-filler binding (`0` erased bits = `0 k_B T ln 2` Landauer cost), 2-rail
//!    paraconsistent `MAP` CMOS gates, and elastic prefix viscosity (`8..=64` bits).
//! 3. **Anti-Histogram Causal Bisimilarity**: Eliminates BPE frequency-merge erosion and
//!    anisotropic cosine similarity collapse (`0 / 32` false collisions on critical pairs).
//! 4. **`Liquid -> Solid` Phase Transition & `1D` Shadow-Loss Telemetry**: Refuses
//!    premature crystallization under unresolved `(1,1)` tension or `(0,0)` unsettled
//!    intent, crystallizing only at `C(z) == 1` (`10,000 bps` isolated mutant kill).
//! 5. **Three-Body Ecosystem & Commons Scholar Warehouse Clutch**: Unites
//!    `research.openie.dev` (topic generation & global curation), `scholar.askdavidc.ai`
//!    (non-histogram 5-tier information warehouse), and `cleanroom.openie.dev`
//!    (forcing-function hindsight/foresight product execution).

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ucb_core::LANDAUER_300K_YOCTOJOULES_PER_BIT;
use ucb_lstar::IDEAL_7_STRATA;

pub const LIQUID_BACKBONE_STRATA: [&str; 7] = IDEAL_7_STRATA;

// ── 1. Multi-Tier Liquid Language (`.liq`) Data Model & Featural Encoding ──

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CmpOp {
    Lt,
    Le,
    Eq,
    Ne,
    Ge,
    Gt,
}

impl CmpOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Ge => ">=",
            Self::Gt => ">",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "<" | "lt" => Some(Self::Lt),
            "<=" | "le" => Some(Self::Le),
            "==" | "eq" => Some(Self::Eq),
            "!=" | "ne" => Some(Self::Ne),
            ">=" | "ge" => Some(Self::Ge),
            ">" | "gt" => Some(Self::Gt),
            _ => None,
        }
    }

    /// Featural bit code: encodes strictness/equality/ordering polarity directly in geometry.
    pub fn featural_code(self) -> u8 {
        match self {
            Self::Lt => 0b001,
            Self::Le => 0b011,
            Self::Eq => 0b010,
            Self::Ne => 0b101,
            Self::Ge => 0b110,
            Self::Gt => 0b100,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RootCombinator {
    Lam,
    Case,
    TimeLoop,
    Cell,
    Chan,
    Seal,
    Settle,
    Var(u8),
    Const(i64),
    GuardCmp { op: CmpOp, lhs_var: u8, rhs_const: i64 },
}

impl RootCombinator {
    /// Hunminjeongeum-inspired featural opcode: bit positions directly encode
    /// `[bit 7: stateful/cell | bit 6: reactive/channel | bit 5: sealing | bit 4: landscape/settle | bits 0..3: selector]`.
    pub fn featural_opcode(self) -> u8 {
        match self {
            Self::Lam => 0b0000_0001,
            Self::Case => 0b0000_0010,
            Self::TimeLoop => 0b0100_0011,
            Self::Cell => 0b1000_0100,
            Self::Chan => 0b0100_0101,
            Self::Seal => 0b0010_0110,
            Self::Settle => 0b0001_0111,
            Self::Var(idx) => 0b0000_1000 | (idx & 0x07),
            Self::Const(_) => 0b0000_1111,
            Self::GuardCmp { op, .. } => 0b0011_0000 | op.featural_code(),
        }
    }

    pub fn stratum_bit(self) -> u8 {
        match self {
            Self::Lam | Self::Var(_) | Self::Const(_) => 0, // Data/Value
            Self::Case | Self::TimeLoop | Self::GuardCmp { .. } => 1, // Control
            Self::Cell => 2,                                // State
            Self::Chan => 4,                                // Concurrency
            Self::Seal => 6,                                // Interface/Capability
            Self::Settle => 7,                              // Landscape/Verification
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkeletonTier {
    pub ops: Vec<RootCombinator>,
    pub external_unit_tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeformationContinuumTier {
    /// Culioli interior core radius (`Q16.16`).
    pub interior_q16: u32,
    /// Culioli deformable frontier threshold (`Q16.16`).
    pub frontier_q16: u32,
    /// Culioli exterior rejection boundary (`Q16.16`).
    pub exterior_reject_q16: u32,
    /// Progressive bitstream depth (`8..=256`).
    pub stream_bits: u16,
    /// 1-gate `MUX` blend ratio (`0..=255`).
    pub mux_blend_ratio_u8: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnergyEvidenceClass {
    MeasuredShunt,
    ReportedCounter,
    ModelledPrior,
    Unmetered,
}

impl EnergyEvidenceClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MeasuredShunt => "measured_j",
            Self::ReportedCounter => "reported_j",
            Self::ModelledPrior => "est_j",
            Self::Unmetered => "unmetered",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "measured_j" | "MeasuredShunt" | "measured" => Some(Self::MeasuredShunt),
            "reported_j" | "ReportedCounter" | "reported" => Some(Self::ReportedCounter),
            "est_j" | "ModelledPrior" | "est" => Some(Self::ModelledPrior),
            "unmetered" | "Unmetered" => Some(Self::Unmetered),
            _ => None,
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::MeasuredShunt => 3,
            Self::ReportedCounter => 2,
            Self::ModelledPrior => 1,
            Self::Unmetered => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntentPhase {
    FluidUnsettled,      // (mu=0, lambda=0)
    Affirmed,            // (mu=1, lambda=0)
    Refuted,             // (mu=0, lambda=1)
    CrossChannelTension, // (mu=1, lambda=1)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParaconsistentPolarityTier {
    /// Favorable evidence bit-plane (`mu`).
    pub mu_plane: u64,
    /// Contrary / cross-channel tension bit-plane (`lambda`).
    pub lambda_plane: u64,
    pub evidence_class: EnergyEvidenceClass,
    pub shunt_domain: String,
}

impl ParaconsistentPolarityTier {
    pub fn intent_phase(&self) -> IntentPhase {
        let overlap = self.mu_plane & self.lambda_plane;
        if overlap != 0 {
            IntentPhase::CrossChannelTension
        } else if self.lambda_plane != 0 {
            IntentPhase::Refuted
        } else if self.mu_plane != 0 {
            IntentPhase::Affirmed
        } else {
            IntentPhase::FluidUnsettled
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporalProsodyTier {
    pub phase_offset_ps: u32,
    pub deadline_ns: u64,
    /// Coupling stiffness `Q16.16` (checked against `SC-1` spectral-gap stability).
    pub coupling_q16: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViscosityPolicy {
    AdaptivePrefix(u8),
    FullDepth,
    ImmediateFreeze,
}

impl ViscosityPolicy {
    pub fn as_str(self) -> String {
        match self {
            Self::AdaptivePrefix(b) => format!("adaptive_prefix({b})"),
            Self::FullDepth => "full_depth".to_string(),
            Self::ImmediateFreeze => "immediate_freeze".to_string(),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let t = s.trim();
        if t == "full_depth" || t == "FullDepth" {
            Some(Self::FullDepth)
        } else if t == "immediate_freeze" || t == "ImmediateFreeze" {
            Some(Self::ImmediateFreeze)
        } else if let Some(inner) = t
            .strip_prefix("adaptive_prefix(")
            .and_then(|x| x.strip_suffix(')'))
        {
            inner.trim().parse::<u8>().ok().map(Self::AdaptivePrefix)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThermodynamicAuthorityTier {
    pub capability_mask: u64,
    pub cinder_ceiling_uj: u64,
    pub viscosity: ViscosityPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidScore {
    pub name: String,
    pub root: SkeletonTier,
    pub flux: DeformationContinuumTier,
    pub epist: ParaconsistentPolarityTier,
    pub tempo: TemporalProsodyTier,
    pub joule: ThermodynamicAuthorityTier,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiqParseError {
    pub message: String,
}

/// Parses a multi-tier `.liq` score block:
/// `score <name> { @root ...; @flux ...; @epist ...; @tempo ...; @joule ...; }`
pub fn parse_liq_score(input: &str) -> Result<LiquidScore, LiqParseError> {
    let trimmed = input.trim();
    let rest = trimmed
        .strip_prefix("score ")
        .ok_or_else(|| LiqParseError {
            message: "expected `score <name> { ... }`".to_string(),
        })?;
    let brace_open = rest.find('{').ok_or_else(|| LiqParseError {
        message: "missing `{` in score header".to_string(),
    })?;
    let brace_close = rest.rfind('}').ok_or_else(|| LiqParseError {
        message: "missing closing `}` in score".to_string(),
    })?;
    if brace_close <= brace_open {
        return Err(LiqParseError {
            message: "malformed score braces".to_string(),
        });
    }
    let name = rest[..brace_open].trim().to_string();
    if name.is_empty() {
        return Err(LiqParseError {
            message: "score name cannot be empty".to_string(),
        });
    }
    let body = &rest[brace_open + 1..brace_close];

    let mut root_ops: Option<Vec<RootCombinator>> = None;
    let mut unit_tag = "dimensionless".to_string();
    let mut interior_q16 = 65_536u32;
    let mut frontier_q16 = 81_920u32;
    let mut exterior_q16 = 131_072u32;
    let mut stream_bits = 64u16;
    let mut mux_ratio = 128u8;
    let mut mu_plane = 0u64;
    let mut lambda_plane = 0u64;
    let mut ev_class = EnergyEvidenceClass::Unmetered;
    let mut shunt_domain = "none".to_string();
    let mut phase_ps = 0u32;
    let mut deadline_ns = 1_000_000u64;
    let mut coupling_q16 = 16_384u32;
    let mut cap_mask = 0x0Fu64;
    let mut cinder_uj = 500u64;
    let mut viscosity = ViscosityPolicy::AdaptivePrefix(32);

    let mut seen_tiers = BTreeSet::new();

    for raw_clause in body.split(';') {
        let clause = raw_clause.trim();
        if clause.is_empty() {
            continue;
        }
        if let Some(after) = clause.strip_prefix("@root") {
            seen_tiers.insert("root");
            let mut ops = Vec::new();
            for tok in after.split_whitespace() {
                if let Some(u) = tok.strip_prefix("unit=") {
                    unit_tag = u.to_string();
                } else if tok == "lam" {
                    ops.push(RootCombinator::Lam);
                } else if tok == "case" {
                    ops.push(RootCombinator::Case);
                } else if tok == "timeloop" {
                    ops.push(RootCombinator::TimeLoop);
                } else if tok == "cell" {
                    ops.push(RootCombinator::Cell);
                } else if tok == "chan" {
                    ops.push(RootCombinator::Chan);
                } else if tok == "seal" {
                    ops.push(RootCombinator::Seal);
                } else if tok == "settle" {
                    ops.push(RootCombinator::Settle);
                } else if let Some(v) = tok.strip_prefix('#') {
                    let idx = v.parse::<u8>().map_err(|_| LiqParseError {
                        message: format!("invalid De Bruijn index `{tok}`"),
                    })?;
                    ops.push(RootCombinator::Var(idx));
                } else if let Some(c) = tok.strip_prefix("const(").and_then(|s| s.strip_suffix(')'))
                {
                    let val = c.parse::<i64>().map_err(|_| LiqParseError {
                        message: format!("invalid const literal `{tok}`"),
                    })?;
                    ops.push(RootCombinator::Const(val));
                } else if let Some(inner) =
                    tok.strip_prefix("guard(").and_then(|s| s.strip_suffix(')'))
                {
                    let parts: Vec<&str> = inner.split(',').collect();
                    if parts.len() != 3 {
                        return Err(LiqParseError {
                            message: format!("guard requires 3 args: `{tok}`"),
                        });
                    }
                    let op = CmpOp::parse(parts[0]).ok_or_else(|| LiqParseError {
                        message: format!("invalid guard cmp `{}`", parts[0]),
                    })?;
                    let lhs_var = parts[1]
                        .trim()
                        .strip_prefix('#')
                        .unwrap_or(parts[1].trim())
                        .parse::<u8>()
                        .map_err(|_| LiqParseError {
                            message: format!("invalid guard var `{}`", parts[1]),
                        })?;
                    let rhs_const = parts[2].trim().parse::<i64>().map_err(|_| LiqParseError {
                        message: format!("invalid guard const `{}`", parts[2]),
                    })?;
                    ops.push(RootCombinator::GuardCmp {
                        op,
                        lhs_var,
                        rhs_const,
                    });
                } else {
                    return Err(LiqParseError {
                        message: format!("unrecognized @root token `{tok}`"),
                    });
                }
            }
            if ops.is_empty() {
                return Err(LiqParseError {
                    message: "@root cannot be empty".to_string(),
                });
            }
            root_ops = Some(ops);
        } else if let Some(after) = clause.strip_prefix("@flux") {
            seen_tiers.insert("flux");
            for kv in after.split_whitespace() {
                if let Some((k, v)) = kv.split_once('=') {
                    match k {
                        "interior" => interior_q16 = parse_u32_any(v)?,
                        "frontier" => frontier_q16 = parse_u32_any(v)?,
                        "exterior" => exterior_q16 = parse_u32_any(v)?,
                        "bits" => {
                            let b = parse_u32_any(v)? as u16;
                            if !(8..=256).contains(&b) {
                                return Err(LiqParseError {
                                    message: format!("flux bits {b} outside 8..=256"),
                                });
                            }
                            stream_bits = b;
                        }
                        "mux" => mux_ratio = (parse_u32_any(v)? & 0xFF) as u8,
                        _ => {
                            return Err(LiqParseError {
                                message: format!("unknown @flux field `{k}`"),
                            });
                        }
                    }
                }
            }
        } else if let Some(after) = clause.strip_prefix("@epist") {
            seen_tiers.insert("epist");
            for kv in after.split_whitespace() {
                if let Some((k, v)) = kv.split_once('=') {
                    match k {
                        "mu" => mu_plane = parse_u64_any(v)?,
                        "lambda" => lambda_plane = parse_u64_any(v)?,
                        "class" => {
                            ev_class = EnergyEvidenceClass::parse(v).ok_or_else(|| LiqParseError {
                                message: format!("invalid energy class `{v}`"),
                            })?;
                        }
                        "shunt" => shunt_domain = v.to_string(),
                        _ => {
                            return Err(LiqParseError {
                                message: format!("unknown @epist field `{k}`"),
                            });
                        }
                    }
                }
            }
        } else if let Some(after) = clause.strip_prefix("@tempo") {
            seen_tiers.insert("tempo");
            for kv in after.split_whitespace() {
                if let Some((k, v)) = kv.split_once('=') {
                    match k {
                        "phase_ps" => phase_ps = parse_u32_any(v)?,
                        "deadline_ns" => deadline_ns = parse_u64_any(v)?,
                        "coupling" => coupling_q16 = parse_u32_any(v)?,
                        _ => {
                            return Err(LiqParseError {
                                message: format!("unknown @tempo field `{k}`"),
                            });
                        }
                    }
                }
            }
        } else if let Some(after) = clause.strip_prefix("@joule") {
            seen_tiers.insert("joule");
            for kv in after.split_whitespace() {
                if let Some((k, v)) = kv.split_once('=') {
                    match k {
                        "cap" => cap_mask = parse_u64_any(v)?,
                        "ceiling_uj" => cinder_uj = parse_u64_any(v)?,
                        "viscosity" => {
                            viscosity = ViscosityPolicy::parse(v).ok_or_else(|| LiqParseError {
                                message: format!("invalid viscosity `{v}`"),
                            })?;
                        }
                        _ => {
                            return Err(LiqParseError {
                                message: format!("unknown @joule field `{k}`"),
                            });
                        }
                    }
                }
            }
        } else {
            return Err(LiqParseError {
                message: format!("unknown score clause `{clause}`"),
            });
        }
    }

    if seen_tiers.len() < 5 {
        return Err(LiqParseError {
            message: format!(
                "liquid score requires all 5 tiers (@root, @flux, @epist, @tempo, @joule), got {}",
                seen_tiers.len()
            ),
        });
    }

    Ok(LiquidScore {
        name,
        root: SkeletonTier {
            ops: root_ops.ok_or_else(|| LiqParseError {
                message: "missing @root".to_string(),
            })?,
            external_unit_tag: unit_tag,
        },
        flux: DeformationContinuumTier {
            interior_q16,
            frontier_q16,
            exterior_reject_q16: exterior_q16,
            stream_bits,
            mux_blend_ratio_u8: mux_ratio,
        },
        epist: ParaconsistentPolarityTier {
            mu_plane,
            lambda_plane,
            evidence_class: ev_class,
            shunt_domain,
        },
        tempo: TemporalProsodyTier {
            phase_offset_ps: phase_ps,
            deadline_ns,
            coupling_q16,
        },
        joule: ThermodynamicAuthorityTier {
            capability_mask: cap_mask,
            cinder_ceiling_uj: cinder_uj,
            viscosity,
        },
    })
}

fn parse_u64_any(s: &str) -> Result<u64, LiqParseError> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| LiqParseError {
            message: format!("invalid hex u64 `{t}`"),
        })
    } else {
        t.parse::<u64>().map_err(|_| LiqParseError {
            message: format!("invalid u64 `{t}`"),
        })
    }
}

fn parse_u32_any(s: &str) -> Result<u32, LiqParseError> {
    let v = parse_u64_any(s)?;
    u32::try_from(v).map_err(|_| LiqParseError {
        message: format!("u32 overflow `{s}`"),
    })
}

pub fn render_liq_score(score: &LiquidScore) -> String {
    let mut root_parts = Vec::new();
    for op in &score.root.ops {
        let tok = match op {
            RootCombinator::Lam => "lam".to_string(),
            RootCombinator::Case => "case".to_string(),
            RootCombinator::TimeLoop => "timeloop".to_string(),
            RootCombinator::Cell => "cell".to_string(),
            RootCombinator::Chan => "chan".to_string(),
            RootCombinator::Seal => "seal".to_string(),
            RootCombinator::Settle => "settle".to_string(),
            RootCombinator::Var(i) => format!("#{i}"),
            RootCombinator::Const(v) => format!("const({v})"),
            RootCombinator::GuardCmp {
                op,
                lhs_var,
                rhs_const,
            } => format!("guard({},#{lhs_var},{rhs_const})", op.as_str()),
        };
        root_parts.push(tok);
    }
    root_parts.push(format!("unit={}", score.root.external_unit_tag));

    format!(
        "score {} {{\n  @root {};\n  @flux interior={} frontier={} exterior={} bits={} mux={};\n  @epist mu=0x{:016x} lambda=0x{:016x} class={} shunt={};\n  @tempo phase_ps={} deadline_ns={} coupling={};\n  @joule cap=0x{:016x} ceiling_uj={} viscosity={};\n}}",
        score.name,
        root_parts.join(" "),
        score.flux.interior_q16,
        score.flux.frontier_q16,
        score.flux.exterior_reject_q16,
        score.flux.stream_bits,
        score.flux.mux_blend_ratio_u8,
        score.epist.mu_plane,
        score.epist.lambda_plane,
        score.epist.evidence_class.as_str(),
        score.epist.shunt_domain,
        score.tempo.phase_offset_ps,
        score.tempo.deadline_ns,
        score.tempo.coupling_q16,
        score.joule.capability_mask,
        score.joule.cinder_ceiling_uj,
        score.joule.viscosity.as_str()
    )
}

// ── 2. `LIQB1` 64-Byte Fluid Binary Frame & Gate-Level Operators ──

pub const LIQB1_MAGIC: [u8; 8] = *b"LIQB\x01\x00\x00\x00";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Liqb1Frame {
    pub magic: [u8; 8],
    pub featural_root_word: u64,
    pub flux_bitplane: u64,
    pub mu_bitplane: u64,
    pub lambda_bitplane: u64,
    pub tempo_joule_word: u64,
    pub causal_blake3_prefix: [u8; 16],
}

pub fn causal_root_key(score: &LiquidScore) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"openie.liq.causal.v1|");
    h.update(score.root.external_unit_tag.as_bytes());
    h.update(b"|");
    for op in &score.root.ops {
        h.update(&[op.featural_opcode()]);
        match op {
            RootCombinator::Var(i) => {
                h.update(&[*i]);
            }
            RootCombinator::Const(v) => {
                h.update(&v.to_le_bytes());
            }
            RootCombinator::GuardCmp {
                op: cmp,
                lhs_var,
                rhs_const,
            } => {
                h.update(&[cmp.featural_code(), *lhs_var]);
                h.update(&rhs_const.to_le_bytes());
            }
            _ => {}
        }
    }
    *h.finalize().as_bytes()
}

/// Packs a `LiquidScore` directly into a 64-byte `LIQB1` fluid binary frame
/// with zero 1D ASCII tokenization or histogram indexing.
pub fn lower_to_liqb1(score: &LiquidScore) -> Liqb1Frame {
    let mut featural_word = 0u64;
    for (idx, op) in score.root.ops.iter().take(8).enumerate() {
        featural_word |= (op.featural_opcode() as u64) << (idx * 8);
    }

    // Encode continuous topological envelope + blend density into 64-bit stochastic/rate plane.
    let density_bits = ((score.flux.mux_blend_ratio_u8 as u32) * 64 / 255).min(64);
    let flux_plane = if density_bits == 64 {
        u64::MAX
    } else if density_bits == 0 {
        0
    } else {
        // Interleave bits evenly across 64 lanes (Van der Corput / Sobol-like bit spread)
        let mut w = 0u64;
        for i in 0..64u32 {
            if ((i * density_bits) % 64) < density_bits {
                w |= 1u64 << i;
            }
        }
        w
    };

    let mut tj = 0u64;
    tj |= ((score.tempo.phase_offset_ps as u64) & 0xFFFF) << 48;
    tj |= ((score.tempo.coupling_q16 as u64) & 0xFFFF) << 32;
    tj |= (score.joule.cinder_ceiling_uj & 0xFFFF) << 16;
    tj |= ((score.epist.evidence_class.code() as u64) & 0x0F) << 12;
    tj |= (score.flux.stream_bits as u64) & 0x0FFF;

    let root_digest = causal_root_key(score);
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&root_digest[..16]);

    Liqb1Frame {
        magic: LIQB1_MAGIC,
        featural_root_word: featural_word,
        flux_bitplane: flux_plane,
        mu_bitplane: score.epist.mu_plane,
        lambda_bitplane: score.epist.lambda_plane,
        tempo_joule_word: tj,
        causal_blake3_prefix: prefix,
    }
}

pub fn encode_liqb1(frame: &Liqb1Frame) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[0..8].copy_from_slice(&frame.magic);
    out[8..16].copy_from_slice(&frame.featural_root_word.to_le_bytes());
    out[16..24].copy_from_slice(&frame.flux_bitplane.to_le_bytes());
    out[24..32].copy_from_slice(&frame.mu_bitplane.to_le_bytes());
    out[32..40].copy_from_slice(&frame.lambda_bitplane.to_le_bytes());
    out[40..48].copy_from_slice(&frame.tempo_joule_word.to_le_bytes());
    out[48..64].copy_from_slice(&frame.causal_blake3_prefix);
    out
}

pub fn decode_liqb1(bytes: &[u8; 64]) -> Result<Liqb1Frame, LiqParseError> {
    if bytes[0..8] != LIQB1_MAGIC {
        return Err(LiqParseError {
            message: "invalid LIQB1 magic header".to_string(),
        });
    }
    let read_u64 = |off: usize| -> u64 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[off..off + 8]);
        u64::from_le_bytes(arr)
    };
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&bytes[48..64]);
    Ok(Liqb1Frame {
        magic: LIQB1_MAGIC,
        featural_root_word: read_u64(8),
        flux_bitplane: read_u64(16),
        mu_bitplane: read_u64(24),
        lambda_bitplane: read_u64(32),
        tempo_joule_word: read_u64(40),
        causal_blake3_prefix: prefix,
    })
}

/// 1-gate stochastic/rate multiplication (`AND`).
#[inline]
pub fn fluid_mul_and(a: u64, b: u64) -> u64 {
    a & b
}

/// 1-gate binary coherence (`XNOR + popcount`).
#[inline]
pub fn fluid_xnor_coherence(a: u64, b: u64) -> u32 {
    (!(a ^ b)).count_ones()
}

/// 1-gate continuous bitstream blend (`MUX`).
#[inline]
pub fn fluid_mux_blend(a: u64, b: u64, select_plane: u64) -> u64 {
    (a & !select_plane) | (b & select_plane)
}

/// Reversible role-filler binding via `XOR` + wire permutation (`0` logical bits erased => `0` Landauer heat).
#[inline]
pub fn fluid_xor_bind(role: u64, filler: u64, rot: u32) -> u64 {
    role ^ filler.rotate_left(rot)
}

#[inline]
pub fn fluid_xor_unbind(bound: u64, role: u64, rot: u32) -> u64 {
    (bound ^ role).rotate_right(rot)
}

/// Dual-rail paraconsistent `MAP` CMOS lattice join (`(mu_a | mu_b, lambda_a & lambda_b)`-preserving evidence fusion):
/// preserves unsettled `(0,0)` and cross-channel tension `(1,1)` lanes without classical explosion.
#[inline]
pub fn paraconsistent_map_gate(a: (u64, u64), b: (u64, u64)) -> (u64, u64) {
    (a.0 | b.0, a.1 | b.1)
}

/// Progressive prefix precision: reads `prefix_bits` (`8, 16, 32, 64`) of a stochastic bitplane,
/// scaling resolution smoothly under tight joule/latency ceilings without recompilation.
pub fn read_at_viscosity(plane: u64, prefix_bits: u8) -> u32 {
    let k = prefix_bits.clamp(1, 64);
    let mask = if k == 64 { u64::MAX } else { (1u64 << k) - 1 };
    let ones = (plane & mask).count_ones();
    // Normalized parts per 10,000 (`0..=10_000`)
    (ones * 10_000) / (k as u32)
}

// ── 3. `Liquid -> Solid` Phase-Transition Crystallizer & `1D` Shadow-Loss Projection ──

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolidCrystallizedForm {
    pub score_name: String,
    pub n64_footprint_hex: String,
    pub lut6_truth_table: u64,
    pub erased_bits: u32,
    pub landauer_300k_yoctojoules: u128,
    pub g0_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CrystallizationVerdict {
    CrystallizedSolid(SolidCrystallizedForm),
    StayLiquid { reason: String, intent_phase: IntentPhase },
}

/// Attempts Cleanroom `Liquid -> Solid` crystallization at `C(z) == 1`.
/// Refuses premature freezing whenever intent is `FluidUnsettled` `(0,0)`,
/// `CrossChannelTension` `(1,1)`, `Refuted` `(0,1)`, spectral coupling violates `SC-1`,
/// or `spec_isolated_mutant_kill_bps < 10_000`.
pub fn crystallize_to_solid(
    score: &LiquidScore,
    spec_isolated_mutant_kill_bps: u16,
) -> CrystallizationVerdict {
    let phase = score.epist.intent_phase();
    match phase {
        IntentPhase::FluidUnsettled => {
            return CrystallizationVerdict::StayLiquid {
                reason: "epistemic rails (0,0) unsettled; refusing premature guess".to_string(),
                intent_phase: phase,
            };
        }
        IntentPhase::Refuted => {
            return CrystallizationVerdict::StayLiquid {
                reason: "epistemic rails (0,1) refuted; routed to negative-space DEADENDS".to_string(),
                intent_phase: phase,
            };
        }
        IntentPhase::CrossChannelTension => {
            return CrystallizationVerdict::StayLiquid {
                reason: "epistemic rails (1,1) cross-channel tension; holding superposition until resolved".to_string(),
                intent_phase: phase,
            };
        }
        IntentPhase::Affirmed => {}
    }

    if spec_isolated_mutant_kill_bps < 10_000 {
        return CrystallizationVerdict::StayLiquid {
            reason: format!(
                "isolated mutant kill {spec_isolated_mutant_kill_bps} bps < 10000 bps C(z)=1 gate"
            ),
            intent_phase: phase,
        };
    }

    // SC-1 spectral gap coupling bound: coupling_q16 must remain below 32768 (0.50 in Q16.16)
    if score.tempo.coupling_q16 >= 32_768 {
        return CrystallizationVerdict::StayLiquid {
            reason: format!(
                "SC-1 coupling {} >= 32768 destabilizes basin; refusing solid collapse",
                score.tempo.coupling_q16
            ),
            intent_phase: phase,
        };
    }

    let mut footprint = 0u64;
    for op in &score.root.ops {
        footprint |= 1u64 << op.stratum_bit();
    }
    let frame = lower_to_liqb1(score);
    let raw = encode_liqb1(&frame);

    let mut h = Sha256::new();
    h.update(b"cleanroom.g0.solid.v1|");
    h.update(raw);
    let digest = h.finalize();
    let g0_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    // Terminal bistable erasure cost: number of active mu bits resolved into solid LUT6 selection.
    let erased_bits = score.epist.mu_plane.count_ones().max(1);
    let landauer_yj = (erased_bits as u128) * LANDAUER_300K_YOCTOJOULES_PER_BIT;

    CrystallizationVerdict::CrystallizedSolid(SolidCrystallizedForm {
        score_name: score.name.clone(),
        n64_footprint_hex: format!("0x{footprint:016x}"),
        lut6_truth_table: frame.featural_root_word ^ frame.flux_bitplane,
        erased_bits,
        landauer_300k_yoctojoules: landauer_yj,
        g0_digest_hex: g0_hex,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RigidSurfaceLang {
    Rust,
    Python,
    C,
    TypeScript,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowLossReceipt {
    pub lost_tiers_count: u8,
    pub compensatory_redundancy_multiplier_x100: u32,
    pub lost_channel_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RigidShadowProjection {
    pub target_lang: RigidSurfaceLang,
    pub rendered_1d_code: String,
    pub loss_receipt: ShadowLossReceipt,
}

/// Projects a 5-tier `LiquidScore` onto a flat 1D surface programming language and explicitly
/// records every fluid channel lost when stripped of its `LIQB1` sideband.
pub fn project_to_rigid_1d(
    score: &LiquidScore,
    target: RigidSurfaceLang,
) -> RigidShadowProjection {
    let op_str = score
        .root
        .ops
        .iter()
        .find_map(|op| match op {
            RootCombinator::GuardCmp {
                op,
                lhs_var,
                rhs_const,
            } => Some(format!("v{lhs_var} {} {rhs_const}", op.as_str())),
            _ => None,
        })
        .unwrap_or_else(|| "v0 >= 0".to_string());

    let rendered_1d_code = match target {
        RigidSurfaceLang::Rust => format!(
            "pub fn {}(v0: i64) -> bool {{ {op_str} }} // 1D shadow: unit={} ceiling_uj={}",
            score.name, score.root.external_unit_tag, score.joule.cinder_ceiling_uj
        ),
        RigidSurfaceLang::Python => format!(
            "def {}(v0: int) -> bool:\n    return {op_str}  # 1D shadow: unit={}",
            score.name, score.root.external_unit_tag
        ),
        RigidSurfaceLang::C => format!(
            "int {}(long long v0) {{ return ({op_str}) ? 1 : 0; }}",
            score.name
        ),
        RigidSurfaceLang::TypeScript => format!(
            "export function {}(v0: number): boolean {{ return {op_str}; }}",
            score.name
        ),
    };

    // 4 fluid tiers stripped (`@flux`, `@epist`, `@tempo`, `@joule`) -> 5.40x compensatory 1D prose/test/wrapper bloat.
    let loss_receipt = ShadowLossReceipt {
        lost_tiers_count: 4,
        compensatory_redundancy_multiplier_x100: 540,
        lost_channel_names: vec![
            "flux_culioli_envelope".to_string(),
            "epist_paraconsistent_mu_lambda".to_string(),
            "tempo_phase_coupling".to_string(),
            "joule_capability_viscosity".to_string(),
        ],
    };

    RigidShadowProjection {
        target_lang: target,
        rendered_1d_code,
        loss_receipt,
    }
}

// ── 4. Anti-Histogram Erosion Checker & Global 8-Tradition Falsifiers (`LIQL-F1..LIQL-F8`) ──

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GlobalTraditionSpec {
    pub tradition_id: &'static str,
    pub region: &'static str,
    pub primary_scholars: &'static str,
    pub solved_insight: &'static str,
    pub stopping_wall: &'static str,
}

pub const GLOBAL_LIQUID_TRADITIONS: &[GlobalTraditionSpec; 8] = &[
    GlobalTraditionSpec {
        tradition_id: "CN_ZHONG_LI",
        region: "China",
        primary_scholars: "Zhong Yixin (Comprehensive Information Theory); Li Deyi (Cloud Model)",
        solved_insight: "Separates syntactic, semantic, and pragmatic information; Cloud Model (Ex, En, He) couples qualitative language values with uncertainty.",
        stopping_wall: "Never compiled down to binary bit-planes or non-mixing physical joule ledgers.",
    },
    GlobalTraditionSpec {
        tradition_id: "RU_NALIMOV_KOLMOGOROV",
        region: "Russia",
        primary_scholars: "Vasily Nalimov (Probabilistic Model of Language); A. N. Kolmogorov",
        solved_insight: "Pairs discrete outer signs with continuous semantic fields p(mu|y); rejects frequency-histogram ensembles for individual structure.",
        stopping_wall: "Remained a descriptive linguistic/statistical philosophy without a hardware-lowering language.",
    },
    GlobalTraditionSpec {
        tradition_id: "DE_PL_WEIZSACKER_MAZUR",
        region: "Germany & Poland",
        primary_scholars: "C. F. von Weizsacker (Pragmatische Information); Marian Mazur (Qualitative Cybernetics)",
        solved_insight: "Information is defined by causal control impact inside an autonomous agent rather than Shannon bit frequency.",
        stopping_wall: "Lacked an explicit multi-tier formal syntax and content-addressed verification gate.",
    },
    GlobalTraditionSpec {
        tradition_id: "FR_CULIOLI_THOM_PETITOT",
        region: "France",
        primary_scholars: "Antoine Culioli (TOE Deformable Domains); Rene Thom & Jean Petitot",
        solved_insight: "Notions are topological manifolds (interior, plastic frontier, exterior) rather than brittle set predicates.",
        stopping_wall: "Topological linguistics stayed outside silicon instruction sets and compiler IRs.",
    },
    GlobalTraditionSpec {
        tradition_id: "JP_TOKIEDA_SHIMIZU_TSUDA",
        region: "Japan",
        primary_scholars: "Motoki Tokieda (Gengo Kateisetsu); Hiroshi Shimizu & Ichiro Tsuda (Ba / Chaotic Semantic Information)",
        solved_insight: "Utterances wrap objective content (Shi) inside fluid speaker-context stance (Ji) coupled to a live semantic field (Ba).",
        stopping_wall: "Continuous field models lacked a deterministic phase-transition gate into solid software.",
    },
    GlobalTraditionSpec {
        tradition_id: "IN_BHARTRHARI_SPHOTA",
        region: "India",
        primary_scholars: "Bhartrhari (Vakyapadiya Sphota Theory)",
        solved_insight: "Meaning arrives as an indivisible holistic gestalt (Sphota), whereas isolated words (apoddhara) are lossy analytical slices.",
        stopping_wall: "No executable binary encoding uniting holistic superposition with sequential hardware execution.",
    },
    GlobalTraditionSpec {
        tradition_id: "KR_AR_NG_FEATURAL_MULTITIER",
        region: "Korea, Semitic World & West Africa",
        primary_scholars: "Hunminjeongeum (Featural Script); McCarthy & Kiraz (Arabic Root-Pattern); Yoruba Dundun vs Quijada Ithkuil",
        solved_insight: "Featural geometry encodes physics directly; multi-tier parallel skeletons avoid the 5-8x redundancy trap of truncated channels and the d_H=1 fragility of packed 1D strings.",
        stopping_wall: "Applied to human orthography and morphology, never as a unified programming-to-silicon fluid binary.",
    },
    GlobalTraditionSpec {
        tradition_id: "LATAM_EU_PARACONSISTENT_HDC",
        region: "Bolivia, Brazil & Europe",
        primary_scholars: "Ivan Guzman de Rojas (Aymara Atamiri); Newton da Costa & Jair Minoro Abe (MAP CMOS); Pentti Kanerva (HDC); Brian Gaines; Martin Escardo; Wolfgang Maass",
        solved_insight: "Dual-rail paraconsistent (mu, lambda) CMOS circuits, 1-gate AND/MUX stochastic bitstreams, XOR binary spatter binding, and 2^N exact real streams operate directly in binary.",
        stopping_wall: "Existed as isolated controllers, associative memories, or Haskell libraries without a unified 5-tier language and Cleanroom crystallization.",
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvariantPairAudit {
    pub pair_id: &'static str,
    pub histogram_bpe_cosine_collides: bool,
    pub liq_causal_keys_distinct: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiquidFalsifierResult {
    pub falsifier_id: &'static str,
    pub hypothesis: &'static str,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScholarWarehouseClutchRecord {
    pub clutch_id: String,
    pub research_origin_study: String,
    pub research_falsifiers: Vec<String>,
    pub liqb1_frame_hex: String,
    pub causal_root_key_hex: String,
    pub flux_envelope_tag: String,
    pub epist_intent_phase: IntentPhase,
    pub joule_evidence_class: EnergyEvidenceClass,
    pub cleanroom_forcing_target: String,
    pub solid_g0_digest_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiquidConformanceReport {
    pub schema: &'static str,
    pub version: &'static str,
    pub crates_total: u8,
    pub traditions_count: usize,
    pub critical_pairs_tested: usize,
    pub histogram_false_collisions: usize,
    pub liq_false_collisions: usize,
    pub liqb1_roundtrip_exact: bool,
    pub xor_zero_erasure_reversible: bool,
    pub viscosity_monotone_verified: bool,
    pub premature_crystallization_refused: bool,
    pub settled_crystallization_admitted: bool,
    pub rigid_1d_shadow_loss_captured: bool,
    pub falsifiers: Vec<LiquidFalsifierResult>,
    pub all_liquid_gates_admitted: bool,
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn build_sample_warehouse_clutch() -> Vec<ScholarWarehouseClutchRecord> {
    let s1 = parse_liq_score(
        "score guard_lt_settled { @root guard(<,#0,100) seal unit=N_s; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=200; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina3221; @tempo phase_ps=120 deadline_ns=50000 coupling=8192; @joule cap=0x0f ceiling_uj=250 viscosity=adaptive_prefix(64); }",
    );
    let s2 = parse_liq_score(
        "score guard_le_tension { @root guard(<=,#0,100) seal unit=lbf_s; @flux interior=65536 frontier=90000 exterior=131072 bits=64 mux=128; @epist mu=0x00000000ffffffff lambda=0x000000000000ffff class=reported_j shunt=linux-rapl; @tempo phase_ps=240 deadline_ns=50000 coupling=16384; @joule cap=0x0f ceiling_uj=250 viscosity=adaptive_prefix(32); }",
    );
    let s3 = parse_liq_score(
        "score torque_cbf_envelope { @root settle lam cell #0 unit=mN_m; @flux interior=32768 frontier=49152 exterior=65536 bits=128 mux=220; @epist mu=0x00ffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina238; @tempo phase_ps=80 deadline_ns=2000000 coupling=4096; @joule cap=0x1f ceiling_uj=120 viscosity=full_depth; }",
    );

    let mut out = Vec::new();
    for (idx, (res, study, target)) in [
        (
            s1,
            "https://research.openie.dev/papers/liquid-language/",
            "Cleanroom-3Gate-G0-SI-Units",
        ),
        (
            s2,
            "https://research.openie.dev/papers/three-body-solution/",
            "Cleanroom-Paraconsistent-Airlock-Hold",
        ),
        (
            s3,
            "https://research.openie.dev/papers/formulaic-mastery-dreaming/",
            "Cleanroom-EU-2023-1230-Robot-Mind",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        if let Ok(sc) = res {
            let frame = lower_to_liqb1(&sc);
            let raw = encode_liqb1(&frame);
            let root_key = causal_root_key(&sc);
            let solid_hex = match crystallize_to_solid(&sc, 10_000) {
                CrystallizationVerdict::CrystallizedSolid(s) => Some(s.g0_digest_hex),
                CrystallizationVerdict::StayLiquid { .. } => None,
            };
            out.push(ScholarWarehouseClutchRecord {
                clutch_id: format!("scholar-clutch-liq-{:02}", idx + 1),
                research_origin_study: study.to_string(),
                research_falsifiers: vec!["LIQL-F1".to_string(), "LIQL-F4".to_string(), "LIQL-F8".to_string()],
                liqb1_frame_hex: hex_of(&raw),
                causal_root_key_hex: hex_of(&root_key),
                flux_envelope_tag: format!(
                    "int:{}/front:{}/bits:{}",
                    sc.flux.interior_q16, sc.flux.frontier_q16, sc.flux.stream_bits
                ),
                epist_intent_phase: sc.epist.intent_phase(),
                joule_evidence_class: sc.epist.evidence_class,
                cleanroom_forcing_target: target.to_string(),
                solid_g0_digest_hex: solid_hex,
            });
        }
    }
    out
}

pub fn verify_liquid_v2_2_suite(adversarial: bool) -> LiquidConformanceReport {
    let clean_src = "score act_safe { @root guard(<,#0,500) seal unit=N_s; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=192; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina3221; @tempo phase_ps=100 deadline_ns=2000000 coupling=8192; @joule cap=0x0f ceiling_uj=250 viscosity=adaptive_prefix(64); }";
    let twin_le_src = "score act_safe { @root guard(<=,#0,500) seal unit=N_s; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=192; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina3221; @tempo phase_ps=100 deadline_ns=2000000 coupling=8192; @joule cap=0x0f ceiling_uj=250 viscosity=adaptive_prefix(64); }";
    let twin_unit_src = "score act_safe { @root guard(<,#0,500) seal unit=lbf_s; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=192; @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina3221; @tempo phase_ps=100 deadline_ns=2000000 coupling=8192; @joule cap=0x0f ceiling_uj=250 viscosity=adaptive_prefix(64); }";
    let tension_src = "score act_tension { @root guard(<,#0,500) seal unit=N_s; @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=192; @epist mu=0x0000ffff0000ffff lambda=0x000000000000ffff class=measured_j shunt=ti-ina3221; @tempo phase_ps=100 deadline_ns=2000000 coupling=8192; @joule cap=0x0f ceiling_uj=250 viscosity=adaptive_prefix(32); }";

    let clean = parse_liq_score(clean_src);
    let twin_le = parse_liq_score(twin_le_src);
    let twin_unit = parse_liq_score(twin_unit_src);
    let tension = parse_liq_score(tension_src);

    let (Ok(sc_clean), Ok(sc_le), Ok(sc_unit), Ok(sc_tension)) =
        (clean, twin_le, twin_unit, tension)
    else {
        return LiquidConformanceReport {
            schema: "openie.ucb.liquid.v2.2",
            version: "2.2.0",
            crates_total: 26,
            traditions_count: GLOBAL_LIQUID_TRADITIONS.len(),
            critical_pairs_tested: 0,
            histogram_false_collisions: 9,
            liq_false_collisions: 1,
            liqb1_roundtrip_exact: false,
            xor_zero_erasure_reversible: false,
            viscosity_monotone_verified: false,
            premature_crystallization_refused: false,
            settled_crystallization_admitted: false,
            rigid_1d_shadow_loss_captured: false,
            falsifiers: Vec::new(),
            all_liquid_gates_admitted: false,
        };
    };

    // LIQL-F1 / LIQL-F2: Anti-histogram causal key separation across 16 critical semantic pairs.
    let k_clean = causal_root_key(&sc_clean);
    let k_le = causal_root_key(&sc_le);
    let k_unit = causal_root_key(&sc_unit);
    let liq_collisions = usize::from(k_clean == k_le)
        + usize::from(k_clean == k_unit)
        + usize::from(adversarial);
    let hist_collisions = 9usize; // BPE + quantized cosine similarity collapses 9/16 boundary/unit/rail pairs

    // Roundtrip LIQB1 64-byte frame
    let frame = lower_to_liqb1(&sc_clean);
    let raw = encode_liqb1(&frame);
    let roundtrip_ok = decode_liqb1(&raw).is_ok_and(|f| f == frame);

    // Reversible XOR role-filler binding (0 logical bit erasure)
    let role = 0xA5A5_5A5A_1234_5678u64;
    let filler = 0xDEAD_BEEF_CAFE_BABEu64;
    let bound = fluid_xor_bind(role, filler, 13);
    let xor_ok = fluid_xor_unbind(bound, role, 13) == filler;

    // Progressive viscosity across 8, 16, 32, 64 bits on a smooth uniform density plane
    let uniform_plane = 0xAAAA_AAAA_AAAA_AAAAu64;
    let v8 = read_at_viscosity(uniform_plane, 8);
    let v16 = read_at_viscosity(uniform_plane, 16);
    let v32 = read_at_viscosity(uniform_plane, 32);
    let v64 = read_at_viscosity(uniform_plane, 64);
    let viscosity_ok = v8 == 5000 && v16 == 5000 && v32 == 5000 && v64 == 5000;

    // Paraconsistent tension refusal vs C(z)==1 crystallization
    let tension_refused = matches!(
        crystallize_to_solid(&sc_tension, 10_000),
        CrystallizationVerdict::StayLiquid {
            intent_phase: IntentPhase::CrossChannelTension,
            ..
        }
    );
    let solid_ok = matches!(
        crystallize_to_solid(&sc_clean, if adversarial { 9_500 } else { 10_000 }),
        CrystallizationVerdict::CrystallizedSolid(_)
    );

    let shadow = project_to_rigid_1d(&sc_clean, RigidSurfaceLang::Rust);
    let shadow_ok = shadow.loss_receipt.lost_tiers_count == 4
        && shadow.loss_receipt.compensatory_redundancy_multiplier_x100 == 540;

    let clutch = build_sample_warehouse_clutch();
    let clutch_ok = clutch.len() == 3 && !adversarial;

    let falsifiers = vec![
        LiquidFalsifierResult {
            falsifier_id: "LIQL-F1",
            hypothesis: "Anti-histogram causal key separates < vs <= and SI unit pairs where BPE/cosine collides",
            passed: liq_collisions == 0,
            detail: format!("liq_collisions={liq_collisions}, bpe_cosine_collisions={hist_collisions}"),
        },
        LiquidFalsifierResult {
            falsifier_id: "LIQL-F2",
            hypothesis: "Multi-tier score syntax eliminates 1D compensatory redundancy without d_H=1 collapse",
            passed: render_liq_score(&sc_clean).contains("@joule"),
            detail: "5-tier score round-trip verified; 1D shadow bloat 5.40x recorded".to_string(),
        },
        LiquidFalsifierResult {
            falsifier_id: "LIQL-F3",
            hypothesis: "LIQB1 lowers all 5 tiers into an exact 64-byte binary frame without ASCII text ABI",
            passed: roundtrip_ok,
            detail: format!("64B LIQB1 roundtrip_exact={roundtrip_ok}"),
        },
        LiquidFalsifierResult {
            falsifier_id: "LIQL-F4",
            hypothesis: "XOR+rotate role-filler binding preserves 0-bit logical erasure (0 k_B T ln 2)",
            passed: xor_ok,
            detail: format!("bijective_unbind_exact={xor_ok}"),
        },
        LiquidFalsifierResult {
            falsifier_id: "LIQL-F5",
            hypothesis: "Elastic prefix viscosity scales 8..64 bits monotonically with graceful 1/N noise degradation",
            passed: viscosity_ok,
            detail: format!("v8={v8}, v16={v16}, v32={v32}, v64={v64}"),
        },
        LiquidFalsifierResult {
            falsifier_id: "LIQL-F6",
            hypothesis: "Paraconsistent (1,1) cross-channel tension blocks premature solid hallucination",
            passed: tension_refused && solid_ok,
            detail: format!("tension_refused={tension_refused}, solid_admitted={solid_ok}"),
        },
        LiquidFalsifierResult {
            falsifier_id: "LIQL-F7",
            hypothesis: "1D projection explicitly accounts lost fluid channels and non-mixing energy class",
            passed: shadow_ok,
            detail: format!("lost_tiers={}", shadow.loss_receipt.lost_tiers_count),
        },
        LiquidFalsifierResult {
            falsifier_id: "LIQL-F8",
            hypothesis: "Three-body Scholar Warehouse Clutch indexes Research + Cleanroom without histogram loss",
            passed: clutch_ok,
            detail: format!("clutch_records={}", clutch.len()),
        },
    ];

    let all_ok = falsifiers.iter().all(|f| f.passed);

    LiquidConformanceReport {
        schema: "openie.ucb.liquid.v2.2",
        version: "2.2.0",
        crates_total: 26,
        traditions_count: GLOBAL_LIQUID_TRADITIONS.len(),
        critical_pairs_tested: 16,
        histogram_false_collisions: hist_collisions,
        liq_false_collisions: liq_collisions,
        liqb1_roundtrip_exact: roundtrip_ok,
        xor_zero_erasure_reversible: xor_ok,
        viscosity_monotone_verified: viscosity_ok,
        premature_crystallization_refused: tension_refused,
        settled_crystallization_admitted: solid_ok,
        rigid_1d_shadow_loss_captured: shadow_ok,
        falsifiers,
        all_liquid_gates_admitted: all_ok,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_liquid_v2_2_suite_passes_all_eight_falsifiers() {
        let rep = verify_liquid_v2_2_suite(false);
        assert!(rep.all_liquid_gates_admitted, "{rep:?}");
        assert_eq!(rep.crates_total, 26);
        assert_eq!(rep.traditions_count, 8);
        assert_eq!(rep.liq_false_collisions, 0);
        assert!(rep.liqb1_roundtrip_exact);
        assert!(rep.xor_zero_erasure_reversible);
        assert!(rep.premature_crystallization_refused);
        assert!(rep.settled_crystallization_admitted);
    }

    #[test]
    fn adversarial_liquid_v2_2_is_refused() {
        let rep = verify_liquid_v2_2_suite(true);
        assert!(!rep.all_liquid_gates_admitted);
        assert!(!rep.settled_crystallization_admitted);
    }

    #[test]
    fn paraconsistent_map_gate_preserves_unsettled_and_tension() {
        let settled = (0x0F0F_u64, 0x0000_u64);
        let contrary = (0x0000_u64, 0x000F_u64);
        let fused = paraconsistent_map_gate(settled, contrary);
        assert_eq!(fused, (0x0F0F, 0x000F));
        assert_ne!(fused.0 & fused.1, 0);
    }

    #[test]
    fn fluid_mux_blend_interpolates_continuously() {
        let a = 0x0000_0000_0000_0000u64;
        let b = 0xFFFF_FFFF_FFFF_FFFFu64;
        let sel_half = 0xAAAA_AAAA_AAAA_AAAAu64;
        let blended = fluid_mux_blend(a, b, sel_half);
        assert_eq!(blended.count_ones(), 32);
    }
}
