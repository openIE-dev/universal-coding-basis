//! First-Class `@sense` Typed Biophysical Sensory Channels (`7` Carrier Classes) and
//! Falsifiable Referent-Triangle (`Signal x Scene x SharedContext`) Intent Reconstruction Engine.
//!
//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero floating-point arithmetic.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    CrystallizationVerdict, IntentPhase, LiqParseError, LiquidScore, ThermodynamicAuthorityTier,
    ViscosityPolicy, crystallize_to_solid, decode_liqb1, encode_liqb1, lower_to_liqb1,
    parse_liq_score, render_liq_score,
};

/// All `7` physical/biophysical sensory carrier classes unified under `@sense`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SensoryCarrierClass {
    /// 1. Pointing / touch 3D ray + grip force / tremor.
    MechanicalDeictic,
    /// 2. Binocular 3D gaze ray + pupil `LC-NE` arousal + `fNIRS` hemodynamic delta.
    OpticalGazeFovea,
    /// 3. `sEMG` motor-unit spike firing + continuous mechanical impedance/stiffness.
    BioelectricSomatic,
    /// 4. `EEG` / `ECoG` / `Stentrode` / `Utah` spike latent + `ERN` (`80-150 ms`) error-veto.
    ElectrophysiologicalNeural,
    /// 5. `OPM-MEG` / functional ultrasound (`fUS`) deep pre-movement hemodynamic/magnetic vector.
    MagnetoAcousticDeep,
    /// 6. Biochemical / interoceptive / autonomic state marker (hydration, glucose, HRV).
    BiochemicalInteroceptive,
    /// 7. Shared container / occlusion / affordance graph `S_t x G_t`.
    SharedSceneContext,
}

pub const ALL_7_SENSORY_CARRIERS: [SensoryCarrierClass; 7] = [
    SensoryCarrierClass::MechanicalDeictic,
    SensoryCarrierClass::OpticalGazeFovea,
    SensoryCarrierClass::BioelectricSomatic,
    SensoryCarrierClass::ElectrophysiologicalNeural,
    SensoryCarrierClass::MagnetoAcousticDeep,
    SensoryCarrierClass::BiochemicalInteroceptive,
    SensoryCarrierClass::SharedSceneContext,
];

impl SensoryCarrierClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MechanicalDeictic => "deictic_ray",
            Self::OpticalGazeFovea => "optical_gaze",
            Self::BioelectricSomatic => "semg_spike",
            Self::ElectrophysiologicalNeural => "neural_ern",
            Self::MagnetoAcousticDeep => "opm_meg_fus",
            Self::BiochemicalInteroceptive => "interoceptive",
            Self::SharedSceneContext => "scene_context",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "deictic_ray" | "mechanical_deictic" | "MechanicalDeictic" | "deictic" => {
                Some(Self::MechanicalDeictic)
            }
            "optical_gaze" | "gaze_fovea" | "OpticalGazeFovea" | "optical_gaze_fovea" => {
                Some(Self::OpticalGazeFovea)
            }
            "semg_spike" | "bioelectric_somatic" | "BioelectricSomatic" | "semg" => {
                Some(Self::BioelectricSomatic)
            }
            "neural_ern"
            | "electrophysiological_neural"
            | "ElectrophysiologicalNeural"
            | "bci_spike" => Some(Self::ElectrophysiologicalNeural),
            "opm_meg_fus" | "magneto_acoustic_deep" | "MagnetoAcousticDeep" | "fus_vector" => {
                Some(Self::MagnetoAcousticDeep)
            }
            "interoceptive" | "biochemical_interoceptive" | "BiochemicalInteroceptive" => {
                Some(Self::BiochemicalInteroceptive)
            }
            "scene_context" | "shared_scene_context" | "SharedSceneContext" => {
                Some(Self::SharedSceneContext)
            }
            _ => None,
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::MechanicalDeictic => 1,
            Self::OpticalGazeFovea => 2,
            Self::BioelectricSomatic => 3,
            Self::ElectrophysiologicalNeural => 4,
            Self::MagnetoAcousticDeep => 5,
            Self::BiochemicalInteroceptive => 6,
            Self::SharedSceneContext => 7,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::MechanicalDeictic),
            2 => Some(Self::OpticalGazeFovea),
            3 => Some(Self::BioelectricSomatic),
            4 => Some(Self::ElectrophysiologicalNeural),
            5 => Some(Self::MagnetoAcousticDeep),
            6 => Some(Self::BiochemicalInteroceptive),
            7 => Some(Self::SharedSceneContext),
            _ => None,
        }
    }
}

/// Physiological or task-situated shared context need (`G_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Need {
    Hydration,
    Nutrition,
    ThermalComfort,
    ToolAssembly,
    Medication,
    PrecisionGrip,
    EmergencyStop,
    StorageInspection,
}

impl Need {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hydration => "hydration",
            Self::Nutrition => "nutrition",
            Self::ThermalComfort => "thermal_comfort",
            Self::ToolAssembly => "tool_assembly",
            Self::Medication => "medication",
            Self::PrecisionGrip => "precision_grip",
            Self::EmergencyStop => "emergency_stop",
            Self::StorageInspection => "storage_inspection",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "hydration" | "Hydration" => Some(Self::Hydration),
            "nutrition" | "Nutrition" => Some(Self::Nutrition),
            "thermal_comfort" | "ThermalComfort" => Some(Self::ThermalComfort),
            "tool_assembly" | "ToolAssembly" => Some(Self::ToolAssembly),
            "medication" | "Medication" => Some(Self::Medication),
            "precision_grip" | "PrecisionGrip" => Some(Self::PrecisionGrip),
            "emergency_stop" | "EmergencyStop" => Some(Self::EmergencyStop),
            "storage_inspection" | "StorageInspection" => Some(Self::StorageInspection),
            _ => None,
        }
    }
}

/// First-class `@sense` tier in Liquid Language (`.liq`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensoryChannelTier {
    pub carrier: SensoryCarrierClass,
    /// Optional 3D pointing / gaze / pre-movement direction ray `(x_mm, y_mm, z_mm)`.
    pub ray_mm: Option<(i32, i32, i32)>,
    /// Optional symbolic object or anchor tag (e.g., `obj#cupboard`).
    pub target: Option<String>,
    /// Optional situated shared context need (e.g., `Need::Hydration`).
    pub context: Option<Need>,
    /// Biological error-related negativity (`ERN`) veto strobe.
    pub ern_veto: bool,
    /// Neural / sensory latency in milliseconds (canonical `ERN` window `80..=150 ms`).
    pub latency_ms: Option<u16>,
    /// Continuous grip or contact force in millinewtons (`mN`).
    pub force_mn: Option<u32>,
    /// Mechanical co-contraction / impedance stiffness (`0..=1000` permille).
    pub stiffness_permille: Option<u16>,
    /// Motor-unit firing rate (`Hz`) for `sEMG` somatic streams.
    pub motor_hz: Option<u16>,
    /// Pupil `LC-NE` arousal dilation (`0..=1000` permille).
    pub pupil_arousal_permille: Option<u16>,
    /// `fNIRS` oxygenated hemoglobin delta (`umol/L`).
    pub fnirs_hbo_umol: Option<i16>,
    /// `fUS` / `OPM-MEG` cerebral blood volume / deep pre-movement delta (`permille`).
    pub cbv_delta_permille: Option<i16>,
    /// Interoceptive hydration/metabolic deficit (`0..=1000` permille).
    pub hydration_deficit_permille: Option<u16>,
    /// Whether the target referent is occluded inside a closed container.
    pub occluded: bool,
}

impl SensoryChannelTier {
    pub fn new(carrier: SensoryCarrierClass) -> Self {
        Self {
            carrier,
            ray_mm: None,
            target: None,
            context: None,
            ern_veto: false,
            latency_ms: None,
            force_mn: None,
            stiffness_permille: None,
            motor_hz: None,
            pupil_arousal_permille: None,
            fnirs_hbo_umol: None,
            cbv_delta_permille: None,
            hydration_deficit_permille: None,
            occluded: false,
        }
    }

    /// Returns `true` when this sensory channel carries an active biological `ERN` error-veto
    /// (including the canonical `80..=150 ms` frontocentral `ERN` window).
    pub fn is_active_ern_veto(&self) -> bool {
        self.ern_veto
            && self
                .latency_ms
                .map_or(true, |ms| (50..=250).contains(&ms))
    }

    /// Returns `true` when latency falls strictly inside the canonical `80..=150 ms` human `ERN` band.
    pub fn in_canonical_ern_window_80_150ms(&self) -> bool {
        self.ern_veto
            && self.carrier == SensoryCarrierClass::ElectrophysiologicalNeural
            && self
                .latency_ms
                .is_some_and(|ms| (80..=150).contains(&ms))
    }
}

fn parse_i32_tuple3(raw: &str) -> Result<(i32, i32, i32), LiqParseError> {
    let inner = raw
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| LiqParseError {
            message: format!("expected `(x,y,z)` tuple, got `{raw}`"),
        })?;
    let parts: Vec<&str> = inner.split(',').collect();
    if parts.len() != 3 {
        return Err(LiqParseError {
            message: format!("expected 3 coordinates in `{raw}`"),
        });
    }
    let x = parts[0].trim().parse::<i32>().map_err(|_| LiqParseError {
        message: format!("invalid i32 x in `{raw}`"),
    })?;
    let y = parts[1].trim().parse::<i32>().map_err(|_| LiqParseError {
        message: format!("invalid i32 y in `{raw}`"),
    })?;
    let z = parts[2].trim().parse::<i32>().map_err(|_| LiqParseError {
        message: format!("invalid i32 z in `{raw}`"),
    })?;
    Ok((x, y, z))
}

fn parse_bool_flag(v: &str) -> Result<bool, LiqParseError> {
    match v.trim() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => Err(LiqParseError {
            message: format!("invalid boolean flag `{v}`"),
        }),
    }
}

pub fn parse_sense_clause(after_sense: &str) -> Result<SensoryChannelTier, LiqParseError> {
    let mut carrier: Option<SensoryCarrierClass> = None;
    let mut ray_mm = None;
    let mut target = None;
    let mut context = None;
    let mut ern_veto = false;
    let mut latency_ms = None;
    let mut force_mn = None;
    let mut stiffness_permille = None;
    let mut motor_hz = None;
    let mut pupil_arousal_permille = None;
    let mut fnirs_hbo_umol = None;
    let mut cbv_delta_permille = None;
    let mut hydration_deficit_permille = None;
    let mut occluded = false;

    for kv in after_sense.split_whitespace() {
        let Some((k, v)) = kv.split_once('=') else {
            return Err(LiqParseError {
                message: format!("malformed @sense token `{kv}` (expected key=value)"),
            });
        };
        match k {
            "carrier" => {
                carrier = Some(SensoryCarrierClass::parse(v).ok_or_else(|| LiqParseError {
                    message: format!("unknown @sense carrier `{v}`"),
                })?);
            }
            "ray" => {
                ray_mm = Some(parse_i32_tuple3(v)?);
            }
            "target" => {
                target = Some(v.trim().to_string());
            }
            "context" => {
                context = Some(Need::parse(v).ok_or_else(|| LiqParseError {
                    message: format!("unknown @sense context need `{v}`"),
                })?);
            }
            "veto" => {
                ern_veto = parse_bool_flag(v)?;
            }
            "latency_ms" => {
                latency_ms = Some(v.trim().parse::<u16>().map_err(|_| LiqParseError {
                    message: format!("invalid latency_ms `{v}`"),
                })?);
            }
            "force_mn" => {
                force_mn = Some(v.trim().parse::<u32>().map_err(|_| LiqParseError {
                    message: format!("invalid force_mn `{v}`"),
                })?);
            }
            "stiffness_permille" => {
                stiffness_permille = Some(v.trim().parse::<u16>().map_err(|_| LiqParseError {
                    message: format!("invalid stiffness_permille `{v}`"),
                })?);
            }
            "motor_hz" => {
                motor_hz = Some(v.trim().parse::<u16>().map_err(|_| LiqParseError {
                    message: format!("invalid motor_hz `{v}`"),
                })?);
            }
            "pupil_permille" => {
                pupil_arousal_permille =
                    Some(v.trim().parse::<u16>().map_err(|_| LiqParseError {
                        message: format!("invalid pupil_permille `{v}`"),
                    })?);
            }
            "fnirs_umol" => {
                fnirs_hbo_umol = Some(v.trim().parse::<i16>().map_err(|_| LiqParseError {
                    message: format!("invalid fnirs_umol `{v}`"),
                })?);
            }
            "cbv_permille" => {
                cbv_delta_permille = Some(v.trim().parse::<i16>().map_err(|_| LiqParseError {
                    message: format!("invalid cbv_permille `{v}`"),
                })?);
            }
            "hydration_deficit_permille" => {
                hydration_deficit_permille =
                    Some(v.trim().parse::<u16>().map_err(|_| LiqParseError {
                        message: format!("invalid hydration_deficit_permille `{v}`"),
                    })?);
            }
            "occluded" => {
                occluded = parse_bool_flag(v)?;
            }
            _ => {
                return Err(LiqParseError {
                    message: format!("unknown @sense field `{k}`"),
                });
            }
        }
    }

    let carrier = carrier.ok_or_else(|| LiqParseError {
        message: "@sense requires `carrier=<class>`".to_string(),
    })?;

    Ok(SensoryChannelTier {
        carrier,
        ray_mm,
        target,
        context,
        ern_veto,
        latency_ms,
        force_mn,
        stiffness_permille,
        motor_hz,
        pupil_arousal_permille,
        fnirs_hbo_umol,
        cbv_delta_permille,
        hydration_deficit_permille,
        occluded,
    })
}

pub fn render_sense_clause(s: &SensoryChannelTier) -> String {
    let mut parts = vec![format!("carrier={}", s.carrier.as_str())];
    if let Some((x, y, z)) = s.ray_mm {
        parts.push(format!("ray=({x},{y},{z})"));
    }
    if let Some(t) = &s.target {
        parts.push(format!("target={t}"));
    }
    if let Some(c) = s.context {
        parts.push(format!("context={}", c.as_str()));
    }
    if s.ern_veto {
        parts.push("veto=1".to_string());
    }
    if let Some(ms) = s.latency_ms {
        parts.push(format!("latency_ms={ms}"));
    }
    if let Some(f) = s.force_mn {
        parts.push(format!("force_mn={f}"));
    }
    if let Some(st) = s.stiffness_permille {
        parts.push(format!("stiffness_permille={st}"));
    }
    if let Some(hz) = s.motor_hz {
        parts.push(format!("motor_hz={hz}"));
    }
    if let Some(p) = s.pupil_arousal_permille {
        parts.push(format!("pupil_permille={p}"));
    }
    if let Some(fnirs) = s.fnirs_hbo_umol {
        parts.push(format!("fnirs_umol={fnirs}"));
    }
    if let Some(cbv) = s.cbv_delta_permille {
        parts.push(format!("cbv_permille={cbv}"));
    }
    if let Some(hyd) = s.hydration_deficit_permille {
        parts.push(format!("hydration_deficit_permille={hyd}"));
    }
    if s.occluded {
        parts.push("occluded=1".to_string());
    }
    format!("@sense {};", parts.join(" "))
}

// ── Referent Triangle: `(SensoryChannelTier, SceneGraph, SharedContext) -> (ReconstructedIntent, [u8; 32])` ──

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ContainerKind {
    Cupboard,
    Pantry,
    MedicineCabinet,
    ToolChest,
    Fridge,
    ThermalDrawer,
    SterileBox,
    SnackLocker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ReferentKind {
    Cup,
    Mug,
    PillBottle,
    TorqueWrench,
    WaterPitcher,
    Blanket,
    Pipette,
    ProteinBar,
    FragileVial,
    SolderingIron,
    GemmTile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneObject {
    pub object_id: String,
    pub lexical_label: String,
    pub room_id: String,
    pub aabb_min_mm: (i32, i32, i32),
    pub aabb_max_mm: (i32, i32, i32),
    pub container_kind: Option<ContainerKind>,
    pub referent_kind: Option<ReferentKind>,
    pub is_closed_container: bool,
    pub parent_container_id: Option<String>,
    pub satisfies_needs: Vec<Need>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneGraph {
    pub origin_mm: (i32, i32, i32),
    pub objects: Vec<SceneObject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedContext {
    pub active_need: Need,
    pub active_room_id: String,
    pub prior_motor_commit_pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconstructedAction {
    /// Indirect container deixis: open outer container (`Cupboard`) and retrieve occluded inner referent (`Cup`).
    OpenAndRetrieve {
        container: ContainerKind,
        referent: ReferentKind,
        container_id: String,
        referent_id: String,
    },
    /// Direct unoccluded spatial selection (disambiguates identical lexical twins in `0` words).
    AcquireDirect {
        referent: ReferentKind,
        object_id: String,
    },
    /// Inspect/manipulate container structure itself when `Need::StorageInspection`.
    InspectContainer {
        container: ContainerKind,
        container_id: String,
    },
    /// Continuous somatic `sEMG` proportional force + impedance control.
    ContinuousProportionalGrip {
        object_id: String,
        force_mn: u32,
        stiffness_permille: u16,
    },
    /// Biological `ERN` (`80-150 ms`) error-veto blocking premature crystallization (`C(z) == 0`).
    VetoedByBiologicalErn {
        latency_ms: u16,
        epist_rails: (u8, u8),
    },
    /// Unresolved / ambiguous under current scene and context.
    Unresolved {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconstructedIntent {
    pub carrier: SensoryCarrierClass,
    pub action: ReconstructedAction,
    pub epist_polarity_rails: (u8, u8),
    pub intent_phase: IntentPhase,
    pub crystallization_cz: u8,
    pub words_transmitted: u8,
    pub digest_hex: String,
}

/// Exact integer slab ray-AABB intersection in `i128` (`0` floating-point ops).
/// Returns scaled entry parameter `t_num_scaled >= 0` (`t * 1_000_000`) when ray `origin + t * dir` (`t >= 0`) hits `[bmin, bmax]`.
pub fn ray_intersects_aabb_exact(
    origin: (i32, i32, i32),
    dir: (i32, i32, i32),
    bmin: (i32, i32, i32),
    bmax: (i32, i32, i32),
) -> Option<i128> {
    if dir == (0, 0, 0) {
        return None;
    }
    let orig = [i128::from(origin.0), i128::from(origin.1), i128::from(origin.2)];
    let d = [i128::from(dir.0), i128::from(dir.1), i128::from(dir.2)];
    let mn = [i128::from(bmin.0), i128::from(bmin.1), i128::from(bmin.2)];
    let mx = [i128::from(bmax.0), i128::from(bmax.1), i128::from(bmax.2)];

    let scale: i128 = 1_000_000;
    let mut t_enter = 0i128;
    let mut t_exit = i128::MAX / 4;

    for axis in 0..3 {
        if d[axis] == 0 {
            if orig[axis] < mn[axis] || orig[axis] > mx[axis] {
                return None;
            }
        } else {
            let t1 = (mn[axis] - orig[axis]) * scale / d[axis];
            let t2 = (mx[axis] - orig[axis]) * scale / d[axis];
            let (lo, hi) = if t1 <= t2 { (t1, t2) } else { (t2, t1) };
            if lo > t_enter {
                t_enter = lo;
            }
            if hi < t_exit {
                t_exit = hi;
            }
            if t_enter > t_exit || t_exit < 0 {
                return None;
            }
        }
    }
    Some(t_enter.max(0))
}

/// Deterministic Referent-Triangle Intent-Reconstruction Contract:
/// `(SensoryChannelTier, SceneGraph, SharedContext) -> (ReconstructedIntent, [u8; 32])`.
///
/// Notice `@joule` does NOT appear in the input domain or hash transcript: platforms without
/// energy counters produce the exact same 32-byte digest bit-for-bit.
pub fn reconstruct_sensory_intent(
    sense: &SensoryChannelTier,
    scene: &SceneGraph,
    context: &SharedContext,
) -> (ReconstructedIntent, [u8; 32]) {
    let effective_need = if let Some(explicit) = sense.context {
        explicit
    } else if sense.carrier == SensoryCarrierClass::BiochemicalInteroceptive
        && sense.hydration_deficit_permille.unwrap_or(0) >= 500
    {
        Need::Hydration
    } else {
        context.active_need
    };

    // 1. Biological ERN (80-150 ms) pre-commit error-veto takes immediate precedence:
    if sense.is_active_ern_veto() {
        let rails = if context.prior_motor_commit_pending {
            (1u8, 1u8) // CONFLICT
        } else {
            (0u8, 1u8) // REFUTED
        };
        let phase = if rails == (1, 1) {
            IntentPhase::CrossChannelTension
        } else {
            IntentPhase::Refuted
        };
        let latency_ms = sense.latency_ms.unwrap_or(110);
        let action = ReconstructedAction::VetoedByBiologicalErn {
            latency_ms,
            epist_rails: rails,
        };
        return finalize_intent(sense.carrier, action, rails, phase, 0, effective_need, &context.active_room_id);
    }

    // 2. Continuous BioelectricSomatic (`sEMG`) proportional grip control:
    if sense.carrier == SensoryCarrierClass::BioelectricSomatic {
        if let Some(force_mn) = sense.force_mn {
            let stiffness = sense.stiffness_permille.unwrap_or(500);
            let target_id = sense
                .target
                .clone()
                .unwrap_or_else(|| "obj#active_grasp".to_string());
            let action = ReconstructedAction::ContinuousProportionalGrip {
                object_id: target_id,
                force_mn,
                stiffness_permille: stiffness,
            };
            return finalize_intent(
                sense.carrier,
                action,
                (1, 0),
                IntentPhase::Affirmed,
                1,
                effective_need,
                &context.active_room_id,
            );
        }
    }

    // 3. Resolve primary visible scene object via 3D ray intersection (or explicit target tag when ray omitted):
    let hit_obj: Option<&SceneObject> = if let Some(ray_dir) = sense.ray_mm {
        scene
            .objects
            .iter()
            .filter(|o| o.room_id == context.active_room_id && o.parent_container_id.is_none())
            .filter_map(|o| {
                ray_intersects_aabb_exact(scene.origin_mm, ray_dir, o.aabb_min_mm, o.aabb_max_mm)
                    .map(|t| (t, o))
            })
            .min_by_key(|(t, _)| *t)
            .map(|(_, o)| o)
    } else if let Some(tag) = &sense.target {
        scene
            .objects
            .iter()
            .find(|o| o.room_id == context.active_room_id && &o.object_id == tag)
            .or_else(|| {
                scene.objects.iter().find(|o| {
                    o.room_id == context.active_room_id
                        && tag.strip_prefix("obj#") == Some(o.lexical_label.as_str())
                })
            })
    } else {
        // Interoceptive / scene-context fallback: unique container or referent in active room matching need
        scene
            .objects
            .iter()
            .find(|o| {
                o.room_id == context.active_room_id
                    && o.parent_container_id.is_none()
                    && (o.satisfies_needs.contains(&effective_need) || o.is_closed_container)
            })
    };

    let Some(primary) = hit_obj else {
        return finalize_intent(
            sense.carrier,
            ReconstructedAction::Unresolved {
                reason: "no visible scene object intersected ray or matched room anchor".to_string(),
            },
            (0, 0),
            IntentPhase::FluidUnsettled,
            0,
            effective_need,
            &context.active_room_id,
        );
    };

    // 3a. Direct referent satisfaction (including 0-word spatial disambiguation of identical twins):
    if primary.satisfies_needs.contains(&effective_need)
        && let Some(ref_kind) = primary.referent_kind
    {
        return finalize_intent(
            sense.carrier,
            ReconstructedAction::AcquireDirect {
                referent: ref_kind,
                object_id: primary.object_id.clone(),
            },
            (1, 0),
            IntentPhase::Affirmed,
            1,
            effective_need,
            &context.active_room_id,
        );
    }

    // 3b. Container deixis (`Cupboard -> Cup Inside` under `Need::Hydration`, vs `InspectContainer` under `StorageInspection`):
    if let Some(cont_kind) = primary.container_kind {
        if effective_need == Need::StorageInspection {
            return finalize_intent(
                sense.carrier,
                ReconstructedAction::InspectContainer {
                    container: cont_kind,
                    container_id: primary.object_id.clone(),
                },
                (1, 0),
                IntentPhase::Affirmed,
                1,
                effective_need,
                &context.active_room_id,
            );
        }
        if primary.is_closed_container {
            if let Some(inner) = scene.objects.iter().find(|child| {
                child.parent_container_id.as_deref() == Some(primary.object_id.as_str())
                    && child.satisfies_needs.contains(&effective_need)
            }) && let Some(ref_kind) = inner.referent_kind
            {
                return finalize_intent(
                    sense.carrier,
                    ReconstructedAction::OpenAndRetrieve {
                        container: cont_kind,
                        referent: ref_kind,
                        container_id: primary.object_id.clone(),
                        referent_id: inner.object_id.clone(),
                    },
                    (1, 0),
                    IntentPhase::Affirmed,
                    1,
                    effective_need,
                    &context.active_room_id,
                );
            }
        }
    }

    finalize_intent(
        sense.carrier,
        ReconstructedAction::Unresolved {
            reason: format!(
                "hit `{}` did not satisfy need `{}` directly or via contained affordance",
                primary.object_id,
                effective_need.as_str()
            ),
        },
        (0, 0),
        IntentPhase::FluidUnsettled,
        0,
        effective_need,
        &context.active_room_id,
    )
}

fn finalize_intent(
    carrier: SensoryCarrierClass,
    action: ReconstructedAction,
    rails: (u8, u8),
    phase: IntentPhase,
    cz: u8,
    need: Need,
    room_id: &str,
) -> (ReconstructedIntent, [u8; 32]) {
    let mut h = Sha256::new();
    h.update(b"openie.ucb.liquid.referent_triangle.v2|");
    h.update([carrier.code(), rails.0, rails.1, cz]);
    h.update(need.as_str().as_bytes());
    h.update(b"|");
    h.update(room_id.as_bytes());
    h.update(b"|");
    match &action {
        ReconstructedAction::OpenAndRetrieve {
            container_id,
            referent_id,
            ..
        } => {
            h.update(b"open_retrieve:");
            h.update(container_id.as_bytes());
            h.update(b"->");
            h.update(referent_id.as_bytes());
        }
        ReconstructedAction::AcquireDirect { object_id, .. } => {
            h.update(b"acquire_direct:");
            h.update(object_id.as_bytes());
        }
        ReconstructedAction::InspectContainer { container_id, .. } => {
            h.update(b"inspect_container:");
            h.update(container_id.as_bytes());
        }
        ReconstructedAction::ContinuousProportionalGrip {
            object_id,
            force_mn,
            stiffness_permille,
        } => {
            h.update(b"proportional_grip:");
            h.update(object_id.as_bytes());
            h.update(&force_mn.to_le_bytes());
            h.update(&stiffness_permille.to_le_bytes());
        }
        ReconstructedAction::VetoedByBiologicalErn {
            latency_ms,
            epist_rails,
        } => {
            h.update(b"ern_veto:");
            h.update(&latency_ms.to_le_bytes());
            h.update(&[epist_rails.0, epist_rails.1]);
        }
        ReconstructedAction::Unresolved { reason } => {
            h.update(b"unresolved:");
            h.update(reason.as_bytes());
        }
    }
    let raw = h.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&raw);
    let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    (
        ReconstructedIntent {
            carrier,
            action,
            epist_polarity_rails: rails,
            intent_phase: phase,
            crystallization_cz: cz,
            words_transmitted: 0,
            digest_hex,
        },
        digest,
    )
}

/// Reconstructs sensory intent directly from a parsed `LiquidScore` (`@sense` + `@root` + `@epist`),
/// proving `@joule = None` vs `Some(...)` yields bit-exact identical intent digests.
pub fn reconstruct_score_sensory_intent(
    score: &LiquidScore,
    scene: &SceneGraph,
    context: &SharedContext,
) -> Result<(ReconstructedIntent, [u8; 32]), LiqParseError> {
    let sense = score.sense.as_ref().ok_or_else(|| LiqParseError {
        message: "LiquidScore has no `@sense` tier".to_string(),
    })?;
    Ok(reconstruct_sensory_intent(sense, scene, context))
}

/// Evaluates what a flat 1D single-word text utterance (`"cup"` or `"cupboard"`) can recover
/// without 3D deictic ray or shared container-need triangle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OneDTextBaselineOutcome {
    UniqueDirect(String),
    AmbiguousCollision { matching_ids: Vec<String> },
    LosesInnerReferent { outer_container_id: String },
    NoZeroWordVetoChannel,
}

pub fn evaluate_1d_word_baseline(word: &str, scene: &SceneGraph) -> OneDTextBaselineOutcome {
    if word.is_empty() {
        return OneDTextBaselineOutcome::NoZeroWordVetoChannel;
    }
    let matches: Vec<&SceneObject> = scene
        .objects
        .iter()
        .filter(|o| o.lexical_label == word)
        .collect();
    if matches.len() > 1 {
        return OneDTextBaselineOutcome::AmbiguousCollision {
            matching_ids: matches.iter().map(|o| o.object_id.clone()).collect(),
        };
    }
    if let Some(single) = matches.first() {
        if single.is_closed_container {
            return OneDTextBaselineOutcome::LosesInnerReferent {
                outer_container_id: single.object_id.clone(),
            };
        }
        if single.parent_container_id.is_some() {
            // Naming only "cup" when occluded inside one of several rooms/containers loses container location
            return OneDTextBaselineOutcome::AmbiguousCollision {
                matching_ids: vec![single.object_id.clone(), "unknown_container_path".to_string()],
            };
        }
        return OneDTextBaselineOutcome::UniqueDirect(single.object_id.clone());
    }
    OneDTextBaselineOutcome::AmbiguousCollision {
        matching_ids: Vec::new(),
    }
}

// ── 32-Trial Point-and-Context Suite & 4 `.liq` Examples Verification ──

pub const EXAMPLE_01_CUPBOARD_CUP_LIQ: &str =
    include_str!("../../../examples/01_cupboard_cup_deictic.liq");
pub const EXAMPLE_02_BCI_ERN_VETO_LIQ: &str =
    include_str!("../../../examples/02_bci_ern_error_veto.liq");
pub const EXAMPLE_03_SEMG_GRIP_LIQ: &str =
    include_str!("../../../examples/03_semg_continuous_grip.liq");
pub const EXAMPLE_04_RAID_GEMM_LIQ: &str =
    include_str!("../../../examples/04_raid_verify_first_gemm.liq");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiqExampleAuditRow {
    pub example_file: &'static str,
    pub score_name: String,
    pub has_sense_tier: bool,
    pub sense_carrier: Option<SensoryCarrierClass>,
    pub has_joule_tier: bool,
    pub liqb1_64b_roundtrip_bijective: bool,
    pub render_parse_roundtrip_exact: bool,
    pub crystallization_admitted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointAndContextSuiteReport {
    pub schema: &'static str,
    pub total_trials: usize,
    pub referent_triangle_exact_passes: usize,
    pub baseline_1d_word_exact_passes: usize,
    pub container_deixis_trials: usize,
    pub container_deixis_passed: usize,
    pub twin_spatial_trials: usize,
    pub twin_spatial_zero_word_passed: usize,
    pub biological_ern_veto_trials: usize,
    pub biological_ern_veto_blocked_solid: usize,
    pub multimodal_and_meter_optional_trials: usize,
    pub meter_optional_bit_exact_replays: usize,
    pub distinct_carriers_exercised: usize,
    pub examples_verified: Vec<LiqExampleAuditRow>,
    pub all_sensory_gates_admitted: bool,
}

pub fn verify_four_liq_examples() -> Vec<LiqExampleAuditRow> {
    let items = [
        ("examples/01_cupboard_cup_deictic.liq", EXAMPLE_01_CUPBOARD_CUP_LIQ),
        ("examples/02_bci_ern_error_veto.liq", EXAMPLE_02_BCI_ERN_VETO_LIQ),
        ("examples/03_semg_continuous_grip.liq", EXAMPLE_03_SEMG_GRIP_LIQ),
        ("examples/04_raid_verify_first_gemm.liq", EXAMPLE_04_RAID_GEMM_LIQ),
    ];
    let mut rows = Vec::with_capacity(4);
    for (path, src) in items {
        if let Ok(sc) = parse_liq_score(src) {
            let rendered = render_liq_score(&sc);
            let render_rt = parse_liq_score(&rendered).is_ok_and(|sc2| sc2 == sc);
            let frame = lower_to_liqb1(&sc);
            let wire = encode_liqb1(&frame);
            let liqb_rt = decode_liqb1(&wire).is_ok_and(|dec| {
                dec == frame
                    && dec.joule_present() == sc.joule.is_some()
                    && dec.recover_joule_tier() == sc.joule
            });
            let cryst = matches!(
                crystallize_to_solid(&sc, 10_000),
                CrystallizationVerdict::CrystallizedSolid(_)
            );
            rows.push(LiqExampleAuditRow {
                example_file: path,
                score_name: sc.name,
                has_sense_tier: sc.sense.is_some(),
                sense_carrier: sc.sense.map(|s| s.carrier),
                has_joule_tier: sc.joule.is_some(),
                liqb1_64b_roundtrip_bijective: liqb_rt,
                render_parse_roundtrip_exact: render_rt,
                crystallization_admitted: cryst,
            });
        }
    }
    rows
}

/// Executes all `32` structured, falsifiable Point-and-Context trials:
/// - `8` Container Deixis trials (incl. `Cupboard -> Cup` under `Need::Hydration`),
/// - `8` Twin-Referent Spatial Disambiguation trials in `0` words,
/// - `8` Biological `ERN` (`80-150 ms`, incl. `110 ms`) error-veto trials blocking `C(z) == 0`,
/// - `8` Multi-Carrier (`OpticalGazeFovea`, `BioelectricSomatic`, `MagnetoAcousticDeep`,
///   `BiochemicalInteroceptive`, `SharedSceneContext`) + `@joule = None` bit-exact replay trials.
pub fn evaluate_point_and_context_suite() -> PointAndContextSuiteReport {
    let mut total_trials = 0usize;
    let mut triangle_passes = 0usize;
    let mut word_1d_passes = 0usize;
    let mut carriers_seen = alloc::collections::BTreeSet::new();

    // Family A (8 trials): Container Deixis across multi-container scenes
    let container_specs: [(
        &str,
        ContainerKind,
        &str,
        ReferentKind,
        Need,
        (i32, i32, i32),
    ); 8] = [
        (
            "cupboard",
            ContainerKind::Cupboard,
            "cup",
            ReferentKind::Cup,
            Need::Hydration,
            (0, 120, 850),
        ),
        (
            "pantry",
            ContainerKind::Pantry,
            "mug",
            ReferentKind::Mug,
            Need::Hydration,
            (-300, 150, 900),
        ),
        (
            "medicine_cabinet",
            ContainerKind::MedicineCabinet,
            "pill_bottle",
            ReferentKind::PillBottle,
            Need::Medication,
            (220, 300, 700),
        ),
        (
            "tool_chest",
            ContainerKind::ToolChest,
            "torque_wrench",
            ReferentKind::TorqueWrench,
            Need::ToolAssembly,
            (410, -80, 780),
        ),
        (
            "fridge",
            ContainerKind::Fridge,
            "water_pitcher",
            ReferentKind::WaterPitcher,
            Need::Hydration,
            (-450, 40, 920),
        ),
        (
            "thermal_drawer",
            ContainerKind::ThermalDrawer,
            "blanket",
            ReferentKind::Blanket,
            Need::ThermalComfort,
            (140, -220, 640),
        ),
        (
            "sterile_box",
            ContainerKind::SterileBox,
            "pipette",
            ReferentKind::Pipette,
            Need::PrecisionGrip,
            (-180, 90, 560),
        ),
        (
            "snack_locker",
            ContainerKind::SnackLocker,
            "protein_bar",
            ReferentKind::ProteinBar,
            Need::Nutrition,
            (310, 110, 820),
        ),
    ];

    let mut container_passed = 0usize;
    for (idx, (c_lbl, c_kind, r_lbl, r_kind, need, ray)) in container_specs.into_iter().enumerate()
    {
        total_trials += 1;
        let scene = SceneGraph {
            origin_mm: (0, 0, 0),
            objects: vec![
                SceneObject {
                    object_id: format!("obj#{c_lbl}_primary"),
                    lexical_label: c_lbl.to_string(),
                    room_id: "lab_kitchen".to_string(),
                    aabb_min_mm: (ray.0 - 80, ray.1 - 80, ray.2 - 80),
                    aabb_max_mm: (ray.0 + 80, ray.1 + 80, ray.2 + 80),
                    container_kind: Some(c_kind),
                    referent_kind: None,
                    is_closed_container: true,
                    parent_container_id: None,
                    satisfies_needs: Vec::new(),
                },
                SceneObject {
                    object_id: format!("obj#{r_lbl}_inside"),
                    lexical_label: r_lbl.to_string(),
                    room_id: "lab_kitchen".to_string(),
                    aabb_min_mm: (ray.0 - 20, ray.1 - 20, ray.2 - 20),
                    aabb_max_mm: (ray.0 + 20, ray.1 + 20, ray.2 + 20),
                    container_kind: None,
                    referent_kind: Some(r_kind),
                    is_closed_container: false,
                    parent_container_id: Some(format!("obj#{c_lbl}_primary")),
                    satisfies_needs: vec![need],
                },
                // Second room/container holding an identical lexical item so 1D word `"cup"` is ambiguous!
                SceneObject {
                    object_id: format!("obj#{c_lbl}_annex"),
                    lexical_label: c_lbl.to_string(),
                    room_id: "annex_room".to_string(),
                    aabb_min_mm: (900, 0, 900),
                    aabb_max_mm: (980, 80, 980),
                    container_kind: Some(c_kind),
                    referent_kind: None,
                    is_closed_container: true,
                    parent_container_id: None,
                    satisfies_needs: Vec::new(),
                },
                SceneObject {
                    object_id: format!("obj#{r_lbl}_annex_copy_{idx}"),
                    lexical_label: r_lbl.to_string(),
                    room_id: "annex_room".to_string(),
                    aabb_min_mm: (910, 10, 910),
                    aabb_max_mm: (930, 30, 930),
                    container_kind: None,
                    referent_kind: Some(r_kind),
                    is_closed_container: false,
                    parent_container_id: Some(format!("obj#{c_lbl}_annex")),
                    satisfies_needs: vec![need],
                },
            ],
        };
        let mut sense = SensoryChannelTier::new(SensoryCarrierClass::MechanicalDeictic);
        sense.ray_mm = Some(ray);
        sense.occluded = true;
        carriers_seen.insert(sense.carrier);
        let ctx = SharedContext {
            active_need: need,
            active_room_id: "lab_kitchen".to_string(),
            prior_motor_commit_pending: false,
        };
        let (intent, _) = reconstruct_sensory_intent(&sense, &scene, &ctx);
        let ok_tri = intent.action
            == ReconstructedAction::OpenAndRetrieve {
                container: c_kind,
                referent: r_kind,
                container_id: format!("obj#{c_lbl}_primary"),
                referent_id: format!("obj#{r_lbl}_inside"),
            }
            && intent.crystallization_cz == 1;
        // Check both 1D baselines ("cup" and "cupboard"): neither recovers OpenAndRetrieve!
        let b_inner = evaluate_1d_word_baseline(r_lbl, &scene);
        let b_outer = evaluate_1d_word_baseline(c_lbl, &scene);
        let baseline_1d_succeeded = matches!(b_inner, OneDTextBaselineOutcome::UniqueDirect(_))
            && matches!(b_outer, OneDTextBaselineOutcome::UniqueDirect(_));
        if baseline_1d_succeeded {
            word_1d_passes += 1;
        }
        if ok_tri {
            container_passed += 1;
            triangle_passes += 1;
        }
    }

    // Family B (8 trials): Twin-Referent Spatial Disambiguation in 0 words
    let mut twin_passed = 0usize;
    for idx in 0..8usize {
        total_trials += 1;
        let pick_right = idx % 2 == 1;
        let carrier = if idx < 4 {
            SensoryCarrierClass::MechanicalDeictic
        } else {
            SensoryCarrierClass::OpticalGazeFovea
        };
        carriers_seen.insert(carrier);
        let left_pos = (-260 - (idx as i32) * 15, 80, 650);
        let right_pos = (260 + (idx as i32) * 15, 80, 650);
        let scene = SceneGraph {
            origin_mm: (0, 0, 0),
            objects: vec![
                SceneObject {
                    object_id: format!("obj#cup_twin_left_{idx}"),
                    lexical_label: "cup".to_string(),
                    room_id: "desk_zone".to_string(),
                    aabb_min_mm: (left_pos.0 - 40, left_pos.1 - 40, left_pos.2 - 40),
                    aabb_max_mm: (left_pos.0 + 40, left_pos.1 + 40, left_pos.2 + 40),
                    container_kind: None,
                    referent_kind: Some(ReferentKind::Cup),
                    is_closed_container: false,
                    parent_container_id: None,
                    satisfies_needs: vec![Need::Hydration],
                },
                SceneObject {
                    object_id: format!("obj#cup_twin_right_{idx}"),
                    lexical_label: "cup".to_string(),
                    room_id: "desk_zone".to_string(),
                    aabb_min_mm: (right_pos.0 - 40, right_pos.1 - 40, right_pos.2 - 40),
                    aabb_max_mm: (right_pos.0 + 40, right_pos.1 + 40, right_pos.2 + 40),
                    container_kind: None,
                    referent_kind: Some(ReferentKind::Cup),
                    is_closed_container: false,
                    parent_container_id: None,
                    satisfies_needs: vec![Need::Hydration],
                },
            ],
        };
        let mut sense = SensoryChannelTier::new(carrier);
        sense.ray_mm = Some(if pick_right { right_pos } else { left_pos });
        sense.pupil_arousal_permille = Some(610);
        let ctx = SharedContext {
            active_need: Need::Hydration,
            active_room_id: "desk_zone".to_string(),
            prior_motor_commit_pending: false,
        };
        let (intent, _) = reconstruct_sensory_intent(&sense, &scene, &ctx);
        let expected_id = if pick_right {
            format!("obj#cup_twin_right_{idx}")
        } else {
            format!("obj#cup_twin_left_{idx}")
        };
        let ok_twin = intent.action
            == ReconstructedAction::AcquireDirect {
                referent: ReferentKind::Cup,
                object_id: expected_id,
            }
            && intent.words_transmitted == 0
            && intent.crystallization_cz == 1;
        let b_cup = evaluate_1d_word_baseline("cup", &scene);
        if matches!(b_cup, OneDTextBaselineOutcome::UniqueDirect(_)) {
            word_1d_passes += 1;
        }
        if ok_twin {
            twin_passed += 1;
            triangle_passes += 1;
        }
    }

    // Family C (8 trials): Biological ERN Error-Veto (80..=150 ms, incl. 110 ms) blocking C(z) == 0
    let ern_latencies: [u16; 8] = [80, 92, 104, 110, 118, 128, 139, 150];
    let mut ern_blocked = 0usize;
    let empty_scene = SceneGraph {
        origin_mm: (0, 0, 0),
        objects: Vec::new(),
    };
    for (idx, ms) in ern_latencies.into_iter().enumerate() {
        total_trials += 1;
        let mut sense = SensoryChannelTier::new(SensoryCarrierClass::ElectrophysiologicalNeural);
        sense.ern_veto = true;
        sense.latency_ms = Some(ms);
        carriers_seen.insert(sense.carrier);

        let pending = idx % 2 == 0;
        let ctx = SharedContext {
            active_need: Need::EmergencyStop,
            active_room_id: "bench_zone".to_string(),
            prior_motor_commit_pending: pending,
        };
        let (intent, _) = reconstruct_sensory_intent(&sense, &empty_scene, &ctx);

        // Also parse and check LiquidScore crystallization block!
        let mut score = parse_liq_score(EXAMPLE_02_BCI_ERN_VETO_LIQ).expect("example 02 parses");
        if let Some(s) = score.sense.as_mut() {
            s.latency_ms = Some(ms);
        }
        if !pending {
            score.epist.mu_plane = 0;
        }
        let verdict = crystallize_to_solid(&score, 10_000);
        let expected_rails = if pending { (1, 1) } else { (0, 1) };
        let ok_ern = sense.in_canonical_ern_window_80_150ms()
            && intent.epist_polarity_rails == expected_rails
            && intent.crystallization_cz == 0
            && matches!(verdict, CrystallizationVerdict::StayLiquid { .. });
        if ok_ern {
            ern_blocked += 1;
            triangle_passes += 1;
        }
    }

    // Family D (8 trials): Remaining Biophysical Carriers + Bit-Exact Meter-Optional (@joule = None vs Some) Replay
    let mut meter_opt_replays = 0usize;
    let d_carriers = [
        SensoryCarrierClass::BioelectricSomatic,
        SensoryCarrierClass::MagnetoAcousticDeep,
        SensoryCarrierClass::BiochemicalInteroceptive,
        SensoryCarrierClass::SharedSceneContext,
        SensoryCarrierClass::MechanicalDeictic,
        SensoryCarrierClass::OpticalGazeFovea,
        SensoryCarrierClass::BioelectricSomatic,
        SensoryCarrierClass::MagnetoAcousticDeep,
    ];
    for (idx, carrier) in d_carriers.into_iter().enumerate() {
        total_trials += 1;
        carriers_seen.insert(carrier);
        let scene = SceneGraph {
            origin_mm: (0, 0, 0),
            objects: vec![
                SceneObject {
                    object_id: "obj#cupboard".to_string(),
                    lexical_label: "cupboard".to_string(),
                    room_id: "suite_room".to_string(),
                    aabb_min_mm: (-60, 60, 790),
                    aabb_max_mm: (60, 180, 910),
                    container_kind: Some(ContainerKind::Cupboard),
                    referent_kind: None,
                    is_closed_container: true,
                    parent_container_id: None,
                    satisfies_needs: Vec::new(),
                },
                SceneObject {
                    object_id: "obj#cup_inner".to_string(),
                    lexical_label: "cup".to_string(),
                    room_id: "suite_room".to_string(),
                    aabb_min_mm: (-20, 100, 830),
                    aabb_max_mm: (20, 140, 870),
                    container_kind: None,
                    referent_kind: Some(ReferentKind::Cup),
                    is_closed_container: false,
                    parent_container_id: Some("obj#cupboard".to_string()),
                    satisfies_needs: vec![Need::Hydration],
                },
            ],
        };
        let mut sense = SensoryChannelTier::new(carrier);
        match carrier {
            SensoryCarrierClass::BioelectricSomatic => {
                sense.force_mn = Some(350 + (idx as u32) * 20);
                sense.stiffness_permille = Some(620);
                sense.target = Some("obj#fragile_vial".to_string());
            }
            SensoryCarrierClass::MagnetoAcousticDeep => {
                sense.ray_mm = Some((0, 120, 850));
                sense.cbv_delta_permille = Some(240);
                sense.context = Some(Need::Hydration);
            }
            SensoryCarrierClass::BiochemicalInteroceptive => {
                sense.hydration_deficit_permille = Some(720);
                sense.target = Some("obj#cupboard".to_string());
            }
            SensoryCarrierClass::SharedSceneContext => {
                sense.target = Some("obj#cupboard".to_string());
                sense.context = Some(Need::Hydration);
                sense.occluded = true;
            }
            _ => {
                sense.ray_mm = Some((0, 120, 850));
                sense.context = Some(Need::Hydration);
            }
        }
        let ctx = SharedContext {
            active_need: Need::Hydration,
            active_room_id: "suite_room".to_string(),
            prior_motor_commit_pending: false,
        };

        let mut sc_no_joule =
            parse_liq_score(EXAMPLE_01_CUPBOARD_CUP_LIQ).expect("example 01 parses");
        sc_no_joule.sense = Some(sense);
        sc_no_joule.joule = None;

        let mut sc_with_joule = sc_no_joule.clone();
        sc_with_joule.joule = Some(ThermodynamicAuthorityTier {
            capability_mask: 0x1F,
            cinder_ceiling_uj: 400 + (idx as u64) * 25,
            viscosity: ViscosityPolicy::AdaptivePrefix(32),
        });

        let (intent_none, dig_none) =
            reconstruct_score_sensory_intent(&sc_no_joule, &scene, &ctx).expect("reconstruct none");
        let (intent_some, dig_some) =
            reconstruct_score_sensory_intent(&sc_with_joule, &scene, &ctx)
                .expect("reconstruct some");

        let f_none = lower_to_liqb1(&sc_no_joule);
        let f_some = lower_to_liqb1(&sc_with_joule);
        let bijective_wire = !f_none.joule_present()
            && f_none.recover_joule_tier().is_none()
            && f_some.joule_present()
            && f_some.recover_joule_tier() == sc_with_joule.joule;

        if dig_none == dig_some
            && intent_none == intent_some
            && intent_none.crystallization_cz == 1
            && bijective_wire
        {
            meter_opt_replays += 1;
            triangle_passes += 1;
        }
    }

    let examples_verified = verify_four_liq_examples();
    let examples_ok = examples_verified.len() == 4
        && !examples_verified[0].has_joule_tier // 01 omits @joule!
        && examples_verified[3].has_joule_tier  // 04 includes @joule!
        && !examples_verified[1].crystallization_admitted // 02 ERN veto halts solid commit!
        && examples_verified[0].crystallization_admitted
        && examples_verified[2].crystallization_admitted
        && examples_verified[3].crystallization_admitted
        && examples_verified
            .iter()
            .all(|e| e.has_sense_tier && e.liqb1_64b_roundtrip_bijective && e.render_parse_roundtrip_exact);

    let all_ok = total_trials == 32
        && triangle_passes == 32
        && container_passed == 8
        && twin_passed == 8
        && ern_blocked == 8
        && meter_opt_replays == 8
        && word_1d_passes == 0
        && carriers_seen.len() == 7
        && examples_ok;

    PointAndContextSuiteReport {
        schema: "openie.ucb.liquid.sensory-channels.v2.3",
        total_trials,
        referent_triangle_exact_passes: triangle_passes,
        baseline_1d_word_exact_passes: word_1d_passes,
        container_deixis_trials: 8,
        container_deixis_passed: container_passed,
        twin_spatial_trials: 8,
        twin_spatial_zero_word_passed: twin_passed,
        biological_ern_veto_trials: 8,
        biological_ern_veto_blocked_solid: ern_blocked,
        multimodal_and_meter_optional_trials: 8,
        meter_optional_bit_exact_replays: meter_opt_replays,
        distinct_carriers_exercised: carriers_seen.len(),
        examples_verified,
        all_sensory_gates_admitted: all_ok,
    }
}
