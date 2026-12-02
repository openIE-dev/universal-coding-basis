//! 24 Canonical Software Molecules — Spanning Systems, Databases, Networking,
//! Cryptography, Distributed Consensus, Compilers, Control Loops & Web Services.
//!
//! Demonstrates two foundational properties of the Minimum Basis Nucleus (`N64`):
//! 1. **Spanning Completeness:** Complex real-world engineering artifacts decompose cleanly into
//!    `NucleusFootprint(u64)` bitmasks over `N64` without ad-hoc templates.
//! 2. **Minimal Independence (Zero Redundant Atoms):** Across these 24 canonical molecules, the
//!    union of their `u64` footprints equals `0xFFFF_FFFF_FFFF_FFFF` (`64 / 64` basis elements exercised).

use serde::{Deserialize, Serialize};

use crate::bond::{CANONICAL_24_BOND_DAGS_V2, canonicalize_bond_term, check_bond_against_declared, parse_bond_dag};
use crate::nucleus::{NUCLEUS_SPECS, NucleusFootprint};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalMolecule {
    pub id: String,
    pub domain: String,
    pub title: String,
    pub summary: String,
    pub basis_symbols: Vec<String>,
    pub footprint_u64: u64,
    pub footprint_hex: String,
    pub basis_rank: u32,
    pub composition_dag: String,
    pub auto_derived_obligations: Vec<String>,
    pub molecule_cid_blake3: String,
    #[serde(default)]
    pub typed_bond_dag_v2: String,
    #[serde(default)]
    pub molecule_cid_v2_blake3: String,
    #[serde(default)]
    pub well_bonded: bool,
}

struct RawMoleculeSpec {
    id: &'static str,
    domain: &'static str,
    title: &'static str,
    summary: &'static str,
    symbols: &'static [&'static str],
    dag: &'static str,
}

const RAW_MOLECULES: &[RawMoleculeSpec; 24] = &[
    RawMoleculeSpec {
        id: "mol-01-content-addressed-lru-cache",
        domain: "Storage & Systems",
        title: "Content-Addressed Bounded Cache (`G0` Lookup Store)",
        summary: "Domain-framed BLAKE3 key + canonical map + bounded ring eviction + pure value snapshot.",
        symbols: &["V6", "S0", "S4", "S6", "R7", "G6"],
        dag: "V6(DeBruijn) -> R7(FramedDigest) -> S4(CanonicalMap) + S6(BoundedEvict) -> S0(Snapshot) [G6]",
    },
    RawMoleculeSpec {
        id: "mol-02-resilient-idempotent-http-client",
        domain: "Networking & RPC",
        title: "Bounded Deadline & Idempotent Retry HTTP Client",
        summary: "Explicit network capability, finite deadline budget, RFC 9457 retry classification, and capped backoff.",
        symbols: &["V2", "C4", "T3", "T6", "E0", "M1"],
        dag: "E0(Cap[Net]) -> T6(Deadline) -> V2(Result) -> M1(Retryable5xxOnly) -> T3(IdempotentBackoff) [C4]",
    },
    RawMoleculeSpec {
        id: "mol-03-double-entry-ledger-transfer",
        domain: "Finance & Accounting",
        title: "Double-Entry Atomic Conservation Ledger",
        summary: "Checked integer arithmetic, guard-before-mutate, all-or-nothing transfer, and zero-sum conservation.",
        symbols: &["V1", "V3", "C4", "S7", "G4", "M6"],
        dag: "V1(AcctPair) + V3(CheckedCents) -> C4(PreGuard) -> S7(AtomicCommit) -> G4(ZeroSum) -> M6(Receipt)",
    },
    RawMoleculeSpec {
        id: "mol-04-ed25519-tofu-authenticator",
        domain: "Cryptography & Identity",
        title: "Zero-Bloat Ed25519 TOFU Handle Lock & Verifier",
        summary: "Refined handle syntax, OS entropy keygen, constant-time/strict verification, secret redaction, and CAS lock.",
        symbols: &["V5", "T5", "E2", "E3", "E5", "E6"],
        dag: "V5(RefinedHandle) + E6(Cap[Entropy]) -> E2(StrictVerify) -> T5(CasBind) -> E3(OwnerAuthz) + E5(Zeroize)",
    },
    RawMoleculeSpec {
        id: "mol-05-bitemporal-merkle-event-log",
        domain: "Databases & Provenance",
        title: "Bitemporal Hash-Chained Event Log (`Form` History `D`)",
        summary: "Monotone logical/bitemporal clock, append-only Merkle log, lossless CBOR/BE codec, and deterministic fold.",
        symbols: &["V7", "C2", "S5", "R7", "T4", "G6"],
        dag: "T4(LamportClock) + V7(BijectiveCodec) -> S5(AppendLog) + R7(MerkleFrame) -> C2(Fold) [G6(Replay)]",
    },
    RawMoleculeSpec {
        id: "mol-06-parameterized-sql-cursor-query",
        domain: "Databases & Web APIs",
        title: "Taint-Safe Keyset-Paginated Relational Query",
        summary: "Parameterized taint gate, relational filter/project, indexed equi-join, and clamped keyset cursor.",
        symbols: &["R0", "R1", "R2", "E1", "M5", "V2"],
        dag: "E1(ParamQuery) -> R1(IndexedJoin) -> R0(PureFilter) + R2(SafeGroupAgg) -> M5(ClampedCursor) -> V2",
    },
    RawMoleculeSpec {
        id: "mol-07-collaborative-actuator-pd-loop",
        domain: "Robotics & Physical AI",
        title: "500 Hz Safety-Clamped Actuator Controller (`ISO/TS 15066`)",
        summary: "Dimensional SI unit homogeneity, finite-float tolerance, PD effort clamp, and closed-loop fixed-point settle.",
        symbols: &["V4", "C5", "G3", "G5", "G6", "M0"],
        dag: "G3(SIUnits) + V4(FiniteFloat) -> M0(PlantContract) -> G5(ForceClamp) -> C5(BoundedSettle) [G6]",
    },
    RawMoleculeSpec {
        id: "mol-08-opaque-origin-capsule-sandbox",
        domain: "Browser & Runtime Security",
        title: "Opaque-Origin Zero-Network Capsule Sandbox (`Kit #9`)",
        summary: "Byte/depth/fuel admission quota, opaque-origin CSP isolation, capability denial, and linear cleanup.",
        symbols: &["C6", "S2", "E0", "E4", "E7", "V0"],
        dag: "E4(FuelQuota) -> E7(OpaqueSandbox) + E0(DenyAmbient) -> S2(LinearHandle) + C6(DeferDrop) + V0(Total)",
    },
    RawMoleculeSpec {
        id: "mol-09-topological-incremental-build-graph",
        domain: "Compilers & Build Systems",
        title: "Cycle-Safe Content-Addressed Incremental Build Scheduler",
        summary: "Kahn topological DAG sort, reachability closure, Bernstein commuting parallel tasks, and De Bruijn cache.",
        symbols: &["V6", "R4", "R5", "R7", "T0", "S4"],
        dag: "R4(KahnAcyclic) -> R5(DirtyClosure) -> V6+R7(DeBruijnKey) -> T0(CommutingPar) -> S4(ArtifactMap)",
    },
    RawMoleculeSpec {
        id: "mol-10-fenced-quorum-state-machine",
        domain: "Distributed Consensus",
        title: "Epoch-Fenced Majority Quorum Replicated State Machine",
        summary: "Strict `2*votes > N` majority quorum, monotone fencing epoch, append log, and functional core separation.",
        symbols: &["C1", "S5", "T4", "T7", "M4", "G6"],
        dag: "T7(MajorityQuorum+Epoch) + T4(LogicalTerm) -> C1(TotalRoleBranch) -> M4(PureStateStep) -> S5+G6",
    },
    RawMoleculeSpec {
        id: "mol-11-deadlock-free-async-worker-pool",
        domain: "Concurrency & Async Runtimes",
        title: "Lock-Ordered Bounded CSP Worker Pool",
        summary: "Bounded backpressure channel, strict lock rank with zero lock across `.await`, and scope-exit task reaper.",
        symbols: &["C3", "C6", "T1", "T2", "T6", "S1"],
        dag: "T1(BoundedChan) -> T2(RankOrderNoAwaitLock) + S1(DisjointMut) -> C3(FuelLoop) + T6(Cancel) + C6(Reap)",
    },
    RawMoleculeSpec {
        id: "mol-12-chunked-wire-frame-decoder",
        domain: "Protocols & Parsers",
        title: "Bounds-Checked Streaming Frame Codec with Schema Evolution",
        summary: "Checked slice bounds, quota ceiling, lossless frame bijection, and additive backward-compatible fields.",
        symbols: &["V3", "V7", "S3", "E4", "M2", "G2"],
        dag: "E4(MaxFrameBytes) + S3(SliceBounds) + V3(CheckedLen) -> V7(Bijection) + M2(AdditiveSchema) [G2]",
    },
    RawMoleculeSpec {
        id: "mol-13-goodhart-proof-mutation-crucible",
        domain: "Verification & CI Gates",
        title: "Context-Isolated 100% AST Semantic Mutant Gate (`Kit #8`)",
        summary: "Spec ⊥ Impl isolation, 100% mutant kill (`SPEC_VACUOUS_REFUSED`), metamorphic sweep, and LUT6 dispatch.",
        symbols: &["C7", "R6", "G0", "G1", "G2", "M6"],
        dag: "G0(SpecIsoImpl) + R6(AstMutate) + C7(Dispatch) -> G1(100PctMutantKill) + G2(Metamorphic) -> M6(Receipt)",
    },
    RawMoleculeSpec {
        id: "mol-14-epistemic-truth-lock-auditor",
        domain: "Scientific & Patent Integrity",
        title: "Non-Arbiter `truth.lock` Retraction & Contradiction Screener",
        summary: "Set-algebra DOI matching, non-arbiter contradiction preservation, Merkle receipt, and clean encapsulation.",
        symbols: &["R3", "R7", "M3", "M6", "G7", "V5"],
        dag: "V5(NormalizedDoi) -> R3(WatchlistIntersect) -> G7(NonArbiterVerdict) + M3(PrivateInv) -> R7+M6",
    },
    RawMoleculeSpec {
        id: "mol-15-polyglot-api-deprecation-bridge",
        domain: "Software Maintenance & Refactoring",
        title: "Zero-Downtime Cross-Module Signature Migration (`VC4`)",
        summary: "AST structural rewrite, v1->v2 deprecation adapter, cross-file pre/post contract check, and Kleisli chain.",
        symbols: &["C0", "R6", "M0", "M2", "M7", "G2"],
        dag: "R6(LstRewrite) -> M7(V1ToV2Adapter) -> M0(CallerCalleeContract) + M2(WireCompat) -> C0 [G2]",
    },
    RawMoleculeSpec {
        id: "mol-16-token-bucket-admission-limiter",
        domain: "Traffic Control & Edge Gateways",
        title: "Monotonic-Clock Saturating Token-Bucket Rate Limiter",
        summary: "Monotonic elapsed delta, checked saturating refill, invariant-hiding interval struct, and CAS update.",
        symbols: &["V3", "C1", "T4", "T5", "M3", "E4"],
        dag: "T4(MonotonicNow) + V3(SaturatingRefill) -> M3(EncapsulatedBucket) -> C1(AllowOr429) + T5(CAS) + E4",
    },
    RawMoleculeSpec {
        id: "mol-17-transactional-outbox-relay",
        domain: "Event-Driven Microservices",
        title: "Atomic DB-Plus-Outbox Relay with Idempotent Consumer",
        summary: "Shadow atomic commit of state + outbox log, bounded batch poll, and consumer idempotency deduplication.",
        symbols: &["C0", "S5", "S7", "T3", "M1", "M5"],
        dag: "S7(AtomicStatePlusOutbox) -> S5(OutboxLog) -> M5(BoundedBatch) -> C0(Deliver) + M1 + T3(Dedup)",
    },
    RawMoleculeSpec {
        id: "mol-18-zero-trust-object-gateway",
        domain: "Cloud & Multi-Tenant Security",
        title: "Complete-Mediation Multi-Tenant API Route Handler",
        summary: "Strict token authn, object-owner IDOR check, sanitized path/query, redacted errors, and non-mixed telemetry.",
        symbols: &["V5", "C4", "E1", "E2", "E3", "E5"],
        dag: "E2(CtAuthn) -> E3(TenantOwnerAuthz) -> V5+E1(SanitizedInput) -> C4(PreGuard) -> E5(RedactedErr)",
    },
    RawMoleculeSpec {
        id: "mol-19-deterministic-ecs-frame-stepper",
        domain: "Simulation & Game Engines",
        title: "Deterministic Fixed-Timestep Simulation World (`GE-H6`)",
        summary: "Explicit PRNG seed, disjoint-component parallel step, clamped physics step, and cross-platform FNV/BLAKE3 hash.",
        symbols: &["V1", "C2", "S1", "T0", "E6", "G5", "G6"],
        dag: "E6(ExplicitSeed) + V1(Components) -> T0+S1(DisjointSystems) -> C2+G5(ClampedStep) -> G6(StateDigest)",
    },
    RawMoleculeSpec {
        id: "mol-20-circuit-breaker-health-fsm",
        domain: "Resilience Engineering",
        title: "Total 3-State (`Closed`/`Open`/`HalfOpen`) Circuit Breaker",
        summary: "Exhaustive sum-state transition, sliding failure ring window, monotonic cooldown timer, and fast-fail guard.",
        symbols: &["V2", "C1", "C4", "S6", "T4", "M1"],
        dag: "V2(BreakerState) + S6(FailureRing) + T4(CooldownClock) -> C1(TotalTransition) + C4(FastFail) + M1",
    },
    RawMoleculeSpec {
        id: "mol-21-merkle-crdt-state-sync",
        domain: "Local-First & Edge Sync",
        title: "Commutative Set/Map Delta-State Anti-Entropy Sync",
        summary: "Commutative join-semilattice merge, Merkle trie diff, canonical map order, and idempotent delta replay.",
        symbols: &["S0", "S4", "R3", "R7", "T0", "T3"],
        dag: "R7(MerkleDiff) -> R3(LatticeJoin) + S4(CanonicalBTree) -> T0(OrderIndep) + T3(Idempotent) -> S0",
    },
    RawMoleculeSpec {
        id: "mol-22-safe-archive-extractor",
        domain: "Supply-Chain & File Tooling",
        title: "Zip-Slip & Decompression-Bomb Proof Archive Extractor",
        summary: "Relative-path traversal rejection, cumulative byte/entry quota, linear file lifecycle, and checksum verify.",
        symbols: &["C3", "C6", "S2", "E1", "E4", "R7"],
        dag: "C3(EntryBoundLoop) -> E1(NoDotDotSlash) + E4(DecompressQuota) -> S2+C6(ScopedFileWrite) -> R7(Digest)",
    },
    RawMoleculeSpec {
        id: "mol-23-columnar-lakehouse-range-scanner",
        domain: "Analytics & Scientific Data",
        title: "Zone-Map Pruned HTTP-206 Byte-Range Columnar Scanner (`SLKH`)",
        summary: "Closed min/max interval pruning, checked byte-slice offsets, pure filter/projection, and safe group stats.",
        symbols: &["S3", "R0", "R2", "M3", "V3", "V7"],
        dag: "M3(ZoneInterval) -> R0(PruneRowGroups) -> S3+V3(RangeSlice206) -> V7(DecodeCol) -> R2(GroupStats)",
    },
    RawMoleculeSpec {
        id: "mol-24-lut6-downward-compiled-router",
        domain: "Thermodynamic & Edge Compute",
        title: "Beneš-LUT6 Downward-Compiled `G0` Competence Router",
        summary: "6-bit LUT6 table dispatch, total void/exhaustiveness proof, functional core purity, and separate joule receipt.",
        symbols: &["V0", "C7", "M4", "M6", "G0", "G1"],
        dag: "G0+G1(CertifiedForm) -> C7(Lut6Dispatch) + V0(Exhaustive) + M4(PureCore) -> M6(NonMixedJouleReceipt)",
    },
];

#[must_use]
pub fn canonical_molecules() -> Vec<CanonicalMolecule> {
    RAW_MOLECULES
        .iter()
        .map(|m| {
            let mut fp = NucleusFootprint::empty();
            let mut obligations = Vec::new();
            for &sym in m.symbols {
                if let Some(spec) = NUCLEUS_SPECS.iter().find(|s| s.symbol == sym) {
                    fp = fp.union(NucleusFootprint::from_bit(spec.bit_index));
                    obligations.push(format!("{}: {}", spec.dual_defect_code, spec.dual_defect_name));
                }
            }
            let cid = blake3::hash(format!("ucb/molecule/v1|{}|0x{:016x}|{}", m.id, fp.0, m.dag).as_bytes())
                .to_hex()
                .to_string();
            let v2_dag = CANONICAL_24_BOND_DAGS_V2
                .iter()
                .find(|(id, _)| *id == m.id)
                .map(|(_, d)| *d)
                .unwrap_or(m.dag);
            let (canon_v2_str, cid_v2, wb) = match parse_bond_dag(v2_dag) {
                Ok(term) => {
                    let (_, rendered, c2) = canonicalize_bond_term(&term);
                    let ok = check_bond_against_declared(&term, fp.0).is_ok();
                    (rendered, c2, ok)
                }
                Err(_) => (v2_dag.to_string(), String::new(), false),
            };
            CanonicalMolecule {
                id: m.id.into(),
                domain: m.domain.into(),
                title: m.title.into(),
                summary: m.summary.into(),
                basis_symbols: m.symbols.iter().map(|s| (*s).into()).collect(),
                footprint_u64: fp.0,
                footprint_hex: fp.to_hex16(),
                basis_rank: fp.basis_rank(),
                composition_dag: m.dag.into(),
                auto_derived_obligations: obligations,
                molecule_cid_blake3: cid,
                typed_bond_dag_v2: canon_v2_str,
                molecule_cid_v2_blake3: cid_v2,
                well_bonded: wb,
            }
        })
        .collect()
}

/// Union of all 24 canonical molecules — verified in tests to equal `u64::MAX` (`64 / 64` basis atoms spanned).
#[must_use]
pub fn molecules_union_footprint() -> NucleusFootprint {
    canonical_molecules()
        .into_iter()
        .fold(NucleusFootprint::empty(), |acc, m| {
            acc.union(NucleusFootprint(m.footprint_u64))
        })
}
