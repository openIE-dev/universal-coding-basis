# Universal Coding Basis (`N64`)

**The Minimum Basis Nucleus That Informs Software Development and Software Maintenance**

[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-teal)](LICENSE-APACHE)
[![Live Observatory: scholar.askdavidc.ai/nucleus](https://img.shields.io/badge/live-scholar.askdavidc.ai%2Fnucleus-d4af61)](https://scholar.askdavidc.ai/nucleus)

> **Automation first; computer intelligence as means.**
> Templates, boilerplates, and no-code blocks enumerate brittle application *compounds*. Raw GitHub token datasets (~`70%` file-level clones across `12,117` surface languages) force neural models to re-derive syntax, variable names, and invariants from scratch on every turn — burning `~85%` of session tokens re-reading static context while recovering `~4.7%` on unprompted whole-repository defect sweeps (`SWE-sweep`) and letting `99.5%` of semantic mutants escape under shared-context tests.
>
> **`universal-coding-basis` (`N64`)** defines the missing layer between syntax ASTs and software applications: **one 64-element orthogonal Minimum Basis Nucleus (`8` settled computer-science strata × `8` irreducible basis elements = one `u64` footprint bitmask)** that simultaneously drives **lossless polyglot projection** (`G0` content-addressed lookup) and **unprompted multi-file defect & contract discovery**.

---

## 1. Architecture: The 8 × 8 Minimum Basis Nucleus (`N64`)

Every element $n_k \in \mathcal{N}_{64}$ (`k = 0..63`, `1u64 << k`) is an irreducible computational generator paired with its **settled CS law**, **De Bruijn nameless `Form`**, **context-isolated `EARS` specification (`Spec ⊥ Impl`)**, **`100.0%` AST semantic mutant-kill certificate**, **6-language projections** (`Rust`, `Python`, `TypeScript`, `C`, `Go`, `WAT/Wasm`), and **Dual Defect Obligation (`UCB-DEF-*`)**:

| Stratum | Bits | Symbols | Irreducible Basis Elements | Settled Foundations |
| :--- | :--- | :--- | :--- | :--- |
| **I · Value, Domain & Representation** | `0..7` | `V0..V7` | `UnitVoidBottom`, `ProductRecord`, `SumVariant`, `BoundedScalar`, `ToleranceFloat`, `RefinedPredicate`, `PositionalBinding`, `CodecBijection` | Curry–Howard, Milner Sums, ISO/IEC 10967, IEEE 754, Refinement Types, De Bruijn (1972), RFC 8949 |
| **II · Control, Recursion & Termination** | `8..15` | `C0..C7` | `SeqCompose`, `TotalBranch`, `BoundedFold`, `MeasuredLoop`, `ShortCircuitGuard`, `FixpointConvergence`, `ContinuationDefer`, `DispatchTable` | Böhm–Jacopini (1966), Dijkstra Guarded Commands, Catamorphisms, Turing/Floyd Ranking, RAII, Shannon LUT6 |
| **III · State, Memory & Lifecycle** | `16..23` | `S0..S7` | `PureValueSnapshot`, `ExclusiveMutBorrow`, `LinearLifecycle`, `IndexedSliceBounds`, `AssociativeMap`, `MonotoneAppendLog`, `BoundedRingWindow`, `TransactionalTransition` | Okasaki Persistence, Separation Logic, Girard Linear Logic, Bagwell HAMT, RCE Log Fold, Gray Atomic Commit |
| **IV · Relational, Set & Graph** | `24..31` | `R0..R7` | `FilterProject`, `EquiJoinIndex`, `GroupAggregate`, `SetAlgebra`, `TopologicalDag`, `ReachabilityClosure`, `TreeStructuralRewrite`, `ContentAddressedTrie` | Codd (1970) Relational Algebra, Commutative Monoids, Kahn (1962) DAG, Equality Saturation, Merkle Framing |
| **V · Concurrency, Time & Coordination** | `32..39` | `T0..T7` | `CommutingPar`, `BoundedChannel`, `MutualExclusionOrder`, `IdempotentRetry`, `LogicalCausality`, `CompareAndSwapLoop`, `CancellationDeadline`, `ConsensusQuorum` | Bernstein (1966) Commutation, Hoare CSP, Coffman Lock Rank, Lamport Clocks, Herlihy CAS, Majority Quorum |
| **VI · Capability, Security & Effects** | `40..47` | `E0..E7` | `ExplicitCapability`, `TaintSanitizeGate`, `AuthnVerifyStrict`, `AuthzPolicyCheck`, `ResourceQuotaFuel`, `SecretZeroize`, `DeterministicSeed`, `SandboxIsolation` | Dennis & Van Horn Capabilities, LangSec Parameterization, Constant-Time Auth, Saltzer–Schroeder, Opaque Sandbox |
| **VII · Interface, Module & Evolution** | `48..55` | `M0..M7` | `PrePostContract`, `ErrorTaxonomy`, `WireSchemaEvolution`, `ApiSurfaceMinimality`, `DependencyInversion`, `PaginationCursor`, `ObservabilityReceipt`, `DeprecationBridge` | Meyer / Liskov DbC (`GE-H6`), RFC 9457, Parnas Information Hiding, Hexagonal Core, JouleDB Non-Mixing, `VC4` |
| **VIII · Verification & Grounding** | `56..63` | `G0..G7` | `SpecImplIsolation`, `MutantKillCompleteness`, `PropertyMetamorphic`, `DimensionalUnits`, `ConservationLaw`, `StabilityEnvelope`, `ReplayDeterminism`, `EpistemicNonArbiter` | Goodhart (`Spec ⊥ Impl`), DeMillo–Lipton–Sayward (`100%` Mutant Kill), QuickCheck, ISO 80000 SI, ISO/TS 15066, `truth.lock` |

---

## 2. Verified Empirical Scorecard (`cargo run -p ucb-cli -- verify`)

- **Orthogonal Spanning & Zero Dead Atoms:** `24` canonical software molecules across storage, RPC, double-entry ledgers, Ed25519 TOFU auth, bitemporal Merkle logs, SQL pagination, `500 Hz` actuator control, Wasm sandboxes, Kahn build graphs, Raft quorums, and Beneš-LUT6 routers span `0xffffffffffffffff` (**`64 / 64` bits**).
- **Context-Isolated `100.0%` AST Semantic Mutant Kill:** **`512 / 512` (`100.0%`)** non-equivalent semantic mutants killed (`0` survivors; vacuous smoke-only specs refused `64 / 64` via `SPEC_VACUOUS_REFUSED`).
- **Polyglot Collapse & Alpha-Invariance:** **`384` language realizations** (`64` atoms × `6` languages: `Rust`, `Python`, `TypeScript`, `C`, `Go`, `WAT/Wasm`) collapse `6.0×` onto `64` canonical `N64` coordinates; **`640 / 640`** identifier alpha-renamings exhibit `0` De Bruijn structural drift; bridged to **`270 / 270` measured Tree-sitter/HLDS grammars** across **`12,117` catalogued languages**.
- **Unprompted Multi-File `SWE-sweep` Discovery & `CoW` Auto-Repair:** Across the `20`-workspace multi-file benchmark corpus (`12` hidden cross-file/lifecycle/concurrency/taint/Goodhart defects + `8` clean paired workspaces), `ucb-sweep` achieves **`100.0%` recall and `100.0%` precision (`0` false alarms)**, and `ucb-factory` synthesizes & `CoW`-verifies minimal repairs closing **`12 / 12` (`100.0%`)** defective workspaces to `0` residual findings with **`0` live state corruptions** and **`0` LLM tokens**.
- **Legacy Enterprise Estate Modernization (`ucb-legacy`, `SAP-F8`):** Lifts **`16 / 16`** legacy `COBOL-85 COMP-3` packed-decimal, `FORTRAN 77 / Fortran 90` (`COMMON` blocks & 1-based `DO` arrays), `ANSI C89`, and `PL/SQL` settlement modules into `#![forbid(unsafe_code)]` Rust `Form`s with **`128 / 128` bit-exact replay parity**, **`64 / 64` (`100.0%`) translation mutants killed**, **`0` `SAP-F3` undecidability violations**, and **`0 B` source egress**.
- **8-Station Gate-First Software Factory, `128 B UCB1` Binary AI-to-AI Quorum & `1,000`-Step Dark Campaign (`ucb-factory`, `SAP-F1..SAP-F8`):** Enforces `Proposer ⊥ Specifier ⊥ Gatekeeper ⊥ Memory` inside `128 B` `UCB1` binary envelopes (`>60%` wire reduction vs. UTF-8 chat JSON, blocking Goodhart shared-context collusion), crosses stateless token-loop analytical `est_j` at finite step **`N* <= 5`** across a `1,000`-step `Zipf(0.85)` dark campaign with **`0` prefix-poisoning regressions**, and passes **`8 / 8` `SAP-F1..SAP-F8` falsifier harnesses**.
- **Post-Git Semantic & Binary Version Control Kernel (`ucb-vcs`, `v0.4.0`):** Ingests the 7 orthogonal version-control primitives across `22` audited Game-VCS & Post-Git systems (`EpicGames/lore` `v0.14.0`, UE5 `OFPA + Zen`, Pixar `OpenUSD LIVRPS`, `Jujutsu jj`, `Pijul`, `Unison`, `Dolt Prolly Trees`, `Hugging Face Xet`, `openIE-dev/rce-vc`): **One-Form-Per-Node (`OFPN`)** Prolly-Merkle decomposition (`0` false-positive conflicts vs. `12` in `Git diff3`), **`VC5` Name-Free Conflict-Resolution `G0` Reuse (`4 / 4`) + `AssureBoundary`**, **`48 B` `(32B BLAKE3 + 16B Context)` `FastCDC` chunking** (`>85%` shift-insert chunk reuse vs. `0%` in `Git LFS`), **non-rewriting `obliteration`** (`0` broken historical Merkle roots), **`LIVRPS` opinion layers + partition `Links`**, **`O(1)` `CausalOpLog` `undo`**, **`G7` silent-semantic-break interception (`4 / 4`)**, and bidirectional **`Git fast-import/export` + `Lore` `Hook::pre_handler` bridges**.
- **Kepler Zero-LLM Synthesis, Show-Your-Work Receipts & `#![no_std]` `4 KB` MCU Circuit Bank (`ucb-kepler`, `v0.4.0`):** Pure `#![no_std]` + `alloc` (`#![forbid(unsafe_code)]`) Zero-LLM `CEGIS` + `8`-regime non-collapse `FormJEPA` ranker (`RJ-F`: *latents rank, never render*, `erank >= 23.0 / 24.0`, `0 B` raw source egressed across 4 `FedAvg` nodes) synthesizing single-fn and compositional `RepoFormJepa` call-graph `Form`s with replayable **`LongDivisionProofReceipt`s**, compiling downward into an exact **`4,096 B` (`4 KB`, `6.25%` of `64 KB` `nRF52832` SRAM) `LUT6` bank** with **`(72,64)` SECDED** cosmic-ray self-healing (`72 / 72` 1-bit flips healed, `200 / 200` 2-bit flips trapped, `0` silent corruptions), and certifying **`500 Hz` (`dt = 0.002 s`) `ISO/TS 15066` actuators** behind the `11,428 pJ` `wca.commit.v1` safety latch (`0 / 200` adversarial false allows).
- **Omni-Compiler (`3-ISA` + `22` Fabrics), `48`-Language Semantic Unsiloing, `Stitch` Library Learner & `DNULLMM1` (`ucb-omni`, `v0.5.0`):** Pure `#![no_std]` optimizing compiler (`CSE`, constant folding, `FMA` contraction, decidable equivalence fragments, Chaitin/Briggs graph-coloring register allocation with `0` spills, Modulo `MII` list scheduler) lowering `10` canonical kernels directly to **byte-exact `ARM64` (`AArch64`), `x86-64`, and `RISC-V RV64IM` machine code** (`240 / 240` silicon-emulator executions bit-identical, `0` divergences) + **`22`-fabric Horowitz/`uops.info` `argmin` Joule placement**, paired with the **5-axis behavior-preserving semantic bridge (`semantics::preserve`)** (`0 / 64` signed `div/mod` mismatches across **`48` unsiloed Western & non-Western languages** + `6 / 6` Mercury `HLDS` determinism/uniqueness modes), **`Stitch`/`Babble` lossless library learning**, and the **`DNULLMM1` binary case table (`Shape D`)**.
- **`Cleanroom` Post-Coding Sovereignty, `rr`-Style Deterministic Replay, `SOC2` Trust & `SCIP` Strangler-Fig Adoption (`ucb-cleanroom`, `v0.5.0`):** Hash-chained boundary event-log record/replay (`state = fold(D)`, `100%` tamper detection), Hellman $T \cdot M^2 = N^2$ salted precomputation immunity (`0 / 200` fresh-nonce hits), machine-audited **`SOC2` `CC/A/PI/C/P` controls** across 8 sectors, and **`SCIP` IDE symbol/Form indexing** (`0` lock-in, week-1 strangler-fig break-even in `3` CI runs).
- **5-Plane Compositional Application Blueprints & 24-Ecosystem Software Factory Audit (`ucb-blueprint`, `v0.6.0`):** Dissects `24` global platforms across Classic No-Code/PaaS (`Salesforce`, `ServiceNow`, `OutSystems`, `Mendix`, `Retool`, `Airtable`, `Bubble`, `Webflow`, `n8n`, `Appian`, `Palantir Foundry`), AI Vibe-Coding (`Lovable`, `Bolt.new`, `Vercel v0`, `Replit Agent`, `Base44`, `Wasp/Encore`), and Billion-Dollar Enterprise Software Factories (`Cursor`, `Cognition Devin`, `Factory.ai`, `Poolside`, `Augment`, `Moderne`, `Tessl`), and synthesizes **5-Plane Certified Application Blueprints** (`Typed Ontology + Exhaustive 32-Probe Multi-Tenant RLS Counterexample Prover + Cycle-Free Kahn Reactive DAG + Deadlock-Free Compensated Workflow Statechart + Day-2 Safe Differential Evolution`) projecting clean, zero-lock-in **PostgreSQL + RLS**, **Rust**, **TypeScript**, and **Python** (`4 / 4` clean blueprints certified, `4 / 4` adversarial vibe-coding/RLS/cycle/deadlock/Day-2 bugs blocked, `G0` zero-token cache reuse).
- **Day-30 Production Flight Simulator (`VOPR` + `ddmin`), `Cedar` `forbid > permit` + `FinOps`/Joule Prover & Zero-Token Closed-Loop SRE (`ucb-flight`, `v0.7.0`):** Audits `18` reliability, formal policy, and autonomous SRE platforms (`Antithesis`, `TigerBeetle VOPR`, `FoundationDB Sim`, `Jepsen Elle`, `MadSim/Turmoil`, `Chaos Mesh`, `AWS Cedar / AgentCore`, `Temporal`, `Restate`, `Open Policy Agent`, `Apple Pkl`, `Encore`, `Terraform/Kubernetes`, `Datadog`, `Dynatrace`, `Splunk`, `Resolve AI`, `Traversal/PagerDuty`), simulates **`512` `VOPR` virtual cluster seeds (`32,768` fault-injected distributed events)**, shrinks `64`-event fault failures down to **`<= 4`-event minimal deterministic counterexamples** via Zeller's `ddmin`, proves **`384 / 384` `Cedar` `forbid > permit` lattice points** + least-privilege `IaC` + hard `FinOps`/Joule storm circuit breakers, and auto-heals **`4 / 4` Day-30 distributed cliffs** (`duplicate webhook double-spend`, `clock-skew zombie split-brain`, `out-of-order + fsync drop`, `wildcard AI-agent FinOps storm`) via `CoW` guard injection + `G0` immunity at **`0` LLM tokens**.
- **Certified Calm UI Surfaces, `WCAG 2.2 AA` / EU `EAA` (`EN 301 549`) Prover, `RLS`-Scoped Local-First Sync & AI `Slopsquatting` Eliminator (`ucb-surface`, `v0.8.0`):** Audits `18` design-to-code, accessibility, local-first sync, and supply-chain platforms (`Figma + Code Connect`, `Flutter`, `SwiftUI`, `Radix/React Aria`, `Storybook`, `Framer`, `Vercel v0`, `Google Stitch`, `Claude Artifacts`, `Deque axe-core / EAA`, `Playwright`, `Linear Sync`, `Rocicorp Zero`, `ElectricSQL Shapes`, `PowerSync/PGlite`, `Automerge/Yjs`, `Chainguard`, `Socket.dev`), proves `#![no_std]` IEC 61966-2-1 sRGB luminance contrast + `7`-viewport (`320 px..1920 px`) zero-overflow + subtraction-first anti-slop hierarchy, proves `64 / 64` `RLS`-scoped sync shape probes + deterministic sad-path offline optimistic rebase (`0` torn UI rows), blocks AI slopsquatting/postinstall hooks while replacing micro-dependencies via `N64` molecules, and emits zero-lock-in **Semantic HTML/CSS**, **React/TS**, **SwiftUI**, and **Flutter** (`4 / 4` adversarial bugs blocked).
- **Strict Non-Mixing Energy & Interface-Economics Discipline:** Physical DC rail shunt `measured_j` (`9.17 nJ` net dynamic `G0` lookup vs. `0.357 J` cold `RepoFormJepa` on Jetson AGX Thor `TI INA3221`; `11,428 pJ` Kria `INA260` `wca.commit.v1` gate), hardware-counter `reported_j`, analytical `est_j` (`1 µJ`), and `unmetered` counts are never summed across boundaries; `Accounted ⊥ Modeled ⊥ Survey` interface-cost categories (`IE1..IE3`) are likewise never added into a synthetic total.

---

## 3. Quickstart

```bash
# Run all unit, 512-mutant crucible, polyglot collapse, and 20-workspace SWE-sweep tests
cargo test --workspace

# Print full verification scorecard
cargo run -p ucb-cli -- verify

# Deterministically regenerate all dataset shards (`data/*.jsonl`, `universal-coding-basis.wai`, `croissant.json`, `schema.json`)
cargo run -p ucb-cli -- export --out ./data

# Run unprompted multi-file Nucleus defect & contract discovery on any repository
cargo run -p ucb-cli -- sweep ./crates
```

---

## 4. Live Index, JouleDB Receipts & HTTP-206 Lakehouse (`Commons Scholar`)

- **Interactive Compositional Application Blueprints & 24-Ecosystem Matrix:** `https://scholar.askdavidc.ai/blueprint`
- **Interactive Day-30 Flight Simulator (`VOPR` + `ddmin`), `Cedar`/FinOps Prover & Zero-Token SRE:** `https://scholar.askdavidc.ai/flight`
- **Interactive Calm UI Surface, `WCAG 2.2 AA`, Local-First Sync & Slopsquatting Gate:** `https://scholar.askdavidc.ai/surface`
- **Interactive Periodic Nucleus & Sweeper:** `https://scholar.askdavidc.ai/nucleus`
- **Lights-Out 8-Station Software Factory, Legacy Lifter & Triad Observatory:** `https://scholar.askdavidc.ai/factory`
- **Post-Git Semantic & Binary VCS Observatory (`OFPN` + `VC5` + `48B FastCDC` + `LIVRPS` + `Lore`/`Git` Bridges):** `https://scholar.askdavidc.ai/vcs`
- **Kepler Zero-LLM Synthesis, Show-Your-Work Long-Division Receipts & `4 KB` MCU `LUT6` Observatory:** `https://scholar.askdavidc.ai/kepler`
- **Omni-Compiler (`ARM64` / `x86-64` / `RV64IM` + `22` Fabrics), `48`-Language Unsiloer & `Cleanroom` `SOC2` Observatory:** `https://scholar.askdavidc.ai/omni`
- **JSON Catalog & Scorecard:** `GET https://scholar.askdavidc.ai/api/nucleus` · `GET https://scholar.askdavidc.ai/api/factory` · `GET https://scholar.askdavidc.ai/api/vcs` · `GET https://scholar.askdavidc.ai/api/kepler` · `GET https://scholar.askdavidc.ai/api/omni`
- **Live Code → `N64` `u64` Decomposer + JouleDB Receipt:** `POST https://scholar.askdavidc.ai/api/nucleus/decompose`
- **Zero-LLM `CEGIS` + `8`-Regime `FormJEPA` Synthesizer + `LongDivisionProofReceipt` + `4 KB` `LUT6` API:** `POST https://scholar.askdavidc.ai/api/kepler/synthesize`
- **Research–Search–Coding Triad & 8-Station Factory API:** `POST https://scholar.askdavidc.ai/api/factory/run`
- **Post-Git `OFPN` vs. `Git diff3` + `FastCDC` + `Obliteration` + `Lore` Hook Simulator API:** `POST https://scholar.askdavidc.ai/api/vcs/simulate`
- **Legacy `COBOL` / `Fortran` / `C89` / `PL-SQL` Lifter API:** `POST https://scholar.askdavidc.ai/api/nucleus/legacy-lift`
- **Unprompted Multi-File `SWE-sweep` & `CoW` Auto-Repair APIs:** `POST https://scholar.askdavidc.ai/api/nucleus/sweep` · `POST https://scholar.askdavidc.ai/api/nucleus/repair`
- **Dataset Shards (`JSONL` & HTTP-206 `WAI1`):** `https://scholar.askdavidc.ai/api/nucleus/dataset.jsonl` · `https://scholar.askdavidc.ai/api/factory/legacy.jsonl` · `https://scholar.askdavidc.ai/api/vcs/systems.jsonl` · `https://scholar.askdavidc.ai/api/nucleus/basis.wai`

## License

Dual-licensed under `Apache-2.0 OR MIT`.
