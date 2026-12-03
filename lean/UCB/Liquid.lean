-- lean/UCB/Liquid.lean — Formula-Derived Universal Liquid Channel Basis (Λ*),
-- Taxonomic Partition Invariance, 5-Axis Minimality, Reversible XOR, D4 Paraconsistent Rails,
-- Clockless Dual-Rail NCL TH22 Hysteresis, & Monotone Meter-Class Lattice
-- Toolchain: leanprover/lean4:v4.36.0 (Zero custom axioms, zero sorry)
namespace UCB.Liquid

/-- Five physical observables derived from Λ*(T, ε, O), plus an open orthogonal extension mask `ext`.
    No fixed enumeration of historical linguistic traditions appears anywhere in the basis definition. -/
structure ChannelMask where
  root  : Bool
  flux  : Bool
  epist : Bool
  tempo : Bool
  joule : Bool
  ext   : UInt8 := 0
  deriving DecidableEq, Repr

def ChannelMask.empty : ChannelMask :=
  { root := false, flux := false, epist := false, tempo := false, joule := false, ext := 0 }

def ChannelMask.core5 : ChannelMask :=
  { root := true, flux := true, epist := true, tempo := true, joule := true, ext := 0 }

def ChannelMask.join (a b : ChannelMask) : ChannelMask :=
  { root  := a.root || b.root
    flux  := a.flux || b.flux
    epist := a.epist || b.epist
    tempo := a.tempo || b.tempo
    joule := a.joule || b.joule
    ext   := a.ext ||| b.ext }

def ChannelMask.le (a b : ChannelMask) : Prop :=
  ChannelMask.join a b = b

theorem channel_join_empty_left (a : ChannelMask) :
    ChannelMask.join ChannelMask.empty a = a := by
  cases a with
  | mk r f e t j x =>
    simp [ChannelMask.join, ChannelMask.empty, UInt8.zero_or]

theorem channel_join_empty_right (a : ChannelMask) :
    ChannelMask.join a ChannelMask.empty = a := by
  cases a with
  | mk r f e t j x =>
    simp [ChannelMask.join, ChannelMask.empty, UInt8.or_zero]

theorem channel_join_assoc (a b c : ChannelMask) :
    ChannelMask.join (ChannelMask.join a b) c = ChannelMask.join a (ChannelMask.join b c) := by
  cases a with
  | mk r1 f1 e1 t1 j1 x1 =>
    cases b with
    | mk r2 f2 e2 t2 j2 x2 =>
      cases c with
      | mk r3 f3 e3 t3 j3 x3 =>
        simp [ChannelMask.join, Bool.or_assoc, UInt8.or_assoc]

theorem channel_join_idem (a : ChannelMask) :
    ChannelMask.join a a = a := by
  cases a with
  | mk r f e t j x =>
    simp [ChannelMask.join, UInt8.or_self]

def basisOfFlat : List ChannelMask → ChannelMask
  | [] => ChannelMask.empty
  | x :: xs => ChannelMask.join x (basisOfFlat xs)

def basisOfPartition : List (List ChannelMask) → ChannelMask
  | [] => ChannelMask.empty
  | p :: ps => ChannelMask.join (basisOfFlat p) (basisOfPartition ps)

theorem basisOfFlat_append (xs ys : List ChannelMask) :
    basisOfFlat (xs ++ ys) = ChannelMask.join (basisOfFlat xs) (basisOfFlat ys) := by
  induction xs with
  | nil =>
    simp [basisOfFlat, channel_join_empty_left]
  | cons x xs ih =>
    simp [basisOfFlat, ih, channel_join_assoc]

theorem basisOfPartition_eq_flat_flatten (ps : List (List ChannelMask)) :
    basisOfPartition ps = basisOfFlat ps.flatten := by
  induction ps with
  | nil =>
    rfl
  | cons p ps ih =>
    simp [basisOfPartition, List.flatten, basisOfFlat_append, ih]

/-- Theorem L1: Taxonomic Partition Invariance.
    Grouping the same underlying empirical witnesses `W` into 1, 7, 8, 9, or 1,000 arbitrary
    tradition clusters (`P1` vs. `P2` with `P1.flatten = P2.flatten`) produces the exact same
    derived universal channel basis `B*`. -/
theorem L1_partition_invariance
    (p1 p2 : List (List ChannelMask))
    (h : p1.flatten = p2.flatten) :
    basisOfPartition p1 = basisOfPartition p2 := by
  rw [basisOfPartition_eq_flat_flatten, basisOfPartition_eq_flat_flatten, h]

/-- Theorem L2: Idempotent Witness Saturation (`w <= B* -> join B* w = B*`).
    Any newly encountered global linguistic or unconventional-computing work already covered
    by an axis in `B*` adds zero redundant dimensions (preventing threshold-census inflation). -/
theorem L2_idempotent_witness_saturation
    (b w : ChannelMask)
    (h : ChannelMask.join w b = b) :
    ChannelMask.join b w = b := by
  cases b with
  | mk rb fb eb tb jb xb =>
    cases w with
    | mk rw fw ew tw jw xw =>
      simp only [ChannelMask.join, ChannelMask.mk.injEq] at h ⊢
      rcases h with ⟨hr, hf, he, ht, hj, hx⟩
      refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
      · rw [Bool.or_comm]; exact hr
      · rw [Bool.or_comm]; exact hf
      · rw [Bool.or_comm]; exact he
      · rw [Bool.or_comm]; exact ht
      · rw [Bool.or_comm]; exact hj
      · rw [UInt8.or_comm]; exact hx

/-- Minimal 5-tier Liquid State (one algebraic value per physical observable in A_5). -/
structure LiquidState where
  root  : BitVec 64
  flux  : BitVec 64
  epist : Bool × Bool
  tempo : UInt32
  joule : UInt8
  deriving DecidableEq, Repr

def dropRoot (s : LiquidState) : BitVec 64 × (Bool × Bool) × UInt32 × UInt8 :=
  (s.flux, s.epist, s.tempo, s.joule)

def dropFlux (s : LiquidState) : BitVec 64 × (Bool × Bool) × UInt32 × UInt8 :=
  (s.root, s.epist, s.tempo, s.joule)

def dropEpist (s : LiquidState) : BitVec 64 × BitVec 64 × UInt32 × UInt8 :=
  (s.root, s.flux, s.tempo, s.joule)

def dropTempo (s : LiquidState) : BitVec 64 × BitVec 64 × (Bool × Bool) × UInt8 :=
  (s.root, s.flux, s.epist, s.joule)

def dropJoule (s : LiquidState) : BitVec 64 × BitVec 64 × (Bool × Bool) × UInt32 :=
  (s.root, s.flux, s.epist, s.tempo)

/-- Theorem L3 (a-e): 5-Axis Drop-Minimality (`rank = 5`).
    Dropping ANY single axis creates two physically distinct states `s1 != s2` that collide. -/
theorem L3a_drop_root_not_injective :
    ∃ s1 s2 : LiquidState, s1 ≠ s2 ∧ dropRoot s1 = dropRoot s2 := by
  refine ⟨⟨0, 0, (true, false), 1, 1⟩, ⟨1, 0, (true, false), 1, 1⟩, ?_, rfl⟩
  decide

theorem L3b_drop_flux_not_injective :
    ∃ s1 s2 : LiquidState, s1 ≠ s2 ∧ dropFlux s1 = dropFlux s2 := by
  refine ⟨⟨1, 0, (true, false), 1, 1⟩, ⟨1, 1, (true, false), 1, 1⟩, ?_, rfl⟩
  decide

theorem L3c_drop_epist_not_injective :
    ∃ s1 s2 : LiquidState, s1 ≠ s2 ∧ dropEpist s1 = dropEpist s2 := by
  refine ⟨⟨1, 1, (true, false), 1, 1⟩, ⟨1, 1, (true, true), 1, 1⟩, ?_, rfl⟩
  decide

theorem L3d_drop_tempo_not_injective :
    ∃ s1 s2 : LiquidState, s1 ≠ s2 ∧ dropTempo s1 = dropTempo s2 := by
  refine ⟨⟨1, 1, (true, false), 1, 1⟩, ⟨1, 1, (true, false), 2, 1⟩, ?_, rfl⟩
  decide

theorem L3e_drop_joule_not_injective :
    ∃ s1 s2 : LiquidState, s1 ≠ s2 ∧ dropJoule s1 = dropJoule s2 := by
  refine ⟨⟨1, 1, (true, false), 1, 0⟩, ⟨1, 1, (true, false), 1, 1⟩, ?_, rfl⟩
  decide

/-- Theorem L4: Reversible 0-Erasure Hyperdimensional Binding (`XOR` involution in `BitVec 64`). -/
theorem L4_xor_reversible_zero_erasure (filler role : BitVec 64) :
    (filler ^^^ role) ^^^ role = filler := by
  rw [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

/-- Dual-rail paraconsistent gate C(z) = mu XOR lambda: crystallizes only when settled (true, false) or (false, true). -/
def dualRailCrystallizes (ep : Bool × Bool) : Bool :=
  ep.1 != ep.2

/-- Theorem L5: Dual-Rail Paraconsistent Crystallization Criterion.
    Both unsettled void `(false, false)` and conflicted contradiction `(true, true)` evaluate to `false`. -/
theorem L5_dual_rail_crystallizes_iff_xor (mu lam : Bool) :
    dualRailCrystallizes (mu, lam) = true ↔ (mu != lam) = true :=
  Iff.rfl

/-- Clockless Null Convention Logic (NCL) TH22 threshold gate with hysteresis. -/
def nclTh22 (prev a b : Bool) : Bool :=
  if a && b then true
  else if (!a) && (!b) then false
  else prev

/-- Theorem L6: Clockless NCL TH22 Dual-Rail Hysteresis (spacer reset, complete data assert, skew hold). -/
theorem L6_ncl_th22_spacer_hysteresis (prev : Bool) :
    nclTh22 prev false false = false ∧
    nclTh22 prev true true = true ∧
    nclTh22 prev true false = prev ∧
    nclTh22 prev false true = prev := by
  cases prev <;> decide

/-- Monotone physical energy meter-class join-semilattice. -/
inductive MeterClass where
  | measured_j
  | reported_j
  | est_j
  | unmetered
  deriving DecidableEq, Repr

def combineMeter (a b : MeterClass) : MeterClass :=
  match a, b with
  | .unmetered, _ => .unmetered
  | _, .unmetered => .unmetered
  | .est_j, _ => .est_j
  | _, .est_j => .est_j
  | .reported_j, _ => .reported_j
  | _, .reported_j => .reported_j
  | .measured_j, .measured_j => .measured_j

/-- Theorem L7: Meter-Class Non-Promotion Law (`measured_j` cannot launder `reported_j`, `est_j`, or `unmetered`). -/
theorem L7_meter_lattice_non_promotion (a b : MeterClass) :
    combineMeter a b = .measured_j ↔ (a = .measured_j ∧ b = .measured_j) := by
  cases a <;> cases b <;> decide

/-- Collapsing a 5-axis liquid state to a 1D root-only projection. -/
def projectRigid1D (s : LiquidState) : BitVec 64 := s.root

/-- Theorem L8: Non-Injectivity of Rigid 1D Projection (confirms unavoidable loss when flattening `@flux..@joule`). -/
theorem L8_one_d_projection_non_injective :
    ∃ s1 s2 : LiquidState, s1 ≠ s2 ∧ projectRigid1D s1 = projectRigid1D s2 := by
  refine ⟨⟨42, 0, (false, false), 10, 0⟩, ⟨42, 99, (true, true), 50, 3⟩, ?_, rfl⟩
  decide

-- ============================================================================
-- L9 & L10 (Liquid v2.3): Optional `@joule` Metadata Bijection + `@sense`
-- Core Intent Injectivity & Referent-Triangle Superiority over 1D Word Labels
-- ============================================================================

/-- Meter-free 5-tuple intent state `(@sense, @root, @flux, @epist, @tempo)`.
    Reconciles `L3e`: while dropping `@joule` on metered thermodynamic envelopes collides two
    distinct power budgets (`L3e_drop_joule_not_injective`), semantic/pragmatic intent lives on
    `CoreIntent5` with `@joule : Option JouleMeta` carried as optional orthogonal metadata. -/
structure CoreIntent5 where
  sense : BitVec 64
  root  : BitVec 64
  flux  : BitVec 64
  epist : Bool × Bool
  tempo : UInt32
  deriving DecidableEq, Repr

/-- Optional thermodynamic authority/envelope metadata (`@joule`). -/
structure JouleMeta where
  capMask   : UInt8
  ceilingUj : UInt16
  viscosity : UInt8
  deriving DecidableEq, Repr

/-- Full `.liq` v2 score separating `CoreIntent5` from optional `Option JouleMeta`. -/
structure OptionalJouleScore where
  intent : CoreIntent5
  joule  : Option JouleMeta
  deriving DecidableEq, Repr

/-- `LIQB1` wire representation with explicit `joulePresent` header flag bit. -/
structure LiqbOptJouleWire where
  intent       : CoreIntent5
  joulePresent : Bool
  wireJoule    : JouleMeta
  wireMeter    : MeterClass
  deriving DecidableEq, Repr

def defaultUnmeteredJoule : JouleMeta :=
  { capMask := 0, ceilingUj := 0, viscosity := 0 }

def encodeLiqbWithOptJoule (s : OptionalJouleScore) : LiqbOptJouleWire :=
  match s.joule with
  | none =>
    { intent       := s.intent
      joulePresent := false
      wireJoule    := defaultUnmeteredJoule
      wireMeter    := .unmetered }
  | some j =>
    { intent       := s.intent
      joulePresent := true
      wireJoule    := j
      wireMeter    := .measured_j }

def decodeLiqbWithOptJoule (w : LiqbOptJouleWire) : OptionalJouleScore :=
  if w.joulePresent then
    { intent := w.intent, joule := some w.wireJoule }
  else
    { intent := w.intent, joule := none }

/-- Theorem L9: Core 5-Tuple Intent Injectivity Without `@joule` & Bijective Optional-`@joule` Wire Framing.
    1. On platforms without power counters (`joule = none`), `encodeLiqbWithOptJoule` is strictly injective
       on the core 5-tuple `(@sense, @root, @flux, @epist, @tempo)` and defaults cleanly to `MeterClass.unmetered`.
    2. Across all `OptionalJouleScore` states (`none` vs `some j`), `decodeLiqbWithOptJoule` is a strict
       left-inverse of `encodeLiqbWithOptJoule` via the explicit `joulePresent` header bit. -/
theorem L9_core_intent_injective_without_joule :
    (∀ c1 c2 : CoreIntent5,
      encodeLiqbWithOptJoule { intent := c1, joule := none } =
      encodeLiqbWithOptJoule { intent := c2, joule := none } → c1 = c2) ∧
    (∀ c : CoreIntent5,
      (encodeLiqbWithOptJoule { intent := c, joule := none }).wireMeter = .unmetered) ∧
    (∀ s : OptionalJouleScore,
      decodeLiqbWithOptJoule (encodeLiqbWithOptJoule s) = s) := by
  refine ⟨?_, ?_, ?_⟩
  · intro c1 c2 h
    simp [encodeLiqbWithOptJoule] at h
    exact h
  · intro _
    rfl
  · intro s
    cases s with
    | mk c j =>
      cases j <;> rfl

/-- Nonverbal 3D pointing/gaze ray in the Referent Triangle. -/
inductive SensoryRay where
  | rayTwinCupLeft
  | rayTwinCupRight
  | rayClosedCupboard
  deriving DecidableEq, Repr

/-- Scene configuration holding two identical `"cup"` objects plus a closed `"cupboard"` holding an occluded `"cup"`. -/
inductive SceneLayout where
  | kitchenWithTwinsAndClosedCupboard
  deriving DecidableEq, Repr

/-- Situated shared context need (`G_t`). -/
inductive SharedContext where
  | hydration
  | storageInspection
  deriving DecidableEq, Repr

/-- Flat 1D single-word lexical vocabulary (`"cup"` vs `"cupboard"`). -/
inductive LexicalWord1D where
  | wordCup
  | wordCupboard
  deriving DecidableEq, Repr

/-- Reconstructed physical action intent. -/
inductive ReferentIntent where
  | acquireCupLeft
  | acquireCupRight
  | openCupboardRetrieveCup
  | inspectClosedCupboard
  deriving DecidableEq, Repr

/-- Projecting a 3D situated act onto the 1D lexical label of its visible surface target. -/
def projectTo1DWord (inp : SensoryRay × SceneLayout × SharedContext) : LexicalWord1D :=
  match inp.1 with
  | .rayTwinCupLeft    => .wordCup
  | .rayTwinCupRight   => .wordCup
  | .rayClosedCupboard => .wordCupboard

/-- Deterministic Referent-Triangle reconstruction `(SensoryRay × SceneLayout × SharedContext) -> ReferentIntent`. -/
def reconstructIntent (inp : SensoryRay × SceneLayout × SharedContext) : ReferentIntent :=
  match inp.1, inp.2.1, inp.2.2 with
  | .rayTwinCupLeft,    .kitchenWithTwinsAndClosedCupboard, _                  => .acquireCupLeft
  | .rayTwinCupRight,   .kitchenWithTwinsAndClosedCupboard, _                  => .acquireCupRight
  | .rayClosedCupboard, .kitchenWithTwinsAndClosedCupboard, .hydration         => .openCupboardRetrieveCup
  | .rayClosedCupboard, .kitchenWithTwinsAndClosedCupboard, .storageInspection => .inspectClosedCupboard

/-- Theorem L10: Referent Triangle Strictly Beats 1D Lexical Word Collapse.
    1. Twin-referent spatial disambiguation: two identical `"cup"` targets collapse to `.wordCup` in 1D,
       whereas `reconstructIntent` separates `.acquireCupLeft` vs `.acquireCupRight` in 0 words.
    2. Container deixis: pointing at the closed `"cupboard"` under `.hydration` reconstructs
       `.openCupboardRetrieveCup`, separating occluded retrieval from `.inspectClosedCupboard`.
    3. Universal 1D single-word impossibility: NO encoder/decoder pair factoring through the 2-word
       1D vocabulary `{wordCup, wordCupboard}` can recover all hydration intents of `reconstructIntent`. -/
theorem L10_referent_triangle_beats_1d_word_collapse :
    (projectTo1DWord (.rayTwinCupLeft, .kitchenWithTwinsAndClosedCupboard, .hydration) =
     projectTo1DWord (.rayTwinCupRight, .kitchenWithTwinsAndClosedCupboard, .hydration) ∧
     reconstructIntent (.rayTwinCupLeft, .kitchenWithTwinsAndClosedCupboard, .hydration) ≠
     reconstructIntent (.rayTwinCupRight, .kitchenWithTwinsAndClosedCupboard, .hydration)) ∧
    (projectTo1DWord (.rayClosedCupboard, .kitchenWithTwinsAndClosedCupboard, .hydration) =
     projectTo1DWord (.rayClosedCupboard, .kitchenWithTwinsAndClosedCupboard, .storageInspection) ∧
     reconstructIntent (.rayClosedCupboard, .kitchenWithTwinsAndClosedCupboard, .hydration) = .openCupboardRetrieveCup ∧
     reconstructIntent (.rayClosedCupboard, .kitchenWithTwinsAndClosedCupboard, .hydration) ≠
     reconstructIntent (.rayClosedCupboard, .kitchenWithTwinsAndClosedCupboard, .storageInspection)) ∧
    (∀ (enc : (SensoryRay × SceneLayout × SharedContext) → LexicalWord1D)
       (dec : LexicalWord1D → ReferentIntent),
      ¬ (∀ x, dec (enc x) = reconstructIntent x)) := by
  refine ⟨by decide, by decide, ?_⟩
  intro enc dec hAll
  have h1 := hAll (.rayTwinCupLeft, .kitchenWithTwinsAndClosedCupboard, .hydration)
  have h2 := hAll (.rayTwinCupRight, .kitchenWithTwinsAndClosedCupboard, .hydration)
  have h3 := hAll (.rayClosedCupboard, .kitchenWithTwinsAndClosedCupboard, .hydration)
  simp only [reconstructIntent] at h1 h2 h3
  cases h_e1 : enc (.rayTwinCupLeft, .kitchenWithTwinsAndClosedCupboard, .hydration) <;>
  cases h_e2 : enc (.rayTwinCupRight, .kitchenWithTwinsAndClosedCupboard, .hydration) <;>
  cases h_e3 : enc (.rayClosedCupboard, .kitchenWithTwinsAndClosedCupboard, .hydration)
  all_goals
    rw [h_e1] at h1
    rw [h_e2] at h2
    rw [h_e3] at h3
    first
    | (rw [h1] at h2; cases h2)
    | (rw [h1] at h3; cases h3)
    | (rw [h2] at h3; cases h3)

end UCB.Liquid
