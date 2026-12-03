-- lean/UCB/LStarLinearity.lean — Mechanized Inductive Affine Capability Non-Duplication (`L*_phi` P8)
-- Toolchain: leanprover/lean4:v4.36.0 (Zero custom axioms, zero sorry)
namespace UCB.LStarLinearity

/-- Core capability-use skeleton tracking an arbitrary linear capability token across `L*_phi` forms. -/
inductive CapTerm where
  | pureVal (n : Nat)
  | moveCap
  | borrowCap (body : CapTerm)
  | seq (a b : CapTerm)
  | branch (cond : Bool) (thenBr elseBr : CapTerm)
  deriving DecidableEq, Repr

/-- Dynamic count of `cap-move` consumptions executed along a concrete run of `CapTerm`. -/
def execMoves : CapTerm → Nat
  | .pureVal _ => 0
  | .moveCap => 1
  | .borrowCap body => execMoves body
  | .seq a b => execMoves a + execMoves b
  | .branch cond t e => if cond then execMoves t else execMoves e

/-- Static affine capability ownership checker (`live` = unmoved, `borrowed` = frozen by `cap-borrow`). -/
def checkAffine (live : Bool) (borrowed : Bool) : CapTerm → Option Bool
  | .pureVal _ => some live
  | .moveCap => if live && !borrowed then some false else none
  | .borrowCap body =>
    if live then
      match checkAffine true true body with
      | some _ => some live
      | none => none
    else none
  | .seq a b =>
    match checkAffine live borrowed a with
    | some liveMid => checkAffine liveMid borrowed b
    | none => none
  | .branch _ t e =>
    match checkAffine live borrowed t, checkAffine live borrowed e with
    | some lt, some le => some (lt && le)
    | _, _ => none

/-- Inductive lemma 1: inside any `cap-borrow` freeze (`borrowed = true`), zero capability moves can occur. -/
theorem borrow_scope_zero_moves (t : CapTerm) (live rem : Bool)
    (h : checkAffine live true t = some rem) : execMoves t = 0 ∧ rem = live := by
  induction t generalizing live rem with
  | pureVal _ =>
    simp [checkAffine, execMoves] at h ⊢
    exact h.symm
  | moveCap =>
    simp [checkAffine] at h
  | borrowCap body ih =>
    cases live with
    | false => simp [checkAffine] at h
    | true =>
      simp only [checkAffine, ↓reduceIte] at h
      cases hb : checkAffine true true body with
      | none => rw [hb] at h; contradiction
      | some rB =>
        rw [hb] at h
        simp at h
        have ⟨hm, _⟩ := ih true rB hb
        simp [execMoves, hm, h]
  | seq a b iha ihb =>
    simp only [checkAffine] at h
    cases ha : checkAffine live true a with
    | none => rw [ha] at h; contradiction
    | some mid =>
      rw [ha] at h
      have ⟨hma, hmid⟩ := iha live mid ha
      have ⟨hmb, hrem⟩ := ihb mid rem h
      simp [execMoves, hma, hmb, hrem, hmid]
  | branch cond tb eb iht ihe =>
    simp only [checkAffine] at h
    cases ht : checkAffine live true tb with
    | none => rw [ht] at h; contradiction
    | some lt =>
      rw [ht] at h
      cases he : checkAffine live true eb with
      | none => rw [he] at h; contradiction
      | some le =>
        rw [he] at h
        simp at h
        have ⟨hmt, hlt⟩ := iht live lt ht
        have ⟨hme, hle⟩ := ihe live le he
        subst hlt; subst hle
        cases cond <;> simp [execMoves, hmt, hme, ← h]

/-- Inductive lemma 2: once moved (`live = false`), a capability stays dead (`rem = false`) with zero further moves. -/
theorem moved_cap_cannot_be_reused (t : CapTerm) (borrowed rem : Bool)
    (h : checkAffine false borrowed t = some rem) : execMoves t = 0 ∧ rem = false := by
  induction t generalizing borrowed rem with
  | pureVal _ =>
    simp [checkAffine, execMoves] at h ⊢
    exact h
  | moveCap =>
    simp [checkAffine] at h
  | borrowCap _ =>
    simp [checkAffine] at h
  | seq a b iha ihb =>
    simp only [checkAffine] at h
    cases ha : checkAffine false borrowed a with
    | none => rw [ha] at h; contradiction
    | some mid =>
      rw [ha] at h
      have ⟨hma, hmid⟩ := iha borrowed mid ha
      subst hmid
      have ⟨hmb, hrem⟩ := ihb borrowed rem h
      simp [execMoves, hma, hmb, hrem]
  | branch cond tb eb iht ihe =>
    simp only [checkAffine] at h
    cases ht : checkAffine false borrowed tb with
    | none => rw [ht] at h; contradiction
    | some lt =>
      rw [ht] at h
      cases he : checkAffine false borrowed eb with
      | none => rw [he] at h; contradiction
      | some le =>
        rw [he] at h
        simp at h
        have ⟨hmt, hlt⟩ := iht borrowed lt ht
        have ⟨hme, hle⟩ := ihe borrowed le he
        subst hlt; subst hle
        cases cond <;> simp [execMoves, hmt, hme, ← h]

/-- Main Inductive Soundness Theorem: every well-checked `CapTerm` executes at most ONE move (`execMoves t ≤ 1`),
    and if a move occurs (`execMoves t = 1`), post-state `rem` is strictly `false`! -/
theorem affine_capability_non_duplication (t : CapTerm) (live borrowed rem : Bool)
    (h : checkAffine live borrowed t = some rem) :
    execMoves t ≤ 1 ∧ (execMoves t = 1 → rem = false) := by
  induction t generalizing live borrowed rem with
  | pureVal _ =>
    simp [execMoves]
  | moveCap =>
    cases live <;> cases borrowed <;> simp [checkAffine, execMoves] at h ⊢
    exact h
  | borrowCap body _ =>
    cases live with
    | false => simp [checkAffine] at h
    | true =>
      simp only [checkAffine, ↓reduceIte] at h
      cases hb : checkAffine true true body with
      | none => rw [hb] at h; contradiction
      | some rB =>
        rw [hb] at h
        have ⟨hm, _⟩ := borrow_scope_zero_moves body true rB hb
        simp [execMoves, hm]
  | seq a b iha ihb =>
    simp only [checkAffine] at h
    cases ha : checkAffine live borrowed a with
    | none => rw [ha] at h; contradiction
    | some mid =>
      rw [ha] at h
      have ⟨ha_le, ha_imp⟩ := iha live borrowed mid ha
      cases hma_eq : execMoves a with
      | zero =>
        have ⟨hb_le, hb_imp⟩ := ihb mid borrowed rem h
        simp [execMoves, hma_eq]
        exact ⟨hb_le, hb_imp⟩
      | succ k =>
        have hk0 : k = 0 := by omega
        subst hk0
        have hmid_false : mid = false := ha_imp hma_eq
        subst hmid_false
        have ⟨hmb0, hrem_false⟩ := moved_cap_cannot_be_reused b borrowed rem h
        simp [execMoves, hma_eq, hmb0, hrem_false]
  | branch cond tb eb iht ihe =>
    simp only [checkAffine] at h
    cases ht : checkAffine live borrowed tb with
    | none => rw [ht] at h; contradiction
    | some lt =>
      rw [ht] at h
      cases he : checkAffine live borrowed eb with
      | none => rw [he] at h; contradiction
      | some le =>
        rw [he] at h
        simp at h
        have ⟨ht_le, ht_imp⟩ := iht live borrowed lt ht
        have ⟨he_le, he_imp⟩ := ihe live borrowed le he
        cases cond with
        | true =>
          simp [execMoves]
          refine ⟨ht_le, fun hm1 => ?_⟩
          have hlt := ht_imp hm1
          subst hlt
          simp [← h]
        | false =>
          simp [execMoves]
          refine ⟨he_le, fun hm1 => ?_⟩
          have hle := he_imp hm1
          subst hle
          simp [← h]

/-- Concrete corollary: sequential double-move `seq moveCap moveCap` is statically rejected (`none`). -/
theorem sequential_double_move_rejected :
    checkAffine true false (.seq .moveCap .moveCap) = none := rfl

end UCB.LStarLinearity
