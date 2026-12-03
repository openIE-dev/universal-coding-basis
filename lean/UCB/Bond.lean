-- lean/UCB/Bond.lean — Port-and-Effect 4-Bond Calculus, Structural Induction & Footprint Homomorphism
-- Toolchain: leanprover/lean4:v4.36.0 (Zero custom axioms, zero sorry)
namespace UCB.Bond

inductive PortSort where
  | unit | val | opt | res | coll | log | digest | clock | verdict | cmd | any
  deriving DecidableEq, Repr

def PortSort.le (a b : PortSort) : Bool :=
  if a == b || b == .any then true
  else match a, b with
    | .unit, .val | .opt, .res | .log, .coll | .coll, .val | .log, .val => true
    | .digest, .val | .clock, .val => true
    | _, _ => false

structure Iface where
  sigma : UInt8
  inS : PortSort
  outS : PortSort
  rd : UInt8
  wr : UInt8
  ext : Bool
  deriving DecidableEq, Repr

inductive Term where
  | atom (a : UInt8)
  | seq (m n : Term)
  | par (m n : Term)
  | fuse (m n : Term)
  | wit (m : Term) (g : UInt8)
  deriving DecidableEq, Repr

def fp : Term -> UInt64
  | .atom a => (1 : UInt64) <<< a.toUInt64
  | .seq m n => fp m ||| fp n
  | .par m n => fp m ||| fp n
  | .fuse m n => fp m ||| fp n
  | .wit m g => fp m ||| ((1 : UInt64) <<< g.toUInt64)

def termNodes : Term -> Nat
  | .atom _ => 1
  | .seq m n => 1 + termNodes m + termNodes n
  | .par m n => 1 + termNodes m + termNodes n
  | .fuse m n => 1 + termNodes m + termNodes n
  | .wit m _ => 1 + termNodes m

def usesAtom (target : UInt8) : Term -> Bool
  | .atom a => a == target
  | .seq m n => usesAtom target m || usesAtom target n
  | .par m n => usesAtom target m || usesAtom target n
  | .fuse m n => usesAtom target m || usesAtom target n
  | .wit m g => usesAtom target m || (g == target)

def projStratum (s : UInt64) (x : UInt64) : UInt64 :=
  (x >>> (8 * s)) &&& 0xFF

theorem fp_hom_seq (m n : Term) : fp (.seq m n) = (fp m ||| fp n) := rfl

theorem fp_hom_par (m n : Term) : fp (.par m n) = (fp m ||| fp n) := rfl

theorem fp_hom_fuse (m n : Term) : fp (.fuse m n) = (fp m ||| fp n) := rfl

theorem bernstein_disjoint_symm (wr1 rd1 wr2 rd2 : UInt8) :
    (((wr1 &&& (rd2 ||| wr2)) == 0) && ((wr2 &&& (rd1 ||| wr1)) == 0)) =
    (((wr2 &&& (rd1 ||| wr1)) == 0) && ((wr1 &&& (rd2 ||| wr2)) == 0)) := by
  cases h1 : ((wr1 &&& (rd2 ||| wr2)) == 0) <;> cases h2 : ((wr2 &&& (rd1 ||| wr1)) == 0) <;> rfl

theorem term_nodes_pos (t : Term) : 1 ≤ termNodes t := by
  induction t <;> simp [termNodes] <;> omega

theorem uses_atom_monotone_seq_left (target : UInt8) (m n : Term)
    (h : usesAtom target m = true) : usesAtom target (.seq m n) = true := by
  simp [usesAtom, h]

theorem port_sort_le_refl (s : PortSort) : PortSort.le s s = true := by
  cases s <;> decide

end UCB.Bond
