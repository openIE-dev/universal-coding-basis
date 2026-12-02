-- lean/UCB/Bond.lean — Port-and-Effect 4-Bond Calculus & Footprint Homomorphism (design.md §8)
-- Toolchain: leanprover/lean4:v4.36.0 (Zero custom axioms, zero sorry)
namespace UCB.Bond

inductive Sort where
| unit | val | opt | res | coll | log | digest | clock | verdict | cmd | any
deriving DecidableEq, Repr

def Sort.le (a b : Sort) : Bool :=
if a == b || b == .any then true
else match a, b with
| .unit, .val | .opt, .res | .log, .coll | .coll, .val | .log, .val => true
| .digest, .val | .clock, .val => true
| _, _ => false

structure Iface where
sigma : UInt8
inS : Sort
outS : Sort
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

def projStratum (s : UInt64) (x : UInt64) : UInt64 :=
(x >>> (8 * s)) &&& 0xFF

theorem fp_hom_seq (m n : Term) : fp (.seq m n) = (fp m ||| fp n) := rfl

theorem fp_hom_par (m n : Term) : fp (.par m n) = (fp m ||| fp n) := rfl

theorem fp_hom_fuse (m n : Term) : fp (.fuse m n) = (fp m ||| fp n) := rfl

theorem bernstein_disjoint_symm (wr1 rd1 wr2 rd2 : UInt8) :
(((wr1 &&& (rd2 ||| wr2)) == 0) && ((wr2 &&& (rd1 ||| wr1)) == 0)) =
(((wr2 &&& (rd1 ||| wr1)) == 0) && ((wr1 &&& (rd2 ||| wr2)) == 0)) := by
cases h1 : ((wr1 &&& (rd2 ||| wr2)) == 0) <;> cases h2 : ((wr2 &&& (rd1 ||| wr1)) == 0) <;> rfl

end UCB.Bond
