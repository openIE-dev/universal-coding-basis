#![forbid(unsafe_code)]
//! `ucb-core` — The Minimum Basis Nucleus (`N64`) for Software Development and Maintenance.

pub mod constellation_270;
pub mod lifter;
pub mod molecules;
pub mod nucleus;

pub use constellation_270::{
    CATALOGUED_UNIVERSE_TOTAL, MEASURED_270_GRAMMARS, MEASURED_GRAMMARS_TOTAL,
    MeasuredGrammarProfile, UNIVERSAL_CONSTRUCTS_TOTAL,
};
pub use lifter::{
    ConstellationMatch, LiftedAtomHit, LiftedBasisReport, detect_surface_language,
    lift_source_to_nucleus, lookup_constellation_grammar, normalize_debruijn_skeleton,
};
pub use molecules::{CanonicalMolecule, canonical_molecules, molecules_union_footprint};
pub use nucleus::{
    NUCLEUS_SPECS, NucleusAtom, NucleusFootprint, NucleusStratum, PolyglotProjections,
    VerificationAuthority, canonical_nucleus_atoms, find_nucleus_atom,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn n64_has_exact_64_orthogonal_unique_elements() {
        let atoms = canonical_nucleus_atoms();
        assert_eq!(atoms.len(), 64);
        let symbols: BTreeSet<_> = atoms.iter().map(|a| a.symbol.clone()).collect();
        let cids: BTreeSet<_> = atoms.iter().map(|a| a.structural_cid_blake3.clone()).collect();
        let defect_codes: BTreeSet<_> = atoms.iter().map(|a| a.dual_defect_code.clone()).collect();
        assert_eq!(symbols.len(), 64);
        assert_eq!(cids.len(), 64);
        assert_eq!(defect_codes.len(), 64);
        for (i, a) in atoms.iter().enumerate() {
            assert_eq!(a.bit_index as usize, i);
            assert_eq!(a.atomic_number as usize, i + 1);
            assert!(!a.projections.rust.is_empty());
            assert!(!a.projections.python.is_empty());
            assert!(!a.projections.typescript.is_empty());
            assert!(!a.projections.c.is_empty());
            assert!(!a.projections.go.is_empty());
            assert!(!a.projections.wat_wasm.is_empty());
        }
    }

    #[test]
    fn molecules_24_span_all_64_nucleus_bits_zero_dead_atoms() {
        let union = molecules_union_footprint();
        assert_eq!(
            union.0,
            u64::MAX,
            "Missing Nucleus bits in 24 molecules: 0x{:016x}",
            !union.0
        );
    }

    #[test]
    fn constellation_270_measured_grammars_all_100_percent_coverage() {
        assert_eq!(MEASURED_270_GRAMMARS.len(), 270);
        for g in MEASURED_270_GRAMMARS {
            assert!(
                (g.coverage - 1.0).abs() < 1e-6,
                "Grammar {} coverage {} != 1.0",
                g.id,
                g.coverage
            );
            assert!(g.named_nodes_n > 0);
            assert!(g.constructs_c > 0);
        }
    }

    #[test]
    fn debruijn_normalizer_is_alpha_invariant_across_renames() {
        let f1 = "pub const fn compute_step(alpha: i64, beta: i64) -> i64 { let temp = alpha * 3; temp + beta }";
        let f2 = "pub const fn renamed_fn(first_arg: i64, second_arg: i64) -> i64 { let local_val = first_arg * 3; local_val + second_arg }";
        let f3 = "pub const fn compute_step(alpha: i64, beta: i64) -> i64 { let temp = alpha * 4; temp + beta }";
        assert_eq!(normalize_debruijn_skeleton(f1), normalize_debruijn_skeleton(f2));
        assert_ne!(normalize_debruijn_skeleton(f1), normalize_debruijn_skeleton(f3));
    }
}
