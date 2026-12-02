#![forbid(unsafe_code)]
//! `ucb-core` — The Minimum Basis Nucleus (`N64`) for Software Development and Maintenance.

pub mod accept;
pub mod bond;
pub mod constellation_270;
pub mod handoff_realizability;
pub mod lifter;
pub mod molecules;
pub mod nucleus;

pub use accept::{
    AcceptanceCorpusReport, AcceptanceEnergyTag, AcceptanceReceipt, HomomorphicLiftOutput,
    SurfaceTargetLang, diagnose_legacy_projection_leak, evaluate_landed_molecule_acceptance,
    lift_molecule_homomorphic, project_molecule_homomorphic, project_term_homomorphic,
    verify_all_24x6_landed_acceptances,
};
pub use bond::{
    BOND_INTERFACES, BondError, BondInterface, BondInterfaceRow, BondTerm, BondValidationSummary,
    BondWord, CANONICAL_24_BOND_DAGS_V2, COORD_ATOM_MASK, GUARD_ATOM_MASK, Sort,
    canonical_24_bond_terms, canonicalize_bond_term, check_bond, check_bond_against_declared,
    export_bond_interfaces_64, format_bond_term, parse_bond_dag, strata_mask_from_footprint,
    verify_all_24_molecules_well_bonded,
};

pub use handoff_realizability::{
    ArrivalRegistrationReceipt, ArrivalSufficientState, ConstellationLandauerProfile,
    FourAxisLanguageEntry, LANDAUER_300K_YOCTOJOULES_PER_BIT, LandauerEfficacyRankingReport,
    LanguageCompressionSummary, ProjectionAcceptanceReceipt, ProjectionAcceptanceSignal,
    ProjectionAcceptanceState, STRATUM_SHORT_CODES, StratumBondingReport,
    build_landauer_efficacy_ranking, compute_landauer_multiple_300k,
    compute_landauer_multiple_at_temp, evaluate_projection_acceptance, footprint_strata_mask,
    language_compression_derivation_summary, score_constellation_270_landauer,
    verify_assembly_stratum_bonding, verify_canonical_molecules_bonding_closure,
};

pub use constellation_270::{
    ACTIVE_LINGUIST_BIDIRECTIONAL_TOTAL, CATALOGUED_UNIVERSE_TOTAL,
    CLEANROOM_CORE_CONSTRUCTS_TOTAL, CONSTELLATION_RENDERED_NODES_TOTAL, LANGPREDICT_6_FABRIC_SPECS,
    MEASURED_270_GRAMMARS, MEASURED_GRAMMARS_TOTAL, MeasuredGrammarProfile, PERIMETER_CONSTRUCTS_3,
    PredictedFabricLanguageSpec, SYNTAX_ARCHETYPES_TOTAL, UNIVERSAL_CONSTRUCTS_TOTAL,
};
pub use lifter::{
    ConstellationMatch, LiftedAtomHit, LiftedBasisReport, alpha_rename_bound_identifiers,
    detect_surface_language, lift_source_to_nucleus, lookup_constellation_grammar,
    normalize_debruijn_skeleton, strip_comments_preserving_literals,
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

        // BUG-01 regression: distinct external functions and shadowed bindings MUST NOT collide!
        let ext_a = "pub fn apply_op(x: i64) -> i64 { encrypt_row(x) }";
        let ext_b = "pub fn apply_op(x: i64) -> i64 { delete_all_rows(x) }";
        assert_ne!(normalize_debruijn_skeleton(ext_a), normalize_debruijn_skeleton(ext_b));

        let sh_outer = "fn pick(a: i64, b: i64) -> i64 { let x = a; { let y = b; x } }";
        let sh_inner = "fn pick(a: i64, b: i64) -> i64 { let x = a; { let x = b; x } }";
        assert_ne!(normalize_debruijn_skeleton(sh_outer), normalize_debruijn_skeleton(sh_inner));

        // BUG-02 & BUG-03 regressions: `//` inside string literal + `wat` & `c++` Constellation lookup
        let with_url_str = "fn sep() -> &'static str { \"a // b\" } // trailing comment";
        assert!(normalize_debruijn_skeleton(with_url_str).contains("\"a // b\""));
        assert!(lookup_constellation_grammar("wat").is_some());
        assert!(lookup_constellation_grammar("c++").is_some());
        assert!(lookup_constellation_grammar("csharp").is_some());
        assert_eq!(LANGPREDICT_6_FABRIC_SPECS.len(), 6);
    }
}
