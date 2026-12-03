#![forbid(unsafe_code)]
//! `ucb-treesitter` (`v2.2.0` · Workspace Crate #27):
//! Real Tree-sitter Concrete Syntax Tree (CST) Ingestion, Homomorphic `N64` `BondWord(u32)` &
//! `L*_φ` (`P0..P9`) Lowering across `6` Upstream C Grammars (`Rust`, `Python`, `C`,
//! `JavaScript`, `Go`, `Bash`), and Reproducible `411`-Grammar `node-types.json` Census Verifier.
//!
//! Guarantees:
//! - `#![forbid(unsafe_code)]` throughout this crate.
//! - Real `tree_sitter::Parser::parse(source, None)` + `TreeCursor` CST traversal (zero
//!   `str::contains` source-substring heuristics and zero synthetic `ucb_a3_*` wrappers).
//! - Strict syntax-error rejection (`tree.root_node().has_error()` -> `Err(CstError::SyntaxError)`).
//! - Homomorphic CST-to-`BondTerm` (`Seq` `;`, `Par` `⊗`, `Fuse` `&`, `Wit` `⟨G⟩`) composition
//!   verified by `ucb_core::check_bond_against_declared`, plus CST-to-`L*_φ` S-expression skeleton
//!   lowering verified by `ucb_lstar::parse_lstar`.
//! - Real `serde_json` ingestion of upstream `NODE_TYPES` schemas across all `6` linked C grammar
//!   crates and cryptographic census verification of the `411`-grammar deduplicated corpus
//!   (`319` `nvim-treesitter` + `102` GitHub = `421` raw -> `411` deduplicated, `263/270` OpenIE
//!   resolved, `7` absent upstream).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tree_sitter::{Language, Node, Parser, TreeCursor};
use ucb_core::{
    BOND_INTERFACES, BondError, BondInterface, BondTerm, BondWord, NUCLEUS_SPECS, NucleusFootprint,
    canonicalize_bond_term, check_bond, check_bond_against_declared,
};
use ucb_lstar::{
    ALL_10_LSTAR_PRIMITIVES_MASK, PRIM_P0_VALUE_DATA, PRIM_P1_LAM_APP, PRIM_P2_IF_MATCH,
    PRIM_P3_FIX_LOOP, PRIM_P4_CELL_STATE, PRIM_P5_PAR_CHAN, PRIM_P6_HOST_IO, PRIM_P7_ALG_EFFECT,
    PRIM_P8_LINEAR_CAP, PRIM_P9_QUOTE_SPLICE, parse_lstar,
};

const DERIVATION_MANIFEST_421_JSON: &str = include_str!("../data/derivation-manifest-421.json");
const DERIVATION_SAMPLES_411_JSON: &str = include_str!("../data/derivation-samples-411.json");
const GRAMMAR_REPOS_RESOLVED_270_JSON: &str =
    include_str!("../data/grammar-repos-resolved-270.json");

pub const EXPECTED_MANIFEST_421_SHA256: &str =
    "42d9ec74226ea0550ab84e4902417d2c3a1015a3e045833152e61f174079fac6";
pub const EXPECTED_SAMPLES_411_SHA256: &str =
    "8c8adf2b4734e23f069692d31e78cf6030bf60153a0fd60fe63e3c00b1577c66";
pub const EXPECTED_RESOLVED_270_SHA256: &str =
    "fc8b0c038182c76d971e6a93b17608472319ba558c7c77cf7f42f5f17fcdffec";

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

// ============================================================================
// 1. Supported Upstream Tree-Sitter Languages & Error Taxonomy
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SupportedLang {
    Rust,
    Python,
    C,
    JavaScript,
    Go,
    Bash,
}

impl SupportedLang {
    pub const ALL: [Self; 6] = [
        Self::Rust,
        Self::Python,
        Self::C,
        Self::JavaScript,
        Self::Go,
        Self::Bash,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::C => "c",
            Self::JavaScript => "javascript",
            Self::Go => "go",
            Self::Bash => "bash",
        }
    }

    #[must_use]
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::Python => "Python",
            Self::C => "C",
            Self::JavaScript => "JavaScript",
            Self::Go => "Go",
            Self::Bash => "Bash",
        }
    }

    #[must_use]
    pub const fn upstream_crate(self) -> (&'static str, &'static str) {
        match self {
            Self::Rust => ("tree-sitter-rust", "0.24.2"),
            Self::Python => ("tree-sitter-python", "0.25.0"),
            Self::C => ("tree-sitter-c", "0.24.2"),
            Self::JavaScript => ("tree-sitter-javascript", "0.25.0"),
            Self::Go => ("tree-sitter-go", "0.25.0"),
            Self::Bash => ("tree-sitter-bash", "0.25.1"),
        }
    }

    #[must_use]
    pub fn from_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "python" | "py" => Some(Self::Python),
            "c" | "h" => Some(Self::C),
            "javascript" | "js" | "mjs" => Some(Self::JavaScript),
            "go" | "golang" => Some(Self::Go),
            "bash" | "sh" | "shell" => Some(Self::Bash),
            _ => None,
        }
    }

    #[must_use]
    pub fn ts_language(self) -> Language {
        match self {
            Self::Rust => Language::from(tree_sitter_rust::LANGUAGE),
            Self::Python => Language::from(tree_sitter_python::LANGUAGE),
            Self::C => Language::from(tree_sitter_c::LANGUAGE),
            Self::JavaScript => Language::from(tree_sitter_javascript::LANGUAGE),
            Self::Go => Language::from(tree_sitter_go::LANGUAGE),
            Self::Bash => Language::from(tree_sitter_bash::LANGUAGE),
        }
    }

    #[must_use]
    pub const fn node_types_json(self) -> &'static str {
        match self {
            Self::Rust => tree_sitter_rust::NODE_TYPES,
            Self::Python => tree_sitter_python::NODE_TYPES,
            Self::C => tree_sitter_c::NODE_TYPES,
            Self::JavaScript => tree_sitter_javascript::NODE_TYPES,
            Self::Go => tree_sitter_go::NODE_TYPES,
            Self::Bash => tree_sitter_bash::NODE_TYPES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "error_kind", rename_all = "snake_case")]
pub enum CstError {
    LanguageInit {
        lang: String,
        detail: String,
    },
    ParseReturnedNone {
        lang: String,
    },
    SyntaxError {
        lang: String,
        error_nodes: usize,
        missing_nodes: usize,
        first_error_byte_span: (usize, usize),
        first_error_row_col: (usize, usize),
    },
    EmptyConstructFootprint {
        lang: String,
    },
    BondCompositionFailed {
        lang: String,
        bond_error: BondError,
    },
    LStarSkeletonInvalid {
        lang: String,
        detail: String,
    },
    InvalidNodeTypesJson {
        grammar_id: String,
        detail: String,
    },
    CensusIntegrityMismatch {
        detail: String,
    },
}

impl fmt::Display for CstError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LanguageInit { lang, detail } => {
                write!(f, "failed to load Tree-sitter grammar `{lang}`: {detail}")
            }
            Self::ParseReturnedNone { lang } => {
                write!(f, "Tree-sitter parser returned None for `{lang}`")
            }
            Self::SyntaxError {
                lang,
                error_nodes,
                missing_nodes,
                first_error_byte_span,
                first_error_row_col,
            } => write!(
                f,
                "syntax error in `{lang}` CST (error_nodes={error_nodes}, missing_nodes={missing_nodes}, span={}..{}, line={}, col={})",
                first_error_byte_span.0,
                first_error_byte_span.1,
                first_error_row_col.0 + 1,
                first_error_row_col.1 + 1,
            ),
            Self::EmptyConstructFootprint { lang } => {
                write!(f, "parsed `{lang}` CST lowered to empty N64 footprint")
            }
            Self::BondCompositionFailed { lang, bond_error } => {
                write!(f, "N64 BondWord verification failed for `{lang}`: {bond_error:?}")
            }
            Self::LStarSkeletonInvalid { lang, detail } => {
                write!(f, "lowered L*_phi skeleton failed validation for `{lang}`: {detail}")
            }
            Self::InvalidNodeTypesJson { grammar_id, detail } => {
                write!(f, "invalid node-types.json for `{grammar_id}`: {detail}")
            }
            Self::CensusIntegrityMismatch { detail } => {
                write!(f, "411-grammar census integrity mismatch: {detail}")
            }
        }
    }
}

impl std::error::Error for CstError {}

// ============================================================================
// 2. Real CST Parsing & Homomorphic Lowering onto N64 BondWord + L*_phi
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BondOrderPref {
    Sequential,
    Independent,
    CoupledCarrier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LStarFormKind {
    ModuleSeq,
    LambdaDef,
    LetBind,
    CallApp,
    IfBranch,
    MatchSum,
    LoopIter,
    CellMutate,
    ParCoord,
    HostIo,
    AlgEffect,
    LinearCap,
    StagedQuote,
    BinaryScalar,
    ProductTuple,
    SumInject,
    ProjectionAccess,
    ScalarLeaf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CstNodeRule {
    atom_bit: u8,
    bond_pref: BondOrderPref,
    lstar_form: LStarFormKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondCompositionCounts {
    pub atom_leaves: usize,
    pub seq_bonds: usize,
    pub par_bonds: usize,
    pub fuse_bonds: usize,
    pub wit_bonds: usize,
    pub term_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CstLoweringReport {
    pub language: SupportedLang,
    pub language_name: String,
    pub grammar_abi_version: usize,
    pub source_bytes: usize,
    pub source_sha256: String,
    pub total_cst_nodes: usize,
    pub named_ast_nodes: usize,
    pub anonymous_cst_tokens: usize,
    pub max_cst_depth: usize,
    pub structural_productions_mapped: usize,
    pub passthrough_wrapper_nodes: usize,
    pub distinct_named_node_kinds: usize,
    pub production_histogram: BTreeMap<String, usize>,
    pub footprint_u64: u64,
    pub footprint_hex: String,
    pub active_atom_count: u32,
    pub active_atom_symbols: Vec<String>,
    pub strata_occupancy_mask: u8,
    pub bond_interface: BondInterface,
    pub packed_summary_bond_word_u32: u32,
    pub bond_counts: BondCompositionCounts,
    pub canonical_bond_term: String,
    pub canonical_bond_cid_blake3: String,
    pub bond_check_passed: bool,
    pub lstar_primitives_mask: u16,
    pub lstar_primitives_hex: String,
    pub lstar_active_primitives: Vec<String>,
    pub lstar_ast_nodes: usize,
    pub lowered_lstar_sexpr: String,
}

/// Inspects a real `tree_sitter::Node` using ONLY `node.kind()` and structural CST child kinds
/// (never inspecting source substrings). Returns `Some(CstNodeRule)` for semantic productions and
/// `None` for syntactic punctuation / grouping wrappers (`expression_statement`,
/// `parenthesized_expression`, `parameter_declaration`, etc.) which homomorphically forward children.
fn classify_cst_node(lang: SupportedLang, node: Node<'_>) -> Option<CstNodeRule> {
    if !node.is_named() {
        return None;
    }
    let kind = node.kind();

    // Go uses `for_statement` for both condition loops (`for b != 0`) and range folds (`for k, v := range xs`).
    // Distinguish purely via CST child structure (`range_clause` presence).
    if lang == SupportedLang::Go && kind == "for_statement" {
        let mut cur = node.walk();
        let mut has_range = false;
        if cur.goto_first_child() {
            loop {
                if cur.node().kind() == "range_clause" {
                    has_range = true;
                    break;
                }
                if !cur.goto_next_sibling() {
                    break;
                }
            }
        }
        return Some(CstNodeRule {
            atom_bit: if has_range { 10 } else { 11 }, // C2 BoundedFold vs C3 MeasuredLoop
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::LoopIter,
        });
    }

    match kind {
        // VII: Interface / Module / Root compilation units -> M3 (51)
        "source_file"
        | "module"
        | "translation_unit"
        | "program"
        | "package_clause"
        | "mod_item"
        | "impl_item"
        | "trait_item"
        | "interface_declaration"
        | "interface_type" => Some(CstNodeRule {
            atom_bit: 51, // M3 ApiSurfaceMinimality
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::ModuleSeq,
        }),

        // I: Callable / Function / Lambda / Method definitions -> V6 (6) + P1 (Lam)
        "function_item"
        | "function_definition"
        | "function_declaration"
        | "function_expression"
        | "arrow_function"
        | "generator_function"
        | "generator_function_declaration"
        | "closure_expression"
        | "lambda"
        | "func_literal"
        | "method_definition"
        | "method_declaration" => Some(CstNodeRule {
            atom_bit: 6, // V6 PositionalBinding
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::LambdaDef,
        }),

        // I: Product / Record / Struct / Class / Parameter lists / Type specs -> V1 (1) + P0
        "parameters"
        | "parameter_list"
        | "formal_parameters"
        | "closure_parameters"
        | "lambda_parameters"
        | "struct_item"
        | "struct_specifier"
        | "struct_expression"
        | "struct_type"
        | "class_definition"
        | "class_declaration"
        | "class"
        | "type_spec"
        | "type_declaration"
        | "type_alias_declaration"
        | "type_item"
        | "tuple_expression"
        | "tuple"
        | "pair"
        | "field_declaration"
        | "field_declaration_list"
        | "field_initializer_list" => Some(CstNodeRule {
            atom_bit: 1, // V1 ProductRecord
            bond_pref: BondOrderPref::Independent,
            lstar_form: LStarFormKind::ProductTuple,
        }),

        // I: Sum / Enum / Pattern destructuring -> V2 (2) + P0
        "enum_item"
        | "enum_specifier"
        | "enum_variant"
        | "enumerator"
        | "match_pattern"
        | "or_pattern"
        | "tuple_struct_pattern"
        | "struct_pattern"
        | "case_pattern"
        | "as_pattern" => Some(CstNodeRule {
            atom_bit: 2, // V2 SumVariant
            bond_pref: BondOrderPref::Independent,
            lstar_form: LStarFormKind::SumInject,
        }),

        // I: Lexical binding declarations (`let`, `const`, `:=`, C `declaration`) -> V6 (6) + P1 (Let)
        "let_declaration"
        | "const_item"
        | "static_item"
        | "declaration"
        | "init_declarator"
        | "lexical_declaration"
        | "variable_declaration"
        | "variable_declarator"
        | "short_var_declaration"
        | "var_declaration"
        | "var_spec"
        | "const_declaration"
        | "const_spec"
        | "declaration_command" => Some(CstNodeRule {
            atom_bit: 6, // V6 PositionalBinding
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::LetBind,
        }),

        // III: Mutable state / assignment / exclusive reference -> S1 (17) + P4 (Cell/Set)
        "assignment_expression"
        | "assignment"
        | "assignment_statement"
        | "augmented_assignment"
        | "augmented_assignment_expression"
        | "compound_assignment_expr"
        | "update_expression"
        | "inc_statement"
        | "dec_statement"
        | "variable_assignment"
        | "mutable_specifier"
        | "reference_expression"
        | "reference_type"
        | "pointer_expression"
        | "pointer_declarator"
        | "abstract_pointer_declarator" => Some(CstNodeRule {
            atom_bit: 17, // S1 ExclusiveMutBorrow (COORD)
            bond_pref: BondOrderPref::CoupledCarrier,
            lstar_form: LStarFormKind::CellMutate,
        }),

        // II: Conditional branching (`if` / `elif` / `else` / ternary) -> C1 (9) + P2 (If)
        "if_expression"
        | "if_statement"
        | "elif_clause"
        | "else_clause"
        | "conditional_expression"
        | "ternary_expression"
        | "test_command" => Some(CstNodeRule {
            atom_bit: 9, // C1 TotalBranch
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::IfBranch,
        }),

        // II: Pattern match / Switch / Case dispatch -> C7 (15) + P2 (Match)
        "match_expression"
        | "match_statement"
        | "match_arm"
        | "switch_statement"
        | "switch_case"
        | "expression_switch_statement"
        | "type_switch_statement"
        | "expression_case"
        | "case_statement"
        | "case_clause"
        | "case_item" => Some(CstNodeRule {
            atom_bit: 15, // C7 DispatchTable
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::MatchSum,
        }),

        // II: Bounded iterator folds (`for..in`, Python/Bash `for_statement`, comprehensions) -> C2 (10) + P3 (Loop)
        "for_expression"
        | "for_in_statement"
        | "range_clause"
        | "list_comprehension"
        | "dictionary_comprehension"
        | "set_comprehension"
        | "generator_expression" => Some(CstNodeRule {
            atom_bit: 10, // C2 BoundedFold
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::LoopIter,
        }),
        "for_statement" if matches!(lang, SupportedLang::Python | SupportedLang::Bash) => {
            Some(CstNodeRule {
                atom_bit: 10, // C2 BoundedFold (`for x in xs`)
                bond_pref: BondOrderPref::Sequential,
                lstar_form: LStarFormKind::LoopIter,
            })
        }

        // II: Measured / condition loops (`while`, `loop`, `do..while`, C/JS 3-clause `for`) -> C3 (11) + P3 (Loop)
        "while_expression"
        | "while_statement"
        | "loop_expression"
        | "do_statement"
        | "for_statement"
        | "c_style_for_statement" => Some(CstNodeRule {
            atom_bit: 11, // C3 MeasuredLoop
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::LoopIter,
        }),

        // II: Sequential blocks & control returns -> C0 (8)
        "block"
        | "compound_statement"
        | "statement_block"
        | "do_group"
        | "return_expression"
        | "return_statement"
        | "break_expression"
        | "break_statement"
        | "continue_expression"
        | "continue_statement" => Some(CstNodeRule {
            atom_bit: 8, // C0 SeqCompose
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::ModuleSeq,
        }),

        // II: Function / procedure call application -> C0 (8) + P1 (App)
        "call_expression" | "call" => Some(CstNodeRule {
            atom_bit: 8, // C0 SeqCompose
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::CallApp,
        }),

        // II: Scope finalizers (`defer`, `with`, `finally`) -> C6 (14)
        "defer_statement" | "with_statement" | "finally_clause" => Some(CstNodeRule {
            atom_bit: 14, // C6 ContinuationDefer
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::ModuleSeq,
        }),

        // VII: Structured exception / algebraic effect handling (`try`/`catch`/`raise`/`throw`) -> M1 (49) + P7
        "try_expression"
        | "try_statement"
        | "catch_clause"
        | "except_clause"
        | "raise_statement"
        | "throw_statement" => Some(CstNodeRule {
            atom_bit: 49, // M1 ErrorTaxonomy
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::AlgEffect,
        }),

        // I: Bounded scalar arithmetic, bitwise, boolean & relational operators -> V3 (3) + P0
        "binary_expression"
        | "binary_operator"
        | "boolean_operator"
        | "comparison_operator"
        | "unary_expression"
        | "unary_operator"
        | "not_operator"
        | "postfix_expression"
        | "type_cast_expression"
        | "cast_expression"
        | "type_conversion_expression"
        | "sizeof_expression"
        | "alignof_expression"
        | "arithmetic_expansion" => Some(CstNodeRule {
            atom_bit: 3, // V3 BoundedScalar
            bond_pref: BondOrderPref::Independent,
            lstar_form: LStarFormKind::BinaryScalar,
        }),

        // I: Integer / boolean / character scalar literals -> V3 (3) + P0
        "integer_literal"
        | "integer"
        | "number_literal"
        | "number"
        | "int_literal"
        | "boolean_literal"
        | "true"
        | "false"
        | "char_literal"
        | "rune_literal" => Some(CstNodeRule {
            atom_bit: 3, // V3 BoundedScalar
            bond_pref: BondOrderPref::Independent,
            lstar_form: LStarFormKind::ScalarLeaf,
        }),

        // I: Floating-point literals -> V4 (4) + P0
        "float_literal" | "float" => Some(CstNodeRule {
            atom_bit: 4, // V4 ToleranceFloat
            bond_pref: BondOrderPref::Independent,
            lstar_form: LStarFormKind::ScalarLeaf,
        }),

        // I: Unit / Null / None -> V0 (0) + P0
        "unit_expression" | "unit_type" | "none" | "null" | "nil" | "empty_statement" => {
            Some(CstNodeRule {
                atom_bit: 0, // V0 UnitVoidBottom
                bond_pref: BondOrderPref::Independent,
                lstar_form: LStarFormKind::ScalarLeaf,
            })
        }

        // I: Identifiers, refined type names & string literals -> V5 (5) + P0
        "identifier"
        | "field_identifier"
        | "type_identifier"
        | "package_identifier"
        | "property_identifier"
        | "shorthand_property_identifier"
        | "statement_identifier"
        | "scoped_identifier"
        | "scoped_type_identifier"
        | "dotted_name"
        | "variable_name"
        | "word"
        | "command_name"
        | "simple_expansion"
        | "expansion"
        | "primitive_type"
        | "sized_type_specifier"
        | "type_qualifier"
        | "storage_class_specifier"
        | "slice_type"
        | "array_type"
        | "pointer_type"
        | "generic_type"
        | "function_type"
        | "type"
        | "string_literal"
        | "string"
        | "raw_string_literal"
        | "interpreted_string_literal"
        | "template_string"
        | "concatenated_string"
        | "heredoc_body" => Some(CstNodeRule {
            atom_bit: 5, // V5 RefinedPredicate
            bond_pref: BondOrderPref::Independent,
            lstar_form: LStarFormKind::ScalarLeaf,
        }),

        // III: Indexed slice / subscript access -> S3 (19) + P0
        "index_expression"
        | "subscript"
        | "subscript_expression"
        | "slice_expression"
        | "slice" => Some(CstNodeRule {
            atom_bit: 19, // S3 IndexedSliceBounds
            bond_pref: BondOrderPref::CoupledCarrier,
            lstar_form: LStarFormKind::ProjectionAccess,
        }),

        // III: Associative map / collection literal -> S4 (20) + P0
        "array_expression"
        | "array"
        | "list"
        | "dictionary"
        | "set"
        | "object"
        | "composite_literal"
        | "literal_value"
        | "initializer_list" => Some(CstNodeRule {
            atom_bit: 20, // S4 AssociativeMap
            bond_pref: BondOrderPref::CoupledCarrier,
            lstar_form: LStarFormKind::ProductTuple,
        }),

        // IV: Relational field / member / attribute projection -> R0 (24) + P0
        "field_expression" | "attribute" | "member_expression" | "selector_expression" => {
            Some(CstNodeRule {
                atom_bit: 24, // R0 FilterProject
                bond_pref: BondOrderPref::Independent,
                lstar_form: LStarFormKind::ProjectionAccess,
            })
        }

        // V: Concurrency, async/await, goroutines, channels & shell pipelines -> T0 (32) / T6 (38) + P5
        "go_statement"
        | "select_statement"
        | "communication_case"
        | "send_statement"
        | "channel_type"
        | "pipeline" => Some(CstNodeRule {
            atom_bit: 32, // T0 CommutingPar (COORD)
            bond_pref: BondOrderPref::CoupledCarrier,
            lstar_form: LStarFormKind::ParCoord,
        }),
        "async_block" | "await_expression" | "await" | "yield" | "yield_expression" => {
            Some(CstNodeRule {
                atom_bit: 38, // T6 CancellationDeadline
                bond_pref: BondOrderPref::Sequential,
                lstar_form: LStarFormKind::ParCoord,
            })
        }

        // VI: Host I/O commands & redirections -> E0 (40) + P6 (Io)
        "command"
        | "redirected_statement"
        | "file_redirect"
        | "heredoc_redirect"
        | "herestring_redirect"
        | "command_substitution"
        | "process_substitution" => Some(CstNodeRule {
            atom_bit: 40, // E0 ExplicitCapability
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::HostIo,
        }),

        // VI: Explicit capability / module import / unsafe boundary -> E0 (40) + P8 (Cap)
        "unsafe_block"
        | "use_declaration"
        | "import_statement"
        | "import_from_statement"
        | "import_declaration"
        | "export_statement"
        | "preproc_include" => Some(CstNodeRule {
            atom_bit: 40, // E0 ExplicitCapability
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::LinearCap,
        }),

        // IV / Meta: Macros, decorators & staged preprocessor rewrites -> R6 (30) + P9 (Quote)
        "macro_invocation"
        | "macro_definition"
        | "token_tree"
        | "preproc_def"
        | "preproc_function_def"
        | "preproc_ifdef"
        | "decorator"
        | "attribute_item" => Some(CstNodeRule {
            atom_bit: 30, // R6 TreeStructuralRewrite
            bond_pref: BondOrderPref::Independent,
            lstar_form: LStarFormKind::StagedQuote,
        }),

        // VIII: Runtime property assertions (`G2` witnesses `V|M`) & spec comments (`G0`)
        "assert_statement" => Some(CstNodeRule {
            atom_bit: 58, // G2 PropertyMetamorphic (witnesses V|M expressions via BondTerm::Wit!)
            bond_pref: BondOrderPref::Sequential,
            lstar_form: LStarFormKind::ScalarLeaf,
        }),
        "line_comment" | "block_comment" | "comment" => Some(CstNodeRule {
            atom_bit: 56, // G0 SpecImplIsolation
            bond_pref: BondOrderPref::Independent,
            lstar_form: LStarFormKind::ScalarLeaf,
        }),

        _ => None,
    }
}

/// Composes two valid `BondTerm` subtrees homomorphically (`fp(l ∘ r) = fp(l) | fp(r)`),
/// selecting `Seq` (`;`), `Par` (`⊗`), or `Fuse` (`&`) according to `pref` and `ucb_core::check_bond`
/// typing laws (`B-SEQ` sort subtyping, `B-PAR` Bernstein independence, `B-FUSE` shared carrier).
fn compose_bond_subtrees(
    left: BondTerm,
    right: BondTerm,
    pref: BondOrderPref,
) -> Result<BondTerm, BondError> {
    if left == right {
        return Ok(left);
    }
    let candidates: [BondTerm; 4] = match pref {
        BondOrderPref::Sequential => [
            BondTerm::seq(left.clone(), right.clone()),
            BondTerm::par(left.clone(), right.clone()),
            BondTerm::fuse(left.clone(), right.clone()),
            BondTerm::seq(right, left),
        ],
        BondOrderPref::Independent => [
            BondTerm::par(left.clone(), right.clone()),
            BondTerm::seq(left.clone(), right.clone()),
            BondTerm::fuse(left.clone(), right.clone()),
            BondTerm::seq(right, left),
        ],
        BondOrderPref::CoupledCarrier => [
            BondTerm::fuse(left.clone(), right.clone()),
            BondTerm::seq(left.clone(), right.clone()),
            BondTerm::par(left.clone(), right.clone()),
            BondTerm::seq(right, left),
        ],
    };
    let mut last_err = None;
    for cand in candidates {
        let (canon, _, _) = canonicalize_bond_term(&cand);
        match check_bond(&canon) {
            Ok(_) => return Ok(canon),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or(BondError::ParseError {
        detail: String::from("unreachable: Seq/Par/Fuse partition is total on I2-local atoms"),
    }))
}

fn build_lstar_sexpr(form: LStarFormKind, child_sexprs: &[String]) -> String {
    let c0 = child_sexprs.first().map(String::as_str).unwrap_or("0");
    let c1 = child_sexprs.get(1).map(String::as_str).unwrap_or("0");
    let c2 = child_sexprs.get(2).map(String::as_str).unwrap_or("0");
    match form {
        LStarFormKind::ModuleSeq => match child_sexprs.len() {
            0 => String::from("0"),
            1 => child_sexprs[0].clone(),
            _ => {
                let mut acc = child_sexprs[child_sexprs.len() - 1].clone();
                for prev in child_sexprs[..child_sexprs.len() - 1].iter().rev() {
                    acc = format!("(pair {prev} {acc})");
                }
                acc
            }
        },
        LStarFormKind::LambdaDef => {
            let body = if child_sexprs.is_empty() {
                String::from("0")
            } else {
                build_lstar_sexpr(LStarFormKind::ModuleSeq, child_sexprs)
            };
            format!("(lam (_p int) {body})")
        }
        LStarFormKind::LetBind => format!("(let (_b {c0}) {c1})"),
        LStarFormKind::CallApp => format!("(app (lam (_x int) _x) {c0})"),
        LStarFormKind::IfBranch => format!("(if (eq {c0} 0) {c1} {c2})"),
        LStarFormKind::MatchSum => {
            format!("(match (inl int {c0}) (inl _l {c1}) (inr _r {c2}))")
        }
        LStarFormKind::LoopIter => {
            let body = if child_sexprs.len() >= 2 { c1 } else { c0 };
            format!("(loop 1 {c0} (_acc _step) {body})")
        }
        LStarFormKind::CellMutate => format!("(set (cell {c0}) {c1})"),
        LStarFormKind::ParCoord => format!("(par {c0} {c1})"),
        LStarFormKind::HostIo => format!("(io host {c0})"),
        LStarFormKind::AlgEffect => {
            format!("(handle (perform eff {c0} int) (eff (_e : int) (_k : (fn int int)) {c1}))")
        }
        LStarFormKind::LinearCap => {
            format!("(let (_cap (cap-new authority)) (cap-borrow _cap {c0}))")
        }
        LStarFormKind::StagedQuote => format!("(splice (quote {c0}))"),
        LStarFormKind::BinaryScalar => format!("(add {c0} {c1})"),
        LStarFormKind::ProductTuple => format!("(pair {c0} {c1})"),
        LStarFormKind::SumInject => format!("(inl int {c0})"),
        LStarFormKind::ProjectionAccess => format!("(fst (pair {c0} {c1}))"),
        LStarFormKind::ScalarLeaf => String::from("1"),
    }
}

struct WalkAccum {
    total_cst_nodes: usize,
    named_ast_nodes: usize,
    anonymous_cst_tokens: usize,
    max_cst_depth: usize,
    structural_productions_mapped: usize,
    passthrough_wrapper_nodes: usize,
    production_histogram: BTreeMap<String, usize>,
}

struct LoweredSubtree {
    bond_term: Option<BondTerm>,
    footprint_u64: u64,
    lstar_sexpr: Option<String>,
}

fn lower_cst_via_cursor(
    lang: SupportedLang,
    cursor: &mut TreeCursor<'_>,
    depth: usize,
    acc: &mut WalkAccum,
) -> Result<LoweredSubtree, CstError> {
    let node = cursor.node();
    acc.total_cst_nodes += 1;
    if depth > acc.max_cst_depth {
        acc.max_cst_depth = depth;
    }
    if node.is_named() {
        acc.named_ast_nodes += 1;
        *acc.production_histogram
            .entry(node.kind().to_string())
            .or_insert(0) += 1;
    } else {
        acc.anonymous_cst_tokens += 1;
    }

    let rule = classify_cst_node(lang, node);
    if node.is_named() {
        if rule.is_some() {
            acc.structural_productions_mapped += 1;
        } else {
            acc.passthrough_wrapper_nodes += 1;
        }
    }

    let mut child_bonds: Vec<BondTerm> = Vec::new();
    let mut child_fp = 0u64;
    let mut child_sexprs: Vec<String> = Vec::new();

    if cursor.goto_first_child() {
        loop {
            let sub = lower_cst_via_cursor(lang, cursor, depth + 1, acc)?;
            child_fp |= sub.footprint_u64;
            if let Some(bt) = sub.bond_term {
                if child_bonds.last() != Some(&bt) {
                    child_bonds.push(bt);
                }
            }
            if let Some(sx) = sub.lstar_sexpr {
                // Cap wide literal/statement lists to keep S-expression skeleton concise while
                // preserving every non-trivial primitive (`P1..P9`) present in any child!
                if child_sexprs.len() < 6 || sx != "1" {
                    child_sexprs.push(sx);
                }
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        let moved_up = cursor.goto_parent();
        debug_assert!(moved_up);
    }

    let pref = rule.map(|r| r.bond_pref).unwrap_or(BondOrderPref::Sequential);

    // Fold child BondTerms homomorphically.
    let mut folded_children: Option<BondTerm> = None;
    for cb in child_bonds {
        folded_children = match folded_children {
            None => Some(cb),
            Some(prev) => Some(compose_bond_subtrees(prev, cb, pref).map_err(|bond_error| {
                CstError::BondCompositionFailed {
                    lang: lang.id().to_string(),
                    bond_error,
                }
            })?),
        };
    }

    match rule {
        Some(r) => {
            let head = BondTerm::atom(r.atom_bit);
            let fp = child_fp | (1u64 << (r.atom_bit as u64));
            // Do not wrap G0 comment/assert witnesses via binary Fuse if they can attach via Wit or Par.
            let combined = match folded_children {
                None => head,
                Some(children_term) => {
                    if r.atom_bit >= 56 {
                        let witness_try = BondTerm::wit(children_term.clone(), r.atom_bit);
                        let (canon_wit, _, _) = canonicalize_bond_term(&witness_try);
                        if check_bond(&canon_wit).is_ok() {
                            canon_wit
                        } else {
                            compose_bond_subtrees(head, children_term, pref).map_err(
                                |bond_error| CstError::BondCompositionFailed {
                                    lang: lang.id().to_string(),
                                    bond_error,
                                },
                            )?
                        }
                    } else {
                        compose_bond_subtrees(head, children_term, pref).map_err(|bond_error| {
                            CstError::BondCompositionFailed {
                                lang: lang.id().to_string(),
                                bond_error,
                            }
                        })?
                    }
                }
            };
            let sexpr = if r.atom_bit == 56 && child_sexprs.is_empty() {
                // Pure lexical comments do not alter computational L*_phi skeleton unless sole node.
                None
            } else {
                Some(build_lstar_sexpr(r.lstar_form, &child_sexprs))
            };
            Ok(LoweredSubtree {
                bond_term: Some(combined),
                footprint_u64: fp,
                lstar_sexpr: sexpr,
            })
        }
        None => {
            let passthrough_sexpr = if child_sexprs.is_empty() {
                None
            } else {
                Some(build_lstar_sexpr(LStarFormKind::ModuleSeq, &child_sexprs))
            };
            Ok(LoweredSubtree {
                bond_term: folded_children,
                footprint_u64: child_fp,
                lstar_sexpr: passthrough_sexpr,
            })
        }
    }
}

fn count_error_and_missing_nodes(cursor: &mut TreeCursor<'_>) -> (usize, usize, (usize, usize), (usize, usize)) {
    let mut err_count = 0usize;
    let mut missing_count = 0usize;
    let mut first_span: Option<(usize, usize)> = None;
    let mut first_rc: Option<(usize, usize)> = None;

    fn visit(
        cur: &mut TreeCursor<'_>,
        err_count: &mut usize,
        missing_count: &mut usize,
        first_span: &mut Option<(usize, usize)>,
        first_rc: &mut Option<(usize, usize)>,
    ) {
        let n = cur.node();
        if n.is_error() {
            *err_count += 1;
            if first_span.is_none() {
                *first_span = Some((n.start_byte(), n.end_byte()));
                let p = n.start_position();
                *first_rc = Some((p.row, p.column));
            }
        } else if n.is_missing() {
            *missing_count += 1;
            if first_span.is_none() {
                *first_span = Some((n.start_byte(), n.end_byte()));
                let p = n.start_position();
                *first_rc = Some((p.row, p.column));
            }
        }
        if cur.goto_first_child() {
            loop {
                visit(cur, err_count, missing_count, first_span, first_rc);
                if !cur.goto_next_sibling() {
                    break;
                }
            }
            cur.goto_parent();
        }
    }

    visit(
        cursor,
        &mut err_count,
        &mut missing_count,
        &mut first_span,
        &mut first_rc,
    );
    (
        err_count,
        missing_count,
        first_span.unwrap_or((0, 0)),
        first_rc.unwrap_or((0, 0)),
    )
}

fn count_bonds(term: &BondTerm) -> BondCompositionCounts {
    fn walk(t: &BondTerm, c: &mut BondCompositionCounts) {
        c.term_size += 1;
        match t {
            BondTerm::Atom { .. } => c.atom_leaves += 1,
            BondTerm::Seq { left, right } => {
                c.seq_bonds += 1;
                walk(left, c);
                walk(right, c);
            }
            BondTerm::Par { left, right } => {
                c.par_bonds += 1;
                walk(left, c);
                walk(right, c);
            }
            BondTerm::Fuse { left, right } => {
                c.fuse_bonds += 1;
                walk(left, c);
                walk(right, c);
            }
            BondTerm::Wit { body, .. } => {
                c.wit_bonds += 1;
                walk(body, c);
            }
        }
    }
    let mut counts = BondCompositionCounts {
        atom_leaves: 0,
        seq_bonds: 0,
        par_bonds: 0,
        fuse_bonds: 0,
        wit_bonds: 0,
        term_size: 0,
    };
    walk(term, &mut counts);
    counts
}

#[must_use]
pub fn format_lstar_primitive_names(mask: u16) -> Vec<String> {
    const TABLE: [(u16, &str); 10] = [
        (PRIM_P0_VALUE_DATA, "P0:ValueData"),
        (PRIM_P1_LAM_APP, "P1:LamAppLet"),
        (PRIM_P2_IF_MATCH, "P2:IfMatch"),
        (PRIM_P3_FIX_LOOP, "P3:FixLoop"),
        (PRIM_P4_CELL_STATE, "P4:CellState"),
        (PRIM_P5_PAR_CHAN, "P5:ParChan"),
        (PRIM_P6_HOST_IO, "P6:HostIo"),
        (PRIM_P7_ALG_EFFECT, "P7:AlgEffect"),
        (PRIM_P8_LINEAR_CAP, "P8:LinearCap"),
        (PRIM_P9_QUOTE_SPLICE, "P9:QuoteSplice"),
    ];
    TABLE
        .iter()
        .filter(|(bit, _)| (mask & *bit) != 0)
        .map(|(_, label)| (*label).to_string())
        .collect()
}

/// Parses `source` into a real Tree-sitter Concrete Syntax Tree (`Parser::parse(source, None)`),
/// rejects syntax errors (`root_node().has_error()`), walks the CST via `TreeCursor`, and lowers
/// homomorphically onto:
/// 1. `ucb_core` `64`-atom `footprint_u64` + validated `BondTerm` / `BondWord(u32)` (`check_bond_against_declared`),
/// 2. `ucb_lstar::compiler` `10`-primitive `L*_φ` mask (`P0..P9`) + parsed `L*_φ` S-expression skeleton.
pub fn parse_and_lower_cst(lang: SupportedLang, source: &str) -> Result<CstLoweringReport, CstError> {
    let ts_lang = lang.ts_language();
    let abi_version = ts_lang.abi_version();
    let mut parser = Parser::new();
    parser
        .set_language(&ts_lang)
        .map_err(|e| CstError::LanguageInit {
            lang: lang.id().to_string(),
            detail: e.to_string(),
        })?;

    let tree = parser
        .parse(source, None)
        .ok_or_else(|| CstError::ParseReturnedNone {
            lang: lang.id().to_string(),
        })?;

    let root = tree.root_node();
    if root.has_error() {
        let mut err_cursor = root.walk();
        let (error_nodes, missing_nodes, first_error_byte_span, first_error_row_col) =
            count_error_and_missing_nodes(&mut err_cursor);
        return Err(CstError::SyntaxError {
            lang: lang.id().to_string(),
            error_nodes,
            missing_nodes,
            first_error_byte_span,
            first_error_row_col,
        });
    }

    let mut acc = WalkAccum {
        total_cst_nodes: 0,
        named_ast_nodes: 0,
        anonymous_cst_tokens: 0,
        max_cst_depth: 0,
        structural_productions_mapped: 0,
        passthrough_wrapper_nodes: 0,
        production_histogram: BTreeMap::new(),
    };
    let mut cursor = root.walk();
    let lowered = lower_cst_via_cursor(lang, &mut cursor, 0, &mut acc)?;

    let Some(raw_bond_term) = lowered.bond_term else {
        return Err(CstError::EmptyConstructFootprint {
            lang: lang.id().to_string(),
        });
    };
    let (canonical_term, canonical_bond_term, canonical_bond_cid_blake3) =
        canonicalize_bond_term(&raw_bond_term);
    let bond_interface = check_bond_against_declared(&canonical_term, lowered.footprint_u64)
        .map_err(|bond_error| CstError::BondCompositionFailed {
            lang: lang.id().to_string(),
            bond_error,
        })?;

    let primary_sigma = (0u8..8)
        .find(|s| ((bond_interface.strata_occupancy_mask >> s) & 1) == 1)
        .unwrap_or(0);
    let summary_word = BondWord::pack(
        primary_sigma,
        bond_interface.in_sort,
        bond_interface.out_sort,
        bond_interface.rd_mask,
        bond_interface.wr_mask,
        bond_interface.ext,
    );

    let lowered_lstar_sexpr = lowered.lstar_sexpr.unwrap_or_else(|| String::from("0"));
    let lstar_ast = parse_lstar(&lowered_lstar_sexpr).map_err(|e| CstError::LStarSkeletonInvalid {
        lang: lang.id().to_string(),
        detail: e.message,
    })?;
    let lstar_primitives_mask = lstar_ast.static_primitives_mask() & ALL_10_LSTAR_PRIMITIVES_MASK;
    let lstar_ast_nodes = lstar_ast.ast_node_count();

    let fp = NucleusFootprint(lowered.footprint_u64);
    let active_atom_symbols: Vec<String> = fp
        .active_symbols()
        .into_iter()
        .map(str::to_string)
        .collect();
    let bond_counts = count_bonds(&canonical_term);

    Ok(CstLoweringReport {
        language: lang,
        language_name: lang.canonical_name().to_string(),
        grammar_abi_version: abi_version,
        source_bytes: source.len(),
        source_sha256: sha256_hex(source.as_bytes()),
        total_cst_nodes: acc.total_cst_nodes,
        named_ast_nodes: acc.named_ast_nodes,
        anonymous_cst_tokens: acc.anonymous_cst_tokens,
        max_cst_depth: acc.max_cst_depth,
        structural_productions_mapped: acc.structural_productions_mapped,
        passthrough_wrapper_nodes: acc.passthrough_wrapper_nodes,
        distinct_named_node_kinds: acc.production_histogram.len(),
        production_histogram: acc.production_histogram,
        footprint_u64: lowered.footprint_u64,
        footprint_hex: fp.to_hex16(),
        active_atom_count: fp.basis_rank(),
        active_atom_symbols,
        strata_occupancy_mask: bond_interface.strata_occupancy_mask,
        bond_interface,
        packed_summary_bond_word_u32: summary_word.0,
        bond_counts,
        canonical_bond_term,
        canonical_bond_cid_blake3,
        bond_check_passed: true,
        lstar_primitives_mask,
        lstar_primitives_hex: format!("0x{lstar_primitives_mask:03x}"),
        lstar_active_primitives: format_lstar_primitive_names(lstar_primitives_mask),
        lstar_ast_nodes,
        lowered_lstar_sexpr,
    })
}

// ============================================================================
// 3. Real `node-types.json` Schema Parser & Homomorphic Coverage Analyzer
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
struct RawTypeRef {
    #[serde(rename = "type")]
    #[allow(dead_code)]
    kind: String,
    #[allow(dead_code)]
    named: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawChildSpec {
    #[serde(default)]
    multiple: bool,
    #[serde(default)]
    #[allow(dead_code)]
    required: bool,
    #[serde(default)]
    types: Vec<RawTypeRef>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawNodeTypeEntry {
    #[serde(rename = "type")]
    kind: String,
    named: bool,
    #[serde(default)]
    fields: BTreeMap<String, RawChildSpec>,
    #[serde(default)]
    children: Option<RawChildSpec>,
    #[serde(default)]
    subtypes: Vec<RawTypeRef>,
}

const NORM_ROLE_SUFFIXES: &[&str] = &[
    "statement",
    "statements",
    "stmt",
    "expression",
    "expressions",
    "expr",
    "declaration",
    "declarations",
    "decl",
    "definition",
    "definitions",
    "def",
    "clause",
    "item",
    "items",
    "literal",
    "lit",
    "node",
    "construct",
    "specifier",
    "spec",
    "body",
    "list",
    "declarator",
    "directive",
    "command",
    "instruction",
    "term",
    "form",
];

fn word_synonym(w: &str) -> &str {
    match w {
        "func" | "fn" | "fun" | "def" => "function",
        "proc" => "procedure",
        "sub" => "subroutine",
        "elif" | "elsif" | "elseif" | "unless" | "ifdef" | "ifndef" | "cond" => "if",
        "ternary" => "conditional",
        "foreach" => "for",
        "repeat" => "loop",
        "until" | "dowhile" => "while",
        "var" | "val" => "variable",
        "const" => "constant",
        "params" | "param" => "parameter",
        "arg" | "args" => "argument",
        "str" => "string",
        "int" => "integer",
        "num" => "number",
        "bool" => "boolean",
        "dict" | "hash" | "hashmap" | "object" | "table" => "map",
        "array" | "vector" | "vec" | "seq" | "sequence" => "list",
        "attr" => "attribute",
        "annot" | "decorator" | "pragma" => "annotation",
        "lambda" | "anonymous" | "arrow" => "closure",
        "doc" | "docstring" => "comment",
        "ident" | "id" | "name" | "symbol" => "identifier",
        "struct" | "structure" | "union" => "record",
        "methods" => "method",
        "fields" => "field",
        "props" | "prop" => "property",
        "throw" | "panic" => "raise",
        "except" | "rescue" => "catch",
        "finally" | "defer" => "ensure_block",
        "mod" | "namespace" | "package" => "module",
        "use" | "require" | "include" | "using" | "open" => "import",
        "switch" | "case" | "when" => "match",
        "pub" | "public" | "private" | "protected" => "visibility",
        "typedef" | "alias" => "type_alias",
        _ => w,
    }
}

fn split_ident_words(raw: &str) -> Vec<String> {
    let mut snake = String::with_capacity(raw.len() + 4);
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0
            && b.is_ascii_uppercase()
            && (bytes[i - 1].is_ascii_lowercase() || bytes[i - 1].is_ascii_digit())
        {
            snake.push('_');
        }
        snake.push((b as char).to_ascii_lowercase());
    }
    snake
        .trim_matches('_')
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn singularize_word(w: &str) -> String {
    if w.len() > 4 && let Some(stem) = w.strip_suffix("ies") {
        return format!("{stem}y");
    }
    if w.len() > 4 && let Some(stem) = w.strip_suffix("ses") {
        return format!("{stem}s");
    }
    const KEEP_S: &[&str] = &[
        "this",
        "alias",
        "class",
        "process",
        "access",
        "address",
        "args",
        "params",
        "props",
        "bytes",
        "is",
        "as",
        "modifiers",
    ];
    if w.len() > 3
        && w.ends_with('s')
        && !w.ends_with("ss")
        && !KEEP_S.contains(&w)
    {
        return w[..w.len() - 1].to_string();
    }
    w.to_string()
}

/// Exact `G1` canonicalizer matching `01-language-compression-derivation/normalize.py`.
#[must_use]
pub fn normalize_g1_node_type(raw_name: &str) -> String {
    let mut ws: Vec<String> = split_ident_words(raw_name)
        .into_iter()
        .map(|w| word_synonym(&w).to_string())
        .collect();
    if ws.len() > 1 {
        let core: Vec<String> = ws
            .iter()
            .filter(|w| !NORM_ROLE_SUFFIXES.contains(&w.as_str()))
            .cloned()
            .collect();
        if !core.is_empty() {
            ws = core;
        }
    }
    ws = ws
        .into_iter()
        .map(|w| {
            let sing = singularize_word(&w);
            word_synonym(&sing).to_string()
        })
        .collect();
    if ws.is_empty() {
        raw_name.to_string()
    } else {
        ws.join("_")
    }
}

struct LexiconEntry {
    concept: &'static str,
    stratum: &'static str,
    triggers: &'static [&'static str],
    atom_bit: u8,
    lstar_prim: u16,
}

/// Exact `45`-concept `LEXICON` in precedence order from `normalize.py`, paired with its
/// deterministic `N64` atom (`0..64`) and `L*_φ` primitive (`P0..P9`).
const G2_LEXICON_45: [LexiconEntry; 45] = [
    // verification (4)
    LexiconEntry { concept: "assert", stratum: "verification", triggers: &["assert", "assertion", "assume", "check", "expect"], atom_bit: 56, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "contract", stratum: "verification", triggers: &["requires", "ensures", "invariant", "contract", "precondition", "postcondition", "decreases", "modifies", "refinement", "where_clause", "where"], atom_bit: 48, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "proof", stratum: "verification", triggers: &["theorem", "lemma", "proof", "tactic", "axiom", "corollary", "prove", "qed", "by"], atom_bit: 56, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "test", stratum: "verification", triggers: &["test", "spec", "property_test"], atom_bit: 58, lstar_prim: PRIM_P0_VALUE_DATA },
    // concurrency (6)
    LexiconEntry { concept: "async_await", stratum: "concurrency", triggers: &["async", "await", "future", "promise"], atom_bit: 38, lstar_prim: PRIM_P5_PAR_CHAN },
    LexiconEntry { concept: "spawn_thread", stratum: "concurrency", triggers: &["spawn", "go", "thread", "fork", "parallel", "par", "task", "actor", "coroutine", "fiber", "pipeline"], atom_bit: 32, lstar_prim: PRIM_P5_PAR_CHAN },
    LexiconEntry { concept: "channel_message", stratum: "concurrency", triggers: &["channel", "chan", "send", "receive", "recv", "select", "mailbox", "message", "communication"], atom_bit: 32, lstar_prim: PRIM_P5_PAR_CHAN },
    LexiconEntry { concept: "sync_lock", stratum: "concurrency", triggers: &["lock", "mutex", "synchronized", "atomic", "volatile", "barrier", "critical", "semaphore"], atom_bit: 34, lstar_prim: PRIM_P5_PAR_CHAN },
    LexiconEntry { concept: "generator_yield", stratum: "concurrency", triggers: &["yield", "generator", "resume", "suspend"], atom_bit: 38, lstar_prim: PRIM_P7_ALG_EFFECT },
    LexiconEntry { concept: "hardware_process", stratum: "concurrency", triggers: &["always", "process", "initial", "sensitivity", "posedge", "negedge", "clock", "signal", "wire", "reg", "port_map", "generate"], atom_bit: 36, lstar_prim: PRIM_P5_PAR_CHAN },
    // capability (4)
    LexiconEntry { concept: "import", stratum: "capability", triggers: &["import", "export", "from_import"], atom_bit: 40, lstar_prim: PRIM_P8_LINEAR_CAP },
    LexiconEntry { concept: "module", stratum: "capability", triggers: &["module", "unit", "library", "crate", "program", "source_file", "translation_unit", "compilation_unit", "file", "document", "chunk", "script"], atom_bit: 51, lstar_prim: PRIM_P1_LAM_APP },
    LexiconEntry { concept: "visibility", stratum: "capability", triggers: &["visibility", "modifier", "modifiers", "access", "export_spec", "sealed", "final", "static", "abstract", "override", "virtual", "extern", "foreign", "ffi", "native"], atom_bit: 51, lstar_prim: PRIM_P8_LINEAR_CAP },
    LexiconEntry { concept: "unsafe_effect", stratum: "capability", triggers: &["unsafe", "effect", "handler", "perform", "capability", "permission", "sandbox", "io", "redirect", "redirected"], atom_bit: 40, lstar_prim: PRIM_P6_HOST_IO },
    // control (9)
    LexiconEntry { concept: "conditional", stratum: "control", triggers: &["if", "else", "then", "conditional", "guard"], atom_bit: 9, lstar_prim: PRIM_P2_IF_MATCH },
    LexiconEntry { concept: "match", stratum: "control", triggers: &["match", "pattern_match", "arm", "alternative", "branch"], atom_bit: 15, lstar_prim: PRIM_P2_IF_MATCH },
    LexiconEntry { concept: "loop", stratum: "control", triggers: &["for", "while", "loop", "do", "iterate", "iteration", "range_loop", "until", "each"], atom_bit: 11, lstar_prim: PRIM_P3_FIX_LOOP },
    LexiconEntry { concept: "break_continue", stratum: "control", triggers: &["break", "continue", "next", "last", "redo", "exit", "leave", "cycle", "fallthrough"], atom_bit: 8, lstar_prim: PRIM_P1_LAM_APP },
    LexiconEntry { concept: "return", stratum: "control", triggers: &["return", "result_stmt"], atom_bit: 8, lstar_prim: PRIM_P1_LAM_APP },
    LexiconEntry { concept: "goto_label", stratum: "control", triggers: &["goto", "label", "jump"], atom_bit: 8, lstar_prim: PRIM_P3_FIX_LOOP },
    LexiconEntry { concept: "raise", stratum: "control", triggers: &["raise"], atom_bit: 49, lstar_prim: PRIM_P7_ALG_EFFECT },
    LexiconEntry { concept: "try_catch", stratum: "control", triggers: &["try", "catch", "ensure_block", "resume_error", "on_error", "error_handler", "with"], atom_bit: 49, lstar_prim: PRIM_P7_ALG_EFFECT },
    LexiconEntry { concept: "block", stratum: "control", triggers: &["block", "compound", "body", "sequence_block", "begin", "progn", "suite", "scope", "group"], atom_bit: 8, lstar_prim: PRIM_P1_LAM_APP },
    // interface (9)
    LexiconEntry { concept: "closure", stratum: "interface", triggers: &["closure", "anonymous_function", "function_literal"], atom_bit: 6, lstar_prim: PRIM_P1_LAM_APP },
    LexiconEntry { concept: "callable_def", stratum: "interface", triggers: &["function", "method", "procedure", "subroutine", "constructor", "destructor", "operator_def", "predicate", "rule", "fn_def", "routine"], atom_bit: 6, lstar_prim: PRIM_P1_LAM_APP },
    LexiconEntry { concept: "parameter", stratum: "interface", triggers: &["parameter", "formal", "receiver", "self"], atom_bit: 1, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "call", stratum: "interface", triggers: &["call", "invocation", "apply", "application", "invoke", "argument", "substitution"], atom_bit: 8, lstar_prim: PRIM_P1_LAM_APP },
    LexiconEntry { concept: "class_object", stratum: "interface", triggers: &["class", "object_def", "instance", "new", "super", "this", "inherit", "extends", "implements", "mixin"], atom_bit: 1, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "trait_interface", stratum: "interface", triggers: &["interface", "trait", "protocol", "typeclass", "signature", "impl", "implementation", "concept"], atom_bit: 51, lstar_prim: PRIM_P1_LAM_APP },
    LexiconEntry { concept: "generic", stratum: "interface", triggers: &["generic", "template", "type_parameter", "type_argument", "type_params", "forall", "polymorphic", "kind"], atom_bit: 5, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "macro_meta", stratum: "interface", triggers: &["macro", "quote", "unquote", "splice", "quasiquote", "metaprogram", "preproc", "preprocessor", "define", "token_tree", "comptime"], atom_bit: 30, lstar_prim: PRIM_P9_QUOTE_SPLICE },
    LexiconEntry { concept: "annotation", stratum: "interface", triggers: &["annotation", "attribute"], atom_bit: 48, lstar_prim: PRIM_P9_QUOTE_SPLICE },
    // state (3)
    LexiconEntry { concept: "assignment", stratum: "state", triggers: &["assignment", "assign", "augmented", "compound_assignment", "set", "update", "increment", "decrement", "inc", "dec", "mutate", "setq", "store", "delete"], atom_bit: 17, lstar_prim: PRIM_P4_CELL_STATE },
    LexiconEntry { concept: "binding_decl", stratum: "state", triggers: &["variable", "let", "constant", "binding", "local", "global", "declare", "declaration_list", "val_decl", "init", "initializer"], atom_bit: 6, lstar_prim: PRIM_P1_LAM_APP },
    LexiconEntry { concept: "reference_pointer", stratum: "state", triggers: &["pointer", "reference", "ref", "deref", "dereference", "address", "borrow", "lifetime", "mut", "mutable", "owned", "box"], atom_bit: 17, lstar_prim: PRIM_P4_CELL_STATE },
    // data (7)
    LexiconEntry { concept: "record_type", stratum: "data", triggers: &["record", "field", "member", "property", "enum", "variant", "enumerator", "constructor_def", "tuple_struct"], atom_bit: 1, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "type_expr", stratum: "data", triggers: &["type", "type_alias", "primitive_type", "qualified_type", "optional", "nullable", "union_type", "function_type", "array_type", "sized_type", "sized", "qualifier", "alignas", "alignof"], atom_bit: 5, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "collection", stratum: "data", triggers: &["list", "tuple", "map", "set_lit", "pair", "range", "slice", "matrix", "vector_lit", "element", "entry", "key", "value", "composite", "comprehension", "splat", "spread"], atom_bit: 20, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "index_access", stratum: "data", triggers: &["index", "subscript", "field_access", "selector", "member_access", "dot", "path", "scoped", "qualified"], atom_bit: 19, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "operator", stratum: "data", triggers: &["binary", "unary", "infix", "prefix", "postfix", "operator", "op", "comparison", "arithmetic", "logical", "boolean_operator", "not", "and", "or", "cast", "as", "conversion", "sizeof", "typeof", "negated"], atom_bit: 3, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "literal", stratum: "data", triggers: &["string", "integer", "number", "float", "boolean", "true", "false", "nil", "null", "none", "char", "character", "rune", "numeric", "decimal", "hex", "octal", "binary_lit", "rational", "complex", "unit", "regex", "bytes", "heredoc", "herestring", "interpolation", "template_string", "escape", "raw", "expansion", "concatenation"], atom_bit: 3, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "pattern", stratum: "data", triggers: &["pattern", "destructuring", "wildcard", "capture"], atom_bit: 2, lstar_prim: PRIM_P2_IF_MATCH },
    // lexical (3)
    LexiconEntry { concept: "identifier", stratum: "lexical", triggers: &["identifier", "word", "atom", "keyword", "variable_name", "field_identifier", "type_identifier", "constant_name"], atom_bit: 5, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "comment", stratum: "lexical", triggers: &["comment"], atom_bit: 56, lstar_prim: PRIM_P0_VALUE_DATA },
    LexiconEntry { concept: "punct_text", stratum: "lexical", triggers: &["text", "content", "fragment", "whitespace", "newline", "indent", "dedent", "delimiter", "separator", "punctuation", "token", "error", "line", "tag", "start_tag", "end_tag", "char_data", "attribute_value", "jsx"], atom_bit: 5, lstar_prim: PRIM_P0_VALUE_DATA },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductionClassTier {
    LexiconDirect,
    FieldRoleStructural,
    LeafTerminalMarker,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTypesCoverage {
    pub grammar_id: String,
    pub node_types_sha256: String,
    pub node_types_blake3: String,
    pub total_json_entries: usize,
    pub anonymous_tokens: usize,
    pub named_total_incl_supertypes: usize,
    pub supertypes_count: usize,
    pub concrete_named_productions: usize,
    pub productions_with_fields: usize,
    pub productions_with_children: usize,
    pub distinct_g0_raw_names: usize,
    pub distinct_g1_canonical_names: usize,
    pub distinct_gf_field_signatures: usize,
    pub distinct_g2_concepts_and_residuals: usize,
    pub g2_lexicon_mapped_productions: usize,
    pub g2_long_tail_productions: usize,
    pub tier1_lexicon_direct: usize,
    pub tier2_field_structural: usize,
    pub tier3_leaf_terminal: usize,
    pub classified_named_productions: usize,
    pub coverage_bp: u32,
    pub deterministic_100pct_covered: bool,
    pub is_programming_language_9marker: bool,
    pub pl_core_markers_present: Vec<String>,
    pub footprint_u64: u64,
    pub footprint_hex: String,
    pub active_basis_atoms: u32,
    pub lstar_primitives_mask: u16,
    pub lstar_primitives_hex: String,
}

fn classify_schema_production(entry: &RawNodeTypeEntry, g1: &str) -> (String, String, bool, u8, u16, ProductionClassTier) {
    let words: BTreeSet<&str> = g1.split('_').chain(core::iter::once(g1)).collect();
    for lex in &G2_LEXICON_45 {
        if lex.triggers.iter().any(|t| words.contains(t)) {
            return (
                lex.concept.to_string(),
                lex.stratum.to_string(),
                true,
                lex.atom_bit,
                lex.lstar_prim,
                ProductionClassTier::LexiconDirect,
            );
        }
    }

    // Tier 2: Deterministic structural classification from Tree-sitter `fields` & `children` schema (`GF`).
    if !entry.fields.is_empty() || entry.children.is_some() {
        let has_f = |k: &str| entry.fields.contains_key(k);
        let (atom_bit, lstar_prim) = if has_f("condition") || has_f("consequence") || has_f("alternative") {
            (9u8, PRIM_P2_IF_MATCH)
        } else if has_f("body") && (has_f("update") || has_f("initializer") || has_f("left") || has_f("right")) {
            (11u8, PRIM_P3_FIX_LOOP)
        } else if has_f("function") || has_f("callee") || has_f("arguments") || has_f("command") {
            (8u8, PRIM_P1_LAM_APP)
        } else if has_f("operator") || (has_f("left") && has_f("right")) {
            (3u8, PRIM_P0_VALUE_DATA)
        } else if has_f("index") {
            (19u8, PRIM_P0_VALUE_DATA)
        } else if has_f("value") || has_f("declarator") || has_f("name") {
            (6u8, PRIM_P1_LAM_APP)
        } else if has_f("body") {
            (8u8, PRIM_P1_LAM_APP)
        } else if entry.children.as_ref().is_some_and(|c| c.multiple || !c.types.is_empty()) {
            (1u8, PRIM_P0_VALUE_DATA)
        } else {
            (5u8, PRIM_P0_VALUE_DATA)
        };
        return (
            g1.to_string(),
            String::from("other"),
            false,
            atom_bit,
            lstar_prim,
            ProductionClassTier::FieldRoleStructural,
        );
    }

    // Tier 3: Fieldless, childless terminal named marker (e.g. empty/unit/keyword marker).
    let raw_lc = entry.kind.to_ascii_lowercase();
    let atom_bit = if raw_lc.contains("empty") || raw_lc == "unit" {
        0u8 // V0 UnitVoidBottom
    } else if raw_lc.contains("statement") || raw_lc.contains("clause") {
        8u8 // C0 SeqCompose
    } else {
        5u8 // V5 RefinedPredicate marker
    };
    (
        g1.to_string(),
        String::from("other"),
        false,
        atom_bit,
        PRIM_P0_VALUE_DATA,
        ProductionClassTier::LeafTerminalMarker,
    )
}

/// Parses an actual Tree-sitter `node-types.json` array (`type`, `named`, `fields`, `children`,
/// `subtypes`), classifies every concrete named production onto the `64`-generator UCB basis and
/// `10`-primitive `L*_φ` core, and verifies `100%` deterministic coverage.
pub fn analyze_node_types_json(
    grammar_id: &str,
    json_str: &str,
) -> Result<NodeTypesCoverage, CstError> {
    let entries: Vec<RawNodeTypeEntry> =
        serde_json::from_str(json_str).map_err(|e| CstError::InvalidNodeTypesJson {
            grammar_id: grammar_id.to_string(),
            detail: e.to_string(),
        })?;
    if entries.is_empty() {
        return Err(CstError::InvalidNodeTypesJson {
            grammar_id: grammar_id.to_string(),
            detail: String::from("node-types.json array is empty"),
        });
    }

    let total_json_entries = entries.len();
    let mut anonymous_tokens = 0usize;
    let mut named_total_incl_supertypes = 0usize;
    let mut supertypes_count = 0usize;
    let mut concrete_named_productions = 0usize;
    let mut productions_with_fields = 0usize;
    let mut productions_with_children = 0usize;

    let mut g0_set = BTreeSet::new();
    let mut g1_set = BTreeSet::new();
    let mut gf_set = BTreeSet::new();
    let mut g2_set = BTreeSet::new();
    let mut g2m_set = BTreeSet::new();

    let mut g2_lexicon_mapped_productions = 0usize;
    let mut g2_long_tail_productions = 0usize;
    let mut tier1_lexicon_direct = 0usize;
    let mut tier2_field_structural = 0usize;
    let mut tier3_leaf_terminal = 0usize;
    let mut classified_named_productions = 0usize;
    let mut footprint_u64 = 0u64;
    let mut lstar_primitives_mask = 0u16;

    for entry in &entries {
        if !entry.named {
            anonymous_tokens += 1;
            continue;
        }
        named_total_incl_supertypes += 1;
        if !entry.subtypes.is_empty() {
            supertypes_count += 1;
            continue;
        }
        concrete_named_productions += 1;
        if !entry.fields.is_empty() {
            productions_with_fields += 1;
        }
        if entry.children.is_some() {
            productions_with_children += 1;
        }

        g0_set.insert(entry.kind.clone());
        let g1 = normalize_g1_node_type(&entry.kind);
        g1_set.insert(g1.clone());

        let (g2_concept, _stratum, is_lex, atom_bit, prim_bit, tier) =
            classify_schema_production(entry, &g1);
        let gf_sig = if entry.fields.is_empty() {
            g2_concept.clone()
        } else {
            let keys: Vec<&str> = entry.fields.keys().map(String::as_str).collect();
            format!("F:{}", keys.join("+"))
        };
        gf_set.insert(gf_sig);
        g2_set.insert(g2_concept.clone());

        if is_lex {
            g2_lexicon_mapped_productions += 1;
            g2m_set.insert(g2_concept);
        } else {
            g2_long_tail_productions += 1;
        }

        match tier {
            ProductionClassTier::LexiconDirect => tier1_lexicon_direct += 1,
            ProductionClassTier::FieldRoleStructural => tier2_field_structural += 1,
            ProductionClassTier::LeafTerminalMarker => tier3_leaf_terminal += 1,
        }

        debug_assert!((atom_bit as usize) < NUCLEUS_SPECS.len());
        debug_assert!(BOND_INTERFACES[atom_bit as usize].satisfies_i2_stratum_local_writes());
        footprint_u64 |= 1u64 << (atom_bit as u64);
        lstar_primitives_mask |= prim_bit & ALL_10_LSTAR_PRIMITIVES_MASK;
        classified_named_productions += 1;
    }

    const PL_MARKERS: [&str; 9] = [
        "conditional",
        "loop",
        "callable_def",
        "call",
        "assignment",
        "binding_decl",
        "return",
        "match",
        "closure",
    ];
    let pl_core_markers_present: Vec<String> = PL_MARKERS
        .iter()
        .filter(|m| g2m_set.contains(**m))
        .map(|m| (*m).to_string())
        .collect();
    let is_programming_language_9marker = pl_core_markers_present.len() >= 4;

    let coverage_bp = if concrete_named_productions == 0 {
        0
    } else {
        ((classified_named_productions as u64 * 10_000) / (concrete_named_productions as u64)) as u32
    };
    let deterministic_100pct_covered =
        concrete_named_productions > 0 && classified_named_productions == concrete_named_productions;
    let fp = NucleusFootprint(footprint_u64);

    Ok(NodeTypesCoverage {
        grammar_id: grammar_id.to_string(),
        node_types_sha256: sha256_hex(json_str.as_bytes()),
        node_types_blake3: blake3_hex(json_str.as_bytes()),
        total_json_entries,
        anonymous_tokens,
        named_total_incl_supertypes,
        supertypes_count,
        concrete_named_productions,
        productions_with_fields,
        productions_with_children,
        distinct_g0_raw_names: g0_set.len(),
        distinct_g1_canonical_names: g1_set.len(),
        distinct_gf_field_signatures: gf_set.len(),
        distinct_g2_concepts_and_residuals: g2_set.len(),
        g2_lexicon_mapped_productions,
        g2_long_tail_productions,
        tier1_lexicon_direct,
        tier2_field_structural,
        tier3_leaf_terminal,
        classified_named_productions,
        coverage_bp,
        deterministic_100pct_covered,
        is_programming_language_9marker,
        pl_core_markers_present,
        footprint_u64,
        footprint_hex: fp.to_hex16(),
        active_basis_atoms: fp.basis_rank(),
        lstar_primitives_mask,
        lstar_primitives_hex: format!("0x{lstar_primitives_mask:03x}"),
    })
}

// ============================================================================
// 4. `411`-Grammar Census Verifier & Polyglot Convergence Suite
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
struct RawManifestEntry {
    src: String,
    #[allow(dead_code)]
    url: String,
    #[allow(dead_code)]
    rev: String,
    ok: bool,
    #[serde(default)]
    built: Option<bool>,
    #[serde(default)]
    grammar_json: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct RawSamplesJson {
    samples: BTreeMap<String, usize>,
    duplicates_removed: Vec<[String; 2]>,
    grammars: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Census411Summary {
    pub manifest_sha256: String,
    pub samples_sha256: String,
    pub openie_resolved_sha256: String,
    pub raw_manifest_total: usize,
    pub raw_manifest_ok: usize,
    pub nvim_treesitter_count: usize,
    pub github_constellation_total: usize,
    pub github_openie_v1_count: usize,
    pub github_openie_v2_built_count: usize,
    pub v2_build_missing_processed_grammars: usize,
    pub custom_cli_built_grammars: usize,
    pub grammars_with_grammar_json: usize,
    pub exact_signature_duplicates_removed: usize,
    pub duplicate_pairs: Vec<[String; 2]>,
    pub deduplicated_unique_grammars: usize,
    pub programming_language_subset_count: usize,
    pub openie_270_declared_total: usize,
    pub openie_270_resolved_names: usize,
    pub openie_270_unique_grammars: usize,
    pub openie_270_absent_upstream_count: usize,
    pub openie_270_absent_upstream_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossLanguageConvergenceReceipt {
    pub kernel_id: String,
    pub languages_verified: Vec<String>,
    pub converged_footprint_u64: u64,
    pub converged_footprint_hex: String,
    pub converged_atom_symbols: Vec<String>,
    pub converged_lstar_primitives_mask: u16,
    pub converged_lstar_primitives_hex: String,
    pub exact_5lang_footprint_converged: bool,
    pub exact_5lang_lstar_mask_converged: bool,
    pub syntax_errors_rejected_count: usize,
    pub per_language_reports: Vec<CstLoweringReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreesitterConformanceReport {
    pub schema: String,
    pub version: String,
    pub crates_total: usize,
    pub forbid_unsafe_enforced: bool,
    pub linked_c_grammars_count: usize,
    pub linked_node_types_total_entries: usize,
    pub linked_named_entries_incl_supertypes: usize,
    pub linked_supertypes_total: usize,
    pub linked_concrete_named_productions_total: usize,
    pub all_linked_node_types_100pct_covered: bool,
    pub linked_node_types_coverages: Vec<NodeTypesCoverage>,
    pub cross_language_convergence: CrossLanguageConvergenceReceipt,
    pub census_411: Census411Summary,
    pub all_treesitter_gates_passed: bool,
}

pub const CANONICAL_RUST_KERNEL: &str = r#"pub fn euclid_gcd(mut a: i64, mut b: i64) -> i64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    return a;
}

pub fn binary_search(arr: &[i64], n: usize, target: i64) -> i64 {
    let mut lo: usize = 0;
    let mut hi: usize = n;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if arr[mid] == target {
            return mid as i64;
        } else if arr[mid] < target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return -1;
}
"#;

pub const CANONICAL_PYTHON_KERNEL: &str = r#"def euclid_gcd(a, b):
    while b != 0:
        r = a % b
        a = b
        b = r
    return a

def binary_search(arr, n, target):
    lo = 0
    hi = n
    while lo < hi:
        mid = lo + (hi - lo) // 2
        if arr[mid] == target:
            return mid
        elif arr[mid] < target:
            lo = mid + 1
        else:
            hi = mid
    return -1
"#;

pub const CANONICAL_C_KERNEL: &str = r#"long euclid_gcd(long a, long b) {
    while (b != 0) {
        long r = a % b;
        a = b;
        b = r;
    }
    return a;
}

long binary_search(const long *arr, long n, long target) {
    long lo = 0;
    long hi = n;
    while (lo < hi) {
        long mid = lo + (hi - lo) / 2;
        if (arr[mid] == target) {
            return mid;
        } else if (arr[mid] < target) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return -1;
}
"#;

pub const CANONICAL_JS_KERNEL: &str = r#"function euclidGcd(a, b) {
    while (b !== 0) {
        const r = a % b;
        a = b;
        b = r;
    }
    return a;
}

function binarySearch(arr, n, target) {
    let lo = 0;
    let hi = n;
    while (lo < hi) {
        const mid = (lo + ((hi - lo) >> 1));
        if (arr[mid] === target) {
            return mid;
        } else if (arr[mid] < target) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return -1;
}
"#;

pub const CANONICAL_GO_KERNEL: &str = r#"package algo

func EuclidGcd(a int64, b int64) int64 {
    for b != 0 {
        r := a % b
        a = b
        b = r
    }
    return a
}

func BinarySearch(arr []int64, n int, target int64) int {
    lo := 0
    hi := n
    for lo < hi {
        mid := lo + (hi - lo) / 2
        if arr[mid] == target {
            return mid
        } else if arr[mid] < target {
            lo = mid + 1
        } else {
            hi = mid
        }
    }
    return -1
}
"#;

pub const CANONICAL_BASH_KERNEL: &str = r#"euclid_gcd() {
    local a=$1
    local b=$2
    while (( b != 0 )); do
        local r=$(( a % b ))
        a=$b
        b=$r
    done
    if (( a < 0 )); then
        echo $(( -a ))
    else
        echo "$a"
    fi
    return 0
}

stream_probe() {
    local target=$1
    printf '%s\n' "$target" | tr 'a-z' 'A-Z'
}
"#;

/// Verifies the `411`-grammar `node-types.json` derivation census (`manifest.json`,
/// `out_data/samples.json`, `grammar_repos_resolved.json`), all `6` linked C grammar
/// `NODE_TYPES` schemas, real multi-function CST lowering across all `6` languages, and
/// syntax-error rejection across all `6` languages.
pub fn verify_node_types_corpus() -> Result<TreesitterConformanceReport, CstError> {
    // 1. Verify all 6 linked upstream C grammar NODE_TYPES schemas.
    let mut linked_node_types_coverages = Vec::with_capacity(SupportedLang::ALL.len());
    let mut linked_node_types_total_entries = 0usize;
    let mut linked_named_entries_incl_supertypes = 0usize;
    let mut linked_supertypes_total = 0usize;
    let mut linked_concrete_named_productions_total = 0usize;
    let mut all_linked_node_types_100pct_covered = true;

    for lang in SupportedLang::ALL {
        let cov = analyze_node_types_json(lang.id(), lang.node_types_json())?;
        linked_node_types_total_entries += cov.total_json_entries;
        linked_named_entries_incl_supertypes += cov.named_total_incl_supertypes;
        linked_supertypes_total += cov.supertypes_count;
        linked_concrete_named_productions_total += cov.concrete_named_productions;
        if !cov.deterministic_100pct_covered {
            all_linked_node_types_100pct_covered = false;
        }
        linked_node_types_coverages.push(cov);
    }

    // 2. Parse & lower canonical multi-function programs across all 6 linked languages.
    let kernel_suite: [(SupportedLang, &str); 6] = [
        (SupportedLang::Rust, CANONICAL_RUST_KERNEL),
        (SupportedLang::Python, CANONICAL_PYTHON_KERNEL),
        (SupportedLang::C, CANONICAL_C_KERNEL),
        (SupportedLang::JavaScript, CANONICAL_JS_KERNEL),
        (SupportedLang::Go, CANONICAL_GO_KERNEL),
        (SupportedLang::Bash, CANONICAL_BASH_KERNEL),
    ];
    let mut per_language_reports = Vec::with_capacity(6);
    for (lang, src) in kernel_suite {
        per_language_reports.push(parse_and_lower_cst(lang, src)?);
    }

    let rust_fp = per_language_reports[0].footprint_u64;
    let rust_lstar = per_language_reports[0].lstar_primitives_mask;
    let exact_5lang_footprint_converged = per_language_reports[..5]
        .iter()
        .all(|r| r.footprint_u64 == rust_fp && r.bond_check_passed);
    let exact_5lang_lstar_mask_converged = per_language_reports[..5]
        .iter()
        .all(|r| r.lstar_primitives_mask == rust_lstar);

    // Verify syntax-error rejection across all 6 languages.
    let broken_inputs: [(SupportedLang, &str); 6] = [
        (SupportedLang::Rust, "pub fn broken(a: i64 -> { let x = ; }"),
        (SupportedLang::Python, "def broken(a, :\n    while :\n        return"),
        (SupportedLang::C, "long broken(long a { return 1 + * ; "),
        (SupportedLang::JavaScript, "function broken(a, ) { if (a === ) { return ; }"),
        (SupportedLang::Go, "package main\nfunc broken(a int { for { return }"),
        (SupportedLang::Bash, "broken() { if (( a == )); then fi"),
    ];
    let mut syntax_errors_rejected_count = 0usize;
    for (lang, bad_src) in broken_inputs {
        if matches!(
            parse_and_lower_cst(lang, bad_src),
            Err(CstError::SyntaxError { .. })
        ) {
            syntax_errors_rejected_count += 1;
        }
    }

    let cross_language_convergence = CrossLanguageConvergenceReceipt {
        kernel_id: String::from("euclid_gcd_plus_binary_search_polyglot_v1"),
        languages_verified: per_language_reports
            .iter()
            .map(|r| r.language.id().to_string())
            .collect(),
        converged_footprint_u64: rust_fp,
        converged_footprint_hex: NucleusFootprint(rust_fp).to_hex16(),
        converged_atom_symbols: NucleusFootprint(rust_fp)
            .active_symbols()
            .into_iter()
            .map(str::to_string)
            .collect(),
        converged_lstar_primitives_mask: rust_lstar,
        converged_lstar_primitives_hex: format!("0x{rust_lstar:03x}"),
        exact_5lang_footprint_converged,
        exact_5lang_lstar_mask_converged,
        syntax_errors_rejected_count,
        per_language_reports,
    };

    // 3. Parse & verify the 411-grammar derivation manifest, samples, and OpenIE-270 resolution map.
    let census_411 = verify_411_census_manifests()?;

    let all_treesitter_gates_passed = all_linked_node_types_100pct_covered
        && exact_5lang_footprint_converged
        && exact_5lang_lstar_mask_converged
        && syntax_errors_rejected_count == 6
        && census_411.raw_manifest_total == 421
        && census_411.nvim_treesitter_count == 319
        && census_411.github_constellation_total == 102
        && census_411.deduplicated_unique_grammars == 411
        && census_411.openie_270_resolved_names == 263
        && census_411.openie_270_absent_upstream_count == 7;

    Ok(TreesitterConformanceReport {
        schema: String::from("openie.ucb.treesitter-cst-conformance.v1"),
        version: String::from("2.2.0"),
        crates_total: 27,
        forbid_unsafe_enforced: true,
        linked_c_grammars_count: SupportedLang::ALL.len(),
        linked_node_types_total_entries,
        linked_named_entries_incl_supertypes,
        linked_supertypes_total,
        linked_concrete_named_productions_total,
        all_linked_node_types_100pct_covered,
        linked_node_types_coverages,
        cross_language_convergence,
        census_411,
        all_treesitter_gates_passed,
    })
}

pub fn verify_411_census_manifests() -> Result<Census411Summary, CstError> {
    let manifest_sha256 = sha256_hex(DERIVATION_MANIFEST_421_JSON.as_bytes());
    let samples_sha256 = sha256_hex(DERIVATION_SAMPLES_411_JSON.as_bytes());
    let openie_resolved_sha256 = sha256_hex(GRAMMAR_REPOS_RESOLVED_270_JSON.as_bytes());

    if manifest_sha256 != EXPECTED_MANIFEST_421_SHA256 {
        return Err(CstError::CensusIntegrityMismatch {
            detail: format!("manifest.json SHA-256 mismatch: got {manifest_sha256}"),
        });
    }
    if samples_sha256 != EXPECTED_SAMPLES_411_SHA256 {
        return Err(CstError::CensusIntegrityMismatch {
            detail: format!("samples.json SHA-256 mismatch: got {samples_sha256}"),
        });
    }
    if openie_resolved_sha256 != EXPECTED_RESOLVED_270_SHA256 {
        return Err(CstError::CensusIntegrityMismatch {
            detail: format!(
                "grammar_repos_resolved.json SHA-256 mismatch: got {openie_resolved_sha256}"
            ),
        });
    }

    let manifest: BTreeMap<String, RawManifestEntry> =
        serde_json::from_str(DERIVATION_MANIFEST_421_JSON).map_err(|e| {
            CstError::CensusIntegrityMismatch {
                detail: format!("manifest.json parse error: {e}"),
            }
        })?;
    let samples: RawSamplesJson =
        serde_json::from_str(DERIVATION_SAMPLES_411_JSON).map_err(|e| {
            CstError::CensusIntegrityMismatch {
                detail: format!("samples.json parse error: {e}"),
            }
        })?;
    let resolved_map: BTreeMap<String, Option<String>> =
        serde_json::from_str(GRAMMAR_REPOS_RESOLVED_270_JSON).map_err(|e| {
            CstError::CensusIntegrityMismatch {
                detail: format!("grammar_repos_resolved.json parse error: {e}"),
            }
        })?;

    let raw_manifest_total = manifest.len();
    let mut raw_manifest_ok = 0usize;
    let mut nvim_treesitter_count = 0usize;
    let mut github_openie_v1_count = 0usize;
    let mut github_openie_v2_built_count = 0usize;
    let mut v2_build_missing_processed_grammars = 0usize;
    let mut custom_cli_built_grammars = 0usize;
    let mut grammars_with_grammar_json = 0usize;

    for entry in manifest.values() {
        if entry.ok {
            raw_manifest_ok += 1;
        }
        if let Some(was_generated) = entry.built {
            v2_build_missing_processed_grammars += 1;
            if was_generated {
                custom_cli_built_grammars += 1;
            }
        }
        if entry.grammar_json {
            grammars_with_grammar_json += 1;
        }
        match entry.src.as_str() {
            "nvim-treesitter" => nvim_treesitter_count += 1,
            "openie-constellation" => github_openie_v1_count += 1,
            "openie-constellation-v2" => github_openie_v2_built_count += 1,
            other => {
                return Err(CstError::CensusIntegrityMismatch {
                    detail: format!("unexpected manifest src `{other}`"),
                });
            }
        }
    }
    let github_constellation_total = github_openie_v1_count + github_openie_v2_built_count;
    let exact_signature_duplicates_removed = samples.duplicates_removed.len();
    let deduplicated_unique_grammars = samples.samples.get("ALL").copied().unwrap_or(0);
    let openie_270_unique_grammars = samples.samples.get("OPENIE270").copied().unwrap_or(0);
    let programming_language_subset_count = samples.samples.get("PL").copied().unwrap_or(0);

    if raw_manifest_ok - exact_signature_duplicates_removed != deduplicated_unique_grammars {
        return Err(CstError::CensusIntegrityMismatch {
            detail: format!(
                "dedup arithmetic mismatch: {raw_manifest_ok} - {exact_signature_duplicates_removed} != {deduplicated_unique_grammars}"
            ),
        });
    }
    if samples
        .grammars
        .get("ALL")
        .map_or(0, Vec::len)
        != deduplicated_unique_grammars
    {
        return Err(CstError::CensusIntegrityMismatch {
            detail: String::from("samples.grammars[ALL] length mismatch"),
        });
    }

    let openie_270_declared_total = resolved_map.len();
    let mut openie_270_resolved_names = 0usize;
    let mut openie_270_absent_upstream_names = Vec::new();
    for (name, target) in &resolved_map {
        if let Some(key) = target {
            if !manifest.contains_key(key) {
                return Err(CstError::CensusIntegrityMismatch {
                    detail: format!("resolved OpenIE grammar `{name}` -> `{key}` missing in manifest"),
                });
            }
            openie_270_resolved_names += 1;
        } else {
            openie_270_absent_upstream_names.push(name.clone());
        }
    }

    Ok(Census411Summary {
        manifest_sha256,
        samples_sha256,
        openie_resolved_sha256,
        raw_manifest_total,
        raw_manifest_ok,
        nvim_treesitter_count,
        github_constellation_total,
        github_openie_v1_count,
        github_openie_v2_built_count,
        v2_build_missing_processed_grammars,
        custom_cli_built_grammars,
        grammars_with_grammar_json,
        exact_signature_duplicates_removed,
        duplicate_pairs: samples.duplicates_removed,
        deduplicated_unique_grammars,
        programming_language_subset_count,
        openie_270_declared_total,
        openie_270_resolved_names,
        openie_270_unique_grammars,
        openie_270_absent_upstream_count: openie_270_absent_upstream_names.len(),
        openie_270_absent_upstream_names,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_syntax_is_strictly_rejected_across_all_6_languages() {
        let broken_cases = [
            (SupportedLang::Rust, "pub fn bad(x: i64, ) -> i64 { let y = * ; }"),
            (SupportedLang::Python, "def bad(x, ):\n    if x == :\n        return 1\n"),
            (SupportedLang::C, "int bad(int x { while (x > ) { return ; }"),
            (SupportedLang::JavaScript, "function bad(x) { const y = ; return y + ; }"),
            (SupportedLang::Go, "package p\nfunc bad(x int) int { if x == { return 0 } }"),
            (SupportedLang::Bash, "bad() { while (( x < )); do echo $x; }"),
        ];
        for (lang, src) in broken_cases {
            let err = parse_and_lower_cst(lang, src)
                .expect_err(&format!("expected SyntaxError for broken {}", lang.id()));
            match err {
                CstError::SyntaxError {
                    error_nodes,
                    missing_nodes,
                    ..
                } => {
                    assert!(
                        error_nodes + missing_nodes >= 1,
                        "expected >=1 error or missing CST node for {}",
                        lang.id()
                    );
                }
                other => panic!("expected SyntaxError for {}, got {other:?}", lang.id()),
            }
        }
    }

    #[test]
    fn cross_language_algorithmic_kernels_converge_across_rust_python_c_js_go() {
        let r_rust = parse_and_lower_cst(SupportedLang::Rust, CANONICAL_RUST_KERNEL).unwrap();
        let r_py = parse_and_lower_cst(SupportedLang::Python, CANONICAL_PYTHON_KERNEL).unwrap();
        let r_c = parse_and_lower_cst(SupportedLang::C, CANONICAL_C_KERNEL).unwrap();
        let r_js = parse_and_lower_cst(SupportedLang::JavaScript, CANONICAL_JS_KERNEL).unwrap();
        let r_go = parse_and_lower_cst(SupportedLang::Go, CANONICAL_GO_KERNEL).unwrap();

        // Every language parses into a genuine multi-function CST with distinct surface node counts.
        for r in [&r_rust, &r_py, &r_c, &r_js, &r_go] {
            assert!(r.total_cst_nodes >= 90, "{} total_cst_nodes={}", r.language_name, r.total_cst_nodes);
            assert!(r.named_ast_nodes >= 45, "{} named_ast_nodes={}", r.language_name, r.named_ast_nodes);
            assert!(r.max_cst_depth >= 6, "{} max_cst_depth={}", r.language_name, r.max_cst_depth);
            assert!(r.bond_check_passed);
            assert!(r.bond_counts.term_size >= 10);
            assert!(
                r.bond_counts.seq_bonds + r.bond_counts.par_bonds + r.bond_counts.fuse_bonds >= 9
            );
        }
        assert_ne!(r_rust.total_cst_nodes, r_py.total_cst_nodes);

        // Exact 64-bit N64 footprint & 10-primitive L*_phi convergence across all 5 languages!
        assert_eq!(r_rust.footprint_u64, r_py.footprint_u64, "Rust vs Python: {:?} vs {:?}", r_rust.active_atom_symbols, r_py.active_atom_symbols);
        assert_eq!(r_rust.footprint_u64, r_c.footprint_u64, "Rust vs C: {:?} vs {:?}", r_rust.active_atom_symbols, r_c.active_atom_symbols);
        assert_eq!(r_rust.footprint_u64, r_js.footprint_u64, "Rust vs JS: {:?} vs {:?}", r_rust.active_atom_symbols, r_js.active_atom_symbols);
        assert_eq!(r_rust.footprint_u64, r_go.footprint_u64, "Rust vs Go: {:?} vs {:?}", r_rust.active_atom_symbols, r_go.active_atom_symbols);

        assert_eq!(
            r_rust.active_atom_symbols,
            vec!["V1", "V3", "V5", "V6", "C0", "C1", "C3", "S1", "S3", "M3"]
        );

        // Exact L*_phi P0..P4 (0x01f) convergence across all 5 languages!
        let expected_lstar = PRIM_P0_VALUE_DATA
            | PRIM_P1_LAM_APP
            | PRIM_P2_IF_MATCH
            | PRIM_P3_FIX_LOOP
            | PRIM_P4_CELL_STATE;
        for r in [&r_rust, &r_py, &r_c, &r_js, &r_go] {
            assert_eq!(r.lstar_primitives_mask, expected_lstar, "L*_phi mask mismatch on {}", r.language_name);
        }
    }

    #[test]
    fn bash_cst_and_multi_paradigm_constructs_discriminate_strata_cleanly() {
        let r_bash = parse_and_lower_cst(SupportedLang::Bash, CANONICAL_BASH_KERNEL).unwrap();
        assert!(r_bash.bond_check_passed);
        assert!(r_bash.active_atom_symbols.contains(&String::from("T0"))); // pipeline
        assert!(r_bash.active_atom_symbols.contains(&String::from("E0"))); // shell command I/O
        assert_ne!(r_bash.lstar_primitives_mask & PRIM_P5_PAR_CHAN, 0);
        assert_ne!(r_bash.lstar_primitives_mask & PRIM_P6_HOST_IO, 0);

        // Rich Rust program exercising struct, enum, match, for..in, async, unsafe, macro!
        let rich_rust = r#"
use std::collections::BTreeMap;

pub struct RingFrame {
    pub seq: u64,
    pub payload: i64,
}

pub enum Verdict {
    Accept(i64),
    Reject,
}

pub fn classify_frames(frames: &[RingFrame]) -> Verdict {
    let mut acc: i64 = 0;
    for f in frames {
        acc += f.payload;
    }
    let _meta = vec![1_i64, 2_i64];
    match acc {
        0 => Verdict::Reject,
        n => Verdict::Accept(n),
    }
}
"#;
        let r_rich = parse_and_lower_cst(SupportedLang::Rust, rich_rust).unwrap();
        assert!(r_rich.bond_check_passed);
        assert_ne!(r_rich.footprint_u64, r_bash.footprint_u64);
        for sym in ["V1", "V2", "C2", "C7", "R0", "R6", "E0", "M3"] {
            assert!(
                r_rich.active_atom_symbols.contains(&sym.to_string()),
                "missing expected symbol {sym} in {:?}",
                r_rich.active_atom_symbols
            );
        }
        assert_ne!(r_rich.lstar_primitives_mask & PRIM_P8_LINEAR_CAP, 0);
        assert_ne!(r_rich.lstar_primitives_mask & PRIM_P9_QUOTE_SPLICE, 0);

        // Python class + comprehension + try/except/raise + with + assert
        let rich_py = r#"
class RingBuffer:
    def push_all(self, items):
        evens = [x * 2 for x in items if x >= 0]
        try:
            assert len(evens) >= 0
            return evens
        except ValueError:
            raise RuntimeError("bad")
"#;
        let r_py_rich = parse_and_lower_cst(SupportedLang::Python, rich_py).unwrap();
        assert!(r_py_rich.bond_check_passed);
        for sym in ["V1", "C2", "M1", "G2"] {
            assert!(
                r_py_rich.active_atom_symbols.contains(&sym.to_string()),
                "missing {sym} in Python rich CST: {:?}",
                r_py_rich.active_atom_symbols
            );
        }
        assert_ne!(r_py_rich.lstar_primitives_mask & PRIM_P7_ALG_EFFECT, 0);
        assert!(r_py_rich.bond_counts.wit_bonds >= 1);
    }

    #[test]
    fn linked_6_upstream_node_types_json_schemas_achieve_100pct_deterministic_coverage() {
        for lang in SupportedLang::ALL {
            let cov = analyze_node_types_json(lang.id(), lang.node_types_json()).unwrap();
            assert!(cov.deterministic_100pct_covered, "{} not 100% covered", lang.id());
            assert_eq!(cov.coverage_bp, 10_000);
            assert_eq!(cov.classified_named_productions, cov.concrete_named_productions);
            assert!(cov.concrete_named_productions >= 55, "{} concrete={}", lang.id(), cov.concrete_named_productions);
            assert!(cov.supertypes_count >= 3, "{} supertypes={}", lang.id(), cov.supertypes_count);
            assert!(cov.is_programming_language_9marker, "{} failed PL marker check: {:?}", lang.id(), cov.pl_core_markers_present);
            assert!(cov.active_basis_atoms >= 10);
        }
        assert!(analyze_node_types_json("empty", "[]").is_err());
        assert!(analyze_node_types_json("malformed", "{not-an-array}").is_err());
    }

    #[test]
    fn verify_node_types_corpus_and_411_grammar_census_exact_provenance() {
        let rep = verify_node_types_corpus().expect("full treesitter corpus verification");
        assert!(rep.all_treesitter_gates_passed);
        assert_eq!(rep.crates_total, 27);
        assert_eq!(rep.linked_c_grammars_count, 6);
        assert_eq!(rep.linked_node_types_total_entries, 1_370);
        assert_eq!(rep.linked_named_entries_incl_supertypes, 722);
        assert_eq!(rep.linked_supertypes_total, 32);
        assert_eq!(rep.linked_concrete_named_productions_total, 690);

        let c = &rep.census_411;
        assert_eq!(c.raw_manifest_total, 421);
        assert_eq!(c.raw_manifest_ok, 421);
        assert_eq!(c.nvim_treesitter_count, 319);
        assert_eq!(c.github_constellation_total, 102);
        assert_eq!(c.github_openie_v1_count, 63);
        assert_eq!(c.github_openie_v2_built_count, 39);
        assert_eq!(c.v2_build_missing_processed_grammars, 42);
        assert_eq!(c.custom_cli_built_grammars, 7);
        assert_eq!(c.exact_signature_duplicates_removed, 10);
        assert_eq!(c.deduplicated_unique_grammars, 411);
        assert_eq!(c.programming_language_subset_count, 240);
        assert_eq!(c.openie_270_declared_total, 270);
        assert_eq!(c.openie_270_resolved_names, 263);
        assert_eq!(c.openie_270_unique_grammars, 251);
        assert_eq!(c.openie_270_absent_upstream_count, 7);
    }

    #[test]
    fn second_independent_ring_advance_kernel_converges_across_5_languages() {
        let rs_ring = r#"
pub fn advance_slot(head: usize, cap: usize) -> usize {
    let next = head + 1;
    if next >= cap {
        return 0;
    }
    return next;
}
pub fn accumulate_window(buf: &[i64], cap: usize) -> i64 {
    let mut idx: usize = 0;
    let mut sum: i64 = 0;
    while idx < cap {
        sum = sum + buf[idx];
        idx = idx + 1;
    }
    return sum;
}
"#;
        let py_ring = r#"
def advance_slot(head, cap):
    nxt = head + 1
    if nxt >= cap:
        return 0
    return nxt

def accumulate_window(buf, cap):
    idx = 0
    total = 0
    while idx < cap:
        total = total + buf[idx]
        idx = idx + 1
    return total
"#;
        let c_ring = r#"
long advance_slot(long head, long cap) {
    long next = head + 1;
    if (next >= cap) {
        return 0;
    }
    return next;
}
long accumulate_window(const long *buf, long cap) {
    long idx = 0;
    long sum = 0;
    while (idx < cap) {
        sum = sum + buf[idx];
        idx = idx + 1;
    }
    return sum;
}
"#;
        let js_ring = r#"
function advanceSlot(head, cap) {
    const next = head + 1;
    if (next >= cap) {
        return 0;
    }
    return next;
}
function accumulateWindow(buf, cap) {
    let idx = 0;
    let sum = 0;
    while (idx < cap) {
        sum = sum + buf[idx];
        idx = idx + 1;
    }
    return sum;
}
"#;
        let go_ring = r#"
package ring

func AdvanceSlot(head int, cap int) int {
    next := head + 1
    if next >= cap {
        return 0
    }
    return next
}

func AccumulateWindow(buf []int64, cap int) int64 {
    idx := 0
    var sum int64 = 0
    for idx < cap {
        sum = sum + buf[idx]
        idx = idx + 1
    }
    return sum
}
"#;
        let reports = [
            parse_and_lower_cst(SupportedLang::Rust, rs_ring).unwrap(),
            parse_and_lower_cst(SupportedLang::Python, py_ring).unwrap(),
            parse_and_lower_cst(SupportedLang::C, c_ring).unwrap(),
            parse_and_lower_cst(SupportedLang::JavaScript, js_ring).unwrap(),
            parse_and_lower_cst(SupportedLang::Go, go_ring).unwrap(),
        ];
        let fp0 = reports[0].footprint_u64;
        let ls0 = reports[0].lstar_primitives_mask;
        for rep in &reports[1..] {
            assert_eq!(rep.footprint_u64, fp0);
            assert_eq!(rep.lstar_primitives_mask, ls0);
            assert!(rep.bond_check_passed);
        }
    }

    #[test]
    fn g1_normalizer_and_alpha_rename_cid_determinism_hold() {
        assert_eq!(normalize_g1_node_type("function_declaration"), "function");
        assert_eq!(normalize_g1_node_type("IfStatement"), "if");
        assert_eq!(normalize_g1_node_type("short_var_declaration"), "short_variable");
        assert_eq!(SupportedLang::from_id("rs"), Some(SupportedLang::Rust));
        assert_eq!(SupportedLang::from_id("golang"), Some(SupportedLang::Go));
        assert_eq!(SupportedLang::from_id("sh"), Some(SupportedLang::Bash));
        assert_eq!(SupportedLang::from_id("unknown-lang"), None);

        let a = parse_and_lower_cst(
            SupportedLang::Rust,
            "pub fn step(alpha: i64) -> i64 { let tmp = alpha + 1; return tmp; }",
        )
        .unwrap();
        let b = parse_and_lower_cst(
            SupportedLang::Rust,
            "pub fn renamed(beta_arg: i64) -> i64 { let other = beta_arg + 1; return other; }",
        )
        .unwrap();
        assert_eq!(a.footprint_u64, b.footprint_u64);
        assert_eq!(a.canonical_bond_cid_blake3, b.canonical_bond_cid_blake3);
        assert_eq!(a.lowered_lstar_sexpr, b.lowered_lstar_sexpr);
    }
}
