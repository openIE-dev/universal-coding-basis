//! Deterministic Polyglot Surface Lifter & De Bruijn Alpha-Invariant Normalizer.
//!
//! Lifts source code across `Rust`, `Python`, `TypeScript`/`JavaScript`, `C`/`C++`, `Go`,
//! and `WAT`/`Wasm` (plus language lookup across all `270` measured Constellation grammars)
//! into:
//! 1. **Alpha-Invariant De Bruijn Structural Digest** (`0` drift under identifier renaming),
//! 2. **Exact `NucleusFootprint(u64)` Basis Coordinates** (`N64` active atoms & multiplicities),
//! 3. **Auto-Derived Dual Maintenance Obligations** (`SWE-sweep` checklist for the lifted unit),
//! 4. **10,240-bit `JouleDB` Amorphic VSA Hologram Fingerprint** (`G0` resonance key).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::constellation_270::{MEASURED_270_GRAMMARS, MeasuredGrammarProfile};
use crate::nucleus::{NUCLEUS_SPECS, NucleusFootprint};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiftedBasisReport {
    pub detected_language: String,
    pub constellation_grammar: Option<ConstellationMatch>,
    pub debruijn_normalized_skeleton: String,
    pub debruijn_cid_blake3: String,
    pub debruijn_cid_sha256: String,
    pub footprint_u64: u64,
    pub footprint_hex: String,
    pub basis_rank: u32,
    pub active_atoms: Vec<LiftedAtomHit>,
    pub derived_obligations: Vec<String>,
    pub jouledb_hologram_fp64: String,
    pub g0_lookup_est_uj: u64,
    pub ref_thor_ina3221_g0_net_pj: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstellationMatch {
    pub id: String,
    pub family: String,
    pub named_nodes_n: u32,
    pub constructs_c: u32,
    pub coverage: f64,
    pub surface_per_construct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiftedAtomHit {
    pub atomic_number: u8,
    pub symbol: String,
    pub name: String,
    pub stratum_title: String,
    pub dual_defect_code: String,
    pub dual_defect_name: String,
}

#[must_use]
pub fn lookup_constellation_grammar(lang: &str) -> Option<&'static MeasuredGrammarProfile> {
    let clean = match lang.trim().to_ascii_lowercase().as_str() {
        "rs" => "rust",
        "py" => "python",
        "ts" | "tsx" => "typescript",
        "js" | "mjs" | "jsx" => "javascript",
        "wat" | "wasm" | "wat_wasm" => "wasm",
        "c++" | "cc" | "cxx" | "hpp" => "cpp",
        "h" => "c",
        "sh" | "zsh" => "bash",
        other => {
            return MEASURED_270_GRAMMARS
                .iter()
                .find(|g| g.id.eq_ignore_ascii_case(other));
        }
    };
    MEASURED_270_GRAMMARS
        .iter()
        .find(|g| g.id.eq_ignore_ascii_case(clean))
}

#[must_use]
pub fn detect_surface_language(code: &str, hint: Option<&str>) -> String {
    if let Some(h) = hint.map(str::trim).filter(|s| !s.is_empty()) {
        return h.to_ascii_lowercase();
    }
    let s = code.trim();
    if s.starts_with("(module") || s.contains("(func (export") {
        "wat".into()
    } else if s.contains("pub fn ") || s.contains("pub const fn ") || s.contains("impl ") || s.contains("&mut ") {
        "rust".into()
    } else if s.contains("func ") && (s.contains("int64") || s.contains("uint64") || s.contains(":=")) {
        "go".into()
    } else if s.contains("export const ") || s.contains("export function ") || s.contains(": boolean") || s.contains(": number") {
        "typescript".into()
    } else if s.contains("def ") && s.contains(':') {
        "python".into()
    } else if s.contains("int64_t") || s.contains("uint64_t") || s.contains("size_t") || s.contains("#include") {
        "c".into()
    } else {
        "rust".into()
    }
}

/// Reserved language keywords & builtin structural operators kept verbatim during De Bruijn alpha-normalization;
/// all user/local variable and helper identifiers are mapped by first-appearance binder order to `$0, $1, $2, ...`.
#[must_use]
pub fn is_reserved_structural_token(tok: &str) -> bool {
    is_structural_keyword(tok)
}

fn is_structural_keyword(tok: &str) -> bool {
    matches!(
        tok,
        // Cross-language control, type, memory, concurrency & contract keywords
        "fn" | "pub" | "const" | "let" | "mut" | "var" | "def" | "class" | "struct" | "enum"
            | "type" | "interface" | "impl" | "trait" | "return" | "if" | "else" | "elif"
            | "match" | "case" | "switch" | "default" | "for" | "in" | "while" | "loop"
            | "break" | "continue" | "try" | "catch" | "except" | "finally" | "defer" | "with"
            | "yield" | "async" | "await" | "export" | "import" | "from" | "use" | "func"
            | "range" | "select" | "unreachable" | "module" | "param" | "result" | "local"
            | "true" | "false" | "True" | "False" | "None" | "null" | "undefined" | "nil"
            | "Some" | "Ok" | "Err" | "Option" | "Result" | "Self" | "self" | "void" | "never"
            | "bool" | "boolean" | "int" | "i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32"
            | "u64" | "usize" | "isize" | "f32" | "f64" | "float" | "float64" | "double"
            | "number" | "bigint" | "str" | "string" | "String" | "bytes" | "Uint8Array"
            | "int64_t" | "uint64_t" | "uint32_t" | "uint16_t" | "uint8_t" | "size_t"
            | "restrict" | "volatile" | "_Noreturn" | "and" | "or" | "not" | "readonly"
            | "private" | "static" | "new" | "throw" | "raise" | "panic" | "assert"
    )
}

/// Normalize arbitrary source code into an identifier-free De Bruijn structural token stream.
/// Renaming any variable, parameter, or local function name leaves the output 100% bit-identical!
#[must_use]
pub fn normalize_debruijn_skeleton(code: &str) -> String {
    let stripped = strip_comments(code);
    let bytes = stripped.as_bytes();
    let mut out = String::with_capacity(stripped.len());
    let mut env: HashMap<String, usize> = HashMap::new();
    let mut next_idx = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        // String & char literals (distinguishing Rust lifetime `'a` / `'_` from char literal `'x'`)
        if b == b'"' || b == b'\'' {
            if b == b'\'' {
                let is_char_lit = (i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'')
                    || (i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
                if !is_char_lit {
                    out.push('\'');
                    i += 1;
                    continue;
                }
            }
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            let lit = &stripped[start..i];
            out.push_str(lit);
            continue;
        }
        // Numeric literals kept exact (constants carry semantic meaning: 0 vs 1 vs 64)
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.') {
                i += 1;
            }
            out.push_str(&stripped[start..i]);
            continue;
        }
        // Identifiers & keywords
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &stripped[start..i];
            if is_structural_keyword(ident) {
                out.push_str(ident);
            } else {
                let idx = *env.entry(ident.to_string()).or_insert_with(|| {
                    let k = next_idx;
                    next_idx += 1;
                    k
                });
                out.push('$');
                out.push_str(&idx.to_string());
            }
            continue;
        }
        // Punctuation / operators
        out.push(b as char);
        i += 1;
    }
    out.trim().to_string()
}

fn strip_comments(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let lines = code.lines();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with("# ") || trimmed.starts_with(";;") {
            continue;
        }
        // Strip trailing `//` outside URLs (`https://`)
        let clean = if let Some(pos) = line.find("//") {
            if pos > 0 && line.as_bytes()[pos - 1] == b':' {
                line
            } else {
                &line[..pos]
            }
        } else {
            line
        };
        out.push_str(clean);
        out.push('\n');
    }
    out
}

/// Lift any source snippet or specification into its `N64` Minimum Basis Nucleus coordinates.
#[must_use]
pub fn lift_source_to_nucleus(code: &str, lang_hint: Option<&str>) -> LiftedBasisReport {
    let lang = detect_surface_language(code, lang_hint);
    let skeleton = normalize_debruijn_skeleton(code);
    let b3 = blake3::hash(format!("ucb/debruijn/v1|{skeleton}").as_bytes())
        .to_hex()
        .to_string();
    let mut sha = Sha256::new();
    sha.update(format!("ucb/debruijn/v1|{skeleton}").as_bytes());
    let s256: String = sha.finalize().iter().map(|b| format!("{b:02x}")).collect();

    let fp = infer_footprint(code);
    let holo = fp.to_jouledb_hologram_10k();
    let fp64 = format!("{:016x}", holo[0]);

    let mut active_atoms = Vec::new();
    let mut obligations = Vec::new();
    for spec in NUCLEUS_SPECS {
        if fp.contains(spec.bit_index) {
            active_atoms.push(LiftedAtomHit {
                atomic_number: spec.bit_index + 1,
                symbol: spec.symbol.into(),
                name: spec.name.into(),
                stratum_title: spec.stratum.title().into(),
                dual_defect_code: spec.dual_defect_code.into(),
                dual_defect_name: spec.dual_defect_name.into(),
            });
            obligations.push(format!(
                "[{} · {}] {}",
                spec.symbol, spec.dual_defect_code, spec.dual_defect_obligation
            ));
        }
    }

    let constellation_grammar = lookup_constellation_grammar(&lang).map(|g| ConstellationMatch {
        id: g.id.into(),
        family: g.family.into(),
        named_nodes_n: g.named_nodes_n,
        constructs_c: g.constructs_c,
        coverage: g.coverage,
        surface_per_construct: g.surface_per_construct,
    });

    LiftedBasisReport {
        detected_language: lang,
        constellation_grammar,
        debruijn_normalized_skeleton: skeleton,
        debruijn_cid_blake3: b3,
        debruijn_cid_sha256: s256,
        footprint_u64: fp.0,
        footprint_hex: fp.to_hex16(),
        basis_rank: fp.basis_rank(),
        active_atoms,
        derived_obligations: obligations,
        jouledb_hologram_fp64: fp64,
        g0_lookup_est_uj: 1,
        ref_thor_ina3221_g0_net_pj: 9_170,
    }
}

fn infer_footprint(code: &str) -> NucleusFootprint {
    let mut mask = 0u64;
    let c = code;
    let low = code.to_ascii_lowercase();

    // First check exact canonical projection match across all 64 atoms & 6 languages (`G0` exact hit!)
    let skel = normalize_debruijn_skeleton(code);
    for spec in NUCLEUS_SPECS {
        for proj in [
            spec.proj_rust,
            spec.proj_py,
            spec.proj_ts,
            spec.proj_c,
            spec.proj_go,
            spec.proj_wat,
        ] {
            if normalize_debruijn_skeleton(proj) == skel {
                mask |= 1u64 << spec.bit_index;
            }
        }
    }

    // Structural basis coordinate extraction for arbitrary general code
    let set = |m: &mut u64, bit: u8| *m |= 1u64 << bit;

    if c.contains("unreachable") || c.contains("NoReturn") || c.contains(": never") || c.contains("enum Void") {
        set(&mut mask, 0); // V0
    }
    if c.contains("struct ") || c.contains("@dataclass") || c.contains("typedef struct") || c.contains("readonly [") {
        set(&mut mask, 1); // V1
    }
    if c.contains("Option<") || c.contains("Result<") || c.contains("Some(") || c.contains("None") || c.contains("| null") {
        set(&mut mask, 2); // V2
    }
    if c.contains("checked_") || c.contains("saturating_") || c.contains(" / ") || c.contains(" % ") || c.contains("clamp") {
        set(&mut mask, 3); // V3
    }
    if c.contains("f64") || c.contains("float") || c.contains("double") || c.contains("is_finite") || c.contains("isfinite") || c.contains("isNaN") {
        set(&mut mask, 4); // V4
    }
    if low.contains("trim()") || low.contains("strip()") || low.contains("nonempty") || low.contains("validate") || low.contains("parse") {
        set(&mut mask, 5); // V5
    }
    if c.contains("let ") || c.contains("const ") || c.contains(":=") || c.contains("def ") {
        set(&mut mask, 6); // V6
    }
    if low.contains("encode") || low.contains("decode") || low.contains("to_be_bytes") || low.contains("from_bytes") || low.contains("json") || low.contains("cbor") {
        set(&mut mask, 7); // V7
    }

    if c.contains(';') || c.contains('?') || c.contains("and_then") {
        set(&mut mask, 8); // C0
    }
    if c.contains("if ") || c.contains("match ") || c.contains("switch ") {
        set(&mut mask, 9); // C1
    }
    if c.contains("for ") || c.contains(".iter()") || c.contains(".reduce(") || c.contains(".fold(") || c.contains("try_fold") {
        set(&mut mask, 10); // C2
    }
    if c.contains("while ") || c.contains("loop ") || c.contains("(loop ") {
        set(&mut mask, 11); // C3
    }
    if c.contains("return Err") || c.contains("return false") || c.contains("return None") || c.contains("return null") {
        set(&mut mask, 12); // C4
    }
    if low.contains("newton") || low.contains("converg") || low.contains("max_iter") || c.contains("0..64") {
        set(&mut mask, 13); // C5
    }
    if c.contains("Drop ") || c.contains("defer ") || c.contains("finally") || c.contains("contextmanager") || c.contains("with ") {
        set(&mut mask, 14); // C6
    }
    if low.contains("lut") || c.contains(">> (") || c.contains("& 63") {
        set(&mut mask, 15); // C7
    }

    if c.contains("to_vec()") || c.contains("[...") || c.contains("frozen=True") {
        set(&mut mask, 16); // S0
    }
    if c.contains("&mut ") || c.contains("restrict ") {
        set(&mut mask, 17); // S1
    }
    if low.contains("open") || low.contains("close") || low.contains("release") || low.contains("socket") || low.contains("file") {
        set(&mut mask, 18); // S2
    }
    if c.contains(".get(") || c.contains(".slice(") || c.contains("[i") || c.contains("..j") {
        set(&mut mask, 19); // S3
    }
    if c.contains("BTreeMap") || c.contains("HashMap") || c.contains("Map<") || c.contains("dict[") || c.contains("sorted(") {
        set(&mut mask, 20); // S4
    }
    if low.contains("blake3") || low.contains("sha256") || low.contains("append_log") || low.contains("chain_step") || low.contains("prev_hash") {
        set(&mut mask, 21); // S5
    }
    if c.contains("VecDeque") || c.contains("deque(") || low.contains("pop_front") || low.contains("capacity") || low.contains("cap") {
        set(&mut mask, 22); // S6
    }
    if low.contains("atomic_transfer") || low.contains("transaction") || low.contains("commit") || low.contains("rollback") {
        set(&mut mask, 23); // S7
    }

    if c.contains(".filter(") || c.contains(".map(") {
        set(&mut mask, 24); // R0
    }
    if low.contains("join") {
        set(&mut mask, 25); // R1
    }
    if low.contains("sum(") || c.contains(".sum()") || low.contains("mean") {
        set(&mut mask, 26); // R2
    }
    if c.contains("BTreeSet") || c.contains("Set<") || c.contains("symmetric_difference") || c.contains(" ^ ") {
        set(&mut mask, 27); // R3
    }
    if low.contains("topo") || low.contains("indeg") || low.contains("acyclic") {
        set(&mut mask, 28); // R4
    }
    if low.contains("visited") || low.contains("reachable") || low.contains("bfs") || low.contains("dfs") {
        set(&mut mask, 29); // R5
    }
    if low.contains("rewrite") || low.contains("peephole") || low.contains("ast") {
        set(&mut mask, 30); // R6
    }
    if low.contains("merkle") || low.contains("framed_") || low.contains("blake3") || low.contains("hashlib") {
        set(&mut mask, 31); // R7
    }

    if low.contains("commut") || low.contains("bernstein") || low.contains("join_all") {
        set(&mut mask, 32); // T0
    }
    if low.contains("chan") || low.contains("mpsc") || low.contains("queue") {
        set(&mut mask, 33); // T1
    }
    if low.contains("mutex") || low.contains("lock") || c.contains(".await") || c.contains("async ") {
        set(&mut mask, 34); // T2
    }
    if low.contains("backoff") || low.contains("retry") || low.contains("idempoten") {
        set(&mut mask, 35); // T3
    }
    if low.contains("lamport") || low.contains("instant") || low.contains("systemtime") || low.contains("timestamp") {
        set(&mut mask, 36); // T4
    }
    if low.contains("cas_") || low.contains("compare_exchange") || low.contains("compare_and_swap") {
        set(&mut mask, 37); // T5
    }
    if low.contains("deadline") || low.contains("timeout") || low.contains("abortsignal") {
        set(&mut mask, 38); // T6
    }
    if low.contains("quorum") || low.contains("epoch") || low.contains("votes") {
        set(&mut mask, 39); // T7
    }

    if low.contains("check_cap") || low.contains("capability") || low.contains("sandbox") {
        set(&mut mask, 40); // E0
    }
    if low.contains("select ") || low.contains("innerhtml") || low.contains("safe_rel_path") || c.contains("..") {
        set(&mut mask, 41); // E1
    }
    if low.contains("compare_digest") || low.contains("constanttime") || low.contains("ct_eq") || low.contains("ed25519") {
        set(&mut mask, 42); // E2
    }
    if low.contains("owner_id") || low.contains("caller_id") || low.contains("is_admin") || low.contains("authz") {
        set(&mut mask, 43); // E3
    }
    if low.contains("max_bytes") || low.contains("max_depth") || low.contains("quota") || low.contains("fuel") {
        set(&mut mask, 44); // E4
    }
    if c.contains("[REDACTED]") || low.contains("secret") || low.contains("zeroize") || low.contains("api_key") || low.contains("password") {
        set(&mut mask, 45); // E5
    }
    if low.contains("splitmix64") || low.contains("seed") || low.contains("random") {
        set(&mut mask, 46); // E6
    }
    if low.contains("allow-scripts") || low.contains("connect-src") {
        set(&mut mask, 47); // E7
    }

    if low.contains("contract") || low.contains("precondition") || low.contains("postcondition") {
        set(&mut mask, 48); // M0
    }
    if low.contains("retryable") || c.contains("catch") || c.contains("except") || c.contains("503") {
        set(&mut mask, 49); // M1
    }
    if low.contains("schema") || low.contains("backward_compat") {
        set(&mut mask, 50); // M2
    }
    if low.contains("closedinterval") || c.contains("private ") {
        set(&mut mask, 51); // M3
    }
    if low.contains("pure") || low.contains("decide_") {
        set(&mut mask, 52); // M4
    }
    if low.contains("page_limit") || low.contains("cursor") || low.contains("limit") {
        set(&mut mask, 53); // M5
    }
    if low.contains("measured_pj") || low.contains("reported_pj") || low.contains("joule") {
        set(&mut mask, 54); // M6
    }
    if low.contains("_v1") && low.contains("_v2") {
        set(&mut mask, 55); // M7
    }

    if low.contains("oracle") || low.contains("assert") {
        set(&mut mask, 56); // G0
    }
    if low.contains("mutant") {
        set(&mut mask, 57); // G1
    }
    if low.contains("monotone") || low.contains("is_sorted") {
        set(&mut mask, 58); // G2
    }
    if low.contains("_ms") || low.contains("_sec") || low.contains("_uj") || low.contains("_pj") || low.contains("same_unit") {
        set(&mut mask, 59); // G3
    }
    if low.contains("conserved") || low.contains("divmod") {
        set(&mut mask, 60); // G4
    }
    if low.contains("pd_clamp") || low.contains("u_max") {
        set(&mut mask, 61); // G5
    }
    if low.contains("replay") || low.contains("fnv1a") {
        set(&mut mask, 62); // G6
    }
    if low.contains("retracted") || low.contains("non_arbiter") || low.contains("arbiter_resolution") {
        set(&mut mask, 63); // G7
    }

    if mask == 0 {
        set(&mut mask, 6); // Default minimal binding V6
    }
    NucleusFootprint(mask)
}
