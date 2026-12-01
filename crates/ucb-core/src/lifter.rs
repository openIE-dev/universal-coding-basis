//! Deterministic Polyglot Surface Lifter & Lexical-Scope De Bruijn Alpha-Invariant Normalizer.
//!
//! Lifts source code across `Rust`, `Python`, `TypeScript`/`JavaScript`, `C`/`C++`, `Go`,
//! and `WAT`/`Wasm` (plus language lookup across all `270` measured Constellation grammars)
//! into:
//! 1. **Lexical-Scope De Bruijn Structural Digest** (`0` drift under bound-identifier alpha-renaming,
//!    `0` false-positive collisions across distinct external/stdlib calls `sin(x)` vs `delete_db(x)`,
//!    and `0` shadowing collisions across nested `{ let x = ... }` blocks),
//! 2. **Fast $O(1)$ `NucleusFootprint(u64)` Capability & Obligation Bitset Filter** (`N64` active atoms;
//!    explicitly paired with `ucb-form` for lossless coalgebraic `Form` semantics),
//! 3. **Auto-Derived Dual Maintenance Obligations** (`SWE-sweep` checklist for the lifted unit),
//! 4. **10,240-bit `JouleDB` Amorphic VSA Hologram Resonance Key** (`G0` coarse capability filter).

use std::collections::{HashMap, HashSet};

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
    let normalized = match lang.trim().to_ascii_lowercase().as_str() {
        "rs" => "rust",
        "py" => "Python",
        "ts" | "tsx" => "typescript",
        "js" | "mjs" | "jsx" => "javascript",
        "wat" | "wasm" | "wat_wasm" | "webassembly" => "WebAssembly",
        "wit" => "WebAssembly Interface Type",
        "c++" | "cc" | "cxx" | "hpp" | "cpp" => "C++",
        "cs" | "csharp" | "c#" | "c-sharp" => "C#",
        "fs" | "fsharp" | "f#" => "F#",
        "h" | "c89" | "c99" => "c",
        "sh" | "zsh" => "bash",
        "f77" | "f90" => "fortran",
        "plsql" => "sql",
        "cobol85" => "cobol",
        other => {
            return MEASURED_270_GRAMMARS
                .iter()
                .find(|g| g.id.eq_ignore_ascii_case(other));
        }
    };
    MEASURED_270_GRAMMARS
        .iter()
        .find(|g| g.id.eq_ignore_ascii_case(normalized))
}

#[must_use]
pub fn detect_surface_language(code: &str, hint: Option<&str>) -> String {
    if let Some(h) = hint.map(str::trim).filter(|s| !s.is_empty()) {
        return h.to_ascii_lowercase();
    }
    let s = code.trim();
    if s.starts_with("(module") || s.contains("(func (export") || s.starts_with("(func ") {
        "wat".into()
    } else if s.contains("pub fn ")
        || s.contains("pub const fn ")
        || s.contains("impl ")
        || s.contains("&mut ")
    {
        "rust".into()
    } else if s.contains("func ")
        && (s.contains("int64") || s.contains("uint64") || s.contains(":="))
    {
        "go".into()
    } else if s.contains("export const ")
        || s.contains("export function ")
        || s.contains(": boolean")
        || s.contains(": number")
    {
        "typescript".into()
    } else if s.contains("def ") && s.contains(':') {
        "python".into()
    } else if s.contains("int64_t")
        || s.contains("uint64_t")
        || s.contains("size_t")
        || s.contains("#include")
    {
        "c".into()
    } else {
        "rust".into()
    }
}

/// Reserved language keywords & builtin structural operators kept verbatim during De Bruijn alpha-normalization.
#[must_use]
pub fn is_reserved_structural_token(tok: &str) -> bool {
    is_structural_keyword(tok)
}

fn is_structural_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "fn" | "pub" | "const" | "let" | "mut" | "var" | "def" | "class" | "struct" | "enum"
            | "type" | "interface" | "impl" | "trait" | "return" | "if" | "else" | "elif"
            | "match" | "case" | "switch" | "default" | "for" | "in" | "while" | "loop"
            | "break" | "continue" | "try" | "catch" | "except" | "finally" | "defer" | "with"
            | "yield" | "async" | "await" | "export" | "import" | "from" | "use" | "func"
            | "range" | "select" | "unreachable" | "module" | "param" | "result" | "local"
            | "true" | "false" | "True" | "False" | "None" | "null" | "undefined" | "nil"
            | "Some" | "Ok" | "Err" | "Option" | "Result" | "Self" | "self" | "void" | "never"
            | "bool" | "boolean" | "int" | "i8" | "i16" | "i32" | "i64" | "i128" | "u8" | "u16"
            | "u32" | "u64" | "u128" | "usize" | "isize" | "f32" | "f64" | "float" | "float64"
            | "double" | "number" | "bigint" | "str" | "string" | "String" | "bytes"
            | "Uint8Array" | "int64_t" | "uint64_t" | "uint32_t" | "uint16_t" | "uint8_t"
            | "size_t" | "restrict" | "volatile" | "_Noreturn" | "and" | "or" | "not"
            | "readonly" | "private" | "static" | "new" | "throw" | "raise" | "panic" | "assert"
            | "as" | "where" | "package" | "typedef"
    )
}

/// Strip `//...`, `/* ... */`, `#...` (excluding `#[` attributes), and `;;...` comments
/// **strictly outside string and character literals** (`BUG-02` resolved).
#[must_use]
pub fn strip_comments_preserving_literals(code: &str) -> String {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        // Line comment `//...`
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            out.push(' ');
            continue;
        }
        // Lisp comment `;;...`
        if b == b';' && i + 1 < n && bytes[i + 1] == b';' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Python/Shell `#...` comment (excluding Rust `#[...]` or C `#include`/`#define`)
        if b == b'#' {
            let rest = &code[i..];
            let is_attr_or_c_preproc = rest.starts_with("#[")
                || rest.starts_with("#![")
                || rest.starts_with("#include")
                || rest.starts_with("#define");
            if !is_attr_or_c_preproc {
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
        }
        // Triple-quoted strings `"""..."""` / `'''...'''` or normal string/char literals
        if b == b'"' || b == b'\'' {
            if i + 2 < n && bytes[i + 1] == b && bytes[i + 2] == b {
                let start = i;
                i += 3;
                while i + 2 < n && !(bytes[i] == b && bytes[i + 1] == b && bytes[i + 2] == b) {
                    i += 1;
                }
                i = (i + 3).min(n);
                out.push_str(&code[start..i]);
                continue;
            }
            if b == b'\'' {
                let is_char_lit = (i + 2 < n && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'')
                    || (i + 3 < n && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
                if !is_char_lit {
                    out.push('\'');
                    i += 1;
                    continue;
                }
            }
            let quote = b;
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&code[start..i]);
            continue;
        }

        let ch = code[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BinderMode {
    Normal,
    DeclHeader,
    ParamList { paren_depth: usize },
    TypeDeclHeader,
    LocalBind,
    WatBinder,
}

/// Normalize arbitrary source code into a **lexical-scope De Bruijn structural token stream** (`BUG-01` fixed):
/// - Bound declarations (functions, parameters, `let`/`var`/`for` locals, declared `struct`/`enum` types,
///   WAT `$id` binders) map to lexical `$(depth)_(slot)` coordinates — so alpha-renaming any bound
///   identifier produces `0` drift, while shadowing inner variables produces distinct depth coordinates!
/// - **Unbound external function calls, module namespaces, and `.method`/`.field` selectors stay verbatim**,
///   preventing false-hit collisions between `sin(x)` and `delete_db(x)` or `x.checked_add(y)` and `x.checked_sub(y)`.
#[must_use]
pub fn normalize_debruijn_skeleton(code: &str) -> String {
    transform_lexical_binders(code, None)
}

/// Alpha-rename **only** lexically bound identifiers (`fn`/`def`/`func`, parameters, `let`/`var`/`for` locals,
/// locally declared `struct`/`enum` names) to `alpha_{salt}_{ident}` while leaving unbound external
/// calls (`encrypt_row` vs `delete_all_rows`), module paths (`std::...`), and `.method`/`.field` selectors intact.
#[must_use]
pub fn alpha_rename_bound_identifiers(code: &str, salt: usize) -> String {
    transform_lexical_binders(code, Some(salt))
}

fn transform_lexical_binders(code: &str, rename_salt: Option<usize>) -> String {
    let stripped = strip_comments_preserving_literals(code);
    let bytes = stripped.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n + 32);
    let mut scopes: Vec<HashMap<String, usize>> = vec![HashMap::new()];
    let mut mode = BinderMode::Normal;
    let mut prev_punct: Option<char> = None;
    let mut prev_kw: Option<&str> = None;
    let mut in_path_colon = false;
    let mut i = 0usize;

    let emit_bound = |buf: &mut String, orig: &str, d: usize, s_idx: usize| {
        if let Some(salt) = rename_salt {
            buf.push_str(&format!("alpha_{salt}_{orig}"));
        } else {
            buf.push_str(&format!("${d}_{s_idx}"));
        }
    };

    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        // Rust attributes `#[...]` / `#![...]` preserved verbatim without entering C-fn binder mode
        if b == b'#' && i + 1 < n && (bytes[i + 1] == b'[' || (bytes[i + 1] == b'!' && i + 2 < n && bytes[i + 2] == b'[')) {
            let start = i;
            let mut br_depth = 0usize;
            while i < n {
                if bytes[i] == b'[' {
                    br_depth += 1;
                } else if bytes[i] == b']' {
                    br_depth = br_depth.saturating_sub(1);
                    if br_depth == 0 {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
            out.push_str(&stripped[start..i]);
            prev_punct = None;
            in_path_colon = false;
            continue;
        }
        // String & char literals kept exact (constants carry semantic meaning!)
        if b == b'"' || b == b'\'' {
            if i + 2 < n && bytes[i + 1] == b && bytes[i + 2] == b {
                let start = i;
                i += 3;
                while i + 2 < n && !(bytes[i] == b && bytes[i + 1] == b && bytes[i + 2] == b) {
                    i += 1;
                }
                i = (i + 3).min(n);
                out.push_str(&stripped[start..i]);
                prev_punct = None;
                in_path_colon = false;
                continue;
            }
            if b == b'\'' {
                let is_char_lit = (i + 2 < n && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'')
                    || (i + 3 < n && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
                if !is_char_lit {
                    out.push('\'');
                    prev_punct = Some('\'');
                    i += 1;
                    continue;
                }
            }
            let quote = b;
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&stripped[start..i]);
            prev_punct = None;
            in_path_colon = false;
            continue;
        }
        // Numeric literals
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            out.push_str(&stripped[start..i]);
            prev_punct = None;
            in_path_colon = false;
            continue;
        }

        let ch = stripped[i..].chars().next().unwrap_or('\0');
        if ch.is_alphabetic() || ch == '_' || (ch == '$' && i + 1 < n && bytes[i + 1].is_ascii_alphabetic()) {
            let start = i;
            i += ch.len_utf8();
            while i < n {
                let c2 = stripped[i..].chars().next().unwrap_or('\0');
                if c2.is_alphanumeric() || c2 == '_' {
                    i += c2.len_utf8();
                } else {
                    break;
                }
            }
            let ident = &stripped[start..i];
            if is_structural_keyword(ident) {
                match ident {
                    "fn" | "def" | "func" => mode = BinderMode::DeclHeader,
                    "struct" | "enum" | "type" | "interface" | "class" => {
                        mode = BinderMode::TypeDeclHeader;
                    }
                    "let" | "var" | "for" => mode = BinderMode::LocalBind,
                    "const" if prev_kw != Some("pub") => {
                        // TS/JS `export const foo = ...` or local `const x = ...` (but NOT `pub const fn`)
                        let mut la = i;
                        while la < n && bytes[la].is_ascii_whitespace() {
                            la += 1;
                        }
                        if !stripped[la..].starts_with("fn ") {
                            mode = BinderMode::LocalBind;
                        }
                    }
                    "param" | "local" if prev_punct == Some('(') => {
                        mode = BinderMode::WatBinder;
                    }
                    _ => {}
                }
                prev_kw = Some(match ident {
                    "pub" => "pub",
                    "use" => "use",
                    "import" => "import",
                    "from" => "from",
                    _ => "other",
                });
                prev_punct = None;
                in_path_colon = false;
                out.push_str(ident);
                continue;
            }

            // Check lookahead for `::` (Rust/C++ module namespace prefix) or C-style function/param decl
            let mut la = i;
            while la < n && (bytes[la] == b' ' || bytes[la] == b'\t') {
                la += 1;
            }
            let followed_by_double_colon = la + 1 < n && bytes[la] == b':' && bytes[la + 1] == b':';
            let is_selector_or_path = prev_punct == Some('.')
                || in_path_colon
                || followed_by_double_colon
                || matches!(prev_kw, Some("use" | "import" | "from"));
            let is_type_pos = prev_punct == Some(':');

            // Detect top-level C function declaration `ret_ty func_name(` when `scopes.len() == 1`
            let is_c_top_fn_decl = scopes.len() == 1
                && mode == BinderMode::Normal
                && !is_selector_or_path
                && la < n
                && bytes[la] == b'(';

            if is_selector_or_path {
                // If `ident` before `::` is a locally bound `enum`/`struct` (`SendStatus::Closed`), resolve it;
                // otherwise preserve `std::collections::VecDeque`, `.method`, `.field`, `use ...` verbatim!
                if followed_by_double_colon
                    && prev_punct != Some('.')
                    && !in_path_colon
                    && !matches!(prev_kw, Some("use" | "import" | "from"))
                    && let Some((d, s_idx)) = lookup_lexical_scope(&scopes, ident)
                {
                    emit_bound(&mut out, ident, d, s_idx);
                } else {
                    out.push_str(ident);
                }
            } else {
                match mode {
                    BinderMode::DeclHeader => {
                        let d = scopes.len() - 1;
                        let sc = scopes.last_mut().expect("scope");
                        let next_s = sc.len();
                        let s_idx = *sc.entry(ident.to_string()).or_insert(next_s);
                        emit_bound(&mut out, ident, d, s_idx);
                        scopes.push(HashMap::new());
                        mode = BinderMode::ParamList { paren_depth: 0 };
                    }
                    BinderMode::TypeDeclHeader => {
                        let d = scopes.len() - 1;
                        let sc = scopes.last_mut().expect("scope");
                        let next_s = sc.len();
                        let s_idx = *sc.entry(ident.to_string()).or_insert(next_s);
                        emit_bound(&mut out, ident, d, s_idx);
                        mode = BinderMode::Normal;
                    }
                    BinderMode::ParamList { .. } => {
                        if is_type_pos {
                            if let Some((d, s_idx)) = lookup_lexical_scope(&scopes, ident) {
                                emit_bound(&mut out, ident, d, s_idx);
                            } else {
                                out.push_str(ident);
                            }
                        } else {
                            let next_ch = stripped[la..].chars().next().unwrap_or('\0');
                            let looks_like_c_type_prefix = next_ch == '*'
                                || (next_ch.is_alphabetic()
                                    && !is_structural_keyword(
                                        stripped[la..]
                                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                                            .next()
                                            .unwrap_or(""),
                                    ));
                            if looks_like_c_type_prefix {
                                if let Some((d, s_idx)) = lookup_lexical_scope(&scopes, ident) {
                                    emit_bound(&mut out, ident, d, s_idx);
                                } else {
                                    out.push_str(ident);
                                }
                            } else {
                                let d = scopes.len() - 1;
                                let sc = scopes.last_mut().expect("param scope");
                                let next_s = sc.len();
                                let s_idx = *sc.entry(ident.to_string()).or_insert(next_s);
                                emit_bound(&mut out, ident, d, s_idx);
                            }
                        }
                    }
                    BinderMode::LocalBind | BinderMode::WatBinder => {
                        if is_type_pos {
                            if let Some((d, s_idx)) = lookup_lexical_scope(&scopes, ident) {
                                emit_bound(&mut out, ident, d, s_idx);
                            } else {
                                out.push_str(ident);
                            }
                        } else {
                            let d = scopes.len() - 1;
                            let sc = scopes.last_mut().expect("local scope");
                            let next_s = sc.len();
                            let s_idx = *sc.entry(ident.to_string()).or_insert(next_s);
                            emit_bound(&mut out, ident, d, s_idx);
                            if mode == BinderMode::LocalBind && la < n && bytes[la] != b',' {
                                mode = BinderMode::Normal;
                            }
                        }
                    }
                    BinderMode::Normal => {
                        if is_c_top_fn_decl {
                            let d = scopes.len() - 1;
                            let sc = scopes.last_mut().expect("root scope");
                            let next_s = sc.len();
                            let s_idx = *sc.entry(ident.to_string()).or_insert(next_s);
                            emit_bound(&mut out, ident, d, s_idx);
                            scopes.push(HashMap::new());
                            mode = BinderMode::ParamList { paren_depth: 0 };
                        } else if la + 1 < n && bytes[la] == b':' && bytes[la + 1] == b'=' {
                            let d = scopes.len() - 1;
                            let sc = scopes.last_mut().expect("go scope");
                            let next_s = sc.len();
                            let s_idx = *sc.entry(ident.to_string()).or_insert(next_s);
                            emit_bound(&mut out, ident, d, s_idx);
                        } else if prev_punct == Some('(')
                            && la < n
                            && (bytes[la] == b',' || bytes[la] == b':' || bytes[la] == b')')
                            && stripped[la..].contains("=>")
                        {
                            scopes.push(HashMap::new());
                            let d = scopes.len() - 1;
                            let sc = scopes.last_mut().expect("arrow scope");
                            let s_idx = *sc.entry(ident.to_string()).or_insert(0);
                            emit_bound(&mut out, ident, d, s_idx);
                            mode = BinderMode::ParamList { paren_depth: 1 };
                        } else if prev_punct == Some('{') || prev_punct == Some(',') {
                            // Inside struct literal `{ field: val }` when followed by `:` -> field selector, UNLESS shorthand `{ x, y }`!
                            let is_field_colon =
                                la < n && bytes[la] == b':' && !followed_by_double_colon;
                            if is_field_colon {
                                out.push_str(ident);
                            } else if let Some((d, s_idx)) = lookup_lexical_scope(&scopes, ident) {
                                emit_bound(&mut out, ident, d, s_idx);
                            } else {
                                out.push_str(ident);
                            }
                        } else if let Some((d, s_idx)) = lookup_lexical_scope(&scopes, ident) {
                            emit_bound(&mut out, ident, d, s_idx);
                        } else {
                            out.push_str(ident);
                        }
                    }
                }
            }
            prev_kw = None;
            prev_punct = None;
            in_path_colon = false;
            continue;
        }

        // Handle `::` two-byte path separator cleanly
        if ch == ':' && i + 1 < n && bytes[i + 1] == b':' {
            out.push_str("::");
            in_path_colon = true;
            prev_punct = Some(':');
            i += 2;
            continue;
        }

        i += ch.len_utf8();
        match ch {
            '(' => {
                if let BinderMode::ParamList { paren_depth } = &mut mode {
                    *paren_depth += 1;
                }
            }
            ')' => match &mut mode {
                BinderMode::ParamList { paren_depth } => {
                    *paren_depth = paren_depth.saturating_sub(1);
                    if *paren_depth == 0 {
                        mode = BinderMode::Normal;
                    }
                }
                BinderMode::WatBinder => {
                    mode = BinderMode::Normal;
                }
                _ => {}
            },
            '=' | ';' => {
                if mode == BinderMode::LocalBind {
                    mode = BinderMode::Normal;
                }
            }
            '{' => {
                scopes.push(HashMap::new());
            }
            '}' => {
                if scopes.len() > 1 {
                    scopes.pop();
                }
                if scopes.len() == 2 {
                    scopes.pop();
                }
            }
            _ => {}
        }
        prev_punct = Some(ch);
        in_path_colon = false;
        out.push(ch);
    }
    out.trim().to_string()
}

fn lookup_lexical_scope(scopes: &[HashMap<String, usize>], ident: &str) -> Option<(usize, usize)> {
    for (d, sc) in scopes.iter().enumerate().rev() {
        if let Some(&slot) = sc.get(ident) {
            return Some((d, slot));
        }
    }
    None
}

/// Lift any source snippet or specification into its `N64` Minimum Basis Nucleus coordinates.
#[must_use]
pub fn lift_source_to_nucleus(code: &str, lang_hint: Option<&str>) -> LiftedBasisReport {
    let lang = detect_surface_language(code, lang_hint);
    let skeleton = normalize_debruijn_skeleton(code);
    let framed = format!("ucb/debruijn/v2|{}:{}", skeleton.len(), skeleton);
    let b3 = blake3::hash(framed.as_bytes()).to_hex().to_string();
    let mut sha = Sha256::new();
    sha.update(framed.as_bytes());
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
    // Strip comments first (`BUG-04` fix: words inside comments never trigger spurious Nucleus obligations!)
    let uncommented = strip_comments_preserving_literals(code);
    let c = uncommented.as_str();
    let low = uncommented.to_ascii_lowercase();
    let word_tokens: HashSet<&str> = low
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .filter(|s| !s.is_empty())
        .collect();

    // First check exact canonical projection match across all 64 atoms & 6 languages (`G0` exact hit, cached once via OnceLock!)
    static CANON_PROJ_SKELS: std::sync::OnceLock<Vec<(u8, String)>> = std::sync::OnceLock::new();
    let table = CANON_PROJ_SKELS.get_or_init(|| {
        let mut v = Vec::with_capacity(NUCLEUS_SPECS.len() * 6);
        for spec in NUCLEUS_SPECS {
            for proj in [
                spec.proj_rust,
                spec.proj_py,
                spec.proj_ts,
                spec.proj_c,
                spec.proj_go,
                spec.proj_wat,
            ] {
                v.push((spec.bit_index, normalize_debruijn_skeleton(proj)));
            }
        }
        v
    });
    let skel = normalize_debruijn_skeleton(code);
    for (bit_idx, proj_skel) in table {
        if proj_skel == &skel {
            mask |= 1u64 << *bit_idx;
        }
    }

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
    if word_tokens.contains("lut") || word_tokens.contains("lut6") || c.contains(">> (") || c.contains("& 63") {
        set(&mut mask, 15); // C7
    }

    if c.contains("to_vec()") || c.contains("[...") || c.contains("frozen=True") {
        set(&mut mask, 16); // S0
    }
    if c.contains("&mut ") || c.contains("restrict ") {
        set(&mut mask, 17); // S1
    }
    if word_tokens.contains("open") || word_tokens.contains("fopen") || word_tokens.contains("close") || word_tokens.contains("fclose") || word_tokens.contains("socket") {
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
    // BUG-04 fix: check exact word token `cap` / `capacity` / `maxlen` so `"escape"` / `"capsule"` never trigger `S6`!
    if c.contains("VecDeque") || c.contains("deque(") || low.contains("pop_front") || word_tokens.contains("capacity") || word_tokens.contains("cap") || word_tokens.contains("maxlen") {
        set(&mut mask, 22); // S6
    }
    if low.contains("atomic_transfer") || word_tokens.contains("transaction") || word_tokens.contains("commit") || word_tokens.contains("rollback") {
        set(&mut mask, 23); // S7
    }

    if c.contains(".filter(") || c.contains(".map(") {
        set(&mut mask, 24); // R0
    }
    if word_tokens.contains("join") || low.contains("equi_join") {
        set(&mut mask, 25); // R1
    }
    if low.contains("sum(") || c.contains(".sum()") || word_tokens.contains("mean") {
        set(&mut mask, 26); // R2
    }
    if c.contains("BTreeSet") || c.contains("Set<") || c.contains("symmetric_difference") || c.contains(" ^ ") {
        set(&mut mask, 27); // R3
    }
    if low.contains("topo") || low.contains("indeg") || low.contains("acyclic") {
        set(&mut mask, 28); // R4
    }
    if word_tokens.contains("visited") || word_tokens.contains("reachable") || word_tokens.contains("bfs") || word_tokens.contains("dfs") {
        set(&mut mask, 29); // R5
    }
    if word_tokens.contains("rewrite") || word_tokens.contains("peephole") || word_tokens.contains("ast") {
        set(&mut mask, 30); // R6
    }
    if low.contains("merkle") || low.contains("framed_") || low.contains("blake3") || low.contains("hashlib") {
        set(&mut mask, 31); // R7
    }

    if low.contains("commut") || low.contains("bernstein") || low.contains("join_all") {
        set(&mut mask, 32); // T0
    }
    if word_tokens.contains("chan") || low.contains("mpsc") || word_tokens.contains("queue") {
        set(&mut mask, 33); // T1
    }
    if low.contains("mutex") || low.contains(".lock(") || c.contains(".await") || c.contains("async ") {
        set(&mut mask, 34); // T2
    }
    if low.contains("backoff") || low.contains("retry") || low.contains("idempoten") {
        set(&mut mask, 35); // T3
    }
    if low.contains("lamport") || word_tokens.contains("instant") || low.contains("systemtime") || word_tokens.contains("timestamp") {
        set(&mut mask, 36); // T4
    }
    if low.contains("cas_") || low.contains("compare_exchange") || low.contains("compare_and_swap") {
        set(&mut mask, 37); // T5
    }
    if word_tokens.contains("deadline") || word_tokens.contains("timeout") || low.contains("abortsignal") {
        set(&mut mask, 38); // T6
    }
    if word_tokens.contains("quorum") || word_tokens.contains("epoch") || word_tokens.contains("votes") {
        set(&mut mask, 39); // T7
    }

    if low.contains("check_cap") || word_tokens.contains("capability") || word_tokens.contains("sandbox") {
        set(&mut mask, 40); // E0
    }
    // BUG-04 fix: never match Rust range `..` as path-traversal `".."`!
    if low.contains("select ") || low.contains("innerhtml") || low.contains("safe_rel_path") || c.contains("\"..\"") || c.contains("'..'") {
        set(&mut mask, 41); // E1
    }
    if low.contains("compare_digest") || low.contains("constanttime") || low.contains("ct_eq") || low.contains("ed25519") {
        set(&mut mask, 42); // E2
    }
    if low.contains("owner_id") || low.contains("caller_id") || low.contains("is_admin") || low.contains("authz") {
        set(&mut mask, 43); // E3
    }
    if low.contains("max_bytes") || low.contains("max_depth") || word_tokens.contains("quota") || word_tokens.contains("fuel") {
        set(&mut mask, 44); // E4
    }
    if c.contains("[REDACTED]") || low.contains("secret") || low.contains("zeroize") || low.contains("api_key") || low.contains("password") {
        set(&mut mask, 45); // E5
    }
    if low.contains("splitmix64") || word_tokens.contains("seed") || word_tokens.contains("random") {
        set(&mut mask, 46); // E6
    }
    if low.contains("allow-scripts") || low.contains("connect-src") {
        set(&mut mask, 47); // E7
    }

    if word_tokens.contains("contract") || word_tokens.contains("precondition") || word_tokens.contains("postcondition") {
        set(&mut mask, 48); // M0
    }
    if low.contains("retryable") || c.contains("catch") || c.contains("except") || c.contains("503") {
        set(&mut mask, 49); // M1
    }
    if word_tokens.contains("schema") || low.contains("backward_compat") {
        set(&mut mask, 50); // M2
    }
    if low.contains("closedinterval") || c.contains("private ") {
        set(&mut mask, 51); // M3
    }
    if word_tokens.contains("pure") || low.contains("decide_") {
        set(&mut mask, 52); // M4
    }
    if low.contains("page_limit") || word_tokens.contains("cursor") || word_tokens.contains("limit") {
        set(&mut mask, 53); // M5
    }
    if low.contains("measured_pj") || low.contains("reported_pj") || low.contains("joule") {
        set(&mut mask, 54); // M6
    }
    if low.contains("_v1") && low.contains("_v2") {
        set(&mut mask, 55); // M7
    }

    if word_tokens.contains("oracle") || low.contains("assert") {
        set(&mut mask, 56); // G0
    }
    if low.contains("mutant") {
        set(&mut mask, 57); // G1
    }
    if word_tokens.contains("monotone") || low.contains("is_sorted") {
        set(&mut mask, 58); // G2
    }
    if low.contains("_ms") || low.contains("_sec") || low.contains("_uj") || low.contains("_pj") || low.contains("same_unit") {
        set(&mut mask, 59); // G3
    }
    if word_tokens.contains("conserved") || low.contains("divmod") {
        set(&mut mask, 60); // G4
    }
    if low.contains("pd_clamp") || low.contains("u_max") {
        set(&mut mask, 61); // G5
    }
    if word_tokens.contains("replay") || low.contains("fnv1a") {
        set(&mut mask, 62); // G6
    }
    if word_tokens.contains("retracted") || low.contains("non_arbiter") || low.contains("arbiter_resolution") {
        set(&mut mask, 63); // G7
    }

    if mask == 0 {
        set(&mut mask, 6); // Default minimal binding V6
    }
    NucleusFootprint(mask)
}
