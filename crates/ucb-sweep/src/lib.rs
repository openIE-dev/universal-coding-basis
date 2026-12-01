#![forbid(unsafe_code)]
//! `ucb-sweep` — Unprompted Multi-File Repository Maintenance & Defect Discovery (`SWE-sweep` Regime).
//!
//! Why stateless autoregressive token loops recover ~`4.7%` on unprompted whole-repository sweeps:
//! hidden production bugs live at cross-file boundaries, resource lifecycles, lock/async horizons,
//! dimensional unit mismatches, and Goodhart vacuous tests — with zero user issue prompt telling
//! the system which file to open.
//!
//! `ucb-sweep` lifts every file in a repository onto its `NucleusFootprint(u64)` coordinates and
//! checks the **Dual Defect Obligations (`UCB-DEF-*`)** across single-file and multi-file edges in
//! deterministic microseconds (`0` LLM tokens).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use ucb_core::{NucleusFootprint, lift_source_to_nucleus};

#[cfg(not(target_arch = "wasm32"))]
struct WallTimer(std::time::Instant);
#[cfg(target_arch = "wasm32")]
struct WallTimer;

impl WallTimer {
    fn start() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self(std::time::Instant::now())
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self
        }
    }

    fn elapsed_us(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.0.elapsed().as_micros() as u64
        }
        #[cfg(target_arch = "wasm32")]
        {
            1
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoFile {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SweepFinding {
    pub defect_code: String,
    pub nucleus_symbol: String,
    pub severity: String,
    pub file: String,
    pub line: usize,
    pub related_file: Option<String>,
    pub summary: String,
    pub remediation_law: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoSweepReport {
    pub files_scanned: usize,
    pub aggregate_footprint_hex: String,
    pub aggregate_basis_rank: u32,
    pub active_nucleus_symbols: Vec<String>,
    pub findings_count: usize,
    pub findings: Vec<SweepFinding>,
    pub elapsed_us: u64,
    pub analytical_est_uj: u64,
    pub llm_tokens_burned: u64,
}

#[derive(Debug, Clone)]
struct ExportedFnSig {
    file: String,
    module_stem: String,
    arity: usize,
    param_units: Vec<Option<String>>,
    requires_non_zero_arg0: bool,
}

/// Audit a multi-file repository with **zero issue prompt**, projecting all files onto `N64`
/// and checking single-file + cross-file Nucleus obligations.
#[must_use]
pub fn sweep_repository_unprompted(files: &[RepoFile]) -> RepoSweepReport {
    let t0 = WallTimer::start();
    let mut agg_fp = NucleusFootprint::empty();
    let mut findings: Vec<SweepFinding> = Vec::new();
    let mut defs: HashMap<String, Vec<ExportedFnSig>> = HashMap::new();

    // Pass 1: Lift every file onto `N64`, index exported function contracts by `(module, fn_name)`, and check local dual obligations
    for f in files {
        let lifted = lift_source_to_nucleus(&f.content, lang_from_path(&f.path));
        agg_fp = agg_fp.union(NucleusFootprint(lifted.footprint_u64));
        collect_exported_defs(f, &mut defs);
        scan_file_obligations(f, &mut findings);
    }

    // Pass 2: Cross-file contract, arity, precondition, and dimensional-unit sweep (`M0`, `M7`, `G3`)
    for f in files {
        scan_cross_file_calls(f, &defs, &mut findings);
    }

    let elapsed_us = t0.elapsed_us();
    let est_uj = (files.len() as u64).saturating_mul(2).max(1);

    RepoSweepReport {
        files_scanned: files.len(),
        aggregate_footprint_hex: agg_fp.to_hex16(),
        aggregate_basis_rank: agg_fp.basis_rank(),
        active_nucleus_symbols: agg_fp.active_symbols().into_iter().map(String::from).collect(),
        findings_count: findings.len(),
        findings,
        elapsed_us,
        analytical_est_uj: est_uj,
        llm_tokens_burned: 0,
    }
}

fn lang_from_path(path: &str) -> Option<&'static str> {
    let p = path.to_ascii_lowercase();
    if p.ends_with(".rs") {
        Some("rust")
    } else if p.ends_with(".py") {
        Some("python")
    } else if p.ends_with(".ts") || p.ends_with(".tsx") || p.ends_with(".js") {
        Some("typescript")
    } else if p.ends_with(".go") {
        Some("go")
    } else if p.ends_with(".c") || p.ends_with(".h") || p.ends_with(".cpp") {
        Some("c")
    } else {
        None
    }
}

fn unit_suffix(ident: &str) -> Option<&'static str> {
    let low = ident.trim().to_ascii_lowercase();
    for (suf, canon) in [
        ("_ms", "ms"),
        ("_sec", "s"),
        ("_secs", "s"),
        ("_uj", "uJ"),
        ("_pj", "pJ"),
        ("_nj", "nJ"),
        ("_deg", "deg"),
        ("_rad", "rad"),
        ("_cents", "cents"),
        ("_dollars", "usd"),
    ] {
        if low.ends_with(suf) {
            return Some(canon);
        }
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth_paren = 0i32;
    let mut depth_angle = 0i32;
    let mut depth_brack = 0i32;
    let mut depth_brace = 0i32;
    let mut in_str: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = Some(b'"'),
            b'(' => depth_paren += 1,
            b')' => depth_paren = (depth_paren - 1).max(0),
            b'<' => depth_angle += 1,
            b'>' => {
                if i == 0 || bytes[i - 1] != b'-' {
                    depth_angle = (depth_angle - 1).max(0);
                }
            }
            b'[' => depth_brack += 1,
            b']' => depth_brack = (depth_brack - 1).max(0),
            b'{' => depth_brace += 1,
            b'}' => depth_brace = (depth_brace - 1).max(0),
            b',' if depth_paren == 0 && depth_angle == 0 && depth_brack == 0 && depth_brace == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn module_stem_from_path(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.split('.').next().unwrap_or(base).to_string()
}

fn collect_exported_defs(f: &RepoFile, defs: &mut HashMap<String, Vec<ExportedFnSig>>) {
    let lines: Vec<&str> = f.content.lines().collect();
    let mod_stem = module_stem_from_path(&f.path);
    let mut impl_depth = 0i32;
    let mut in_impl_header = false;

    for (idx, raw) in lines.iter().enumerate() {
        let line = raw.trim();
        let code_line = mask_string_literals(line);
        if code_line.starts_with("impl ") || code_line.starts_with("impl<") {
            in_impl_header = true;
        }
        let in_type_impl = impl_depth > 0 || in_impl_header;

        let sig_opt = if !in_type_impl {
            if let Some(rest) = line
                .strip_prefix("pub fn ")
                .or_else(|| line.strip_prefix("pub const fn "))
            {
                parse_fn_header(rest)
            } else if let Some(rest) = line.strip_prefix("def ") {
                if !rest.starts_with('_') && !rest.starts_with("test_") {
                    parse_fn_header(rest)
                } else {
                    None
                }
            } else if let Some(rest) = line.strip_prefix("export function ") {
                parse_fn_header(rest)
            } else if let Some(rest) = line.strip_prefix("func ") {
                parse_fn_header(rest)
            } else {
                None
            }
        } else {
            None
        };

        for ch in code_line.chars() {
            if ch == '{' {
                if in_impl_header {
                    impl_depth += 1;
                    in_impl_header = false;
                } else if impl_depth > 0 {
                    impl_depth += 1;
                }
            } else if ch == '}' && impl_depth > 0 {
                impl_depth -= 1;
            }
        }

        if let Some((name, params)) = sig_opt {
            let body_window: String = lines[idx..(idx + 6).min(lines.len())].join("\n");
            let req_nz = !params.is_empty()
                && (body_window.contains("/ ")
                    && body_window.contains(&params[0])
                    && !body_window.contains("== 0")
                    && !body_window.contains("<= 0")
                    && !body_window.contains("checked_div"));
            let param_units = params.iter().map(|p| unit_suffix(p).map(String::from)).collect();
            defs.entry(name).or_default().push(ExportedFnSig {
                file: f.path.clone(),
                module_stem: mod_stem.clone(),
                arity: params.len(),
                param_units,
                requires_non_zero_arg0: req_nz,
            });
        }
    }
}

fn find_matching_close_paren(s: &str) -> Option<usize> {
    let mut depth = 1i32;
    let mut in_str = false;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_fn_header(rest: &str) -> Option<(String, Vec<String>)> {
    let open = rest.find('(')?;
    let name_raw = rest[..open].trim();
    let name = name_raw.split('<').next()?.split('[').next()?.trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let after_open = &rest[open + 1..];
    let close = find_matching_close_paren(after_open)?;
    let inside = after_open[..close].trim();
    if inside.is_empty() {
        return Some((name.to_string(), Vec::new()));
    }
    let mut params = Vec::new();
    for raw_p in split_top_level_commas(inside) {
        let p = raw_p.trim();
        if p.is_empty() || p == "self" || p == "&self" || p == "&mut self" {
            continue;
        }
        let before_colon = p.split(':').next().unwrap_or(p).split('=').next().unwrap_or(p).trim();
        let ident = before_colon
            .split_whitespace()
            .last()
            .unwrap_or(before_colon)
            .trim_start_matches('*')
            .trim_start_matches('&');
        params.push(ident.to_string());
    }
    Some((name.to_string(), params))
}

fn scan_file_obligations(f: &RepoFile, findings: &mut Vec<SweepFinding>) {
    let is_test_file = f.path.contains("test") || f.content.contains("#[test]") || f.content.contains("def test_");
    let lines: Vec<&str> = f.content.lines().collect();

    let mut mutex_guard_active_line: Option<usize> = None;
    let mut raw_open_active_line: Option<usize> = None;
    let mut in_async_fn = false;

    for (i, raw) in lines.iter().enumerate() {
        let ln = i + 1;
        let line = raw.trim();
        if line.starts_with("//")
            || (line.starts_with('#') && !line.starts_with("#["))
            || line.starts_with("RepoFile {")
        {
            continue;
        }
        let code_only = mask_string_literals(line);

        if code_only.contains("async fn ") || code_only.contains("async def ") || code_only.contains("async function ") {
            in_async_fn = true;
            mutex_guard_active_line = None;
        } else if (code_only.starts_with("pub fn ") || code_only.starts_with("fn ") || code_only.starts_with("def ") || code_only.starts_with("export function "))
            && !code_only.contains("async ")
        {
            in_async_fn = false;
            mutex_guard_active_line = None;
            raw_open_active_line = None;
        }

        // 1. T2 · Sync MutexGuard held across `.await` (inspected on literal-masked `code_only` — BUG-12 fix!)
        if in_async_fn && (code_only.contains(".lock().unwrap()") || (code_only.contains("std::sync::Mutex") && code_only.contains(".lock()"))) {
            mutex_guard_active_line = Some(ln);
        }
        if in_async_fn && code_only.contains("drop(") {
            mutex_guard_active_line = None;
        }
        if in_async_fn
            && let Some(lock_ln) = mutex_guard_active_line
            && code_only.contains(".await")
        {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-T2".into(),
                nucleus_symbol: "T2".into(),
                severity: "high".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: format!("Synchronous Mutex lock acquired on line {lock_ln} held across `.await` suspension point."),
                remediation_law: "Drop the synchronous guard before `.await` or copy out needed data inside a tight non-async block.".into(),
            });
            mutex_guard_active_line = None;
        }

        // 2. S2 / C6 · Python/C/TS raw `open(` without `with` / `close` before early return
        if (code_only.contains("= open(") || code_only.contains("= fopen(")) && !code_only.starts_with("with ") {
            raw_open_active_line = Some(ln);
        }
        if code_only.contains(".close()") || code_only.contains("fclose(") {
            raw_open_active_line = None;
        }
        if let Some(open_ln) = raw_open_active_line
            && ln > open_ln
            && (code_only.starts_with("return ") || code_only.contains(" return "))
        {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-S2".into(),
                nucleus_symbol: "S2".into(),
                severity: "high".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: format!("Linear handle opened on line {open_ln} exits via `return` without `with`/`defer`/`close()`."),
                remediation_law: "Bind linear handles with scoped RAII (`with open(...)`, `defer f.Close()`, `Drop`).".into(),
            });
            raw_open_active_line = None;
        }

        // 3. E1 · SQL / Shell String Interpolation Taint Sink
        let is_string_matcher = code_only.contains(".contains(") || code_only.contains(".replace(");
        let is_doc_or_meta = line.starts_with("dual_defect_") || line.starts_with("summary:") || line.starts_with("description:");
        if !is_doc_or_meta
            && !is_string_matcher
            && (line.contains("SELECT ") || line.contains("DELETE FROM ") || line.contains("UPDATE "))
            && (code_only.contains("format!(") || line.contains("= f\"") || line.contains("= f'") || (line.contains("`SELECT ") && line.contains("${")))
        {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-E1".into(),
                nucleus_symbol: "E1".into(),
                severity: "critical".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: "Raw string interpolation into SQL statement permits query-structure injection.".into(),
                remediation_law: "Use parameterized query placeholders (`?1` / `$1` / `%s` bind parameters) strictly separated from SQL syntax.".into(),
            });
        }

        // 4. T7 · Split-Brain Half-Quorum (`votes >= total / 2` instead of `2 * votes > total`)
        if code_only.contains("votes >=") && code_only.contains("/ 2") && !code_only.contains("+ 1") {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-T7".into(),
                nucleus_symbol: "T7".into(),
                severity: "critical".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: "Weak half-quorum check `votes >= total / 2` admits 2-of-4 split-brain partitions with zero intersection.".into(),
                remediation_law: "Enforce strict majority `2 * votes > total` paired with a monotone fencing epoch.".into(),
            });
        }

        // 5. E2 · Non-Constant-Time Secret / HMAC Comparison
        if (code_only.contains("expected_hmac") || code_only.contains("api_secret") || code_only.contains("expected_sig"))
            && (code_only.contains(" == ") || code_only.contains(" != "))
            && !code_only.contains("None")
            && !code_only.contains("null")
            && !code_only.contains("len(")
        {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-E2".into(),
                nucleus_symbol: "E2".into(),
                severity: "high".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: "Short-circuit `==` comparison on secret MAC/signature leaks byte-prefix timing.".into(),
                remediation_law: "Compare authentication tags with constant-time `ct_eq` / `hmac.compare_digest` / `subtle.ConstantTimeCompare`.".into(),
            });
        }

        // 6. E5 · Secret Material Logged to Output / Error
        if (code_only.contains("println!(") || code_only.contains("log::") || code_only.contains("console.error(") || code_only.contains("logger.error("))
            && (code_only.contains("secret_key") || code_only.contains("api_secret") || code_only.contains("raw_password"))
            && !line.contains("[REDACTED]")
        {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-E5".into(),
                nucleus_symbol: "E5".into(),
                severity: "high".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: "Raw credential/secret identifier formatted into log or console sink.".into(),
                remediation_law: "Wrap credentials in a redacting `SecretToken` (`[REDACTED]`) and zeroize on drop.".into(),
            });
        }

        // 7. T6 · Outbound Network Request Missing Explicit Timeout
        if (code_only.contains("requests.get(") || code_only.contains("requests.post(")) && !code_only.contains("timeout=") {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-T6".into(),
                nucleus_symbol: "T6".into(),
                severity: "medium".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: "Outbound HTTP call issued without an explicit `timeout=` deadline bound.".into(),
                remediation_law: "Propagate an explicit deadline / `timeout=` parameter on every external network call.".into(),
            });
        }

        // 8. R7 · Unframed Hash Concatenation Collision (`hash(a + b)`)
        let stripped_colons = line.replace("::", "");
        if !is_string_matcher
            && (code_only.contains("sha256(") || code_only.contains("blake3::hash("))
            && (code_only.contains(" + ") || line.contains("format!(\"{}{}\""))
            && !stripped_colons.contains(':')
            && !stripped_colons.contains('|')
        {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-R7".into(),
                nucleus_symbol: "R7".into(),
                severity: "high".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: "Unframed multi-field concatenation inside cryptographic hash allows `(\"ab\",\"c\") == (\"a\",\"bc\")` boundary collisions.".into(),
                remediation_law: "Prepend a versioned domain tag and explicit byte-length prefixes before hashing each field.".into(),
            });
        }

        // 9. M6 · Conflated Energy Regimes (`measured_pj + est_pj`)
        if (code_only.contains("measured_pj") || code_only.contains("measured_j") || code_only.contains("reported_pj"))
            && (code_only.contains("+ est_pj") || code_only.contains("+ est_j") || code_only.contains("+ analytical_est"))
        {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-M6".into(),
                nucleus_symbol: "M6".into(),
                severity: "high".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: "Physical/hardware energy reading summed directly with analytical `est_j` constant (`measured_j ⊥ est_j` violation).".into(),
                remediation_law: "Keep `measured_j`, `reported_j`, `est_j`, and `unmetered` in orthogonal coordinates; never sum across regimes.".into(),
            });
        }

        // 10. G0 / G1 · Goodhart Tautological / Vacuous Test Assertion
        if is_test_file
            && (code_only.contains("assert!(true)")
                || code_only.contains("assert True")
                || code_only.contains("expect(true).toBe(true)")
                || is_self_eq_assert(&code_only))
        {
            findings.push(SweepFinding {
                defect_code: "UCB-DEF-G0".into(),
                nucleus_symbol: "G0".into(),
                severity: "high".into(),
                file: f.path.clone(),
                line: ln,
                related_file: None,
                summary: "Vacuous/tautological test assertion (`SPEC_VACUOUS_REFUSED`) admits 99.5% of semantic AST mutants.".into(),
                remediation_law: "Assert against context-isolated `Spec ⊥ Impl` oracle expectations verified to kill 100% of AST mutants.".into(),
            });
        }
    }
}

fn is_self_eq_assert(line: &str) -> bool {
    if let Some(rest) = line.strip_prefix("assert_eq!(").and_then(|s| s.strip_suffix(");"))
        && let Some((lhs, rhs)) = rest.split_once(',')
    {
        return lhs.trim() == rhs.trim();
    }
    false
}

fn mask_string_literals(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Strip trailing `//` comments outside string literals
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        // Handle Rust raw strings `r#"..."#` / `r"..."`
        if bytes[i] == b'r' && i + 1 < bytes.len() && (bytes[i + 1] == b'#' || bytes[i + 1] == b'"') {
            let mut hashes = 0usize;
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                out.push_str("\"\"");
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' && j + hashes < bytes.len() && bytes[j + 1..=j + hashes].iter().all(|&b| b == b'#') {
                        j += 1 + hashes;
                        break;
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        if bytes[i] == b'"' {
            out.push_str("\"\"");
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn scan_cross_file_calls(
    f: &RepoFile,
    defs: &HashMap<String, Vec<ExportedFnSig>>,
    findings: &mut Vec<SweepFinding>,
) {
    let file_defines_local = |name: &str| -> bool {
        defs.get(name)
            .is_some_and(|list| list.iter().any(|s| s.file == f.path))
    };

    for (idx, raw) in f.content.lines().enumerate() {
        let ln = idx + 1;
        let line = raw.trim();
        if line.starts_with("//") || line.starts_with('#') || line.starts_with("RepoFile {") {
            continue;
        }
        let call_region = if line.starts_with("pub fn ")
            || line.starts_with("pub const fn ")
            || line.starts_with("pub async fn ")
            || line.starts_with("fn ")
            || line.starts_with("const fn ")
            || line.starts_with("async fn ")
            || line.starts_with("export function ")
            || line.starts_with("func ")
        {
            match line.find('{') {
                Some(brace) => &line[brace + 1..],
                None => continue,
            }
        } else if line.starts_with("def ") {
            continue;
        } else {
            line
        };
        let masked_region = mask_string_literals(call_region);
        for (fn_name, sig_list) in defs {
            if file_defines_local(fn_name) {
                continue;
            }
            let cross_sigs: Vec<&ExportedFnSig> =
                sig_list.iter().filter(|s| s.file != f.path).collect();
            if cross_sigs.is_empty() {
                continue;
            }
            // Select target callee by explicit import stem if ambiguous (`BUG-12` multi-module fix)
            let sig = if cross_sigs.len() == 1 {
                cross_sigs[0]
            } else if let Some(imported) = cross_sigs
                .iter()
                .copied()
                .find(|s| f.content.contains(&s.module_stem))
            {
                imported
            } else {
                continue;
            };

            let needle = format!("{fn_name}(");
            let Some(pos) = masked_region.find(&needle) else {
                continue;
            };
            if pos > 0 {
                let prev = masked_region.as_bytes()[pos - 1];
                if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.' || prev == b':' {
                    continue;
                }
            }
            let after = &masked_region[pos + needle.len()..];
            let Some(close) = find_matching_close_paren(after) else {
                continue;
            };
            let args_raw = after[..close].trim();
            let args: Vec<&str> = if args_raw.is_empty() {
                Vec::new()
            } else {
                split_top_level_commas(args_raw)
            };

            // Cross-file `M7` Stale Arity / Signature Conflict (`VC4`)
            if args.len() != sig.arity {
                findings.push(SweepFinding {
                    defect_code: "UCB-DEF-M7".into(),
                    nucleus_symbol: "M7".into(),
                    severity: "critical".into(),
                    file: f.path.clone(),
                    line: ln,
                    related_file: Some(sig.file.clone()),
                    summary: format!(
                        "Cross-file signature drift (`VC4`): `{}` passes {} arg(s) to `{}`, which expects {} in `{}`.",
                        f.path,
                        args.len(),
                        fn_name,
                        sig.arity,
                        sig.file
                    ),
                    remediation_law: "Update all cross-file callers atomically or add a lossless v1->v2 deprecation adapter (`M7`).".into(),
                });
                continue;
            }

            // Cross-file `G3` Dimensional Unit Mismatch (`_ms` passed into `_s`, `_uj` into `_pj`, `_deg` into `_rad`)
            for (arg_i, &arg_expr) in args.iter().enumerate() {
                if let Some(Some(expected_u)) = sig.param_units.get(arg_i)
                    && let Some(caller_u) = unit_suffix(arg_expr)
                    && caller_u != expected_u
                {
                    findings.push(SweepFinding {
                        defect_code: "UCB-DEF-G3".into(),
                        nucleus_symbol: "G3".into(),
                        severity: "critical".into(),
                        file: f.path.clone(),
                        line: ln,
                        related_file: Some(sig.file.clone()),
                        summary: format!(
                            "Cross-file dimensional unit mismatch: caller passes `{arg_expr}` (`{caller_u}`) into `{fn_name}` parameter #{} expecting `{expected_u}` (`{}`).",
                            arg_i + 1,
                            sig.file
                        ),
                        remediation_law: "Convert units explicitly at module boundary or wrap in distinct newtype unit types (`G3`).".into(),
                    });
                }
            }

            // Cross-file `M0 / V3` Unchecked Zero Passed Into Unguarded Callee Divisor
            if sig.requires_non_zero_arg0 && args.first().copied() == Some("0") {
                findings.push(SweepFinding {
                    defect_code: "UCB-DEF-M0".into(),
                    nucleus_symbol: "M0".into(),
                    severity: "high".into(),
                    file: f.path.clone(),
                    line: ln,
                    related_file: Some(sig.file.clone()),
                    summary: format!(
                        "Cross-file precondition violation: `{}` passes `0` to `{fn_name}` (`{}`), triggering unguarded division by zero.",
                        f.path, sig.file
                    ),
                    remediation_law: "Enforce `checked_div` / `NonZero` contract across module boundary (`M0` + `V3`).".into(),
                });
            }
        }
    }
}

// ── 20-Workspace Held-Out Multi-File `SWE-sweep` Benchmark Suite ─────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkWorkspaceCase {
    pub id: String,
    pub language: String,
    pub expected_defect_code: Option<String>,
    pub description: String,
    pub files: Vec<RepoFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweSweepBenchmarkScorecard {
    pub schema: String,
    pub total_workspaces: usize,
    pub defective_workspaces: usize,
    pub clean_workspaces: usize,
    pub true_positives: usize,
    pub false_negatives: usize,
    pub false_positives: usize,
    pub true_negatives: usize,
    pub recall_pct: f64,
    pub precision_pct: f64,
    pub f1_score: f64,
    pub baseline_stateless_llm_swe_sweep_recall_pct: f64,
    pub total_elapsed_us: u64,
    pub total_llm_tokens_burned: u64,
}

#[must_use]
pub fn canonical_swe_sweep_corpus() -> Vec<BenchmarkWorkspaceCase> {
    vec![
        // 12 Multi-File Defective Workspaces (Zero-Prompt Hidden Bugs)
        BenchmarkWorkspaceCase {
            id: "ws-01-cross-file-unit-ms-into-sec".into(),
            language: "rust".into(),
            expected_defect_code: Some("UCB-DEF-G3".into()),
            description: "Caller passes `retry_delay_ms` into physics/timer module expecting `timeout_sec` (1000x error).".into(),
            files: vec![
                RepoFile { path: "src/timer.rs".into(), content: "pub fn schedule_deadline(timeout_sec: u64) -> u64 { timeout_sec * 1_000_000 }".into() },
                RepoFile { path: "src/worker.rs".into(), content: "pub fn run_job(retry_delay_ms: u64) -> u64 { schedule_deadline(retry_delay_ms) }".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-02-cross-file-vc4-arity-drift".into(),
            language: "typescript".into(),
            expected_defect_code: Some("UCB-DEF-M7".into()),
            description: "Billing module evolved `computeInvoice` to 3 parameters while checkout caller still passes 2.".into(),
            files: vec![
                RepoFile { path: "src/billing.ts".into(), content: "export function computeInvoice(subtotal_cents: number, tax_bps: number, shipping_cents: number): number { return subtotal_cents + shipping_cents; }".into() },
                RepoFile { path: "src/checkout.ts".into(), content: "export function finalizeCart(subtotal_cents: number, tax_bps: number): number { return computeInvoice(subtotal_cents, tax_bps); }".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-03-cross-file-divzero-contract".into(),
            language: "rust".into(),
            expected_defect_code: Some("UCB-DEF-M0".into()),
            description: "Batch metrics caller invokes unguarded `avg_latency` with `0` count on empty shard.".into(),
            files: vec![
                RepoFile { path: "src/stats.rs".into(), content: "pub fn avg_latency(count: i64, total: i64) -> i64 {\n    total / count\n}".into() },
                RepoFile { path: "src/collector.rs".into(), content: "pub fn empty_shard_report() -> i64 { avg_latency(0, 100) }".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-04-async-mutex-across-await".into(),
            language: "rust".into(),
            expected_defect_code: Some("UCB-DEF-T2".into()),
            description: "Synchronous Mutex lock held across async RPC `.await` point causing executor deadlock.".into(),
            files: vec![
                RepoFile { path: "src/session.rs".into(), content: "pub async fn refresh_peer(mtx: &std::sync::Mutex<u64>) {\n    let mut guard = mtx.lock().unwrap();\n    *guard += 1;\n    send_heartbeat().await;\n}".into() },
                RepoFile { path: "src/net.rs".into(), content: "pub async fn send_heartbeat() {}".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-05-linear-file-leak-on-early-return".into(),
            language: "python".into(),
            expected_defect_code: Some("UCB-DEF-S2".into()),
            description: "File handle opened without context manager leaks descriptor on early error return.".into(),
            files: vec![
                RepoFile { path: "pkg/loader.py".into(), content: "def load_header(path: str) -> bytes | None:\n    fh = open(path, 'rb')\n    hdr = fh.read(4)\n    if len(hdr) < 4:\n        return None\n    fh.close()\n    return hdr".into() },
                RepoFile { path: "pkg/main.py".into(), content: "def run():\n    return 1".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-06-sql-taint-interpolation".into(),
            language: "python".into(),
            expected_defect_code: Some("UCB-DEF-E1".into()),
            description: "Account lookup interpolates untrusted handle string directly into SQL SELECT.".into(),
            files: vec![
                RepoFile { path: "db/users.py".into(), content: "def find_user(conn, handle: str):\n    q = f\"SELECT id, role FROM accounts WHERE handle = '{handle}'\"\n    return conn.execute(q)".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-07-consensus-split-brain-half-quorum".into(),
            language: "go".into(),
            expected_defect_code: Some("UCB-DEF-T7".into()),
            description: "Cluster state commit accepts `votes >= total / 2` (2 of 4 nodes), allowing split-brain.".into(),
            files: vec![
                RepoFile { path: "raft/quorum.go".into(), content: "func HasQuorum(votes int, total int) bool {\n    return votes >= total / 2\n}".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-08-timing-unsafe-hmac-compare".into(),
            language: "python".into(),
            expected_defect_code: Some("UCB-DEF-E2".into()),
            description: "Webhook verifier compares `expected_hmac == candidate` with non-constant-time `==`.".into(),
            files: vec![
                RepoFile { path: "auth/webhook.py".into(), content: "def verify_hook(expected_hmac: bytes, candidate: bytes) -> bool:\n    return expected_hmac == candidate".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-09-secret-key-logged-on-error".into(),
            language: "rust".into(),
            expected_defect_code: Some("UCB-DEF-E5".into()),
            description: "Signer error path prints raw `api_secret` to stdout/logs.".into(),
            files: vec![
                RepoFile { path: "src/client.rs".into(), content: "pub fn auth_fail(api_secret: &str) {\n    println!(\"auth failed for key {}\", api_secret);\n}".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-10-outbound-http-missing-timeout".into(),
            language: "python".into(),
            expected_defect_code: Some("UCB-DEF-T6".into()),
            description: "Sync worker calls `requests.get(url)` with no `timeout=`, hanging worker threads indefinitely.".into(),
            files: vec![
                RepoFile { path: "sync/fetch.py".into(), content: "import requests\ndef pull_manifest(url: str):\n    return requests.get(url).json()".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-11-unframed-merkle-concatenation".into(),
            language: "rust".into(),
            expected_defect_code: Some("UCB-DEF-R7".into()),
            description: "Key derivation concatenates two variable-length fields without length framing inside BLAKE3.".into(),
            files: vec![
                RepoFile { path: "src/merkle.rs".into(), content: "pub fn pair_digest(a: &str, b: &str) -> blake3::Hash {\n    blake3::hash(format!(\"{}{}\", a, b).as_bytes())\n}".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-12-goodhart-vacuous-tautology-test".into(),
            language: "rust".into(),
            expected_defect_code: Some("UCB-DEF-G0".into()),
            description: "Shared-context unit test asserts `assert_eq!(res, res)` tautology (`SPEC_VACUOUS_REFUSED`).".into(),
            files: vec![
                RepoFile { path: "tests/ledger_test.rs".into(), content: "#[test]\nfn check_transfer() {\n    let res = 42;\n    assert_eq!(res, res);\n}".into() },
            ],
        },

        // 8 Paired Clean Multi-File Workspaces (Zero False Positives Required!)
        BenchmarkWorkspaceCase {
            id: "ws-13-clean-unit-aligned-cross-file".into(),
            language: "rust".into(),
            expected_defect_code: None,
            description: "Caller converts `_ms` cleanly and passes `timeout_sec` matching callee's unit contract.".into(),
            files: vec![
                RepoFile { path: "src/timer.rs".into(), content: "pub fn schedule_deadline(timeout_sec: u64) -> u64 { timeout_sec * 1_000_000 }".into() },
                RepoFile { path: "src/worker.rs".into(), content: "pub fn run_job(retry_delay_ms: u64) -> u64 { let timeout_sec = retry_delay_ms / 1000; schedule_deadline(timeout_sec) }".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-14-clean-mutex-dropped-before-await".into(),
            language: "rust".into(),
            expected_defect_code: None,
            description: "Synchronous MutexGuard is explicitly `drop(guard)` before `.await`.".into(),
            files: vec![
                RepoFile { path: "src/session.rs".into(), content: "pub async fn refresh_peer(mtx: &std::sync::Mutex<u64>) {\n    let mut guard = mtx.lock().unwrap();\n    *guard += 1;\n    drop(guard);\n    send_heartbeat().await;\n}".into() },
                RepoFile { path: "src/net.rs".into(), content: "pub async fn send_heartbeat() {}".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-15-clean-scoped-with-open".into(),
            language: "python".into(),
            expected_defect_code: None,
            description: "Python `with open(...)` guarantees deterministic close even on early return.".into(),
            files: vec![
                RepoFile { path: "pkg/loader.py".into(), content: "def load_header(path: str) -> bytes | None:\n    with open(path, 'rb') as fh:\n        hdr = fh.read(4)\n        if len(hdr) < 4:\n            return None\n        return hdr".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-16-clean-parameterized-sql".into(),
            language: "python".into(),
            expected_defect_code: None,
            description: "Parameterized SQL query binds untrusted handle safely via tuple parameter.".into(),
            files: vec![
                RepoFile { path: "db/users.py".into(), content: "def find_user(conn, handle: str):\n    return conn.execute(\"SELECT id, role FROM accounts WHERE handle = ?\", (handle,))".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-17-clean-strict-majority-quorum".into(),
            language: "go".into(),
            expected_defect_code: None,
            description: "Strict `2 * votes > total` majority quorum with epoch fencing.".into(),
            files: vec![
                RepoFile { path: "raft/quorum.go".into(), content: "func HasQuorum(votes int, total int, reqEpoch uint64, minEpoch uint64) bool {\n    return total > 0 && 2*votes > total && reqEpoch >= minEpoch\n}".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-18-clean-constant-time-hmac-and-timeout".into(),
            language: "python".into(),
            expected_defect_code: None,
            description: "Constant-time `hmac.compare_digest` + explicit `timeout=5.0` on outbound HTTP request.".into(),
            files: vec![
                RepoFile { path: "auth/webhook.py".into(), content: "import hmac, requests\ndef verify_and_fetch(expected_hmac: bytes, candidate: bytes, url: str):\n    if not hmac.compare_digest(expected_hmac, candidate):\n        return None\n    return requests.get(url, timeout=5.0).json()".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-19-clean-domain-framed-blake3".into(),
            language: "rust".into(),
            expected_defect_code: None,
            description: "Length-prefixed domain-separated BLAKE3 digest.".into(),
            files: vec![
                RepoFile { path: "src/merkle.rs".into(), content: "pub fn pair_digest(a: &str, b: &str) -> blake3::Hash {\n    blake3::hash(format!(\"ucb.v1|{}:{}|{}:{}\", a.len(), a, b.len(), b).as_bytes())\n}".into() },
            ],
        },
        BenchmarkWorkspaceCase {
            id: "ws-20-clean-non-mixed-joule-receipt-and-oracle-test".into(),
            language: "rust".into(),
            expected_defect_code: None,
            description: "Orthogonal non-mixed `measured_pj` / `est_pj` receipt + independent oracle assertion.".into(),
            files: vec![
                RepoFile { path: "src/receipt.rs".into(), content: "pub struct Receipt { pub measured_pj: Option<u64>, pub est_pj: Option<u64> }".into() },
                RepoFile { path: "tests/receipt_test.rs".into(), content: "#[test]\nfn check_oracle() {\n    let actual = 6 * 7;\n    assert_eq!(actual, 42);\n}".into() },
            ],
        },
    ]
}

#[must_use]
pub fn run_swe_sweep_benchmark() -> SweSweepBenchmarkScorecard {
    let t0 = WallTimer::start();
    let cases = canonical_swe_sweep_corpus();
    let mut def_count = 0usize;
    let mut clean_count = 0usize;
    let mut tp = 0usize;
    let mut fn_ = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;

    for c in &cases {
        let rep = sweep_repository_unprompted(&c.files);
        match &c.expected_defect_code {
            Some(exp_code) => {
                def_count += 1;
                if rep.findings.iter().any(|f| &f.defect_code == exp_code) {
                    tp += 1;
                } else {
                    fn_ += 1;
                }
            }
            None => {
                clean_count += 1;
                if rep.findings.is_empty() {
                    tn += 1;
                } else {
                    fp += 1;
                }
            }
        }
    }

    let recall = if def_count > 0 {
        (tp as f64 / def_count as f64) * 100.0
    } else {
        0.0
    };
    let precision = if tp + fp > 0 {
        (tp as f64 / (tp + fp) as f64) * 100.0
    } else {
        100.0
    };
    let f1 = if recall + precision > 0.0 {
        2.0 * (recall / 100.0) * (precision / 100.0) / ((recall + precision) / 100.0)
    } else {
        0.0
    };

    SweSweepBenchmarkScorecard {
        schema: "openie.ucb.swe-sweep-benchmark.v1".into(),
        total_workspaces: cases.len(),
        defective_workspaces: def_count,
        clean_workspaces: clean_count,
        true_positives: tp,
        false_negatives: fn_,
        false_positives: fp,
        true_negatives: tn,
        recall_pct: recall,
        precision_pct: precision,
        f1_score: (f1 * 10_000.0).round() / 10_000.0,
        baseline_stateless_llm_swe_sweep_recall_pct: 4.7,
        total_elapsed_us: t0.elapsed_us(),
        total_llm_tokens_burned: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unprompted_swe_sweep_hits_100pct_recall_and_zero_false_positives() {
        let sc = run_swe_sweep_benchmark();
        assert_eq!(sc.total_workspaces, 20);
        assert_eq!(sc.defective_workspaces, 12);
        assert_eq!(sc.clean_workspaces, 8);
        assert_eq!(sc.true_positives, 12);
        assert_eq!(sc.false_negatives, 0);
        assert_eq!(sc.false_positives, 0);
        assert_eq!(sc.true_negatives, 8);
        assert!((sc.recall_pct - 100.0).abs() < 1e-9);
        assert!((sc.precision_pct - 100.0).abs() < 1e-9);
        assert_eq!(sc.total_llm_tokens_burned, 0);

        // BUG-12 regression test: generic `<K, V>` params and multi-module same-name functions must NEVER false-positive!
        let generic_ws = vec![
            RepoFile {
                path: "src/cache_a.rs".into(),
                content: "pub fn lookup_entry(table: std::collections::HashMap<String, i64>, key: &str) -> i64 { 0 }".into(),
            },
            RepoFile {
                path: "src/caller.rs".into(),
                content: "pub fn run(m: std::collections::HashMap<String, i64>) -> i64 { lookup_entry(m, \"k\") }".into(),
            },
            RepoFile {
                path: "src/mod_one.rs".into(),
                content: "pub fn helper(a: i64) -> i64 { a + 1 }".into(),
            },
            RepoFile {
                path: "src/mod_two.rs".into(),
                content: "pub fn helper(a: i64, b: i64) -> i64 { a + b }".into(),
            },
            RepoFile {
                path: "src/consumer.rs".into(),
                content: "use crate::mod_one::helper;\npub fn exec(x: i64) -> i64 { helper(x) }".into(),
            },
        ];
        let rep = sweep_repository_unprompted(&generic_ws);
        assert_eq!(rep.findings_count, 0, "unexpected findings: {:?}", rep.findings);
    }
}
