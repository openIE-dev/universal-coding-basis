#![forbid(unsafe_code)]
//! `ucb` CLI — Dataset Exporter, Zero-Slop Crucible Verifier & Unprompted Multi-File Repository Sweeper.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::json;
use sha2::{Digest, Sha256};
use ucb_core::{
    CATALOGUED_UNIVERSE_TOTAL, MEASURED_270_GRAMMARS, MEASURED_GRAMMARS_TOTAL,
    UNIVERSAL_CONSTRUCTS_TOTAL, canonical_molecules, lift_source_to_nucleus,
    molecules_union_footprint,
};
use ucb_crucible::run_full_crucible;
use ucb_sweep::{RepoFile, canonical_swe_sweep_corpus, run_swe_sweep_benchmark, sweep_repository_unprompted};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("verify");

    match cmd {
        "verify" => cmd_verify(),
        "export" => {
            let mut out_dir = PathBuf::from("data");
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--out" && i + 1 < args.len() {
                    out_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            cmd_export(&out_dir)
        }
        "sweep" => {
            let target = args.get(1).map(String::as_str).unwrap_or(".");
            cmd_sweep(Path::new(target))
        }
        "decompose" => {
            let input = args.get(1).map(String::as_str).unwrap_or("");
            let code = if Path::new(input).is_file() {
                fs::read_to_string(input)?
            } else {
                input.to_string()
            };
            let rep = lift_source_to_nucleus(&code, None);
            println!("{}", serde_json::to_string_pretty(&rep)?);
            Ok(())
        }
        _ => {
            eprintln!("Usage: ucb <verify | export [--out DIR] | sweep [DIR] | decompose <FILE|CODE>>");
            std::process::exit(2);
        }
    }
}

fn cmd_verify() -> Result<(), Box<dyn std::error::Error>> {
    let (_, crucible) = run_full_crucible();
    let sweep = run_swe_sweep_benchmark();
    let mol_union = molecules_union_footprint();
    let ok = crucible.certified_atoms == 64
        && crucible.total_mutants_survived == 0
        && crucible.alpha_rename_collisions_or_drifts == 0
        && sweep.false_negatives == 0
        && sweep.false_positives == 0
        && mol_union.0 == u64::MAX
        && MEASURED_270_GRAMMARS.len() == 270;

    let out = json!({
        "status": if ok { "VERIFIED_PASS" } else { "FAILED" },
        "nucleus_atoms": crucible.certified_atoms,
        "molecules_union_footprint_hex": mol_union.to_hex16(),
        "molecules_span_all_64_bits": mol_union.0 == u64::MAX,
        "constellation_measured_grammars": MEASURED_270_GRAMMARS.len(),
        "constellation_catalogued_languages": CATALOGUED_UNIVERSE_TOTAL,
        "mutants_killed": format!("{}/{} ({:.1}%)", crucible.total_mutants_killed, crucible.total_mutants_generated, crucible.aggregate_kill_rate_pct),
        "polyglot_collapse": format!("{} -> {} ({:.1}x)", crucible.polyglot_realizations_tested, crucible.polyglot_canonical_forms, crucible.polyglot_collapse_ratio_x),
        "alpha_rename_drifts": format!("{}/{}", crucible.alpha_rename_collisions_or_drifts, crucible.alpha_rename_trials),
        "swe_sweep_unprompted": {
            "recall_pct": sweep.recall_pct,
            "precision_pct": sweep.precision_pct,
            "f1": sweep.f1_score,
            "llm_tokens_burned": sweep.total_llm_tokens_burned,
            "elapsed_us": sweep.total_elapsed_us
        }
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_export(out_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(out_dir)?;

    let (certified_records, crucible) = run_full_crucible();
    if crucible.total_mutants_survived != 0 || crucible.certified_atoms != 64 {
        return Err("Refusing dataset export: mutant survival > 0".into());
    }
    let molecules = canonical_molecules();
    let sweep_cases = canonical_swe_sweep_corpus();
    let sweep_scorecard = run_swe_sweep_benchmark();

    // 1. `nucleus-64.jsonl`
    let p_nucleus = out_dir.join("nucleus-64.jsonl");
    {
        let mut f = fs::File::create(&p_nucleus)?;
        for rec in &certified_records {
            writeln!(f, "{}", serde_json::to_string(rec)?)?;
        }
    }

    // 2. `molecules-24.jsonl`
    let p_molecules = out_dir.join("molecules-24.jsonl");
    {
        let mut f = fs::File::create(&p_molecules)?;
        for m in &molecules {
            writeln!(f, "{}", serde_json::to_string(m)?)?;
        }
    }

    // 3. `constellation-270.json`
    let p_constellation = out_dir.join("constellation-270.json");
    let constellation_payload = json!({
        "schema": "openie.ucb.constellation-bridge.v1",
        "catalogued_universe_total": CATALOGUED_UNIVERSE_TOTAL,
        "measured_grammars_total": MEASURED_GRAMMARS_TOTAL,
        "unmeasured_nodes_total": CATALOGUED_UNIVERSE_TOTAL - MEASURED_GRAMMARS_TOTAL,
        "universal_constructs_total": UNIVERSAL_CONSTRUCTS_TOTAL,
        "zero_invented_entropy_enforced": true,
        "grammars": MEASURED_270_GRAMMARS,
    });
    fs::write(&p_constellation, serde_json::to_vec_pretty(&constellation_payload)?)?;

    // 4. `swe-sweep-benchmark.json`
    let p_sweep = out_dir.join("swe-sweep-benchmark.json");
    let sweep_payload = json!({
        "scorecard": sweep_scorecard,
        "workspaces": sweep_cases,
    });
    fs::write(&p_sweep, serde_json::to_vec_pretty(&sweep_payload)?)?;

    // 5. `universal-coding-basis.wai` (Canonical `WAI1` Binary Envelope: `WAI1` magic + u32 version + u64 payload len + BLAKE3 [u8;32] + JSON payload)
    let p_wai = out_dir.join("universal-coding-basis.wai");
    let wai_inner = serde_json::to_vec(&json!({
        "format": "openie.wai1.universal-coding-basis.v1",
        "version": "0.1.0",
        "license": "Apache-2.0 OR MIT",
        "crucible": crucible,
        "swe_sweep_scorecard": sweep_scorecard,
        "nucleus_64": certified_records,
        "molecules_24": molecules,
    }))?;
    let wai_b3 = blake3::hash(&wai_inner);
    let mut wai_bytes = Vec::with_capacity(48 + wai_inner.len());
    wai_bytes.extend_from_slice(b"WAI1");
    wai_bytes.extend_from_slice(&1u32.to_le_bytes());
    wai_bytes.extend_from_slice(&(wai_inner.len() as u64).to_le_bytes());
    wai_bytes.extend_from_slice(wai_b3.as_bytes());
    wai_bytes.extend_from_slice(&wai_inner);
    fs::write(&p_wai, &wai_bytes)?;

    // 6. `schema.json` (JSON Schema Draft 2020-12)
    let p_schema = out_dir.join("schema.json");
    let schema_doc = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://scholar.askdavidc.ai/api/nucleus/schema.json",
        "title": "Universal Coding Basis (N64) Certified Nucleus Record",
        "type": "object",
        "required": ["atom", "certificate"],
        "properties": {
            "atom": {
                "type": "object",
                "required": [
                    "atomic_number", "bit_index", "footprint_mask_hex", "symbol", "name",
                    "stratum", "settled_standard", "debruijn_form", "structural_cid_blake3",
                    "isolated_ears_spec", "algebraic_law", "dual_defect_code", "authority", "projections"
                ]
            },
            "certificate": {
                "type": "object",
                "required": [
                    "oracle_isolated_spec_perp_impl", "mutants_generated", "mutants_killed",
                    "mutants_survived", "kill_rate_pct", "gate_verdict", "polyglot_6_collapse_verified"
                ]
            }
        }
    });
    fs::write(&p_schema, serde_json::to_vec_pretty(&schema_doc)?)?;

    // 7. `croissant.json` (MLCommons Croissant 1.1 Dataset Metadata)
    let nuc_bytes = fs::read(&p_nucleus)?;
    let mol_bytes = fs::read(&p_molecules)?;
    let con_bytes = fs::read(&p_constellation)?;
    let swp_bytes = fs::read(&p_sweep)?;
    let sha256_hex = |b: &[u8]| -> String {
        let mut h = Sha256::new();
        h.update(b);
        h.finalize().iter().map(|x| format!("{x:02x}")).collect()
    };
    let p_croissant = out_dir.join("croissant.json");
    let croissant = json!({
        "@context": {
            "@language": "en",
            "@vocab": "https://schema.org/",
            "cr": "http://mlcommons.org/croissant/"
        },
        "@type": "Dataset",
        "name": "universal-coding-basis-n64",
        "version": "0.1.0",
        "license": "https://spdx.org/licenses/Apache-2.0.html",
        "url": "https://scholar.askdavidc.ai/nucleus",
        "codeRepository": "https://github.com/openIE-dev/universal-coding-basis",
        "description": "The 64-element Minimum Basis Nucleus (N64) informing software development and maintenance: 8 orthogonal CS strata x 8 irreducible basis elements, 100.0% AST semantic mutant-killed (512/512), 6-language polyglot collapse, 24 canonical software molecules, 270-grammar Constellation bridge, and 20-workspace unprompted SWE-sweep benchmark.",
        "distribution": [
            {
                "@type": "cr:FileObject",
                "@id": "nucleus-64.jsonl",
                "name": "nucleus-64.jsonl",
                "contentUrl": "https://scholar.askdavidc.ai/api/nucleus/dataset.jsonl",
                "encodingFormat": "application/jsonl",
                "contentSize": nuc_bytes.len().to_string(),
                "sha256": sha256_hex(&nuc_bytes)
            },
            {
                "@type": "cr:FileObject",
                "@id": "universal-coding-basis.wai",
                "name": "universal-coding-basis.wai",
                "contentUrl": "https://scholar.askdavidc.ai/api/nucleus/basis.wai",
                "encodingFormat": "application/vnd.wai",
                "contentSize": wai_bytes.len().to_string(),
                "sha256": sha256_hex(&wai_bytes)
            }
        ]
    });
    fs::write(&p_croissant, serde_json::to_vec_pretty(&croissant)?)?;

    // 8. `manifest.json`
    let p_manifest = out_dir.join("manifest.json");
    let manifest = json!({
        "schema": "openie.ucb.manifest.v1",
        "version": "0.1.0",
        "license": "Apache-2.0 OR MIT",
        "repository": "https://github.com/openIE-dev/universal-coding-basis",
        "live_scholar_hub": "https://scholar.askdavidc.ai/nucleus",
        "counts": {
            "nucleus_atoms": 64,
            "canonical_molecules": 24,
            "molecules_spanned_bits": 64,
            "polyglot_projections": 384,
            "mutants_generated": crucible.total_mutants_generated,
            "mutants_killed": crucible.total_mutants_killed,
            "mutants_survived": crucible.total_mutants_survived,
            "constellation_measured_grammars": 270,
            "constellation_catalogued_languages": 12_117,
            "swe_sweep_workspaces": 20,
            "swe_sweep_recall_pct": sweep_scorecard.recall_pct,
            "swe_sweep_precision_pct": sweep_scorecard.precision_pct
        },
        "energy_non_mixing_policy": "measured_j != reported_j != est_j != unmetered (never summed across regimes)",
        "energy_reference_anchors": {
            "measured_j_thor_ina3221_g0_net_pj": 9_170,
            "measured_j_thor_ina3221_cold_repo_jepa_net_pj": 357_259_000_000u64,
            "analytical_g0_est_uj": 1,
            "board_metered_export_run": false
        },
        "artifacts": {
            "nucleus-64.jsonl": { "bytes": nuc_bytes.len(), "blake3": blake3::hash(&nuc_bytes).to_hex().to_string(), "sha256": sha256_hex(&nuc_bytes) },
            "molecules-24.jsonl": { "bytes": mol_bytes.len(), "blake3": blake3::hash(&mol_bytes).to_hex().to_string(), "sha256": sha256_hex(&mol_bytes) },
            "constellation-270.json": { "bytes": con_bytes.len(), "blake3": blake3::hash(&con_bytes).to_hex().to_string(), "sha256": sha256_hex(&con_bytes) },
            "swe-sweep-benchmark.json": { "bytes": swp_bytes.len(), "blake3": blake3::hash(&swp_bytes).to_hex().to_string(), "sha256": sha256_hex(&swp_bytes) },
            "universal-coding-basis.wai": { "bytes": wai_bytes.len(), "blake3": blake3::hash(&wai_bytes).to_hex().to_string(), "sha256": sha256_hex(&wai_bytes) }
        }
    });
    fs::write(&p_manifest, serde_json::to_vec_pretty(&manifest)?)?;

    println!("Exported Universal Coding Basis (N64) dataset to {} ({} B WAI1)", out_dir.display(), wai_bytes.len());
    Ok(())
}

fn cmd_sweep(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut files = Vec::new();
    collect_source_files(dir, dir, &mut files)?;
    let rep = sweep_repository_unprompted(&files);
    println!("{}", serde_json::to_string_pretty(&rep)?);
    Ok(())
}

fn collect_source_files(
    root: &Path,
    cur: &Path,
    out: &mut Vec<RepoFile>,
) -> Result<(), Box<dyn std::error::Error>> {
    if cur.is_file() {
        if let Ok(content) = fs::read_to_string(cur) {
            out.push(RepoFile {
                path: cur.display().to_string(),
                content,
            });
        }
        return Ok(());
    }
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.starts_with('.') || matches!(s.as_ref(), "target" | "node_modules" | "vendor" | "dist" | "data") {
            continue;
        }
        if path.is_dir() {
            if out.len() < 512 {
                collect_source_files(root, &path, out)?;
            }
        } else if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("rs" | "py" | "ts" | "tsx" | "js" | "go" | "c" | "h")
        ) && out.len() < 512
            && let Ok(content) = fs::read_to_string(&path)
        {
            let rel = path.strip_prefix(root).unwrap_or(&path).display().to_string();
            out.push(RepoFile { path: rel, content });
        }
    }
    Ok(())
}
