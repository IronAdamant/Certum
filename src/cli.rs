//! CLI argument parser and command dispatcher for the `certum` binary.
//!
//! First principles:
//! 1. Delegates all verification, warming, contract-guard, and cache-inspect
//!    workflows to [`VerifyService`] so CLI and MCP stay 100% consistent.
//! 2. Maps outcomes cleanly to exit codes (`0` ok/indexing, `1` failed/blocked/
//!    refused, `2` usage/IO error) and shapes default JSON to `<= 2048` bytes.

use std::path::PathBuf;

use crate::backends::{BackendBinaries, BackendKind};
use crate::contract_guard::UnlockRequest;
use crate::proof_cache::ProofCache;
use crate::ready::{ReadyProbe, CERTUM_VERSION};
use crate::velum::json::JsonValue;
use crate::verify_service::{
    ServiceOutcome, VerifyService, DEFAULT_WAIT_MS, MAX_TIMEOUT_SECS, MAX_WAIT_MS,
};

struct ParsedFlags {
    project_root: Option<PathBuf>,
    allow_home_root: bool,
    cache_dir: Option<PathBuf>,
    wait_ms: u64,
    timeout_secs: u64,
    verbose: bool,
    json: bool,
    function: Option<String>,
    backend: String,
    base: String,
    jobs: Option<usize>,
    unlock_payload: Option<PathBuf>,
    unlock_sig: Option<PathBuf>,
}

impl Default for ParsedFlags {
    fn default() -> Self {
        Self {
            project_root: None,
            allow_home_root: false,
            cache_dir: None,
            wait_ms: DEFAULT_WAIT_MS,
            timeout_secs: 60,
            verbose: false,
            json: false,
            function: None,
            backend: "auto".to_string(),
            base: "HEAD".to_string(),
            jobs: None,
            unlock_payload: None,
            unlock_sig: None,
        }
    }
}

/// Top-level CLI runner returning structured exit codes (`0`/`1`/`2`).
pub struct CliRunner {
    binaries: BackendBinaries,
}

impl Default for CliRunner {
    fn default() -> Self {
        Self::new(BackendBinaries::default())
    }
}

impl CliRunner {
    pub fn new(binaries: BackendBinaries) -> Self {
        Self { binaries }
    }

    pub fn run(&self, args: &[String]) -> i32 {
        let Some((cmd, rest)) = args.split_first() else {
            print_usage();
            return 0;
        };
        match cmd.as_str() {
            "-h" | "--help" | "help" => {
                print_usage();
                0
            }
            "-V" | "--version" => {
                println!("certum {CERTUM_VERSION}");
                0
            }
            "ready" => self.cmd_ready(rest),
            "warm" => self.cmd_warm(rest),
            "verify-function" => self.cmd_verify_function(rest),
            "verify-diff" => self.cmd_verify_diff(rest),
            "check-contracts" => self.cmd_check_contracts(rest),
            "cache-inspect" => self.cmd_cache_inspect(rest),
            other => usage_err(&format!(
                "unknown subcommand {other:?} (run `certum --help`)"
            )),
        }
    }

    fn service(&self) -> VerifyService {
        VerifyService::new(self.binaries.clone())
    }

    fn cmd_ready(&self, args: &[String]) -> i32 {
        let f = match parse_flags(args, &[]) {
            Ok(v) => v,
            Err(code) => return code,
        };
        match ReadyProbe::new(self.binaries.clone()).probe(
            f.project_root.as_deref(),
            f.allow_home_root,
            f.cache_dir.as_deref(),
        ) {
            Ok(report) => {
                if f.json {
                    println!(
                        "{}",
                        VerifyService::shape_output(report.to_json(), f.verbose).to_json_string()
                    );
                } else {
                    println!("{}", report.to_human_line());
                }
                i32::from(report.envelope.health.is_error())
            }
            Err(err) => {
                if f.json {
                    let mut env = crate::velum::health::ReadyEnvelope::new(
                        "certum",
                        CERTUM_VERSION,
                        crate::velum::health::HealthState::Error,
                        err.clone(),
                    )
                    .with_state("error")
                    .to_json();
                    env.set_key("schema_version", JsonValue::Int(1));
                    env.set_key("status", JsonValue::Str("error".to_string()));
                    env.set_key("error", JsonValue::Str(err));
                    println!("{}", env.to_json_string());
                    1
                } else {
                    emit_err(&err, false)
                }
            }
        }
    }

    fn cmd_warm(&self, args: &[String]) -> i32 {
        let f = match parse_flags(args, &[]) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let root = match VerifyService::resolve_root(f.project_root.as_deref(), f.allow_home_root) {
            Ok(r) => r,
            Err(e) => return emit_err(&e, f.json),
        };
        let cache = match ProofCache::resolve_validated_dir(&root, f.cache_dir.as_deref()) {
            Ok(dir) => ProofCache::new(dir),
            Err(e) => return emit_err(&e, f.json),
        };
        match self
            .service()
            .warm_index(&root, &cache, f.allow_home_root, f.wait_ms, true)
        {
            Ok(ServiceOutcome::Indexing(env)) => {
                println!("{}", env.to_json_string());
                0
            }
            Ok(ServiceOutcome::Done(idx)) => {
                let entries = match cache.count_entries() {
                    Ok(n) => n,
                    Err(e) => return emit_err(&e, f.json),
                };
                let health = if entries == 0 { "READY_EMPTY" } else { "READY" };
                let out = JsonValue::object(vec![
                    ("schema_version", JsonValue::Int(1)),
                    ("tool", JsonValue::Str("certum".to_string())),
                    ("status", JsonValue::Str("warmed".to_string())),
                    ("health", JsonValue::Str(health.to_string())),
                    ("files_indexed", JsonValue::Int(idx.files_indexed as i64)),
                    (
                        "functions_indexed",
                        JsonValue::Int(idx.functions.len() as i64),
                    ),
                    ("cache_entries", JsonValue::Int(entries as i64)),
                ]);
                if f.json {
                    println!("{}", out.to_json_string());
                } else {
                    println!(
                        "WARMED  files={}  functions={}  cache_entries={entries}",
                        idx.files_indexed,
                        idx.functions.len()
                    );
                }
                0
            }
            Err(e) => emit_err(&e, f.json),
        }
    }

    fn cmd_verify_function(&self, args: &[String]) -> i32 {
        let f = match parse_flags(args, &["--function", "--backend"]) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let Some(func_query) = f.function else {
            return usage_err("--function <path> is required");
        };
        let backend = match BackendKind::parse_selection(&f.backend) {
            Ok(b) => b,
            Err(e) => return usage_err(&e),
        };
        let root = match VerifyService::resolve_root(f.project_root.as_deref(), f.allow_home_root) {
            Ok(r) => r,
            Err(e) => return emit_err(&e, f.json),
        };
        let cache = match ProofCache::resolve_validated_dir(&root, f.cache_dir.as_deref()) {
            Ok(dir) => ProofCache::new(dir),
            Err(e) => return emit_err(&e, f.json),
        };
        match self.service().verify_function(
            &root,
            &cache,
            f.allow_home_root,
            &func_query,
            backend,
            f.wait_ms,
            f.timeout_secs,
        ) {
            Ok(ServiceOutcome::Indexing(env)) => {
                println!("{}", env.to_json_string());
                0
            }
            Ok(ServiceOutcome::Done(receipt)) => {
                emit_receipt(&receipt, f.json, f.verbose);
                i32::from(!receipt.is_success())
            }
            Err(e) => emit_err(&e, f.json),
        }
    }

    fn cmd_verify_diff(&self, args: &[String]) -> i32 {
        let f = match parse_flags(
            args,
            &[
                "--base",
                "--backend",
                "--jobs",
                "--unlock-payload",
                "--unlock-sig",
            ],
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let backend = match BackendKind::parse_selection(&f.backend) {
            Ok(b) => b,
            Err(e) => return usage_err(&e),
        };
        let unlock = match build_unlock(&f) {
            Ok(u) => u,
            Err(code) => return code,
        };
        let root = match VerifyService::resolve_root(f.project_root.as_deref(), f.allow_home_root) {
            Ok(r) => r,
            Err(e) => return emit_err(&e, f.json),
        };
        let cache = match ProofCache::resolve_validated_dir(&root, f.cache_dir.as_deref()) {
            Ok(dir) => ProofCache::new(dir),
            Err(e) => return emit_err(&e, f.json),
        };
        match self.service().verify_diff(
            &root,
            &cache,
            f.allow_home_root,
            &f.base,
            backend,
            f.jobs,
            unlock.as_ref(),
            f.wait_ms,
            f.timeout_secs,
        ) {
            Ok(ServiceOutcome::Indexing(env)) => {
                println!("{}", env.to_json_string());
                0
            }
            Ok(ServiceOutcome::Done(receipt)) => {
                emit_receipt(&receipt, f.json, f.verbose);
                i32::from(!receipt.is_success())
            }
            Err(e) => emit_err(&e, f.json),
        }
    }

    fn cmd_check_contracts(&self, args: &[String]) -> i32 {
        let f = match parse_flags(args, &["--base", "--unlock-payload", "--unlock-sig"]) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let unlock = match build_unlock(&f) {
            Ok(u) => u,
            Err(code) => return code,
        };
        let root = match VerifyService::resolve_root(f.project_root.as_deref(), f.allow_home_root) {
            Ok(r) => r,
            Err(e) => return emit_err(&e, f.json),
        };
        match self
            .service()
            .check_contracts(&root, f.allow_home_root, &f.base, unlock.as_ref())
        {
            Ok(report) => {
                if f.json {
                    println!(
                        "{}",
                        VerifyService::shape_output(report.to_json(), f.verbose).to_json_string()
                    );
                } else {
                    println!(
                        "{}  violations={}  sigillum_unlock={}",
                        report.status.to_ascii_uppercase(),
                        report.violations.len(),
                        report.sigillum_unlock_verified
                    );
                }
                i32::from(report.is_blocked())
            }
            Err(e) => emit_err(&e, f.json),
        }
    }

    fn cmd_cache_inspect(&self, args: &[String]) -> i32 {
        let f = match parse_flags(args, &["--function", "--backend"]) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let Some(func_query) = f.function else {
            return usage_err("--function <path> is required");
        };
        let backend = match BackendKind::parse_selection(&f.backend) {
            Ok(b) => b,
            Err(e) => return usage_err(&e),
        };
        let root = match VerifyService::resolve_root(f.project_root.as_deref(), f.allow_home_root) {
            Ok(r) => r,
            Err(e) => return emit_err(&e, f.json),
        };
        let cache = match ProofCache::resolve_validated_dir(&root, f.cache_dir.as_deref()) {
            Ok(dir) => ProofCache::new(dir),
            Err(e) => return emit_err(&e, f.json),
        };
        match self
            .service()
            .cache_inspect(&root, &cache, f.allow_home_root, &func_query, backend)
        {
            Ok(report) => {
                if f.json {
                    println!(
                        "{}",
                        VerifyService::shape_output(report.to_json(f.verbose), f.verbose)
                            .to_json_string()
                    );
                } else {
                    println!(
                        "{}  function={}  key={}  reasons={}",
                        if report.cache_hit { "HIT" } else { "MISS" },
                        report.function,
                        report.proof_key,
                        report.invalidation_reasons.join(", ")
                    );
                }
                0
            }
            Err(e) => emit_err(&e, f.json),
        }
    }
}

fn parse_flags(args: &[String], extra_allowed: &[&str]) -> Result<ParsedFlags, i32> {
    let mut f = ParsedFlags::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let a = arg.as_str();
        match a {
            "--project-root" => f.project_root = Some(PathBuf::from(need_val(&mut it, a)?)),
            "--allow-home-root" => f.allow_home_root = true,
            "--cache-dir" => f.cache_dir = Some(PathBuf::from(need_val(&mut it, a)?)),
            "--wait-ms" => {
                f.wait_ms = need_val(&mut it, a)?
                    .parse::<u64>()
                    .map_err(|_| usage_err("--wait-ms requires a non-negative integer"))?
                    .min(MAX_WAIT_MS);
            }
            "--timeout-secs" => {
                let s = need_val(&mut it, a)?
                    .parse::<u64>()
                    .map_err(|_| usage_err("--timeout-secs requires a positive integer"))?;
                if s == 0 {
                    return Err(usage_err("--timeout-secs requires a positive integer"));
                }
                f.timeout_secs = s.min(MAX_TIMEOUT_SECS);
            }
            "--verbose" => f.verbose = true,
            "--json" => f.json = true,
            "--function" if extra_allowed.contains(&a) => f.function = Some(need_val(&mut it, a)?),
            "--backend" if extra_allowed.contains(&a) => f.backend = need_val(&mut it, a)?,
            "--base" if extra_allowed.contains(&a) => f.base = need_val(&mut it, a)?,
            "--jobs" if extra_allowed.contains(&a) => {
                let j = need_val(&mut it, a)?
                    .parse::<usize>()
                    .map_err(|_| usage_err("--jobs requires a positive integer"))?;
                if j == 0 {
                    return Err(usage_err("--jobs requires a positive integer"));
                }
                f.jobs = Some(j);
            }
            "--unlock-payload" if extra_allowed.contains(&a) => {
                f.unlock_payload = Some(PathBuf::from(need_val(&mut it, a)?));
            }
            "--unlock-sig" if extra_allowed.contains(&a) => {
                f.unlock_sig = Some(PathBuf::from(need_val(&mut it, a)?));
            }
            other => return Err(usage_err(&format!("unknown option {other:?}"))),
        }
    }
    Ok(f)
}

fn need_val<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, i32> {
    it.next()
        .cloned()
        .ok_or_else(|| usage_err(&format!("{flag} requires a value")))
}

fn build_unlock(f: &ParsedFlags) -> Result<Option<UnlockRequest<'_>>, i32> {
    match (f.unlock_payload.as_deref(), f.unlock_sig.as_deref()) {
        (Some(p), Some(s)) => Ok(Some(UnlockRequest {
            payload_path: p,
            sig_path: s,
            signers_override: None,
        })),
        (None, None) => Ok(None),
        _ => Err(usage_err(
            "--unlock-payload and --unlock-sig must be provided together",
        )),
    }
}

fn emit_receipt(receipt: &crate::receipt::ProofReceipt, json: bool, verbose: bool) {
    if json {
        println!("{}", receipt.to_shaped_json(verbose).to_json_string());
    } else {
        println!(
            "{}  guard={}  goals={}  hits={}  misses={}  assumed={}",
            if receipt.is_success() { "OK" } else { "FAIL" },
            receipt.contract_guard,
            receipt.goals.len(),
            receipt.cache_stats.hits,
            receipt.cache_stats.misses,
            receipt.assumed_sites.len()
        );
    }
}

fn usage_err(msg: &str) -> i32 {
    eprintln!("certum: {msg}");
    2
}

fn emit_err(err: &str, json: bool) -> i32 {
    if json {
        let obj = JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("tool", JsonValue::Str("certum".to_string())),
            ("status", JsonValue::Str("error".to_string())),
            ("error", JsonValue::Str(err.to_string())),
        ]);
        println!("{}", obj.to_json_string());
    } else {
        eprintln!("certum: {err}");
    }
    1
}

fn print_usage() {
    println!(
        "certum {CERTUM_VERSION} — Formal Verification & Content-Addressed Proof-Cache CLI\n\
         \n\
         USAGE:\n\
           certum ready [--project-root DIR] [--allow-home-root] [--cache-dir DIR] [--verbose] [--json]\n\
           certum warm [--project-root DIR] [--allow-home-root] [--cache-dir DIR] [--wait-ms MS] [--json]\n\
           certum verify-function --function PATH [--backend auto|kani|verus|creusot|cbmc] [--project-root DIR] [--wait-ms MS] [--timeout-secs S] [--verbose] [--json]\n\
           certum verify-diff [--base REV] [--backend auto|kani|verus|creusot|cbmc] [--jobs N] [--unlock-payload FILE --unlock-sig FILE] [--project-root DIR] [--wait-ms MS] [--timeout-secs S] [--verbose] [--json]\n\
           certum check-contracts [--base REV] [--unlock-payload FILE --unlock-sig FILE] [--project-root DIR] [--verbose] [--json]\n\
           certum cache-inspect --function PATH [--backend auto|kani|verus|creusot|cbmc] [--project-root DIR] [--cache-dir DIR] [--verbose] [--json]"
    );
}
