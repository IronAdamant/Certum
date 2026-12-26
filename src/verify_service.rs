//! Shared verification, warming, contract-diff, and cache-inspect workflow
//! service consumed by both `CliRunner` (`certum`) and `CertumMcpHandler`
//! (`certum-mcp`) to eliminate duplicated orchestration logic (DRY).
//!
//! First principles:
//! 1. Enforces per-call `project_root` resolution (`velum::root`), bounded
//!    `wait_ms` non-error `"indexing"` envelopes, and compact output shaping.
//! 2. Selects minimal changed functions between `base` and working tree by
//!    comparing opaque `ProofKey(F)` digests across both revisions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::backends::{
    BackendBinaries, BackendKind, GoalStatus, ProofGoal, VerificationOrchestrator, VerifyOptions,
};
use crate::build_config::BuildConfigDigester;
use crate::contract_ast::{FunctionItem, IndexLoadOutcome, ModuleContractIndex};
use crate::contract_guard::{ContractGuard, ContractGuardReport, UnlockRequest};
use crate::git_exec::GitExec;
use crate::macro_expand::MacroExpander;
use crate::path_guard::PathGuard;
use crate::proof_cache::{BackendKeySpec, CacheInspectReport, IndexMeta, ProofCache};
use crate::receipt::{utc_now_rfc3339, ProofReceipt, SigillumUnlockRef};
use crate::velum::compact::{self, CompactConfig};
use crate::velum::health::indexing_progress_json;
use crate::velum::json::JsonValue;
use crate::velum::root::{discover_git_root, strip_verbatim_prefix};

/// Default bounded synchronous wait for initial cold contract-index scans (5 s).
pub const DEFAULT_WAIT_MS: u64 = 5000;

/// Hard upper bound for `wait_ms` (1 hour) so `Instant::checked_add` never overflows.
pub const MAX_WAIT_MS: u64 = 3_600_000;

/// Hard upper bound for solver `timeout_secs` (24 hours).
pub const MAX_TIMEOUT_SECS: u64 = 86_400;

/// Non-error outcome returned by warming and verification entrypoints.
#[derive(Debug, Clone)]
pub enum ServiceOutcome<T> {
    Done(T),
    Indexing(JsonValue),
}

struct LockFileGuard(PathBuf);
impl Drop for LockFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Shared execution facade for `certum` CLI and `certum-mcp`.
#[derive(Debug, Clone, Default)]
pub struct VerifyService {
    binaries: BackendBinaries,
}

impl VerifyService {
    pub fn new(binaries: BackendBinaries) -> Self {
        Self { binaries }
    }

    pub fn resolve_root(
        project_root: Option<&Path>,
        allow_home_root: bool,
    ) -> Result<PathBuf, String> {
        let start = match project_root {
            Some(p) => p.to_path_buf(),
            None => std::env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?,
        };
        discover_git_root(&start, allow_home_root).map_err(|e| e.to_string())
    }

    pub fn shape_output(val: JsonValue, verbose: bool) -> JsonValue {
        if verbose {
            return val;
        }
        compact::shape_json_object(val, &CompactConfig::default()).value
    }

    /// Warm or load the contract index under a bounded `wait_ms` budget.
    pub fn warm_index(
        &self,
        root: &Path,
        cache: &ProofCache,
        allow_home_root: bool,
        wait_ms: u64,
        force_lock: bool,
    ) -> Result<ServiceOutcome<ModuleContractIndex>, String> {
        PathGuard::validate_cache_dir(cache.dir())?;
        if cache.dir().is_file() {
            return Err(format!(
                "cache dir '{}' is a regular file, not a directory",
                cache.dir().display()
            ));
        }
        let is_cold = cache.read_index_meta().ok().flatten().is_none();
        if is_cold && wait_ms == 0 {
            return Ok(ServiceOutcome::Indexing(indexing_progress_json(
                "certum",
                "idx-cold",
                "0/0 files (cold start)",
            )));
        }
        let _lock = if force_lock || is_cold {
            fs::create_dir_all(cache.dir())
                .map_err(|e| format!("cannot create cache dir '{}': {e}", cache.dir().display()))?;
            PathGuard::validate_cache_dir(cache.dir())?;
            let p = cache.dir().join("indexing.lock");
            if let Ok(m) = fs::symlink_metadata(&p) {
                if PathGuard::is_symlink_or_reparse(&m) {
                    return Err(format!(
                        "unsafe path rejected: cache lock '{}' is a symlink or reparse point",
                        p.display()
                    ));
                }
            }
            use std::io::Write;
            let mut acquired = None;
            for attempt in 0..2 {
                match fs::OpenOptions::new().write(true).create_new(true).open(&p) {
                    Ok(mut f) => {
                        writeln!(f, "pid={}", std::process::id()).map_err(|e| {
                            format!("cannot write cache lock '{}': {e}", p.display())
                        })?;
                        acquired = Some(LockFileGuard(p.clone()));
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        if let Ok(m) = fs::symlink_metadata(&p) {
                            if PathGuard::is_symlink_or_reparse(&m) {
                                return Err(format!(
                                    "unsafe path rejected: cache lock '{}' is a symlink or reparse point",
                                    p.display()
                                ));
                            }
                        }
                        if !crate::proof_cache::is_lock_fresh(&p) && attempt == 0 {
                            let _ = fs::remove_file(&p);
                            continue;
                        }
                        // Live concurrent warm owns the lock: do NOT delete it on drop.
                        break;
                    }
                    Err(e) => {
                        return Err(format!("cannot write cache lock '{}': {e}", p.display()));
                    }
                }
            }
            acquired
        } else {
            None
        };
        let bounded_wait = wait_ms.min(MAX_WAIT_MS);
        let deadline = Instant::now().checked_add(Duration::from_millis(bounded_wait));
        match ModuleContractIndex::index_repo(root, allow_home_root, deadline)? {
            IndexLoadOutcome::Indexing {
                job_id,
                parsed_files,
                total_files,
            } => Ok(ServiceOutcome::Indexing(indexing_progress_json(
                "certum",
                &job_id,
                &format!("{parsed_files}/{total_files} files"),
            ))),
            IndexLoadOutcome::Ready(idx) => {
                let git_commit = crate::git_exec::GitExec::run_output(root, &["rev-parse", "HEAD"])
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty());
                cache.write_index_meta(&IndexMeta {
                    files_indexed: idx.files_indexed,
                    functions_indexed: idx.functions.len(),
                    workspace_digest: idx.workspace_digest.clone(),
                    analysed_at: utc_now_rfc3339(),
                    git_commit,
                })?;
                Ok(ServiceOutcome::Done(idx))
            }
        }
    }

    /// Run single-function verification using opaque `ProofKey(F)` caching.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_function(
        &self,
        root: &Path,
        cache: &ProofCache,
        allow_home_root: bool,
        func_query: &str,
        backend: Option<BackendKind>,
        wait_ms: u64,
        timeout_secs: u64,
    ) -> Result<ServiceOutcome<ProofReceipt>, String> {
        let idx = match self.warm_index(root, cache, allow_home_root, wait_ms, false)? {
            ServiceOutcome::Done(i) => i,
            ServiceOutcome::Indexing(env) => return Ok(ServiceOutcome::Indexing(env)),
        };
        let func = idx
            .find_function(func_query)
            .ok_or_else(|| format!("function not found: {func_query}"))?;
        let prov = ProofReceipt::compute_git_provenance(root)?;
        let orch = VerificationOrchestrator::new(self.binaries.clone());
        let res = orch.verify_functions(
            root,
            &idx,
            &[func],
            cache,
            &VerifyOptions {
                backend,
                jobs: 1,
                timeout: Duration::from_secs(timeout_secs.clamp(1, MAX_TIMEOUT_SECS)),
            },
        );
        if let Some(err) = res.cache_error {
            return Err(err);
        }
        let receipt = ProofReceipt {
            backend: res.backend_spec.display_label(),
            git_commit: prov.git_commit,
            git_tree: prov.git_tree,
            dirty: prov.dirty,
            contract_guard: "clean".to_string(),
            sigillum_unlock: None,
            cache_stats: res.cache_stats,
            goals: res.goals,
            assumed_sites: res.assumed_sites,
            tool_ledger: res.tool_ledger,
        };
        receipt.persist(cache)?;
        Ok(ServiceOutcome::Done(receipt))
    }

    /// Run contract anti-weakening guard + parallel diff verification + receipt stamping.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_diff(
        &self,
        root: &Path,
        cache: &ProofCache,
        allow_home_root: bool,
        base: &str,
        backend: Option<BackendKind>,
        jobs: Option<usize>,
        unlock: Option<&UnlockRequest<'_>>,
        wait_ms: u64,
        timeout_secs: u64,
    ) -> Result<ServiceOutcome<ProofReceipt>, String> {
        let idx = match self.warm_index(root, cache, allow_home_root, wait_ms, false)? {
            ServiceOutcome::Done(i) => i,
            ServiceOutcome::Indexing(env) => return Ok(ServiceOutcome::Indexing(env)),
        };
        let prov = ProofReceipt::compute_git_provenance(root)?;
        let guard = ContractGuard::check_repo(root, base, &prov.git_tree, &idx, unlock)?;
        let orch = VerificationOrchestrator::new(self.binaries.clone());
        let (_, spec, probe_row) = orch.resolve_backend(backend);

        if guard.is_blocked() {
            let blocked_goals = guard
                .violations
                .iter()
                .map(|v| ProofGoal {
                    goal_id: format!("{}::{}", v.function, v.kind),
                    function: v.function.clone(),
                    file: v.file.clone(),
                    line: v.line,
                    column: 1,
                    property: format!("contract_{}", v.kind),
                    status: GoalStatus::Failed,
                    counterexample_inputs: None,
                    proof_key: String::new(),
                })
                .collect();
            let receipt = ProofReceipt {
                backend: spec.display_label(),
                git_commit: prov.git_commit,
                git_tree: prov.git_tree,
                dirty: prov.dirty,
                contract_guard: guard.receipt_guard_label().to_string(),
                sigillum_unlock: None,
                cache_stats: Default::default(),
                goals: blocked_goals,
                assumed_sites: idx.all_assumed_sites(),
                tool_ledger: vec![probe_row],
            };
            receipt.persist(cache)?;
            return Ok(ServiceOutcome::Done(receipt));
        }

        let targets = select_diff_targets(root, base, &idx, &spec);
        let mut opts = VerifyOptions {
            backend,
            timeout: Duration::from_secs(timeout_secs.clamp(1, MAX_TIMEOUT_SECS)),
            ..VerifyOptions::default()
        };
        if let Some(j) = jobs {
            opts.jobs = j.max(1);
        }
        let res = orch.verify_functions(root, &idx, &targets, cache, &opts);
        if let Some(err) = res.cache_error {
            return Err(err);
        }
        let guard_label = guard.receipt_guard_label();
        let sigillum_unlock = if guard_label == "unlocked_by_sigillum" {
            unlock.and_then(|req| {
                SigillumUnlockRef::from_repo_paths(root, req.payload_path, req.sig_path)
            })
        } else {
            None
        };
        let receipt = ProofReceipt {
            backend: res.backend_spec.display_label(),
            git_commit: prov.git_commit,
            git_tree: prov.git_tree,
            dirty: prov.dirty,
            contract_guard: guard_label.to_string(),
            sigillum_unlock,
            cache_stats: res.cache_stats,
            goals: res.goals,
            assumed_sites: res.assumed_sites,
            tool_ledger: res.tool_ledger,
        };
        receipt.persist(cache)?;
        Ok(ServiceOutcome::Done(receipt))
    }

    /// Run read-only semantic contract diff without invoking solvers.
    pub fn check_contracts(
        &self,
        root: &Path,
        allow_home_root: bool,
        base: &str,
        unlock: Option<&UnlockRequest<'_>>,
    ) -> Result<ContractGuardReport, String> {
        let IndexLoadOutcome::Ready(idx) =
            ModuleContractIndex::index_repo(root, allow_home_root, None)?
        else {
            return Err("unexpected indexing state".to_string());
        };
        let prov = ProofReceipt::compute_git_provenance(root)?;
        ContractGuard::check_repo(root, base, &prov.git_tree, &idx, unlock)
    }

    /// Inspect cache hit/miss state and invalidation causes for one function.
    pub fn cache_inspect(
        &self,
        root: &Path,
        cache: &ProofCache,
        allow_home_root: bool,
        func_query: &str,
        backend: Option<BackendKind>,
    ) -> Result<CacheInspectReport, String> {
        let IndexLoadOutcome::Ready(idx) =
            ModuleContractIndex::index_repo(root, allow_home_root, None)?
        else {
            return Err("unexpected indexing state".to_string());
        };
        let func = idx
            .find_function(func_query)
            .ok_or_else(|| format!("function not found: {func_query}"))?;
        let orch = VerificationOrchestrator::new(self.binaries.clone());
        let (_, spec, _) = orch.resolve_backend(backend);
        Ok(cache.inspect(&idx, func, &spec))
    }
}

fn select_diff_targets<'a>(
    repo_root: &Path,
    base: &str,
    head_idx: &'a ModuleContractIndex,
    spec: &BackendKeySpec,
) -> Vec<&'a FunctionItem> {
    let base_idx = load_base_index(repo_root, base);
    let mut out = Vec::new();
    for func in head_idx.functions.values() {
        if func.contracts.is_empty() && !func.is_proof_harness {
            continue;
        }
        let head_key = ProofCache::compute_key(head_idx, func, spec).proof_key;
        let base_key = base_idx.as_ref().and_then(|bi| {
            let bf = bi.find_function(&func.qual_name)?;
            Some(ProofCache::compute_key(bi, bf, spec).proof_key)
        });
        if base_key.as_deref() != Some(head_key.as_str()) {
            out.push(func);
        }
    }
    out
}

fn run_git_capture(repo_root: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    GitExec::run_output(repo_root, args)
}

fn load_base_index(repo_root: &Path, base: &str) -> Option<ModuleContractIndex> {
    let files_out = run_git_capture(
        repo_root,
        &[
            "--no-optional-locks",
            "ls-tree",
            "-r",
            "-z",
            "--name-only",
            base,
        ],
    )
    .ok()?;
    if !files_out.status.success() {
        return None;
    }
    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    let mut build_cfgs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    for entry in files_out
        .stdout
        .split(|&b| b == 0)
        .filter(|e| !e.is_empty())
    {
        let rel = String::from_utf8_lossy(entry).replace('\\', "/");
        all_paths.insert(rel.clone());
        let is_rs = rel.ends_with(".rs");
        let is_cfg = MacroExpander::is_build_config_path(&rel);
        if !is_rs && !is_cfg {
            continue;
        }
        let spec = format!("{base}:{rel}");
        if let Ok(show) = run_git_capture(repo_root, &["--no-optional-locks", "show", &spec]) {
            if show.status.success() {
                if is_cfg {
                    build_cfgs.insert(rel.clone(), show.stdout.clone());
                }
                if is_rs {
                    if let Ok(text) = String::from_utf8(show.stdout) {
                        sources.insert(rel, text);
                    }
                }
            }
        }
    }
    let custom_builds: Vec<String> = build_cfgs
        .iter()
        .filter(|(p, _)| *p == "Cargo.toml" || p.ends_with("/Cargo.toml"))
        .filter_map(|(p, b)| {
            let raw = crate::build_config::BuildConfigDigester::parse_cargo_package_build(b)?;
            crate::build_config::BuildConfigDigester::resolve_confined_rel(p, &raw).ok()
        })
        .collect();
    for rel in custom_builds {
        if build_cfgs.contains_key(&rel) || !all_paths.contains(&rel) {
            continue;
        }
        if let Some(src) = sources.get(&rel) {
            build_cfgs.insert(rel, src.as_bytes().to_vec());
        } else {
            let spec = format!("{base}:{rel}");
            if let Ok(show) = run_git_capture(repo_root, &["--no-optional-locks", "show", &spec]) {
                if show.status.success() {
                    build_cfgs.insert(rel, show.stdout);
                }
            }
        }
    }
    let canon_root = fs::canonicalize(repo_root)
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or_else(|_| strip_verbatim_prefix(repo_root));
    let _ = BuildConfigDigester::collect_external_cargo_configs(&canon_root, &mut build_cfgs);
    let mut idx = ModuleContractIndex::from_sources(&sources);
    idx.build_config_digest = MacroExpander::hash_build_configs(&build_cfgs);
    Some(idx)
}
