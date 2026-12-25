//! Formal verification backend registry, auto-tactics-first orchestration,
//! 5-state `ToolLedgerState` probing, and parallel execution on cache misses.
//!
//! First principles:
//! 1. External solvers (`kani`, `verus`, `cargo creusot`, `cbmc`) are strictly
//!    presence-gated out-of-process CLIs; Certum never auto-installs.
//! 2. Cache hits return immediately (`GoalStatus::Cached`); only cache misses
//!    run concurrently across bounded `std::thread::scope` workers.
//! 3. Any AST-detected `assumed_sites` prevents silent promotion to `"proved"`
//!    and marks affected goals as `"assumed"`.

pub mod cbmc;
pub mod creusot;
pub mod kani;
pub mod process;
pub mod verus;

use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::contract_ast::{AssumedSite, FunctionItem, ModuleContractIndex};
use crate::proof_cache::{BackendKeySpec, CacheStats, ProofCache, ProofKeyComputation};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::ToolLedgerState;

use self::cbmc::CbmcAdapter;
use self::creusot::CreusotAdapter;
use self::kani::KaniAdapter;
pub use self::process::SolverProcess;
use self::verus::VerusAdapter;

/// Supported external formal verification solver backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    Kani,
    Verus,
    Creusot,
    Cbmc,
}

impl BackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BackendKind::Kani => "kani",
            BackendKind::Verus => "verus",
            BackendKind::Creusot => "creusot",
            BackendKind::Cbmc => "cbmc",
        }
    }

    pub fn parse_selection(raw: &str) -> Result<Option<BackendKind>, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(None),
            "kani" => Ok(Some(BackendKind::Kani)),
            "verus" => Ok(Some(BackendKind::Verus)),
            "creusot" => Ok(Some(BackendKind::Creusot)),
            "cbmc" => Ok(Some(BackendKind::Cbmc)),
            other => Err(format!(
                "unknown backend {other:?} (expected auto|kani|verus|creusot|cbmc)"
            )),
        }
    }
}

/// Verification status of a single proof obligation (`spec-project.md` 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalStatus {
    Proved,
    Cached,
    Failed,
    Timeout,
    Assumed,
    Error,
}

impl GoalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            GoalStatus::Proved => "proved",
            GoalStatus::Cached => "cached",
            GoalStatus::Failed => "failed",
            GoalStatus::Timeout => "timeout",
            GoalStatus::Assumed => "assumed",
            GoalStatus::Error => "error",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "proved" | "success" | "verified" => GoalStatus::Proved,
            "cached" => GoalStatus::Cached,
            "failed" | "failure" => GoalStatus::Failed,
            "timeout" | "timed_out" => GoalStatus::Timeout,
            "assumed" => GoalStatus::Assumed,
            _ => GoalStatus::Error,
        }
    }

    pub fn is_passing(self) -> bool {
        matches!(
            self,
            GoalStatus::Proved | GoalStatus::Cached | GoalStatus::Assumed
        )
    }

    pub fn display_priority(self) -> u8 {
        match self {
            GoalStatus::Failed => 0,
            GoalStatus::Error => 1,
            GoalStatus::Timeout => 2,
            GoalStatus::Assumed => 3,
            GoalStatus::Proved => 4,
            GoalStatus::Cached => 5,
        }
    }
}

/// Line-exact structured proof obligation & counterexample record.
#[derive(Debug, Clone, PartialEq)]
pub struct ProofGoal {
    pub goal_id: String,
    pub function: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub property: String,
    pub status: GoalStatus,
    pub counterexample_inputs: Option<JsonValue>,
    pub proof_key: String,
}

impl ProofGoal {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("goal_id", JsonValue::Str(self.goal_id.clone())),
            ("function", JsonValue::Str(self.function.clone())),
            ("file", JsonValue::Str(self.file.clone())),
            ("line", JsonValue::Int(self.line as i64)),
            ("column", JsonValue::Int(self.column as i64)),
            ("property", JsonValue::Str(self.property.clone())),
            ("status", JsonValue::Str(self.status.as_str().to_string())),
            (
                "counterexample_inputs",
                self.counterexample_inputs
                    .clone()
                    .unwrap_or(JsonValue::Null),
            ),
            ("proof_key", JsonValue::Str(self.proof_key.clone())),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        Some(Self {
            goal_id: v.get("goal_id")?.as_str()?.to_string(),
            function: v.get("function")?.as_str()?.to_string(),
            file: v.get("file")?.as_str()?.to_string(),
            line: v.get("line").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
            column: v.get("column").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
            property: v
                .get("property")
                .and_then(JsonValue::as_str)
                .unwrap_or("contract")
                .to_string(),
            status: GoalStatus::from_str_lossy(v.get("status")?.as_str()?),
            counterexample_inputs: match v.get("counterexample_inputs") {
                Some(JsonValue::Null) | None => None,
                Some(other) => Some(other.clone()),
            },
            proof_key: v
                .get("proof_key")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        })
    }
}

/// 5-state `tool_ledger` entry formatted to `spec-project.md` Section 7.1/7.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRow {
    pub tool: String,
    pub state: ToolLedgerState,
    pub evidence: String,
}

impl LedgerRow {
    pub fn status_upper(&self) -> &'static str {
        match self.state {
            ToolLedgerState::Pass => "PASS",
            ToolLedgerState::Fail => "FAIL",
            ToolLedgerState::NotInstalled => "NOT_INSTALLED",
            ToolLedgerState::UnsupportedEnv => "UNSUPPORTED_ENV",
            ToolLedgerState::NotRun => "NOT_RUN",
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("tool", JsonValue::Str(self.tool.clone())),
            ("status", JsonValue::Str(self.status_upper().to_string())),
            ("evidence", JsonValue::Str(self.evidence.clone())),
        ])
    }
}

/// Optional binary overrides for deterministic offline tests.
#[derive(Debug, Clone, Default)]
pub struct BackendBinaries {
    pub kani: Option<String>,
    pub verus: Option<String>,
    pub cargo: Option<String>,
    pub cbmc: Option<String>,
}

/// Execution parameters for single-function or diff verification.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub backend: Option<BackendKind>,
    pub jobs: usize,
    pub timeout: Duration,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        let jobs = thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(2);
        Self {
            backend: None,
            jobs,
            timeout: Duration::from_secs(60),
        }
    }
}

/// Combined result of running verification over one or more functions.
#[derive(Debug, Clone)]
pub struct OrchestratorResult {
    pub backend_spec: BackendKeySpec,
    pub goals: Vec<ProofGoal>,
    pub assumed_sites: Vec<AssumedSite>,
    pub cache_stats: CacheStats,
    pub tool_ledger: Vec<LedgerRow>,
    pub cache_error: Option<String>,
}

/// Coordinates backend probing, cache lookups, and parallel miss execution.
#[derive(Debug, Clone, Default)]
pub struct VerificationOrchestrator {
    binaries: BackendBinaries,
}

impl VerificationOrchestrator {
    pub fn new(binaries: BackendBinaries) -> Self {
        Self { binaries }
    }

    /// Probe all 4 formal backends honestly (5-state `ToolLedgerState`).
    pub fn probe_all(&self) -> Vec<LedgerRow> {
        vec![
            self.kani().probe(),
            self.verus().probe(),
            self.creusot().probe(),
            self.cbmc().probe(),
        ]
    }

    /// Resolve active backend and its version/flag key specification.
    pub fn resolve_backend(
        &self,
        requested: Option<BackendKind>,
    ) -> (BackendKind, BackendKeySpec, LedgerRow) {
        let chosen = requested.unwrap_or_else(|| {
            self.probe_all()
                .into_iter()
                .find(|r| r.state == ToolLedgerState::Pass)
                .and_then(|r| BackendKind::parse_selection(&r.tool).ok().flatten())
                .unwrap_or(BackendKind::Kani)
        });
        let row = self.probe_one(chosen);
        let spec = BackendKeySpec {
            name: chosen.as_str().to_string(),
            version: SolverProcess::extract_version(&row.evidence),
            canonical_flags: self.canonical_flags(chosen).to_string(),
        };
        (chosen, spec, row)
    }

    /// Verify target functions via `ProofCache` and bounded parallel miss workers.
    pub fn verify_functions(
        &self,
        repo_root: &Path,
        index: &ModuleContractIndex,
        targets: &[&FunctionItem],
        cache: &ProofCache,
        opts: &VerifyOptions,
    ) -> OrchestratorResult {
        let start = Instant::now();
        let (kind, spec, probe_row) = self.resolve_backend(opts.backend);
        let part = partition_cache_hits(index, targets, cache, &spec);
        let (mut goals, mut assumed_sites, hits, misses_work) =
            (part.goals, part.assumed, part.hits, part.misses);
        let misses = misses_work.len();
        let mut ledger = vec![probe_row.clone()];
        let mut cache_error = None;

        if !misses_work.is_empty() {
            if probe_row.state != ToolLedgerState::Pass {
                for (func, comp) in &misses_work {
                    goals.push(ProofGoal {
                        goal_id: format!("{}::backend_unavailable", func.qual_name),
                        function: func.qual_name.clone(),
                        file: func.file.clone(),
                        line: func.line,
                        column: func.col,
                        property: format!(
                            "backend_{}",
                            probe_row.status_upper().to_ascii_lowercase()
                        ),
                        status: GoalStatus::Error,
                        counterexample_inputs: None,
                        proof_key: comp.proof_key.clone(),
                    });
                }
            } else {
                let (mut miss_goals, solver_failed, write_err) =
                    self.run_misses_parallel(kind, repo_root, index, &misses_work, cache, opts);
                goals.append(&mut miss_goals);
                cache_error = write_err;
                if solver_failed {
                    ledger[0].state = ToolLedgerState::Fail;
                }
            }
        }

        goals.sort_by(|a, b| {
            (a.status.display_priority(), &a.file, a.line, &a.goal_id).cmp(&(
                b.status.display_priority(),
                &b.file,
                b.line,
                &b.goal_id,
            ))
        });
        assumed_sites.extend(index.module_assumed_sites.iter().cloned());
        assumed_sites
            .sort_by(|a, b| (&a.file, a.line, &a.function).cmp(&(&b.file, b.line, &b.function)));
        assumed_sites.dedup();

        OrchestratorResult {
            backend_spec: spec,
            goals,
            assumed_sites,
            cache_stats: CacheStats {
                hits,
                misses,
                wall_ms: start.elapsed().as_millis() as u64,
            },
            tool_ledger: ledger,
            cache_error,
        }
    }

    fn run_misses_parallel(
        &self,
        kind: BackendKind,
        repo_root: &Path,
        index: &ModuleContractIndex,
        misses_work: &[(&FunctionItem, ProofKeyComputation)],
        cache: &ProofCache,
        opts: &VerifyOptions,
    ) -> (Vec<ProofGoal>, bool, Option<String>) {
        let workers = opts.jobs.max(1).min(misses_work.len());
        let cursor = Mutex::new(0usize);
        let collected: Mutex<Vec<ProofGoal>> = Mutex::new(Vec::new());
        let solver_failed = Mutex::new(false);
        let cache_err: Mutex<Option<String>> = Mutex::new(None);

        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let idx = {
                        let mut g = cursor.lock().unwrap_or_else(|e| e.into_inner());
                        if *g >= misses_work.len() {
                            break;
                        }
                        let cur = *g;
                        *g += 1;
                        cur
                    };
                    let (func, comp) = &misses_work[idx];
                    let mut fn_goals =
                        self.invoke_backend(kind, repo_root, func, &comp.proof_key, opts.timeout);
                    let has_mod_assumed = index
                        .module_assumed_sites
                        .iter()
                        .any(|s| s.file == func.file);
                    if !func.assumed_sites.is_empty() || has_mod_assumed {
                        for goal in &mut fn_goals {
                            if goal.status == GoalStatus::Proved {
                                goal.status = GoalStatus::Assumed;
                            }
                        }
                    }
                    if fn_goals
                        .iter()
                        .any(|g| matches!(g.status, GoalStatus::Error | GoalStatus::Timeout))
                    {
                        if let Ok(mut flag) = solver_failed.lock() {
                            *flag = true;
                        }
                    }
                    if let Err(err) = persist_goal_outcome(cache, comp, &fn_goals) {
                        if let Ok(mut ce) = cache_err.lock() {
                            ce.get_or_insert(err);
                        }
                    }
                    if let Ok(mut out) = collected.lock() {
                        out.extend(fn_goals);
                    }
                });
            }
        });
        let goals = collected.into_inner().unwrap_or_default();
        let failed = *solver_failed.lock().unwrap_or_else(|e| e.into_inner());
        let err = cache_err.into_inner().unwrap_or(None);
        (goals, failed, err)
    }

    fn probe_one(&self, kind: BackendKind) -> LedgerRow {
        match kind {
            BackendKind::Kani => self.kani().probe(),
            BackendKind::Verus => self.verus().probe(),
            BackendKind::Creusot => self.creusot().probe(),
            BackendKind::Cbmc => self.cbmc().probe(),
        }
    }

    fn canonical_flags(&self, kind: BackendKind) -> &'static str {
        match kind {
            BackendKind::Kani => KaniAdapter::AUTO_TACTIC_FLAGS,
            BackendKind::Verus => VerusAdapter::AUTO_TACTIC_FLAGS,
            BackendKind::Creusot => CreusotAdapter::AUTO_TACTIC_FLAGS,
            BackendKind::Cbmc => CbmcAdapter::AUTO_TACTIC_FLAGS,
        }
    }

    fn invoke_backend(
        &self,
        kind: BackendKind,
        repo_root: &Path,
        func: &FunctionItem,
        proof_key: &str,
        timeout: Duration,
    ) -> Vec<ProofGoal> {
        match kind {
            BackendKind::Kani => self.kani().verify(repo_root, func, proof_key, timeout),
            BackendKind::Verus => self.verus().verify(repo_root, func, proof_key, timeout),
            BackendKind::Creusot => self.creusot().verify(repo_root, func, proof_key, timeout),
            BackendKind::Cbmc => self.cbmc().verify(repo_root, func, proof_key, timeout),
        }
    }

    fn kani(&self) -> KaniAdapter {
        KaniAdapter::new(self.binaries.kani.as_deref().unwrap_or("kani"))
    }
    fn verus(&self) -> VerusAdapter {
        VerusAdapter::new(self.binaries.verus.as_deref().unwrap_or("verus"))
    }
    fn creusot(&self) -> CreusotAdapter {
        CreusotAdapter::new(self.binaries.cargo.as_deref().unwrap_or("cargo"))
    }
    fn cbmc(&self) -> CbmcAdapter {
        CbmcAdapter::new(self.binaries.cbmc.as_deref().unwrap_or("cbmc"))
    }
}

struct CachePartition<'a> {
    goals: Vec<ProofGoal>,
    assumed: Vec<AssumedSite>,
    hits: usize,
    misses: Vec<(&'a FunctionItem, ProofKeyComputation)>,
}

fn partition_cache_hits<'a>(
    index: &ModuleContractIndex,
    targets: &[&'a FunctionItem],
    cache: &ProofCache,
    spec: &BackendKeySpec,
) -> CachePartition<'a> {
    let (mut goals, mut assumed, mut hits, mut misses) = (Vec::new(), Vec::new(), 0, Vec::new());
    for func in targets {
        assumed.extend(func.assumed_sites.iter().cloned());
        let comp = ProofCache::compute_key(index, func, spec);
        if let Some(val) = cache.get_entry(&comp) {
            if let Some(arr) = val.get("goals").and_then(JsonValue::as_array) {
                let restored: Vec<ProofGoal> = arr
                    .iter()
                    .filter_map(ProofGoal::from_json)
                    .map(|mut g| {
                        if g.status == GoalStatus::Proved {
                            g.status = if func.assumed_sites.is_empty() {
                                GoalStatus::Cached
                            } else {
                                GoalStatus::Assumed
                            };
                        }
                        g.proof_key = comp.proof_key.clone();
                        g
                    })
                    .collect();
                if !restored.is_empty() {
                    hits += 1;
                    goals.extend(restored);
                    continue;
                }
            }
        }
        misses.push((*func, comp));
    }
    CachePartition {
        goals,
        assumed,
        hits,
        misses,
    }
}

fn persist_goal_outcome(
    cache: &ProofCache,
    comp: &ProofKeyComputation,
    goals: &[ProofGoal],
) -> Result<(), String> {
    if !goals.is_empty() && goals.iter().all(|g| g.status.is_passing()) {
        let payload = JsonValue::object(vec![(
            "goals",
            JsonValue::Array(goals.iter().map(ProofGoal::to_json).collect()),
        )]);
        cache.put_entry(comp, &payload)
    } else {
        cache.put_entry(
            &ProofKeyComputation {
                fail_closed_macro_or_wildcard: true,
                ..comp.clone()
            },
            &JsonValue::Null,
        )
    }
}
