//! Readiness & solver availability probe enforcing Convention #3:
//! unambiguous 5-state `HealthState` strictly distinct from `ToolLedgerState`.
//!
//! First principles:
//! 1. An unindexed or empty proof cache MUST NEVER report `PASS` — it reports
//!    `UNINDEXED` or `READY_EMPTY` via `velum::health::HealthState`.
//! 2. External solvers (`kani`, `verus`, `creusot`, `cbmc`) are probed read-only
//!    and reported honestly in `tool_ledger[]` (`PASS | FAIL | NOT_INSTALLED |
//!    UNSUPPORTED_ENV | NOT_RUN`) without ever auto-installing toolchains.

use std::path::{Path, PathBuf};

use crate::backends::{BackendBinaries, LedgerRow, VerificationOrchestrator};
use crate::proof_cache::ProofCache;
use crate::velum::health::{HealthState, ReadyEnvelope};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::ToolLedgerState;
use crate::velum::root::{discover_git_root, normalize_separators};

/// Crate version advertised in `ready` envelopes and MCP `initialize`.
pub const CERTUM_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Structured readiness report matching `spec-project.md` Section 7.1.
#[derive(Debug, Clone)]
pub struct ReadyReport {
    pub project_root: PathBuf,
    pub envelope: ReadyEnvelope,
    pub cache_entries: usize,
    pub indexed_functions: usize,
    pub tool_ledger: Vec<LedgerRow>,
}

impl ReadyReport {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = self.envelope.to_json();
        obj.set_key("schema_version", JsonValue::Int(1));
        obj.set_key(
            "project_root",
            JsonValue::Str(normalize_separators(&self.project_root)),
        );
        obj.set_key("cache_entries", JsonValue::Int(self.cache_entries as i64));
        obj.set_key(
            "indexed_functions",
            JsonValue::Int(self.indexed_functions as i64),
        );
        obj.set_key(
            "tool_ledger",
            JsonValue::Array(self.tool_ledger.iter().map(LedgerRow::to_json).collect()),
        );
        obj
    }

    pub fn to_human_line(&self) -> String {
        let installed = self
            .tool_ledger
            .iter()
            .filter(|r| r.state == ToolLedgerState::Pass)
            .count();
        format!(
            "{}  cache_entries={}  backends_installed={}/{}  root={}",
            self.envelope.to_compact_line(),
            self.cache_entries,
            installed,
            self.tool_ledger.len(),
            normalize_separators(&self.project_root)
        )
    }
}

/// Computes 5-state `HealthState` + 5-state `ToolLedgerState` for a repository.
#[derive(Debug, Clone, Default)]
pub struct ReadyProbe {
    binaries: BackendBinaries,
}

impl ReadyProbe {
    pub fn new(binaries: BackendBinaries) -> Self {
        Self { binaries }
    }

    /// Resolve `project_root` (enforcing `$HOME`/root refusal via `velum::root`),
    /// inspect the externalized proof cache, and probe all 4 formal backends.
    pub fn probe(
        &self,
        project_root: Option<&Path>,
        allow_home_root: bool,
        cache_dir: Option<&Path>,
    ) -> Result<ReadyReport, String> {
        let start = match project_root {
            Some(p) => p.to_path_buf(),
            None => std::env::current_dir()
                .map_err(|e| format!("cannot read current directory: {e}"))?,
        };
        let root = discover_git_root(&start, allow_home_root).map_err(|e| e.to_string())?;
        let cache = ProofCache::new(ProofCache::resolve_validated_dir(&root, cache_dir)?);
        let orch = VerificationOrchestrator::new(self.binaries.clone());
        let ledger = orch.probe_all();

        let installed: Vec<&LedgerRow> = ledger
            .iter()
            .filter(|r| r.state == ToolLedgerState::Pass)
            .collect();
        let installed_desc = if installed.is_empty() {
            "0 of 4 formal backends installed".to_string()
        } else {
            let names: Vec<String> = installed.iter().map(|r| r.evidence.clone()).collect();
            format!(
                "{} of {} formal backends installed ({})",
                installed.len(),
                ledger.len(),
                names.join(", ")
            )
        };

        let (health, summary, fix, cache_entries, indexed_functions, analysed_at, behind_commits) =
            if cache.dir().is_file() {
                (
                    HealthState::Error,
                    format!(
                        "Proof cache path '{}' is a regular file, not a directory; {installed_desc}.",
                        normalize_separators(cache.dir())
                    ),
                    Some("Pass a writable directory to --cache-dir.".to_string()),
                    0,
                    0,
                    None,
                    None,
                )
            } else if cache.is_indexing_locked() {
                (
                    HealthState::Indexing,
                    format!("Contract index warming in progress; {installed_desc}."),
                    None,
                    cache.count_entries().unwrap_or(0),
                    0,
                    None,
                    None,
                )
            } else {
                match cache.read_index_meta() {
                    Err(err) => (
                        HealthState::Error,
                        format!("Proof cache metadata error: {err}; {installed_desc}."),
                        Some(format!(
                            "certum warm --project-root \"{}\"",
                            normalize_separators(&root)
                        )),
                        0,
                        0,
                        None,
                        None,
                    ),
                    Ok(None) => (
                        HealthState::Unindexed,
                        format!("Contract index not warmed yet; {installed_desc}."),
                        Some(format!(
                            "certum warm --project-root \"{}\"",
                            normalize_separators(&root)
                        )),
                        cache.count_entries().unwrap_or(0),
                        0,
                        None,
                        None,
                    ),
                    Ok(Some(meta)) => {
                        let entries = cache.count_entries().unwrap_or(0);
                        let state = if entries == 0 {
                            HealthState::ReadyEmpty
                        } else {
                            HealthState::Ready
                        };
                        let msg = if entries == 0 {
                            format!(
                                "Cache initialized (0 entries, {} functions indexed); {installed_desc}.",
                                meta.functions_indexed
                            )
                        } else {
                            format!(
                                "Cache ready ({entries} entries, {} functions indexed); {installed_desc}.",
                                meta.functions_indexed
                            )
                        };
                        let behind = meta
                            .git_commit
                            .as_deref()
                            .and_then(|base| compute_behind_commits(&root, base));
                        (
                            state,
                            msg,
                            None,
                            entries,
                            meta.functions_indexed,
                            Some(meta.analysed_at),
                            behind,
                        )
                    }
                }
            };

        let mut env = ReadyEnvelope::new("certum", CERTUM_VERSION, health, summary);
        if let Some(f) = fix {
            env = env.with_fix(f);
        }
        if let Some(ts) = analysed_at {
            env = env.with_analysed_at(ts);
        }
        if let Some(behind) = behind_commits {
            env = env.with_behind_commits(behind);
        }

        Ok(ReadyReport {
            project_root: root,
            envelope: env,
            cache_entries,
            indexed_functions,
            tool_ledger: ledger,
        })
    }
}

fn compute_behind_commits(root: &Path, indexed_commit: &str) -> Option<u64> {
    let head_out = crate::git_exec::GitExec::run_output(root, &["rev-parse", "HEAD"]).ok()?;
    if !head_out.status.success() {
        return None;
    }
    let head = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
    if head.is_empty() {
        return None;
    }
    if head == indexed_commit {
        return Some(0);
    }
    let range = format!("{indexed_commit}..{head}");
    let out = crate::git_exec::GitExec::run_output(
        root,
        &["rev-list", "--count", "--end-of-options", &range, "--"],
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}
