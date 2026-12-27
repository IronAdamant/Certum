//! Working-tree provenance stamping (private temp git index + ephemeral object
//! store) and Schema v1 verification receipt persistence for `Adsertio` and `Limes`.
//!
//! First principles:
//! 1. Computing `git_tree` on a dirty working tree must NEVER mutate the
//!    repository's real `.git/index` OR `.git/objects/`. Certum copies `.git/index`
//!    into an ephemeral temp directory, points `GIT_OBJECT_DIRECTORY` at a private
//!    temp `objects/` dir with `GIT_ALTERNATE_OBJECT_DIRECTORIES` reading real
//!    `git-common-dir/objects` read-only, excludes `.certum/`, runs `write-tree`,
//!    and removes the entire temp sandbox in `Drop`.
//! 2. Every receipt records `assumed_sites[]` for `Limes` and serialises
//!    deterministically for passive read-only `Adsertio` `certum:` checks.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::backends::{GoalStatus, LedgerRow, ProofGoal};
use crate::contract_ast::AssumedSite;
use crate::git_exec::GitExec;
use crate::proof_cache::{atomic_write, CacheStats, ProofCache};
use crate::velum::compact::{self, CompactConfig};
use crate::velum::crypto::id_hex;
use crate::velum::json::JsonValue;
use crate::velum::root::{normalize_separators, strip_verbatim_prefix};

/// Shared suite tool-state dotdirs excluded from untracked working-tree staging
/// so clean repos with sibling tool stores always produce `git_tree == HEAD^{tree}`.
const SUITE_TOOL_STATE_DIRS: &[&str] = &[
    ".adsertio",
    ".atlas",
    ".bilanx",
    ".certum",
    ".chisel",
    ".coordinationhub",
    ".fabrica",
    ".hub",
    ".legatus",
    ".libellus",
    ".limes",
    ".mem-harness",
    ".mnema",
    ".praxis",
    ".probatio",
    ".relatum",
    ".sigillum",
    ".stele",
    ".stele-context",
    ".swarmnotes",
    ".swarmwork",
    ".trammel",
    ".vigil",
    ".wikifier",
    ".wikifier_staging",
    "_harness",
];

/// Git commit, working-tree hash, and dirty flag stamped without mutating `.git/index`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitProvenance {
    pub git_commit: String,
    pub git_tree: String,
    pub dirty: bool,
}

/// Repo-relative POSIX paths to a verified `Sigillum` `spec-unlock` payload and
/// detached signature, serialized into unlocked receipts for `Adsertio`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigillumUnlockRef {
    pub payload: String,
    pub sig: String,
}

impl SigillumUnlockRef {
    /// Convert verified `payload_path` and `sig_path` to repo-relative POSIX paths
    /// strictly inside `repo_root` (`None` if either path lies outside `repo_root`).
    pub fn from_repo_paths(repo_root: &Path, payload_path: &Path, sig_path: &Path) -> Option<Self> {
        Some(Self {
            payload: to_repo_relative_posix(repo_root, payload_path)?,
            sig: to_repo_relative_posix(repo_root, sig_path)?,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("payload", JsonValue::Str(self.payload.clone())),
            ("sig", JsonValue::Str(self.sig.clone())),
        ])
    }
}

/// Schema v1 verification receipt matching `spec-project.md` Section 7.2.
#[derive(Debug, Clone)]
pub struct ProofReceipt {
    pub backend: String,
    pub git_commit: String,
    pub git_tree: String,
    pub dirty: bool,
    pub contract_guard: String,
    pub sigillum_unlock: Option<SigillumUnlockRef>,
    pub cache_stats: CacheStats,
    pub goals: Vec<ProofGoal>,
    pub assumed_sites: Vec<AssumedSite>,
    pub tool_ledger: Vec<LedgerRow>,
}

struct TempGitSandbox {
    dir: PathBuf,
    index_file: PathBuf,
    objects_dir: PathBuf,
    exclude_file: PathBuf,
}

impl TempGitSandbox {
    fn create() -> Result<Self, String> {
        let dir = env::temp_dir().join(format!("certum-git-{}-{}", std::process::id(), id_hex(8)));
        let objects_dir = dir.join("objects");
        fs::create_dir_all(&objects_dir)
            .map_err(|e| format!("failed to create ephemeral git sandbox dir: {e}"))?;
        let index_file = dir.join("index");
        let exclude_file = dir.join("exclude");
        let mut excludes = String::new();
        for tool_dir in SUITE_TOOL_STATE_DIRS {
            excludes.push('/');
            excludes.push_str(tool_dir);
            excludes.push_str("/\n/");
            excludes.push_str(tool_dir);
            excludes.push('\n');
        }
        fs::write(&exclude_file, excludes.as_bytes())
            .map_err(|e| format!("failed to write ephemeral git exclude file: {e}"))?;
        Ok(Self {
            dir,
            index_file,
            objects_dir,
            exclude_file,
        })
    }
}

impl Drop for TempGitSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl ProofReceipt {
    /// Compute working-tree `git_commit`, `git_tree`, and `dirty` via an isolated
    /// temp index + ephemeral `GIT_OBJECT_DIRECTORY` (zero mutation of `.git/index`
    /// or `.git/objects/`).
    pub fn compute_git_provenance(repo_root: &Path) -> Result<GitProvenance, String> {
        let head_commit =
            git_stdout_optional(repo_root, &["--no-optional-locks", "rev-parse", "HEAD"])?
                .unwrap_or_else(|| "0000000000000000000000000000000000000000".to_string());
        let head_tree = git_stdout_optional(
            repo_root,
            &["--no-optional-locks", "rev-parse", "HEAD^{tree}"],
        )?;

        let git_dir_raw = git_stdout_required(
            repo_root,
            &["--no-optional-locks", "rev-parse", "--git-dir"],
        )?;
        let git_common_raw = git_stdout_optional(
            repo_root,
            &["--no-optional-locks", "rev-parse", "--git-common-dir"],
        )?
        .unwrap_or_else(|| git_dir_raw.clone());
        let resolve_git_path = |raw: &str| {
            let p = PathBuf::from(raw);
            let joined = if p.is_absolute() {
                p
            } else {
                repo_root.join(p)
            };
            fs::canonicalize(&joined)
                .map(|c| strip_verbatim_prefix(&c))
                .unwrap_or(joined)
        };
        let git_dir = resolve_git_path(&git_dir_raw);
        let real_objects = resolve_git_path(&git_common_raw).join("objects");

        let sandbox = TempGitSandbox::create()?;
        let real_index = git_dir.join("index");
        if real_index.is_file() {
            fs::copy(&real_index, &sandbox.index_file)
                .map_err(|e| format!("failed to copy .git/index to private temp index: {e}"))?;
        }
        let alt_objects = format_git_alt_dir(&real_objects);

        let _ = git_sandbox_cmd(
            repo_root,
            &["rm", "-r", "--cached", "--ignore-unmatch", "--", ".certum"],
            &sandbox,
            &alt_objects,
        );
        let exclude_cfg = format!(
            "core.excludesFile={}",
            normalize_separators(&strip_verbatim_prefix(&sandbox.exclude_file))
        );
        let add_out = git_sandbox_cmd(
            repo_root,
            &["-c", &exclude_cfg, "add", "-A"],
            &sandbox,
            &alt_objects,
        )?;
        if !add_out.status.success() {
            return Err(format!(
                "private sandbox git add failed: {}",
                String::from_utf8_lossy(&add_out.stderr).trim()
            ));
        }

        let tree_out = git_sandbox_cmd(repo_root, &["write-tree"], &sandbox, &alt_objects)?;
        if !tree_out.status.success() {
            return Err(format!(
                "private sandbox git write-tree failed: {}",
                String::from_utf8_lossy(&tree_out.stderr).trim()
            ));
        }

        let git_tree = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
        let dirty = head_tree.as_deref() != Some(git_tree.as_str());
        Ok(GitProvenance {
            git_commit: head_commit,
            git_tree,
            dirty,
        })
    }

    /// Returns `true` only when the contract guard passed and no goal failed,
    /// timed out, or errored.
    pub fn is_success(&self) -> bool {
        if self.contract_guard == "weakening_blocked" {
            return false;
        }
        self.goals.iter().all(|g| g.status.is_passing())
    }

    /// Returns `true` strictly for full mathematical proof without assumptions
    /// (used by `Adsertio` passive `certum:` evidence checks).
    pub fn is_adsertio_proved(&self) -> bool {
        self.contract_guard == "clean"
            && !self.goals.is_empty()
            && self.assumed_sites.is_empty()
            && self
                .goals
                .iter()
                .all(|g| matches!(g.status, GoalStatus::Proved | GoalStatus::Cached))
    }

    /// Serialise full Schema v1 receipt JSON.
    pub fn to_full_json(&self) -> JsonValue {
        let mut fields = vec![
            ("schema_version", JsonValue::Int(1)),
            ("tool", JsonValue::Str("certum".to_string())),
            ("backend", JsonValue::Str(self.backend.clone())),
            ("git_commit", JsonValue::Str(self.git_commit.clone())),
            ("git_tree", JsonValue::Str(self.git_tree.clone())),
            ("dirty", JsonValue::Bool(self.dirty)),
            (
                "contract_guard",
                JsonValue::Str(self.contract_guard.clone()),
            ),
        ];
        if let Some(ref unlock) = self.sigillum_unlock {
            fields.push(("sigillum_unlock", unlock.to_json()));
        }
        fields.extend(vec![
            ("cache_stats", self.cache_stats.to_json()),
            (
                "goals",
                JsonValue::Array(self.goals.iter().map(ProofGoal::to_json).collect()),
            ),
            (
                "assumed_sites",
                JsonValue::Array(
                    self.assumed_sites
                        .iter()
                        .map(AssumedSite::to_json)
                        .collect(),
                ),
            ),
            (
                "tool_ledger",
                JsonValue::Array(self.tool_ledger.iter().map(LedgerRow::to_json).collect()),
            ),
            ("truncated_count", JsonValue::Int(0)),
            ("verbose_hint", JsonValue::Null),
        ]);
        JsonValue::object(fields)
    }

    /// Shape receipt to `<= 2048` bytes by default unless `verbose == true`.
    pub fn to_shaped_json(&self, verbose: bool) -> JsonValue {
        let full = self.to_full_json();
        if verbose {
            return full;
        }
        compact::shape_json_object(full, &CompactConfig::default()).value
    }

    /// Persist full receipt atomically under `<cache_dir>/receipts/` for `Adsertio`
    /// and `Limes` passive consumption.
    pub fn persist(&self, cache: &ProofCache) -> Result<PathBuf, String> {
        let receipts_dir = cache.dir().join("receipts");
        fs::create_dir_all(&receipts_dir)
            .map_err(|e| format!("failed to create receipts dir: {e}"))?;
        let payload = self.to_full_json().to_json_string();
        let tree_path = receipts_dir.join(format!("{}.json", self.git_tree));
        atomic_write(&tree_path, payload.as_bytes())?;
        atomic_write(&receipts_dir.join("latest.json"), payload.as_bytes())?;
        Ok(tree_path)
    }
}

/// Pure-`std` RFC 3339 UTC timestamp from `SystemTime::now()` without external crates.
pub fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm converting Unix epoch days to `(Y, M, D)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn to_repo_relative_posix(repo_root: &Path, path: &Path) -> Option<String> {
    let abs = if path.is_absolute() {
        strip_verbatim_prefix(path)
    } else {
        strip_verbatim_prefix(&env::current_dir().ok()?.join(path))
    };
    let canon_root = fs::canonicalize(repo_root)
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or_else(|_| strip_verbatim_prefix(repo_root));
    let canon_file = fs::canonicalize(&abs)
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or(abs);
    let root_norm = normalize_separators(&canon_root);
    let root_trimmed = root_norm.trim_end_matches('/');
    let file_norm = normalize_separators(&canon_file);
    let rel = if root_trimmed.is_empty() {
        file_norm.strip_prefix('/')?
    } else if cfg!(windows) {
        let prefix = format!("{root_trimmed}/");
        (file_norm.len() > prefix.len()
            && file_norm
                .get(..prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(&prefix)))
        .then(|| &file_norm[prefix.len()..])?
    } else {
        let prefix = format!("{root_trimmed}/");
        file_norm.strip_prefix(&prefix)?
    };
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains(':')
        || rel
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return None;
    }
    Some(rel.to_string())
}

fn format_git_alt_dir(path: &Path) -> String {
    let raw = path.to_string_lossy().into_owned();
    let sep = if cfg!(windows) { ';' } else { ':' };
    if raw.contains(sep) || raw.starts_with('"') {
        format!("\"{}\"", raw.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        raw
    }
}

fn configure_git_cmd(repo_root: &Path, args: &[&str]) -> Result<Command, String> {
    let trimmed = args.strip_prefix(&["--no-optional-locks"]).unwrap_or(args);
    let mut cmd = GitExec::command(repo_root)?;
    cmd.args(trimmed);
    Ok(cmd)
}

fn git_sandbox_cmd(
    repo_root: &Path,
    args: &[&str],
    sandbox: &TempGitSandbox,
    alt_objects: &str,
) -> Result<std::process::Output, String> {
    configure_git_cmd(repo_root, args)?
        .env("GIT_INDEX_FILE", &sandbox.index_file)
        .env("GIT_OBJECT_DIRECTORY", &sandbox.objects_dir)
        .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", alt_objects)
        .output()
        .map_err(|e| format!("failed to invoke git against private sandbox: {e}"))
}

fn git_stdout_required(repo_root: &Path, args: &[&str]) -> Result<String, String> {
    let out = configure_git_cmd(repo_root, args)?
        .output()
        .map_err(|e| format!("failed to invoke git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_stdout_optional(repo_root: &Path, args: &[&str]) -> Result<Option<String>, String> {
    let out = configure_git_cmd(repo_root, args)?
        .output()
        .map_err(|e| format!("failed to invoke git: {e}"))?;
    if out.status.success() {
        Ok(Some(
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
        ))
    } else {
        Ok(None)
    }
}
