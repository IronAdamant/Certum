//! Externalized, checksummed, atomic proof-cache storage and inspector.
//!
//! First principles:
//! 1. Cache files live outside the repository working tree (`--cache-dir` or
//!    `CERTUM_CACHE_DIR`, falling back to `.certum/cache/` standalone).
//! 2. Every entry is written atomically and verified with constant-time SHA-256
//!    integrity checks; corrupt, truncated, or fail-closed entries always miss.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::contract_ast::{FunctionItem, ModuleContractIndex};
use crate::path_guard::PathGuard;
pub use crate::proof_key::{
    BackendKeySpec, CacheInspectReport, CacheStats, KeyComponents, ProofKeyBuilder,
    ProofKeyComputation,
};
use crate::velum::crypto::{ct_eq, id_hex, sha256_hex};
use crate::velum::json::JsonValue;

/// Metadata persisted when the workspace contract index is warmed or refreshed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexMeta {
    pub files_indexed: usize,
    pub functions_indexed: usize,
    pub workspace_digest: String,
    pub analysed_at: String,
    pub git_commit: Option<String>,
}

/// Content-addressed external proof cache with fail-closed integrity checks.
#[derive(Debug, Clone)]
pub struct ProofCache {
    dir: PathBuf,
}

impl ProofCache {
    /// Resolve externalized cache dir: explicit flag -> `CERTUM_CACHE_DIR` -> `.certum/cache`.
    pub fn resolve_dir(repo_root: &Path, explicit: Option<&Path>) -> PathBuf {
        if let Some(p) = explicit {
            return p.to_path_buf();
        }
        if let Some(env_dir) = env::var_os("CERTUM_CACHE_DIR") {
            if !env_dir.to_string_lossy().trim().is_empty() {
                return PathBuf::from(env_dir);
            }
        }
        repo_root.join(".certum").join("cache")
    }

    /// Resolve and validate externalized cache dir (rejecting `.git`/`.sigillum`,
    /// Windows DOS devices, ADS, and ancestor/leaf symlinks or reparse points).
    pub fn resolve_validated_dir(
        repo_root: &Path,
        explicit: Option<&Path>,
    ) -> Result<PathBuf, String> {
        let dir = Self::resolve_dir(repo_root, explicit);
        PathGuard::validate_cache_dir(&dir)
    }

    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Compute opaque `ProofKey(F)` via [`ProofKeyBuilder::compute`].
    pub fn compute_key(
        index: &ModuleContractIndex,
        func: &FunctionItem,
        backend: &BackendKeySpec,
    ) -> ProofKeyComputation {
        ProofKeyBuilder::compute(index, func, backend)
    }

    /// Look up a cached proof payload, failing closed on corruption, symlinks, or macros/wildcards.
    pub fn get_entry(&self, comp: &ProofKeyComputation) -> Option<JsonValue> {
        if comp.fail_closed_macro_or_wildcard {
            return None;
        }
        let path = self.entry_path(&comp.proof_key);
        let raw = read_safe_cache_file(&self.dir, &path)?;
        let parsed = JsonValue::parse(&raw).ok()?;
        if parsed.get("schema_version").and_then(JsonValue::as_i64) != Some(1)
            || parsed.get("proof_key").and_then(JsonValue::as_str) != Some(comp.proof_key.as_str())
        {
            return None;
        }
        let stored_sum = parsed.get("checksum").and_then(JsonValue::as_str)?;
        let payload = parsed.get("payload")?;
        let actual_sum = format!("sha256:{}", sha256_hex(payload.to_json_string().as_bytes()));
        ct_eq(stored_sum.as_bytes(), actual_sum.as_bytes()).then(|| payload.clone())
    }

    /// Persist a proof payload atomically and record last key components for inspection.
    pub fn put_entry(&self, comp: &ProofKeyComputation, payload: &JsonValue) -> Result<(), String> {
        PathGuard::validate_cache_dir(&self.dir)?;
        self.save_last_components(comp)?;
        if comp.fail_closed_macro_or_wildcard {
            return Ok(());
        }
        let checksum = format!("sha256:{}", sha256_hex(payload.to_json_string().as_bytes()));
        let record = JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("proof_key", JsonValue::Str(comp.proof_key.clone())),
            ("checksum", JsonValue::Str(checksum)),
            ("payload", payload.clone()),
        ]);
        atomic_write(
            &self.entry_path(&comp.proof_key),
            record.to_json_string().as_bytes(),
        )
    }

    /// Inspect cache status for one function and pinpoint exact invalidation reasons.
    pub fn inspect(
        &self,
        index: &ModuleContractIndex,
        func: &FunctionItem,
        backend: &BackendKeySpec,
    ) -> CacheInspectReport {
        let comp = Self::compute_key(index, func, backend);
        let cache_hit = self.get_entry(&comp).is_some();
        let prev = self.load_last_components(&func.qual_name);
        let mut reasons = comp.components.fail_closed_reasons.clone();
        let previous_proof_key = prev.as_ref().map(|(k, _)| k.clone());
        if !cache_hit {
            if let Some((_, old)) = prev {
                ProofKeyBuilder::diff_components(&old, &comp.components, &mut reasons);
                if reasons.is_empty() {
                    reasons.push("cache_entry_missing_or_corrupt".to_string());
                }
            } else if reasons.is_empty() {
                reasons.push("no_prior_cached_proof".to_string());
            }
        }
        CacheInspectReport {
            function: func.qual_name.clone(),
            backend: backend.display_label(),
            cache_hit,
            proof_key: comp.proof_key,
            previous_proof_key,
            invalidation_reasons: reasons,
            fail_closed_macro_or_wildcard: comp.fail_closed_macro_or_wildcard,
            components: comp.components,
        }
    }

    pub fn count_entries(&self) -> Result<usize, String> {
        let dir = self.dir.join("entries");
        if !dir.exists() {
            return Ok(0);
        }
        PathGuard::validate_cache_dir(&dir)?;
        let mut count = 0usize;
        for entry in fs::read_dir(&dir).map_err(|e| format!("read cache dir: {e}"))? {
            if entry
                .map_err(|e| format!("cache dir entry: {e}"))?
                .path()
                .extension()
                .and_then(|s| s.to_str())
                == Some("json")
            {
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn write_index_meta(&self, meta: &IndexMeta) -> Result<(), String> {
        PathGuard::validate_cache_dir(&self.dir)?;
        let mut fields = vec![
            ("schema_version", JsonValue::Int(1)),
            ("files_indexed", JsonValue::Int(meta.files_indexed as i64)),
            (
                "functions_indexed",
                JsonValue::Int(meta.functions_indexed as i64),
            ),
            (
                "workspace_digest",
                JsonValue::Str(meta.workspace_digest.clone()),
            ),
            ("analysed_at", JsonValue::Str(meta.analysed_at.clone())),
        ];
        if let Some(ref commit) = meta.git_commit {
            fields.push(("git_commit", JsonValue::Str(commit.clone())));
        }
        let obj = JsonValue::object(fields);
        atomic_write(
            &self.dir.join("index_meta.json"),
            obj.to_json_string().as_bytes(),
        )
    }

    pub fn read_index_meta(&self) -> Result<Option<IndexMeta>, String> {
        let path = self.dir.join("index_meta.json");
        if fs::symlink_metadata(&path).is_err() {
            return Ok(None);
        }
        PathGuard::check_regular_no_traversal(&path, "index_meta", Some(4 * 1024 * 1024))?;
        let raw = fs::read_to_string(&path).map_err(|e| format!("read index_meta: {e}"))?;
        let v = JsonValue::parse(&raw).map_err(|e| format!("corrupt index_meta: {e}"))?;
        if v.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
            return Err("unsupported index_meta schema_version".to_string());
        }
        let u = |k| {
            v.get(k)
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| format!("missing {k}"))
        };
        let s = |k| {
            v.get(k)
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("missing {k}"))
        };
        let git_commit = v
            .get("git_commit")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(Some(IndexMeta {
            files_indexed: u("files_indexed")? as usize,
            functions_indexed: u("functions_indexed")? as usize,
            workspace_digest: s("workspace_digest")?,
            analysed_at: s("analysed_at")?,
            git_commit,
        }))
    }

    pub fn is_indexing_locked(&self) -> bool {
        is_lock_fresh(&self.dir.join("indexing.lock"))
    }

    fn entry_path(&self, proof_key: &str) -> PathBuf {
        self.dir.join("entries").join(format!(
            "{}.json",
            proof_key.strip_prefix("sha256:").unwrap_or(proof_key)
        ))
    }

    fn fn_meta_path(&self, func_name: &str) -> PathBuf {
        self.dir
            .join("functions")
            .join(format!("{}.last.json", sha256_hex(func_name.as_bytes())))
    }

    fn save_last_components(&self, comp: &ProofKeyComputation) -> Result<(), String> {
        let obj = JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("function", JsonValue::Str(comp.function.clone())),
            ("proof_key", JsonValue::Str(comp.proof_key.clone())),
            ("components", comp.components.to_json()),
        ]);
        atomic_write(
            &self.fn_meta_path(&comp.function),
            obj.to_json_string().as_bytes(),
        )
    }

    fn load_last_components(&self, func_name: &str) -> Option<(String, KeyComponents)> {
        let path = self.fn_meta_path(func_name);
        let raw = read_safe_cache_file(&self.dir, &path)?;
        let v = JsonValue::parse(&raw).ok()?;
        Some((
            v.get("proof_key")?.as_str()?.to_string(),
            KeyComponents::from_json(v.get("components")?)?,
        ))
    }
}

/// Returns `true` when `lock_path` is a non-symlink regular file modified within the last 60s.
pub(crate) fn is_lock_fresh(lock_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(lock_path) else {
        return false;
    };
    if PathGuard::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return false;
    }
    let Ok(mtime) = meta.modified() else {
        return true;
    };
    std::time::SystemTime::now()
        .duration_since(mtime)
        .map_or(true, |age| age < std::time::Duration::from_secs(60))
}

fn read_safe_cache_file(cache_root: &Path, path: &Path) -> Option<String> {
    if PathGuard::validate_cache_dir(cache_root).is_err() {
        return None;
    }
    if PathGuard::check_regular_no_traversal(path, "cache file", Some(4 * 1024 * 1024)).is_err() {
        return None;
    }
    fs::read_to_string(path).ok()
}

pub(crate) fn atomic_write(dest: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        PathGuard::validate_cache_dir(parent)?;
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        PathGuard::validate_cache_dir(parent)?;
    }
    if let Ok(m) = fs::symlink_metadata(dest) {
        if PathGuard::is_symlink_or_reparse(&m) {
            return Err(format!(
                "unsafe path rejected: cache file '{}' is a symlink or reparse point",
                dest.display()
            ));
        }
    }
    let tmp = dest.with_extension(format!("tmp-{}", id_hex(6)));
    if let Ok(m) = fs::symlink_metadata(&tmp) {
        if PathGuard::is_symlink_or_reparse(&m) {
            return Err(format!(
                "unsafe path rejected: temp cache file '{}' is a symlink or reparse point",
                tmp.display()
            ));
        }
    }
    use std::io::Write;
    let write_res = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| f.write_all(data));
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write temp {}: {e}", tmp.display()));
    }
    if fs::rename(&tmp, dest).is_err() {
        if fs::symlink_metadata(dest).is_ok_and(|m| !PathGuard::is_symlink_or_reparse(&m)) {
            let _ = fs::remove_file(dest);
            if fs::rename(&tmp, dest).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename into {} failed", dest.display()));
    }
    Ok(())
}
