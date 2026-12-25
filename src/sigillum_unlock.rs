//! Out-of-band `Sigillum` `spec-unlock-v2` / `spec-unlock-v1` payload parsing,
//! repository-identity binding, `.sigillum/applied-unlocks.jsonl` replay-ledger
//! enforcement, and OpenSSH detached signature verification (`-n sigillum-spec-lock`).
//!
//! First principles:
//! 1. Every unlock payload binds `(action, path, before, after, reason)` via
//!    canonical `sha256-c1` stamps, and `spec-unlock-v2` additionally binds
//!    `repo_id` (git root commit OIDs, `git-unborn:<dir-digest>`, or `dir:<dir-digest>`
//!    identical to `Sigillum/src/spec_lock_repo.rs`) plus optional `manifest_before`/`nonce`.
//! 2. On real repositories, tokens without a matching `repo_id` or whose digest
//!    already appears in `.sigillum/applied-unlocks.jsonl` fail closed to stop
//!    cross-repo and revert-and-replay attacks.
//! 3. Trust anchors come strictly from `<os-home>/.config/sigillum/allowed_signers`
//!    resolved via [`SigillumTrustRoot`] (ignoring `USERPROFILE`/`HOME` env vars
//!    and refusing symlinks/reparse points on every ancestor and leaf segment).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::contract_guard::ContractViolation;
use crate::git_exec::GitExec;
use crate::path_guard::{PathGuard, MAX_UNLOCK_FILE_BYTES};
use crate::sigillum_trust::SigillumTrustRoot;
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::run_with_deadline;
use crate::velum::root::{has_git_marker, normalize_separators, strip_verbatim_prefix};
use crate::velum::stamp::{canonicalise, hash, Scheme, Stamp};

/// First line of a legacy `spec-unlock-v1` payload.
pub const UNLOCK_MAGIC: &str = "spec-unlock-v1";
/// First line of a repo-bound `spec-unlock-v2` payload.
pub const UNLOCK_MAGIC_V2: &str = "spec-unlock-v2";
/// OpenSSH signing namespace shared with Sigillum Spec-Lock.
pub const UNLOCK_NAMESPACE: &str = "sigillum-spec-lock";
/// Append-only Sigillum replay-prevention ledger checked read-only by Certum.
pub const APPLIED_UNLOCKS_REL: &str = ".sigillum/applied-unlocks.jsonl";
/// Optional Spec-Lock manifest checked when `manifest_before` is present.
const SPEC_LOCK_MANIFEST_REL: &str = ".sigillum/spec-lock.manifest";
/// Maximum policy/ledger file size read from `.sigillum/` (16 MiB, matching Sigillum).
const MAX_POLICY_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Supported actions in a `spec-unlock-v1`/`v2` human unlock payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockAction {
    Modify,
    Add,
    Delete,
}

/// Parsed replay-proof `spec-unlock-v1`/`v2` payload bound to repository and file stamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockPayload {
    pub action: UnlockAction,
    pub path: String,
    pub before: Option<Stamp>,
    pub after: Option<Stamp>,
    pub reason: String,
    pub repo_id: Option<String>,
    pub manifest_before: Option<Stamp>,
    pub nonce: Option<String>,
}

/// Optional out-of-band `Sigillum` unlock files supplied by caller.
#[derive(Debug, Clone, Copy)]
pub struct UnlockRequest<'a> {
    pub payload_path: &'a Path,
    pub sig_path: &'a Path,
    /// Strictly for deterministic unit/integration tests; CLI/MCP always pass `None`.
    pub signers_override: Option<&'a Path>,
}

/// Verifies detached `Sigillum` `spec-unlock-v2`/`v1` OpenSSH signatures and replay guards.
pub struct SigillumUnlock;

impl SigillumUnlock {
    /// Resolve the true OS account profile directory, ignoring `USERPROFILE` / `HOME`.
    pub fn os_account_home_dir() -> Option<PathBuf> {
        SigillumTrustRoot::os_account_home_dir()
    }

    /// Resolve `<home>/.config/sigillum/allowed_signers` with full ancestor symlink/reparse checks.
    pub fn resolve_allowed_signers_under_home(home: &Path) -> Result<PathBuf, String> {
        SigillumTrustRoot::resolve_allowed_signers_under_home(home)
    }

    /// Compute the stable repository identity matching `Sigillum/src/spec_lock_repo.rs`:
    /// `git-root:<sorted-root-oids>`, `git-unborn:<canonical-dir-sha256>`, or
    /// `dir:<canonical-dir-sha256>`.
    pub fn repo_identity(root: &Path) -> String {
        detect_git_repo_id(root).unwrap_or_else(|| format!("dir:{}", canonical_dir_digest(root)))
    }

    /// Parse a strict `spec-unlock-v1` or `spec-unlock-v2` payload.
    pub fn parse_payload(bytes: &[u8]) -> Result<UnlockPayload, String> {
        let canon = canonicalise(bytes, Scheme::C1).map_err(|e| format!("unlock payload: {e}"))?;
        let text = String::from_utf8(canon).map_err(|_| "unlock payload is not UTF-8")?;
        let mut lines = text.lines();
        let is_v2 = match lines.next() {
            Some(UNLOCK_MAGIC) => false,
            Some(UNLOCK_MAGIC_V2) => true,
            _ => {
                return Err(format!(
                    "unlock payload must start with `{UNLOCK_MAGIC}` or `{UNLOCK_MAGIC_V2}`"
                ));
            }
        };
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        for (idx, line) in lines.enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(format!(
                    "unlock payload line {}: expected `key: value`",
                    idx + 2
                ));
            };
            let (k, v) = (k.trim(), v.trim());
            if !matches!(
                k,
                "action"
                    | "path"
                    | "before"
                    | "after"
                    | "reason"
                    | "repo_id"
                    | "manifest_before"
                    | "nonce"
            ) {
                return Err(format!(
                    "unlock payload line {}: unknown field {k:?}",
                    idx + 2
                ));
            }
            if fields.insert(k.to_string(), v.to_string()).is_some() {
                return Err(format!(
                    "unlock payload line {}: duplicate field {k:?}",
                    idx + 2
                ));
            }
        }
        let need = |k: &str| {
            fields
                .get(k)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("unlock payload missing required field {k:?}"))
        };
        let action = match need("action")?.as_str() {
            "modify" => UnlockAction::Modify,
            "add" => UnlockAction::Add,
            "delete" => UnlockAction::Delete,
            other => return Err(format!("unlock payload: invalid action {other:?}")),
        };
        let path = need("path")?.replace('\\', "/");
        if path.starts_with('/')
            || path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(format!(
                "unlock payload: invalid repo-relative path {path:?}"
            ));
        }
        if path
            .split('/')
            .next()
            .is_some_and(|seg| seg.eq_ignore_ascii_case(".sigillum"))
        {
            return Err(format!(
                "unlock payload: cannot target internal control file {path}"
            ));
        }
        let before = parse_opt_stamp("before", need("before")?)?;
        let after = parse_opt_stamp("after", need("after")?)?;
        let raw_reason = need("reason")?;
        let reason = raw_reason
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(raw_reason)
            .trim()
            .to_string();
        if reason.is_empty() {
            return Err("unlock payload: reason must not be empty".to_string());
        }
        let repo_id = match fields.get("repo_id").map(|s| s.trim()) {
            Some(v) if !v.is_empty() && !v.chars().any(char::is_whitespace) => Some(v.to_string()),
            Some(v) => return Err(format!("unlock payload: invalid repo_id {v:?}")),
            None if is_v2 => return Err("spec-unlock-v2 requires `repo_id`".into()),
            None => None,
        };
        let manifest_before = match fields.get("manifest_before") {
            Some(raw) => {
                let st = Stamp::parse(raw.trim())
                    .map_err(|e| format!("unlock payload `manifest_before`: {e}"))?;
                if st.scheme != Scheme::C1 {
                    return Err("unlock payload `manifest_before` must use sha256-c1".into());
                }
                Some(st)
            }
            None => None,
        };
        let nonce = fields
            .get("nonce")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        match action {
            UnlockAction::Modify if before.is_none() || after.is_none() => {
                return Err(
                    "modify unlock requires both `before` and `after` sha256-c1 stamps".into(),
                );
            }
            UnlockAction::Add if before.is_some() || after.is_none() => {
                return Err("add unlock requires `before: NONE` and an `after` stamp".into());
            }
            UnlockAction::Delete if before.is_none() || after.is_some() => {
                return Err("delete unlock requires a `before` stamp and `after: NONE`".into());
            }
            _ => {}
        }
        Ok(UnlockPayload {
            action,
            path,
            before,
            after,
            reason,
            repo_id,
            manifest_before,
            nonce,
        })
    }

    /// Verify detached OpenSSH signature and `(action, path, before, after)` binding
    /// for in-memory checks (no on-disk repository root).
    pub fn verify(
        req: &UnlockRequest<'_>,
        violations: &[ContractViolation],
        base_raw: &BTreeMap<String, Vec<u8>>,
        head_raw: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        Self::verify_for_repo(None, req, violations, base_raw, head_raw)
    }

    /// Verify detached OpenSSH signature, repository identity binding,
    /// `.sigillum/applied-unlocks.jsonl` + OS-home externalized replay ledgers,
    /// and `(action, path, before, after)` binding against an optional live repository root.
    pub fn verify_for_repo(
        repo_root: Option<&Path>,
        req: &UnlockRequest<'_>,
        violations: &[ContractViolation],
        base_raw: &BTreeMap<String, Vec<u8>>,
        head_raw: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        Self::verify_for_repo_with_home(repo_root, req, violations, base_raw, head_raw, None)
    }

    /// Same as [`Self::verify_for_repo`] with an optional explicit home directory override
    /// for deterministic testing of the externalized OS-home anti-replay ledger.
    pub fn verify_for_repo_with_home(
        repo_root: Option<&Path>,
        req: &UnlockRequest<'_>,
        violations: &[ContractViolation],
        base_raw: &BTreeMap<String, Vec<u8>>,
        head_raw: &BTreeMap<String, Vec<u8>>,
        ext_home_override: Option<&Path>,
    ) -> Result<(), String> {
        let payload_bytes = PathGuard::read_bounded_regular_file(
            req.payload_path,
            MAX_UNLOCK_FILE_BYTES,
            "unlock_payload",
        )?;
        let sig_path = PathGuard::check_regular_no_traversal(
            req.sig_path,
            "unlock_sig",
            Some(MAX_UNLOCK_FILE_BYTES),
        )?;
        let signers = SigillumTrustRoot::resolve_allowed_signers(req.signers_override)?;
        let canon = canonicalise(&payload_bytes, Scheme::C1)
            .map_err(|e| format!("unlock payload canonicalisation failed: {e}"))?;

        verify_openssh_signature(&signers, &sig_path, &canon)?;
        let unlock = Self::parse_payload(&payload_bytes)?;

        if let Some(root) = repo_root {
            let token_digest = hash(&payload_bytes, Scheme::C1)
                .map_err(|e| format!("unlock payload: {e}"))?
                .to_string();
            let live_repo_id = verify_repo_binding(root, &unlock)?;
            check_applied_unlocks_ledger(root, &live_repo_id, &token_digest, ext_home_override)?;
        }

        let violated_files: BTreeSet<&str> = violations.iter().map(|v| v.file.as_str()).collect();
        if violated_files.len() != 1 || !violated_files.contains(unlock.path.as_str()) {
            return Err(format!(
                "unlock path '{}' does not uniquely cover violated file(s): {:?}",
                unlock.path, violated_files
            ));
        }

        let base_stamp = base_raw
            .get(&unlock.path)
            .map(|b| hash(b, Scheme::C1).map_err(|e| e.to_string()))
            .transpose()?;
        let head_stamp = head_raw
            .get(&unlock.path)
            .map(|b| hash(b, Scheme::C1).map_err(|e| e.to_string()))
            .transpose()?;

        match unlock.action {
            UnlockAction::Modify => {
                if base_stamp != unlock.before {
                    return Err("unlock rejected (replay/before stamp mismatch)".to_string());
                }
                if head_stamp != unlock.after {
                    return Err(
                        "unlock rejected (after stamp mismatch against working tree)".to_string(),
                    );
                }
            }
            UnlockAction::Delete => {
                if base_stamp != unlock.before {
                    return Err("unlock rejected (replay/before stamp mismatch)".to_string());
                }
                if head_stamp.is_some() {
                    return Err("unlock rejected (delete unlock but file still exists)".to_string());
                }
            }
            UnlockAction::Add => {
                if base_stamp.is_some() || head_stamp != unlock.after {
                    return Err("unlock rejected (add unlock stamp mismatch)".to_string());
                }
            }
        }
        Ok(())
    }
}

fn canonical_dir_digest(root: &Path) -> String {
    let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut norm = normalize_separators(&canon);
    if cfg!(windows) {
        norm.make_ascii_lowercase();
    }
    sha256_hex(norm.as_bytes())
}

fn detect_git_repo_id(root: &Path) -> Option<String> {
    if !has_git_marker(root) {
        return None;
    }
    let out = GitExec::run_output(root, &["rev-list", "--max-parents=0", "HEAD"]).ok();
    if let Some(o) = out.filter(|o| o.status.success()) {
        if let Ok(text) = std::str::from_utf8(&o.stdout) {
            let mut oids: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            if !oids.is_empty() {
                oids.sort();
                oids.dedup();
                return Some(format!("git-root:{}", oids.join(",")));
            }
        }
    }
    Some(format!("git-unborn:{}", canonical_dir_digest(root)))
}

fn verify_repo_binding(root: &Path, unlock: &UnlockPayload) -> Result<String, String> {
    let live_repo_id = SigillumUnlock::repo_identity(root);
    if let Some(ref u_id) = unlock.repo_id {
        if u_id != &live_repo_id {
            return Err(format!(
                "unlock rejected (cross-repo replay): token bound to {u_id}, repository is {live_repo_id}"
            ));
        }
    } else if detect_git_repo_id(root).is_some() {
        return Err(format!(
            "unlock rejected (cross-repo replay guard): git repository requires `repo_id: {live_repo_id}` in unlock payload"
        ));
    }
    if let Some(expected_mb) = unlock.manifest_before {
        let sig_dir = root.join(".sigillum");
        if fs::symlink_metadata(&sig_dir).is_ok_and(|m| PathGuard::is_symlink_or_reparse(&m)) {
            return Err(".sigillum is a symbolic link; refusing to follow it".into());
        }
        let manifest_path = root.join(SPEC_LOCK_MANIFEST_REL);
        let manifest_bytes = PathGuard::read_bounded_regular_file(
            &manifest_path,
            MAX_POLICY_FILE_BYTES,
            SPEC_LOCK_MANIFEST_REL,
        )?;
        let actual_mb =
            hash(&manifest_bytes, Scheme::C1).map_err(|e| format!("spec-lock manifest: {e}"))?;
        if actual_mb != expected_mb {
            return Err(format!(
                "unlock rejected (manifest_before mismatch): manifest has {actual_mb}, payload expects {expected_mb}"
            ));
        }
    }
    Ok(live_repo_id)
}

fn check_applied_unlocks_ledger(
    root: &Path,
    repo_id: &str,
    token_digest: &str,
    ext_home_override: Option<&Path>,
) -> Result<(), String> {
    let sig_dir = root.join(".sigillum");
    if fs::symlink_metadata(&sig_dir).is_ok_and(|m| PathGuard::is_symlink_or_reparse(&m)) {
        return Err(".sigillum is a symbolic link; refusing to follow it".into());
    }
    check_ledger_file(
        &root.join(APPLIED_UNLOCKS_REL),
        APPLIED_UNLOCKS_REL,
        token_digest,
    )?;
    let ext_ledger = match ext_home_override {
        Some(home) => SigillumTrustRoot::external_unlock_ledger_path_under_home(home, repo_id)?,
        None => SigillumTrustRoot::external_unlock_ledger_path(repo_id)?,
    };
    let ext_label = format!("external unlock ledger ({})", ext_ledger.display());
    check_ledger_file(&ext_ledger, &ext_label, token_digest)
}

fn check_ledger_file(ledger: &Path, label: &str, token_digest: &str) -> Result<(), String> {
    match fs::symlink_metadata(ledger) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot stat {label}: {e}")),
        Ok(m) if PathGuard::is_symlink_or_reparse(&m) => {
            return Err(format!("{label} is a symbolic link; refusing to follow it"));
        }
        Ok(m) if !m.is_file() => return Err(format!("{label} is not a regular file")),
        Ok(_) => {}
    }
    let raw = PathGuard::read_bounded_regular_file(ledger, MAX_POLICY_FILE_BYTES, label)?;
    let text = String::from_utf8(raw).map_err(|_| format!("{label} is not valid UTF-8"))?;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let parsed = JsonValue::parse(line).map_err(|e| format!("corrupt {label} entry: {e}"))?;
        if parsed.get("digest").and_then(JsonValue::as_str) == Some(token_digest) {
            return Err(format!(
                "unlock rejected (replay): token {token_digest} was already applied"
            ));
        }
    }
    Ok(())
}

fn verify_openssh_signature(
    signers: &Path,
    sig_path: &Path,
    canon_payload: &[u8],
) -> Result<(), String> {
    let bin = SigillumTrustRoot::find_ssh_keygen()?;
    let signers_s = strip_verbatim_prefix(signers)
        .to_string_lossy()
        .into_owned();
    let sig_s = strip_verbatim_prefix(sig_path)
        .to_string_lossy()
        .into_owned();
    let timeout = Duration::from_secs(10);
    let env_owned = SigillumTrustRoot::trusted_ssh_env();
    let env_refs: Vec<(&str, &str)> = env_owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let find = run_with_deadline(
        &bin,
        &["-Y", "find-principals", "-f", &signers_s, "-s", &sig_s],
        None,
        timeout,
        64 * 1024,
        &env_refs,
    )
    .map_err(|e| format!("ssh-keygen find-principals failed: {e}"))?;
    if find.timed_out || find.exit_code != 0 {
        let detail = String::from_utf8_lossy(&find.stderr).trim().to_string();
        return Err(format!(
            "unlock signature signer not trusted by allowed_signers ({detail})"
        ));
    }
    let principals: Vec<String> = String::from_utf8_lossy(&find.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if principals.is_empty() {
        return Err("unlock signature matched zero principals in allowed_signers".to_string());
    }

    for principal in &principals {
        let ver = run_with_deadline(
            &bin,
            &[
                "-Y",
                "verify",
                "-f",
                &signers_s,
                "-I",
                principal,
                "-n",
                UNLOCK_NAMESPACE,
                "-s",
                &sig_s,
            ],
            Some(canon_payload),
            timeout,
            64 * 1024,
            &env_refs,
        )
        .map_err(|e| format!("ssh-keygen verify failed: {e}"))?;
        if !ver.timed_out && ver.exit_code == 0 {
            return Ok(());
        }
    }
    Err("OpenSSH signature verification failed for sigillum-spec-lock".to_string())
}

fn parse_opt_stamp(field: &str, raw: &str) -> Result<Option<Stamp>, String> {
    if raw == "NONE" {
        return Ok(None);
    }
    let st = Stamp::parse(raw).map_err(|e| format!("unlock payload `{field}`: {e}"))?;
    if st.scheme != Scheme::C1 {
        return Err(format!("unlock payload `{field}` must use sha256-c1"));
    }
    Ok(Some(st))
}
