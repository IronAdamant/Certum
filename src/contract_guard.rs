//! Semantic contract anti-weakening diff guard.
//!
//! First principles:
//! 1. Compares normalized `requires`/`ensures`/`invariant` clauses between a
//!    `base` git revision and the working tree.
//! 2. Rejects any deleted clause, modified clause, or newly added `requires`
//!    precondition (`contract_weakening_blocked`) unless authorized by a
//!    replay-proof out-of-band `Sigillum` `spec-unlock-v1` signature.
//! 3. Allows implementation-only edits (`src/`) and additive proof lemmas
//!    (`proofs/`) automatically when existing contracts remain intact.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::contract_ast::{ContractClause, FunctionItem, ModuleContractIndex};
use crate::path_guard::PathGuard;
pub use crate::sigillum_unlock::{
    SigillumUnlock, UnlockAction, UnlockPayload, UnlockRequest, UNLOCK_MAGIC, UNLOCK_MAGIC_V2,
    UNLOCK_NAMESPACE,
};
use crate::velum::json::JsonValue;

/// Single detected contract weakening or deletion violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractViolation {
    pub function: String,
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub clause_type: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

impl ContractViolation {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("function", JsonValue::Str(self.function.clone())),
            ("file", JsonValue::Str(self.file.clone())),
            ("line", JsonValue::Int(self.line as i64)),
            ("kind", JsonValue::Str(self.kind.clone())),
            ("clause_type", JsonValue::Str(self.clause_type.clone())),
            (
                "before",
                self.before
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
            ),
            (
                "after",
                self.after
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
            ),
        ])
    }
}

/// Structured result of `certum check-contracts` / pre-verify contract guard.
#[derive(Debug, Clone)]
pub struct ContractGuardReport {
    pub base: String,
    pub git_tree: String,
    pub status: String,
    pub sigillum_unlock_verified: bool,
    pub unlock_error: Option<String>,
    pub violations: Vec<ContractViolation>,
}

impl ContractGuardReport {
    pub fn is_blocked(&self) -> bool {
        self.status == "contract_weakening_blocked"
    }

    /// Canonical label used inside Schema v1 proof receipts (`spec-project.md` 7.2).
    pub fn receipt_guard_label(&self) -> &'static str {
        match self.status.as_str() {
            "clean" => "clean",
            "unlocked_by_sigillum" => "unlocked_by_sigillum",
            _ => "weakening_blocked",
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("schema_version", JsonValue::Int(1)),
            ("base", JsonValue::Str(self.base.clone())),
            ("git_tree", JsonValue::Str(self.git_tree.clone())),
            ("status", JsonValue::Str(self.status.clone())),
            (
                "sigillum_unlock_verified",
                JsonValue::Bool(self.sigillum_unlock_verified),
            ),
            (
                "violations",
                JsonValue::Array(
                    self.violations
                        .iter()
                        .map(ContractViolation::to_json)
                        .collect(),
                ),
            ),
        ];
        if let Some(err) = &self.unlock_error {
            fields.push(("unlock_error", JsonValue::Str(err.clone())));
        }
        JsonValue::object(fields)
    }
}

/// Stateless semantic contract-weakening diff guard.
pub struct ContractGuard;

impl ContractGuard {
    /// Diff base revision contracts against current working-tree contracts.
    pub fn check_repo(
        repo_root: &Path,
        base: &str,
        git_tree: &str,
        head_index: &ModuleContractIndex,
        unlock: Option<&UnlockRequest<'_>>,
    ) -> Result<ContractGuardReport, String> {
        validate_git_rev(base)?;
        let changed_rs = list_changed_rs_files(repo_root, base)?;
        let mut base_sources = BTreeMap::new();
        let mut base_raw = BTreeMap::new();
        let mut head_raw = BTreeMap::new();

        for rel in &changed_rs {
            if let Some(bytes) = git_show_optional(repo_root, base, rel)? {
                let text = String::from_utf8(bytes.clone())
                    .map_err(|_| format!("base file {base}:{rel} is not valid UTF-8"))?;
                base_sources.insert(rel.clone(), text);
                base_raw.insert(rel.clone(), bytes);
            }
            let full = repo_root.join(rel);
            if full.is_file() {
                head_raw.insert(
                    rel.clone(),
                    fs::read(&full).map_err(|e| format!("failed to read {rel}: {e}"))?,
                );
            }
        }

        let base_index = ModuleContractIndex::from_sources(&base_sources);
        let violations = Self::diff_indices(&base_index, head_index);
        Self::finalize_report(
            Some(repo_root),
            base,
            git_tree,
            violations,
            &base_raw,
            &head_raw,
            unlock,
        )
    }

    /// Pure in-memory contract diff + optional unlock check for deterministic tests.
    pub fn check_in_memory(
        base_sources: &BTreeMap<String, String>,
        head_sources: &BTreeMap<String, String>,
        base_label: &str,
        git_tree: &str,
        unlock: Option<&UnlockRequest<'_>>,
    ) -> Result<ContractGuardReport, String> {
        let base_idx = ModuleContractIndex::from_sources(base_sources);
        let head_idx = ModuleContractIndex::from_sources(head_sources);
        let violations = Self::diff_indices(&base_idx, &head_idx);
        let base_raw: BTreeMap<String, Vec<u8>> = base_sources
            .iter()
            .map(|(k, v)| (k.clone(), v.as_bytes().to_vec()))
            .collect();
        let head_raw: BTreeMap<String, Vec<u8>> = head_sources
            .iter()
            .map(|(k, v)| (k.clone(), v.as_bytes().to_vec()))
            .collect();
        Self::finalize_report(
            None, base_label, git_tree, violations, &base_raw, &head_raw, unlock,
        )
    }

    /// Compare normalized contract clauses across all functions in `base_idx` vs `head_idx`.
    pub fn diff_indices(
        base_idx: &ModuleContractIndex,
        head_idx: &ModuleContractIndex,
    ) -> Vec<ContractViolation> {
        let mut head_by_key: BTreeMap<(&str, &str), Vec<&FunctionItem>> = BTreeMap::new();
        for f in head_idx.functions.values() {
            head_by_key
                .entry((f.file.as_str(), f.qual_name.as_str()))
                .or_default()
                .push(f);
        }
        let mut violations = Vec::new();
        for base_fn in base_idx.functions.values() {
            let key = (base_fn.file.as_str(), base_fn.qual_name.as_str());
            let Some(head_list) = head_by_key.get(&key) else {
                for clause in &base_fn.contracts {
                    violations.push(mk_viol(
                        &base_fn.qual_name,
                        &base_fn.file,
                        clause.line,
                        "deleted_clause",
                        &clause.clause_type,
                        Some(clause.raw_text.clone()),
                        None,
                    ));
                }
                continue;
            };
            let matched_cfg: Vec<&FunctionItem> = if !base_fn.cfg_attrs.is_empty() {
                head_list
                    .iter()
                    .copied()
                    .filter(|h| h.cfg_attrs == base_fn.cfg_attrs)
                    .collect()
            } else {
                Vec::new()
            };
            let targets: &[&FunctionItem] = if !matched_cfg.is_empty() {
                &matched_cfg
            } else {
                head_list
            };
            for head_fn in targets {
                diff_function_clauses(base_fn, head_fn, &mut violations);
            }
        }
        diff_mod_decl_cfgs(base_idx, head_idx, &mut violations);
        let base_assumed: std::collections::BTreeSet<(String, String, String, String)> = base_idx
            .all_assumed_sites()
            .into_iter()
            .map(|s| (s.file, s.function, s.kind, s.line_sha256))
            .collect();
        for site in head_idx.all_assumed_sites() {
            if matches!(
                site.kind.as_str(),
                "include_macro" | "path_attr" | "aliased_assume"
            ) {
                continue; // Already reported via `opaque_includes` below.
            }
            let key = (
                site.file.clone(),
                site.function.clone(),
                site.kind.clone(),
                site.line_sha256.clone(),
            );
            if !base_assumed.contains(&key) {
                violations.push(mk_viol(
                    &site.function,
                    &site.file,
                    site.line,
                    "added_assumption",
                    &site.kind,
                    None,
                    Some(site.kind.clone()),
                ));
            }
        }
        for inc in &head_idx.opaque_includes {
            violations.push(mk_viol(
                &inc.function,
                &inc.file,
                inc.line,
                "opaque_include_blocked",
                &inc.kind,
                None,
                Some(format!("{}({})", inc.kind, inc.target)),
            ));
        }
        violations.sort_by(|a, b| {
            (&a.file, a.line, &a.function, &a.kind, &a.clause_type).cmp(&(
                &b.file,
                b.line,
                &b.function,
                &b.kind,
                &b.clause_type,
            ))
        });
        violations.dedup();
        violations
    }

    /// Convenience alias forwarding to [`SigillumUnlock::parse_payload`].
    pub fn parse_unlock_payload(bytes: &[u8]) -> Result<UnlockPayload, String> {
        SigillumUnlock::parse_payload(bytes)
    }

    fn finalize_report(
        repo_root: Option<&Path>,
        base: &str,
        git_tree: &str,
        violations: Vec<ContractViolation>,
        base_raw: &BTreeMap<String, Vec<u8>>,
        head_raw: &BTreeMap<String, Vec<u8>>,
        unlock: Option<&UnlockRequest<'_>>,
    ) -> Result<ContractGuardReport, String> {
        let (status, verified, unlock_error) = if violations.is_empty() {
            ("clean", false, None)
        } else if let Some(req) = unlock {
            match SigillumUnlock::verify_for_repo(repo_root, req, &violations, base_raw, head_raw) {
                Ok(()) => ("unlocked_by_sigillum", true, None),
                Err(err) => ("contract_weakening_blocked", false, Some(err)),
            }
        } else {
            ("contract_weakening_blocked", false, None)
        };
        Ok(ContractGuardReport {
            base: base.to_string(),
            git_tree: git_tree.to_string(),
            status: status.to_string(),
            sigillum_unlock_verified: verified,
            unlock_error,
            violations,
        })
    }
}

fn diff_function_clauses(
    base_fn: &FunctionItem,
    head_fn: &FunctionItem,
    out: &mut Vec<ContractViolation>,
) {
    let mut head_unused = vec![true; head_fn.contracts.len()];
    let mut unmatched_base: Vec<&ContractClause> = Vec::new();
    for bc in &base_fn.contracts {
        let matched = head_fn
            .contracts
            .iter()
            .enumerate()
            .find(|(idx, hc)| {
                head_unused[*idx]
                    && (!bc.in_header || hc.in_header)
                    && hc.clause_type == bc.clause_type
                    && hc.canonical_tokens == bc.canonical_tokens
            })
            .map(|(idx, _)| idx);
        if let Some(idx) = matched {
            head_unused[idx] = false;
        } else {
            unmatched_base.push(bc);
        }
    }
    for bc in unmatched_base {
        let repl = head_fn.contracts.iter().enumerate().find(|(idx, hc)| {
            head_unused[*idx] && (!bc.in_header || hc.in_header) && hc.clause_type == bc.clause_type
        });
        if let Some((idx, hc)) = repl {
            head_unused[idx] = false;
            out.push(mk_viol(
                &base_fn.qual_name,
                &base_fn.file,
                hc.line,
                "modified_clause",
                &bc.clause_type,
                Some(bc.raw_text.clone()),
                Some(hc.raw_text.clone()),
            ));
        } else {
            out.push(mk_viol(
                &base_fn.qual_name,
                &base_fn.file,
                bc.line,
                "deleted_clause",
                &bc.clause_type,
                Some(bc.raw_text.clone()),
                None,
            ));
        }
    }
    for (idx, hc) in head_fn.contracts.iter().enumerate() {
        if head_unused[idx] && hc.clause_type == "requires" {
            out.push(mk_viol(
                &head_fn.qual_name,
                &head_fn.file,
                hc.line,
                "added_precondition",
                "requires",
                None,
                Some(hc.raw_text.clone()),
            ));
        }
    }
    if !base_fn.contracts.is_empty() || base_fn.is_proof_harness {
        let added_cfgs: Vec<&String> = head_fn
            .cfg_attrs
            .iter()
            .filter(|c| !base_fn.cfg_attrs.contains(*c))
            .collect();
        if !added_cfgs.is_empty() {
            let fmt = |cs: &[String]| {
                cs.iter()
                    .map(|c| format!("#[cfg({c})]"))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let before = (!base_fn.cfg_attrs.is_empty()).then(|| fmt(&base_fn.cfg_attrs));
            let after = added_cfgs
                .iter()
                .map(|c| format!("#[cfg({c})]"))
                .collect::<Vec<_>>()
                .join(" ");
            let kind = if before.is_some() {
                "modified_cfg_gate"
            } else {
                "added_cfg_gate"
            };
            out.push(mk_viol(
                &head_fn.qual_name,
                &head_fn.file,
                head_fn.line,
                kind,
                "cfg",
                before,
                Some(after),
            ));
        }
    }
    for mac in &head_fn.unresolvable_macros {
        if !base_fn.unresolvable_macros.contains(mac) {
            out.push(mk_viol(
                &head_fn.qual_name,
                &head_fn.file,
                head_fn.line,
                "unresolvable_macro_added",
                "macro",
                None,
                Some(format!("{mac}!")),
            ));
        }
    }
}

fn diff_mod_decl_cfgs(
    base_idx: &ModuleContractIndex,
    head_idx: &ModuleContractIndex,
    out: &mut Vec<ContractViolation>,
) {
    for ((file, mod_path), (base_cfgs, base_line)) in &base_idx.mod_decls {
        let has_contracted_child = head_idx.functions.values().any(|f| {
            (!f.contracts.is_empty() || f.is_proof_harness)
                && (f.module_path == *mod_path
                    || f.module_path.starts_with(&format!("{mod_path}::")))
        });
        if !has_contracted_child {
            continue;
        }
        match head_idx.mod_decls.get(&(file.clone(), mod_path.clone())) {
            None => out.push(mk_viol(
                mod_path,
                file,
                *base_line,
                "deleted_mod_decl",
                "cfg",
                Some(format!("mod {mod_path};")),
                None,
            )),
            Some((head_cfgs, head_line)) => {
                let added: Vec<String> = head_cfgs
                    .iter()
                    .filter(|c| !base_cfgs.contains(*c))
                    .map(|c| format!("#[cfg({c})]"))
                    .collect();
                if !added.is_empty() {
                    out.push(mk_viol(
                        mod_path,
                        file,
                        *head_line,
                        "added_cfg_gate",
                        "cfg",
                        None,
                        Some(added.join(" ")),
                    ));
                }
            }
        }
    }
}

fn mk_viol(
    function: &str,
    file: &str,
    line: usize,
    kind: &str,
    clause_type: &str,
    before: Option<String>,
    after: Option<String>,
) -> ContractViolation {
    ContractViolation {
        function: function.to_string(),
        file: file.to_string(),
        line,
        kind: kind.to_string(),
        clause_type: clause_type.to_string(),
        before,
        after,
    }
}

fn validate_git_rev(rev: &str) -> Result<(), String> {
    if rev.is_empty()
        || rev.starts_with('-')
        || rev
            .chars()
            .any(|c| c.is_ascii_control() || c.is_whitespace())
    {
        return Err(format!("invalid git base revision {rev:?}"));
    }
    Ok(())
}

fn list_changed_rs_files(repo_root: &Path, base: &str) -> Result<Vec<String>, String> {
    let out = PathGuard::run_git_output(
        repo_root,
        &[
            "--no-optional-locks",
            "diff",
            "--no-renames",
            "--name-only",
            "-z",
            base,
        ],
    )?;
    if !out.status.success() {
        return Err(format!(
            "git diff --name-only {base} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter(|e| !e.is_empty())
        .map(|e| String::from_utf8_lossy(e).replace('\\', "/"))
        .filter(|s| s.ends_with(".rs"))
        .collect())
}

fn git_show_optional(repo_root: &Path, base: &str, rel: &str) -> Result<Option<Vec<u8>>, String> {
    let spec = format!("{base}:{rel}");
    let out = PathGuard::run_git_output(repo_root, &["--no-optional-locks", "show", &spec])?;
    if out.status.success() {
        return Ok(Some(out.stdout));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("does not exist") || stderr.contains("exists on disk, but not in") {
        Ok(None)
    } else {
        Err(format!("git show {spec} failed: {}", stderr.trim()))
    }
}
