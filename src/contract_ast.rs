//! Workspace-wide contract, callee, item-definition, and assumed-site index.
//!
//! First principles:
//! 1. Indexes Rust source files across the exact Law G4 working-tree union
//!    (`velum::git_union`) under an optional `wait_ms` wall-clock deadline.
//! 2. Resolves direct callees and referenced `struct`/`enum`/`const`/`static`/
//!    `type`/`trait`/`macro_rules!` definitions for opaque `ProofKey(F)` hashing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

use crate::build_config::BuildConfigDigester;
use crate::contract_parse::ContractParser;
use crate::contract_resolve::ContractResolver;
use crate::git_exec::GitExec;
use crate::macro_expand::MacroExpander;
use crate::path_guard::PathGuard;
use crate::rust_lexer::TokenTree;
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;

/// A machine-parseable specification clause attached to a function or loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractClause {
    pub clause_type: String,
    pub raw_text: String,
    pub canonical_tokens: Vec<String>,
    pub line: usize,
    pub in_header: bool,
}

/// An unproved assumption site exported in `assumed_sites[]` for `Limes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssumedSite {
    pub function: String,
    pub kind: String,
    pub file: String,
    pub line: usize,
    pub line_sha256: String,
}

impl AssumedSite {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("function", JsonValue::Str(self.function.clone())),
            ("kind", JsonValue::Str(self.kind.clone())),
            ("file", JsonValue::Str(self.file.clone())),
            ("line", JsonValue::Int(self.line as i64)),
            ("line_sha256", JsonValue::Str(self.line_sha256.clone())),
        ])
    }
}

/// Indexed non-function definition (`struct`, `enum`, `const`, `static`, `type`, `trait`, `macro`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemDef {
    pub kind: String,
    pub qual_name: String,
    pub short_name: String,
    pub file: String,
    pub line: usize,
    pub canonical_tokens: Vec<String>,
    pub referenced_idents: BTreeSet<String>,
    pub invoked_macros: BTreeSet<String>,
    pub member_names: BTreeSet<String>,
}

/// An unresolvable `include!()` or non-`.rs`/external `#[path = "..."]` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueInclude {
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub target: String,
    pub function: String,
}

/// Captured local `macro_rules!` definition for body-level inspection.
#[derive(Debug, Clone)]
pub(crate) struct MacroDef {
    pub qual_name: String,
    pub short_name: String,
    pub file: String,
    pub mod_prefix: String,
    pub scope_aliases: BTreeMap<String, String>,
    pub rhs_groups: Vec<Vec<TokenTree>>,
}

/// Extracted Rust function record with contracts, body, callees, and scope flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionItem {
    pub qual_name: String,
    pub short_name: String,
    pub module_path: String,
    pub impl_prefix: Option<String>,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub is_proof_harness: bool,
    pub is_proof_lemma_file: bool,
    pub in_verus: bool,
    pub cfg_attrs: Vec<String>,
    pub signature_tokens: Vec<String>,
    pub body_tokens: Vec<String>,
    pub contracts: Vec<ContractClause>,
    pub direct_callees: BTreeSet<String>,
    pub method_callees: BTreeSet<String>,
    pub referenced_idents: BTreeSet<String>,
    pub invoked_macros: BTreeSet<String>,
    pub unresolvable_macros: BTreeSet<String>,
    pub use_aliases: BTreeMap<String, String>,
    pub has_wildcard_import_in_scope: bool,
    pub assumed_sites: Vec<AssumedSite>,
}

/// Outcome of loading a repository contract index under an optional `wait_ms` deadline.
#[derive(Debug, Clone)]
pub enum IndexLoadOutcome {
    Ready(ModuleContractIndex),
    Indexing {
        job_id: String,
        parsed_files: usize,
        total_files: usize,
    },
}

/// Workspace-wide contract, callee, and item-definition index.
#[derive(Debug, Clone, Default)]
pub struct ModuleContractIndex {
    pub files_indexed: usize,
    pub workspace_digest: String,
    pub build_config_digest: String,
    pub functions: BTreeMap<String, FunctionItem>,
    pub item_defs: Vec<ItemDef>,
    pub type_trait_links: BTreeMap<String, BTreeSet<String>>,
    pub file_wildcards: BTreeMap<String, Vec<String>>,
    pub mod_decls: BTreeMap<(String, String), (Vec<String>, usize)>,
    pub opaque_includes: Vec<OpaqueInclude>,
    pub module_assumed_sites: Vec<AssumedSite>,
    pub(crate) macro_defs: Vec<MacroDef>,
    pub(crate) item_macros: Vec<(String, String, usize)>,
}

impl ModuleContractIndex {
    /// Index an in-memory map of `repo_rel_path -> source`.
    pub fn from_sources(sources: &BTreeMap<String, String>) -> Self {
        let mut idx = Self {
            files_indexed: sources.iter().filter(|(p, _)| p.ends_with(".rs")).count(),
            ..Self::default()
        };
        let mut digest_buf = String::new();
        let mut build_cfgs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (path, src) in sources {
            digest_buf.push_str(path);
            digest_buf.push('\0');
            digest_buf.push_str(&sha256_hex(src.as_bytes()));
            digest_buf.push('\n');
            if MacroExpander::is_build_config_path(path) {
                build_cfgs.insert(path.clone(), src.as_bytes().to_vec());
            }
            if path.ends_with(".rs") {
                ContractParser::parse_file(path, src, &mut idx);
            }
        }
        BuildConfigDigester::collect_in_memory_extras(sources, &mut build_cfgs);
        MacroExpander::apply_macro_bodies(&mut idx, sources);
        idx.workspace_digest = sha256_hex(digest_buf.as_bytes());
        idx.build_config_digest = MacroExpander::hash_build_configs(&build_cfgs);
        idx
    }

    /// Index all `.rs` files in a git working tree using the Law G4 denominator.
    ///
    /// Returns [`IndexLoadOutcome::Indexing`] without error if `deadline` expires
    /// before scanning completes (Convention #4 bounded `wait_ms`).
    pub fn index_repo(
        repo_root: &Path,
        allow_home_root: bool,
        deadline: Option<Instant>,
    ) -> Result<IndexLoadOutcome, String> {
        let union =
            GitExec::collect_git_union(repo_root, allow_home_root).map_err(|e| e.to_string())?;
        if union.accounting.subprocess_exit_code != 0 {
            return Err(format!(
                "fail-closed Law G4 violation: git ls-files exited {}",
                union.accounting.subprocess_exit_code
            ));
        }
        let escapes: Vec<&str> = union
            .symlink_escapes
            .iter()
            .filter(|p| !p.starts_with(".certum/"))
            .map(String::as_str)
            .collect();
        if !escapes.is_empty() {
            return Err(format!(
                "fail-closed Law G4 violation: symlink escape(s) detected: {}",
                escapes.join(", ")
            ));
        }
        let skipped: Vec<&str> = union
            .skipped_entries
            .iter()
            .filter(|p| !p.starts_with(".certum/"))
            .map(String::as_str)
            .collect();
        if !skipped.is_empty() {
            return Err(format!(
                "fail-closed Law G4 violation: {} skipped working-tree file(s) ({})",
                skipped.len(),
                skipped.join(", ")
            ));
        }
        let in_repo_syms = PathGuard::detect_in_repo_symlinks(
            &union.repo_root,
            &union.files,
            &union.skipped_entries,
        )?;
        if !in_repo_syms.is_empty() {
            return Err(format!(
                "fail-closed Law G4 violation: {} skipped symlink file(s) ({})",
                in_repo_syms.len(),
                in_repo_syms.join(", ")
            ));
        }
        let mut rs_files = Vec::new();
        let mut cfg_files = Vec::new();
        for f in union.files {
            if f.starts_with(".certum/") {
                continue;
            }
            if MacroExpander::is_build_config_path(&f) {
                cfg_files.push(f.clone());
            }
            if f.ends_with(".rs") {
                rs_files.push(f);
            }
        }
        let total = rs_files.len();
        let mut sources = BTreeMap::new();
        for (i, rel) in rs_files.iter().enumerate() {
            if let Some(limit) = deadline {
                if Instant::now() >= limit {
                    let job_hash = sha256_hex(repo_root.to_string_lossy().as_bytes());
                    return Ok(IndexLoadOutcome::Indexing {
                        job_id: format!("idx-{}", &job_hash[..12]),
                        parsed_files: i,
                        total_files: total,
                    });
                }
            }
            let full = union.repo_root.join(rel);
            let content =
                fs::read_to_string(&full).map_err(|e| format!("failed to read {rel}: {e}"))?;
            sources.insert(rel.clone(), content);
        }
        let mut build_cfgs = BTreeMap::new();
        for rel in cfg_files {
            let bytes = fs::read(union.repo_root.join(&rel))
                .map_err(|e| format!("failed to read {rel}: {e}"))?;
            build_cfgs.insert(rel, bytes);
        }
        BuildConfigDigester::collect_disk_extras(&union.repo_root, &mut build_cfgs)?;
        let mut idx = Self::from_sources(&sources);
        idx.build_config_digest = MacroExpander::hash_build_configs(&build_cfgs);
        Ok(IndexLoadOutcome::Ready(idx))
    }

    /// Look up a function by qualified path, suffix path, or short name.
    pub fn find_function(&self, query: &str) -> Option<&FunctionItem> {
        let clean = query.trim().trim_start_matches("crate::");
        if let Some(f) = self.functions.get(clean) {
            return Some(f);
        }
        let suffix = format!("::{clean}");
        if let Some((_, f)) = self.functions.iter().find(|(k, _)| k.ends_with(&suffix)) {
            return Some(f);
        }
        self.functions.values().find(|f| f.short_name == clean)
    }

    /// Resolve a callee identifier or path from `caller` to an indexed function.
    pub fn resolve_callee(&self, caller: &FunctionItem, callee: &str) -> Option<&FunctionItem> {
        self.resolve_callees(caller, callee).into_iter().next()
    }

    /// Resolve a free/path callee expression from `caller` (handling `use ... as`
    /// aliases, `super::`, `self::`, `crate::`, and `Self::`) to all matching functions.
    pub fn resolve_callees(&self, caller: &FunctionItem, callee: &str) -> Vec<&FunctionItem> {
        let expanded = ContractResolver::expand_callee_path(caller, callee);
        let clean = expanded.as_str();
        let exact: Vec<&FunctionItem> = self
            .functions
            .values()
            .filter(|f| f.qual_name == clean)
            .collect();
        if !exact.is_empty() {
            return exact;
        }
        if !caller.module_path.is_empty() {
            let mod_sib = format!("{}::{clean}", caller.module_path);
            let sibs: Vec<&FunctionItem> = self
                .functions
                .values()
                .filter(|f| f.qual_name == mod_sib)
                .collect();
            if !sibs.is_empty() {
                return sibs;
            }
        }
        if let Some(ref ip) = caller.impl_prefix {
            let impl_sib = format!("{ip}::{clean}");
            let sibs: Vec<&FunctionItem> = self
                .functions
                .values()
                .filter(|f| f.qual_name == impl_sib)
                .collect();
            if !sibs.is_empty() {
                return sibs;
            }
        }
        let suffix = format!("::{clean}");
        let matches: Vec<&FunctionItem> = self
            .functions
            .values()
            .filter(|f| f.qual_name.ends_with(&suffix) || f.short_name == clean)
            .collect();
        if matches.len() <= 1 {
            return matches;
        }
        let same_file: Vec<&FunctionItem> = matches
            .iter()
            .copied()
            .filter(|f| f.file == caller.file)
            .collect();
        if !same_file.is_empty() {
            same_file
        } else {
            matches
        }
    }

    /// Resolve a `.method(...)` call name to matching workspace impl/trait methods.
    pub fn resolve_method_callees(
        &self,
        caller: &FunctionItem,
        method: &str,
    ) -> Vec<&FunctionItem> {
        let matches: Vec<&FunctionItem> = self
            .functions
            .values()
            .filter(|f| f.short_name == method && f.impl_prefix.is_some())
            .collect();
        if matches.len() <= 1 {
            return matches;
        }
        let same_file: Vec<&FunctionItem> = matches
            .iter()
            .copied()
            .filter(|f| f.file == caller.file)
            .collect();
        if !same_file.is_empty() {
            same_file
        } else {
            matches
        }
    }

    /// Returns `true` when an unresolved free/path callee is a known std/core/alloc,
    /// primitive associated fn, or indexed struct/enum constructor (not a missed callee).
    pub fn is_known_non_fn_callee(&self, caller: &FunctionItem, callee: &str) -> bool {
        let expanded = ContractResolver::expand_callee_path(caller, callee);
        let root = expanded.split("::").next().unwrap_or(&expanded);
        if matches!(
            root,
            "std"
                | "core"
                | "alloc"
                | "kani"
                | "verus"
                | "Option"
                | "Result"
                | "Vec"
                | "String"
                | "Box"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "f32"
                | "f64"
                | "bool"
                | "char"
                | "str"
        ) {
            return true;
        }
        let prefix = expanded
            .rsplit_once("::")
            .map(|(p, _)| p)
            .unwrap_or(&expanded);
        let prefix_short = prefix.rsplit("::").next().unwrap_or(prefix);
        self.item_defs.iter().any(|item| {
            matches!(item.kind.as_str(), "struct" | "enum")
                && (item.short_name == expanded
                    || item.qual_name == expanded
                    || item.short_name == prefix_short
                    || item.qual_name == prefix)
        })
    }

    /// Collect all indexed `struct`/`enum`/`const`/`static`/`type`/`trait`/`macro`
    /// definitions transitively referenced by `func` (including via type aliases,
    /// nested structs, const chains, local `macro_rules!`, and trait impls/methods).
    pub fn referenced_items(&self, func: &FunctionItem) -> Vec<&ItemDef> {
        let mut pending_idents = func.referenced_idents.clone();
        let mut pending_macros = func.invoked_macros.clone();
        for m in &func.method_callees {
            pending_idents.insert(m.clone());
        }
        let seeds: Vec<String> = pending_idents
            .iter()
            .chain(pending_macros.iter())
            .cloned()
            .collect();
        for s in seeds {
            if let Some(target) = func.use_aliases.get(&s) {
                pending_idents.insert(target.clone());
                if let Some(leaf) = target.rsplit("::").next() {
                    pending_idents.insert(leaf.to_string());
                    pending_macros.insert(leaf.to_string());
                }
                pending_macros.insert(target.clone());
            }
        }

        let mut seen = BTreeSet::new();
        loop {
            let trait_adds: Vec<String> = pending_idents
                .iter()
                .filter_map(|id| self.type_trait_links.get(id))
                .flatten()
                .cloned()
                .collect();
            let mut added = false;
            for tr in trait_adds {
                if pending_idents.insert(tr.clone()) {
                    added = true;
                }
                if let Some(leaf) = tr.rsplit("::").next() {
                    if pending_idents.insert(leaf.to_string()) {
                        added = true;
                    }
                }
            }
            for (idx, item) in self.item_defs.iter().enumerate() {
                if seen.contains(&idx) {
                    continue;
                }
                let matched = if item.kind == "macro" {
                    pending_macros.contains(&item.short_name)
                        || pending_macros.contains(&item.qual_name)
                        || pending_idents.contains(&item.short_name)
                        || pending_idents.contains(&item.qual_name)
                } else if item.kind == "trait" {
                    pending_idents.contains(&item.short_name)
                        || pending_idents.contains(&item.qual_name)
                        || item.member_names.iter().any(|m| {
                            func.method_callees.contains(m) || func.direct_callees.contains(m)
                        })
                } else {
                    pending_idents.contains(&item.short_name)
                        || pending_idents.contains(&item.qual_name)
                };
                if matched {
                    seen.insert(idx);
                    added = true;
                    for id in &item.referenced_idents {
                        pending_idents.insert(id.clone());
                    }
                    for mac in &item.invoked_macros {
                        pending_macros.insert(mac.clone());
                    }
                }
            }
            if !added {
                break;
            }
        }

        let mut out: Vec<&ItemDef> = seen.into_iter().map(|idx| &self.item_defs[idx]).collect();
        out.sort_by(|a, b| (&a.kind, &a.qual_name, &a.file).cmp(&(&b.kind, &b.qual_name, &b.file)));
        out
    }

    /// Collect every `assumed_sites` record across the whole indexed workspace.
    pub fn all_assumed_sites(&self) -> Vec<AssumedSite> {
        let mut out: Vec<AssumedSite> = self
            .functions
            .values()
            .flat_map(|f| f.assumed_sites.iter().cloned())
            .chain(self.module_assumed_sites.iter().cloned())
            .collect();
        out.sort_by(|a, b| {
            (&a.file, a.line, &a.function, &a.kind).cmp(&(&b.file, b.line, &b.function, &b.kind))
        });
        out.dedup();
        out
    }
}
