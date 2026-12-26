//! Workspace `macro_rules!` body expander, opaque `include!()` / `#[path]`
//! classifier, and build-configuration digest builder (`Cargo.toml`,
//! `Cargo.lock`, `build.rs`, `.cargo/config.toml`).
//!
//! First principles:
//! 1. Invoking a local `macro_rules!` must never smuggle `kani::assume`,
//!    `kani::requires`, `#[verifier::external_body]`, or `include!()` past
//!    `ContractGuard` or `assumed_sites`.
//! 2. Unresolvable external macros and `include!()` / non-`.rs` `#[path]`
//!    directives fail closed in both `ContractGuard` and `ProofKey(F)`.
//! 3. Workspace feature/cfg build configuration (`Cargo.toml`, `Cargo.lock`,
//!    `build.rs`, `.cargo/config.toml`) is hashed into every `ProofKey(F)` so
//!    feature flips or `build.rs` `cargo:rustc-cfg` edits never poison caches.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::build_config::BuildConfigDigester;
use crate::contract_ast::{AssumedSite, ItemDef, MacroDef, ModuleContractIndex, OpaqueInclude};
use crate::contract_attr::AttrNode;
use crate::contract_body::{ContractBodyScanner, FnScanContext};
use crate::contract_resolve::{collect_trait_fn_names, is_safe_macro, ContractResolver};
use crate::rust_lexer::{normalize_raw_path, strip_raw_ident, Delim, RustLexer, TokenTree};
use crate::velum::crypto::sha256_hex;
use crate::velum::stamp::{hash, Scheme};

/// Maximum recursive local `macro_rules!` expansion depth before failing closed.
pub(crate) const MAX_MACRO_EXPAND_DEPTH: usize = 8;

/// Stateless post-parse macro-body scanner and build-config digest helper.
pub struct MacroExpander;

impl MacroExpander {
    /// Extract every rule right-hand-side token group (`... => { ... }`) from a
    /// `macro_rules! name { ... }` delimiter group.
    pub(crate) fn extract_macro_rules_rhs(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < tokens.len() {
            if tokens[i].is_punct("=>") {
                if let Some(TokenTree::Group { tokens: rhs, .. }) = tokens.get(i + 1) {
                    out.push(rhs.clone());
                    i += 2;
                    continue;
                }
            }
            i += 1;
        }
        out
    }

    /// Returns `true` if a `#[path = "..."]` target is non-`.rs`, dynamic, or
    /// attempts external/absolute traversal outside the normal `.rs` module tree.
    pub(crate) fn is_opaque_path_target(target: &str) -> bool {
        let trimmed = target.trim();
        if trimmed.is_empty() || trimmed == "<dynamic>" || !trimmed.ends_with(".rs") {
            return true;
        }
        let b = trimmed.as_bytes();
        if trimmed.starts_with('/')
            || trimmed.starts_with('\\')
            || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        {
            return true;
        }
        trimmed.split(['/', '\\']).any(|seg| seg == "..")
    }

    /// Extract the unquoted string literal inside `include!(...)` or `#[path = "..."]`,
    /// returning `"<dynamic>"` when the argument is not a plain string literal.
    pub(crate) fn extract_string_literal_arg(tokens: &[TokenTree]) -> String {
        for tt in tokens {
            if let TokenTree::Leaf(tok) = tt {
                if let Some(unq) = unquote_rust_str(&tok.text) {
                    return unq;
                }
            }
        }
        "<dynamic>".to_string()
    }

    /// Returns `true` if `rel` is a workspace build/feature configuration file
    /// whose modification can change `#[cfg]` compilation or solver semantics.
    pub(crate) fn is_build_config_path(rel: &str) -> bool {
        BuildConfigDigester::is_build_config_path(rel)
    }

    /// Compute a canonical SHA-256 digest over workspace build-config files and
    /// active `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS` environment variables.
    pub(crate) fn hash_build_configs(configs: &BTreeMap<String, Vec<u8>>) -> String {
        BuildConfigDigester::hash_build_configs(configs)
    }

    /// Construct a canonical `sha256-c1` [`AssumedSite`] for a module- or macro-level finding.
    pub(crate) fn make_assumed_site(
        file: &str,
        lines: &[&str],
        function: &str,
        kind: &str,
        line: usize,
    ) -> AssumedSite {
        let raw_line = lines.get(line.saturating_sub(1)).copied().unwrap_or("");
        let line_sha256 = hash(raw_line.as_bytes(), Scheme::C1)
            .map(|s| s.to_string())
            .unwrap_or_else(|_| format!("sha256:{}", sha256_hex(raw_line.as_bytes())));
        AssumedSite {
            function: function.to_string(),
            kind: kind.to_string(),
            file: file.to_string(),
            line,
            line_sha256,
        }
    }

    /// Record a `macro_rules!` definition into both `index.macro_defs` and `index.item_defs`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_macro_rules(
        trees: &[TokenTree],
        i: usize,
        attr_start: Option<usize>,
        bang_idx: usize,
        file: &str,
        mod_prefix: &str,
        qual_prefix: &str,
        aliases: &BTreeMap<String, String>,
        skip: bool,
        index: &mut ModuleContractIndex,
    ) -> Option<usize> {
        let raw_name = trees.get(bang_idx + 1).and_then(TokenTree::ident_str)?;
        let name = strip_raw_ident(raw_name);
        let start = attr_start.unwrap_or(i);
        let end = (bang_idx + 3).min(trees.len());
        if !skip {
            let canonical_tokens = RustLexer::canonicalize_trees(&trees[start..end]);
            let (referenced_idents, invoked_macros) =
                ContractResolver::extract_item_refs(&canonical_tokens);
            let qual_name = if qual_prefix.is_empty() {
                name.to_string()
            } else {
                format!("{qual_prefix}::{name}")
            };
            if let Some(TokenTree::Group { tokens: body, .. }) = trees.get(bang_idx + 2) {
                index.macro_defs.push(MacroDef {
                    qual_name: qual_name.clone(),
                    short_name: name.to_string(),
                    file: file.to_string(),
                    mod_prefix: mod_prefix.to_string(),
                    scope_aliases: aliases.clone(),
                    rhs_groups: Self::extract_macro_rules_rhs(body),
                });
            }
            index.item_defs.push(ItemDef {
                kind: "macro".to_string(),
                qual_name,
                short_name: name.to_string(),
                file: file.to_string(),
                line: trees[i].line(),
                canonical_tokens,
                referenced_idents,
                invoked_macros,
                member_names: BTreeSet::new(),
            });
        }
        Some(end + usize::from(trees.get(end).is_some_and(|t| t.is_punct(";"))))
    }

    /// Record a module-level `include!(...)` directive fail-closed.
    pub(crate) fn record_module_include(
        file: &str,
        lines: &[&str],
        line: usize,
        tokens: &[TokenTree],
        index: &mut ModuleContractIndex,
    ) {
        let target = Self::extract_string_literal_arg(tokens);
        index.opaque_includes.push(OpaqueInclude {
            file: file.to_string(),
            line,
            kind: "include_macro".to_string(),
            target,
            function: "<module>".to_string(),
        });
        index.module_assumed_sites.push(Self::make_assumed_site(
            file,
            lines,
            "<module>",
            "include_macro",
            line,
        ));
    }

    /// Record any non-`.rs`/external/dynamic `#[path = "..."]` attributes fail-closed.
    pub(crate) fn record_opaque_path_attrs(
        file: &str,
        lines: &[&str],
        attrs: &[AttrNode],
        func: &str,
        index: &mut ModuleContractIndex,
    ) {
        for attr in attrs {
            if let Some(target) = attr.is_opaque_path_attr() {
                index.opaque_includes.push(OpaqueInclude {
                    file: file.to_string(),
                    line: attr.line,
                    kind: "path_attr".to_string(),
                    target,
                    function: func.to_string(),
                });
                index.module_assumed_sites.push(Self::make_assumed_site(
                    file,
                    lines,
                    func,
                    "path_attr",
                    attr.line,
                ));
            }
        }
    }

    /// Scan and record a `struct`/`enum`/`const`/`static`/`type`/`trait` `ItemDef`,
    /// returning `(end_idx, qual_name, optional_trait_brace_idx)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_item_def(
        trees: &[TokenTree],
        item_start: usize,
        kw_idx: usize,
        kind: &str,
        file: &str,
        qual_prefix: &str,
        index: &mut ModuleContractIndex,
    ) -> Option<(usize, String, Option<usize>)> {
        let raw_name = trees.get(kw_idx + 1).and_then(|t| {
            t.ident_str()
                .or_else(|| (kind == "const" && t.is_punct("_")).then_some("_"))
        })?;
        let name = strip_raw_ident(raw_name);
        let mut end = kw_idx + 2;
        let mut member_names = BTreeSet::new();
        let mut trait_body_idx: Option<usize> = None;
        while end < trees.len() {
            let stop = trees[end].is_punct(";")
                || (kind != "const"
                    && kind != "static"
                    && matches!(
                        trees[end],
                        TokenTree::Group {
                            delim: Delim::Brace,
                            ..
                        }
                    ));
            if matches!(kind, "trait" | "const" | "static") {
                if let TokenTree::Group {
                    delim: Delim::Brace,
                    tokens,
                    ..
                } = &trees[end]
                {
                    if kind == "trait" {
                        collect_trait_fn_names(tokens, &mut member_names);
                    }
                    if trait_body_idx.is_none() {
                        trait_body_idx = Some(end);
                    }
                }
            }
            end += 1;
            if stop {
                break;
            }
        }
        let qual_name = join_qual(qual_prefix, name);
        let canonical_tokens = RustLexer::canonicalize_trees(&trees[item_start..end]);
        let (referenced_idents, invoked_macros) =
            ContractResolver::extract_item_refs(&canonical_tokens);
        index.item_defs.push(ItemDef {
            kind: kind.to_string(),
            qual_name: qual_name.clone(),
            short_name: name.to_string(),
            file: file.to_string(),
            line: trees[kw_idx].line(),
            canonical_tokens,
            referenced_idents,
            invoked_macros,
            member_names,
        });
        Some((end, qual_name, trait_body_idx))
    }

    /// Parse an `impl ... { ... }` header while skipping `<...>` generic parameter lists.
    pub(crate) fn scan_impl_header(
        trees: &[TokenTree],
        kw_idx: usize,
    ) -> (usize, Option<String>, bool, String) {
        let mut j = kw_idx + 1;
        let mut angle_depth = 0usize;
        let mut in_where = false;
        let mut before_for: Option<String> = None;
        let mut seen_for = false;
        let mut last_ty = String::new();
        while j < trees.len() {
            if matches!(
                trees[j],
                TokenTree::Group {
                    delim: Delim::Brace,
                    ..
                }
            ) {
                break;
            }
            if trees[j].is_punct("<") {
                angle_depth += 1;
            } else if trees[j].is_punct(">") {
                angle_depth = angle_depth.saturating_sub(1);
            } else if trees[j].is_punct(">>") {
                angle_depth = angle_depth.saturating_sub(2);
            } else if angle_depth == 0 && !in_where {
                if let Some(raw_id) = trees[j].ident_str() {
                    if raw_id == "where" {
                        in_where = true;
                    } else if raw_id == "for" {
                        seen_for = true;
                        before_for = (!last_ty.is_empty()).then(|| last_ty.clone());
                        last_ty.clear();
                    } else if !matches!(raw_id, "const" | "dyn" | "mut" | "unsafe") {
                        last_ty = strip_raw_ident(raw_id).to_string();
                    }
                }
            }
            j += 1;
        }
        (j, before_for, seen_for, last_ty)
    }

    /// Expand invoked local `macro_rules!` bodies onto every indexed function,
    /// propagating `requires`, `assumed_sites`, nested macros, `include!()`, and
    /// flagging unresolvable macros.
    pub(crate) fn apply_macro_bodies(
        index: &mut ModuleContractIndex,
        sources: &BTreeMap<String, String>,
    ) {
        let defs = index.macro_defs.clone();
        let mut by_qual: BTreeMap<&str, Vec<&MacroDef>> = BTreeMap::new();
        let mut by_short: BTreeMap<&str, Vec<&MacroDef>> = BTreeMap::new();
        for d in &defs {
            by_qual.entry(d.qual_name.as_str()).or_default().push(d);
            by_short.entry(d.short_name.as_str()).or_default().push(d);
        }

        // Expand item-level invocations of local `macro_rules!` so generated functions,
        // `#[verifier::external_body]`, `kani::assume`, and `include!()` are indexed.
        let item_macros = index.item_macros.clone();
        let mut expanded_item_macros: BTreeSet<(String, String)> = BTreeSet::new();
        for (file, raw_mac, _line) in item_macros {
            let norm = normalize_raw_path(&raw_mac);
            let leaf = norm.rsplit("::").next().unwrap_or(&norm);
            if is_safe_macro(&norm, leaf) {
                continue;
            }
            if !expanded_item_macros.insert((file, norm.clone())) {
                continue;
            }
            let matched: Vec<&MacroDef> = by_qual
                .get(norm.as_str())
                .or_else(|| by_qual.get(raw_mac.as_str()))
                .or_else(|| by_short.get(leaf))
                .cloned()
                .unwrap_or_default();
            for mdef in matched {
                let src = sources.get(&mdef.file).map(String::as_str).unwrap_or("");
                for rhs in &mdef.rhs_groups {
                    crate::contract_parse::ContractParser::parse_trees(&mdef.file, src, rhs, index);
                }
            }
        }

        if index.functions.is_empty() {
            return;
        }

        let mut extra_includes: Vec<OpaqueInclude> = Vec::new();
        for func in index.functions.values_mut() {
            let mut queue: VecDeque<(String, usize)> = func
                .invoked_macros
                .iter()
                .filter(|m| m.as_str() != "cfg_attr_depth_exceeded")
                .map(|m| (m.clone(), 0usize))
                .collect();
            let mut visited: BTreeSet<String> = BTreeSet::new();

            while let Some((raw_mac, depth)) = queue.pop_front() {
                let resolved = ContractResolver::resolve_alias_chain(
                    &func.use_aliases,
                    &normalize_raw_path(&raw_mac),
                );
                let leaf = resolved.rsplit("::").next().unwrap_or(&resolved);
                if is_safe_macro(&resolved, leaf) {
                    continue;
                }
                if depth > MAX_MACRO_EXPAND_DEPTH {
                    let fn_lines: Vec<&str> = sources
                        .get(&func.file)
                        .map(|s| s.lines().collect())
                        .unwrap_or_default();
                    func.assumed_sites.push(Self::make_assumed_site(
                        &func.file,
                        &fn_lines,
                        &func.qual_name,
                        "macro_depth_exceeded",
                        func.line,
                    ));
                    func.unresolvable_macros
                        .insert("macro_depth_exceeded".to_string());
                    continue;
                }
                if !visited.insert(resolved.clone()) {
                    continue;
                }
                let matched: Vec<&MacroDef> = by_qual
                    .get(resolved.as_str())
                    .or_else(|| by_qual.get(raw_mac.as_str()))
                    .or_else(|| by_short.get(leaf))
                    .cloned()
                    .unwrap_or_default();
                if matched.is_empty() {
                    func.unresolvable_macros.insert(resolved);
                    continue;
                }
                for mdef in matched {
                    let mlines: Vec<&str> = sources
                        .get(&mdef.file)
                        .map(|s| s.lines().collect())
                        .unwrap_or_default();
                    let mut merged_aliases = mdef.scope_aliases.clone();
                    merged_aliases.extend(func.use_aliases.clone());
                    let scanner = ContractBodyScanner::new(&mdef.file, &mlines, func.in_verus);
                    let empty_toks = Vec::new();
                    let empty_idents = BTreeSet::new();
                    let empty_cfgs = Vec::new();
                    let ctx = FnScanContext {
                        mod_prefix: &mdef.mod_prefix,
                        scope_aliases: &merged_aliases,
                        inherited_cfgs: &empty_cfgs,
                        impl_header_tokens: &empty_toks,
                        impl_header_idents: &empty_idents,
                    };
                    for rhs in &mdef.rhs_groups {
                        let scan = scanner.scan_macro_rhs(&func.qual_name, rhs, &ctx);
                        for clause in scan.contracts {
                            if clause.clause_type == "requires"
                                && !func.contracts.iter().any(|c| {
                                    c.clause_type == clause.clause_type
                                        && c.canonical_tokens == clause.canonical_tokens
                                })
                            {
                                func.contracts.push(clause);
                            }
                        }
                        for site in scan.assumed {
                            if !func.assumed_sites.contains(&site) {
                                func.assumed_sites.push(site);
                            }
                        }
                        for inc in scan.opaque_includes {
                            if !extra_includes.contains(&inc) {
                                extra_includes.push(inc);
                            }
                        }
                        for nested in scan.macros {
                            func.invoked_macros.insert(nested.clone());
                            queue.push_back((nested, depth + 1));
                        }
                    }
                }
            }
            func.assumed_sites
                .sort_by(|a, b| (&a.file, a.line, &a.kind).cmp(&(&b.file, b.line, &b.kind)));
            func.assumed_sites.dedup();
        }
        for inc in extra_includes {
            if !index.opaque_includes.contains(&inc) {
                index.opaque_includes.push(inc);
            }
        }
    }
}

/// Returns `true` if `delim` is any Rust macro call delimiter (`()`, `[]`, `{}`).
pub(crate) fn is_any_macro_delim(delim: Delim) -> bool {
    matches!(delim, Delim::Paren | Delim::Bracket | Delim::Brace)
}

pub(crate) fn join_qual(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}::{name}")
    }
}

fn unquote_rust_str(raw: &str) -> Option<String> {
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        return Some(raw[1..raw.len() - 1].to_string());
    }
    if let Some(rest) = raw.strip_prefix('r') {
        let hashes = rest.bytes().take_while(|&b| b == b'#').count();
        let after = &rest[hashes..];
        if after.starts_with('"') && after.len() >= 2 + hashes {
            let suffix = &after[after.len() - hashes..];
            if suffix.bytes().all(|b| b == b'#')
                && after.as_bytes()[after.len() - hashes - 1] == b'"'
            {
                return Some(after[1..after.len() - hashes - 1].to_string());
            }
        }
    }
    None
}
