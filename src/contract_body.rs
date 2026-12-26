//! Function-level attribute, contract clause, callee, identifier, macro, and
//! `assumed_sites` scanner over balanced Rust token trees.
//!
//! First principles:
//! Isolates per-function token inspection (`#[requires]`/`#[ensures]`/
//! `#[invariant]`, `kani::*`, `verus!`, `assume`, `external_body`, `admit`,
//! direct callees, referenced idents, and invoked macros) from module-level
//! item walking so each file stays crisp and strictly `<500` LOC.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract_ast::{AssumedSite, ContractClause, OpaqueInclude};
use crate::contract_attr::{apply_fn_attrs, extract_verus_header, parse_attr_expanded, AttrNode};
use crate::contract_resolve::{
    collect_idents, is_block_stmt_head, is_block_stmt_keyword, is_closure_pipe, is_keyword,
    is_local_fn_ahead, is_safe_macro, read_path, skip_dead_body_stmt, skip_turbofish,
    ContractResolver,
};
use crate::macro_expand::MacroExpander;
use crate::rust_lexer::{normalize_raw_path, strip_raw_ident, Delim, RustLexer, TokenTree};

/// Enclosing module/impl context propagated into a function body scan.
pub(crate) struct FnScanContext<'a> {
    pub mod_prefix: &'a str,
    pub scope_aliases: &'a BTreeMap<String, String>,
    pub inherited_cfgs: &'a [String],
    pub impl_header_tokens: &'a [String],
    pub impl_header_idents: &'a BTreeSet<String>,
}

/// Output produced by [`ContractBodyScanner::extract`] for one function item.
pub(crate) struct ExtractedFnBody {
    pub is_proof_harness: bool,
    pub cfg_attrs: Vec<String>,
    pub signature_tokens: Vec<String>,
    pub body_tokens: Vec<String>,
    pub contracts: Vec<ContractClause>,
    pub assumed: Vec<AssumedSite>,
    pub opaque_includes: Vec<OpaqueInclude>,
    pub callees: BTreeSet<String>,
    pub method_callees: BTreeSet<String>,
    pub idents: BTreeSet<String>,
    pub macros: BTreeSet<String>,
}

/// Scans one function's attributes, header clauses, and body token tree.
pub struct ContractBodyScanner<'a> {
    file: &'a str,
    lines: &'a [&'a str],
    in_verus: bool,
}

impl<'a> ContractBodyScanner<'a> {
    pub fn new(file: &'a str, lines: &'a [&'a str], in_verus: bool) -> Self {
        Self {
            file,
            lines,
            in_verus,
        }
    }

    pub(crate) fn extract(
        &self,
        qual_name: &str,
        attrs: &[AttrNode],
        qualifiers: &[TokenTree],
        header: &[TokenTree],
        body_inner: &[TokenTree],
        ctx: &FnScanContext<'_>,
    ) -> ExtractedFnBody {
        let mut out = ExtractedFnBody {
            is_proof_harness: self.in_verus,
            cfg_attrs: ctx.inherited_cfgs.to_vec(),
            signature_tokens: ctx.impl_header_tokens.to_vec(),
            body_tokens: RustLexer::canonicalize_trees(body_inner),
            contracts: Vec::new(),
            assumed: Vec::new(),
            opaque_includes: Vec::new(),
            callees: BTreeSet::new(),
            method_callees: BTreeSet::new(),
            idents: ctx.impl_header_idents.clone(),
            macros: BTreeSet::new(),
        };
        apply_fn_attrs(
            self.file,
            self.lines,
            qual_name,
            attrs,
            ctx.scope_aliases,
            &mut out,
        );
        out.cfg_attrs.sort();
        out.cfg_attrs.dedup();
        let sig_end = extract_verus_header(header, &mut out.contracts);
        out.signature_tokens
            .extend(RustLexer::canonicalize_trees(qualifiers));
        out.signature_tokens
            .extend(RustLexer::canonicalize_trees(&header[..sig_end]));
        collect_idents(header, &mut out.idents);
        for clause in &out.contracts {
            for tok in &clause.canonical_tokens {
                let norm = strip_raw_ident(tok);
                if norm
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                    && !is_keyword(tok)
                {
                    out.idents.insert(norm.to_string());
                }
            }
        }
        let _ = self.scan_body(
            body_inner,
            qual_name,
            0,
            ctx.mod_prefix,
            ctx.scope_aliases,
            &mut out,
        );
        out
    }

    /// Scan a local `macro_rules!` right-hand-side token stream at `branch_depth = 1`
    /// to surface hidden `requires`, `assumed_sites`, nested macros, and `include!()`.
    pub(crate) fn scan_macro_rhs(
        &self,
        func: &str,
        rhs: &[TokenTree],
        ctx: &FnScanContext<'_>,
    ) -> ExtractedFnBody {
        let mut out = ExtractedFnBody {
            is_proof_harness: false,
            cfg_attrs: Vec::new(),
            signature_tokens: Vec::new(),
            body_tokens: Vec::new(),
            contracts: Vec::new(),
            assumed: Vec::new(),
            opaque_includes: Vec::new(),
            callees: BTreeSet::new(),
            method_callees: BTreeSet::new(),
            idents: BTreeSet::new(),
            macros: BTreeSet::new(),
        };
        let _ = self.scan_body(rhs, func, 1, ctx.mod_prefix, ctx.scope_aliases, &mut out);
        out
    }

    /// Walks a function body token stream, returning `true` if any reachable
    /// statement or branch may diverge (`return`, `loop`, `while`, `for`, `?`,
    /// diverging macros, `kani::assume`/`verus::assume`/`admit`, or potentially
    /// diverging calls) before reaching subsequent top-level statements.
    fn scan_body(
        &self,
        trees: &[TokenTree],
        func: &str,
        branch_depth: usize,
        mod_prefix: &str,
        inherited_aliases: &BTreeMap<String, String>,
        out: &mut ExtractedFnBody,
    ) -> bool {
        let (_, local_uses) = ContractResolver::scan_scope_uses(trees, mod_prefix);
        let merged_owned;
        let aliases = if local_uses.is_empty() {
            inherited_aliases
        } else {
            let mut m = inherited_aliases.clone();
            m.extend(local_uses);
            merged_owned = m;
            &merged_owned
        };
        let mut i = 0usize;
        let mut stmt_start = true;
        let mut in_block_stmt = false;
        let mut in_callable = false;
        let mut has_diverged = false;
        let mut pending_stmt_cfg: Option<String> = None;
        while i < trees.len() {
            if trees[i].is_punct("#") {
                let mut stmt_attrs = Vec::new();
                while i < trees.len() && trees[i].is_punct("#") {
                    if let Some((expanded, next)) = parse_attr_expanded(trees, i) {
                        stmt_attrs.extend(expanded);
                        i = next;
                    } else {
                        break;
                    }
                }
                if !stmt_attrs.is_empty() {
                    let has_depth_overflow = stmt_attrs.iter().any(|a| a.depth_exceeded);
                    if !has_depth_overflow
                        && stmt_attrs.iter().any(|a| {
                            !a.conditional
                                && a.path == "cfg"
                                && ContractResolver::is_always_false_cfg_tokens(&a.args_tokens)
                        })
                    {
                        i = skip_dead_body_stmt(trees, i);
                        continue;
                    }
                    let has_cfg = stmt_attrs
                        .iter()
                        .any(|a| a.path == "cfg" || a.from_cfg_attr || a.depth_exceeded);
                    let cfg_stmt_pred: Option<String> = {
                        let preds: Vec<String> = stmt_attrs
                            .iter()
                            .filter(|a| a.is_non_trivial_cfg())
                            .map(|a| RustLexer::format_canonical(&a.args_tokens))
                            .filter(|s| !s.is_empty())
                            .collect();
                        if preds.is_empty() {
                            None
                        } else if preds.len() == 1 {
                            Some(preds[0].clone())
                        } else {
                            Some(format!("all({})", preds.join(", ")))
                        }
                    };
                    let decorates_fn = is_local_fn_ahead(trees, i);
                    let allow = branch_depth == 0
                        && stmt_start
                        && !has_diverged
                        && !has_cfg
                        && !decorates_fn;
                    let allow_cond_attr = branch_depth == 0
                        && stmt_start
                        && !has_diverged
                        && !decorates_fn
                        && cfg_stmt_pred.is_none();
                    for attr in &stmt_attrs {
                        if attr.depth_exceeded {
                            out.assumed.push(self.make_assumed(
                                func,
                                "cfg_attr_depth_exceeded",
                                attr.line,
                            ));
                            out.macros.insert("cfg_attr_depth_exceeded".to_string());
                            if !decorates_fn {
                                if let Some(c) = attr.to_contract_with_aliases(false, aliases) {
                                    out.contracts.push(c);
                                }
                            }
                            continue;
                        }
                        if let Some(target) = attr.is_opaque_path_attr() {
                            out.assumed
                                .push(self.make_assumed(func, "path_attr", attr.line));
                            out.opaque_includes.push(OpaqueInclude {
                                file: self.file.to_string(),
                                line: attr.line,
                                kind: "path_attr".to_string(),
                                target,
                                function: func.to_string(),
                            });
                        }
                        if let Some(c) = attr.to_contract_with_aliases(false, aliases) {
                            if (c.clause_type == "requires" && !decorates_fn)
                                || allow
                                || (attr.from_cfg_attr && attr.conditional && allow_cond_attr)
                            {
                                out.contracts.push(c);
                            }
                        } else if let Some(kind) = attr.assumed_kind_with_aliases(aliases) {
                            out.assumed.push(self.make_assumed(func, kind, attr.line));
                        }
                    }
                    if decorates_fn {
                        pending_stmt_cfg = None;
                        (in_block_stmt, in_callable, stmt_start) = (true, true, false);
                    } else if let Some(pred) = cfg_stmt_pred {
                        let was_stmt_start = stmt_start;
                        pending_stmt_cfg = if was_stmt_start && branch_depth == 0 && !has_diverged {
                            Some(pred)
                        } else {
                            None
                        };
                        (in_block_stmt, stmt_start) = (is_block_stmt_head(trees, i), false);
                    } else if has_cfg {
                        pending_stmt_cfg = None;
                        (in_block_stmt, stmt_start) = (is_block_stmt_head(trees, i), false);
                    }
                    continue;
                }
            }
            if trees[i].is_punct("?") {
                pending_stmt_cfg = None;
                has_diverged |= !in_callable;
                stmt_start = false;
                i += 1;
                continue;
            }
            if trees[i].is_punct(";") {
                pending_stmt_cfg = None;
                (stmt_start, in_block_stmt, in_callable) = (true, false, false);
                i += 1;
                continue;
            }
            if trees[i].is_punct("|") || trees[i].is_punct("||") {
                in_callable |= is_closure_pipe(trees, i);
                stmt_start = false;
                i += 1;
                continue;
            }
            if let TokenTree::Group { delim, tokens, .. } = &trees[i] {
                if *delim == Delim::Paren
                    && i > 0
                    && matches!(trees[i - 1], TokenTree::Group { .. })
                {
                    has_diverged |= !in_callable;
                }
                has_diverged |=
                    self.scan_body(tokens, func, branch_depth + 1, mod_prefix, aliases, out)
                        && !in_callable;
                if *delim == Delim::Brace && (stmt_start || in_block_stmt) {
                    (stmt_start, in_block_stmt, in_callable) = (true, false, false);
                } else if *delim != Delim::Brace {
                    stmt_start = false;
                }
                i += 1;
                continue;
            }
            if let Some((raw_path, next_idx)) = read_path(trees, i) {
                if is_local_fn_ahead(trees, i) {
                    (in_block_stmt, in_callable, stmt_start) = (true, true, false);
                    i = next_idx;
                    continue;
                }
                if is_block_stmt_keyword(raw_path.as_str()) {
                    in_block_stmt |= stmt_start;
                    in_callable |= raw_path == "fn" || raw_path == "async";
                    if matches!(raw_path.as_str(), "loop" | "while" | "for") {
                        has_diverged |= !in_callable;
                    }
                    stmt_start = false;
                    i = next_idx;
                    continue;
                }
                if raw_path == "return" {
                    has_diverged |= !in_callable;
                    stmt_start = false;
                    i = next_idx;
                    continue;
                }
                let path = normalize_raw_path(&raw_path);
                let resolved = ContractResolver::resolve_alias_chain(aliases, &path);
                let call_at_stmt_start = stmt_start;
                stmt_start = false;
                for seg in path.split("::").filter(|s| !is_keyword(s)) {
                    out.idents.insert(seg.to_string());
                }
                if path.contains("::") {
                    out.idents.insert(path.clone());
                }
                if trees.get(next_idx).is_some_and(|t| t.is_punct("!")) {
                    let leaf = resolved.rsplit("::").next().unwrap_or(&resolved);
                    has_diverged |= !in_callable && !is_non_diverging_macro(&resolved, leaf);
                    if leaf == "include" {
                        let target = match trees.get(next_idx + 1) {
                            Some(TokenTree::Group { tokens, .. }) => {
                                MacroExpander::extract_string_literal_arg(tokens)
                            }
                            _ => "<dynamic>".to_string(),
                        };
                        out.assumed
                            .push(self.make_assumed(func, "include_macro", trees[i].line()));
                        out.opaque_includes.push(OpaqueInclude {
                            file: self.file.to_string(),
                            line: trees[i].line(),
                            kind: "include_macro".to_string(),
                            target,
                            function: func.to_string(),
                        });
                    }
                    if !is_safe_macro(&resolved, leaf) {
                        out.macros.insert(resolved);
                    }
                    if let Some(TokenTree::Group { tokens, .. }) = trees.get(next_idx + 1) {
                        has_diverged |= self.scan_body(
                            tokens,
                            func,
                            branch_depth + 1,
                            mod_prefix,
                            aliases,
                            out,
                        ) && !in_callable;
                        i = next_idx + 2;
                    } else {
                        i = next_idx + 1;
                    }
                    continue;
                }
                let call_idx = if trees.get(next_idx).is_some_and(|t| t.is_punct("::"))
                    && trees.get(next_idx + 1).is_some_and(|t| t.is_punct("<"))
                {
                    skip_turbofish(trees, next_idx + 1, &mut out.idents)
                } else {
                    next_idx
                };
                if let Some(TokenTree::Group {
                    delim: Delim::Paren,
                    tokens: args,
                    line,
                    ..
                }) = trees.get(call_idx)
                {
                    let is_method = i > 0 && trees[i - 1].is_punct(".");
                    let is_contract_call = matches!(
                        resolved.as_str(),
                        "kani::requires" | "kani::ensures" | "kani::invariant"
                    );
                    let leaf = resolved.rsplit("::").next().unwrap_or(&resolved);
                    let is_pure_ctor = !is_method && matches!(leaf, "Some" | "Ok" | "Err");
                    let allow_ensures = branch_depth == 0 && call_at_stmt_start && !has_diverged;
                    let stmt_cfg = pending_stmt_cfg.take();
                    self.record_call(
                        &path,
                        &resolved,
                        args,
                        *line,
                        func,
                        allow_ensures,
                        stmt_cfg.as_deref(),
                        is_method,
                        out,
                    );
                    if !is_contract_call && !is_pure_ctor {
                        has_diverged |= !in_callable;
                    }
                    has_diverged |=
                        self.scan_body(args, func, branch_depth + 1, mod_prefix, aliases, out)
                            && !in_callable;
                    i = call_idx + 1;
                    continue;
                }
                if matches!(
                    resolved.as_str(),
                    "kani::requires" | "creusot_contracts::requires"
                ) {
                    out.contracts.push(ContractClause {
                        clause_type: "requires".to_string(),
                        raw_text: format!("__aliased__ {resolved}"),
                        canonical_tokens: vec!["__aliased__".to_string(), resolved.clone()],
                        line: trees[i].line(),
                        in_header: false,
                    });
                } else if matches!(
                    resolved.as_str(),
                    "kani::assume" | "verus::assume" | "creusot_contracts::assume"
                ) || (self.in_verus && path == "assume")
                {
                    out.assumed
                        .push(self.make_assumed(func, "aliased_assume", trees[i].line()));
                    out.opaque_includes.push(OpaqueInclude {
                        file: self.file.to_string(),
                        line: trees[i].line(),
                        kind: "aliased_assume".to_string(),
                        target: resolved.clone(),
                        function: func.to_string(),
                    });
                }
                if self.in_verus
                    && path == "invariant"
                    && branch_depth == 0
                    && !has_diverged
                    && !in_callable
                {
                    let mut end = next_idx;
                    while end < trees.len()
                        && !trees[end].is_punct(";")
                        && !matches!(
                            trees[end],
                            TokenTree::Group {
                                delim: Delim::Brace,
                                ..
                            }
                        )
                    {
                        end += 1;
                    }
                    let toks = RustLexer::canonicalize_trees(&trees[next_idx..end]);
                    if !toks.is_empty() {
                        out.contracts.push(ContractClause {
                            clause_type: "invariant".to_string(),
                            raw_text: format!("invariant {}", RustLexer::format_canonical(&toks)),
                            canonical_tokens: toks,
                            line: trees[i].line(),
                            in_header: false,
                        });
                    }
                    i = end;
                    continue;
                }
                i = next_idx;
                continue;
            }
            stmt_start = false;
            i += 1;
        }
        has_diverged
    }

    #[allow(clippy::too_many_arguments)]
    fn record_call(
        &self,
        path: &str,
        resolved: &str,
        args: &[TokenTree],
        line: usize,
        func: &str,
        allow_ensures: bool,
        stmt_cfg: Option<&str>,
        is_method: bool,
        out: &mut ExtractedFnBody,
    ) {
        if !is_method {
            match resolved {
                "kani::requires" | "kani::ensures" | "kani::invariant" => {
                    let ctype = resolved.rsplit("::").next().unwrap_or("requires");
                    if ctype == "requires" || allow_ensures || stmt_cfg.is_some() {
                        let toks = RustLexer::canonicalize_trees(args);
                        let (raw_text, canonical_tokens) = if let Some(pred) = stmt_cfg {
                            let mut ct = Vec::with_capacity(toks.len() + 3);
                            ct.push("__cfg_attr__".to_string());
                            ct.push(pred.to_string());
                            ct.push("=>".to_string());
                            ct.extend(toks.iter().cloned());
                            (
                                format!(
                                    "#[cfg({pred})] {resolved}({})",
                                    RustLexer::format_canonical(&toks)
                                ),
                                ct,
                            )
                        } else {
                            (
                                format!("{resolved}({})", RustLexer::format_canonical(&toks)),
                                toks,
                            )
                        };
                        out.contracts.push(ContractClause {
                            clause_type: ctype.to_string(),
                            raw_text,
                            canonical_tokens,
                            line,
                            in_header: false,
                        });
                    }
                    return;
                }
                "kani::assume" => {
                    out.assumed
                        .push(self.make_assumed(func, "kani_assume", line));
                    return;
                }
                "verus::assume" | "assume" if self.in_verus || resolved == "verus::assume" => {
                    out.assumed
                        .push(self.make_assumed(func, "verus_assume", line));
                    return;
                }
                "verus::admit" | "admit" if self.in_verus || resolved == "verus::admit" => {
                    out.assumed.push(self.make_assumed(func, "admit", line));
                    return;
                }
                _ => {}
            }
        }
        let leaf = path.rsplit("::").next().unwrap_or(path);
        if !is_keyword(leaf)
            && !matches!(leaf, "Some" | "None" | "Ok" | "Err")
            && !resolved.starts_with("kani::")
        {
            if is_method {
                out.method_callees.insert(leaf.to_string());
            } else {
                out.callees.insert(path.to_string());
            }
        }
    }

    fn make_assumed(&self, func: &str, kind: &str, line: usize) -> AssumedSite {
        MacroExpander::make_assumed_site(self.file, self.lines, func, kind, line)
    }
}

fn is_non_diverging_macro(path: &str, leaf: &str) -> bool {
    matches!(path, "kani::requires" | "kani::ensures" | "kani::invariant")
        || matches!(
            leaf,
            "cfg" | "matches" | "stringify" | "line" | "file" | "column" | "module_path"
        )
}
