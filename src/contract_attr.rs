//! Rust attribute parser and recursive `#[cfg_attr(..., ...)]` unwrapper.
//!
//! First principles:
//! 1. Attributes wrapped inside `#[cfg_attr(pred, inner1, inner2, ...)]` or
//!    Rust 2024 `#[unsafe(...)]` must never hide contract preconditions
//!    (`requires`), formal assumptions (`verifier::external_body`,
//!    `verifier::admit`), statically dead `cfg(any())`, or custom proc macros.
//! 2. Unwrapping is capped at `MAX_CFG_ATTR_DEPTH = 8` and fails CLOSED on
//!    overflow by emitting a synthetic depth-exceeded marker so deeply nested
//!    `#[cfg_attr]` chains cannot bypass `ContractGuard` or `assumed_sites`.

use std::collections::BTreeMap;

use crate::contract_ast::{ContractClause, OpaqueInclude};
use crate::contract_body::ExtractedFnBody;
use crate::contract_resolve::{read_path_norm, ContractResolver};
use crate::macro_expand::MacroExpander;
use crate::rust_lexer::{normalize_raw_path, strip_raw_ident, Delim, RustLexer, TokenTree};

/// Maximum nested `#[cfg_attr]` / `#[unsafe]` unwrap depth before failing closed.
pub(crate) const MAX_CFG_ATTR_DEPTH: usize = 8;

/// Synthetic attribute path emitted when `#[cfg_attr]` nesting exceeds `MAX_CFG_ATTR_DEPTH`.
pub(crate) const DEPTH_EXCEEDED_PATH: &str = "__cfg_attr_depth_exceeded__";

/// Parsed (and recursively unwrapped) Rust outer/inner attribute.
#[derive(Debug, Clone)]
pub(crate) struct AttrNode {
    pub path: String,
    pub args_tokens: Vec<String>,
    pub raw_tokens: Vec<String>,
    pub line: usize,
    pub is_inner: bool,
    pub from_cfg_attr: bool,
    pub conditional: bool,
    pub cfg_pred: Option<String>,
    pub depth_exceeded: bool,
}

impl AttrNode {
    /// Resolve `use` aliases and `r#` prefixes on this attribute's path.
    pub(crate) fn resolved_path(&self, aliases: &BTreeMap<String, String>) -> String {
        ContractResolver::resolve_alias_chain(aliases, &normalize_raw_path(&self.path))
    }

    /// Returns `true` when this attribute is a non-always-true `#[cfg(...)]` gate.
    pub(crate) fn is_non_trivial_cfg(&self) -> bool {
        self.path == "cfg" && eval_cfg_tokens(&self.args_tokens) != Some(true)
    }

    /// Extract the target string from `#[path = "..."]` (or `"<dynamic>"`), if this is a `path` attr.
    pub(crate) fn path_attr_target(&self) -> Option<String> {
        if self.path != "path" {
            return None;
        }
        let target = self
            .args_tokens
            .iter()
            .find_map(|tok| unquote_attr_lit(tok))
            .unwrap_or_else(|| "<dynamic>".to_string());
        Some(target)
    }

    /// Returns `true` when this `#[path = ...]` attribute targets a non-`.rs`, external, or dynamic path.
    pub(crate) fn is_opaque_path_attr(&self) -> Option<String> {
        let target = self.path_attr_target()?;
        MacroExpander::is_opaque_path_target(&target).then_some(target)
    }

    /// Convert contract attributes (`requires`/`ensures`/`invariant`) into a clause.
    ///
    /// Conditional `ensures`/`invariant` (wrapped in a non-constant `#[cfg_attr]`,
    /// such as idiomatic `#[cfg_attr(kani, kani::ensures(...))]`) retain their
    /// canonical predicate in `canonical_tokens` so:
    /// 1. Weakening unconditional `#[ensures(p)]` into `#[cfg_attr(feature = "never", ensures(p))]`
    ///    is still blocked (different canonical clause).
    /// 2. Deleting or weakening `#[cfg_attr(kani, kani::ensures(p))]` is also blocked.
    ///
    /// Preconditions (`requires`) are always extracted even when conditional so
    /// newly added guarded preconditions cannot bypass `ContractGuard`.
    pub(crate) fn to_contract_with_aliases(
        &self,
        in_header: bool,
        aliases: &BTreeMap<String, String>,
    ) -> Option<ContractClause> {
        if self.depth_exceeded {
            return Some(ContractClause {
                clause_type: "requires".to_string(),
                raw_text: "#[cfg_attr_depth_exceeded]".to_string(),
                canonical_tokens: vec![DEPTH_EXCEEDED_PATH.to_string()],
                line: self.line,
                in_header,
            });
        }
        let resolved = self.resolved_path(aliases);
        let leaf = resolved.rsplit("::").next().unwrap_or(&resolved);
        if !matches!(leaf, "requires" | "ensures" | "invariant") {
            return None;
        }
        if self.conditional {
            let pred = self.cfg_pred.as_deref()?;
            let mut canonical_tokens = Vec::with_capacity(self.args_tokens.len() + 3);
            canonical_tokens.push("__cfg_attr__".to_string());
            canonical_tokens.push(pred.to_string());
            canonical_tokens.push("=>".to_string());
            canonical_tokens.extend(self.args_tokens.iter().cloned());
            return Some(ContractClause {
                clause_type: leaf.to_string(),
                raw_text: format!(
                    "#[cfg_attr({}, {}({}))]",
                    pred,
                    resolved,
                    RustLexer::format_canonical(&self.args_tokens)
                ),
                canonical_tokens,
                line: self.line,
                in_header,
            });
        }
        Some(ContractClause {
            clause_type: leaf.to_string(),
            raw_text: format!(
                "#[{}({})]",
                resolved,
                RustLexer::format_canonical(&self.args_tokens)
            ),
            canonical_tokens: self.args_tokens.clone(),
            line: self.line,
            in_header,
        })
    }

    pub(crate) fn is_proof_with_aliases(&self, aliases: &BTreeMap<String, String>) -> bool {
        matches!(
            self.resolved_path(aliases).as_str(),
            "kani::proof" | "proof" | "verifier::proof"
        )
    }

    pub(crate) fn assumed_kind_with_aliases(
        &self,
        aliases: &BTreeMap<String, String>,
    ) -> Option<&'static str> {
        if self.depth_exceeded {
            return Some("cfg_attr_depth_exceeded");
        }
        match self.resolved_path(aliases).as_str() {
            "verifier::external_body" | "external_body" => Some("external_body"),
            "verifier::admit" | "admit" => Some("admit"),
            _ => None,
        }
    }

    pub(crate) fn is_standard_with_aliases(&self, aliases: &BTreeMap<String, String>) -> bool {
        const STD_ATTRS: &str = "allow warn deny forbid expect cfg cfg_attr derive doc inline \
            must_use repr test should_panic ignore cold deprecated track_caller kani verifier \
            creusot_contracts contracts requires ensures invariant rustfmt clippy no_mangle \
            export_name automatically_derived path";
        let resolved = self.resolved_path(aliases);
        let root = resolved.split("::").next().unwrap_or(&resolved);
        STD_ATTRS.split_ascii_whitespace().any(|k| k == root)
    }
}

/// Parse an attribute starting at `#` and recursively unwrap any `#[cfg_attr]`
/// or `#[unsafe(...)]` wrappers (failing closed past `MAX_CFG_ATTR_DEPTH`).
pub(crate) fn parse_attr_expanded(
    trees: &[TokenTree],
    start: usize,
) -> Option<(Vec<AttrNode>, usize)> {
    let is_inner = trees.get(start + 1).is_some_and(|t| t.is_punct("!"));
    let j = if is_inner { start + 2 } else { start + 1 };
    let TokenTree::Group {
        delim: Delim::Bracket,
        tokens,
        line,
        ..
    } = trees.get(j)?
    else {
        return None;
    };
    let mut raw_tokens = RustLexer::canonicalize_trees(&trees[start..j + 1]);
    let mut out = Vec::new();
    expand_attr_tokens(
        tokens,
        *line,
        is_inner,
        0,
        false,
        false,
        None,
        &mut raw_tokens,
        &mut out,
    );
    if out.is_empty() {
        return None;
    }
    Some((out, j + 1))
}

#[allow(clippy::too_many_arguments)]
fn expand_attr_tokens(
    tokens: &[TokenTree],
    line: usize,
    is_inner: bool,
    depth: usize,
    from_cfg_attr: bool,
    conditional: bool,
    cfg_pred: Option<&str>,
    raw_tokens: &mut Vec<String>,
    out: &mut Vec<AttrNode>,
) {
    if depth > MAX_CFG_ATTR_DEPTH {
        out.push(AttrNode {
            path: DEPTH_EXCEEDED_PATH.to_string(),
            args_tokens: Vec::new(),
            raw_tokens: std::mem::take(raw_tokens),
            line,
            is_inner,
            from_cfg_attr: true,
            conditional,
            cfg_pred: cfg_pred.map(str::to_string),
            depth_exceeded: true,
        });
        return;
    }
    let Some((path, idx)) = read_path_norm(tokens, 0) else {
        return;
    };
    if path == "cfg_attr" {
        if let Some(TokenTree::Group {
            delim: Delim::Paren,
            tokens: inner,
            ..
        }) = tokens.get(idx)
        {
            let parts: Vec<&[TokenTree]> = inner.split(|t| t.is_punct(",")).collect();
            if parts.len() >= 2 {
                let pred_tokens = RustLexer::canonicalize_trees(parts[0]);
                match eval_cfg_tokens(&pred_tokens) {
                    Some(false) => {
                        out.push(AttrNode {
                            path,
                            args_tokens: RustLexer::canonicalize_trees(inner),
                            raw_tokens: std::mem::take(raw_tokens),
                            line,
                            is_inner,
                            from_cfg_attr: true,
                            conditional: true,
                            cfg_pred: None,
                            depth_exceeded: false,
                        });
                        return;
                    }
                    Some(true) => {
                        let before = out.len();
                        for sub in &parts[1..] {
                            if !sub.is_empty() {
                                expand_attr_tokens(
                                    sub,
                                    line,
                                    is_inner,
                                    depth + 1,
                                    true,
                                    conditional,
                                    cfg_pred,
                                    raw_tokens,
                                    out,
                                );
                            }
                        }
                        if out.len() > before {
                            return;
                        }
                    }
                    None => {
                        let pred_fmt = RustLexer::format_canonical(&pred_tokens);
                        let combined = match cfg_pred {
                            Some(prev) => format!("all({prev}, {pred_fmt})"),
                            None => pred_fmt,
                        };
                        let before = out.len();
                        for sub in &parts[1..] {
                            if !sub.is_empty() {
                                expand_attr_tokens(
                                    sub,
                                    line,
                                    is_inner,
                                    depth + 1,
                                    true,
                                    true,
                                    Some(&combined),
                                    raw_tokens,
                                    out,
                                );
                            }
                        }
                        if out.len() > before {
                            return;
                        }
                    }
                }
            }
        }
    }
    if path == "unsafe" {
        if let Some(TokenTree::Group {
            delim: Delim::Paren,
            tokens: inner,
            ..
        }) = tokens.get(idx)
        {
            let before = out.len();
            expand_attr_tokens(
                inner,
                line,
                is_inner,
                depth + 1,
                from_cfg_attr,
                conditional,
                cfg_pred,
                raw_tokens,
                out,
            );
            if out.len() > before {
                return;
            }
        }
    }
    let args_tokens = match tokens.get(idx) {
        Some(TokenTree::Group { tokens: inner, .. }) => RustLexer::canonicalize_trees(inner),
        Some(_) => RustLexer::canonicalize_trees(&tokens[idx..]),
        None => Vec::new(),
    };
    out.push(AttrNode {
        path,
        args_tokens,
        raw_tokens: std::mem::take(raw_tokens),
        line,
        is_inner,
        from_cfg_attr,
        conditional,
        cfg_pred: cfg_pred.map(str::to_string),
        depth_exceeded: false,
    });
}

fn unquote_attr_lit(tok: &str) -> Option<String> {
    if tok.starts_with('"') && tok.ends_with('"') && tok.len() >= 2 {
        return Some(tok[1..tok.len() - 1].to_string());
    }
    if let Some(rest) = tok.strip_prefix('r') {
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

/// Evaluates a `#[cfg(...)]` predicate token sequence statically:
/// `Some(true)` for always-true (`all()`, `true`, `not(any())`),
/// `Some(false)` for always-false (`any()`, `false`, `not(all())`),
/// and `None` for feature/target-dependent predicates.
pub(crate) fn eval_cfg_tokens(tokens: &[String]) -> Option<bool> {
    let mut pos = 0usize;
    eval_cfg_expr(tokens, &mut pos)
}

fn eval_cfg_expr(tokens: &[String], pos: &mut usize) -> Option<bool> {
    let raw_kw = tokens.get(*pos)?.as_str();
    let kw = strip_raw_ident(raw_kw);
    *pos += 1;
    match (raw_kw, kw) {
        ("false", _) => Some(false),
        ("true", _) => Some(true),
        (_, "not") if tokens.get(*pos).map(String::as_str) == Some("(") => {
            *pos += 1;
            let inner = eval_cfg_expr(tokens, pos);
            skip_to_close_paren(tokens, pos);
            inner.map(|b| !b)
        }
        (_, "any" | "all") if tokens.get(*pos).map(String::as_str) == Some("(") => {
            *pos += 1;
            let is_any = kw == "any";
            let mut vals = Vec::new();
            while *pos < tokens.len() && tokens[*pos] != ")" {
                vals.push(eval_cfg_expr(tokens, pos));
                skip_cfg_arg_rest(tokens, pos);
                if tokens.get(*pos).map(String::as_str) == Some(",") {
                    *pos += 1;
                }
            }
            if tokens.get(*pos).map(String::as_str) == Some(")") {
                *pos += 1;
            }
            if is_any {
                if vals.iter().any(|v| *v == Some(true)) {
                    Some(true)
                } else if vals.iter().all(|v| *v == Some(false)) {
                    Some(false)
                } else {
                    None
                }
            } else if vals.iter().any(|v| *v == Some(false)) {
                Some(false)
            } else if vals.iter().all(|v| *v == Some(true)) {
                Some(true)
            } else {
                None
            }
        }
        _ => {
            skip_cfg_arg_rest(tokens, pos);
            None
        }
    }
}

fn skip_cfg_arg_rest(tokens: &[String], pos: &mut usize) {
    let mut depth = 0usize;
    while *pos < tokens.len() {
        match tokens[*pos].as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" if depth == 0 => break,
            ")" | "]" | "}" => depth -= 1,
            "," if depth == 0 => break,
            _ => {}
        }
        *pos += 1;
    }
}

fn skip_to_close_paren(tokens: &[String], pos: &mut usize) {
    let mut depth = 1usize;
    while *pos < tokens.len() && depth > 0 {
        match tokens[*pos].as_str() {
            "(" => depth += 1,
            ")" => depth -= 1,
            _ => {}
        }
        *pos += 1;
    }
}

/// Apply outer attributes onto an [`ExtractedFnBody`] (contracts, cfg gates, proof/assumed/path).
pub(crate) fn apply_fn_attrs(
    file: &str,
    lines: &[&str],
    qual_name: &str,
    attrs: &[AttrNode],
    aliases: &BTreeMap<String, String>,
    out: &mut ExtractedFnBody,
) {
    for attr in attrs {
        if attr.depth_exceeded {
            out.signature_tokens.extend(attr.raw_tokens.iter().cloned());
            out.assumed.push(MacroExpander::make_assumed_site(
                file,
                lines,
                qual_name,
                "cfg_attr_depth_exceeded",
                attr.line,
            ));
            if let Some(clause) = attr.to_contract_with_aliases(true, aliases) {
                out.contracts.push(clause);
            }
            out.macros.insert("cfg_attr_depth_exceeded".to_string());
            continue;
        }
        if let Some(target) = attr.is_opaque_path_attr() {
            out.assumed.push(MacroExpander::make_assumed_site(
                file,
                lines,
                qual_name,
                "path_attr",
                attr.line,
            ));
            out.opaque_includes.push(OpaqueInclude {
                file: file.to_string(),
                line: attr.line,
                kind: "path_attr".to_string(),
                target,
                function: qual_name.to_string(),
            });
        }
        if let Some(clause) = attr.to_contract_with_aliases(true, aliases) {
            out.contracts.push(clause);
        } else {
            out.signature_tokens.extend(attr.raw_tokens.iter().cloned());
            if attr.is_non_trivial_cfg() {
                out.cfg_attrs
                    .push(RustLexer::format_canonical(&attr.args_tokens));
            }
            if attr.is_proof_with_aliases(aliases) {
                out.is_proof_harness = true;
            } else if let Some(kind) = attr.assumed_kind_with_aliases(aliases) {
                out.assumed.push(MacroExpander::make_assumed_site(
                    file, lines, qual_name, kind, attr.line,
                ));
            } else if !attr.is_standard_with_aliases(aliases) {
                out.macros.insert(attr.resolved_path(aliases));
            }
        }
    }
}

/// Extract Verus header `requires`/`ensures`/`invariant` clauses and return the signature end index.
pub(crate) fn extract_verus_header(
    header: &[TokenTree],
    contracts: &mut Vec<ContractClause>,
) -> usize {
    let (mut first_clause, mut i) = (header.len(), 0usize);
    while i < header.len() {
        if let Some(kw) = header[i]
            .ident_str()
            .filter(|w| matches!(*w, "requires" | "ensures" | "invariant"))
        {
            first_clause = first_clause.min(i);
            let mut end = i + 1;
            while end < header.len()
                && !header[end].ident_str().is_some_and(|w| {
                    matches!(
                        w,
                        "requires" | "ensures" | "invariant" | "decreases" | "recommends"
                    )
                })
            {
                end += 1;
            }
            let mut toks = RustLexer::canonicalize_trees(&header[i + 1..end]);
            while toks.last().is_some_and(|t| t == ",") {
                toks.pop();
            }
            if !toks.is_empty() {
                contracts.push(ContractClause {
                    clause_type: kw.to_string(),
                    raw_text: format!("{kw} {}", RustLexer::format_canonical(&toks)),
                    canonical_tokens: toks,
                    line: header[i].line(),
                    in_header: true,
                });
            }
            i = end;
        } else {
            i += 1;
        }
    }
    first_clause
}
