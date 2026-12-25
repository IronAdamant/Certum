//! Rust `use`/path/alias resolver, static `#[cfg(...)]` evaluator, Law G4
//! in-repo symlink detector, and token-tree helper utilities shared by
//! `contract_ast`, `contract_parse`, and `contract_body`.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract_ast::FunctionItem;
use crate::rust_lexer::{normalize_raw_path, strip_raw_ident, Delim, Token, TokenKind, TokenTree};

/// Stateless helper housing path, `use`-alias, and `#[cfg]` resolution.
pub struct ContractResolver;

impl ContractResolver {
    /// Resolve a Rust relative path (`crate::`, `self::`, `super::`) from `mod_path`.
    pub(crate) fn resolve_rel_mod_path(mod_path: &str, raw: &str) -> String {
        let trimmed = raw.trim().trim_start_matches("::");
        if let Some(rest) = trimmed.strip_prefix("crate::") {
            return rest.to_string();
        }
        if let Some(rest) = trimmed.strip_prefix("self::") {
            return if mod_path.is_empty() {
                rest.to_string()
            } else {
                format!("{mod_path}::{rest}")
            };
        }
        if trimmed.starts_with("super::") {
            let mut parts: Vec<&str> = if mod_path.is_empty() {
                Vec::new()
            } else {
                mod_path.split("::").collect()
            };
            let mut rest = trimmed;
            while let Some(r) = rest.strip_prefix("super::") {
                parts.pop();
                rest = r;
            }
            return if parts.is_empty() {
                rest.to_string()
            } else {
                format!("{}::{rest}", parts.join("::"))
            };
        }
        trimmed.to_string()
    }

    /// Resolve a `use`-alias chain (up to 8 hops), handling both exact and head-segment aliases.
    pub(crate) fn resolve_alias_chain(aliases: &BTreeMap<String, String>, raw: &str) -> String {
        let mut cur = normalize_raw_path(raw.trim().trim_start_matches("::"));
        for _ in 0..8 {
            if let Some(target) = aliases.get(&cur) {
                if target == &cur {
                    break;
                }
                cur = target.clone();
                continue;
            }
            if let Some((head, tail)) = cur.split_once("::") {
                if let Some(target) = aliases.get(head) {
                    let next = format!("{target}::{tail}");
                    if next == cur {
                        break;
                    }
                    cur = next;
                    continue;
                }
            }
            break;
        }
        cur
    }

    /// Expand `Self::`, `use ... as` aliases, and relative module prefixes for a callee.
    pub(crate) fn expand_callee_path(caller: &FunctionItem, callee: &str) -> String {
        let trimmed = normalize_raw_path(callee.trim().trim_start_matches("::"));
        if let Some(rest) = trimmed.strip_prefix("Self::") {
            if let Some(ref ip) = caller.impl_prefix {
                return format!("{ip}::{rest}");
            }
        }
        let resolved = Self::resolve_alias_chain(&caller.use_aliases, &trimmed);
        Self::resolve_rel_mod_path(&caller.module_path, &resolved)
    }

    /// Evaluates whether a `#[cfg(...)]` argument token sequence is statically always false.
    pub(crate) fn is_always_false_cfg_tokens(tokens: &[String]) -> bool {
        crate::contract_attr::eval_cfg_tokens(tokens) == Some(false)
    }

    /// Scans all `use ...;` statements in a module token slice for wildcards and alias maps.
    pub(crate) fn scan_scope_uses(
        trees: &[TokenTree],
        mod_prefix: &str,
    ) -> (bool, BTreeMap<String, String>) {
        let mut wild = false;
        let mut aliases = BTreeMap::new();
        let mut i = 0usize;
        while i < trees.len() {
            if trees[i].is_ident("use") {
                let end = skip_to_semi(trees, i);
                let slice_end =
                    end.saturating_sub(usize::from(end > 0 && trees[end - 1].is_punct(";")));
                let slice = &trees[i + 1..slice_end];
                if has_wildcard(slice) {
                    wild = true;
                }
                parse_use_tree(slice, "", mod_prefix, &mut aliases);
                i = end;
            } else {
                i += 1;
            }
        }
        (wild, aliases)
    }

    /// Extracts non-keyword identifiers and invoked macros from an item's canonical tokens.
    pub(crate) fn extract_item_refs(tokens: &[String]) -> (BTreeSet<String>, BTreeSet<String>) {
        let (mut idents, mut macros) = (BTreeSet::new(), BTreeSet::new());
        for (idx, tok) in tokens.iter().enumerate() {
            let norm = strip_raw_ident(tok);
            if norm
                .chars()
                .next()
                .is_some_and(|c| c == '_' || c.is_alphabetic())
                && !is_keyword(tok)
            {
                if tokens.get(idx + 1).map(String::as_str) == Some("!") {
                    macros.insert(norm.to_string());
                } else {
                    idents.insert(norm.to_string());
                }
            }
        }
        (idents, macros)
    }
}

pub(crate) fn skip_to_semi(trees: &[TokenTree], mut i: usize) -> usize {
    while i < trees.len() {
        let stop = trees[i].is_punct(";");
        i += 1;
        if stop {
            break;
        }
    }
    i
}

pub(crate) fn has_wildcard(slice: &[TokenTree]) -> bool {
    slice.iter().any(|tt| match tt {
        TokenTree::Leaf(t) => t.kind == TokenKind::Punct && t.text == "*",
        TokenTree::Group { tokens, .. } => has_wildcard(tokens),
    })
}

pub(crate) fn skip_vis_and_qualifiers(trees: &[TokenTree], mut i: usize) -> usize {
    loop {
        match trees.get(i).and_then(TokenTree::ident_str) {
            Some("pub") => {
                i += 1;
                if matches!(
                    trees.get(i),
                    Some(TokenTree::Group {
                        delim: Delim::Paren,
                        ..
                    })
                ) {
                    i += 1;
                }
            }
            Some("extern") => {
                i += 1;
                if matches!(
                    trees.get(i),
                    Some(TokenTree::Leaf(Token {
                        kind: TokenKind::Literal,
                        ..
                    }))
                ) {
                    i += 1;
                }
            }
            Some(
                "async" | "unsafe" | "default" | "spec" | "proof" | "exec" | "open" | "closed",
            ) => {
                i += 1;
            }
            Some("const")
                if trees
                    .get(i + 1)
                    .and_then(TokenTree::ident_str)
                    .is_some_and(|n| matches!(n, "fn" | "unsafe" | "extern")) =>
            {
                i += 1;
            }
            _ => break,
        }
    }
    i
}

pub(crate) fn skip_dead_item(trees: &[TokenTree], kw_idx: usize, kw: &str) -> usize {
    if !matches!(
        kw,
        "fn" | "mod" | "impl" | "struct" | "enum" | "const" | "static" | "type" | "trait"
    ) {
        return kw_idx + 1;
    }
    let mut j = kw_idx + 1;
    while j < trees.len() {
        let stop = trees[j].is_punct(";")
            || matches!(
                trees[j],
                TokenTree::Group {
                    delim: Delim::Brace,
                    ..
                }
            );
        j += 1;
        if stop {
            break;
        }
    }
    j
}

pub(crate) fn collect_trait_fn_names(tokens: &[TokenTree], out: &mut BTreeSet<String>) {
    for (idx, tt) in tokens.iter().enumerate() {
        if tt.is_ident("fn") {
            if let Some(name) = tokens.get(idx + 1).and_then(TokenTree::ident_str) {
                out.insert(strip_raw_ident(name).to_string());
            }
        }
    }
}

pub(crate) fn skip_dead_body_stmt(trees: &[TokenTree], mut i: usize) -> usize {
    if matches!(
        trees.get(i),
        Some(TokenTree::Group {
            delim: Delim::Brace,
            ..
        })
    ) {
        return i + 1;
    }
    while i < trees.len() {
        let stop = trees[i].is_punct(";")
            || matches!(
                trees[i],
                TokenTree::Group {
                    delim: Delim::Brace,
                    ..
                }
            );
        i += 1;
        if stop {
            break;
        }
    }
    i
}

pub(crate) fn is_local_fn_ahead(trees: &[TokenTree], mut i: usize) -> bool {
    while i < trees.len() {
        match trees[i].ident_str() {
            Some("fn") => return true,
            Some("pub") => {
                i += 1 + usize::from(matches!(
                    trees.get(i + 1),
                    Some(TokenTree::Group {
                        delim: Delim::Paren,
                        ..
                    })
                ));
            }
            Some("extern") => {
                i += 1 + usize::from(matches!(
                    trees.get(i + 1),
                    Some(TokenTree::Leaf(Token {
                        kind: TokenKind::Literal,
                        ..
                    }))
                ));
            }
            Some("async" | "unsafe" | "const") => i += 1,
            _ => break,
        }
    }
    false
}

pub(crate) fn is_block_stmt_keyword(s: &str) -> bool {
    "if else while for loop match unsafe fn struct enum trait impl mod async"
        .split(' ')
        .any(|k| k == s)
}

pub(crate) fn is_block_stmt_head(trees: &[TokenTree], i: usize) -> bool {
    matches!(
        trees.get(i),
        Some(TokenTree::Group {
            delim: Delim::Brace,
            ..
        })
    ) || trees
        .get(i)
        .and_then(TokenTree::ident_str)
        .is_some_and(is_block_stmt_keyword)
}

pub(crate) fn is_closure_pipe(trees: &[TokenTree], i: usize) -> bool {
    let Some(prev) = i.checked_sub(1).and_then(|p| trees.get(p)) else {
        return true;
    };
    matches!(prev.ident_str(), Some("move" | "async" | "return" | "in"))
        || matches!(prev, TokenTree::Leaf(t) if t.kind == TokenKind::Punct && ["=", ",", ":", ";", "=>", "->"].contains(&t.text.as_str()))
}

pub(crate) fn collect_idents(trees: &[TokenTree], out: &mut BTreeSet<String>) {
    for tt in trees {
        match tt {
            TokenTree::Leaf(Token {
                kind: TokenKind::Ident,
                text,
                ..
            }) if !is_keyword(text) => {
                out.insert(strip_raw_ident(text).to_string());
            }
            TokenTree::Group { tokens, .. } => collect_idents(tokens, out),
            _ => {}
        }
    }
}

pub(crate) fn skip_turbofish(
    trees: &[TokenTree],
    start: usize,
    idents: &mut BTreeSet<String>,
) -> usize {
    let (mut i, mut depth) = (start, 0usize);
    while i < trees.len() {
        match &trees[i] {
            TokenTree::Leaf(t) if t.kind == TokenKind::Punct && t.text == "<" => depth += 1,
            TokenTree::Leaf(t) if t.kind == TokenKind::Punct && t.text == ">" => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            TokenTree::Leaf(t) if t.kind == TokenKind::Punct && t.text == ">>" => {
                depth = depth.saturating_sub(2);
                if depth == 0 {
                    return i + 1;
                }
            }
            other => collect_idents(std::slice::from_ref(other), idents),
        }
        i += 1;
    }
    start
}

pub(crate) fn read_path(trees: &[TokenTree], start: usize) -> Option<(String, usize)> {
    let mut i = start;
    if trees.get(i).is_some_and(|t| t.is_punct("::")) {
        i += 1;
    }
    let mut out = trees.get(i)?.ident_str()?.to_string();
    i += 1;
    while trees.get(i).is_some_and(|t| t.is_punct("::")) {
        let Some(seg) = trees.get(i + 1).and_then(TokenTree::ident_str) else {
            break;
        };
        out.push_str("::");
        out.push_str(seg);
        i += 2;
    }
    Some((out, i))
}

pub(crate) fn read_path_norm(trees: &[TokenTree], start: usize) -> Option<(String, usize)> {
    let (raw, next) = read_path(trees, start)?;
    Some((normalize_raw_path(&raw), next))
}

pub(crate) fn is_safe_macro(path: &str, leaf: &str) -> bool {
    const SAFE: &str = "assert assert_eq assert_ne debug_assert debug_assert_eq debug_assert_ne \
        panic unreachable format vec write writeln println eprintln print eprint cfg matches \
        stringify line file column module_path";
    !matches!(leaf, "include" | "include_str" | "include_bytes")
        && (["verus", "kani::requires", "kani::ensures", "kani::assume"].contains(&path)
            || SAFE.split_ascii_whitespace().any(|k| k == leaf))
}

pub(crate) fn is_keyword(s: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
        "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
        "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait",
        "true", "type", "unsafe", "use", "where", "while",
    ];
    KEYWORDS.contains(&s)
}

fn parse_use_tree(
    slice: &[TokenTree],
    prefix: &str,
    mod_prefix: &str,
    out: &mut BTreeMap<String, String>,
) {
    let mut segs: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < slice.len() {
        if slice[i].is_ident("as") {
            if let Some(alias) = slice.get(i + 1).and_then(TokenTree::ident_str) {
                let norm_alias = strip_raw_ident(alias);
                if norm_alias != "_" {
                    let full = combine_use_path(prefix, &segs, mod_prefix);
                    if !full.is_empty() {
                        out.insert(norm_alias.to_string(), full);
                    }
                }
            }
            return;
        }
        if let TokenTree::Group {
            delim: Delim::Brace,
            tokens,
            ..
        } = &slice[i]
        {
            let sub_prefix = join_raw_segs(prefix, &segs);
            for part in tokens.split(|t| t.is_punct(",")) {
                if !part.is_empty() {
                    parse_use_tree(part, &sub_prefix, mod_prefix, out);
                }
            }
            return;
        }
        if let Some(id) = slice[i].ident_str() {
            segs.push(strip_raw_ident(id));
        }
        i += 1;
    }
    if let Some(&last) = segs.last() {
        let full = combine_use_path(prefix, &segs, mod_prefix);
        if !full.is_empty() && last != "self" {
            out.insert(last.to_string(), full);
        }
    }
}

fn join_raw_segs(prefix: &str, segs: &[&str]) -> String {
    let tail = segs.join("::");
    if prefix.is_empty() {
        tail
    } else if tail.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}::{tail}")
    }
}

fn combine_use_path(prefix: &str, segs: &[&str], mod_prefix: &str) -> String {
    let trimmed_segs = if segs == ["self"] { &[][..] } else { segs };
    let raw = join_raw_segs(prefix, trimmed_segs);
    ContractResolver::resolve_rel_mod_path(mod_prefix, &raw)
}
