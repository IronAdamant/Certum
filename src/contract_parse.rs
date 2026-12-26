//! Pure-`std` Rust token-tree item scanner (`mod`, `impl`, `trait`, `verus!`,
//! `fn`, `struct`/`enum`/`const`/`static`/`type`/`macro_rules!`, `include!`,
//! `#[path]`, `use *`).
//!
//! First principles:
//! Walks top-level and nested module/impl/trait token trees to populate
//! [`ModuleContractIndex`], propagating enclosing `#[cfg]`/`#![cfg]` gates and
//! generic `impl` bounds onto child functions.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract_ast::{FunctionItem, ModuleContractIndex};
use crate::contract_attr::{parse_attr_expanded, AttrNode};
use crate::contract_body::{ContractBodyScanner, FnScanContext};
use crate::contract_resolve::{
    collect_idents, has_wildcard, read_path_norm, skip_dead_item, skip_to_semi,
    skip_vis_and_qualifiers, ContractResolver,
};
use crate::macro_expand::{is_any_macro_delim, join_qual, MacroExpander};
use crate::rust_lexer::{strip_raw_ident, Delim, RustLexer, TokenKind, TokenTree};

#[derive(Clone)]
struct ScopeEnv {
    mod_prefix: String,
    qual_prefix: String,
    impl_prefix: Option<String>,
    in_trait: bool,
    wild: bool,
    aliases: BTreeMap<String, String>,
    cfgs: Vec<String>,
    impl_header_tokens: Vec<String>,
    impl_header_idents: BTreeSet<String>,
}

/// Top-level Rust module & item parser populating [`ModuleContractIndex`].
pub struct ContractParser<'a> {
    file: &'a str,
    lines: Vec<&'a str>,
    in_verus: bool,
}

impl<'a> ContractParser<'a> {
    /// Parse one Rust source file and insert its items into `index`.
    pub fn parse_file(rel_path: &'a str, src: &'a str, index: &mut ModuleContractIndex) {
        let trees = RustLexer::parse_trees(src);
        Self::parse_trees(rel_path, src, &trees, index);
    }

    /// Parse pre-tokenized Rust items (e.g. expanded `macro_rules!` RHS) into `index`.
    pub(crate) fn parse_trees(
        rel_path: &'a str,
        src: &'a str,
        trees: &[TokenTree],
        index: &mut ModuleContractIndex,
    ) {
        let mod_prefix = module_prefix_from_path(rel_path);
        let mut parser = Self {
            file: rel_path,
            lines: src.lines().collect(),
            in_verus: false,
        };
        let env = ScopeEnv {
            qual_prefix: mod_prefix.clone(),
            mod_prefix,
            impl_prefix: None,
            in_trait: false,
            wild: false,
            aliases: BTreeMap::new(),
            cfgs: Vec::new(),
            impl_header_tokens: Vec::new(),
            impl_header_idents: BTreeSet::new(),
        };
        parser.scan_items(trees, &env, index);
    }

    fn scan_items(
        &mut self,
        trees: &[TokenTree],
        parent: &ScopeEnv,
        index: &mut ModuleContractIndex,
    ) {
        let (local_wild, local_aliases) =
            ContractResolver::scan_scope_uses(trees, &parent.mod_prefix);
        let mut env = parent.clone();
        env.wild |= local_wild;
        env.aliases.extend(local_aliases);
        if env.wild && !parent.wild {
            let label = if env.qual_prefix.is_empty() {
                self.file
            } else {
                &env.qual_prefix
            };
            index
                .file_wildcards
                .entry(self.file.to_string())
                .or_default()
                .push(label.to_string());
        }
        let mut attrs: Vec<AttrNode> = Vec::new();
        let mut attr_start: Option<usize> = None;
        let mut i = 0usize;
        while i < trees.len() {
            if trees[i].is_punct("#") {
                if let Some((expanded, next)) = parse_attr_expanded(trees, i) {
                    if expanded.iter().all(|a| a.is_inner) {
                        if has_always_false_cfg(&expanded) {
                            return;
                        }
                        append_non_trivial_cfgs(&expanded, &mut env.cfgs);
                        MacroExpander::record_opaque_path_attrs(
                            self.file,
                            &self.lines,
                            &expanded,
                            "<module>",
                            index,
                        );
                    } else {
                        attr_start.get_or_insert(i);
                        attrs.extend(expanded);
                    }
                    i = next;
                    continue;
                }
            }
            if trees[i].is_ident("use") {
                let end = skip_to_semi(trees, i);
                if has_wildcard(&trees[i..end]) {
                    env.wild = true;
                }
                attrs.clear();
                attr_start = None;
                i = end;
                continue;
            }
            if let Some(next_i) =
                self.try_scan_item_macro(trees, i, attr_start, &attrs, &env, index)
            {
                attrs.clear();
                attr_start = None;
                i = next_i;
                continue;
            }
            let kw_idx = skip_vis_and_qualifiers(trees, i);
            let Some(kw) = trees.get(kw_idx).and_then(TokenTree::ident_str) else {
                attrs.clear();
                attr_start = None;
                i += 1;
                continue;
            };
            let item_start = attr_start.unwrap_or(i);
            if has_always_false_cfg(&attrs) {
                i = skip_dead_item(trees, kw_idx, kw);
                attrs.clear();
                attr_start = None;
                continue;
            }
            MacroExpander::record_opaque_path_attrs(
                self.file,
                &self.lines,
                &attrs,
                "<module>",
                index,
            );
            i = match kw {
                "fn" => self.extract_fn(trees, i, kw_idx, &attrs, &env, index),
                "mod" => self.extract_mod(trees, kw_idx, &attrs, &env, index),
                "impl" => self.extract_impl(trees, kw_idx, &attrs, &env, index),
                "struct" | "enum" | "const" | "static" | "type" | "trait" => {
                    self.extract_item(trees, item_start, kw_idx, kw, &attrs, &env, index)
                }
                _ => i + 1,
            };
            attrs.clear();
            attr_start = None;
        }
    }

    fn try_scan_item_macro(
        &mut self,
        trees: &[TokenTree],
        i: usize,
        attr_start: Option<usize>,
        attrs: &[AttrNode],
        env: &ScopeEnv,
        index: &mut ModuleContractIndex,
    ) -> Option<usize> {
        let (path, bang_idx) = read_path_norm(trees, i)?;
        if !trees.get(bang_idx).is_some_and(|t| t.is_punct("!")) {
            return None;
        }
        let resolved = ContractResolver::resolve_alias_chain(&env.aliases, &path);
        let leaf = resolved.rsplit("::").next().unwrap_or(&resolved);
        if matches!(leaf, "verus" | "verus_") {
            if let Some(TokenTree::Group { delim, tokens, .. }) = trees.get(bang_idx + 1) {
                if is_any_macro_delim(*delim) {
                    if !has_always_false_cfg(attrs) {
                        let mut child = env.clone();
                        append_non_trivial_cfgs(attrs, &mut child.cfgs);
                        let prev = self.in_verus;
                        self.in_verus = true;
                        self.scan_items(tokens, &child, index);
                        self.in_verus = prev;
                    }
                    let mut end = bang_idx + 2;
                    if trees.get(end).is_some_and(|t| t.is_punct(";")) {
                        end += 1;
                    }
                    return Some(end);
                }
            }
        }
        if path == "macro_rules" {
            return MacroExpander::record_macro_rules(
                trees,
                i,
                attr_start,
                bang_idx,
                self.file,
                &env.mod_prefix,
                &env.qual_prefix,
                &env.aliases,
                has_always_false_cfg(attrs),
                index,
            );
        }
        if leaf == "include" {
            if let Some(TokenTree::Group { delim, tokens, .. }) = trees.get(bang_idx + 1) {
                if is_any_macro_delim(*delim) {
                    if !has_always_false_cfg(attrs) {
                        MacroExpander::record_module_include(
                            self.file,
                            &self.lines,
                            trees[i].line(),
                            tokens,
                            index,
                        );
                    }
                    let end = bang_idx + 2;
                    return Some(
                        end + usize::from(trees.get(end).is_some_and(|t| t.is_punct(";"))),
                    );
                }
            }
        }
        if let Some(TokenTree::Group { delim, .. }) = trees.get(bang_idx + 1) {
            if is_any_macro_delim(*delim) {
                if !has_always_false_cfg(attrs) {
                    index
                        .item_macros
                        .push((self.file.to_string(), resolved, trees[i].line()));
                }
                let end = bang_idx + 2;
                return Some(end + usize::from(trees.get(end).is_some_and(|t| t.is_punct(";"))));
            }
        }
        None
    }

    fn extract_mod(
        &mut self,
        trees: &[TokenTree],
        kw_idx: usize,
        attrs: &[AttrNode],
        env: &ScopeEnv,
        index: &mut ModuleContractIndex,
    ) -> usize {
        let Some(raw_name) = trees.get(kw_idx + 1).and_then(TokenTree::ident_str) else {
            return kw_idx + 1;
        };
        let name = strip_raw_ident(raw_name);
        let child_mod = join_qual(&env.mod_prefix, name);
        let mut child_cfgs = env.cfgs.clone();
        append_non_trivial_cfgs(attrs, &mut child_cfgs);
        if let Some(TokenTree::Group {
            delim: Delim::Brace,
            tokens,
            ..
        }) = trees.get(kw_idx + 2)
        {
            let child = ScopeEnv {
                qual_prefix: child_mod.clone(),
                mod_prefix: child_mod,
                impl_prefix: None,
                in_trait: false,
                wild: env.wild,
                aliases: BTreeMap::new(),
                cfgs: child_cfgs,
                impl_header_tokens: Vec::new(),
                impl_header_idents: BTreeSet::new(),
            };
            self.scan_items(tokens, &child, index);
            return kw_idx + 3;
        }
        index.mod_decls.insert(
            (self.file.to_string(), child_mod),
            (child_cfgs, trees[kw_idx].line()),
        );
        skip_to_semi(trees, kw_idx)
    }

    fn extract_impl(
        &mut self,
        trees: &[TokenTree],
        kw_idx: usize,
        attrs: &[AttrNode],
        env: &ScopeEnv,
        index: &mut ModuleContractIndex,
    ) -> usize {
        let (j, before_for, seen_for, last_ty) = MacroExpander::scan_impl_header(trees, kw_idx);
        let Some(TokenTree::Group {
            delim: Delim::Brace,
            tokens,
            ..
        }) = trees.get(j)
        else {
            return j;
        };
        if seen_for {
            if let (Some(tr), false) = (before_for.as_ref(), last_ty.is_empty()) {
                index
                    .type_trait_links
                    .entry(last_ty.clone())
                    .or_default()
                    .insert(tr.clone());
                index
                    .type_trait_links
                    .entry(join_qual(&env.qual_prefix, &last_ty))
                    .or_default()
                    .insert(tr.clone());
            }
        }
        let sub = if last_ty.is_empty() {
            env.qual_prefix.clone()
        } else {
            join_qual(&env.qual_prefix, &last_ty)
        };
        let mut child = env.clone();
        child.qual_prefix = sub.clone();
        child.impl_prefix = Some(sub);
        child.in_trait = false;
        append_non_trivial_cfgs(attrs, &mut child.cfgs);
        let impl_hdr = &trees[kw_idx..j];
        child
            .impl_header_tokens
            .extend(RustLexer::canonicalize_trees(impl_hdr));
        collect_idents(impl_hdr, &mut child.impl_header_idents);
        self.scan_items(tokens, &child, index);
        j + 1
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_item(
        &mut self,
        trees: &[TokenTree],
        item_start: usize,
        kw_idx: usize,
        kind: &str,
        attrs: &[AttrNode],
        env: &ScopeEnv,
        index: &mut ModuleContractIndex,
    ) -> usize {
        let Some((end, qual_name, trait_body_idx)) = MacroExpander::record_item_def(
            trees,
            item_start,
            kw_idx,
            kind,
            self.file,
            &env.qual_prefix,
            index,
        ) else {
            return kw_idx + 1;
        };
        if let Some(body_i) = trait_body_idx {
            if let TokenTree::Group { tokens, .. } = &trees[body_i] {
                let mut child = env.clone();
                append_non_trivial_cfgs(attrs, &mut child.cfgs);
                if kind == "trait" {
                    child.qual_prefix = qual_name.clone();
                    child.impl_prefix = Some(qual_name);
                    child.in_trait = true;
                    let trait_hdr = &trees[kw_idx..body_i];
                    child
                        .impl_header_tokens
                        .extend(RustLexer::canonicalize_trees(trait_hdr));
                    collect_idents(trait_hdr, &mut child.impl_header_idents);
                }
                self.scan_items(tokens, &child, index);
            }
        }
        end
    }

    fn extract_fn(
        &self,
        trees: &[TokenTree],
        qual_start: usize,
        kw_idx: usize,
        attrs: &[AttrNode],
        env: &ScopeEnv,
        index: &mut ModuleContractIndex,
    ) -> usize {
        let Some(TokenTree::Leaf(name_tok)) = trees.get(kw_idx + 1) else {
            return kw_idx + 1;
        };
        if name_tok.kind != TokenKind::Ident {
            return kw_idx + 1;
        }
        let mut j = kw_idx + 2;
        let mut is_bodiless = false;
        while j < trees.len() {
            if trees[j].is_punct(";") {
                if env.in_trait {
                    is_bodiless = true;
                    break;
                }
                return j + 1;
            }
            if matches!(
                trees[j],
                TokenTree::Group {
                    delim: Delim::Brace,
                    ..
                }
            ) {
                break;
            }
            j += 1;
        }
        let body_inner: &[TokenTree] = if is_bodiless {
            &[]
        } else if let Some(TokenTree::Group { tokens, .. }) = trees.get(j) {
            tokens
        } else {
            return j;
        };
        let short_name = strip_raw_ident(&name_tok.text).to_string();
        let qual_name = join_qual(&env.qual_prefix, &short_name);
        let scanner = ContractBodyScanner::new(self.file, &self.lines, self.in_verus);
        let ctx = FnScanContext {
            mod_prefix: &env.mod_prefix,
            scope_aliases: &env.aliases,
            inherited_cfgs: &env.cfgs,
            impl_header_tokens: &env.impl_header_tokens,
            impl_header_idents: &env.impl_header_idents,
        };
        let extracted = scanner.extract(
            &qual_name,
            attrs,
            &trees[qual_start..kw_idx + 2],
            &trees[kw_idx + 2..j],
            body_inner,
            &ctx,
        );
        for inc in extracted.opaque_includes {
            if !index.opaque_includes.contains(&inc) {
                index.opaque_includes.push(inc);
            }
        }
        let key = if index.functions.contains_key(&qual_name) {
            format!("{qual_name}@{}", name_tok.line)
        } else {
            qual_name.clone()
        };
        index.functions.insert(
            key,
            FunctionItem {
                qual_name,
                short_name,
                module_path: env.mod_prefix.clone(),
                impl_prefix: env.impl_prefix.clone(),
                file: self.file.to_string(),
                line: name_tok.line,
                col: name_tok.col,
                is_proof_harness: extracted.is_proof_harness,
                is_proof_lemma_file: self.file.starts_with("proofs/")
                    || self.file.contains("/proofs/"),
                in_verus: self.in_verus,
                cfg_attrs: extracted.cfg_attrs,
                signature_tokens: extracted.signature_tokens,
                body_tokens: extracted.body_tokens,
                contracts: extracted.contracts,
                direct_callees: extracted.callees,
                method_callees: extracted.method_callees,
                referenced_idents: extracted.idents,
                invoked_macros: extracted.macros,
                unresolvable_macros: BTreeSet::new(),
                use_aliases: env.aliases.clone(),
                has_wildcard_import_in_scope: env.wild,
                assumed_sites: extracted.assumed,
            },
        );
        j + 1
    }
}

fn has_always_false_cfg(attrs: &[AttrNode]) -> bool {
    attrs.iter().any(|a| {
        !a.conditional
            && a.path == "cfg"
            && ContractResolver::is_always_false_cfg_tokens(&a.args_tokens)
    })
}

fn append_non_trivial_cfgs(attrs: &[AttrNode], out: &mut Vec<String>) {
    for a in attrs {
        if a.is_non_trivial_cfg() {
            let s = RustLexer::format_canonical(&a.args_tokens);
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out.sort();
}

fn module_prefix_from_path(rel_path: &str) -> String {
    let norm = rel_path.replace('\\', "/");
    let no_ext = norm
        .strip_prefix("src/")
        .unwrap_or(&norm)
        .strip_suffix(".rs")
        .unwrap_or(&norm);
    if matches!(no_ext, "lib" | "main") {
        return String::new();
    }
    no_ext
        .strip_suffix("/mod")
        .unwrap_or(no_ext)
        .replace('/', "::")
}
