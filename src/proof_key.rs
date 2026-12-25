//! Opaque-by-default SHA-256 `ProofKey(F)` formula and component diffing.
//!
//! First principles:
//! 1. Hashes solver identity/flags, function signature/body, function contracts,
//!    direct callees' **contracts only** (never callee bodies), and referenced
//!    `struct`/`enum`/`const`/`static`/`type`/`trait`/local-macro definitions.
//! 2. Flags unresolvable macros (`include!`, external proc-macros) and in-scope
//!    wildcard imports (`use module::*;`) for fail-closed cache misses.

use std::collections::{BTreeMap, BTreeSet};

use crate::build_config::BuildConfigDigester;
use crate::contract_ast::{ContractClause, FunctionItem, ModuleContractIndex};
use crate::rust_lexer::RustLexer;
use crate::velum::crypto::Sha256;
use crate::velum::json::JsonValue;

/// Canonical solver configuration hashed into every `ProofKey(F)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendKeySpec {
    pub name: String,
    pub version: String,
    pub canonical_flags: String,
}

impl BackendKeySpec {
    pub fn display_label(&self) -> String {
        if self.version.is_empty() {
            self.name.clone()
        } else {
            format!("{} {}", self.name, self.version)
        }
    }
}

/// Per-component hashes explaining exactly why a `ProofKey(F)` changed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyComponents {
    pub backend_hash: String,
    pub build_config_hash: String,
    pub body_hash: String,
    pub contract_hash: String,
    pub callee_contracts: BTreeMap<String, String>,
    pub referenced_defs: BTreeMap<String, String>,
    pub fail_closed_reasons: Vec<String>,
}

impl KeyComponents {
    pub fn to_json(&self) -> JsonValue {
        let map_obj = |m: &BTreeMap<String, String>| {
            JsonValue::Object(
                m.iter()
                    .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
                    .collect(),
            )
        };
        let reasons = self
            .fail_closed_reasons
            .iter()
            .map(|r| JsonValue::Str(r.clone()))
            .collect();
        JsonValue::object(vec![
            ("backend_hash", JsonValue::Str(self.backend_hash.clone())),
            (
                "build_config_hash",
                JsonValue::Str(self.build_config_hash.clone()),
            ),
            ("body_hash", JsonValue::Str(self.body_hash.clone())),
            ("contract_hash", JsonValue::Str(self.contract_hash.clone())),
            ("callee_contracts", map_obj(&self.callee_contracts)),
            ("referenced_defs", map_obj(&self.referenced_defs)),
            ("fail_closed_reasons", JsonValue::Array(reasons)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let read_map = |k: &str| {
            v.get(k)
                .and_then(JsonValue::as_object)
                .map(|entries| {
                    entries
                        .iter()
                        .filter_map(|(ek, ev)| Some((ek.clone(), ev.as_str()?.to_string())))
                        .collect()
                })
                .unwrap_or_default()
        };
        let reasons = v
            .get("fail_closed_reasons")
            .and_then(JsonValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            backend_hash: v.get("backend_hash")?.as_str()?.to_string(),
            build_config_hash: v
                .get("build_config_hash")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            body_hash: v.get("body_hash")?.as_str()?.to_string(),
            contract_hash: v.get("contract_hash")?.as_str()?.to_string(),
            callee_contracts: read_map("callee_contracts"),
            referenced_defs: read_map("referenced_defs"),
            fail_closed_reasons: reasons,
        })
    }
}

/// Result of hashing a function under the opaque-by-default `ProofKey(F)` formula.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofKeyComputation {
    pub function: String,
    pub proof_key: String,
    pub components: KeyComponents,
    pub fail_closed_macro_or_wildcard: bool,
}

/// Cache execution counters embedded in verification receipts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: usize,
    pub misses: usize,
    pub wall_ms: u64,
}

impl CacheStats {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("hits", JsonValue::Int(self.hits as i64)),
            ("misses", JsonValue::Int(self.misses as i64)),
            ("wall_ms", JsonValue::Int(self.wall_ms as i64)),
        ])
    }
}

/// Structured output of `certum cache-inspect` / `certum_cache_inspect`.
#[derive(Debug, Clone)]
pub struct CacheInspectReport {
    pub function: String,
    pub backend: String,
    pub cache_hit: bool,
    pub proof_key: String,
    pub previous_proof_key: Option<String>,
    pub invalidation_reasons: Vec<String>,
    pub fail_closed_macro_or_wildcard: bool,
    pub components: KeyComponents,
}

impl CacheInspectReport {
    pub fn to_json(&self, verbose: bool) -> JsonValue {
        let mut fields = vec![
            ("schema_version", JsonValue::Int(1)),
            ("function", JsonValue::Str(self.function.clone())),
            ("backend", JsonValue::Str(self.backend.clone())),
            ("cache_hit", JsonValue::Bool(self.cache_hit)),
            ("proof_key", JsonValue::Str(self.proof_key.clone())),
            (
                "previous_proof_key",
                self.previous_proof_key
                    .as_ref()
                    .map_or(JsonValue::Null, |k| JsonValue::Str(k.clone())),
            ),
            (
                "invalidation_reasons",
                JsonValue::Array(
                    self.invalidation_reasons
                        .iter()
                        .map(|r| JsonValue::Str(r.clone()))
                        .collect(),
                ),
            ),
            (
                "fail_closed_macro_or_wildcard",
                JsonValue::Bool(self.fail_closed_macro_or_wildcard),
            ),
        ];
        if verbose {
            fields.push(("components", self.components.to_json()));
        }
        JsonValue::object(fields)
    }
}

/// Stateless builder computing opaque `ProofKey(F)` digests and miss-cause diffs.
pub struct ProofKeyBuilder;

impl ProofKeyBuilder {
    /// Compute opaque `ProofKey(F)` strictly following Section 8.1 of the spec.
    pub fn compute(
        index: &ModuleContractIndex,
        func: &FunctionItem,
        backend: &BackendKeySpec,
    ) -> ProofKeyComputation {
        let backend_hash = hash_parts(&[
            backend.name.as_bytes(),
            backend.version.as_bytes(),
            backend.canonical_flags.as_bytes(),
        ]);
        let mut body_h = Sha256::new();
        RustLexer::hash_canonical_tokens(&mut body_h, &func.signature_tokens);
        RustLexer::hash_canonical_tokens(&mut body_h, &func.body_tokens);
        let body_hash = body_h.finalize_hex();
        let contract_hash = hash_contracts(&func.contracts);

        // Opaque callee rule: ONLY `callee.contract` is hashed, NEVER `callee.body`.
        let mut callee_contracts = BTreeMap::new();
        let mut fail_closed_reasons = Vec::new();
        for callee_ref in &func.direct_callees {
            let resolved = index.resolve_callees(func, callee_ref);
            if resolved.is_empty() {
                if !index.is_known_non_fn_callee(func, callee_ref) {
                    fail_closed_reasons
                        .push(format!("fail_closed_unresolved_callee: {callee_ref}"));
                }
                continue;
            }
            for callee in resolved {
                if callee.qual_name != func.qual_name {
                    callee_contracts
                        .insert(callee.qual_name.clone(), hash_contracts(&callee.contracts));
                }
            }
        }
        for method_ref in &func.method_callees {
            for callee in index.resolve_method_callees(func, method_ref) {
                if callee.qual_name != func.qual_name {
                    callee_contracts
                        .insert(callee.qual_name.clone(), hash_contracts(&callee.contracts));
                }
            }
        }

        let mut referenced_defs = BTreeMap::new();
        let mut resolved_macros = BTreeSet::new();
        let ref_items = index.referenced_items(func);
        for item in &ref_items {
            let mut ih = Sha256::new();
            RustLexer::hash_canonical_tokens(&mut ih, &item.canonical_tokens);
            referenced_defs.insert(
                format!("{} {}", item.kind, item.qual_name),
                ih.finalize_hex(),
            );
            if item.kind == "macro" {
                resolved_macros.insert(item.short_name.clone());
                resolved_macros.insert(item.qual_name.clone());
                for id in &item.referenced_idents {
                    for callee in index.resolve_callees(func, id) {
                        if callee.qual_name != func.qual_name {
                            callee_contracts.insert(
                                callee.qual_name.clone(),
                                hash_contracts(&callee.contracts),
                            );
                        }
                    }
                }
            }
        }

        if func.has_wildcard_import_in_scope {
            fail_closed_reasons.push(format!("fail_closed_wildcard_import: {}", func.file));
        }
        for inc in index.opaque_includes.iter().filter(|o| o.file == func.file) {
            fail_closed_reasons.push(format!("fail_closed_{}: {}", inc.kind, inc.target));
        }
        for mac in &func.invoked_macros {
            let leaf = mac.rsplit("::").next().unwrap_or(mac);
            let is_include = matches!(leaf, "include" | "include_str" | "include_bytes");
            if is_include || !(resolved_macros.contains(mac) || resolved_macros.contains(leaf)) {
                fail_closed_reasons.push(format!("fail_closed_unresolvable_macro: {mac}"));
            }
        }
        let fail_closed = !fail_closed_reasons.is_empty();
        let build_config_hash =
            BuildConfigDigester::combine_with_live_env(&index.build_config_digest);

        let mut master = Sha256::new();
        master.update(b"certum-proof-key-v1\0");
        frame(&mut master, b"backend", backend_hash.as_bytes());
        frame(&mut master, b"build_config", build_config_hash.as_bytes());
        frame(&mut master, b"body", body_hash.as_bytes());
        frame(&mut master, b"contract", contract_hash.as_bytes());
        hash_map(&mut master, &callee_contracts);
        hash_map(&mut master, &referenced_defs);
        if fail_closed {
            frame(
                &mut master,
                b"fail_closed",
                index.workspace_digest.as_bytes(),
            );
            for reason in &fail_closed_reasons {
                frame(&mut master, b"reason", reason.as_bytes());
            }
        }
        ProofKeyComputation {
            function: func.qual_name.clone(),
            proof_key: format!("sha256:{}", master.finalize_hex()),
            components: KeyComponents {
                backend_hash,
                build_config_hash,
                body_hash,
                contract_hash,
                callee_contracts,
                referenced_defs,
                fail_closed_reasons,
            },
            fail_closed_macro_or_wildcard: fail_closed,
        }
    }

    /// Compare previous vs. current key components to populate `invalidation_reasons`.
    pub fn diff_components(old: &KeyComponents, cur: &KeyComponents, out: &mut Vec<String>) {
        if old.backend_hash != cur.backend_hash {
            out.push("backend_or_flags_changed".to_string());
        }
        if old.build_config_hash != cur.build_config_hash {
            out.push("build_config_changed".to_string());
        }
        if old.body_hash != cur.body_hash {
            out.push("function_body_changed".to_string());
        }
        if old.contract_hash != cur.contract_hash {
            out.push("function_contract_changed".to_string());
        }
        diff_map(
            &old.callee_contracts,
            &cur.callee_contracts,
            "callee_contract",
            out,
        );
        diff_map(
            &old.referenced_defs,
            &cur.referenced_defs,
            "referenced_def",
            out,
        );
    }
}

fn hash_contracts(clauses: &[ContractClause]) -> String {
    let mut h = Sha256::new();
    h.update(&(clauses.len() as u64).to_le_bytes());
    for c in clauses {
        h.update(&(c.clause_type.len() as u64).to_le_bytes());
        h.update(c.clause_type.as_bytes());
        RustLexer::hash_canonical_tokens(&mut h, &c.canonical_tokens);
    }
    h.finalize_hex()
}

fn hash_parts(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize_hex()
}

fn hash_map(h: &mut Sha256, map: &BTreeMap<String, String>) {
    h.update(&(map.len() as u64).to_le_bytes());
    for (k, v) in map {
        frame(h, k.as_bytes(), v.as_bytes());
    }
}

fn frame(h: &mut Sha256, label: &[u8], value: &[u8]) {
    h.update(&(label.len() as u64).to_le_bytes());
    h.update(label);
    h.update(&(value.len() as u64).to_le_bytes());
    h.update(value);
}

fn diff_map(
    old: &BTreeMap<String, String>,
    cur: &BTreeMap<String, String>,
    prefix: &str,
    out: &mut Vec<String>,
) {
    for (k, v) in cur {
        match old.get(k) {
            Some(prev) if prev != v => out.push(format!("{prefix}_changed: {k}")),
            None => out.push(format!("{prefix}_added: {k}")),
            _ => {}
        }
    }
    for k in old.keys() {
        if !cur.contains_key(k) {
            out.push(format!("{prefix}_removed: {k}"));
        }
    }
}
