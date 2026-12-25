//! Verifies opaque-by-default `ProofKey(F)` caching and fail-closed invalidation:
//! - Callee body edit -> 100% cache hit for caller
//! - Callee contract edit -> cache miss for caller
//! - Referenced `const` / `struct` / `trait` / local `macro_rules!` edit -> cache miss
//! - Wildcard import (`use mod::*;`) or unresolvable macro / `include!` -> fail-closed cache miss
//! - Corrupted / tampered cache entry -> fail-closed cache miss

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use certum::contract_ast::ModuleContractIndex;
use certum::proof_cache::{BackendKeySpec, ProofCache};
use certum::velum::crypto::id_hex;
use certum::velum::json::JsonValue;

fn temp_cache_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certum-cache-test-{tag}-{}", id_hex(6)));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn kani_spec() -> BackendKeySpec {
    BackendKeySpec {
        name: "kani".to_string(),
        version: "0.59.0".to_string(),
        canonical_flags: "--default-unwind 16".to_string(),
    }
}

fn base_sources() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert(
        "src/wire/header.rs".to_string(),
        r#"
pub const MAX_FRAME: usize = 4096;

pub struct Header {
    pub len: usize,
}

#[requires(a <= MAX_FRAME && b <= MAX_FRAME)]
#[ensures(result >= a)]
pub fn checked_add(a: usize, b: usize) -> usize {
    a + b
}

#[requires(h.len <= MAX_FRAME)]
#[ensures(result <= MAX_FRAME * 2)]
pub fn decode_header(h: Header) -> usize {
    checked_add(h.len, 1)
}
"#
        .to_string(),
    );
    map
}

#[test]
fn callee_body_edit_is_cache_hit_while_callee_contract_edit_is_miss() {
    let dir = temp_cache_dir("callee-opaque");
    let cache = ProofCache::new(dir.clone());
    let spec = kani_spec();

    // Prime cache with baseline sources.
    let src_v1 = base_sources();
    let idx_v1 = ModuleContractIndex::from_sources(&src_v1);
    let caller_v1 = idx_v1.find_function("wire::header::decode_header").unwrap();
    let comp_v1 = ProofCache::compute_key(&idx_v1, caller_v1, &spec);
    assert!(!comp_v1.fail_closed_macro_or_wildcard);
    let payload = JsonValue::object(vec![("ok", JsonValue::Bool(true))]);
    cache.put_entry(&comp_v1, &payload).unwrap();
    assert!(cache.get_entry(&comp_v1).is_some());

    // Edit ONLY callee body (keep callee contract identical) -> caller MUST HIT cache!
    let mut src_body_edit = src_v1.clone();
    src_body_edit.insert(
        "src/wire/header.rs".to_string(),
        src_v1["src/wire/header.rs"].replace("a + b", "/* refactored */ b.wrapping_add(a)"),
    );
    let idx_v2 = ModuleContractIndex::from_sources(&src_body_edit);
    let caller_v2 = idx_v2.find_function("wire::header::decode_header").unwrap();
    let inspect_v2 = cache.inspect(&idx_v2, caller_v2, &spec);
    assert_eq!(inspect_v2.proof_key, comp_v1.proof_key);
    assert!(inspect_v2.cache_hit, "callee body edit must be a cache hit");

    // Edit callee #[ensures] contract -> caller MUST MISS cache with callee_contract_changed!
    let mut src_contract_edit = src_v1.clone();
    src_contract_edit.insert(
        "src/wire/header.rs".to_string(),
        src_v1["src/wire/header.rs"].replace(
            "#[ensures(result >= a)]",
            "#[ensures(result >= a && result >= b)]",
        ),
    );
    let idx_v3 = ModuleContractIndex::from_sources(&src_contract_edit);
    let caller_v3 = idx_v3.find_function("wire::header::decode_header").unwrap();
    let inspect_v3 = cache.inspect(&idx_v3, caller_v3, &spec);
    assert!(!inspect_v3.cache_hit);
    assert_ne!(inspect_v3.proof_key, comp_v1.proof_key);
    assert!(
        inspect_v3
            .invalidation_reasons
            .iter()
            .any(|r| r.starts_with("callee_contract_changed:")),
        "reasons={:?}",
        inspect_v3.invalidation_reasons
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn referenced_const_and_struct_edits_invalidate_cache() {
    let dir = temp_cache_dir("const-struct");
    let cache = ProofCache::new(dir.clone());
    let spec = kani_spec();

    let src_v1 = base_sources();
    let idx_v1 = ModuleContractIndex::from_sources(&src_v1);
    let f1 = idx_v1.find_function("wire::header::decode_header").unwrap();
    let comp_v1 = ProofCache::compute_key(&idx_v1, f1, &spec);
    cache
        .put_entry(
            &comp_v1,
            &JsonValue::object(vec![("ok", JsonValue::Bool(true))]),
        )
        .unwrap();

    // Edit referenced `const MAX_FRAME`.
    let mut src_const = src_v1.clone();
    src_const.insert(
        "src/wire/header.rs".to_string(),
        src_v1["src/wire/header.rs"].replace("4096", "8192"),
    );
    let idx_const = ModuleContractIndex::from_sources(&src_const);
    let f_const = idx_const
        .find_function("wire::header::decode_header")
        .unwrap();
    let insp_const = cache.inspect(&idx_const, f_const, &spec);
    assert!(!insp_const.cache_hit);
    assert!(
        insp_const
            .invalidation_reasons
            .iter()
            .any(|r| r.contains("referenced_def_changed: const") && r.contains("MAX_FRAME")),
        "reasons={:?}",
        insp_const.invalidation_reasons
    );

    // Edit referenced `struct Header`.
    let mut src_struct = src_v1.clone();
    src_struct.insert(
        "src/wire/header.rs".to_string(),
        src_v1["src/wire/header.rs"].replace("pub len: usize,", "pub len: u32,"),
    );
    let idx_struct = ModuleContractIndex::from_sources(&src_struct);
    let f_struct = idx_struct
        .find_function("wire::header::decode_header")
        .unwrap();
    let insp_struct = cache.inspect(&idx_struct, f_struct, &spec);
    assert!(!insp_struct.cache_hit);
    assert!(
        insp_struct
            .invalidation_reasons
            .iter()
            .any(|r| r.contains("referenced_def_changed: struct") && r.contains("Header")),
        "reasons={:?}",
        insp_struct.invalidation_reasons
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wildcard_import_and_unresolvable_macro_fail_closed_to_cache_miss() {
    let dir = temp_cache_dir("fail-closed");
    let cache = ProofCache::new(dir.clone());
    let spec = kani_spec();

    // Case 1: Wildcard import `use helpers::*;` must fail closed to cache miss.
    let mut wild_src = BTreeMap::new();
    wild_src.insert(
        "src/wild.rs".to_string(),
        r#"
use crate::helpers::*;

#[ensures(result > 0)]
pub fn run(x: usize) -> usize { x + 1 }
"#
        .to_string(),
    );
    let idx_wild = ModuleContractIndex::from_sources(&wild_src);
    let f_wild = idx_wild.find_function("wild::run").unwrap();
    let comp_wild = ProofCache::compute_key(&idx_wild, f_wild, &spec);
    assert!(comp_wild.fail_closed_macro_or_wildcard);
    cache
        .put_entry(
            &comp_wild,
            &JsonValue::object(vec![("ok", JsonValue::Bool(true))]),
        )
        .unwrap();
    assert!(
        cache.get_entry(&comp_wild).is_none(),
        "wildcard import must fail closed to cache miss"
    );

    // Case 2: Unresolvable macro invocation and `include!` must fail closed.
    let mut mac_src = BTreeMap::new();
    mac_src.insert(
        "src/mac.rs".to_string(),
        r#"
#[ensures(result > 0)]
pub fn with_unknown_macro(x: usize) -> usize {
    external_magic!(x)
}

pub fn with_include() -> usize {
    include!("generated.rs")
}
"#
        .to_string(),
    );
    let idx_mac = ModuleContractIndex::from_sources(&mac_src);
    for name in ["mac::with_unknown_macro", "mac::with_include"] {
        let f = idx_mac.find_function(name).unwrap();
        let comp = ProofCache::compute_key(&idx_mac, f, &spec);
        assert!(
            comp.fail_closed_macro_or_wildcard,
            "{name} must fail closed"
        );
        cache
            .put_entry(
                &comp,
                &JsonValue::object(vec![("ok", JsonValue::Bool(true))]),
            )
            .unwrap();
        assert!(cache.get_entry(&comp).is_none());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn corrupted_cache_entry_fails_closed_without_panicking() {
    let dir = temp_cache_dir("corrupt");
    let cache = ProofCache::new(dir.clone());
    let spec = kani_spec();

    let src = base_sources();
    let idx = ModuleContractIndex::from_sources(&src);
    let f = idx.find_function("wire::header::decode_header").unwrap();
    let comp = ProofCache::compute_key(&idx, f, &spec);
    cache
        .put_entry(
            &comp,
            &JsonValue::object(vec![("ok", JsonValue::Bool(true))]),
        )
        .unwrap();
    assert!(cache.get_entry(&comp).is_some());

    // Tamper payload bytes without updating checksum.
    let hex = comp.proof_key.strip_prefix("sha256:").unwrap();
    let entry_path = dir.join("entries").join(format!("{hex}.json"));
    let tampered = fs::read_to_string(&entry_path)
        .unwrap()
        .replace("true", "false");
    fs::write(&entry_path, tampered).unwrap();
    assert!(
        cache.get_entry(&comp).is_none(),
        "tampered cache entry must be discarded as miss"
    );

    // Truncate to invalid JSON.
    fs::write(&entry_path, b"{\"schema_version\":1").unwrap();
    assert!(cache.get_entry(&comp).is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn turbofish_callee_contract_and_struct_attribute_edits_invalidate_cache() {
    let dir = temp_cache_dir("turbofish-attrs");
    let cache = ProofCache::new(dir.clone());
    let spec = kani_spec();

    let v1_src = r#"
#[repr(C)]
pub struct Frame {
    pub len: usize,
}

#[ensures(result >= a)]
pub fn checked_add<T>(a: usize, _tag: T) -> usize {
    a + 1
}

#[ensures(result > 0)]
pub fn decode(f: Frame) -> usize {
    checked_add::<usize>(f.len, 0)
}
"#;
    let mut s1 = BTreeMap::new();
    s1.insert("src/wire.rs".to_string(), v1_src.to_string());
    let idx1 = ModuleContractIndex::from_sources(&s1);
    let f1 = idx1.find_function("wire::decode").unwrap();
    let comp1 = ProofCache::compute_key(&idx1, f1, &spec);
    cache
        .put_entry(
            &comp1,
            &JsonValue::object(vec![("ok", JsonValue::Bool(true))]),
        )
        .unwrap();

    // 1. Callee body edit under turbofish call -> cache HIT!
    let mut s_body = BTreeMap::new();
    s_body.insert(
        "src/wire.rs".to_string(),
        v1_src.replace("a + 1", "a.wrapping_add(1)"),
    );
    let idx_body = ModuleContractIndex::from_sources(&s_body);
    let insp_body = cache.inspect(
        &idx_body,
        idx_body.find_function("wire::decode").unwrap(),
        &spec,
    );
    assert!(
        insp_body.cache_hit,
        "turbofish callee body edit should still hit cache"
    );

    // 2. Callee #[ensures] edit under turbofish call -> cache MISS!
    let mut s_ct = BTreeMap::new();
    s_ct.insert(
        "src/wire.rs".to_string(),
        v1_src.replace("#[ensures(result >= a)]", "#[ensures(result > a)]"),
    );
    let idx_ct = ModuleContractIndex::from_sources(&s_ct);
    let insp_ct = cache.inspect(
        &idx_ct,
        idx_ct.find_function("wire::decode").unwrap(),
        &spec,
    );
    assert!(
        !insp_ct.cache_hit,
        "turbofish callee contract edit MUST miss cache"
    );
    assert!(
        insp_ct
            .invalidation_reasons
            .iter()
            .any(|r| r.contains("callee_contract_changed:")),
        "reasons={:?}",
        insp_ct.invalidation_reasons
    );

    // 3. Struct attribute edit #[repr(C)] -> #[repr(packed)] -> cache MISS!
    let mut s_attr = BTreeMap::new();
    s_attr.insert(
        "src/wire.rs".to_string(),
        v1_src.replace("#[repr(C)]", "#[repr(packed)]"),
    );
    let idx_attr = ModuleContractIndex::from_sources(&s_attr);
    let insp_attr = cache.inspect(
        &idx_attr,
        idx_attr.find_function("wire::decode").unwrap(),
        &spec,
    );
    assert!(
        !insp_attr.cache_hit,
        "struct #[repr] attribute edit MUST miss cache"
    );
    assert!(
        insp_attr
            .invalidation_reasons
            .iter()
            .any(|r| r.contains("referenced_def_changed: struct") && r.contains("Frame")),
        "reasons={:?}",
        insp_attr.invalidation_reasons
    );

    let _ = fs::remove_dir_all(&dir);
}
