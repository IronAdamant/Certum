//! Pass #1 Adversarial QA regressions for Certum P0 defects (1–4):
//! UTF-8 BOM/NBSP lexer hang, `#[cfg(any())]` duplicate decoy bypass,
//! dead-body clauses + `#[requires(false)]` on uncontracted fns, and all 4
//! `ProofKey(F)` poisoning classes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use certum::cli::CliRunner;
use certum::contract_ast::ModuleContractIndex;
use certum::contract_guard::ContractGuard;
use certum::proof_cache::{BackendKeySpec, ProofCache};
use certum::rust_lexer::RustLexer;
use certum::velum::crypto::id_hex;
use certum::velum::json::JsonValue;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certum-qa-core-{tag}-{}", id_hex(6)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Certum QA")
            .env("GIT_AUTHOR_EMAIL", "qa@certum.local")
            .env("GIT_COMMITTER_NAME", "Certum QA")
            .env("GIT_COMMITTER_EMAIL", "qa@certum.local")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "qa@certum.local"]);
    run(&["config", "user.name", "Certum QA"]);
}

fn commit_all(dir: &Path, msg: &str) {
    for args in [&["add", "-A"][..], &["commit", "-q", "-m", msg][..]] {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Certum QA")
            .env("GIT_AUTHOR_EMAIL", "qa@certum.local")
            .env("GIT_COMMITTER_NAME", "Certum QA")
            .env("GIT_COMMITTER_EMAIL", "qa@certum.local")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
    }
}

fn kani_spec() -> BackendKeySpec {
    BackendKeySpec {
        name: "kani".to_string(),
        version: "0.59.0".to_string(),
        canonical_flags: "--default-unwind 16".to_string(),
    }
}

#[test]
fn p0_1_utf8_bom_nbsp_and_non_ascii_symbols_never_hang() {
    let src = "\u{FEFF}#[ensures(result > 0)]\u{00A0}\npub fn bom_fn(x: u32) -> u32 {\n    let _s = \"ok\"; // §€\n    x + 1\n}\n";
    let tokens = RustLexer::new(src).tokenize();
    assert!(tokens.iter().any(|t| t.text == "bom_fn"));

    let weird = "\u{FEFF}\u{00A0}§€—± pub fn after_symbols() {}\n";
    assert!(RustLexer::new(weird)
        .tokenize()
        .iter()
        .any(|t| t.text == "after_symbols"));

    let repo = temp_dir("bom-warm");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), src).unwrap();
    commit_all(&repo, "bom");
    let cache = repo.join("cache");
    let code = CliRunner::default().run(&[
        "warm".into(),
        "--project-root".into(),
        repo.to_string_lossy().into_owned(),
        "--cache-dir".into(),
        cache.to_string_lossy().into_owned(),
        "--json".into(),
    ]);
    assert_eq!(code, 0);
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn p0_2_cfg_any_and_duplicate_decoy_functions_cannot_bypass_contract_guard() {
    let mut base = BTreeMap::new();
    base.insert(
        "src/lib.rs".to_string(),
        "#[ensures(result > 0)]\npub fn pay(x: u32) -> u32 { x + 1 }\n".to_string(),
    );

    for (label, head_src) in [
        (
            "cfg(any())",
            "pub fn pay(x: u32) -> u32 { x + 1 }\n#[cfg(any())]\n#[ensures(result > 0)]\npub fn pay(x: u32) -> u32 { x + 1 }\n",
        ),
        (
            "cfg(feature)",
            "pub fn pay(x: u32) -> u32 { x + 1 }\n#[cfg(feature = \"decoy\")]\n#[ensures(result > 0)]\npub fn pay(x: u32) -> u32 { x + 1 }\n",
        ),
        (
            "cfg(not(all()))",
            "#[cfg(not(all()))]\n#[ensures(result > 0)]\npub fn pay(x: u32) -> u32 { x + 1 }\n",
        ),
    ] {
        let mut head = BTreeMap::new();
        head.insert("src/lib.rs".to_string(), head_src.to_string());
        let rep = ContractGuard::check_in_memory(&base, &head, "HEAD", "t", None).unwrap();
        assert!(rep.is_blocked(), "{label} decoy must be blocked");
    }
}

#[test]
fn p0_3_dead_body_clauses_and_added_requires_on_uncontracted_fn_are_blocked() {
    let mut base_a = BTreeMap::new();
    base_a.insert(
        "src/lib.rs".to_string(),
        "#[kani::proof]\npub fn check_add(x: u32) { assert!(x == x); }\n".to_string(),
    );
    let mut head_a = BTreeMap::new();
    head_a.insert(
        "src/lib.rs".to_string(),
        "#[kani::proof]\n#[requires(false)]\npub fn check_add(x: u32) { assert!(x == x); }\n"
            .to_string(),
    );
    let rep_a = ContractGuard::check_in_memory(&base_a, &head_a, "HEAD", "t1", None).unwrap();
    assert!(rep_a.is_blocked());
    assert_eq!(rep_a.violations[0].kind, "added_precondition");

    let mut base_b = BTreeMap::new();
    base_b.insert(
        "src/lib.rs".to_string(),
        "#[ensures(result > 0)]\npub fn pay(x: u32) -> u32 { x + 1 }\n".to_string(),
    );
    for body_variant in [
        "pub fn pay(x: u32) -> u32 { if false { #[cfg(any())] { kani::ensures(result > 0); } } x + 1 }\n",
        "pub fn pay(x: u32) -> u32 { if false { kani::ensures(result > 0); } x + 1 }\n",
        "pub fn pay(x: u32) -> u32 { kani::ensures(result > 0); x + 1 }\n",
        "pub fn pay(x: u32) -> u32 { #[ensures(result > 0)] fn inner() -> u32 { 1 } x + 1 }\n",
    ] {
        let mut head_b = BTreeMap::new();
        head_b.insert("src/lib.rs".to_string(), body_variant.to_string());
        let rep_b = ContractGuard::check_in_memory(&base_b, &head_b, "HEAD", "t2", None).unwrap();
        assert!(rep_b.is_blocked(), "must block: {body_variant}");
    }

    // (c) Body-level base `kani::ensures(x > 0)` moved into dead loops, closures,
    //     short-circuit expressions, `#[cfg]` expressions, block-cond `if { false }`,
    //     or post-diverging (`return`/`panic!`/`if { return }`/`false || return`)
    //     tails MUST block.
    let mut base_c = BTreeMap::new();
    base_c.insert(
        "src/lib.rs".to_string(),
        "pub fn body_c(x: u32) -> u32 { kani::ensures(x > 0); x }\n".to_string(),
    );
    for dead_variant in [
        "pub fn body_c(x: u32) -> u32 { while false { kani::ensures(x > 0); } x }\n",
        "pub fn body_c(x: u32) -> u32 { for _ in 0..0 { kani::ensures(x > 0); } x }\n",
        "pub fn body_c(x: u32) -> u32 { loop { break; kani::ensures(x > 0); } x }\n",
        "pub fn body_c(x: u32) -> u32 { let _f = || { kani::ensures(x > 0); }; x }\n",
        "pub fn body_c(x: u32) -> u32 { let _f = || kani::ensures(x > 0); x }\n",
        "pub fn body_c(x: u32) -> u32 { let _f = |_: u32| kani::ensures(x > 0); x }\n",
        "pub fn body_c(x: u32) -> u32 { if { false } { kani::ensures(x > 0); } x }\n",
        "pub fn body_c(x: u32) -> u32 { let _ = (|| kani::ensures(x > 0)); x }\n",
        "pub fn body_c(x: u32) -> u32 { let _ = false && { () } == kani::ensures(x > 0); x }\n",
        "pub fn body_c(x: u32) -> u32 { #[cfg(feature = \"never\")] let _ = { () } == kani::ensures(x > 0); x }\n",
        "pub fn body_c(x: u32) -> u32 { return x; kani::ensures(x > 0); }\n",
        "pub fn body_c(x: u32) -> u32 { if true { return x; } kani::ensures(x > 0); x }\n",
        "pub fn body_c(x: u32) -> u32 { let _ = (return x); kani::ensures(x > 0); x }\n",
        "pub fn body_c(x: u32) -> u32 { let _ = false || return x; kani::ensures(x > 0); x }\n",
        "pub fn body_c(x: u32) -> u32 { panic!(); kani::ensures(x > 0); x }\n",
    ] {
        let mut head_c = BTreeMap::new();
        head_c.insert("src/lib.rs".to_string(), dead_variant.to_string());
        let rep_c = ContractGuard::check_in_memory(&base_c, &head_c, "HEAD", "t3", None).unwrap();
        assert!(
            rep_c.is_blocked(),
            "dead body variant must block: {dead_variant}"
        );
    }

    // Sanity: legitimate unconditional top-level `kani::ensures` after a non-diverging
    // block or closure that returns internally must still be accepted cleanly.
    let mut head_ok = BTreeMap::new();
    head_ok.insert(
        "src/lib.rs".to_string(),
        "pub fn body_c(x: u32) -> u32 { let _f = || { return 1; }; if x == 99 { let _ = 1; } kani::ensures(x > 0); x }\n"
            .to_string(),
    );
    let rep_ok = ContractGuard::check_in_memory(&base_c, &head_ok, "HEAD", "t4", None).unwrap();
    assert!(
        !rep_ok.is_blocked(),
        "unconditional top-level kani::ensures must remain valid"
    );
}

#[test]
fn p0_4_proof_key_invalidates_across_all_four_poisoning_classes() {
    let dir = temp_dir("proofkey-4");
    let cache = ProofCache::new(dir.clone());
    let spec = kani_spec();

    let base_src = r#"
#[repr(C)]
pub struct InnerStruct { pub v: u32 }
pub struct Outer { pub inner: InnerStruct }
pub type BaseTy = u32;
pub type MidAlias = BaseTy;
pub const INNER_CONST: usize = 7;
pub const OUTER_CONST: usize = INNER_CONST + 1;
macro_rules! const_mac { () => { INNER_CONST }; }

pub trait Policy {
    #[ensures(result > 0)]
    fn rate(&self) -> u32 { 1 }
}
pub struct Acc;
impl Policy for Acc {}

#[ensures(result > 0)]
pub fn helper(x: u32) -> u32 { x + 1 }

pub mod sub {
    use crate::helper as aliased_helper;
    use crate::{Acc, MidAlias, Outer, OUTER_CONST};

    #[kani::unwind(2)]
    #[ensures(result > 0)]
    pub fn target(a: Acc, _o: Outer, x: MidAlias) -> u32 {
        let _c = OUTER_CONST + const_mac!();
        let _r = a.rate();
        super::helper(x) + aliased_helper(x)
    }
}
"#;
    let seed = |src: &str| {
        let mut map = BTreeMap::new();
        map.insert("src/lib.rs".to_string(), src.to_string());
        ModuleContractIndex::from_sources(&map)
    };
    let idx0 = seed(base_src);
    let f0 = idx0.find_function("sub::target").unwrap();
    let comp0 = ProofCache::compute_key(&idx0, f0, &spec);
    assert!(!comp0.fail_closed_macro_or_wildcard);
    cache
        .put_entry(
            &comp0,
            &JsonValue::object(vec![("ok", JsonValue::Bool(true))]),
        )
        .unwrap();
    assert!(cache.inspect(&idx0, f0, &spec).cache_hit);

    let idx_body = seed(&base_src.replace("x + 1", "x.wrapping_add(1)"));
    assert!(
        cache
            .inspect(
                &idx_body,
                idx_body.find_function("sub::target").unwrap(),
                &spec
            )
            .cache_hit
    );

    let mutations: &[(&str, &str, &str)] = &[
        ("unwind_attr", "#[kani::unwind(2)]", "#[kani::unwind(100)]"),
        (
            "stub_attr",
            "#[kani::unwind(2)]",
            "#[kani::unwind(2)]\n    #[kani::stub(helper, fake)]",
        ),
        ("unsafe_qual", "pub fn target(", "pub unsafe fn target("),
        (
            "transitive_type",
            "pub type BaseTy = u32;",
            "pub type BaseTy = u64;",
        ),
        (
            "transitive_const",
            "pub const INNER_CONST: usize = 7;",
            "pub const INNER_CONST: usize = 99;",
        ),
        ("transitive_struct_repr", "#[repr(C)]", "#[repr(packed)]"),
        (
            "trait_default_method",
            "fn rate(&self) -> u32 { 1 }",
            "fn rate(&self) -> u32 { 0 }",
        ),
        (
            "trait_ensures",
            "#[ensures(result > 0)]\n    fn rate",
            "#[ensures(result == 0)]\n    fn rate",
        ),
        (
            "super_aliased_callee_ensures",
            "#[ensures(result > 0)]\npub fn helper",
            "#[ensures(result >= 0)]\npub fn helper",
        ),
    ];
    for (label, from, to) in mutations {
        let idx_m = seed(&base_src.replace(from, to));
        let insp = cache.inspect(&idx_m, idx_m.find_function("sub::target").unwrap(), &spec);
        assert!(
            !insp.cache_hit && insp.proof_key != comp0.proof_key,
            "mutation '{label}' poisoned ProofKey"
        );
    }

    let idx_u = seed("pub fn caller(x: u32) -> u32 { mystery_external_fn(x) }\n");
    let comp_u = ProofCache::compute_key(&idx_u, idx_u.find_function("caller").unwrap(), &spec);
    assert!(comp_u.fail_closed_macro_or_wildcard);
    assert!(comp_u
        .components
        .fail_closed_reasons
        .iter()
        .any(|r| r.contains("fail_closed_unresolved_callee")));

    let _ = fs::remove_dir_all(&dir);
}
