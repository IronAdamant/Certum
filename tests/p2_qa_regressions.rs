//! Pass #2 Adversarial QA regressions for Certum (`C-P2-1`..`C-P2-7`):
//! - C-P2-1: Raw-identifier (`r#...`) attribute, `cfg_attr`, `external_body`, and `kani::assume`.
//! - C-P2-2: Enclosing `mod`/`impl`/`#![cfg]` propagation and newly added/changed `cfg_attrs`.
//! - C-P2-3: `while true {}`, `use` aliases, local `macro_rules!`, `trait` methods, `verus!(...)`, `include!()`/`#[path]`.
//! - C-P2-4: `ProofKey(F)` invalidation on `Cargo.toml`/`build.rs`/`impl` generic bounds + `Wrap::calc` qual_name.
//! - C-P2-5: `--cache-dir` / `CERTUM_CACHE_DIR` rejection of `.sigillum`/`.git`/DOS/ADS/junctions.
//! - C-P2-6: MCP `unlock_payload`/`unlock_sig` root confinement (no existence oracle), ancestor junctions, 64 KiB cap.
//! - C-P2-7: MCP `classify_err` maps `RootError::UnsafePath` (`CONIN$`) to `PolicyDenied`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use certum::cli::CliRunner;
use certum::contract_ast::{IndexLoadOutcome, ModuleContractIndex};
use certum::contract_guard::{ContractGuard, UnlockRequest};
use certum::mcp::CertumMcpHandler;
use certum::path_guard::{PathGuard, MAX_UNLOCK_FILE_BYTES};
use certum::proof_cache::{BackendKeySpec, ProofCache};
use certum::sigillum_unlock::SigillumUnlock;
use certum::velum::crypto::id_hex;
use certum::velum::json::JsonValue;
use certum::velum::mcp::{handle_jsonrpc_line, Access};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certum-p2-{tag}-{}", id_hex(6)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Certum P2")
        .env("GIT_AUTHOR_EMAIL", "p2@certum.local")
        .env("GIT_COMMITTER_NAME", "Certum P2")
        .env("GIT_COMMITTER_EMAIL", "p2@certum.local")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "git {:?} failed", args);
}

fn init_git_repo(dir: &Path) {
    run_git(dir, &["init", "-q"]);
    run_git(dir, &["config", "user.email", "p2@certum.local"]);
    run_git(dir, &["config", "user.name", "Certum P2"]);
}

fn commit_all(dir: &Path, msg: &str) {
    run_git(dir, &["add", "-A"]);
    run_git(dir, &["commit", "-q", "-m", msg]);
}

fn kani_spec() -> BackendKeySpec {
    BackendKeySpec {
        name: "kani".to_string(),
        version: "0.59.0".to_string(),
        canonical_flags: "--default-unwind 16".to_string(),
    }
}

fn make_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

fn map_lib(src: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("src/lib.rs".to_string(), src.to_string());
    m
}

fn mcp_call(handler: &CertumMcpHandler, tool: &str, args: Vec<(&str, JsonValue)>) -> String {
    let req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(1)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str(tool.into())),
                ("arguments", JsonValue::object(args)),
            ]),
        ),
    ]);
    handle_jsonrpc_line(handler, Access::ReadOnly, &req.to_json_string()).unwrap()
}

#[test]
fn c_p2_1_raw_ident_attrs_and_assume_blocked() {
    let base = map_lib("#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n");
    for (label, head_src) in [
        (
            "r#cfg_attr_requires",
            "#[r#cfg_attr(all(), requires(false))]\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
        ),
        (
            "r#requires",
            "#[r#requires(false)]\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
        ),
        (
            "r#cfg_r#any_decoy",
            "pub fn f(x: u32) -> u32 { x + 1 }\n#[r#cfg(r#any())]\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
        ),
    ] {
        let rep = ContractGuard::check_in_memory(&base, &map_lib(head_src), "HEAD", "t", None)
            .unwrap();
        assert!(rep.is_blocked(), "{label} must block");
    }

    for (label, src, kind) in [
        (
            "verifier::r#external_body",
            "#[verifier::r#external_body]\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
            "external_body",
        ),
        (
            "kani::r#assume",
            "#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { kani::r#assume(false); x + 1 }\n",
            "kani_assume",
        ),
    ] {
        let idx = ModuleContractIndex::from_sources(&map_lib(src));
        assert!(
            idx.all_assumed_sites().iter().any(|s| s.kind == kind),
            "{label} must emit {kind}"
        );
    }

    // Raw-identifier variable `r#loop` must NOT falsely count as diverging `loop`.
    let base_body = map_lib("pub fn g(x: u32) -> u32 { kani::ensures(x > 0); x }\n");
    let head_ok =
        map_lib("pub fn g(x: u32) -> u32 { let r#loop = 1; kani::ensures(x > 0); x + r#loop }\n");
    assert!(
        !ContractGuard::check_in_memory(&base_body, &head_ok, "HEAD", "t", None)
            .unwrap()
            .is_blocked()
    );
}

#[test]
fn c_p2_2_cfg_gating_on_fn_mod_impl_inner_and_outline_mod_blocked() {
    let base_fn = map_lib("#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n");
    for (label, head_src) in [
        (
            "fn_cfg_feature",
            "#[cfg(feature = \"never_enabled\")]\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
        ),
        (
            "fn_cfg_attr_cfg",
            "#[cfg_attr(all(), cfg(feature = \"never\"))]\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
        ),
        (
            "file_inner_cfg",
            "#![cfg(feature = \"never\")]\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
        ),
    ] {
        let rep = ContractGuard::check_in_memory(&base_fn, &map_lib(head_src), "HEAD", "t", None)
            .unwrap();
        assert!(rep.is_blocked(), "{label} must block");
    }

    // Always-true #[cfg(all())] must stay clean.
    let head_all =
        map_lib("#[cfg(all())]\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n");
    assert!(
        !ContractGuard::check_in_memory(&base_fn, &head_all, "HEAD", "t", None)
            .unwrap()
            .is_blocked()
    );

    let base_mod =
        map_lib("pub mod m { #[ensures(result > 0)] pub fn f(x: u32) -> u32 { x + 1 } }\n");
    let head_mod = map_lib("#[cfg(feature = \"never\")]\npub mod m { #[ensures(result > 0)] pub fn f(x: u32) -> u32 { x + 1 } }\n");
    assert!(
        ContractGuard::check_in_memory(&base_mod, &head_mod, "HEAD", "t", None)
            .unwrap()
            .is_blocked()
    );

    let base_impl =
        map_lib("pub struct S;\nimpl S { #[ensures(result > 0)] pub fn f(&self) -> u32 { 1 } }\n");
    let head_impl = map_lib("pub struct S;\n#[cfg(feature = \"never\")]\nimpl S { #[ensures(result > 0)] pub fn f(&self) -> u32 { 1 } }\n");
    assert!(
        ContractGuard::check_in_memory(&base_impl, &head_impl, "HEAD", "t", None)
            .unwrap()
            .is_blocked()
    );

    // Outline `mod sub;` gated by `#[cfg(feature = "never")]`.
    let mut base_out = map_lib("pub mod sub;\n");
    base_out.insert(
        "src/sub.rs".into(),
        "#[ensures(result > 0)]\npub fn f() -> u32 { 1 }\n".into(),
    );
    let mut head_out = base_out.clone();
    head_out.insert(
        "src/lib.rs".into(),
        "#[cfg(feature = \"never\")]\npub mod sub;\n".into(),
    );
    assert!(
        ContractGuard::check_in_memory(&base_out, &head_out, "HEAD", "t", None)
            .unwrap()
            .is_blocked()
    );
}

#[test]
fn c_p2_3_while_aliases_macros_traits_verus_and_includes_blocked() {
    // 1. while true {} before kani::ensures
    let base_w = map_lib("pub fn f(x: u32) -> u32 { kani::ensures(x > 0); x }\n");
    let head_w = map_lib("pub fn f(x: u32) -> u32 { while true {} kani::ensures(x > 0); x }\n");
    assert!(
        ContractGuard::check_in_memory(&base_w, &head_w, "HEAD", "t", None)
            .unwrap()
            .is_blocked()
    );

    // 2. use aliases for kani::assume and kani::requires (module & body scope)
    let base_a = map_lib("#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n");
    for head_a_src in [
        "use kani::assume as ka;\nuse kani::requires as kr;\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { ka(false); kr(false); x + 1 }\n",
        "#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { use kani::{assume as ka, requires as kr}; ka(false); kr(false); x + 1 }\n",
    ] {
        let hm = map_lib(head_a_src);
        let rep = ContractGuard::check_in_memory(&base_a, &hm, "HEAD", "t", None).unwrap();
        assert!(rep.is_blocked(), "use-alias requires must block");
        let idx = ModuleContractIndex::from_sources(&hm);
        assert!(idx.all_assumed_sites().iter().any(|s| s.kind == "kani_assume"));
    }

    // 3. Local macro_rules! smuggling kani::assume + kani::requires & unresolvable external macro
    let head_mac = map_lib(
        "macro_rules! sneak { () => { kani::assume(false); kani::requires(false); }; }\n\
         #[ensures(result > 0)]\npub fn f(x: u32) -> u32 { sneak!(); x + 1 }\n",
    );
    assert!(
        ContractGuard::check_in_memory(&base_a, &head_mac, "HEAD", "t", None)
            .unwrap()
            .is_blocked()
    );
    assert!(ModuleContractIndex::from_sources(&head_mac)
        .all_assumed_sites()
        .iter()
        .any(|s| s.kind == "kani_assume"));

    let head_ext_mac =
        map_lib("#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { external_sneak!(); x + 1 }\n");
    assert!(
        ContractGuard::check_in_memory(&base_a, &head_ext_mac, "HEAD", "t", None)
            .unwrap()
            .is_blocked()
    );

    // 4. Trait methods (both default body & bodiless signature)
    let base_tr = map_lib(
        "pub trait Spec {\n\
           #[ensures(ret > 0)]\n\
           fn check(&self, x: u32) -> u32 { x + 1 }\n\
           #[ensures(ret > 0)]\n\
           fn req_only(&self) -> u32;\n\
         }\n",
    );
    let head_tr = map_lib(
        "pub trait Spec {\n\
           fn check(&self, x: u32) -> u32 { kani::assume(false); x + 1 }\n\
           fn req_only(&self) -> u32;\n\
         }\n",
    );
    let rep_tr = ContractGuard::check_in_memory(&base_tr, &head_tr, "HEAD", "t", None).unwrap();
    assert!(rep_tr.is_blocked());
    assert!(rep_tr.violations.len() >= 2);
    assert!(ModuleContractIndex::from_sources(&head_tr)
        .all_assumed_sites()
        .iter()
        .any(|s| s.kind == "kani_assume"));

    // 5. verus!(...) and verus![...]
    let base_v = map_lib("verus!( #[ensures(r > 0)] pub fn vf(x: u64) -> u64 { x + 1 } );\n");
    let head_v = map_lib("verus![ pub fn vf(x: u64) -> u64 { assume(false); x + 1 } ];\n");
    assert!(
        ContractGuard::check_in_memory(&base_v, &head_v, "HEAD", "t", None)
            .unwrap()
            .is_blocked()
    );
    assert!(ModuleContractIndex::from_sources(&head_v)
        .all_assumed_sites()
        .iter()
        .any(|s| s.kind == "verus_assume"));

    // 6. include!("real.inc") & #[path = "real.inc"] mod m; fail closed
    for inc_src in [
        "include!(\"real.inc\");\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
        "#[path = \"real.inc\"]\nmod m;\n#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
        "#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { include!(\"real.inc\"); x + 1 }\n",
    ] {
        let hm = map_lib(inc_src);
        let rep = ContractGuard::check_in_memory(&base_a, &hm, "HEAD", "t", None).unwrap();
        assert!(rep.is_blocked(), "opaque include/path must block: {inc_src}");
        let idx = ModuleContractIndex::from_sources(&hm);
        assert!(!idx.all_assumed_sites().is_empty());
        let comp = ProofCache::compute_key(&idx, idx.find_function("f").unwrap(), &kani_spec());
        assert!(comp.fail_closed_macro_or_wildcard);
    }
}

#[test]
fn c_p2_4_proof_key_hashes_cargo_toml_build_rs_impl_bounds_and_fixes_qual_name() {
    let repo = temp_dir("proofkey-cfg");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    let cargo_v1 = "[package]\nname = \"w\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\ndefault = [\"safe\"]\nsafe = []\n";
    let build_v1 = "fn main() { println!(\"cargo:rustc-cfg=mode_a\"); }\n";
    let lib_v1 = "pub trait Bound {}\npub struct Wrap<T>(pub T);\nimpl<T: Bound> Wrap<T> {\n  pub fn calc(&self) -> u32 {\n    #[cfg(feature = \"safe\")] { 1 }\n    #[cfg(not(feature = \"safe\"))] { 0 }\n  }\n}\n";
    fs::write(repo.join("Cargo.toml"), cargo_v1).unwrap();
    fs::write(repo.join("build.rs"), build_v1).unwrap();
    fs::write(repo.join("src/lib.rs"), lib_v1).unwrap();
    commit_all(&repo, "init");

    let spec = kani_spec();
    let load_key = |r: &Path| {
        let IndexLoadOutcome::Ready(idx) = ModuleContractIndex::index_repo(r, false, None).unwrap()
        else {
            panic!("expected Ready");
        };
        let f = idx.find_function("calc").unwrap();
        (f.qual_name.clone(), ProofCache::compute_key(&idx, f, &spec))
    };

    let (q0, k0) = load_key(&repo);
    assert_eq!(
        q0, "Wrap::calc",
        "generic impl qual_name must be Wrap::calc"
    );

    // 1. Flip feature in Cargo.toml -> ProofKey MUST change
    fs::write(
        repo.join("Cargo.toml"),
        cargo_v1.replace("[\"safe\"]", "[]"),
    )
    .unwrap();
    let (_, k_cargo) = load_key(&repo);
    assert_ne!(k_cargo.proof_key, k0.proof_key);
    fs::write(repo.join("Cargo.toml"), cargo_v1).unwrap();

    // 2. Edit build.rs -> ProofKey MUST change
    fs::write(repo.join("build.rs"), build_v1.replace("mode_a", "mode_b")).unwrap();
    let (_, k_build) = load_key(&repo);
    assert_ne!(k_build.proof_key, k0.proof_key);
    fs::write(repo.join("build.rs"), build_v1).unwrap();

    // 3. Drop `T: Bound` from generic impl -> ProofKey MUST change
    fs::write(
        repo.join("src/lib.rs"),
        lib_v1.replace("impl<T: Bound>", "impl<T>"),
    )
    .unwrap();
    let (q_drop, k_bound) = load_key(&repo);
    assert_eq!(q_drop, "Wrap::calc");
    assert_ne!(k_bound.proof_key, k0.proof_key);

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn c_p2_5_cache_dir_rejects_sigillum_git_dos_ads_and_junctions() {
    let repo = temp_dir("cache-guard");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join(".sigillum")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    commit_all(&repo, "init");

    let outside = temp_dir("cache-junc-target");
    let junc = repo.join("cache_junc");
    let linked = make_dir_link(&outside, &junc);

    let mut bad_dirs: Vec<String> = vec![
        repo.join(".sigillum").to_string_lossy().into_owned(),
        format!("{}/.sigillum.", repo.display()),
        format!("{}/.sigillum ", repo.display()),
        repo.join(".git").to_string_lossy().into_owned(),
        repo.join(".git/hooks").to_string_lossy().into_owned(),
        "CONIN$".to_string(),
        r"\\?\CON".to_string(),
        format!("{}/cache:stream", repo.display()),
    ];
    if linked {
        bad_dirs.push(junc.to_string_lossy().into_owned());
    }

    for bad in &bad_dirs {
        let code = CliRunner::default().run(&[
            "warm".into(),
            "--project-root".into(),
            repo.to_string_lossy().into_owned(),
            "--cache-dir".into(),
            bad.clone(),
            "--json".into(),
        ]);
        assert_ne!(code, 0, "--cache-dir {bad} MUST be rejected");
    }
    assert!(!repo.join(".sigillum/index_meta.json").exists());
    assert!(!repo.join(".git/index_meta.json").exists());

    if linked {
        let _ = fs::remove_dir(&junc);
    }
    let _ = fs::remove_dir_all(&outside);
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn c_p2_6_and_7_mcp_unlock_confinement_size_cap_and_policy_denied() {
    let repo = temp_dir("mcp-unlock-p2");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    let v1 = "#[ensures(result > 0)]\npub fn pay(x: u32) -> u32 { x + 1 }\n";
    let v2 = "pub fn pay(x: u32) -> u32 { x + 1 }\n";
    fs::write(repo.join("src/lib.rs"), v1).unwrap();
    commit_all(&repo, "init");
    fs::write(repo.join("src/lib.rs"), v2).unwrap();

    let handler = CertumMcpHandler::default();
    let root_s = repo.to_string_lossy().into_owned();

    // C-P2-6 (a): Out-of-root existing vs nonexistent host files return identical policy_denied error (no oracle).
    let (existing_host, missing_host) = if cfg!(windows) {
        (r"C:\Windows\win.ini", r"C:\Windows\nonexistent_xyz_999.ini")
    } else {
        ("/etc/hosts", "/nonexistent_xyz_999_certum")
    };
    let resp_exist = mcp_call(
        &handler,
        "certum_check_contracts",
        vec![
            ("project_root", JsonValue::Str(root_s.clone())),
            ("unlock_payload", JsonValue::Str(existing_host.into())),
            ("unlock_sig", JsonValue::Str(existing_host.into())),
        ],
    );
    let resp_miss = mcp_call(
        &handler,
        "certum_check_contracts",
        vec![
            ("project_root", JsonValue::Str(root_s.clone())),
            ("unlock_payload", JsonValue::Str(missing_host.into())),
            ("unlock_sig", JsonValue::Str(missing_host.into())),
        ],
    );
    assert!(resp_exist.contains("policy_denied"), "resp={resp_exist}");
    assert_eq!(resp_exist, resp_miss, "must not leak host file existence");

    // C-P2-6 (b): Ancestor junction and >64 KiB payload both rejected.
    let outside = temp_dir("unlock-junc-out");
    fs::write(outside.join("p.txt"), "spec-unlock-v1\n").unwrap();
    let junc = repo.join("link_dir");
    if make_dir_link(&outside, &junc) {
        let linked_p = junc.join("p.txt");
        let resp_j = mcp_call(
            &handler,
            "certum_check_contracts",
            vec![
                ("project_root", JsonValue::Str(root_s.clone())),
                (
                    "unlock_payload",
                    JsonValue::Str(linked_p.to_string_lossy().into_owned()),
                ),
                (
                    "unlock_sig",
                    JsonValue::Str(linked_p.to_string_lossy().into_owned()),
                ),
            ],
        );
        assert!(resp_j.contains("policy_denied"), "resp={resp_j}");
        assert!(PathGuard::check_regular_no_traversal(&linked_p, "unlock_payload", None).is_err());
        let _ = fs::remove_dir(&junc);
    }

    let huge = repo.join("huge.txt");
    fs::write(&huge, vec![b'A'; (MAX_UNLOCK_FILE_BYTES + 64) as usize]).unwrap();
    let req = UnlockRequest {
        payload_path: &huge,
        sig_path: &huge,
        signers_override: None,
    };
    let err = SigillumUnlock::verify(&req, &[], &BTreeMap::new(), &BTreeMap::new()).unwrap_err();
    assert!(err.contains("maximum allowed size"), "err={err}");

    // C-P2-7: UnsafePath (`CONIN$`) maps to PolicyDenied, NOT InvalidParams.
    let resp_dev = mcp_call(
        &handler,
        "certum_ready",
        vec![
            ("project_root", JsonValue::Str("CONIN$".into())),
            ("allow_home_root", JsonValue::Bool(true)),
        ],
    );
    assert!(
        resp_dev.contains("policy_denied"),
        "CONIN$ must map to policy_denied, got: {resp_dev}"
    );

    let _ = fs::remove_dir_all(&outside);
    let _ = fs::remove_dir_all(&repo);
}
