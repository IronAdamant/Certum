//! Meta-Adversarial Review #1 regressions for Certum:
//! - MR1-4: True OS account home (USERPROFILE/HOME/SystemRoot spoofing) + full
//!   ancestor symlink/NTFS-junction rejection from home to `allowed_signers`.
//! - MR1-6: Ephemeral `GIT_OBJECT_DIRECTORY` + `GIT_ALTERNATE_OBJECT_DIRECTORIES`
//!   so read-only scans/provenance stamping NEVER write to `.git/objects/`.
//! - MR1-8: `certum-mcp` `-h`/`--help`, `-V`/`--version`, and unknown-arg rejection.
//! - MR1-10: Recursive `#[cfg_attr]` unwrapping (fail-closed at depth > 8),
//!   body-statement `#[cfg_attr]` conditional gating, and conservative diverging
//!   guards (`loop {}`, `assert!(false)`, `kani::assume(false)`, `?`, calls).
//! - MR1-11: Clamped `wait_ms` + `Instant::checked_add` (`u64::MAX`/`i64::MAX`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use certum::cli::CliRunner;
use certum::contract_ast::ModuleContractIndex;
use certum::contract_guard::ContractGuard;
use certum::mcp::CertumMcpHandler;
use certum::proof_cache::ProofCache;
use certum::receipt::ProofReceipt;
use certum::sigillum_trust::SigillumTrustRoot;
use certum::sigillum_unlock::{SigillumUnlock, UNLOCK_MAGIC, UNLOCK_NAMESPACE};
use certum::velum::crypto::id_hex;
use certum::velum::json::JsonValue;
use certum::velum::mcp::{handle_jsonrpc_line, Access};
use certum::velum::stamp::{hash, Scheme};
use certum::verify_service::{ServiceOutcome, VerifyService};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certum-mr1-{tag}-{}", id_hex(6)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Certum MR1")
        .env("GIT_AUTHOR_EMAIL", "mr1@certum.local")
        .env("GIT_COMMITTER_NAME", "Certum MR1")
        .env("GIT_COMMITTER_EMAIL", "mr1@certum.local")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "git {:?} failed", args);
}

fn init_git_repo(dir: &Path) {
    run_git(dir, &["init", "-q"]);
    run_git(dir, &["config", "user.email", "mr1@certum.local"]);
    run_git(dir, &["config", "user.name", "Certum MR1"]);
}

fn commit_all(dir: &Path, msg: &str) {
    run_git(dir, &["add", "-A"]);
    run_git(
        dir,
        &[
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "commit",
            "-q",
            "-m",
            msg,
        ],
    );
}

fn make_link(target: &Path, link: &Path, is_dir: bool) -> bool {
    #[cfg(windows)]
    {
        if !is_dir && std::os::windows::fs::symlink_file(target, link).is_ok() {
            return true;
        }
        let mut args = vec!["/C", "mklink"];
        if is_dir {
            args.push("/J");
        }
        let l = link.to_string_lossy().into_owned();
        let t = target.to_string_lossy().into_owned();
        args.push(&l);
        args.push(&t);
        Command::new("cmd")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(unix)]
    {
        let _ = is_dir;
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

fn snapshot_tree_files(dir: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.insert(p.strip_prefix(dir).unwrap_or(&p).to_path_buf());
            }
        }
    }
    out
}

#[test]
fn mr1_4_env_spoofing_cannot_bypass_unlock_and_ancestors_reject_links() {
    let true_home = SigillumUnlock::os_account_home_dir().expect("OS account home dir");
    assert!(true_home.is_absolute(), "{}", true_home.display());

    // 1. Subprocess USERPROFILE / HOME / SystemRoot spoofing attack.
    let sandbox = temp_dir("mr1-4-spoof");
    let repo = sandbox.join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    init_git_repo(&repo);
    let v1 = "#[ensures(result > 0)]\npub fn pay(x: u32) -> u32 { x + 1 }\n";
    let v2 = "pub fn pay(x: u32) -> u32 { x + 1 }\n";
    fs::write(repo.join("src/lib.rs"), v1).unwrap();
    commit_all(&repo, "base");
    fs::write(repo.join("src/lib.rs"), v2).unwrap();

    let fake_home = sandbox.join("fake_home");
    let fake_sigillum = fake_home.join(".config").join("sigillum");
    fs::create_dir_all(&fake_sigillum).unwrap();
    let key_path = sandbox.join("attacker_ed25519");
    let ssh_keygen = SigillumTrustRoot::find_ssh_keygen().expect("OS ssh-keygen");
    let gen = Command::new(&ssh_keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(gen.status.success(), "ssh-keygen keygen failed");
    let pub_key = fs::read_to_string(key_path.with_extension("pub")).unwrap();
    fs::write(
        fake_sigillum.join("allowed_signers"),
        format!("attacker@local {}", pub_key.trim()),
    )
    .unwrap();

    let before_s = hash(v1.as_bytes(), Scheme::C1).unwrap();
    let after_s = hash(v2.as_bytes(), Scheme::C1).unwrap();
    let payload_path = sandbox.join("unlock.txt");
    let payload = format!(
        "{UNLOCK_MAGIC}\naction: modify\npath: src/lib.rs\nbefore: {before_s}\nafter: {after_s}\nreason: \"spoofed\"\n"
    );
    fs::write(&payload_path, &payload).unwrap();
    let sign = Command::new(&ssh_keygen)
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", UNLOCK_NAMESPACE])
        .arg(&payload_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(sign.status.success(), "ssh-keygen sign failed");
    let sig_path = sandbox.join("unlock.txt.sig");

    let out = Command::new(env!("CARGO_BIN_EXE_certum"))
        .args(["check-contracts", "--project-root"])
        .arg(&repo)
        .arg("--unlock-payload")
        .arg(&payload_path)
        .arg("--unlock-sig")
        .arg(&sig_path)
        .arg("--json")
        .env("USERPROFILE", &fake_home)
        .env("HOME", &fake_home)
        .env("HOMEDRIVE", "Z:")
        .env("HOMEPATH", r"\fake")
        .env("SystemRoot", sandbox.join("fake_windows"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "spoofed USERPROFILE/HOME must NOT unlock contract weakening: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = JsonValue::parse(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(
        parsed.get("status").and_then(JsonValue::as_str),
        Some("contract_weakening_blocked")
    );
    assert_eq!(
        parsed
            .get("sigillum_unlock_verified")
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    // 2. Full ancestor check: home itself, .config, .config/sigillum, and leaf allowed_signers.
    let real_home = sandbox.join("real_home");
    let real_sig_dir = real_home.join(".config").join("sigillum");
    fs::create_dir_all(&real_sig_dir).unwrap();
    fs::write(real_sig_dir.join("allowed_signers"), "ok\n").unwrap();
    assert!(SigillumUnlock::resolve_allowed_signers_under_home(&real_home).is_ok());

    let home_link = sandbox.join("home_junction");
    assert!(make_link(&real_home, &home_link, true));
    let err_home = SigillumUnlock::resolve_allowed_signers_under_home(&home_link).unwrap_err();
    assert!(
        err_home.contains("symlink") || err_home.contains("reparse"),
        "{err_home}"
    );

    let cfg_host = sandbox.join("cfg_host");
    fs::create_dir_all(&cfg_host).unwrap();
    assert!(make_link(
        &real_home.join(".config"),
        &cfg_host.join(".config"),
        true
    ));
    let err_cfg = SigillumUnlock::resolve_allowed_signers_under_home(&cfg_host).unwrap_err();
    assert!(
        err_cfg.contains("symlink") || err_cfg.contains("reparse"),
        "{err_cfg}"
    );

    let sig_host = sandbox.join("sig_host");
    fs::create_dir_all(sig_host.join(".config")).unwrap();
    assert!(make_link(
        &real_sig_dir,
        &sig_host.join(".config").join("sigillum"),
        true
    ));
    let err_sig = SigillumUnlock::resolve_allowed_signers_under_home(&sig_host).unwrap_err();
    assert!(
        err_sig.contains("symlink") || err_sig.contains("reparse"),
        "{err_sig}"
    );

    let leaf_host = sandbox.join("leaf_host");
    let leaf_dir = leaf_host.join(".config").join("sigillum");
    fs::create_dir_all(&leaf_dir).unwrap();
    if make_link(
        &real_sig_dir.join("allowed_signers"),
        &leaf_dir.join("allowed_signers"),
        false,
    ) {
        let err_leaf = SigillumUnlock::resolve_allowed_signers_under_home(&leaf_host).unwrap_err();
        assert!(
            err_leaf.contains("symlink") || err_leaf.contains("reparse"),
            "{err_leaf}"
        );
    }

    let _ = fs::remove_dir_all(&sandbox);
}

#[test]
fn mr1_6_provenance_and_read_only_checks_never_pollute_git_objects() {
    let repo = temp_dir("mr1-6-git-objects");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
    )
    .unwrap();
    commit_all(&repo, "initial");

    // Add an untracked Rust file + dirty edit so unisolated `git add -A` would write new objects.
    fs::write(
        repo.join("src/untracked_extra.rs"),
        "pub fn extra(a: u32) -> u32 { a + 42 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 2 }\n",
    )
    .unwrap();

    let objects_dir = repo.join(".git").join("objects");
    let index_path = repo.join(".git").join("index");
    let before_objects = snapshot_tree_files(&objects_dir);
    let before_index = fs::read(&index_path).unwrap();

    let prov = ProofReceipt::compute_git_provenance(&repo).unwrap();
    assert!(prov.dirty, "working tree must register as dirty");
    assert_eq!(prov.git_tree.len(), 40);

    let code = CliRunner::default().run(&[
        "check-contracts".into(),
        "--project-root".into(),
        repo.to_string_lossy().into_owned(),
        "--json".into(),
    ]);
    assert_eq!(code, 0);

    let after_objects = snapshot_tree_files(&objects_dir);
    let after_index = fs::read(&index_path).unwrap();
    assert_eq!(
        before_objects, after_objects,
        "read-only provenance stamping MUST NOT create files inside .git/objects/"
    );
    assert_eq!(
        before_index, after_index,
        ".git/index must remain untouched"
    );

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn mr1_8_certum_mcp_handles_help_version_and_unknown_args() {
    let bin = env!("CARGO_BIN_EXE_certum-mcp");
    for flag in ["-h", "--help"] {
        let out = Command::new(bin)
            .arg(flag)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "flag={flag}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("certum-mcp"));
    }
    for flag in ["-V", "--version"] {
        let out = Command::new(bin)
            .arg(flag)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "flag={flag}");
        assert!(String::from_utf8_lossy(&out.stdout)
            .trim()
            .starts_with("certum-mcp "));
    }
    let bad = Command::new(bin)
        .arg("--definitely-unknown-flag")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad.stderr).trim().is_empty());
}

#[test]
fn mr1_10_cfg_attr_unwrapping_depth_overflow_and_diverging_body_guards() {
    // 1. #[cfg_attr(all(), requires(false))] and conditional #[cfg_attr(feature, requires(false))]
    let mut base_uncontracted = BTreeMap::new();
    base_uncontracted.insert(
        "src/lib.rs".to_string(),
        "#[kani::proof]\npub fn check_it(x: u32) { assert!(x == x); }\n".to_string(),
    );
    for (label, head_src) in [
        (
            "cfg_attr_all_requires",
            "#[kani::proof]\n#[cfg_attr(all(), requires(false))]\npub fn check_it(x: u32) { assert!(x == x); }\n",
        ),
        (
            "cfg_attr_feat_requires",
            "#[kani::proof]\n#[cfg_attr(feature = \"never\", requires(false))]\npub fn check_it(x: u32) { assert!(x == x); }\n",
        ),
        (
            "nested_cfg_attr_9_deep",
            "#[kani::proof]\n#[cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), requires(false))))))))))] \npub fn check_it(x: u32) { assert!(x == x); }\n",
        ),
    ] {
        let mut head = BTreeMap::new();
        head.insert("src/lib.rs".to_string(), head_src.to_string());
        let rep = ContractGuard::check_in_memory(&base_uncontracted, &head, "HEAD", "t", None)
            .unwrap();
        assert_eq!(rep.status, "contract_weakening_blocked", "case={label}");
    }

    // 2. #[cfg_attr] wrapped external_body / admit / 9-deep overflow populate assumed_sites
    for (label, src, expected_kind) in [
        (
            "cfg_attr_external_body",
            "#[cfg_attr(all(), verifier::external_body)]\npub fn f() {}\n",
            "external_body",
        ),
        (
            "cfg_attr_admit",
            "#[cfg_attr(all(), verifier::admit)]\npub fn f() {}\n",
            "admit",
        ),
        (
            "cfg_attr_feature_external_body",
            "#[cfg_attr(feature = \"x\", verifier::external_body)]\npub fn f() {}\n",
            "external_body",
        ),
        (
            "cfg_attr_9_deep_assumed",
            "#[cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), cfg_attr(all(), verifier::external_body))))))))))] \npub fn f() {}\n",
            "cfg_attr_depth_exceeded",
        ),
    ] {
        let mut map = BTreeMap::new();
        map.insert("src/lib.rs".to_string(), src.to_string());
        let idx = ModuleContractIndex::from_sources(&map);
        let assumed = idx.all_assumed_sites();
        assert!(
            assumed.iter().any(|s| s.kind == expected_kind),
            "case={label} expected {expected_kind} in {assumed:?}"
        );
    }

    // 3. Body-statement cfg_attr and diverging statements before kani::ensures
    let mut base_body = BTreeMap::new();
    base_body.insert(
        "src/lib.rs".to_string(),
        "pub fn f(x: u32) -> u32 { kani::ensures(x > 0); x }\n".to_string(),
    );
    for (label, head_src) in [
        (
            "cfg_attr_body_cfg_never",
            "pub fn f(x: u32) -> u32 { #[cfg_attr(all(), cfg(feature = \"never\"))] kani::ensures(x > 0); x }\n",
        ),
        (
            "loop_empty",
            "pub fn f(x: u32) -> u32 { loop {} kani::ensures(x > 0); x }\n",
        ),
        (
            "assert_false",
            "pub fn f(x: u32) -> u32 { assert!(false); kani::ensures(x > 0); x }\n",
        ),
        (
            "kani_assume_false",
            "pub fn f(x: u32) -> u32 { kani::assume(false); kani::ensures(x > 0); x }\n",
        ),
        (
            "try_question_mark",
            "pub fn f(x: u32) -> u32 { let _ = opt?; kani::ensures(x > 0); x }\n",
        ),
        (
            "diverging_helper_call",
            "fn bail() -> ! { loop {} }\npub fn f(x: u32) -> u32 { bail(); kani::ensures(x > 0); x }\n",
        ),
        (
            "unwrap_method_call",
            "pub fn f(x: u32) -> u32 { let _ = None::<u32>.unwrap(); kani::ensures(x > 0); x }\n",
        ),
        (
            "iife_closure_call",
            "pub fn f(x: u32) -> u32 { let _ = (|| { panic!() })(); kani::ensures(x > 0); x }\n",
        ),
    ] {
        let mut head = BTreeMap::new();
        head.insert("src/lib.rs".to_string(), head_src.to_string());
        let rep = ContractGuard::check_in_memory(&base_body, &head, "HEAD", "t", None).unwrap();
        assert_eq!(rep.status, "contract_weakening_blocked", "case={label}");
    }

    // 4. Conditional #[cfg_attr(feature, ensures)] cannot replace unconditional #[ensures],
    //    and #[cfg_attr(all(), cfg(any()))] decoy duplicate is ignored.
    let mut base_hdr = BTreeMap::new();
    base_hdr.insert(
        "src/lib.rs".to_string(),
        "#[ensures(result > 0)]\npub fn g(x: u32) -> u32 { x + 1 }\n".to_string(),
    );
    for (label, head_src) in [
        (
            "conditional_ensures_weakening",
            "#[cfg_attr(feature = \"never\", ensures(result > 0))]\npub fn g(x: u32) -> u32 { x + 1 }\n",
        ),
        (
            "cfg_attr_dead_decoy",
            "pub fn g(x: u32) -> u32 { x + 1 }\n#[cfg_attr(all(), cfg(any()))]\n#[ensures(result > 0)]\npub fn g(x: u32) -> u32 { x + 1 }\n",
        ),
    ] {
        let mut head = BTreeMap::new();
        head.insert("src/lib.rs".to_string(), head_src.to_string());
        let rep = ContractGuard::check_in_memory(&base_hdr, &head, "HEAD", "t", None).unwrap();
        assert_eq!(rep.status, "contract_weakening_blocked", "case={label}");
    }

    // 5. Sanity: unconditional #[cfg_attr(all(), ensures(result > 0))] stays clean.
    let mut head_ok = BTreeMap::new();
    head_ok.insert(
        "src/lib.rs".to_string(),
        "#[cfg_attr(all(), ensures(result > 0))]\npub fn g(x: u32) -> u32 { x + 1 }\n".to_string(),
    );
    let rep_ok = ContractGuard::check_in_memory(&base_hdr, &head_ok, "HEAD", "t", None).unwrap();
    assert_eq!(rep_ok.status, "clean");
}

#[test]
fn mr1_11_wait_ms_max_never_panics_in_cli_mcp_or_service() {
    let repo = temp_dir("mr1-11-wait-max");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "#[ensures(result > 0)]\npub fn ok(x: u32) -> u32 { x + 1 }\n",
    )
    .unwrap();
    commit_all(&repo, "init");

    let cache_dir = repo.join("cache");
    let cache = ProofCache::new(cache_dir.clone());
    let outcome = VerifyService::default()
        .warm_index(&repo, &cache, false, u64::MAX, false)
        .unwrap();
    assert!(matches!(outcome, ServiceOutcome::Done(_)));

    let cli_out = Command::new(env!("CARGO_BIN_EXE_certum"))
        .args(["warm", "--project-root"])
        .arg(&repo)
        .arg("--cache-dir")
        .arg(&cache_dir)
        .args(["--wait-ms", "18446744073709551615", "--json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        cli_out.status.code(),
        Some(0),
        "certum warm --wait-ms u64::MAX must never panic: stderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );

    let handler = CertumMcpHandler::new(Default::default(), Some(cache_dir));
    let req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(1)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("certum_verify_diff".into())),
                (
                    "arguments",
                    JsonValue::object(vec![
                        (
                            "project_root",
                            JsonValue::Str(repo.to_string_lossy().into_owned()),
                        ),
                        ("wait_ms", JsonValue::Int(i64::MAX)),
                        ("timeout_secs", JsonValue::Int(i64::MAX)),
                    ]),
                ),
            ]),
        ),
    ])
    .to_json_string();
    let resp = handle_jsonrpc_line(&handler, Access::ReadOnly, &req).unwrap();
    assert!(resp.contains("\"result\""), "resp={resp}");

    let _ = fs::remove_dir_all(&repo);
}
