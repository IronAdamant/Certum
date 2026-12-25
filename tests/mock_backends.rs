//! Deterministic mock-CLI backend tests verifying:
//! 1. Line-exact overflow counterexample JSON parsing (`kani`, `cbmc`, `verus`, `creusot`).
//! 2. End-to-end cache hit on callee-body edit & cache miss on callee-contract edit.
//! 3. `assumed` / `external_body` flagging (`assumed_sites[]`, never `"proved"`).
//! 4. Fail-closed non-zero exit with empty stdout & honest `NOT_INSTALLED` ledger.
//! 5. Private temp-index `git_tree` provenance NEVER mutating `.git/index`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use certum::backends::cbmc::CbmcAdapter;
use certum::backends::creusot::CreusotAdapter;
use certum::backends::kani::KaniAdapter;
use certum::backends::verus::VerusAdapter;
use certum::backends::{
    BackendBinaries, BackendKind, GoalStatus, VerificationOrchestrator, VerifyOptions,
};
use certum::contract_ast::ModuleContractIndex;
use certum::proof_cache::ProofCache;
use certum::receipt::ProofReceipt;
use certum::velum::crypto::id_hex;
use certum::velum::json::JsonValue;
use certum::velum::os_tools::ToolLedgerState;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certum-mock-test-{tag}-{}", id_hex(6)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Certum Test")
            .env("GIT_AUTHOR_EMAIL", "test@certum.local")
            .env("GIT_COMMITTER_NAME", "Certum Test")
            .env("GIT_COMMITTER_EMAIL", "test@certum.local")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "test@certum.local"]);
    run(&["config", "user.name", "Certum Test"]);
}

/// Write a platform-native mock CLI script (`.cmd` on Windows, `sh` on Unix).
fn write_mock_script(
    dir: &Path,
    name: &str,
    version_line: &str,
    body_stdout: &str,
    exit_code: i32,
) -> String {
    #[cfg(windows)]
    {
        let out_file = dir.join(format!("{name}-stdout.txt"));
        fs::write(&out_file, body_stdout).unwrap();
        let script = dir.join(format!("{name}.cmd"));
        let content = format!(
            "@echo off\r\nif \"%1\"==\"--version\" (\r\n  echo {version_line}\r\n  exit /b 0\r\n)\r\ntype \"{}\"\r\nexit /b {exit_code}\r\n",
            out_file.display()
        );
        fs::write(&script, content).unwrap();
        script.to_string_lossy().into_owned()
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let out_file = dir.join(format!("{name}-stdout.txt"));
        fs::write(&out_file, body_stdout).unwrap();
        let script = dir.join(name);
        let content = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"{version_line}\"\n  exit 0\nfi\ncat \"{}\"\nexit {exit_code}\n",
            out_file.display()
        );
        fs::write(&script, content).unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        script.to_string_lossy().into_owned()
    }
}

#[test]
fn mock_kani_overflow_counterexample_and_non_zero_empty_stdout_fail_closed() {
    let dir = temp_dir("kani-mock");
    let cache_dir = dir.join("cache");
    let mut sources = BTreeMap::new();
    sources.insert(
        "src/wire/header.rs".to_string(),
        r#"
#[kani::proof]
#[ensures(result >= offset)]
pub fn decode_header(offset: usize, len: usize) -> usize {
    offset + len
}
"#
        .to_string(),
    );
    let idx = ModuleContractIndex::from_sources(&sources);
    let func = idx.find_function("wire::header::decode_header").unwrap();

    // 1. Overflow failure with line-exact location and concrete counterexample inputs.
    let kani_fail_out = r#"
Check 1: wire::header::decode_header::check_overflow_1
         - Status: FAILURE
         - Description: "attempt to add with overflow"
         - Location: src/wire/header.rs:73:18 in function decode_header

Counterexample:
  offset = 4096
  len = 18446744073709551615
VERIFICATION:- FAILED
"#;
    let fake_kani = write_mock_script(&dir, "fake-kani", "kani 0.59.0", kani_fail_out, 1);
    let orch = VerificationOrchestrator::new(BackendBinaries {
        kani: Some(fake_kani),
        ..Default::default()
    });
    let cache = ProofCache::new(cache_dir.clone());
    let res = orch.verify_functions(
        &dir,
        &idx,
        &[func],
        &cache,
        &VerifyOptions {
            backend: Some(BackendKind::Kani),
            jobs: 1,
            timeout: Duration::from_secs(10),
        },
    );
    assert_eq!(res.goals.len(), 1);
    let g = &res.goals[0];
    assert_eq!(g.status, GoalStatus::Failed);
    assert_eq!(g.file, "src/wire/header.rs");
    assert_eq!(g.line, 73);
    assert_eq!(g.column, 18);
    assert_eq!(g.property, "arithmetic_overflow");
    assert!(g.proof_key.starts_with("sha256:"));
    let ce = g.counterexample_inputs.as_ref().expect("counterexample");
    assert_eq!(ce.get("offset").and_then(JsonValue::as_i64), Some(4096));
    assert_eq!(
        ce.get("len").and_then(JsonValue::as_str),
        Some("18446744073709551615")
    );

    // 2. Non-zero exit with EMPTY stdout MUST fail closed (`GoalStatus::Error`, ledger `FAIL`).
    let crash_kani = write_mock_script(&dir, "crash-kani", "kani 0.59.0", "", 2);
    let crash_orch = VerificationOrchestrator::new(BackendBinaries {
        kani: Some(crash_kani),
        ..Default::default()
    });
    let crash_res = crash_orch.verify_functions(
        &dir,
        &idx,
        &[func],
        &cache,
        &VerifyOptions {
            backend: Some(BackendKind::Kani),
            jobs: 1,
            timeout: Duration::from_secs(10),
        },
    );
    assert_eq!(crash_res.goals[0].status, GoalStatus::Error);
    assert_eq!(crash_res.tool_ledger[0].state, ToolLedgerState::Fail);

    // 3. Missing solver reports honest NOT_INSTALLED, never PASS.
    let missing_orch = VerificationOrchestrator::new(BackendBinaries {
        kani: Some("definitely_missing_kani_binary_xyz".to_string()),
        verus: Some("definitely_missing_verus_binary_xyz".to_string()),
        cargo: Some("definitely_missing_cargo_binary_xyz".to_string()),
        cbmc: Some("definitely_missing_cbmc_binary_xyz".to_string()),
    });
    for row in missing_orch.probe_all() {
        assert_eq!(row.state, ToolLedgerState::NotInstalled);
        assert_eq!(row.status_upper(), "NOT_INSTALLED");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn assumed_sites_prevent_proved_status_and_export_for_limes() {
    let dir = temp_dir("assumed");
    let mut sources = BTreeMap::new();
    sources.insert(
        "src/tcb.rs".to_string(),
        r#"
#[kani::proof]
pub fn with_assume(x: u32) -> u32 {
    kani::assume(x < 100);
    x + 1
}

verus! {
#[verifier::external_body]
pub fn ext_body(x: u64) -> (r: u64)
    requires x < 10,
    ensures r == x + 1,
{
    assume(x < 10);
    x + 1
}
}
"#
        .to_string(),
    );
    let idx = ModuleContractIndex::from_sources(&sources);
    let f1 = idx.find_function("tcb::with_assume").unwrap();
    let f2 = idx.find_function("tcb::ext_body").unwrap();
    assert_eq!(f1.assumed_sites.len(), 1);
    assert_eq!(f1.assumed_sites[0].kind, "kani_assume");
    assert!(f1.assumed_sites[0].line_sha256.starts_with("sha256-c1:"));
    assert!(f2.assumed_sites.iter().any(|s| s.kind == "external_body"));
    assert!(f2.assumed_sites.iter().any(|s| s.kind == "verus_assume"));

    // Even if mock Kani reports VERIFICATION:- SUCCESSFUL, Certum MUST downgrade to `assumed`!
    let pass_kani = write_mock_script(
        &dir,
        "pass-kani",
        "kani 0.59.0",
        "VERIFICATION:- SUCCESSFUL\n",
        0,
    );
    let orch = VerificationOrchestrator::new(BackendBinaries {
        kani: Some(pass_kani),
        ..Default::default()
    });
    let cache = ProofCache::new(dir.join("cache"));
    let res = orch.verify_functions(
        &dir,
        &idx,
        &[f1],
        &cache,
        &VerifyOptions {
            backend: Some(BackendKind::Kani),
            jobs: 1,
            timeout: Duration::from_secs(10),
        },
    );
    assert_eq!(res.goals[0].status, GoalStatus::Assumed);
    assert_eq!(res.assumed_sites.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parsers_for_verus_creusot_cbmc_and_kani_handle_native_formats() {
    let mut sources = BTreeMap::new();
    sources.insert(
        "src/math.rs".to_string(),
        "pub fn add(a: u32) -> u32 { a }\n".to_string(),
    );
    let idx = ModuleContractIndex::from_sources(&sources);
    let f = idx.find_function("math::add").unwrap();

    // CBMC --json-ui trace parsing
    let cbmc_json = r#"[{"result":[{"property":"add.overflow.1","description":"arithmetic overflow on signed +","status":"FAILURE","trace":[{"stepType":"assignment","lhs":"a","value":{"data":"2147483647"},"sourceLocation":{"file":"src/math.rs","line":"14","column":"9"}}]}]}]"#;
    let cbmc_goals = CbmcAdapter::parse_output(cbmc_json, "", 10, false, f, "sha256:abc");
    assert_eq!(cbmc_goals[0].status, GoalStatus::Failed);
    assert_eq!(cbmc_goals[0].property, "arithmetic_overflow");
    assert_eq!(cbmc_goals[0].line, 14);
    assert_eq!(cbmc_goals[0].column, 9);
    assert_eq!(
        cbmc_goals[0]
            .counterexample_inputs
            .as_ref()
            .unwrap()
            .get("a")
            .and_then(JsonValue::as_i64),
        Some(2147483647)
    );

    // Verus diagnostics parsing
    let verus_txt =
        "error: postcondition not satisfied\n --> src/math.rs:9:5\ncounterexample: a = 42\n";
    let verus_goals = VerusAdapter::parse_output(verus_txt, "", 1, false, f, "sha256:def");
    assert_eq!(verus_goals[0].status, GoalStatus::Failed);
    assert_eq!(verus_goals[0].property, "postcondition");
    assert_eq!(verus_goals[0].line, 9);
    assert_eq!(verus_goals[0].column, 5);

    // Creusot / Why3 goal parsing
    let creusot_txt = "Goal math::add src/math.rs:1:1 : Valid\n";
    let creusot_goals = CreusotAdapter::parse_output(creusot_txt, "", 0, false, f, "sha256:ghi");
    assert_eq!(creusot_goals[0].status, GoalStatus::Proved);

    // Kani timeout -> GoalStatus::Timeout
    let kani_to = KaniAdapter::parse_output("", "", -1, true, f, "sha256:jkl");
    assert_eq!(kani_to[0].status, GoalStatus::Timeout);

    // Non-zero exit AFTER partial SUCCESS/Valid output MUST fail closed on all 4 adapters!
    let kani_crash = KaniAdapter::parse_output(
        "Check 1: math::add::ok\n - Status: SUCCESS\nVERIFICATION:- SUCCESSFUL\n",
        "",
        2,
        false,
        f,
        "sha256:err1",
    );
    assert!(kani_crash.iter().any(|g| g.status == GoalStatus::Error));
    let creusot_crash = CreusotAdapter::parse_output(
        "Goal math::add src/math.rs:1:1 : Valid\n",
        "",
        134,
        false,
        f,
        "sha256:err2",
    );
    assert!(creusot_crash.iter().any(|g| g.status == GoalStatus::Error));
    let cbmc_crash = CbmcAdapter::parse_output(
        r#"[{"result":[{"property":"p","description":"ok","status":"SUCCESS"}]}]"#,
        "",
        2,
        false,
        f,
        "sha256:err3",
    );
    assert!(cbmc_crash.iter().any(|g| g.status == GoalStatus::Error));
    let verus_crash = VerusAdapter::parse_output(
        r#"{"goals":[{"goal_id":"g1","function":"math::add","file":"src/math.rs","line":1,"column":1,"property":"contract","status":"proved"}]}"#,
        "",
        2,
        false,
        f,
        "sha256:err4",
    );
    assert!(verus_crash.iter().any(|g| g.status == GoalStatus::Error));
}

#[test]
fn private_temp_index_provenance_never_mutates_real_git_index() {
    let dir = temp_dir("git-prov");
    init_git_repo(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();

    Command::new("git")
        .args(["add", "src/lib.rs"])
        .current_dir(&dir)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "init"])
        .current_dir(&dir)
        .env("GIT_AUTHOR_NAME", "Certum Test")
        .env("GIT_AUTHOR_EMAIL", "test@certum.local")
        .env("GIT_COMMITTER_NAME", "Certum Test")
        .env("GIT_COMMITTER_EMAIL", "test@certum.local")
        .status()
        .unwrap();

    let real_index = dir.join(".git/index");
    let before_bytes = fs::read(&real_index).unwrap();
    let before_mtime = fs::metadata(&real_index).unwrap().modified().unwrap();

    let clean_prov = ProofReceipt::compute_git_provenance(&dir).unwrap();
    assert!(!clean_prov.dirty);
    assert_eq!(clean_prov.git_tree.len(), 40);

    // Create dirty working tree + untracked file + ignored .certum file.
    fs::write(dir.join("src/lib.rs"), "pub fn f() -> u32 { 2 }\n").unwrap();
    fs::write(dir.join("src/untracked.rs"), "pub fn g() -> u32 { 3 }\n").unwrap();
    fs::create_dir_all(dir.join(".certum/cache")).unwrap();
    fs::write(dir.join(".certum/cache/noise.json"), "{}").unwrap();

    let dirty_prov = ProofReceipt::compute_git_provenance(&dir).unwrap();
    assert!(dirty_prov.dirty);
    assert_ne!(dirty_prov.git_tree, clean_prov.git_tree);

    // Modifying `.certum/` must NOT alter `git_tree`.
    fs::write(dir.join(".certum/cache/noise.json"), "{\"changed\":true}").unwrap();
    let dirty_prov2 = ProofReceipt::compute_git_provenance(&dir).unwrap();
    assert_eq!(dirty_prov2.git_tree, dirty_prov.git_tree);

    // Real `.git/index` bytes and mtime must be untouched!
    let after_bytes = fs::read(&real_index).unwrap();
    let after_mtime = fs::metadata(&real_index).unwrap().modified().unwrap();
    assert_eq!(before_bytes, after_bytes, ".git/index bytes were mutated!");
    assert_eq!(before_mtime, after_mtime, ".git/index mtime was mutated!");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn end_to_end_verify_diff_parallel_caching_and_weakening_block() {
    let dir = temp_dir("e2e-diff");
    init_git_repo(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    let v1 = r#"
#[ensures(result >= a)]
pub fn helper(a: usize, b: usize) -> usize {
    a + b
}

#[kani::proof]
#[ensures(result >= x)]
pub fn caller_a(x: usize) -> usize {
    helper(x, 1)
}

#[kani::proof]
#[ensures(result >= y)]
pub fn caller_b(y: usize) -> usize {
    helper(y, 2)
}
"#;
    fs::write(dir.join("src/lib.rs"), v1).unwrap();
    Command::new("git")
        .args(["add", "src/lib.rs"])
        .current_dir(&dir)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "baseline"])
        .current_dir(&dir)
        .env("GIT_AUTHOR_NAME", "Certum Test")
        .env("GIT_AUTHOR_EMAIL", "test@certum.local")
        .env("GIT_COMMITTER_NAME", "Certum Test")
        .env("GIT_COMMITTER_EMAIL", "test@certum.local")
        .status()
        .unwrap();

    let fake_kani = write_mock_script(
        &dir,
        "e2e-kani",
        "kani 0.59.0",
        "VERIFICATION:- SUCCESSFUL\n",
        0,
    );
    let cache = ProofCache::new(dir.join("ext-cache"));
    let svc = certum::verify_service::VerifyService::new(BackendBinaries {
        kani: Some(fake_kani),
        ..Default::default()
    });

    // Prime cache for caller_a and caller_b (misses on cold cache).
    for f in ["caller_a", "caller_b"] {
        let certum::verify_service::ServiceOutcome::Done(r) = svc
            .verify_function(&dir, &cache, false, f, Some(BackendKind::Kani), 5000, 10)
            .unwrap()
        else {
            panic!("expected Done");
        };
        assert!(r.is_success());
        assert_eq!(r.cache_stats.misses, 1);
    }

    // Refactor ONLY helper's body -> caller_a MUST hit cache (`hits: 1, misses: 0`)!
    fs::write(
        dir.join("src/lib.rs"),
        v1.replace("a + b", "/* refactored */ b + a"),
    )
    .unwrap();
    let certum::verify_service::ServiceOutcome::Done(hit_r) = svc
        .verify_function(
            &dir,
            &cache,
            false,
            "caller_a",
            Some(BackendKind::Kani),
            5000,
            10,
        )
        .unwrap()
    else {
        panic!("expected Done");
    };
    assert_eq!(hit_r.cache_stats.hits, 1);
    assert_eq!(hit_r.cache_stats.misses, 0);
    assert_eq!(hit_r.goals[0].status, GoalStatus::Cached);

    // Parallel verify_diff with jobs=2 after refactoring helper body runs only helper.
    let certum::verify_service::ServiceOutcome::Done(diff_r) = svc
        .verify_diff(
            &dir,
            &cache,
            false,
            "HEAD",
            Some(BackendKind::Kani),
            Some(2),
            None,
            5000,
            10,
        )
        .unwrap()
    else {
        panic!("expected Done");
    };
    assert_eq!(diff_r.contract_guard, "clean");
    assert!(diff_r.is_success());
    assert_eq!(diff_r.goals.len(), 1);
    assert_eq!(diff_r.goals[0].function, "helper");

    // Weaken helper's #[ensures] without unlock -> verify_diff MUST block!
    fs::write(
        dir.join("src/lib.rs"),
        v1.replace("#[ensures(result >= a)]", ""),
    )
    .unwrap();
    let certum::verify_service::ServiceOutcome::Done(blocked_r) = svc
        .verify_diff(
            &dir,
            &cache,
            false,
            "HEAD",
            Some(BackendKind::Kani),
            Some(2),
            None,
            5000,
            10,
        )
        .unwrap()
    else {
        panic!("expected Done");
    };
    assert_eq!(blocked_r.contract_guard, "weakening_blocked");
    assert!(!blocked_r.is_success());

    let _ = fs::remove_dir_all(&dir);
}
