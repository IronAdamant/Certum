//! Pass #1 Adversarial QA regressions for Certum P1/P2 defects (5–8):
//! Law G4 in-repo symlink, read-only/file cache dir refusal, Windows `.cmd`
//! solver path quoting with spaces, and strict `certum-mcp` param typing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use certum::backends::{BackendBinaries, BackendKind, GoalStatus};
use certum::cli::CliRunner;
use certum::contract_ast::ModuleContractIndex;
use certum::mcp::CertumMcpHandler;
use certum::proof_cache::ProofCache;
use certum::velum::crypto::id_hex;
use certum::velum::json::JsonValue;
use certum::velum::mcp::{handle_jsonrpc_line, Access};
use certum::verify_service::{ServiceOutcome, VerifyService};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certum-qa-surf-{tag}-{}", id_hex(6)));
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

#[test]
fn p1_5_in_repo_symlink_fails_closed_under_law_g4() {
    let repo = temp_dir("inrepo-sym");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    fs::write(
        repo.join("hidden.txt"),
        "#[ensures(result > 0)]\npub fn hidden() -> u32 { 1 }\n",
    )
    .unwrap();
    commit_all(&repo, "init");

    let link_path = repo.join("src/inrepo.rs");
    let target_path = repo.join("hidden.txt");
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&target_path, &link_path).is_ok()
        || Command::new("cmd")
            .args([
                "/C",
                "mklink",
                &link_path.to_string_lossy(),
                &target_path.to_string_lossy(),
            ])
            .status()
            .is_ok_and(|s| s.success());
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&target_path, &link_path).is_ok();
    assert!(made, "fixture must create in-repo file symlink");

    let err = ModuleContractIndex::index_repo(&repo, false, None).unwrap_err();
    assert!(
        err.contains("Law G4") && err.contains("symlink"),
        "err={err}"
    );

    let warm_code = CliRunner::default().run(&[
        "warm".into(),
        "--project-root".into(),
        repo.to_string_lossy().into_owned(),
        "--json".into(),
    ]);
    assert_eq!(warm_code, 1);

    let _ = fs::remove_file(&link_path);
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn p1_6_file_or_read_only_cache_dir_fails_nonzero_on_warm() {
    let repo = temp_dir("ro-cache");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    commit_all(&repo, "init");

    let file_cache = repo.join("not-a-dir.txt");
    fs::write(&file_cache, "file").unwrap();
    let code_file = CliRunner::default().run(&[
        "warm".into(),
        "--project-root".into(),
        repo.to_string_lossy().into_owned(),
        "--cache-dir".into(),
        file_cache.to_string_lossy().into_owned(),
        "--json".into(),
    ]);
    assert_ne!(code_file, 0, "warm with file --cache-dir must fail");

    let ro_dir = temp_dir("ro-cache-dir");
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "Everyone".to_string());
        let deny_arg = format!("{user}:(OI)(CI)(W)");
        let st = Command::new("icacls")
            .args([&ro_dir.to_string_lossy(), "/deny", &deny_arg])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "icacls /deny failed");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(&ro_dir).unwrap().permissions();
        p.set_mode(0o555);
        fs::set_permissions(&ro_dir, p).unwrap();
    }

    let code_ro = CliRunner::default().run(&[
        "warm".into(),
        "--project-root".into(),
        repo.to_string_lossy().into_owned(),
        "--cache-dir".into(),
        ro_dir.to_string_lossy().into_owned(),
        "--json".into(),
    ]);

    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "Everyone".to_string());
        let _ = Command::new("icacls")
            .args([&ro_dir.to_string_lossy(), "/remove:d", &user])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(&ro_dir).unwrap().permissions();
        p.set_mode(0o755);
        let _ = fs::set_permissions(&ro_dir, p);
    }

    assert_ne!(code_ro, 0, "warm with read-only --cache-dir must fail");
    let _ = fs::remove_dir_all(&ro_dir);
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn p1_7_cmd_solver_wrapper_works_with_spaces_in_both_solver_and_repo_paths() {
    let base = temp_dir("spaces");
    let solver_dir = base.join("solver with spaces");
    let repo_dir = base.join("repo with spaces");
    fs::create_dir_all(&solver_dir).unwrap();
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    init_git_repo(&repo_dir);
    fs::write(
        repo_dir.join("Cargo.toml"),
        "[package]\nname = \"sp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo_dir.join("src/lib.rs"),
        "#[kani::proof]\npub fn check_ok() { assert!(1 == 1); }\n",
    )
    .unwrap();
    commit_all(&repo_dir, "init");

    #[cfg(windows)]
    let fake_kani = {
        let script = solver_dir.join("kani.cmd");
        fs::write(
            &script,
            "@echo off\r\nif \"%1\"==\"--version\" (\r\n  echo kani 0.59.0\r\n  exit /b 0\r\n)\r\necho VERIFICATION:- SUCCESSFUL\r\nexit /b 0\r\n",
        )
        .unwrap();
        script.to_string_lossy().into_owned()
    };
    #[cfg(not(windows))]
    let fake_kani = {
        use std::os::unix::fs::PermissionsExt;
        let script = solver_dir.join("kani");
        fs::write(
            &script,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"kani 0.59.0\"; exit 0; fi\necho \"VERIFICATION:- SUCCESSFUL\"\nexit 0\n",
        )
        .unwrap();
        let mut p = fs::metadata(&script).unwrap().permissions();
        p.set_mode(0o755);
        fs::set_permissions(&script, p).unwrap();
        script.to_string_lossy().into_owned()
    };

    let svc = VerifyService::new(BackendBinaries {
        kani: Some(fake_kani),
        ..Default::default()
    });
    let cache = ProofCache::new(base.join("cache dir"));
    let ServiceOutcome::Done(receipt) = svc
        .verify_function(
            &repo_dir,
            &cache,
            false,
            "check_ok",
            Some(BackendKind::Kani),
            5000,
            15,
        )
        .unwrap()
    else {
        panic!("expected Done");
    };
    assert!(receipt.is_success(), "goals={:?}", receipt.goals);
    assert_eq!(receipt.goals[0].status, GoalStatus::Proved);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn p2_8_mcp_rejects_wrong_typed_and_out_of_range_optional_params() {
    let repo = temp_dir("mcp-types");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn id(x: u32) -> u32 { x }\n").unwrap();
    commit_all(&repo, "init");

    let handler = CertumMcpHandler::default();
    let root_s = repo.to_string_lossy().into_owned();
    let cases: Vec<(&str, Vec<(&str, JsonValue)>)> = vec![
        (
            "certum_check_contracts",
            vec![
                ("project_root", JsonValue::Str(root_s.clone())),
                ("base", JsonValue::Int(12345)),
            ],
        ),
        (
            "certum_check_contracts",
            vec![
                ("project_root", JsonValue::Str(root_s.clone())),
                ("verbose", JsonValue::Str("true".into())),
            ],
        ),
        (
            "certum_verify_function",
            vec![
                ("project_root", JsonValue::Str(root_s.clone())),
                ("function", JsonValue::Str("id".into())),
                ("backend", JsonValue::Int(999)),
            ],
        ),
        (
            "certum_verify_function",
            vec![
                ("project_root", JsonValue::Str(root_s.clone())),
                ("function", JsonValue::Str("id".into())),
                ("wait_ms", JsonValue::Int(-5)),
            ],
        ),
        (
            "certum_verify_function",
            vec![
                ("project_root", JsonValue::Str(root_s.clone())),
                ("function", JsonValue::Str("id".into())),
                ("timeout_secs", JsonValue::Int(0)),
            ],
        ),
        (
            "certum_verify_diff",
            vec![
                ("project_root", JsonValue::Str(root_s)),
                ("jobs", JsonValue::Int(0)),
            ],
        ),
    ];

    for (idx, (tool, args)) in cases.into_iter().enumerate() {
        let req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(100 + idx as i64)),
            ("method", JsonValue::Str("tools/call".into())),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::Str(tool.into())),
                    ("arguments", JsonValue::object(args)),
                ]),
            ),
        ]);
        let resp = handle_jsonrpc_line(&handler, Access::ReadOnly, &req.to_json_string()).unwrap();
        assert!(
            resp.contains("\"isError\":true") && resp.contains("invalid_params"),
            "case #{idx} ({tool}) must return invalid_params error, got: {resp}"
        );
    }

    let _ = fs::remove_dir_all(&repo);
}
