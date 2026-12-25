//! Verifies all 4 Shared Standalone Conventions, `certum-mcp` read-only JSON-RPC
//! surface, and pathological Rust syntax resilience in `RustLexer` / `ModuleContractIndex`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use certum::backends::{BackendBinaries, GoalStatus, ProofGoal};
use certum::cli::CliRunner;
use certum::contract_ast::ModuleContractIndex;
use certum::mcp::CertumMcpHandler;
use certum::proof_cache::{BackendKeySpec, CacheStats, ProofCache};
use certum::ready::ReadyProbe;
use certum::receipt::ProofReceipt;
use certum::rust_lexer::RustLexer;
use certum::velum::compact::DEFAULT_MAX_BYTES;
use certum::velum::crypto::id_hex;
use certum::velum::health::HealthState;
use certum::velum::json::JsonValue;
use certum::velum::mcp::{handle_jsonrpc_line, Access};

fn temp_repo(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certum-conv-test-{tag}-{}", id_hex(6)));
    fs::create_dir_all(dir.join("src")).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&dir)
            .env("GIT_AUTHOR_NAME", "Certum Test")
            .env("GIT_AUTHOR_EMAIL", "test@certum.local")
            .env("GIT_COMMITTER_NAME", "Certum Test")
            .env("GIT_COMMITTER_EMAIL", "test@certum.local")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run(&["init", "-q"]);
    fs::write(
        dir.join("src/lib.rs"),
        "#[ensures(result == x)]\npub fn id(x: usize) -> usize { x }\n",
    )
    .unwrap();
    run(&["add", "src/lib.rs"]);
    run(&["commit", "-q", "-m", "init"]);
    dir
}

#[test]
fn convention_1_refuses_home_and_filesystem_root_unless_overridden() {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .expect("home env var present");
    let probe = ReadyProbe::default();
    let err = probe.probe(Some(&home), false, None).unwrap_err();
    assert!(
        err.contains("refusing home directory"),
        "expected home refusal, got: {err}"
    );

    let fs_root = if cfg!(windows) {
        Path::new(r"C:\")
    } else {
        Path::new("/")
    };
    let root_err = probe.probe(Some(fs_root), false, None).unwrap_err();
    assert!(
        root_err.contains("refusing filesystem root"),
        "expected filesystem root refusal, got: {root_err}"
    );

    // MCP also refuses $HOME cleanly as PolicyDenied tool error.
    let handler = CertumMcpHandler::default();
    let req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(1)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("certum_ready".into())),
                (
                    "arguments",
                    JsonValue::object(vec![(
                        "project_root",
                        JsonValue::Str(home.to_string_lossy().into_owned()),
                    )]),
                ),
            ]),
        ),
    ]);
    let resp = handle_jsonrpc_line(&handler, Access::ReadOnly, &req.to_json_string()).unwrap();
    assert!(resp.contains("policy_denied"), "resp={resp}");
}

#[test]
fn convention_2_compact_default_bounds_output_and_verbose_returns_full() {
    let goals: Vec<ProofGoal> = (0..80)
        .map(|i| ProofGoal {
            goal_id: format!("wire::mod_{i}::goal_check_overflow_{i}"),
            function: format!("wire::mod_{i}::func_{i}"),
            file: format!("src/wire/file_{i}.rs"),
            line: i + 10,
            column: 4,
            property: "arithmetic_overflow".to_string(),
            status: if i == 0 {
                GoalStatus::Failed
            } else {
                GoalStatus::Cached
            },
            counterexample_inputs: None,
            proof_key: format!("sha256:{:064x}", i),
        })
        .collect();
    let receipt = ProofReceipt {
        backend: "kani 0.59.0".to_string(),
        git_commit: "a".repeat(40),
        git_tree: "b".repeat(40),
        dirty: false,
        contract_guard: "clean".to_string(),
        sigillum_unlock: None,
        cache_stats: CacheStats {
            hits: 79,
            misses: 1,
            wall_ms: 42,
        },
        goals,
        assumed_sites: Vec::new(),
        tool_ledger: Vec::new(),
    };
    let compact = receipt.to_shaped_json(false);
    let compact_str = compact.to_json_string();
    assert!(
        compact_str.len() <= DEFAULT_MAX_BYTES,
        "compact len={} exceeded {}",
        compact_str.len(),
        DEFAULT_MAX_BYTES
    );
    assert!(
        compact
            .get("truncated_count")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            > 0
    );
    assert!(compact
        .get("verbose_hint")
        .and_then(JsonValue::as_str)
        .is_some());

    let verbose = receipt.to_shaped_json(true);
    assert!(verbose.to_json_string().len() > DEFAULT_MAX_BYTES);
    assert_eq!(
        verbose
            .get("goals")
            .and_then(JsonValue::as_array)
            .map(|a| a.len()),
        Some(80)
    );
}

#[test]
fn convention_3_and_4_five_state_health_warm_and_wait_ms_indexing_envelope() {
    let repo = temp_repo("health-warm");
    let cache_dir = repo.join("ext-cache");
    let bins = BackendBinaries {
        kani: Some("missing_kani_test_bin".into()),
        verus: Some("missing_verus_test_bin".into()),
        cargo: Some("missing_cargo_test_bin".into()),
        cbmc: Some("missing_cbmc_test_bin".into()),
    };
    let probe = ReadyProbe::new(bins.clone());

    // 1. Cold repo -> UNINDEXED (never PASS!).
    let r1 = probe.probe(Some(&repo), false, Some(&cache_dir)).unwrap();
    assert_eq!(r1.envelope.health, HealthState::Unindexed);
    assert!(!r1.envelope.ready);
    assert_ne!(r1.envelope.health.as_str(), "PASS");

    // 2. Cold MCP verify with wait_ms: 0 -> structured non-error "indexing" envelope.
    let handler = CertumMcpHandler::new(bins.clone(), Some(cache_dir.clone()));
    let cold_call = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(2)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("certum_verify_function".into())),
                (
                    "arguments",
                    JsonValue::object(vec![
                        ("function", JsonValue::Str("id".into())),
                        (
                            "project_root",
                            JsonValue::Str(repo.to_string_lossy().into_owned()),
                        ),
                        ("wait_ms", JsonValue::Int(0)),
                    ]),
                ),
            ]),
        ),
    ]);
    let cold_resp =
        handle_jsonrpc_line(&handler, Access::ReadOnly, &cold_call.to_json_string()).unwrap();
    let parsed_resp = JsonValue::parse(&cold_resp).unwrap();
    assert_eq!(
        parsed_resp
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert!(cold_resp.contains("INDEXING"), "resp={cold_resp}");

    // 3. Run `certum warm` -> READY_EMPTY.
    let cli = CliRunner::new(bins);
    let warm_code = cli.run(&[
        "warm".into(),
        "--project-root".into(),
        repo.to_string_lossy().into_owned(),
        "--cache-dir".into(),
        cache_dir.to_string_lossy().into_owned(),
        "--json".into(),
    ]);
    assert_eq!(warm_code, 0);
    let r2 = probe.probe(Some(&repo), false, Some(&cache_dir)).unwrap();
    assert_eq!(r2.envelope.health, HealthState::ReadyEmpty);
    assert!(r2.envelope.ready);

    // 4. Add one cached proof entry -> READY.
    let cache = ProofCache::new(cache_dir.clone());
    let mut map = BTreeMap::new();
    map.insert(
        "src/lib.rs".to_string(),
        fs::read_to_string(repo.join("src/lib.rs")).unwrap(),
    );
    let idx = ModuleContractIndex::from_sources(&map);
    let f = idx.find_function("id").unwrap();
    let comp = ProofCache::compute_key(
        &idx,
        f,
        &BackendKeySpec {
            name: "kani".into(),
            version: "0.59.0".into(),
            canonical_flags: String::new(),
        },
    );
    cache
        .put_entry(
            &comp,
            &JsonValue::object(vec![("goals", JsonValue::Array(vec![]))]),
        )
        .unwrap();
    let r3 = probe.probe(Some(&repo), false, Some(&cache_dir)).unwrap();
    assert_eq!(r3.envelope.health, HealthState::Ready);
    assert_eq!(r3.cache_entries, 1);

    // 5. Corrupt index_meta.json -> ERROR.
    fs::write(cache_dir.join("index_meta.json"), b"{corrupt").unwrap();
    let r4 = probe.probe(Some(&repo), false, Some(&cache_dir)).unwrap();
    assert_eq!(r4.envelope.health, HealthState::Error);
    assert!(!r4.envelope.ready);

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn mcp_lists_all_five_read_only_tools_and_fences_repo_outputs() {
    let repo = temp_repo("mcp-tools");
    let handler = CertumMcpHandler::default();
    let list_resp = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#,
    )
    .unwrap();
    for tool in [
        "certum_ready",
        "certum_verify_function",
        "certum_verify_diff",
        "certum_check_contracts",
        "certum_cache_inspect",
    ] {
        assert!(list_resp.contains(tool), "missing MCP tool {tool}");
    }

    let check_call = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(11)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("certum_check_contracts".into())),
                (
                    "arguments",
                    JsonValue::object(vec![(
                        "project_root",
                        JsonValue::Str(repo.to_string_lossy().into_owned()),
                    )]),
                ),
            ]),
        ),
    ]);
    let resp =
        handle_jsonrpc_line(&handler, Access::ReadOnly, &check_call.to_json_string()).unwrap();
    assert!(
        resp.contains("<stored-data"),
        "expected prompt-injection fencing: {resp}"
    );
    assert!(resp.contains("clean"), "resp={resp}");

    // Explicit empty or whitespace project_root MUST fail with InvalidParams (never fall back to CWD).
    for bad_root in ["", "   "] {
        let empty_call = JsonValue::object(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(12)),
            ("method", JsonValue::Str("tools/call".into())),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::Str("certum_ready".into())),
                    (
                        "arguments",
                        JsonValue::object(vec![("project_root", JsonValue::Str(bad_root.into()))]),
                    ),
                ]),
            ),
        ]);
        let empty_resp =
            handle_jsonrpc_line(&handler, Access::ReadOnly, &empty_call.to_json_string()).unwrap();
        assert!(
            empty_resp.contains("invalid_params"),
            "expected invalid_params for project_root={bad_root:?}, got: {empty_resp}"
        );
    }

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn law_g4_symlink_escape_fails_closed_during_indexing() {
    let repo = temp_repo("law-g4-escape");
    let outside = std::env::temp_dir().join(format!("certum-outside-{}", id_hex(6)));
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.rs"), "pub fn leaked() {}\n").unwrap();

    let link_dir = repo.join("src").join("escaped_link");
    #[cfg(windows)]
    let created = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &link_dir.to_string_lossy(),
            &outside.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(&outside, &link_dir).is_ok();

    assert!(created, "test fixture must create outside directory link");
    let err = ModuleContractIndex::index_repo(&repo, false, None).unwrap_err();
    assert!(
        err.contains("Law G4") && (err.contains("symlink") || err.contains("skipped")),
        "expected fail-closed Law G4 error, got: {err}"
    );

    let _ = fs::remove_dir(&link_dir);
    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn pathological_rust_syntax_never_panics_or_hangs() {
    let weird = r####"
        // line comment with "unclosed quote and /* comment
        /* outer /* inner /* deep */ still outer */ done */
        #[ensures(result == "ok")]
        pub fn tricky<'a>(s: &'a str) -> &'static str {
            let r = r###"/* fake comment */ #[ensures(false)] "nested""###;
            let b = b"bytes\x00\"";
            let c = '\'';
            let _ = (r, b, c, s);
            "ok"
        }
    "####;
    let trees = RustLexer::parse_trees(weird);
    let canon = RustLexer::canonicalize_trees(&trees);
    assert!(canon.contains(&"'static".to_string()));
    assert!(!canon.iter().any(|t| t.contains("still outer")));

    // Deep nesting + unterminated block comment + malformed macro tokens.
    let adversarial = format!(
        "{}#[requires(x > 0)] pub fn f(x: usize) {{ foo!( [ {{ /* unterminated",
        "(".repeat(2500)
    );
    let mut map = BTreeMap::new();
    map.insert("src/weird.rs".to_string(), weird.to_string());
    map.insert("src/adv.rs".to_string(), adversarial);
    let idx = ModuleContractIndex::from_sources(&map);
    assert!(idx.find_function("weird::tricky").is_some());
}
