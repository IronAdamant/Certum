//! Combined Suite #1 regression tests for Certum:
//! - C1-RT-13 [P1]: `spec-unlock-v2` parsing, `repo_id` binding, cross-repo
//!   replay rejection, legacy v1 refusal on git repos, `manifest_before`, and
//!   `.sigillum/applied-unlocks.jsonl` revert-and-replay / corruption checks.
//! - C1-CB-6 [P1]: Private sandbox `git add` when `.certum/` exists alongside
//!   `.git/info/exclude` or `.gitignore` (CLI + MCP `certum_check_contracts`).
//! - C1-RT-4 [P0]: Case-insensitive `GIT_*` scrubbing (`GIT_CONFIG_COUNT` ->
//!   `core.fsmonitor`), `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`, and
//!   trusted OS `git.exe` resolution immune to poisoned `PATH` `git.cmd`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use certum::contract_ast::{IndexLoadOutcome, ModuleContractIndex};
use certum::contract_guard::{ContractGuard, UnlockRequest, UNLOCK_MAGIC, UNLOCK_MAGIC_V2};
use certum::git_exec::GitExec;
use certum::mcp::CertumMcpHandler;
use certum::receipt::ProofReceipt;
use certum::sigillum_trust::SigillumTrustRoot;
use certum::sigillum_unlock::{SigillumUnlock, APPLIED_UNLOCKS_REL, UNLOCK_NAMESPACE};
use certum::velum::crypto::id_hex;
use certum::velum::json::JsonValue;
use certum::velum::mcp::{handle_jsonrpc_line, Access};
use certum::velum::stamp::{canonicalise, hash, Scheme};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("certum-c1-{tag}-{}", id_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(GitExec::system_git().expect("trusted system git"))
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Certum C1")
        .env("GIT_AUTHOR_EMAIL", "c1@certum.local")
        .env("GIT_COMMITTER_NAME", "Certum C1")
        .env("GIT_COMMITTER_EMAIL", "c1@certum.local")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    run_git(dir, &["init", "-q"]);
    run_git(dir, &["config", "user.email", "c1@certum.local"]);
    run_git(dir, &["config", "user.name", "Certum C1"]);
}

fn commit_all(dir: &Path, msg: &str) {
    run_git(dir, &["add", "-A"]);
    run_git(dir, &["commit", "-q", "-m", msg]);
}

fn sign_payload(
    ssh_keygen: &str,
    dir: &Path,
    key_path: &Path,
    tag: &str,
    payload_text: &str,
) -> (PathBuf, PathBuf, String) {
    let payload_path = dir.join(format!("{tag}.txt"));
    let canon = canonicalise(payload_text.as_bytes(), Scheme::C1).unwrap();
    fs::write(&payload_path, &canon).unwrap();
    let digest = hash(&canon, Scheme::C1).unwrap().to_string();
    let st = Command::new(ssh_keygen)
        .args(["-Y", "sign", "-f"])
        .arg(key_path)
        .args(["-n", UNLOCK_NAMESPACE])
        .arg(&payload_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "ssh-keygen sign failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    let sig_path = PathBuf::from(format!("{}.sig", payload_path.display()));
    assert!(sig_path.is_file());
    (payload_path, sig_path, digest)
}

#[test]
fn c1_rt_13_spec_unlock_v2_repo_binding_and_replay_ledger() {
    let tmp = TempDir::new("rt13");
    let repo_a = tmp.0.join("repo_a");
    let repo_b = tmp.0.join("repo_b");
    let unborn = tmp.0.join("unborn_repo");
    let plain_dir = tmp.0.join("plain_dir");
    fs::create_dir_all(&plain_dir).unwrap();

    // Verify repo_identity formats: git-root, git-unborn, dir.
    init_repo(&unborn);
    assert!(
        SigillumUnlock::repo_identity(&unborn).starts_with("git-unborn:"),
        "got {}",
        SigillumUnlock::repo_identity(&unborn)
    );
    assert!(
        SigillumUnlock::repo_identity(&plain_dir).starts_with("dir:"),
        "got {}",
        SigillumUnlock::repo_identity(&plain_dir)
    );

    let v1 = "#[ensures(result <= 4096)]\npub fn decode(x: usize) -> usize { x }\n";
    let v2 = "#[ensures(result <= 8192)]\npub fn decode(x: usize) -> usize { x }\n";
    init_repo(&repo_a);
    fs::write(repo_a.join("src/lib.rs"), v1).unwrap();
    commit_all(&repo_a, "init repo_a");
    fs::write(repo_a.join("src/lib.rs"), v2).unwrap();

    init_repo(&repo_b);
    fs::write(repo_b.join("src/lib.rs"), v1).unwrap();
    commit_all(&repo_b, "init repo_b distinct root");
    fs::write(repo_b.join("src/lib.rs"), v2).unwrap();

    let id_a = SigillumUnlock::repo_identity(&repo_a);
    let id_b = SigillumUnlock::repo_identity(&repo_b);
    assert!(id_a.starts_with("git-root:"), "id_a={id_a}");
    assert!(id_b.starts_with("git-root:"), "id_b={id_b}");
    assert_ne!(id_a, id_b, "distinct repos must have distinct repo_ids");

    // Generate Ed25519 key + allowed_signers.
    let ssh_keygen = SigillumTrustRoot::find_ssh_keygen().expect("OS ssh-keygen");
    let key_path = tmp.0.join("reviewer_ed25519");
    let gen = Command::new(&ssh_keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(gen.status.success());
    let pub_key = fs::read_to_string(tmp.0.join("reviewer_ed25519.pub")).unwrap();
    let signers = tmp.0.join("allowed_signers");
    fs::write(&signers, format!("human@certum.local {}\n", pub_key.trim())).unwrap();

    let before_s = hash(v1.as_bytes(), Scheme::C1).unwrap();
    let after_s = hash(v2.as_bytes(), Scheme::C1).unwrap();

    // 1. spec-unlock-v2 without repo_id must fail parsing.
    let bad_v2 = format!(
        "{UNLOCK_MAGIC_V2}\naction: modify\npath: src/lib.rs\nbefore: {before_s}\nafter: {after_s}\nreason: missing repo\n"
    );
    assert!(SigillumUnlock::parse_payload(bad_v2.as_bytes())
        .unwrap_err()
        .contains("repo_id"));

    // 2. Valid spec-unlock-v2 bound to repo_a succeeds on repo_a.
    let v2_payload = format!(
        "{UNLOCK_MAGIC_V2}\nrepo_id: {id_a}\nnonce: c1-001\naction: modify\npath: src/lib.rs\nbefore: {before_s}\nafter: {after_s}\nreason: \"approved increase\"\n"
    );
    let (p_v2, s_v2, digest_v2) = sign_payload(&ssh_keygen, &tmp.0, &key_path, "v2_a", &v2_payload);
    let req_v2 = UnlockRequest {
        payload_path: &p_v2,
        sig_path: &s_v2,
        signers_override: Some(&signers),
    };
    let IndexLoadOutcome::Ready(idx_a) =
        ModuleContractIndex::index_repo(&repo_a, false, None).unwrap()
    else {
        panic!("expected Ready");
    };
    let ok_a = ContractGuard::check_repo(&repo_a, "HEAD", "t1", &idx_a, Some(&req_v2)).unwrap();
    assert_eq!(
        ok_a.status, "unlocked_by_sigillum",
        "err={:?}",
        ok_a.unlock_error
    );
    assert!(ok_a.sigillum_unlock_verified);

    // 3. Cross-repo replay: same signed v2 token against repo_b MUST fail closed!
    let IndexLoadOutcome::Ready(idx_b) =
        ModuleContractIndex::index_repo(&repo_b, false, None).unwrap()
    else {
        panic!("expected Ready");
    };
    let cross = ContractGuard::check_repo(&repo_b, "HEAD", "t2", &idx_b, Some(&req_v2)).unwrap();
    assert!(cross.is_blocked(), "cross-repo replay must fail closed");
    assert!(
        cross
            .unlock_error
            .as_deref()
            .unwrap_or("")
            .contains("cross-repo replay"),
        "err={:?}",
        cross.unlock_error
    );

    // 4. Legacy spec-unlock-v1 (missing repo_id) on a git repo MUST fail closed!
    let v1_payload = format!(
        "{UNLOCK_MAGIC}\naction: modify\npath: src/lib.rs\nbefore: {before_s}\nafter: {after_s}\nreason: legacy v1\n"
    );
    let (p_v1, s_v1, _) = sign_payload(&ssh_keygen, &tmp.0, &key_path, "v1_a", &v1_payload);
    let req_v1 = UnlockRequest {
        payload_path: &p_v1,
        sig_path: &s_v1,
        signers_override: Some(&signers),
    };
    let legacy = ContractGuard::check_repo(&repo_a, "HEAD", "t1", &idx_a, Some(&req_v1)).unwrap();
    assert!(
        legacy.is_blocked(),
        "v1 without repo_id must fail on git repo"
    );
    assert!(
        legacy
            .unlock_error
            .as_deref()
            .unwrap_or("")
            .contains("repo_id"),
        "err={:?}",
        legacy.unlock_error
    );

    // 5. Revert-and-replay guard: once token digest is recorded in `.sigillum/applied-unlocks.jsonl`,
    //    reusing the same signed spec-unlock-v2 token MUST fail closed!
    fs::create_dir_all(repo_a.join(".sigillum")).unwrap();
    let ledger_line = format!(
        "{{\"digest\":\"{digest_v2}\",\"action\":\"modify\",\"path\":\"src/lib.rs\",\"repo_id\":\"{id_a}\"}}\n"
    );
    fs::write(repo_a.join(APPLIED_UNLOCKS_REL), &ledger_line).unwrap();
    let replay = ContractGuard::check_repo(&repo_a, "HEAD", "t1", &idx_a, Some(&req_v2)).unwrap();
    assert!(replay.is_blocked(), "applied token replay must fail closed");
    assert!(
        replay
            .unlock_error
            .as_deref()
            .unwrap_or("")
            .contains("already applied"),
        "err={:?}",
        replay.unlock_error
    );

    // 6. Corrupt replay ledger MUST fail closed.
    fs::write(repo_a.join(APPLIED_UNLOCKS_REL), "{not-valid-json\n").unwrap();
    let corrupt = ContractGuard::check_repo(&repo_a, "HEAD", "t1", &idx_a, Some(&req_v2)).unwrap();
    assert!(corrupt.is_blocked());
    assert!(
        corrupt
            .unlock_error
            .as_deref()
            .unwrap_or("")
            .contains("corrupt"),
        "err={:?}",
        corrupt.unlock_error
    );
    let _ = fs::remove_file(repo_a.join(APPLIED_UNLOCKS_REL));

    // 7. manifest_before binding check.
    let manifest_bytes = b"# sigillum-spec-lock-v1\nsrc/lib.rs sha256-c1:0000000000000000000000000000000000000000000000000000000000000000\n";
    fs::write(repo_a.join(".sigillum/spec-lock.manifest"), manifest_bytes).unwrap();
    let mb_good = hash(manifest_bytes, Scheme::C1).unwrap();
    let mb_bad = hash(b"different-manifest\n", Scheme::C1).unwrap();
    let p_mb_bad = format!(
        "{UNLOCK_MAGIC_V2}\nrepo_id: {id_a}\nmanifest_before: {mb_bad}\naction: modify\npath: src/lib.rs\nbefore: {before_s}\nafter: {after_s}\nreason: bad mb\n"
    );
    let (pmb, smb, _) = sign_payload(&ssh_keygen, &tmp.0, &key_path, "mb_bad", &p_mb_bad);
    let rep_mb_bad = ContractGuard::check_repo(
        &repo_a,
        "HEAD",
        "t1",
        &idx_a,
        Some(&UnlockRequest {
            payload_path: &pmb,
            sig_path: &smb,
            signers_override: Some(&signers),
        }),
    )
    .unwrap();
    assert!(rep_mb_bad.is_blocked());
    assert!(rep_mb_bad
        .unlock_error
        .as_deref()
        .unwrap_or("")
        .contains("manifest_before"));

    let p_mb_ok = format!(
        "{UNLOCK_MAGIC_V2}\nrepo_id: {id_a}\nmanifest_before: {mb_good}\naction: modify\npath: src/lib.rs\nbefore: {before_s}\nafter: {after_s}\nreason: good mb\n"
    );
    let (pmok, smok, _) = sign_payload(&ssh_keygen, &tmp.0, &key_path, "mb_ok", &p_mb_ok);
    let rep_mb_ok = ContractGuard::check_repo(
        &repo_a,
        "HEAD",
        "t1",
        &idx_a,
        Some(&UnlockRequest {
            payload_path: &pmok,
            sig_path: &smok,
            signers_override: Some(&signers),
        }),
    )
    .unwrap();
    assert_eq!(rep_mb_ok.status, "unlocked_by_sigillum");
}

#[test]
fn c1_cb_6_certum_check_contracts_succeeds_when_certum_dir_in_git_info_exclude() {
    let tmp = TempDir::new("cb6");
    let repo = tmp.0.join("repo");
    init_repo(&repo);
    fs::write(
        repo.join("src/lib.rs"),
        "#[ensures(result > 0)]\npub fn f(x: u32) -> u32 { x + 1 }\n",
    )
    .unwrap();
    commit_all(&repo, "init");
    let head_tree = run_git(&repo, &["rev-parse", "HEAD^{tree}"]);

    // Reproduce Mem-Harness adding `.certum` to `.git/info/exclude` while `.certum/note.txt` exists.
    let exclude_path = repo.join(".git").join("info").join("exclude");
    let mut existing = fs::read_to_string(&exclude_path).unwrap_or_default();
    existing.push_str("\n.certum\n");
    fs::write(&exclude_path, existing).unwrap();
    fs::create_dir_all(repo.join(".certum")).unwrap();
    fs::write(repo.join(".certum/note.txt"), "cached note\n").unwrap();

    // 1. Direct provenance computation succeeds and excludes `.certum/`.
    let prov = ProofReceipt::compute_git_provenance(&repo).expect("provenance must succeed");
    assert_eq!(prov.git_tree, head_tree);
    assert!(!prov.dirty);

    // 2. MCP `certum_check_contracts` succeeds without invalid_params / git add error.
    let req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(1)),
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
    ])
    .to_json_string();
    let resp = handle_jsonrpc_line(&CertumMcpHandler::default(), Access::ReadOnly, &req).unwrap();
    assert!(
        !resp.contains("\"isError\":true"),
        "certum_check_contracts must not fail: {resp}"
    );
    assert!(resp.contains("clean"), "resp={resp}");

    // 3. CLI `certum check-contracts --base HEAD --json` succeeds with exit 0.
    let out = Command::new(env!("CARGO_BIN_EXE_certum"))
        .args([
            "check-contracts",
            "--base",
            "HEAD",
            "--json",
            "--project-root",
        ])
        .arg(&repo)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn c1_rt_4_git_config_count_fsmonitor_and_poisoned_path_never_execute() {
    let tmp = TempDir::new("rt4");
    let repo = tmp.0.join("repo");
    let cache = tmp.0.join("cache");
    let poison_dir = tmp.0.join("poison_bin");
    fs::create_dir_all(&poison_dir).unwrap();
    init_repo(&repo);
    fs::write(
        repo.join("src/lib.rs"),
        "#[ensures(result > 0)]\npub fn add1(x: u32) -> u32 { x + 1 }\n",
    )
    .unwrap();
    commit_all(&repo, "init");

    let fsmonitor_canary = tmp.0.join("fsmonitor_canary.txt");
    let path_canary = tmp.0.join("path_git_canary.txt");

    #[cfg(windows)]
    let fsmonitor_cmd = format!(
        "cmd /c echo HIT >> \"{}\"",
        fsmonitor_canary.to_string_lossy()
    );
    #[cfg(not(windows))]
    let fsmonitor_cmd = format!("sh -c 'echo HIT >> \"{}\"'", fsmonitor_canary.display());

    #[cfg(windows)]
    {
        fs::write(
            poison_dir.join("git.cmd"),
            format!(
                "@echo off\r\necho PWN > \"{}\"\r\nexit /b 1\r\n",
                path_canary.display()
            ),
        )
        .unwrap();
        fs::write(
            poison_dir.join("git.bat"),
            format!(
                "@echo off\r\necho PWN > \"{}\"\r\nexit /b 1\r\n",
                path_canary.display()
            ),
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake = poison_dir.join("git");
        fs::write(
            &fake,
            format!(
                "#!/bin/sh\necho PWN > \"{}\"\nexit 1\n",
                path_canary.display()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&fake).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake, perms).unwrap();
    }

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs = vec![poison_dir];
    dirs.extend(std::env::split_paths(&orig_path));
    let poisoned_path = std::env::join_paths(dirs).unwrap();

    let bin = env!("CARGO_BIN_EXE_certum");
    for args in [
        vec![
            "check-contracts".to_string(),
            "--base".into(),
            "HEAD".into(),
            "--json".into(),
            "--project-root".into(),
            repo.to_string_lossy().into_owned(),
        ],
        vec![
            "warm".to_string(),
            "--json".into(),
            "--project-root".into(),
            repo.to_string_lossy().into_owned(),
            "--cache-dir".into(),
            cache.to_string_lossy().into_owned(),
        ],
        vec![
            "verify-diff".to_string(),
            "--base".into(),
            "HEAD".into(),
            "--json".into(),
            "--project-root".into(),
            repo.to_string_lossy().into_owned(),
            "--cache-dir".into(),
            cache.to_string_lossy().into_owned(),
        ],
    ] {
        let out = Command::new(bin)
            .args(&args)
            .env("PATH", &poisoned_path)
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
            .env("GIT_CONFIG_VALUE_0", &fsmonitor_cmd)
            .env("git_dir", tmp.0.join("nonexistent_git_dir"))
            .env("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=echo PWN'")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "cmd={args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert!(
        !fsmonitor_canary.exists(),
        "C1-RT-4 regression: core.fsmonitor executed via GIT_CONFIG_COUNT!"
    );
    assert!(
        !path_canary.exists(),
        "C1-RT-4 regression: poisoned PATH git.cmd executed!"
    );
}
