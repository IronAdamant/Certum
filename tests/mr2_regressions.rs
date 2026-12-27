//! Meta-Adversarial Review #2 regression tests for Certum:
//! - MR2-S-2 [P0]: `ProofReceipt::sigillum_unlock` (`{ payload, sig }` repo-relative POSIX paths).
//! - MR2-S-4 / MR2-L-9 [P1]: External OS-home applied-unlocks replay ledger (even if `.sigillum/` deleted).
//! - MR2-S-7 [P1]: All 19 shared suite tool-state dotdirs excluded from untracked `git_tree` staging.
//! - MR2-S-14 [P1]: `GitConfigLookup::resolve_rel_path` checks symlinks/reparse BEFORE `canonicalize`.
//! - MR2-L-8 [P1]: `CARGO_BUILD_RUSTFLAGS`, ancestor `../.cargo/config{,.toml}`, and `$CARGO_HOME/config{,.toml}`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use certum::backends::{BackendBinaries, BackendKind};
use certum::build_config::MAX_BUILD_CONFIG_BYTES;
use certum::contract_ast::{IndexLoadOutcome, ModuleContractIndex};
use certum::contract_guard::{ContractGuard, UnlockRequest, UNLOCK_MAGIC_V2};
use certum::git_config::GitConfigLookup;
use certum::git_exec::GitExec;
use certum::proof_cache::ProofCache;
use certum::proof_key::{KeyComponents, ProofKeyComputation};
use certum::receipt::{ProofReceipt, SigillumUnlockRef};
use certum::sigillum_trust::SigillumTrustRoot;
use certum::sigillum_unlock::{SigillumUnlock, UNLOCK_NAMESPACE};
use certum::velum::crypto::{id_hex, sha256_hex};
use certum::velum::json::JsonValue;
use certum::velum::stamp::{canonicalise, hash, Scheme};
use certum::verify_service::{ServiceOutcome, VerifyService};

const SUITE_DOTDIRS: &str = ".adsertio .atlas .bilanx .certum .chisel .coordinationhub \
.fabrica .legatus .libellus .limes .mem-harness .praxis .probatio .relatum \
.sigillum .stele-context .trammel .vigil .wikifier";

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("certum-mr2-{tag}-{}", id_hex(6)));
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
    let out = Command::new(GitExec::system_git().expect("trusted git"))
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Certum MR2")
        .env("GIT_AUTHOR_EMAIL", "mr2@certum.local")
        .env("GIT_COMMITTER_NAME", "Certum MR2")
        .env("GIT_COMMITTER_EMAIL", "mr2@certum.local")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_commit(dir: &Path, files: &[(&str, &str)]) {
    fs::create_dir_all(dir.join("src")).unwrap();
    run_git(dir, &["init", "-q"]);
    run_git(dir, &["config", "user.email", "mr2@certum.local"]);
    run_git(dir, &["config", "user.name", "Certum MR2"]);
    for (rel, body) in files {
        let p = dir.join(rel);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).unwrap();
        }
        fs::write(p, body).unwrap();
    }
    run_git(dir, &["add", "-A"]);
    run_git(dir, &["commit", "-q", "-m", "init"]);
}

fn make_mock_kani(dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let p = dir.join("mock_kani.cmd");
        let s = "@echo off\r\nif \"%1\"==\"--version\" (echo kani 0.59.0 & exit /b 0)\r\necho VERIFICATION:- SUCCESSFUL\r\nexit /b 0\r\n";
        fs::write(&p, s).unwrap();
        p
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("mock_kani.sh");
        let s = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'kani 0.59.0'; exit 0; fi\necho 'VERIFICATION:- SUCCESSFUL'\n";
        fs::write(&p, s).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
        p
    }
}

fn sign_unlock(dir: &Path, payload_path: &Path, text: &str) -> (PathBuf, PathBuf, String) {
    let bin = SigillumTrustRoot::find_ssh_keygen().expect("OS ssh-keygen");
    let key = dir.join("mr2_ed25519");
    let g = Command::new(&bin)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(g.status.success());
    let pubk = fs::read_to_string(dir.join("mr2_ed25519.pub")).unwrap();
    let signers = dir.join("allowed_signers");
    fs::write(&signers, format!("human@certum.local {}\n", pubk.trim())).unwrap();
    if let Some(p) = payload_path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    let canon = canonicalise(text.as_bytes(), Scheme::C1).unwrap();
    fs::write(payload_path, &canon).unwrap();
    let digest = hash(&canon, Scheme::C1).unwrap().to_string();
    let s = Command::new(&bin)
        .args(["-Y", "sign", "-f"])
        .arg(&key)
        .args(["-n", UNLOCK_NAMESPACE])
        .arg(payload_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(s.status.success());
    (
        signers,
        PathBuf::from(format!("{}.sig", payload_path.display())),
        digest,
    )
}

fn make_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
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

#[test]
fn mr2_s_2_unlocked_verify_diff_populates_repo_relative_sigillum_unlock() {
    let tmp = TempDir::new("s2");
    let (repo, cache_dir) = (tmp.0.join("repo"), tmp.0.join("cache"));
    let v1 = "#[ensures(result <= 4096)]\npub fn decode(x: usize) -> usize { x }\n";
    let v2 = "#[ensures(result <= 8192)]\npub fn decode(x: usize) -> usize { x }\n";
    init_commit(&repo, &[("src/lib.rs", v1)]);
    fs::write(repo.join("src/lib.rs"), v2).unwrap();

    let repo_id = SigillumUnlock::repo_identity(&repo);
    let b_s = hash(v1.as_bytes(), Scheme::C1).unwrap();
    let a_s = hash(v2.as_bytes(), Scheme::C1).unwrap();
    let payload_text = format!(
        "{UNLOCK_MAGIC_V2}\nrepo_id: {repo_id}\nnonce: s2\naction: modify\npath: src/lib.rs\nbefore: {b_s}\nafter: {a_s}\nreason: \"ok\"\n"
    );
    let payload_path = repo.join(".sigillum").join("unlock.txt");
    let (signers, sig_path, _) = sign_unlock(&tmp.0, &payload_path, &payload_text);
    let svc = VerifyService::new(BackendBinaries {
        kani: Some(make_mock_kani(&tmp.0).to_string_lossy().into_owned()),
        ..BackendBinaries::default()
    });
    let cache = ProofCache::new(cache_dir.clone());
    let req = UnlockRequest {
        payload_path: &payload_path,
        sig_path: &sig_path,
        signers_override: Some(&signers),
    };
    let kani = Some(BackendKind::Kani);
    let ServiceOutcome::Done(r) = svc
        .verify_diff(
            &repo,
            &cache,
            false,
            "HEAD",
            kani,
            Some(1),
            Some(&req),
            5000,
            30,
        )
        .unwrap()
    else {
        panic!("expected Done");
    };
    assert_eq!(r.contract_guard, "unlocked_by_sigillum");
    assert_eq!(
        r.sigillum_unlock,
        Some(SigillumUnlockRef {
            payload: ".sigillum/unlock.txt".into(),
            sig: ".sigillum/unlock.txt.sig".into(),
        })
    );
    let disk_raw = fs::read_to_string(cache_dir.join("receipts/latest.json")).unwrap();
    for doc in [r.to_full_json(), JsonValue::parse(&disk_raw).unwrap()] {
        let su = doc.get("sigillum_unlock").expect("sigillum_unlock");
        let p = su.get("payload").and_then(JsonValue::as_str);
        let s = su.get("sig").and_then(JsonValue::as_str);
        assert_eq!(
            (p, s),
            (
                Some(".sigillum/unlock.txt"),
                Some(".sigillum/unlock.txt.sig")
            )
        );
    }
    let ServiceOutcome::Done(blocked) = svc
        .verify_diff(&repo, &cache, false, "HEAD", kani, Some(1), None, 5000, 30)
        .unwrap()
    else {
        panic!("expected Done");
    };
    assert_eq!(blocked.contract_guard, "weakening_blocked");
    assert!(blocked.sigillum_unlock.is_none());
    assert!(blocked.to_full_json().get("sigillum_unlock").is_none());
}

#[test]
fn mr2_s_4_and_l_9_external_os_home_ledger_blocks_replay_without_local_sigillum() {
    let tmp = TempDir::new("s4");
    let (repo, fake_home) = (tmp.0.join("repo"), tmp.0.join("fake_home"));
    fs::create_dir_all(&fake_home).unwrap();
    let v1 = "#[ensures(result <= 4096)]\npub fn decode(x: usize) -> usize { x }\n";
    let v2 = "#[ensures(result <= 8192)]\npub fn decode(x: usize) -> usize { x }\n";
    init_commit(&repo, &[("src/lib.rs", v1)]);
    fs::write(repo.join("src/lib.rs"), v2).unwrap();

    let repo_id = SigillumUnlock::repo_identity(&repo);
    let expected_file = format!("{}.jsonl", sha256_hex(repo_id.as_bytes()));
    let ext_path =
        SigillumTrustRoot::external_unlock_ledger_path_under_home(&fake_home, &repo_id).unwrap();
    assert_eq!(
        ext_path.file_name().and_then(|n| n.to_str()),
        Some(expected_file.as_str())
    );
    let os_home = SigillumTrustRoot::os_account_home_dir().expect("true OS home");
    assert!(SigillumTrustRoot::external_unlock_ledger_path(&repo_id)
        .unwrap()
        .starts_with(&os_home));

    let payload_text = format!(
        "{UNLOCK_MAGIC_V2}\nrepo_id: {repo_id}\nnonce: s4\naction: modify\npath: src/lib.rs\nbefore: {}\nafter: {}\nreason: \"ok\"\n",
        hash(v1.as_bytes(), Scheme::C1).unwrap(),
        hash(v2.as_bytes(), Scheme::C1).unwrap()
    );
    let payload_path = tmp.0.join("u.txt");
    let (signers, sig_path, digest) = sign_unlock(&tmp.0, &payload_path, &payload_text);
    let req = UnlockRequest {
        payload_path: &payload_path,
        sig_path: &sig_path,
        signers_override: Some(&signers),
    };
    let violations = ContractGuard::diff_indices(
        &ModuleContractIndex::from_sources(&BTreeMap::from([("src/lib.rs".into(), v1.into())])),
        &ModuleContractIndex::from_sources(&BTreeMap::from([("src/lib.rs".into(), v2.into())])),
    );
    let base_raw = BTreeMap::from([("src/lib.rs".into(), v1.as_bytes().to_vec())]);
    let head_raw = BTreeMap::from([("src/lib.rs".into(), v2.as_bytes().to_vec())]);
    let verify = || {
        SigillumUnlock::verify_for_repo_with_home(
            Some(&repo),
            &req,
            &violations,
            &base_raw,
            &head_raw,
            Some(&fake_home),
        )
    };

    assert!(verify().is_ok());
    assert!(!repo.join(".sigillum").exists());
    fs::create_dir_all(ext_path.parent().unwrap()).unwrap();
    fs::write(&ext_path, format!("{{\"digest\":\"{digest}\",\"action\":\"modify\",\"path\":\"src/lib.rs\",\"repo_id\":\"{repo_id}\"}}\n")).unwrap();
    assert!(verify().unwrap_err().contains("already applied"));

    fs::write(&ext_path, "{bad-json\n").unwrap();
    assert!(verify().unwrap_err().contains("corrupt"));

    let sig_parent = ext_path.parent().unwrap().parent().unwrap();
    fs::remove_dir_all(sig_parent).unwrap();
    let decoy = tmp.0.join("decoy");
    fs::create_dir_all(&decoy).unwrap();
    if make_dir_link(&decoy, sig_parent) {
        assert!(verify().unwrap_err().contains("symlink or reparse"));
        let _ = fs::remove_dir(sig_parent);
    }
}

#[test]
fn mr2_s_7_all_19_suite_tool_state_dotdirs_excluded_from_git_tree() {
    let tmp = TempDir::new("s7");
    let repo = tmp.0.join("repo");
    init_commit(
        &repo,
        &[
            ("src/lib.rs", "pub fn clean() -> u32 { 1 }\n"),
            (".sigillum/spec-lock.manifest", "# sigillum-spec-lock-v1\n"),
        ],
    );
    let head_tree = run_git(&repo, &["rev-parse", "HEAD^{tree}"]);
    for d in SUITE_DOTDIRS.split_whitespace() {
        let dir = repo.join(d);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("state.json"), "{\"ok\":true}\n").unwrap();
    }
    let prov = ProofReceipt::compute_git_provenance(&repo).unwrap();
    assert_eq!(prov.git_tree, head_tree);
    assert!(!prov.dirty);

    fs::write(repo.join("src/untracked.rs"), "pub fn extra() {}\n").unwrap();
    let dirty = ProofReceipt::compute_git_provenance(&repo).unwrap();
    assert_ne!(dirty.git_tree, head_tree);
    assert!(dirty.dirty);
}

#[test]
fn cold_repo_readonly_and_absent_info_exclude_ignores_all_sibling_tool_stores() {
    let tmp = TempDir::new("cold-exclude");
    let repo = tmp.0.join("repo");
    init_commit(&repo, &[("src/lib.rs", "pub fn clean() -> u32 { 1 }\n")]);
    let head_tree = run_git(&repo, &["rev-parse", "HEAD^{tree}"]);

    // Make `.git/info/exclude` empty and read-only (`0444`), simulating `legatus wrap`.
    let info_exclude = repo.join(".git/info/exclude");
    fs::write(&info_exclude, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&info_exclude, fs::Permissions::from_mode(0o444)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(&info_exclude).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&info_exclude, perms).unwrap();
    }

    for rel in [
        ".adsertio/claims/c1.md",
        ".libellus/notes/n1.md",
        ".swarmnotes/r1.md",
        ".swarmwork/w1.txt",
        ".wikifier_staging/wk_cache",
        ".hub/state.json",
        ".stele/idx",
        ".mnema/db",
        "_harness/ready.json",
        ".trammel",
    ] {
        let full = repo.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, "tool-state\n").unwrap();
    }

    let prov_ro = ProofReceipt::compute_git_provenance(&repo).unwrap();
    assert_eq!(prov_ro.git_tree, head_tree);
    assert!(!prov_ro.dirty);

    // Restore writability, remove `.git/info/exclude`, and re-verify absent exclude behavior.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&info_exclude, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut perms = fs::metadata(&info_exclude).unwrap().permissions();
            perms.set_readonly(false);
            fs::set_permissions(&info_exclude, perms).unwrap();
        }
    }
    fs::remove_file(&info_exclude).unwrap();

    let prov_absent = ProofReceipt::compute_git_provenance(&repo).unwrap();
    assert_eq!(prov_absent.git_tree, head_tree);
    assert!(!prov_absent.dirty);

    // Real untracked source file MUST still change `git_tree` and mark `dirty == true`.
    fs::write(repo.join("src/extra.rs"), "pub fn extra() -> u32 { 2 }\n").unwrap();
    let dirty = ProofReceipt::compute_git_provenance(&repo).unwrap();
    assert_ne!(dirty.git_tree, head_tree);
    assert!(dirty.dirty);
}

#[test]
fn mr2_s_14_git_config_resolve_rel_path_refuses_junctions_before_canonicalize() {
    let tmp = TempDir::new("s14");
    let real_git = tmp.0.join("real_git");
    let bogus_bin = tmp.0.join("no_git.exe");
    fs::create_dir_all(&real_git).unwrap();
    fs::write(real_git.join("config"), "[core]\n\tautocrlf = false\n").unwrap();

    let junc = tmp.0.join("gitdir_junc");
    if make_dir_link(&real_git, &junc) {
        let fake_repo = tmp.0.join("fake_repo");
        fs::create_dir_all(&fake_repo).unwrap();
        fs::write(
            fake_repo.join(".git"),
            format!("gitdir: {}\n", junc.display()),
        )
        .unwrap();
        assert_eq!(
            GitConfigLookup::resolve_core_autocrlf(&fake_repo, &bogus_bin),
            None
        );

        let (wt_repo, wt_git) = (tmp.0.join("wt_repo"), tmp.0.join("wt_git"));
        fs::create_dir_all(&wt_repo).unwrap();
        fs::create_dir_all(&wt_git).unwrap();
        fs::write(
            wt_repo.join(".git"),
            format!("gitdir: {}\n", wt_git.display()),
        )
        .unwrap();
        fs::write(wt_git.join("commondir"), "../gitdir_junc\n").unwrap();
        assert_eq!(
            GitConfigLookup::resolve_core_autocrlf(&wt_repo, &bogus_bin),
            None
        );
        let _ = fs::remove_dir(&junc);
    }

    let main_repo = tmp.0.join("main_repo");
    init_commit(&main_repo, &[("src/lib.rs", "pub fn ok() {}\n")]);
    run_git(&main_repo, &["config", "core.autocrlf", "false"]);
    let wt = tmp.0.join("wt_ok");
    run_git(
        &main_repo,
        &["worktree", "add", "-q", &wt.to_string_lossy(), "HEAD"],
    );
    assert_eq!(
        GitConfigLookup::resolve_core_autocrlf(&wt, &bogus_bin),
        Some("false")
    );
}

fn run_cache_inspect(
    repo: &Path,
    cache: &Path,
    cargo_home: &Path,
    envs: &[(&str, &str)],
) -> JsonValue {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_certum"));
    cmd.args([
        "cache-inspect",
        "--function",
        "inc",
        "--backend",
        "kani",
        "--project-root",
        &repo.to_string_lossy(),
        "--cache-dir",
        &cache.to_string_lossy(),
        "--json",
        "--verbose",
    ])
    .env_remove("RUSTFLAGS")
    .env_remove("CARGO_ENCODED_RUSTFLAGS")
    .env_remove("CARGO_BUILD_RUSTFLAGS")
    .env("CARGO_HOME", cargo_home)
    .stdin(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    JsonValue::parse(String::from_utf8_lossy(&out.stdout).trim()).unwrap()
}

#[test]
fn mr2_l_8_cargo_build_rustflags_ancestor_and_cargo_home_invalidate_cache() {
    let tmp = TempDir::new("l8");
    let parent = tmp.0.join("parent");
    let (repo, cache_dir, cargo_home) =
        (parent.join("repo"), tmp.0.join("cache"), tmp.0.join("ch"));
    fs::create_dir_all(&cargo_home).unwrap();
    init_commit(
        &repo,
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "#[ensures(result > x)]\npub fn inc(x: u32) -> u32 { x + 1 }\n",
            ),
        ],
    );

    let base = run_cache_inspect(&repo, &cache_dir, &cargo_home, &[]);
    let base_key = base
        .get("proof_key")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();
    let comp = ProofKeyComputation {
        function: "inc".into(),
        proof_key: base_key.clone(),
        components: KeyComponents::from_json(base.get("components").unwrap()).unwrap(),
        fail_closed_macro_or_wildcard: false,
    };
    ProofCache::new(cache_dir.clone())
        .put_entry(
            &comp,
            &JsonValue::object(vec![("status", JsonValue::Str("proved".into()))]),
        )
        .unwrap();
    let hit = run_cache_inspect(&repo, &cache_dir, &cargo_home, &[]);
    assert_eq!(hit.get("cache_hit"), Some(&JsonValue::Bool(true)));

    let check_miss = |envs: &[(&str, &str)]| {
        let j = run_cache_inspect(&repo, &cache_dir, &cargo_home, envs);
        assert_eq!(j.get("cache_hit"), Some(&JsonValue::Bool(false)));
        assert_ne!(
            j.get("proof_key").and_then(JsonValue::as_str),
            Some(base_key.as_str())
        );
    };
    check_miss(&[("CARGO_BUILD_RUSTFLAGS", "--cfg my_cfg")]);

    let p_cargo = parent.join(".cargo");
    fs::create_dir_all(&p_cargo).unwrap();
    fs::write(
        p_cargo.join("config.toml"),
        "[build]\nrustflags = [\"--cfg\", \"a\"]\n",
    )
    .unwrap();
    check_miss(&[]);
    fs::remove_file(p_cargo.join("config.toml")).unwrap();

    fs::write(
        p_cargo.join("config"),
        "[build]\nrustflags = [\"--cfg\", \"b\"]\n",
    )
    .unwrap();
    check_miss(&[]);
    fs::remove_dir_all(&p_cargo).unwrap();

    fs::write(
        cargo_home.join("config.toml"),
        "[build]\nrustflags = [\"--cfg\", \"c\"]\n",
    )
    .unwrap();
    check_miss(&[]);
    fs::remove_file(cargo_home.join("config.toml")).unwrap();

    fs::create_dir_all(&p_cargo).unwrap();
    fs::write(
        p_cargo.join("config.toml"),
        vec![b' '; (MAX_BUILD_CONFIG_BYTES as usize) + 16],
    )
    .unwrap();
    let err_big = ModuleContractIndex::index_repo(&repo, false, None).unwrap_err();
    assert!(err_big.contains("exceeds maximum allowed size"));
    fs::remove_dir_all(&p_cargo).unwrap();

    let outside = tmp.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    if make_dir_link(&outside, &p_cargo) {
        let err_sym = ModuleContractIndex::index_repo(&repo, false, None).unwrap_err();
        assert!(err_sym.contains("symlink or reparse"));
        let _ = fs::remove_dir(&p_cargo).or_else(|_| fs::remove_file(&p_cargo));
    }
    let ok = ModuleContractIndex::index_repo(&repo, false, None).unwrap();
    assert!(matches!(ok, IndexLoadOutcome::Ready(_)));
}
