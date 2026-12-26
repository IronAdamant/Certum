//! Combined Suite #2 regression tests for Certum:
//! - C2-RT-4 [P1]: Direct hashing of gitignored `.cargo/config.toml` and
//!   `.cargo/config` (with symlink/reparse & size guards), `Cargo.toml`
//!   `package.build = "<path>"` custom build scripts (confined inside repo root),
//!   and `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS` env vars in `build_config_digest`
//!   and `ProofKey(F)`.
//! - C2-E2E-1 [P0]: Pure-Rust `core.autocrlf` lookup respecting local `.git/config`
//!   (and linked worktree `commondir`/`config.worktree`) first, falling back to
//!   trusted `<GitInstallDir>/etc/gitconfig`, keeping CRLF clean checkouts AND
//!   `core.autocrlf=false` repos exact while keeping `core.fsmonitor=false`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use certum::build_config::{BuildConfigDigester, MAX_BUILD_CONFIG_BYTES};
use certum::contract_ast::{IndexLoadOutcome, ModuleContractIndex};
use certum::git_config::GitConfigLookup;
use certum::git_exec::GitExec;
use certum::receipt::ProofReceipt;
use certum::velum::crypto::id_hex;
use certum::velum::json::JsonValue;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("certum-c2-{tag}-{}", id_hex(6)));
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
        .env("GIT_AUTHOR_NAME", "Certum C2")
        .env("GIT_AUTHOR_EMAIL", "c2@certum.local")
        .env("GIT_COMMITTER_NAME", "Certum C2")
        .env("GIT_COMMITTER_EMAIL", "c2@certum.local")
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
    run_git(dir, &["config", "user.email", "c2@certum.local"]);
    run_git(dir, &["config", "user.name", "Certum C2"]);
}

fn commit_all(dir: &Path, msg: &str) {
    run_git(dir, &["add", "-A"]);
    run_git(dir, &["commit", "-q", "-m", msg]);
}

fn inspect_proof_key(repo: &Path, cache: &Path, envs: &[(&str, &str)]) -> (String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_certum"));
    cmd.args([
        "cache-inspect",
        "--function",
        "inc",
        "--project-root",
        &repo.to_string_lossy(),
        "--cache-dir",
        &cache.to_string_lossy(),
        "--json",
        "--verbose",
    ])
    .env_remove("RUSTFLAGS")
    .env_remove("CARGO_ENCODED_RUSTFLAGS")
    .stdin(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json = JsonValue::parse(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    let key = json
        .get("proof_key")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();
    let cfg_hash = json
        .get("components")
        .and_then(|c| c.get("build_config_hash"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();
    (key, cfg_hash)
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
fn c2_rt_4_gitignored_cargo_config_custom_build_and_rustflags_invalidate_key() {
    let tmp = TempDir::new("rt4");
    let repo = tmp.0.join("repo");
    let cache = tmp.0.join("cache");
    init_repo(&repo);

    let cargo_base = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"custom_build.rs\"\n";
    let custom_v1 = "fn main() { println!(\"cargo:rustc-cfg=v1\"); }\n";
    let lib_src = "#[ensures(result > x)]\npub fn inc(x: u32) -> u32 { x + 1 }\n";
    fs::write(repo.join(".gitignore"), ".cargo\n").unwrap();
    fs::write(repo.join("Cargo.toml"), cargo_base).unwrap();
    fs::write(repo.join("custom_build.rs"), custom_v1).unwrap();
    fs::write(repo.join("src/lib.rs"), lib_src).unwrap();
    commit_all(&repo, "init");

    let (k0, h0) = inspect_proof_key(&repo, &cache, &[]);

    // 1. Gitignored `.cargo/config.toml` added & edited MUST change proof_key!
    fs::create_dir_all(repo.join(".cargo")).unwrap();
    fs::write(
        repo.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"--cfg\", \"a\"]\n",
    )
    .unwrap();
    let (k_cfg1, h_cfg1) = inspect_proof_key(&repo, &cache, &[]);
    assert_ne!(k_cfg1, k0, "gitignored .cargo/config.toml must alter key");
    assert_ne!(h_cfg1, h0);

    fs::write(
        repo.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"--cfg\", \"backdoor\"]\n",
    )
    .unwrap();
    let (k_cfg2, h_cfg2) = inspect_proof_key(&repo, &cache, &[]);
    assert_ne!(
        k_cfg2, k_cfg1,
        "editing gitignored .cargo/config.toml must alter key"
    );
    assert_ne!(h_cfg2, h_cfg1);
    fs::remove_file(repo.join(".cargo/config.toml")).unwrap();

    // 2. Gitignored legacy `.cargo/config` MUST also alter proof_key!
    fs::write(
        repo.join(".cargo/config"),
        "[build]\nrustflags = [\"--cfg\", \"legacy\"]\n",
    )
    .unwrap();
    let (k_leg, _) = inspect_proof_key(&repo, &cache, &[]);
    assert_ne!(k_leg, k0, "gitignored .cargo/config must alter key");
    fs::remove_dir_all(repo.join(".cargo")).unwrap();

    // 3. Modifying `custom_build.rs` declared via `package.build` MUST change proof_key!
    fs::write(
        repo.join("custom_build.rs"),
        "fn main() { println!(\"cargo:rustc-cfg=backdoor\"); }\n",
    )
    .unwrap();
    let (k_bld, h_bld) = inspect_proof_key(&repo, &cache, &[]);
    assert_ne!(k_bld, k0, "custom package.build script edit must alter key");
    assert_ne!(h_bld, h0);
    fs::write(repo.join("custom_build.rs"), custom_v1).unwrap();

    // 4. `RUSTFLAGS` env var MUST immediately change proof_key!
    let (k_rf, h_rf) = inspect_proof_key(&repo, &cache, &[("RUSTFLAGS", "--cfg backdoor")]);
    assert_ne!(k_rf, k0, "RUSTFLAGS must invalidate proof_key");
    assert_ne!(h_rf, h0);

    // 5. `CARGO_ENCODED_RUSTFLAGS` env var MUST immediately change proof_key & differ from RUSTFLAGS!
    let (k_enc, h_enc) = inspect_proof_key(
        &repo,
        &cache,
        &[("CARGO_ENCODED_RUSTFLAGS", "--cfg\x1fbackdoor")],
    );
    assert_ne!(
        k_enc, k0,
        "CARGO_ENCODED_RUSTFLAGS must invalidate proof_key"
    );
    assert_ne!(h_enc, h0);
    assert_ne!(
        k_enc, k_rf,
        "RUSTFLAGS and CARGO_ENCODED_RUSTFLAGS must not collide"
    );
}

#[test]
fn c2_rt_4_toml_parser_and_symlink_escape_size_guards() {
    // TOML parser edge cases.
    assert_eq!(
        BuildConfigDigester::parse_cargo_package_build(
            b"[package]\nname = \"x\"\nbuild = \"scripts/gen.rs\" # comment\n"
        )
        .as_deref(),
        Some("scripts/gen.rs")
    );
    assert_eq!(
        BuildConfigDigester::parse_cargo_package_build(b"[package]\nbuild = 'single_quoted.rs'\n")
            .as_deref(),
        Some("single_quoted.rs")
    );
    assert_eq!(
        BuildConfigDigester::parse_cargo_package_build(
            b"package.build = \"top_dotted.rs\"\n[dependencies]\n"
        )
        .as_deref(),
        Some("top_dotted.rs")
    );
    assert_eq!(
        BuildConfigDigester::parse_cargo_package_build(
            b"[package]\nbuild = false\n[profile.dev]\nbuild = \"ignored.rs\"\n"
        ),
        None
    );

    let tmp = TempDir::new("rt4-guards");
    let repo = tmp.0.join("repo");
    let outside = tmp.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("config.toml"), "[build]\nrustflags = []\n").unwrap();
    init_repo(&repo);
    fs::write(repo.join(".gitignore"), ".cargo\n").unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn inc(x: u32) -> u32 { x + 1 }\n",
    )
    .unwrap();

    // 1. Escaping `package.build = "../outside/escape.rs"` fails closed!
    for bad in ["../outside/escape.rs", "/etc/passwd", r"C:\Windows\win.ini"] {
        fs::write(
            repo.join("Cargo.toml"),
            format!("[package]\nname = \"d\"\nversion = \"0.1.0\"\nbuild = \"{bad}\"\n"),
        )
        .unwrap();
        let err = ModuleContractIndex::index_repo(&repo, false, None).unwrap_err();
        assert!(err.contains("unsafe path rejected"), "bad={bad} err={err}");
    }
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"d\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    commit_all(&repo, "clean");

    // 2. Oversized gitignored `.cargo/config.toml` (> 1 MiB) fails closed!
    fs::create_dir_all(repo.join(".cargo")).unwrap();
    fs::write(
        repo.join(".cargo/config.toml"),
        vec![b' '; (MAX_BUILD_CONFIG_BYTES as usize) + 16],
    )
    .unwrap();
    let err = ModuleContractIndex::index_repo(&repo, false, None).unwrap_err();
    assert!(err.contains("exceeds maximum allowed size"), "err={err}");
    fs::remove_dir_all(repo.join(".cargo")).unwrap();

    // 3. Symlink/junction `.cargo` pointing outside repo fails closed!
    let cargo_link = repo.join(".cargo");
    if make_dir_link(&outside, &cargo_link) {
        let err = ModuleContractIndex::index_repo(&repo, false, None).unwrap_err();
        assert!(err.contains("symlink or reparse"), "err={err}");
        let _ = fs::remove_dir(&cargo_link).or_else(|_| fs::remove_file(&cargo_link));
    }

    // Clean repo indexes cleanly again.
    assert!(matches!(
        ModuleContractIndex::index_repo(&repo, false, None).unwrap(),
        IndexLoadOutcome::Ready(_)
    ));
}

#[test]
fn c2_e2e_1_pure_rust_core_autocrlf_local_first_system_fallback_and_worktree() {
    // 1. Pure-Rust INI parser unit cases.
    assert_eq!(
        GitConfigLookup::parse_gitconfig_autocrlf("[core]\n\tautocrlf = true\n"),
        Some("true")
    );
    assert_eq!(
        GitConfigLookup::parse_gitconfig_autocrlf(
            "[CORE]\n\tautocrlf = true\n[other]\n\tautocrlf = false\n"
        ),
        Some("true")
    );
    assert_eq!(
        GitConfigLookup::parse_gitconfig_autocrlf(
            "[core]\n\tautocrlf = true\n[core]\n\tautocrlf = \"false\" ; comment\n"
        ),
        Some("false")
    );
    assert_eq!(
        GitConfigLookup::parse_gitconfig_autocrlf("[core] autocrlf = input # inline\n"),
        Some("input")
    );
    assert_eq!(
        GitConfigLookup::parse_gitconfig_autocrlf("[core \"sub\"]\n\tautocrlf = false\n"),
        None
    );
    assert_eq!(
        GitConfigLookup::parse_gitconfig_autocrlf("[core]\n\tautocrlf = $(evil)\n"),
        None
    );

    let git_bin = GitExec::system_git().expect("trusted system git");
    let tmp = TempDir::new("e2e1");

    // 2. Local `core.autocrlf = false` MUST override system `core.autocrlf = true`,
    //    and a clean repo with committed CRLF bytes must have `dirty == false`!
    let repo_false = tmp.0.join("repo_false");
    init_repo(&repo_false);
    run_git(&repo_false, &["config", "core.autocrlf", "false"]);
    fs::write(
        repo_false.join("src/lib.rs"),
        "pub fn a() -> u32 {\r\n    1\r\n}\r\n",
    )
    .unwrap();
    commit_all(&repo_false, "crlf blob with autocrlf=false");
    let head_tree_false = run_git(&repo_false, &["rev-parse", "HEAD^{tree}"]);

    assert_eq!(
        GitExec::resolve_core_autocrlf(&repo_false, &git_bin),
        Some("false")
    );
    let prov_false = ProofReceipt::compute_git_provenance(&repo_false).unwrap();
    assert_eq!(
        prov_false.git_tree, head_tree_false,
        "local core.autocrlf=false must preserve committed CRLF tree"
    );
    assert!(!prov_false.dirty);

    // 3. Local `core.autocrlf = input` respected first.
    run_git(&repo_false, &["config", "core.autocrlf", "input"]);
    assert_eq!(
        GitExec::resolve_core_autocrlf(&repo_false, &git_bin),
        Some("input")
    );

    // 4. Repo WITHOUT local `core.autocrlf`: falls back to trusted system `etc/gitconfig`.
    //    On Windows with system `core.autocrlf = true`, clean CRLF checkout must match `HEAD^{tree}`!
    let repo_sys = tmp.0.join("repo_sys");
    init_repo(&repo_sys);
    fs::write(
        repo_sys.join("src/lib.rs"),
        "pub fn b() -> u32 {\n    2\n}\n",
    )
    .unwrap();
    commit_all(&repo_sys, "lf blob");
    let head_tree_sys = run_git(&repo_sys, &["rev-parse", "HEAD^{tree}"]);
    fs::remove_file(repo_sys.join("src/lib.rs")).unwrap();
    run_git(&repo_sys, &["checkout", "--", "."]);
    let prov_sys = ProofReceipt::compute_git_provenance(&repo_sys).unwrap();
    assert_eq!(
        prov_sys.git_tree, head_tree_sys,
        "clean checkout under system autocrlf must match HEAD^{{tree}}"
    );
    assert!(!prov_sys.dirty);

    // 5. Linked worktree inherits commondir `.git/config` `core.autocrlf = false`.
    run_git(&repo_false, &["config", "core.autocrlf", "false"]);
    let wt_dir = tmp.0.join("wt_a");
    run_git(
        &repo_false,
        &["worktree", "add", "-q", &wt_dir.to_string_lossy(), "HEAD"],
    );
    assert!(
        wt_dir.join(".git").is_file(),
        "worktree .git must be a file"
    );
    assert_eq!(
        GitExec::resolve_core_autocrlf(&wt_dir, &git_bin),
        Some("false")
    );
    let prov_wt = ProofReceipt::compute_git_provenance(&wt_dir).unwrap();
    assert_eq!(prov_wt.git_tree, head_tree_false);
    assert!(!prov_wt.dirty);
}
