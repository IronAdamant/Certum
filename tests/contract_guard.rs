//! Verifies the semantic contract anti-weakening guard and out-of-band
//! `Sigillum` `spec-unlock-v1` OpenSSH signature & replay-protection checks.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use certum::contract_guard::{ContractGuard, UnlockRequest, UNLOCK_NAMESPACE};
use certum::velum::crypto::id_hex;
use certum::velum::stamp::{canonicalise, hash, Scheme};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certum-guard-test-{tag}-{}", id_hex(6)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn find_ssh_keygen() -> String {
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        let p = PathBuf::from(root)
            .join("System32")
            .join("OpenSSH")
            .join("ssh-keygen.exe");
        if p.is_file() {
            return p.to_string_lossy().into_owned();
        }
    }
    "ssh-keygen".to_string()
}

fn sign_payload(
    dir: &Path,
    key_path: &Path,
    namespace: &str,
    payload_text: &str,
) -> (PathBuf, PathBuf) {
    let payload_path = dir.join(format!("unlock-{}.txt", id_hex(4)));
    let canon = canonicalise(payload_text.as_bytes(), Scheme::C1).unwrap();
    fs::write(&payload_path, &canon).unwrap();

    let status = Command::new(find_ssh_keygen())
        .args([
            "-Y",
            "sign",
            "-f",
            &key_path.to_string_lossy(),
            "-n",
            namespace,
            &payload_path.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("ssh-keygen -Y sign must succeed");
    assert!(status.success(), "ssh-keygen -Y sign exited {status}");
    let sig_path = PathBuf::from(format!("{}.sig", payload_path.display()));
    assert!(sig_path.is_file());
    (payload_path, sig_path)
}

#[test]
fn impl_only_and_proof_lemma_edits_are_clean() {
    let mut base = BTreeMap::new();
    base.insert(
        "src/wire/header.rs".to_string(),
        r#"
#[requires(len <= 4096)]
#[ensures(result <= 4096)]
pub fn decode_header(len: usize) -> usize {
    len
}
"#
        .to_string(),
    );

    let mut head = BTreeMap::new();
    head.insert(
        "src/wire/header.rs".to_string(),
        r#"
#[requires(len <= 4096)]
#[ensures(result <= 4096)] // formatting + comment ok
pub fn decode_header(len: usize) -> usize {
    let clamped = len;
    clamped
}
"#
        .to_string(),
    );
    head.insert(
        "proofs/header_lemmas.rs".to_string(),
        "#[ensures(true)]\npub fn lemma_non_negative() {}\n".to_string(),
    );

    let report = ContractGuard::check_in_memory(&base, &head, "HEAD", "0000", None).unwrap();
    assert_eq!(report.status, "clean");
    assert!(!report.is_blocked());
    assert!(report.violations.is_empty());
}

#[test]
fn deleting_or_weakening_ensures_or_adding_requires_blocks_without_unlock() {
    let mut base = BTreeMap::new();
    base.insert(
        "src/wire/header.rs".to_string(),
        r#"
#[requires(len <= 4096)]
#[ensures(result <= 4096)]
pub fn decode_header(len: usize) -> usize { len }
"#
        .to_string(),
    );

    // 1. Delete #[ensures]
    let mut head_del = BTreeMap::new();
    head_del.insert(
        "src/wire/header.rs".to_string(),
        "#[requires(len <= 4096)]\npub fn decode_header(len: usize) -> usize { len }\n".to_string(),
    );
    let rep_del = ContractGuard::check_in_memory(&base, &head_del, "HEAD", "0000", None).unwrap();
    assert_eq!(rep_del.status, "contract_weakening_blocked");
    assert!(rep_del.is_blocked());
    assert_eq!(rep_del.violations.len(), 1);
    assert_eq!(rep_del.violations[0].kind, "deleted_clause");
    assert_eq!(rep_del.violations[0].clause_type, "ensures");

    // 2. Weaken #[ensures]
    let mut head_mod = BTreeMap::new();
    head_mod.insert(
        "src/wire/header.rs".to_string(),
        "#[requires(len <= 4096)]\n#[ensures(result <= 99999)]\npub fn decode_header(len: usize) -> usize { len }\n".to_string(),
    );
    let rep_mod = ContractGuard::check_in_memory(&base, &head_mod, "HEAD", "0000", None).unwrap();
    assert_eq!(rep_mod.status, "contract_weakening_blocked");
    assert_eq!(rep_mod.violations[0].kind, "modified_clause");

    // 3. Add a new #[requires] precondition (weakens caller contract!)
    let mut head_req = BTreeMap::new();
    head_req.insert(
        "src/wire/header.rs".to_string(),
        "#[requires(len <= 4096)]\n#[requires(len > 0)]\n#[ensures(result <= 4096)]\npub fn decode_header(len: usize) -> usize { len }\n".to_string(),
    );
    let rep_req = ContractGuard::check_in_memory(&base, &head_req, "HEAD", "0000", None).unwrap();
    assert_eq!(rep_req.status, "contract_weakening_blocked");
    assert_eq!(rep_req.violations[0].kind, "added_precondition");
}

#[test]
fn valid_sigillum_unlock_accepts_and_replay_or_wrong_namespace_rejects() {
    let dir = temp_dir("sigillum-ssh");
    let key_path = dir.join("reviewer_ed25519");
    let gen = Command::new(find_ssh_keygen())
        .args([
            "-t",
            "ed25519",
            "-N",
            "",
            "-q",
            "-f",
            &key_path.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .status()
        .expect("ssh-keygen must be available on host");
    assert!(gen.success(), "key generation failed");

    let pub_key = fs::read_to_string(dir.join("reviewer_ed25519.pub")).unwrap();
    let signers_path = dir.join("allowed_signers");
    fs::write(
        &signers_path,
        format!("human-reviewer {}\n", pub_key.trim()),
    )
    .unwrap();

    let v1 = "#[ensures(result <= 4096)]\npub fn decode(x: usize) -> usize { x }\n".to_string();
    let v2 = "#[ensures(result <= 8192)]\npub fn decode(x: usize) -> usize { x }\n".to_string();
    let v3 = "#[ensures(result <= 16384)]\npub fn decode(x: usize) -> usize { x }\n".to_string();

    let stamp_v1 = hash(v1.as_bytes(), Scheme::C1).unwrap();
    let stamp_v2 = hash(v2.as_bytes(), Scheme::C1).unwrap();

    let payload_text = format!(
        "spec-unlock-v1\naction: modify\npath: src/wire/header.rs\nbefore: {stamp_v1}\nafter: {stamp_v2}\nreason: approved frame size increase\n"
    );
    let (payload_path, sig_path) = sign_payload(&dir, &key_path, UNLOCK_NAMESPACE, &payload_text);

    let mut base = BTreeMap::new();
    base.insert("src/wire/header.rs".to_string(), v1);
    let mut head = BTreeMap::new();
    head.insert("src/wire/header.rs".to_string(), v2.clone());

    let req = UnlockRequest {
        payload_path: &payload_path,
        sig_path: &sig_path,
        signers_override: Some(&signers_path),
    };
    let ok_rep = ContractGuard::check_in_memory(&base, &head, "HEAD", "tree1", Some(&req)).unwrap();
    assert_eq!(
        ok_rep.status, "unlocked_by_sigillum",
        "err={:?}",
        ok_rep.unlock_error
    );
    assert!(ok_rep.sigillum_unlock_verified);
    assert!(!ok_rep.is_blocked());

    // Replay attack: now base is v2 and head is v3, replaying v1->v2 token MUST fail closed!
    let mut base2 = BTreeMap::new();
    base2.insert("src/wire/header.rs".to_string(), v2);
    let mut head3 = BTreeMap::new();
    head3.insert("src/wire/header.rs".to_string(), v3);
    let replay_rep =
        ContractGuard::check_in_memory(&base2, &head3, "HEAD", "tree2", Some(&req)).unwrap();
    assert_eq!(replay_rep.status, "contract_weakening_blocked");
    assert!(!replay_rep.sigillum_unlock_verified);
    assert!(replay_rep
        .unlock_error
        .as_deref()
        .unwrap_or("")
        .contains("before"));

    // Wrong OpenSSH namespace must fail closed!
    let (bad_ns_p, bad_ns_s) = sign_payload(&dir, &key_path, "wrong-namespace", &payload_text);
    let bad_req = UnlockRequest {
        payload_path: &bad_ns_p,
        sig_path: &bad_ns_s,
        signers_override: Some(&signers_path),
    };
    let bad_ns_rep =
        ContractGuard::check_in_memory(&base, &head, "HEAD", "tree1", Some(&bad_req)).unwrap();
    assert_eq!(bad_ns_rep.status, "contract_weakening_blocked");
    assert!(!bad_ns_rep.sigillum_unlock_verified);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn git_mv_rename_with_deleted_contract_is_blocked_by_no_renames() {
    let dir = temp_dir("rename-bypass");
    let run_git = |args: &[&str]| {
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
    run_git(&["init", "-q"]);
    fs::create_dir_all(dir.join("src")).unwrap();
    let orig = "#[requires(x < 100)]\n#[ensures(result <= 100)]\npub fn f(x: usize) -> usize {\n    let a = x + 0;\n    let b = a + 0;\n    let c = b + 0;\n    c\n}\n";
    fs::write(dir.join("src/old.rs"), orig).unwrap();
    run_git(&["add", "src/old.rs"]);
    run_git(&["commit", "-q", "-m", "baseline"]);

    // Rename file via `git mv` AND strip the #[ensures] clause (high similarity -> git rename!).
    run_git(&["mv", "src/old.rs", "src/new.rs"]);
    fs::write(
        dir.join("src/new.rs"),
        orig.replace("#[ensures(result <= 100)]\n", ""),
    )
    .unwrap();
    run_git(&["add", "src/new.rs"]);

    let certum::contract_ast::IndexLoadOutcome::Ready(head_idx) =
        certum::contract_ast::ModuleContractIndex::index_repo(&dir, false, None).unwrap()
    else {
        panic!("expected Ready");
    };
    let rep = ContractGuard::check_repo(&dir, "HEAD", "tree", &head_idx, None).unwrap();
    assert_eq!(rep.status, "contract_weakening_blocked");
    assert!(rep.is_blocked());
    assert!(
        rep.violations
            .iter()
            .any(|v| v.file == "src/old.rs" && v.kind == "deleted_clause"),
        "violations={:?}",
        rep.violations
    );

    let _ = fs::remove_dir_all(&dir);
}
