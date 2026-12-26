//! Pure-`std`, `#![forbid(unsafe_code)]` OS account trust-root resolution for
//! out-of-band `Sigillum` OpenSSH signature verification.
//!
//! First principles:
//! 1. Never trust `USERPROFILE`, `HOME`, `HOMEDRIVE`, `HOMEPATH`, `PATH`, or
//!    unvalidated `SystemRoot`/`ProgramData` env vars when locating
//!    `<os-home>/.config/sigillum/allowed_signers` or the OS `ssh-keygen` binary.
//! 2. On Windows, resolve the current process SID via trusted `System32\whoami.exe`
//!    and read `HKLM\...\ProfileList\<SID>\ProfileImagePath` via `System32\reg.exe`
//!    under `env_clear()` + `CREATE_NO_WINDOW`. On Unix, query UID via `/usr/bin/id`
//!    and resolve the home directory via `/etc/passwd` or `/usr/bin/getent`.
//! 3. Verify EVERY ancestor segment from root through `home` down to
//!    `allowed_signers` is a non-symlink, non-NTFS-reparse directory or regular file.

#[cfg(unix)]
use std::fs;
#[cfg(windows)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::path_guard::PathGuard;
use crate::velum::crypto::sha256_hex;
use crate::velum::root::strip_verbatim_prefix;

/// Stateless resolver for OS account home, `allowed_signers`, and OS `ssh-keygen`.
pub struct SigillumTrustRoot;

impl SigillumTrustRoot {
    /// Resolve the true OS account profile directory, ignoring `USERPROFILE` / `HOME`.
    pub fn os_account_home_dir() -> Option<PathBuf> {
        os_account_home_inner().filter(|p| p.is_absolute())
    }

    /// Resolve `<home>/.config/sigillum/allowed_signers`, verifying that `home`
    /// itself and every ancestor/leaf segment is non-symlink and non-reparse.
    pub fn resolve_allowed_signers_under_home(home: &Path) -> Result<PathBuf, String> {
        if !home.is_absolute() {
            return Err("OS home directory must be absolute".to_string());
        }
        let target = home
            .join(".config")
            .join("sigillum")
            .join("allowed_signers");
        check_ancestors_no_symlinks(&target, true)?;
        Ok(strip_verbatim_prefix(&target))
    }

    /// Resolve Sigillum's OS-home externalized applied-unlocks ledger directory under
    /// an explicit `home` (`<home>/AppData/Local/sigillum/applied-unlocks` on Windows,
    /// `<home>/.local/state/sigillum/applied-unlocks` on Unix), refusing symlinks/reparse
    /// points on every existing ancestor segment.
    pub fn external_applied_unlocks_dir_under_home(home: &Path) -> Result<PathBuf, String> {
        if !home.is_absolute() {
            return Err("OS home directory must be absolute".to_string());
        }
        let clean_home = strip_verbatim_prefix(home);
        #[cfg(windows)]
        let dir = clean_home
            .join("AppData")
            .join("Local")
            .join("sigillum")
            .join("applied-unlocks");
        #[cfg(not(windows))]
        let dir = clean_home
            .join(".local")
            .join("state")
            .join("sigillum")
            .join("applied-unlocks");
        PathGuard::check_existing_dir_no_symlinks(&dir, "external unlock ledger path", true)?;
        Ok(dir)
    }

    /// Resolve Sigillum's externalized anti-replay ledger file path under an explicit `home`,
    /// keyed by `sha256(repo_id)` verbatim with `Sigillum/src/spec_lock_repo.rs`.
    pub fn external_unlock_ledger_path_under_home(
        home: &Path,
        repo_id: &str,
    ) -> Result<PathBuf, String> {
        let dir = Self::external_applied_unlocks_dir_under_home(home)?;
        let key = sha256_hex(repo_id.as_bytes());
        Ok(dir.join(format!("{key}.jsonl")))
    }

    /// Resolve Sigillum's externalized anti-replay ledger file path strictly via the
    /// true OS account home directory (never trusting `USERPROFILE`, `HOME`,
    /// `LOCALAPPDATA`, `XDG_STATE_HOME`, or `SIGILLUM_STATE_DIR`).
    pub fn external_unlock_ledger_path(repo_id: &str) -> Result<PathBuf, String> {
        let home = Self::os_account_home_dir().ok_or_else(|| {
            "cannot resolve true OS account home directory for external unlock ledger".to_string()
        })?;
        Self::external_unlock_ledger_path_under_home(&home, repo_id)
    }

    /// Resolve the active `allowed_signers` file (either OS account default or test override).
    pub fn resolve_allowed_signers(override_path: Option<&Path>) -> Result<PathBuf, String> {
        if let Some(p) = override_path {
            return PathGuard::check_regular_no_traversal(p, "allowed_signers", None);
        }
        let home = Self::os_account_home_dir().ok_or_else(|| {
            "cannot resolve true OS account home directory for allowed_signers".to_string()
        })?;
        Self::resolve_allowed_signers_under_home(&home)
    }

    /// Resolve the OS `ssh-keygen` binary by fixed trusted OS directories only.
    pub fn find_ssh_keygen() -> Result<String, String> {
        #[cfg(windows)]
        {
            if let Some(sys_root) = trusted_windows_system_root() {
                let mut candidates = vec![sys_root
                    .join("System32")
                    .join("OpenSSH")
                    .join("ssh-keygen.exe")];
                if let Some(drive) = windows_drive_prefix(&sys_root) {
                    candidates.push(PathBuf::from(format!(
                        r"{drive}\Program Files\Git\usr\bin\ssh-keygen.exe"
                    )));
                }
                for cand in candidates {
                    if check_ancestors_no_symlinks(&cand, true).is_ok() {
                        return Ok(cand.to_string_lossy().into_owned());
                    }
                }
            }
            Err("OS ssh-keygen not found under trusted Windows system directory".to_string())
        }
        #[cfg(unix)]
        {
            for p in [
                "/usr/bin/ssh-keygen",
                "/bin/ssh-keygen",
                "/opt/homebrew/bin/ssh-keygen",
                "/usr/local/bin/ssh-keygen",
            ] {
                if check_ancestors_no_symlinks(Path::new(p), true).is_ok() {
                    return Ok(p.to_string());
                }
            }
            Err("OS ssh-keygen not found at standard system paths".to_string())
        }
        #[cfg(not(any(windows, unix)))]
        {
            Err("OS ssh-keygen unsupported on this platform".to_string())
        }
    }

    /// Minimal trusted environment for `ssh-keygen` (no caller `USERPROFILE`/`HOME`/`PATH`).
    pub fn trusted_ssh_env() -> Vec<(String, String)> {
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut out = vec![("PATH".to_string(), String::new())];
        #[cfg(windows)]
        if let Some(sys_root) = trusted_windows_system_root() {
            if let Some(drive) = windows_drive_prefix(&sys_root) {
                out.push(("ProgramData".to_string(), format!(r"{drive}\ProgramData")));
            }
            out.push((
                "SystemRoot".to_string(),
                sys_root.to_string_lossy().into_owned(),
            ));
        }
        out
    }

    /// Verify a regular file path has no control chars, `..` traversal, or symlink/reparse ancestors/leaf.
    pub fn check_regular_no_traversal(path: &Path, label: &str) -> Result<(), String> {
        PathGuard::check_regular_no_traversal(path, label, None).map(|_| ())
    }
}

fn check_ancestors_no_symlinks(path: &Path, expect_file: bool) -> Result<(), String> {
    PathGuard::check_ancestors_no_symlinks(path, expect_file)
}

#[cfg(windows)]
fn windows_drive_prefix(path: &Path) -> Option<String> {
    let b = path.to_str()?.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
}

#[cfg(windows)]
fn trusted_windows_system_root() -> Option<PathBuf> {
    let is_valid = |root: &Path| {
        let exe = root.join("System32").join("whoami.exe");
        check_ancestors_no_symlinks(&exe, true).is_ok()
    };
    let default_root = PathBuf::from(r"C:\Windows");
    if is_valid(&default_root) {
        return Some(default_root);
    }
    let env_root = PathBuf::from(std::env::var_os("SystemRoot")?);
    let normals: Vec<_> = env_root
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if normals.len() == 1
        && normals[0].to_string_lossy().eq_ignore_ascii_case("Windows")
        && windows_drive_prefix(&env_root).is_some()
        && is_valid(&env_root)
    {
        Some(env_root)
    } else {
        None
    }
}

#[cfg(windows)]
fn run_clean_windows_tool(exe: &Path, args: &[&str], sys_root: &Path) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new(exe)
        .args(args)
        .env_clear()
        .env("SystemRoot", sys_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
fn os_account_home_inner() -> Option<PathBuf> {
    let sys_root = trusted_windows_system_root()?;
    let sys32 = sys_root.join("System32");
    let whoami_out = run_clean_windows_tool(
        &sys32.join("whoami.exe"),
        &["/user", "/fo", "csv", "/nh"],
        &sys_root,
    )?;
    let sid = whoami_out
        .lines()
        .find(|l| !l.trim().is_empty())?
        .rsplit(',')
        .next()?
        .trim()
        .trim_matches('"');
    if !sid.starts_with("S-")
        || sid.len() < 5
        || !sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    {
        return None;
    }
    let reg_key = format!(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
    let reg_out = run_clean_windows_tool(
        &sys32.join("reg.exe"),
        &["query", &reg_key, "/v", "ProfileImagePath"],
        &sys_root,
    )?;
    for line in reg_out.lines() {
        if !line.contains("ProfileImagePath") {
            continue;
        }
        let val = line
            .split_once("REG_EXPAND_SZ")
            .or_else(|| line.split_once("REG_SZ"))?
            .1
            .trim();
        if val.is_empty() {
            return None;
        }
        return expand_trusted_win_vars(val, &sys_root).map(PathBuf::from);
    }
    None
}

#[cfg(windows)]
fn expand_trusted_win_vars(raw: &str, sys_root: &Path) -> Option<String> {
    let drive = windows_drive_prefix(sys_root)?;
    let root_s = sys_root.to_string_lossy();
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("%systemdrive%") {
        return Some(format!("{drive}{}", &raw[raw.len() - rest.len()..]));
    }
    if let Some(rest) = lower.strip_prefix("%systemroot%") {
        return Some(format!("{root_s}{}", &raw[raw.len() - rest.len()..]));
    }
    Some(raw.to_string())
}

#[cfg(unix)]
fn trusted_unix_sys_bin(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canon) else {
        return false;
    };
    meta.is_file()
        && meta.uid() == 0
        && (meta.mode() & 0o022) == 0
        && (meta.mode() & 0o111) != 0
        && canon
            .parent()
            .and_then(|p| fs::metadata(p).ok())
            .is_some_and(|pm| pm.is_dir() && (pm.mode() & 0o002) == 0)
}

#[cfg(unix)]
fn unix_real_uid() -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(uid) = rest.split_whitespace().next() {
                    if !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()) {
                        return Some(uid.to_string());
                    }
                }
            }
        }
    }
    let id_bin = ["/usr/bin/id", "/bin/id"]
        .into_iter()
        .find(|p| trusted_unix_sys_bin(Path::new(p)))?;
    let out = Command::new(id_bin)
        .arg("-u")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit())).then_some(uid)
}

#[cfg(unix)]
fn os_account_home_inner() -> Option<PathBuf> {
    let uid = unix_real_uid()?;
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        if let Some(home) = parse_passwd_home(&passwd, &uid) {
            return Some(home);
        }
    }
    #[cfg(target_os = "macos")]
    if trusted_unix_sys_bin(Path::new("/usr/bin/dscacheutil")) {
        if let Ok(dc) = Command::new("/usr/bin/dscacheutil")
            .args(["-q", "user", "-a", "uid", &uid])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            if dc.status.success() {
                for line in String::from_utf8_lossy(&dc.stdout).lines() {
                    if let Some(rest) = line.strip_prefix("dir:") {
                        let home = rest.trim();
                        if !home.is_empty() && home.starts_with('/') {
                            return Some(PathBuf::from(home));
                        }
                    }
                }
            }
        }
    }
    if trusted_unix_sys_bin(Path::new("/usr/bin/getent")) {
        if let Ok(ge) = Command::new("/usr/bin/getent")
            .args(["passwd", &uid])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            if ge.status.success() {
                if let Some(home) = parse_passwd_home(&String::from_utf8_lossy(&ge.stdout), &uid) {
                    return Some(home);
                }
            }
        }
    }
    None
}

#[cfg(unix)]
fn parse_passwd_home(text: &str, uid: &str) -> Option<PathBuf> {
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 6 && fields[2] == uid && !fields[5].is_empty() {
            return Some(PathBuf::from(fields[5]));
        }
    }
    None
}

#[cfg(not(any(windows, unix)))]
fn os_account_home_inner() -> Option<PathBuf> {
    None
}
