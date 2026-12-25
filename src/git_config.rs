//! Pure-Rust, symlink-guarded `core.autocrlf` resolution for `GitExec`.
//!
//! First principles:
//! 1. `GitExec` sets `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=NUL` to block
//!    hostile `core.fsmonitor` / `core.sshCommand` / `include.path` execution.
//! 2. On Windows, Git for Windows sets `core.autocrlf = true` in
//!    `<GitInstallDir>/etc/gitconfig`; dropping it breaks clean CRLF checkouts,
//!    while blindly forcing `-c core.autocrlf=true` breaks repos whose local
//!    `.git/config` sets `core.autocrlf = false` or `input`.
//! 3. Reading `.git/config` (and linked worktree `config.worktree`) first in pure
//!    Rust, then falling back to trusted `<GitInstallDir>/etc/gitconfig`, preserves
//!    exact EOL normalization with zero subprocess or hook execution.

use std::env;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use crate::path_guard::PathGuard;
use crate::velum::root::{has_ntfs_ads, strip_verbatim_prefix};

/// Maximum bytes read from `.git/config`, `config.worktree`, or `etc/gitconfig` (256 KiB).
const MAX_GITCONFIG_BYTES: u64 = 256 * 1024;

/// Stateless pure-Rust `core.autocrlf` resolver.
pub struct GitConfigLookup;

impl GitConfigLookup {
    /// Resolve `core.autocrlf` checking repo-local `.git/config` (and linked
    /// worktree `config.worktree`) first, falling back to trusted system `gitconfig`.
    pub fn resolve_core_autocrlf(repo_root: &Path, git_bin: &Path) -> Option<&'static str> {
        read_local_core_autocrlf(repo_root).or_else(|| read_system_core_autocrlf(git_bin))
    }

    /// Parse the last valid `[core]` `autocrlf` setting from gitconfig text.
    pub fn parse_gitconfig_autocrlf(text: &str) -> Option<&'static str> {
        let mut in_core = false;
        let mut result: Option<&'static str> = None;
        for raw_line in text.strip_prefix('\u{feff}').unwrap_or(text).lines() {
            let mut rest = raw_line.trim_start();
            if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
                continue;
            }
            if let Some(after_open) = rest.strip_prefix('[') {
                let Some((header, after_close)) = after_open.split_once(']') else {
                    in_core = false;
                    continue;
                };
                in_core = header.trim().eq_ignore_ascii_case("core");
                rest = after_close.trim_start();
                if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
                    continue;
                }
            }
            if !in_core {
                continue;
            }
            let cleaned = strip_comment(rest).trim();
            if let Some((k, v)) = cleaned.split_once('=') {
                if k.trim().eq_ignore_ascii_case("autocrlf") {
                    if let Some(norm) = normalize_autocrlf(v) {
                        result = Some(norm);
                    }
                }
            } else if cleaned.eq_ignore_ascii_case("autocrlf") {
                result = Some("true");
            }
        }
        result
    }
}

fn read_local_core_autocrlf(repo_root: &Path) -> Option<&'static str> {
    let (git_dir, common_dir) = find_git_dirs(repo_root)?;
    let mut val = read_gitconfig_autocrlf(&common_dir.join("config"), false);
    if git_dir != common_dir {
        if let Some(wt_val) = read_gitconfig_autocrlf(&git_dir.join("config.worktree"), false) {
            val = Some(wt_val);
        }
    }
    val
}

fn find_git_dirs(start: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = strip_verbatim_prefix(start);
    loop {
        let marker = cur.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&marker) {
            if PathGuard::is_symlink_or_reparse(&meta) {
                return None;
            }
            if meta.is_dir() {
                return Some((marker.clone(), marker));
            }
            if !meta.is_file() {
                return None;
            }
            let raw = read_small_regular(&marker, 4096)?;
            let line = raw.lines().find(|l| !l.trim().is_empty())?.trim();
            if !line.get(..7)?.eq_ignore_ascii_case("gitdir:") {
                return None;
            }
            let target = line[7..].trim();
            if target.is_empty() || PathGuard::is_windows_device_path(target) {
                return None;
            }
            let git_dir = resolve_rel_path(&cur, Path::new(target))?;
            let commondir_path = git_dir.join("commondir");
            let common_dir = match fs::symlink_metadata(&commondir_path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => git_dir.clone(),
                Err(_) => return None,
                Ok(_) => {
                    let raw_cd = read_small_regular(&commondir_path, 4096)?;
                    let cd_target = raw_cd.trim();
                    if cd_target.is_empty() || PathGuard::is_windows_device_path(cd_target) {
                        return None;
                    }
                    resolve_rel_path(&git_dir, Path::new(cd_target))?
                }
            };
            return Some((git_dir, common_dir));
        }
        if !cur.pop() {
            return None;
        }
    }
}

/// Resolve `target` (relative to `base` or absolute) while checking EVERY path segment
/// with `symlink_metadata` + `is_symlink_or_reparse` BEFORE calling `fs::canonicalize`.
fn resolve_rel_path(base: &Path, target: &Path) -> Option<PathBuf> {
    let raw_target = target.to_string_lossy();
    if raw_target.trim().is_empty()
        || raw_target.chars().any(|c| c.is_ascii_control())
        || PathGuard::is_windows_device_path(&raw_target)
        || has_ntfs_ads(target)
    {
        return None;
    }
    let joined = if target.is_absolute() {
        strip_verbatim_prefix(target)
    } else {
        strip_verbatim_prefix(base).join(target)
    };
    let abs = if joined.is_absolute() {
        joined
    } else {
        strip_verbatim_prefix(&env::current_dir().ok()?.join(joined))
    };
    let mut cur = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.pop() || !cur.is_absolute() {
                    return None;
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                #[cfg(target_os = "macos")]
                if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                    continue;
                }
                let meta = fs::symlink_metadata(&cur).ok()?;
                if PathGuard::is_symlink_or_reparse(&meta) {
                    return None;
                }
            }
        }
    }
    let final_meta = fs::symlink_metadata(&cur).ok()?;
    if PathGuard::is_symlink_or_reparse(&final_meta) || !final_meta.is_dir() {
        return None;
    }
    fs::canonicalize(&cur)
        .map(|p| strip_verbatim_prefix(&p))
        .ok()
}

fn read_system_core_autocrlf(git_bin: &Path) -> Option<&'static str> {
    #[cfg(windows)]
    {
        let base = git_bin.parent()?.parent()?;
        let mut cands = Vec::new();
        let name = base.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "mingw64" | "mingw32" | "usr"
        ) {
            if let Some(root) = base.parent() {
                cands.push(root.join("etc").join("gitconfig"));
            }
        }
        cands.push(base.join("etc").join("gitconfig"));
        cands
            .into_iter()
            .find_map(|c| read_gitconfig_autocrlf(&c, true))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = git_bin;
        let path = Path::new("/etc/gitconfig");
        let meta = fs::symlink_metadata(path).ok()?;
        if PathGuard::is_symlink_or_reparse(&meta)
            || !meta.is_file()
            || meta.uid() != 0
            || (meta.mode() & 0o022) != 0
        {
            return None;
        }
        read_gitconfig_autocrlf(path, true)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = git_bin;
        None
    }
}

fn read_gitconfig_autocrlf(path: &Path, check_ancestors: bool) -> Option<&'static str> {
    if check_ancestors && PathGuard::check_ancestors_no_symlinks(path, true).is_err() {
        return None;
    }
    let text = read_small_regular(path, MAX_GITCONFIG_BYTES)?;
    GitConfigLookup::parse_gitconfig_autocrlf(&text)
}

fn read_small_regular(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if PathGuard::is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::new();
    File::open(path)
        .ok()?
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    (buf.len() as u64 <= max_bytes).then(|| String::from_utf8_lossy(&buf).into_owned())
}

fn strip_comment(s: &str) -> &str {
    let (mut in_q, mut esc) = (false, false);
    for (idx, b) in s.bytes().enumerate() {
        if in_q {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_q = false;
            }
        } else if b == b'"' {
            in_q = true;
        } else if b == b'#' || b == b';' {
            return &s[..idx];
        }
    }
    s
}

fn normalize_autocrlf(raw: &str) -> Option<&'static str> {
    let t = raw.trim();
    let u = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(t)
        .trim();
    match u.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some("true"),
        "false" | "no" | "off" | "0" | "" => Some("false"),
        "input" => Some("input"),
        _ => None,
    }
}
