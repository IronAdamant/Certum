//! Shared path-confinement, NTFS normalization, DOS device, ADS, and
//! root-to-leaf ancestor symlink/NTFS-reparse guard (`#![forbid(unsafe_code)]`).
//!
//! First principles:
//! 1. Rejects Windows device namespaces (`\\.\...`, non-drive `\\?\...`),
//!    reserved DOS device names (`CON`, `CONIN$`, `CONOUT$`, `CLOCK$`, `PRN`,
//!    `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and NTFS Alternate Data
//!    Streams (`:stream`) unconditionally.
//! 2. Protects `.git` and `.sigillum` internals (normalized for NTFS trailing
//!    dots/spaces and 8.3 short-name canonicalization) from `--cache-dir` writes.
//! 3. Confines MCP unlock paths lexically inside `project_root` BEFORE any
//!    filesystem stat so out-of-root host files never leak existence oracles,
//!    then enforces ancestor-to-leaf symlink/reparse checks and 64 KiB read caps.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::git_exec::GitExec;
use crate::velum::git_union::compute_union_paths;
#[cfg(target_os = "macos")]
use crate::velum::root::normalize_separators;
use crate::velum::root::{has_ntfs_ads, sanitize_ntfs_path, strip_verbatim_prefix};

/// Maximum allowed byte length for `Sigillum` `unlock_payload` and `unlock_sig` files (64 KiB).
pub const MAX_UNLOCK_FILE_BYTES: u64 = 64 * 1024;

/// Stateless path-safety validator shared by cache, trust-root, unlock, and MCP modules.
pub struct PathGuard;

impl PathGuard {
    /// Returns `true` if `meta` is a symbolic link or Windows NTFS reparse point (junction/symlink).
    pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
        }
        false
    }

    /// Returns `true` if `raw` targets a Windows device namespace or reserved DOS device name.
    pub fn is_windows_device_path(raw: &str) -> bool {
        let b = raw.as_bytes();
        let has_ns = |x: &[u8; 3], y: &[u8; 3]| {
            b.len() >= 3
                && (&b[..3] == x || &b[..3] == y)
                && (b.len() == 3 || matches!(b[3], b'\\' | b'/'))
        };
        if has_ns(br"\\.", b"//.") {
            return true;
        }
        if has_ns(br"\\?", b"//?") {
            let is_unc = b.len() >= 8
                && b[4..7].eq_ignore_ascii_case(b"UNC")
                && matches!(b[7], b'\\' | b'/');
            let is_drive = b.len() >= 6
                && b[4].is_ascii_alphabetic()
                && b[5] == b':'
                && (b.len() == 6 || matches!(b[6], b'\\' | b'/'));
            if !is_unc && !is_drive {
                return true;
            }
        }
        let stripped = strip_verbatim_prefix(Path::new(raw));
        let s = stripped.to_string_lossy();
        let rest =
            if s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
                &s[2..]
            } else {
                &s
            };
        rest.split(['\\', '/']).any(|seg| {
            let base = seg
                .split(':')
                .next()
                .unwrap_or("")
                .trim_end_matches([' ', '.']);
            let stem = base.split('.').next().unwrap_or("").trim_end_matches(' ');
            is_reserved_dos_device(stem)
        })
    }

    /// Returns the offending segment if `path` traverses `.git` or `.sigillum`
    /// (normalized for NTFS trailing dots/spaces and case-insensitivity).
    pub fn find_protected_segment(path: &Path) -> Option<String> {
        let stripped = strip_verbatim_prefix(path);
        let raw = stripped.to_string_lossy();
        for seg in raw.split(['\\', '/']) {
            if seg.is_empty() || seg == "." || seg == ".." {
                continue;
            }
            let norm = seg
                .split(':')
                .next()
                .unwrap_or(seg)
                .trim_end_matches([' ', '.']);
            if norm.eq_ignore_ascii_case(".git") || norm.eq_ignore_ascii_case(".sigillum") {
                return Some(seg.to_string());
            }
        }
        None
    }

    /// Verify every ancestor segment from filesystem root to leaf is a non-symlink,
    /// non-NTFS-reparse directory (and leaf is a regular file when `expect_file` is `true`).
    pub fn check_ancestors_no_symlinks(path: &Path, expect_file: bool) -> Result<(), String> {
        let comps: Vec<Component<'_>> = path.components().collect();
        if comps.iter().any(|c| matches!(c, Component::ParentDir)) {
            return Err(format!(
                "unsafe path rejected: refusing `..` traversal in path {}",
                path.display()
            ));
        }
        let last_normal = comps
            .iter()
            .rposition(|c| matches!(c, Component::Normal(_)));
        let mut cur = PathBuf::new();
        for (idx, comp) in comps.iter().enumerate() {
            match comp {
                Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => unreachable!(),
                Component::Normal(seg) => {
                    cur.push(seg);
                    #[cfg(target_os = "macos")]
                    if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                        continue;
                    }
                    let is_last = Some(idx) == last_normal;
                    let meta = fs::symlink_metadata(&cur)
                        .map_err(|e| format!("path unavailable at {}: {e}", cur.display()))?;
                    if Self::is_symlink_or_reparse(&meta) {
                        return Err(format!(
                            "unsafe path rejected: refusing symlink or reparse segment {}",
                            cur.display()
                        ));
                    }
                    if !is_last && !meta.is_dir() {
                        return Err(format!("invalid directory segment {}", cur.display()));
                    }
                    if is_last && expect_file && !meta.is_file() {
                        return Err(format!("path is not a regular file: {}", cur.display()));
                    }
                }
            }
        }
        Ok(())
    }

    /// Walk every existing segment of `dir` from filesystem root downward, refusing
    /// symlinks and NTFS reparse points. Returns `Ok(true)` if `dir` exists as a
    /// directory, `Ok(false)` if it (or a missing suffix) does not exist yet (or is
    /// a non-directory when `reject_non_dir` is `false`).
    pub fn check_existing_dir_no_symlinks(
        dir: &Path,
        label: &str,
        reject_non_dir: bool,
    ) -> Result<bool, String> {
        let mut cur = PathBuf::new();
        for comp in dir.components() {
            match comp {
                Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(format!("unsafe path rejected: {label} contains `..`"));
                }
                Component::Normal(seg) => {
                    cur.push(seg);
                    #[cfg(target_os = "macos")]
                    if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                        continue;
                    }
                    match fs::symlink_metadata(&cur) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                        Err(e) => {
                            return Err(format!("cannot stat {label} '{}': {e}", cur.display()));
                        }
                        Ok(m) if Self::is_symlink_or_reparse(&m) => {
                            return Err(format!(
                                "unsafe path rejected: {label} '{}' traverses symlink or reparse point",
                                cur.display()
                            ));
                        }
                        Ok(m) if !m.is_dir() => {
                            if reject_non_dir {
                                return Err(format!(
                                    "{label} '{}' is not a directory",
                                    cur.display()
                                ));
                            }
                            return Ok(false);
                        }
                        Ok(_) => {}
                    }
                }
            }
        }
        Ok(true)
    }

    /// Validate a `--cache-dir` / `CERTUM_CACHE_DIR` path against `.git`/`.sigillum`,
    /// Windows DOS devices, ADS, and existing ancestor/leaf symlinks or junctions.
    pub fn validate_cache_dir(path: &Path) -> Result<PathBuf, String> {
        let raw = path.to_string_lossy();
        check_basic_path_syntax(&raw, "cache_dir")?;
        if has_ntfs_ads(path) {
            return Err(format!(
                "unsafe path rejected: cache_dir contains NTFS alternate data stream '{raw}'"
            ));
        }
        if let Some(seg) = Self::find_protected_segment(path) {
            return Err(format!(
                "unsafe path rejected: cache_dir must not target protected directory '{seg}'"
            ));
        }
        let abs = to_abs_lexical(path)?;
        if let Some(seg) = Self::find_protected_segment(&abs) {
            return Err(format!(
                "unsafe path rejected: cache_dir must not target protected directory '{seg}'"
            ));
        }
        let mut cur = PathBuf::new();
        let mut deepest_existing: Option<PathBuf> = None;
        let comps: Vec<Component<'_>> = abs.components().collect();
        let last_normal = comps
            .iter()
            .rposition(|c| matches!(c, Component::Normal(_)));
        for (idx, comp) in comps.iter().enumerate() {
            match comp {
                Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err("unsafe path rejected: cache_dir traversal escaped root".into());
                }
                Component::Normal(seg) => {
                    cur.push(seg);
                    #[cfg(target_os = "macos")]
                    if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                        continue;
                    }
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if Self::is_symlink_or_reparse(&meta) {
                                return Err(format!(
                                    "unsafe path rejected: cache_dir traverses symlink or reparse point '{}'",
                                    cur.display()
                                ));
                            }
                            let is_last = Some(idx) == last_normal;
                            if !is_last && !meta.is_dir() {
                                return Err(format!(
                                    "unsafe path rejected: cache_dir parent '{}' is not a directory",
                                    cur.display()
                                ));
                            }
                            deepest_existing = Some(cur.clone());
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                        Err(e) => {
                            return Err(format!(
                                "cannot inspect cache_dir '{}': {e}",
                                cur.display()
                            ));
                        }
                    }
                }
            }
        }
        if let Some(existing) = deepest_existing {
            if let Ok(canon) = fs::canonicalize(&existing) {
                if let Some(seg) = Self::find_protected_segment(&canon) {
                    return Err(format!(
                        "unsafe path rejected: cache_dir canonicalizes inside protected directory '{seg}'"
                    ));
                }
            }
        }
        Ok(strip_verbatim_prefix(path))
    }

    /// Validate a regular file path with full root-to-leaf ancestor symlink/reparse checks
    /// and an optional maximum byte size cap.
    pub fn check_regular_no_traversal(
        path: &Path,
        label: &str,
        max_bytes: Option<u64>,
    ) -> Result<PathBuf, String> {
        let raw = path.to_string_lossy();
        check_basic_path_syntax(&raw, label)?;
        if has_ntfs_ads(path) {
            return Err(format!(
                "unsafe path rejected: {label} contains NTFS alternate data stream"
            ));
        }
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(format!(
                "unsafe path rejected: {label} path must not contain `..` traversal"
            ));
        }
        let abs = if path.is_absolute() {
            strip_verbatim_prefix(path)
        } else {
            let cwd = env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;
            strip_verbatim_prefix(&cwd.join(path))
        };
        Self::check_ancestors_no_symlinks(&abs, true)?;
        if let Some(limit) = max_bytes {
            let meta = fs::symlink_metadata(&abs)
                .map_err(|e| format!("cannot stat {label} ({}): {e}", abs.display()))?;
            if meta.len() > limit {
                return Err(format!(
                    "{label} exceeds maximum allowed size of {limit} bytes"
                ));
            }
        }
        Ok(abs)
    }

    /// Read a regular file with full ancestor symlink/reparse checks and strict byte cap.
    pub fn read_bounded_regular_file(
        path: &Path,
        max_bytes: u64,
        label: &str,
    ) -> Result<Vec<u8>, String> {
        let abs = Self::check_regular_no_traversal(path, label, Some(max_bytes))?;
        let file = File::open(&abs).map_err(|e| format!("cannot read {label}: {e}"))?;
        let mut buf = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read {label}: {e}"))?;
        if buf.len() as u64 > max_bytes {
            return Err(format!(
                "{label} exceeds maximum allowed size of {max_bytes} bytes"
            ));
        }
        Ok(buf)
    }

    /// Confine an MCP-supplied file path strictly inside `project_root` BEFORE performing
    /// any filesystem stat, eliminating host file-existence oracles and symlink escapes.
    pub fn confine_file_to_root(root: &Path, raw: &Path, label: &str) -> Result<PathBuf, String> {
        let raw_s = raw.to_string_lossy();
        check_basic_path_syntax(&raw_s, label)?;
        if has_ntfs_ads(raw) {
            return Err(format!(
                "unsafe path rejected: {label} contains NTFS alternate data stream"
            ));
        }
        if raw.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(format!(
                "unsafe path rejected: {label} must reside inside project_root"
            ));
        }
        let clean_root = strip_verbatim_prefix(root);
        let candidate = if raw.is_absolute() {
            let stripped = strip_verbatim_prefix(raw);
            #[cfg(target_os = "macos")]
            {
                let s = normalize_separators(&stripped);
                if s.starts_with("/tmp/")
                    || s == "/tmp"
                    || s.starts_with("/var/")
                    || s == "/var"
                    || s.starts_with("/etc/")
                    || s == "/etc"
                {
                    PathBuf::from(format!("/private{s}"))
                } else {
                    stripped
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                stripped
            }
        } else {
            clean_root.join(raw)
        };
        let root_norm = normalize_compare_key(&clean_root);
        let cand_norm = normalize_compare_key(&candidate);
        let inside = cand_norm == root_norm
            || (root_norm == "/" && cand_norm.starts_with('/'))
            || cand_norm
                .strip_prefix(&root_norm)
                .is_some_and(|rest| rest.starts_with('/'));
        if !inside {
            return Err(format!(
                "unsafe path rejected: {label} must reside inside project_root"
            ));
        }
        Self::check_ancestors_no_symlinks(&candidate, true)?;
        let canon_root = fs::canonicalize(&clean_root)
            .map_err(|e| format!("cannot resolve project_root: {e}"))?;
        let canon_cand =
            fs::canonicalize(&candidate).map_err(|e| format!("cannot resolve {label}: {e}"))?;
        let cr_norm = normalize_compare_key(&strip_verbatim_prefix(&canon_root));
        let cc_norm = normalize_compare_key(&strip_verbatim_prefix(&canon_cand));
        let canon_inside = cc_norm == cr_norm
            || (cr_norm == "/" && cc_norm.starts_with('/'))
            || cc_norm
                .strip_prefix(&cr_norm)
                .is_some_and(|rest| rest.starts_with('/'));
        if !canon_inside {
            return Err(format!(
                "unsafe path rejected: {label} escapes project_root"
            ));
        }
        Ok(strip_verbatim_prefix(&candidate))
    }

    /// Detect any Law G4 in-repo symlink entries omitted from `scanned_files`.
    pub(crate) fn detect_in_repo_symlinks(
        canon_root: &Path,
        scanned_files: &[String],
        already_skipped: &[String],
    ) -> Result<Vec<String>, String> {
        let union_z = run_git_ls(
            canon_root,
            &[
                "--no-optional-locks",
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "-z",
            ],
        )?;
        let deleted_z = run_git_ls(
            canon_root,
            &["--no-optional-locks", "ls-files", "--deleted", "-z"],
        )?;
        let (candidates, _) = compute_union_paths(&union_z, &deleted_z);
        let known: BTreeSet<&str> = scanned_files
            .iter()
            .chain(already_skipped.iter())
            .map(String::as_str)
            .collect();
        let mut symlinks = Vec::new();
        for rel in candidates {
            if rel.starts_with(".certum/") || known.contains(rel.as_str()) {
                continue;
            }
            if fs::symlink_metadata(canon_root.join(&rel))
                .is_ok_and(|m| Self::is_symlink_or_reparse(&m))
            {
                symlinks.push(rel);
            }
        }
        Ok(symlinks)
    }
    /// Run trusted OS `git` with full `GIT_*` scrubbing and `CREATE_NO_WINDOW`.
    pub(crate) fn run_git_output(
        repo_root: &Path,
        args: &[&str],
    ) -> Result<std::process::Output, String> {
        GitExec::run_output(repo_root, args)
    }
}

fn run_git_ls(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = PathGuard::run_git_output(repo_root, args)?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

fn check_basic_path_syntax(raw: &str, label: &str) -> Result<(), String> {
    if raw.trim().is_empty() || raw.chars().any(|c| c.is_ascii_control()) {
        return Err(format!("unsafe path rejected: invalid {label} path"));
    }
    if PathGuard::is_windows_device_path(raw) {
        return Err(format!(
            "unsafe path rejected: {label} targets a Windows device path"
        ));
    }
    Ok(())
}

fn is_reserved_dos_device(stem: &str) -> bool {
    let b = stem.as_bytes();
    (matches!(b.len(), 3 | 6 | 7)
        && ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"]
            .iter()
            .any(|d| stem.eq_ignore_ascii_case(d)))
        || (b.len() == 4
            && (b[..3].eq_ignore_ascii_case(b"COM") || b[..3].eq_ignore_ascii_case(b"LPT"))
            && matches!(b[3], b'1'..=b'9'))
}

fn to_abs_lexical(path: &Path) -> Result<PathBuf, String> {
    let clean = strip_verbatim_prefix(path);
    let base = if clean.is_absolute() {
        clean
    } else {
        let cwd = env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;
        strip_verbatim_prefix(&cwd).join(clean)
    };
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let mut prefix_root = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => prefix_root.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(seg) => stack.push(seg.to_os_string()),
        }
    }
    for seg in stack {
        prefix_root.push(seg);
    }
    Ok(prefix_root)
}

fn normalize_compare_key(path: &Path) -> String {
    let san = sanitize_ntfs_path(path);
    let mut s = san.to_string_lossy().replace('\\', "/");
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    if cfg!(windows) {
        s.make_ascii_lowercase();
    }
    s
}
