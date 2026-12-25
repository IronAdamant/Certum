//! Workspace build-configuration, custom `package.build` script, and compiler
//! flag (`RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS`) digester for `ProofKey(F)`.
//!
//! First principles:
//! 1. `.cargo/config.toml` and `.cargo/config` alter `rustflags` and `#[cfg]`
//!    even when ignored by `.gitignore`, so they must be probed directly from
//!    disk with strict symlink/reparse, repo-confinement, and size guards.
//! 2. Cargo packages may declare a custom build script (`package.build = "..."`)
//!    instead of `build.rs`; its contents can emit `cargo:rustc-cfg` and must
//!    enter `build_config_digest` when confined inside the repository root.
//! 3. `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, and `CARGO_TARGET_*_RUSTFLAGS`
//!    alter compilation directly and must invalidate cached proofs immediately.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use crate::cargo_manifest::CargoManifestParser;
use crate::git_exec::is_within_root;
use crate::path_guard::PathGuard;
use crate::sigillum_trust::SigillumTrustRoot;
use crate::velum::crypto::{sha256_hex, Sha256};
use crate::velum::root::{has_ntfs_ads, strip_verbatim_prefix};

/// Maximum allowed byte size for directly probed build-config or custom build script files (1 MiB).
pub const MAX_BUILD_CONFIG_BYTES: u64 = 1024 * 1024;

/// Stateless workspace build-configuration and compiler-flag digester.
pub struct BuildConfigDigester;

impl BuildConfigDigester {
    /// Returns `true` if `rel` is a workspace build/feature configuration file
    /// whose modification can change `#[cfg]` compilation or solver semantics.
    pub(crate) fn is_build_config_path(rel: &str) -> bool {
        if rel.starts_with(".certum/") {
            return false;
        }
        let name = rel.rsplit('/').next().unwrap_or(rel);
        matches!(
            name,
            "Cargo.toml" | "Cargo.lock" | "build.rs" | "rust-toolchain.toml" | "rust-toolchain"
        ) || rel == ".cargo/config.toml"
            || rel == ".cargo/config"
            || rel.ends_with("/.cargo/config.toml")
            || rel.ends_with("/.cargo/config")
    }

    /// Directly probe gitignored `.cargo/config.toml`, `.cargo/config`, `build.rs`,
    /// and any `Cargo.toml` `package.build = "<path>"` custom build scripts from disk
    /// with strict repo-root confinement, symlink/reparse refusal, and size caps.
    pub(crate) fn collect_disk_extras(
        canon_root: &Path,
        build_cfgs: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        let mut search_dirs: BTreeSet<String> = BTreeSet::new();
        search_dirs.insert(String::new());
        for rel in build_cfgs.keys() {
            if is_cargo_manifest_rel(rel) {
                let mut cur = parent_rel(rel);
                loop {
                    search_dirs.insert(cur.clone());
                    if cur.is_empty() {
                        break;
                    }
                    cur = parent_rel(&cur);
                }
            }
        }
        for dir in &search_dirs {
            for rel_name in [".cargo/config.toml", ".cargo/config", "build.rs"] {
                let rel = join_rel(dir, rel_name);
                if rel_name == "build.rs" && build_cfgs.contains_key(&rel) {
                    continue;
                }
                if let Some(bytes) = Self::read_confined_file(canon_root, &rel)? {
                    build_cfgs.insert(rel, bytes);
                }
            }
        }
        let manifests: Vec<(String, Vec<u8>)> = build_cfgs
            .iter()
            .filter(|(p, _)| is_cargo_manifest_rel(p))
            .map(|(p, b)| (p.clone(), b.clone()))
            .collect();
        for (manifest_rel, manifest_bytes) in manifests {
            if let Some(raw_build) = Self::parse_cargo_package_build(&manifest_bytes) {
                let rel_build = Self::resolve_confined_rel(&manifest_rel, &raw_build)?;
                if let Some(bytes) = Self::read_confined_file(canon_root, &rel_build)? {
                    build_cfgs.insert(rel_build, bytes);
                }
            }
        }
        Self::collect_external_cargo_configs(canon_root, build_cfgs)?;
        Ok(())
    }

    /// Walk ancestor directories above `canon_root` for `.cargo/config{,.toml}` plus
    /// `$CARGO_HOME/config{,.toml}` (or `~/.cargo/config{,.toml}`), refusing symlinks/reparse
    /// points and enforcing `MAX_BUILD_CONFIG_BYTES`.
    pub(crate) fn collect_external_cargo_configs(
        canon_root: &Path,
        build_cfgs: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        for (idx, anc) in canon_root.ancestors().skip(1).enumerate() {
            let dot_cargo = anc.join(".cargo");
            match fs::symlink_metadata(&dot_cargo) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(format!("cannot stat ancestor .cargo: {e}")),
                Ok(m) if PathGuard::is_symlink_or_reparse(&m) => {
                    return Err(format!(
                        "unsafe path rejected: ancestor cargo config '{}' traverses symlink or reparse point",
                        dot_cargo.display()
                    ));
                }
                Ok(m) if !m.is_dir() => continue,
                Ok(_) => {}
            }
            for name in ["config.toml", "config"] {
                let key = format!("__ancestor_{}__/.cargo/{name}", idx + 1);
                if let Some(bytes) = read_external_cargo_file(&dot_cargo.join(name), &key)? {
                    build_cfgs.insert(key, bytes);
                }
            }
        }
        if let Some(cargo_home) = resolve_cargo_home_dir()? {
            if PathGuard::check_existing_dir_no_symlinks(&cargo_home, "CARGO_HOME", false)? {
                for name in ["config.toml", "config"] {
                    let key = format!("__cargo_home__/{name}");
                    if let Some(bytes) = read_external_cargo_file(&cargo_home.join(name), &key)? {
                        build_cfgs.insert(key, bytes);
                    }
                }
            }
        }
        Ok(())
    }

    /// Include custom `package.build = "<path>"` scripts already present in an
    /// in-memory `sources` map (used by `ModuleContractIndex::from_sources`).
    pub(crate) fn collect_in_memory_extras(
        sources: &BTreeMap<String, String>,
        build_cfgs: &mut BTreeMap<String, Vec<u8>>,
    ) {
        for (rel, src) in sources {
            if !is_cargo_manifest_rel(rel) {
                continue;
            }
            if let Some(raw_build) = Self::parse_cargo_package_build(src.as_bytes()) {
                if let Ok(rel_build) = Self::resolve_confined_rel(rel, &raw_build) {
                    if let Some(script_src) = sources.get(&rel_build) {
                        build_cfgs.insert(rel_build, script_src.as_bytes().to_vec());
                    }
                }
            }
        }
    }

    /// Parse `package.build = "<path>"` from a `Cargo.toml` byte slice.
    pub fn parse_cargo_package_build(cargo_toml: &[u8]) -> Option<String> {
        CargoManifestParser::parse_package_build(cargo_toml)
    }

    /// Resolve a `package.build` path relative to its owning `Cargo.toml` while
    /// enforcing strict lexical confinement inside the repository root.
    pub(crate) fn resolve_confined_rel(cargo_rel: &str, raw_build: &str) -> Result<String, String> {
        let trimmed = raw_build.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_ascii_control()) {
            return Err("unsafe path rejected: invalid package.build path".into());
        }
        if PathGuard::is_windows_device_path(trimmed)
            || has_ntfs_ads(Path::new(trimmed))
            || trimmed.contains(':')
        {
            return Err(format!(
                "unsafe path rejected: package.build '{trimmed}' targets a device, drive, or ADS"
            ));
        }
        if trimmed.starts_with('/') || trimmed.starts_with('\\') {
            return Err(format!(
                "unsafe path rejected: package.build '{trimmed}' must be relative to repo root"
            ));
        }
        let mut segs: Vec<String> = parent_rel(cargo_rel)
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        for seg in trimmed.split(['/', '\\']) {
            match seg {
                "" | "." => continue,
                ".." => {
                    if segs.pop().is_none() {
                        return Err(format!(
                            "unsafe path rejected: package.build '{trimmed}' escapes repo root"
                        ));
                    }
                }
                normal => {
                    let mut comps = Path::new(normal).components();
                    match (comps.next(), comps.next()) {
                        (Some(Component::Normal(_)), None) => segs.push(normal.to_string()),
                        _ => {
                            return Err(format!(
                                "unsafe path rejected: invalid package.build segment '{normal}'"
                            ));
                        }
                    }
                }
            }
        }
        if segs.is_empty() {
            return Err("unsafe path rejected: empty package.build path".into());
        }
        let rel = segs.join("/");
        if PathGuard::find_protected_segment(Path::new(&rel)).is_some() {
            return Err(format!(
                "unsafe path rejected: package.build '{rel}' targets protected directory"
            ));
        }
        Ok(rel)
    }

    /// Read a repo-relative build config file directly from disk with strict
    /// ancestor/leaf symlink/reparse checks, canonical confinement, and 1 MiB cap.
    pub(crate) fn read_confined_file(
        canon_root: &Path,
        rel: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        if rel.is_empty()
            || rel.chars().any(|c| c.is_ascii_control())
            || rel.starts_with('/')
            || rel.contains('\\')
            || rel.contains(':')
            || PathGuard::is_windows_device_path(rel)
        {
            return Err(format!(
                "unsafe path rejected: invalid build config path '{rel}'"
            ));
        }
        let segs: Vec<&str> = rel.split('/').collect();
        let mut cur = canon_root.to_path_buf();
        for (idx, seg) in segs.iter().enumerate() {
            if seg.is_empty() || *seg == "." || *seg == ".." {
                return Err(format!(
                    "unsafe path rejected: invalid build config path '{rel}'"
                ));
            }
            cur.push(seg);
            let is_last = idx + 1 == segs.len();
            match fs::symlink_metadata(&cur) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(format!("cannot stat build config '{rel}': {e}")),
                Ok(meta) => {
                    if PathGuard::is_symlink_or_reparse(&meta) {
                        return Err(format!(
                            "unsafe path rejected: build config '{rel}' traverses symlink or reparse point"
                        ));
                    }
                    if !is_last && !meta.is_dir() {
                        return Ok(None);
                    }
                    if is_last {
                        if !meta.is_file() {
                            return Err(format!(
                                "unsafe path rejected: build config '{rel}' is not a regular file"
                            ));
                        }
                        if meta.len() > MAX_BUILD_CONFIG_BYTES {
                            return Err(format!(
                                "build config '{rel}' exceeds maximum allowed size of {MAX_BUILD_CONFIG_BYTES} bytes"
                            ));
                        }
                    }
                }
            }
        }
        let canon_file = fs::canonicalize(&cur)
            .map_err(|e| format!("cannot resolve build config '{rel}': {e}"))?;
        if !is_within_root(&strip_verbatim_prefix(&canon_file), canon_root) {
            return Err(format!(
                "unsafe path rejected: build config '{rel}' escapes repo root"
            ));
        }
        read_bounded_bytes(&cur, rel).map(Some)
    }

    /// Compute a canonical SHA-256 digest over compiler-flag environment variables
    /// (`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, and
    /// `CARGO_TARGET_*_RUSTFLAGS`).
    pub fn rustflags_env_digest() -> String {
        let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (k, v) in env::vars_os() {
            let key = k.to_string_lossy().to_ascii_uppercase();
            let relevant = matches!(
                key.as_str(),
                "RUSTFLAGS" | "CARGO_ENCODED_RUSTFLAGS" | "CARGO_BUILD_RUSTFLAGS"
            ) || (key.starts_with("CARGO_TARGET_") && key.ends_with("_RUSTFLAGS"));
            if relevant {
                entries.insert(key, encode_os_value(&v));
            }
        }
        let mut h = Sha256::new();
        h.update(b"certum-rustflags-env-v1\0");
        h.update(&(entries.len() as u64).to_le_bytes());
        for (k, v) in &entries {
            frame(&mut h, k.as_bytes(), v);
        }
        h.finalize_hex()
    }

    /// Compute a canonical SHA-256 digest over workspace build-config files and
    /// active `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS` environment variables.
    pub(crate) fn hash_build_configs(configs: &BTreeMap<String, Vec<u8>>) -> String {
        let mut h = Sha256::new();
        h.update(b"certum-build-config-v2\0");
        h.update(&(configs.len() as u64).to_le_bytes());
        for (path, bytes) in configs {
            let file_hex = sha256_hex(bytes);
            frame(&mut h, path.as_bytes(), file_hex.as_bytes());
        }
        let env_digest = Self::rustflags_env_digest();
        frame(&mut h, b"rustflags_env", env_digest.as_bytes());
        h.finalize_hex()
    }

    /// Bind an indexed `build_config_digest` with the live `RUSTFLAGS` /
    /// `CARGO_ENCODED_RUSTFLAGS` env digest when computing `ProofKey(F)`.
    pub(crate) fn combine_with_live_env(build_config_digest: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"certum-build-config-key-v1\0");
        frame(&mut h, b"digest", build_config_digest.as_bytes());
        let env_digest = Self::rustflags_env_digest();
        frame(&mut h, b"rustflags_env", env_digest.as_bytes());
        h.finalize_hex()
    }
}

fn read_bounded_bytes(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("cannot read build config '{label}': {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_BUILD_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read build config '{label}': {e}"))?;
    if buf.len() as u64 > MAX_BUILD_CONFIG_BYTES {
        return Err(format!(
            "build config '{label}' exceeds maximum allowed size of {MAX_BUILD_CONFIG_BYTES} bytes"
        ));
    }
    Ok(buf)
}

fn read_external_cargo_file(path: &Path, label: &str) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot stat build config '{label}': {e}")),
        Ok(m) if PathGuard::is_symlink_or_reparse(&m) => Err(format!(
            "unsafe path rejected: build config '{label}' traverses symlink or reparse point"
        )),
        Ok(m) if !m.is_file() => Err(format!(
            "unsafe path rejected: build config '{label}' is not a regular file"
        )),
        Ok(m) if m.len() > MAX_BUILD_CONFIG_BYTES => Err(format!(
            "build config '{label}' exceeds maximum allowed size of {MAX_BUILD_CONFIG_BYTES} bytes"
        )),
        Ok(_) => read_bounded_bytes(path, label).map(Some),
    }
}

fn resolve_cargo_home_dir() -> Result<Option<PathBuf>, String> {
    let non_empty = |k: &str| {
        env::var_os(k).and_then(|v| {
            let s = v.to_string_lossy();
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        })
    };
    let candidate = if let Some(ch) = non_empty("CARGO_HOME") {
        let p = PathBuf::from(&ch);
        if p.is_absolute() {
            strip_verbatim_prefix(&p)
        } else {
            let cwd = env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;
            strip_verbatim_prefix(&cwd.join(p))
        }
    } else {
        #[cfg(windows)]
        let home = non_empty("USERPROFILE")
            .or_else(|| non_empty("HOME"))
            .map(PathBuf::from)
            .or_else(SigillumTrustRoot::os_account_home_dir);
        #[cfg(not(windows))]
        let home = non_empty("HOME")
            .map(PathBuf::from)
            .or_else(SigillumTrustRoot::os_account_home_dir);
        let Some(h) = home else {
            return Ok(None);
        };
        strip_verbatim_prefix(&h).join(".cargo")
    };
    let raw = candidate.to_string_lossy();
    if raw.chars().any(|c| c.is_ascii_control())
        || PathGuard::is_windows_device_path(&raw)
        || has_ntfs_ads(&candidate)
        || candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!("unsafe path rejected: invalid CARGO_HOME '{raw}'"));
    }
    Ok(Some(candidate))
}

fn is_cargo_manifest_rel(rel: &str) -> bool {
    rel == "Cargo.toml" || rel.ends_with("/Cargo.toml")
}

fn parent_rel(rel: &str) -> String {
    rel.rsplit_once('/')
        .map_or(String::new(), |(p, _)| p.to_string())
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn encode_os_value(v: &OsStr) -> Vec<u8> {
    if let Some(s) = v.to_str() {
        let mut out = Vec::with_capacity(s.len() + 1);
        out.push(0u8);
        out.extend_from_slice(s.as_bytes());
        return out;
    }
    let mut out = vec![1u8];
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        out.extend_from_slice(v.as_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        for u in v.encode_wide() {
            out.extend_from_slice(&u.to_le_bytes());
        }
    }
    out
}

fn frame(h: &mut Sha256, label: &[u8], value: &[u8]) {
    h.update(&(label.len() as u64).to_le_bytes());
    h.update(label);
    h.update(&(value.len() as u64).to_le_bytes());
    h.update(value);
}
