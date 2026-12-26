//! Safe out-of-process solver execution and shared diagnostic parsers.
//!
//! First principles:
//! 1. Resolves solver binaries on `PATH` (handling Windows `.exe`/`.cmd`/`.bat`
//!    wrappers) and runs every external solver through `velum::os_tools::run_with_deadline`
//!    with bounded output caps and explicit minimal environment allowlists.
//! 2. Centralizes shared structured JSON goal parsing, source-location parsing,
//!    property classification, and lossless counterexample scalar decoding.

use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::backends::{GoalStatus, ProofGoal};
use crate::contract_ast::FunctionItem;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{
    probe_binary, run_with_deadline, OsToolError, ToolLedgerState, ToolOutput,
};

/// Maximum captured stdout/stderr bytes per solver subprocess (4 MiB).
pub const MAX_SOLVER_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Out-of-process solver launcher and shared structured output parser.
pub struct SolverProcess;

impl SolverProcess {
    /// Extract first semantic version token from a `--version` evidence string.
    pub fn extract_version(evidence: &str) -> String {
        for tok in evidence.split_whitespace() {
            let trimmed = tok.trim_start_matches('v');
            if trimmed.bytes().next().is_some_and(|b| b.is_ascii_digit()) && trimmed.contains('.') {
                return trimmed
                    .trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
                    .to_string();
            }
        }
        "unknown".to_string()
    }

    /// Resolve executable binary path on `PATH` (including Windows `.cmd`/`.bat`).
    pub fn resolve_executable(bin: &str) -> Option<PathBuf> {
        if probe_binary(bin) != ToolLedgerState::Pass {
            return None;
        }
        let candidate = Path::new(bin);
        if candidate.components().count() > 1 {
            return Some(candidate.to_path_buf());
        }
        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let direct = dir.join(bin);
            if is_exec_file(&direct) {
                return Some(direct);
            }
            #[cfg(windows)]
            for ext in [".exe", ".cmd", ".bat", ".com"] {
                let with_ext = dir.join(format!("{bin}{ext}"));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
        Some(PathBuf::from(bin))
    }

    /// Execute an external solver binary under a hard wall-clock deadline.
    pub fn run(
        bin: &str,
        args: &[&str],
        repo_root: Option<&Path>,
        timeout: Duration,
    ) -> Result<ToolOutput, OsToolError> {
        let resolved = Self::resolve_executable(bin).ok_or_else(|| {
            OsToolError::new(ToolLedgerState::NotInstalled, "binary not found in PATH")
        })?;
        let mut env_owned: Vec<(String, String)> = Vec::new();
        for key in [
            "CARGO_HOME",
            "RUSTUP_HOME",
            "HOME",
            "USERPROFILE",
            "TEMP",
            "TMP",
            "TMPDIR",
            "ComSpec",
            "PATHEXT",
        ] {
            if let Some(val) = env::var_os(key) {
                env_owned.push((key.to_string(), val.to_string_lossy().into_owned()));
            }
        }
        #[cfg(windows)]
        if !env_owned
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("ComSpec"))
        {
            let cmd_exe = env::var_os("SystemRoot")
                .map(|r| PathBuf::from(r).join("System32").join("cmd.exe"))
                .filter(|p| p.is_file())
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
            env_owned.push((
                "ComSpec".to_string(),
                cmd_exe.to_string_lossy().into_owned(),
            ));
        }
        if let Some(root) = repo_root {
            env_owned.push((
                "CERTUM_PROJECT_ROOT".to_string(),
                root.to_string_lossy().into_owned(),
            ));
        }
        let env_refs: Vec<(&str, &str)> = env_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let resolved_str = resolved.to_string_lossy().into_owned();
        // Rust 1.77+ `std::process::Command` handles `.cmd`/`.bat` execution natively
        // with hardened quoting (preserving paths with spaces in both script & args).
        run_with_deadline(
            &resolved_str,
            args,
            None,
            timeout,
            MAX_SOLVER_OUTPUT_BYTES,
            &env_refs,
        )
    }

    /// Parse direct structured JSON (`{"goals":[...]}` or single goal object).
    pub fn parse_json_goals(
        stdout: &str,
        func: &FunctionItem,
        proof_key: &str,
    ) -> Option<Vec<ProofGoal>> {
        let trimmed = stdout.trim();
        if !trimmed.starts_with('{') {
            return None;
        }
        let val = JsonValue::parse(trimmed).ok()?;
        let arr = if let Some(list) = val.get("goals").and_then(JsonValue::as_array) {
            list.to_vec()
        } else if val.get("goal_id").is_some() {
            vec![val]
        } else {
            return None;
        };
        let mut out = Vec::new();
        for item in &arr {
            if let Some(mut g) = ProofGoal::from_json(item) {
                if g.function.is_empty() {
                    g.function = func.qual_name.clone();
                }
                if g.file.is_empty() {
                    g.file = func.file.clone();
                }
                g.proof_key = proof_key.to_string();
                out.push(g);
            }
        }
        (!out.is_empty()).then_some(out)
    }

    /// Decode a counterexample scalar value without losing precision for `u64 > i64::MAX`.
    pub fn parse_scalar(raw: &str) -> JsonValue {
        let clean = raw.trim().trim_end_matches([',', ';']);
        if clean == "true" {
            return JsonValue::Bool(true);
        }
        if clean == "false" {
            return JsonValue::Bool(false);
        }
        if let Ok(n) = clean.parse::<i64>() {
            return JsonValue::Int(n);
        }
        if let Ok(u) = clean.parse::<u64>() {
            return JsonValue::Str(u.to_string());
        }
        JsonValue::Str(clean.trim_matches('"').to_string())
    }

    /// Parse `<file>:<line>:<col>` source location triples.
    pub fn parse_location(raw: &str) -> Option<(String, usize, usize)> {
        let cleaned = raw.trim().trim_end_matches([',', ')', ':']);
        let mut parts = cleaned.rsplitn(3, ':');
        let col = parts.next()?.parse::<usize>().ok()?;
        let line = parts.next()?.parse::<usize>().ok()?;
        let file = parts.next()?.replace('\\', "/");
        (!file.is_empty()).then_some((file, line, col))
    }

    /// Fail closed whenever a solver exits non-zero without emitting a failing/error
    /// obligation (e.g. crash/panic after partial `SUCCESS`/`Valid` output).
    pub fn enforce_exit_status(
        mut goals: Vec<ProofGoal>,
        exit_code: i32,
        func: &FunctionItem,
        proof_key: &str,
    ) -> Vec<ProofGoal> {
        if exit_code != 0 && (goals.is_empty() || goals.iter().all(|g| g.status.is_passing())) {
            goals.push(ProofGoal {
                goal_id: format!("{}::solver_nonzero_exit", func.qual_name),
                function: func.qual_name.clone(),
                file: func.file.clone(),
                line: func.line,
                column: func.col,
                property: format!("solver_nonzero_exit_{exit_code}"),
                status: GoalStatus::Error,
                counterexample_inputs: None,
                proof_key: proof_key.to_string(),
            });
        }
        goals
    }

    /// Map free-text solver failure descriptions to canonical Certum property slugs.
    pub fn classify_property(desc: &str) -> String {
        let lower = desc.to_ascii_lowercase();
        if lower.contains("overflow") || lower.contains("underflow") {
            "arithmetic_overflow".to_string()
        } else if lower.contains("out of bounds") || lower.contains("index") {
            "bounds_check".to_string()
        } else if lower.contains("divide by zero") || lower.contains("division by zero") {
            "division_by_zero".to_string()
        } else if lower.contains("postcondition") || lower.contains("ensures") {
            "postcondition".to_string()
        } else if lower.contains("precondition") || lower.contains("requires") {
            "precondition".to_string()
        } else if lower.contains("invariant") {
            "invariant".to_string()
        } else if lower.contains("assert") {
            "assertion".to_string()
        } else {
            "property_check".to_string()
        }
    }
}

fn is_exec_file(p: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}
