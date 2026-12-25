//! Out-of-process `kani` CLI adapter and line-exact counterexample parser.
//!
//! First principles:
//! 1. Always invokes Kani with auto-tactics first (bounded unwind + concrete
//!    playback enabled) so counterexample inputs surface automatically.
//! 2. Parses both structured JSON output and standard Kani check/playback text
//!    into exact `{goal_id, function, file, line, column, property, status,
//!    counterexample_inputs, proof_key}` records.
//! 3. Fails closed on non-zero exit with empty/unparseable output or timeout.

use std::path::Path;
use std::time::Duration;

use crate::backends::{GoalStatus, LedgerRow, ProofGoal, SolverProcess};
use crate::contract_ast::FunctionItem;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::ToolLedgerState;

/// Presence-gated out-of-process adapter for `kani` (`cargo-kani`).
#[derive(Debug, Clone)]
pub struct KaniAdapter {
    binary: String,
}

impl KaniAdapter {
    pub const AUTO_TACTIC_FLAGS: &'static str =
        "--default-unwind 16 --concrete-playback=print --output-format=terse";

    pub fn new(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Probe whether `kani` is installed and executable on this host.
    pub fn probe(&self) -> LedgerRow {
        match SolverProcess::run(&self.binary, &["--version"], None, Duration::from_secs(5)) {
            Ok(out) if !out.timed_out && out.exit_code == 0 => {
                let line = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("kani")
                    .trim()
                    .to_string();
                LedgerRow {
                    tool: "kani".to_string(),
                    state: ToolLedgerState::Pass,
                    evidence: line,
                }
            }
            Ok(out) => LedgerRow {
                tool: "kani".to_string(),
                state: ToolLedgerState::Fail,
                evidence: format!(
                    "kani --version exited {} ({})",
                    out.exit_code,
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            },
            Err(err) => LedgerRow {
                tool: "kani".to_string(),
                state: err.state,
                evidence: err.message,
            },
        }
    }

    /// Execute `kani` out-of-process for one function/harness using auto-tactics first.
    pub fn verify(
        &self,
        repo_root: &Path,
        func: &FunctionItem,
        proof_key: &str,
        timeout: Duration,
    ) -> Vec<ProofGoal> {
        let manifest = repo_root.join("Cargo.toml");
        let manifest_str = manifest.to_string_lossy().into_owned();
        let mut args: Vec<&str> = vec![
            "--harness",
            &func.qual_name,
            "--default-unwind",
            "16",
            "--concrete-playback=print",
            "--output-format=terse",
        ];
        if manifest.is_file() {
            args.push("--manifest-path");
            args.push(&manifest_str);
        }

        match SolverProcess::run(&self.binary, &args, Some(repo_root), timeout) {
            Ok(out) => Self::parse_output(
                &String::from_utf8_lossy(&out.stdout),
                &String::from_utf8_lossy(&out.stderr),
                out.exit_code,
                out.timed_out,
                func,
                proof_key,
            ),
            Err(err) => vec![ProofGoal {
                goal_id: format!("{}::spawn_error", func.qual_name),
                function: func.qual_name.clone(),
                file: func.file.clone(),
                line: func.line,
                column: func.col,
                property: err.state.as_str().to_string(),
                status: GoalStatus::Error,
                counterexample_inputs: None,
                proof_key: proof_key.to_string(),
            }],
        }
    }

    /// Parse Kani stdout/stderr deterministically into structured proof goals.
    pub fn parse_output(
        stdout: &str,
        stderr: &str,
        exit_code: i32,
        timed_out: bool,
        func: &FunctionItem,
        proof_key: &str,
    ) -> Vec<ProofGoal> {
        if timed_out {
            return vec![ProofGoal {
                goal_id: format!("{}::timeout", func.qual_name),
                function: func.qual_name.clone(),
                file: func.file.clone(),
                line: func.line,
                column: func.col,
                property: "solver_timeout".to_string(),
                status: GoalStatus::Timeout,
                counterexample_inputs: None,
                proof_key: proof_key.to_string(),
            }];
        }
        if let Some(goals) = SolverProcess::parse_json_goals(stdout, func, proof_key) {
            return SolverProcess::enforce_exit_status(goals, exit_code, func, proof_key);
        }

        let counterexample = parse_counterexample_inputs(stdout);
        let mut goals = parse_kani_checks(stdout, func, proof_key, counterexample.as_ref());
        if !goals.is_empty() {
            return SolverProcess::enforce_exit_status(goals, exit_code, func, proof_key);
        }

        if exit_code == 0 && stdout.contains("VERIFICATION:- SUCCESSFUL") {
            goals.push(ProofGoal {
                goal_id: format!("{}::verified", func.qual_name),
                function: func.qual_name.clone(),
                file: func.file.clone(),
                line: func.line,
                column: func.col,
                property: "contract".to_string(),
                status: GoalStatus::Proved,
                counterexample_inputs: None,
                proof_key: proof_key.to_string(),
            });
            return goals;
        }

        let err_prop = if stderr.trim().is_empty() && stdout.trim().is_empty() {
            "empty_solver_output"
        } else {
            "solver_error"
        };
        vec![ProofGoal {
            goal_id: format!("{}::{err_prop}", func.qual_name),
            function: func.qual_name.clone(),
            file: func.file.clone(),
            line: func.line,
            column: func.col,
            property: err_prop.to_string(),
            status: GoalStatus::Error,
            counterexample_inputs: None,
            proof_key: proof_key.to_string(),
        }]
    }
}

fn parse_kani_checks(
    stdout: &str,
    func: &FunctionItem,
    proof_key: &str,
    counterexample: Option<&JsonValue>,
) -> Vec<ProofGoal> {
    let mut goals = Vec::new();
    let lines: Vec<&str> = stdout.lines().collect();
    let mut i = 0usize;
    let mut check_num = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(rest) = trimmed.strip_prefix("Check ") {
            check_num += 1;
            let raw_id = rest.split_once(':').map(|(_, r)| r.trim()).unwrap_or(rest);
            let mut status = GoalStatus::Error;
            let mut desc = String::new();
            let mut file = func.file.clone();
            let mut line = func.line;
            let mut col = func.col;

            let mut j = i + 1;
            while j < lines.len() {
                let sub = lines[j].trim();
                if sub.is_empty()
                    || sub.starts_with("Check ")
                    || sub.starts_with("SUMMARY:")
                    || sub.starts_with("VERIFICATION:-")
                {
                    break;
                }
                let field = sub.strip_prefix('-').unwrap_or(sub).trim();
                if let Some(st) = field.strip_prefix("Status:") {
                    status = match st.trim() {
                        "SUCCESS" => GoalStatus::Proved,
                        "FAILURE" => GoalStatus::Failed,
                        "UNDETERMINED" => GoalStatus::Timeout,
                        _ => GoalStatus::Error,
                    };
                } else if let Some(d) = field.strip_prefix("Description:") {
                    desc = d.trim().trim_matches('"').to_string();
                } else if let Some(loc) = field.strip_prefix("Location:") {
                    if let Some((f, l, c)) = loc
                        .split_whitespace()
                        .find_map(SolverProcess::parse_location)
                    {
                        file = f;
                        line = l;
                        col = c;
                    }
                }
                j += 1;
            }

            let prop = if desc.is_empty() {
                SolverProcess::classify_property(raw_id)
            } else {
                SolverProcess::classify_property(&desc)
            };
            let goal_id = if raw_id.contains("::") {
                raw_id.to_string()
            } else {
                format!("{}::check_{prop}_{check_num}", func.qual_name)
            };
            goals.push(ProofGoal {
                goal_id,
                function: func.qual_name.clone(),
                file,
                line,
                column: col,
                property: prop,
                status,
                counterexample_inputs: if status == GoalStatus::Failed {
                    counterexample.cloned()
                } else {
                    None
                },
                proof_key: proof_key.to_string(),
            });
            i = j;
            continue;
        }
        i += 1;
    }
    goals
}

fn parse_counterexample_inputs(stdout: &str) -> Option<JsonValue> {
    let mut pairs: Vec<(String, JsonValue)> = Vec::new();
    let mut in_ce = false;
    for line in stdout.lines() {
        let t = line.trim();
        if t.starts_with("Counterexample:") || t.starts_with("Concrete playback") {
            in_ce = true;
            continue;
        }
        if t.starts_with("VERIFICATION:-") || t.starts_with("SUMMARY:") {
            in_ce = false;
            continue;
        }
        if let Some(rest) = t.strip_prefix("input ") {
            if let Some((k, v)) = rest.split_once('=') {
                pairs.push((k.trim().to_string(), SolverProcess::parse_scalar(v)));
            }
            continue;
        }
        if in_ce {
            if let Some((k, v)) = t.split_once('=') {
                let key = k.trim().trim_start_matches("let ").trim();
                if !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    pairs.push((key.to_string(), SolverProcess::parse_scalar(v)));
                }
            }
        }
    }
    if pairs.is_empty() {
        None
    } else {
        Some(JsonValue::Object(pairs))
    }
}
