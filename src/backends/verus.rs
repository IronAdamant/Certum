//! Out-of-process `verus` CLI adapter and obligation / `assume` parser.
//!
//! First principles:
//! 1. Invokes `verus` with auto-tactics first (default Z3 SMT mode) strictly
//!    out-of-process without auto-installing toolchains.
//! 2. Parses structured JSON or Verus diagnostic lines into line-exact proof
//!    goals and flags `assume` / `external_body` warnings honestly.

use std::path::Path;
use std::time::Duration;

use crate::backends::{GoalStatus, LedgerRow, ProofGoal, SolverProcess};
use crate::contract_ast::FunctionItem;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::ToolLedgerState;

/// Presence-gated out-of-process adapter for the `verus` deductive verifier.
#[derive(Debug, Clone)]
pub struct VerusAdapter {
    binary: String,
}

impl VerusAdapter {
    pub const AUTO_TACTIC_FLAGS: &'static str = "--output-json --verify-only-module";

    pub fn new(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    pub fn probe(&self) -> LedgerRow {
        match SolverProcess::run(&self.binary, &["--version"], None, Duration::from_secs(5)) {
            Ok(out) if !out.timed_out && out.exit_code == 0 => {
                let line = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("verus")
                    .trim()
                    .to_string();
                LedgerRow {
                    tool: "verus".to_string(),
                    state: ToolLedgerState::Pass,
                    evidence: line,
                }
            }
            Ok(out) => LedgerRow {
                tool: "verus".to_string(),
                state: ToolLedgerState::Fail,
                evidence: format!(
                    "verus --version exited {} ({})",
                    out.exit_code,
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            },
            Err(err) => LedgerRow {
                tool: "verus".to_string(),
                state: err.state,
                evidence: err.message,
            },
        }
    }

    pub fn verify(
        &self,
        repo_root: &Path,
        func: &FunctionItem,
        proof_key: &str,
        timeout: Duration,
    ) -> Vec<ProofGoal> {
        let target_file = repo_root.join(&func.file);
        let file_str = target_file.to_string_lossy().into_owned();
        let args = [
            "--output-json",
            "--verify-function",
            &func.short_name,
            &file_str,
        ];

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
        let combined = format!("{stdout}\n{stderr}");
        let mut goals = parse_verus_diagnostics(&combined, func, proof_key);
        if !goals.is_empty() {
            return SolverProcess::enforce_exit_status(goals, exit_code, func, proof_key);
        }
        if exit_code == 0
            && combined.contains("verification results::")
            && combined.contains("0 errors")
        {
            let status = if !func.assumed_sites.is_empty()
                || combined.contains("external_body")
                || combined.contains("assume(")
            {
                GoalStatus::Assumed
            } else {
                GoalStatus::Proved
            };
            goals.push(ProofGoal {
                goal_id: format!("{}::verus_verified", func.qual_name),
                function: func.qual_name.clone(),
                file: func.file.clone(),
                line: func.line,
                column: func.col,
                property: "contract".to_string(),
                status,
                counterexample_inputs: None,
                proof_key: proof_key.to_string(),
            });
            return goals;
        }
        vec![ProofGoal {
            goal_id: format!("{}::verus_error", func.qual_name),
            function: func.qual_name.clone(),
            file: func.file.clone(),
            line: func.line,
            column: func.col,
            property: "solver_error".to_string(),
            status: GoalStatus::Error,
            counterexample_inputs: None,
            proof_key: proof_key.to_string(),
        }]
    }
}

fn parse_verus_diagnostics(text: &str, func: &FunctionItem, proof_key: &str) -> Vec<ProofGoal> {
    let mut goals = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    let mut count = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(msg) = trimmed.strip_prefix("error:") {
            count += 1;
            let prop = SolverProcess::classify_property(msg);
            let mut file = func.file.clone();
            let mut line = func.line;
            let mut col = func.col;
            let mut ce_pairs = Vec::new();

            let mut j = i + 1;
            while j < lines.len() && j < i + 12 {
                let sub = lines[j].trim();
                if sub.starts_with("error:") {
                    break;
                }
                if let Some(loc) = sub.strip_prefix("-->") {
                    if let Some((f, l, c)) = SolverProcess::parse_location(loc) {
                        file = f;
                        line = l;
                        col = c;
                    }
                } else if let Some(kv) = sub.strip_prefix("counterexample:") {
                    if let Some((k, v)) = kv.split_once('=') {
                        ce_pairs.push((k.trim().to_string(), SolverProcess::parse_scalar(v)));
                    }
                }
                j += 1;
            }
            goals.push(ProofGoal {
                goal_id: format!("{}::verus_{prop}_{count}", func.qual_name),
                function: func.qual_name.clone(),
                file,
                line,
                column: col,
                property: prop,
                status: GoalStatus::Failed,
                counterexample_inputs: if ce_pairs.is_empty() {
                    None
                } else {
                    Some(JsonValue::Object(ce_pairs))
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
