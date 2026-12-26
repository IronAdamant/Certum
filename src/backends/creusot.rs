//! Out-of-process `cargo creusot` CLI adapter and Why3 obligation parser.
//!
//! First principles:
//! 1. Probes `cargo creusot --version` honestly: if `cargo` is present without
//!    the `creusot` subcommand, reports `NOT_INSTALLED` rather than `PASS`.
//! 2. Runs `cargo creusot` out-of-process with bounded timeouts and fails closed
//!    on non-zero crash or empty stdout.

use std::path::Path;
use std::time::Duration;

use crate::backends::{GoalStatus, LedgerRow, ProofGoal, SolverProcess};
use crate::contract_ast::FunctionItem;
use crate::velum::os_tools::ToolLedgerState;

/// Presence-gated out-of-process adapter for `cargo creusot`.
#[derive(Debug, Clone)]
pub struct CreusotAdapter {
    cargo_binary: String,
}

impl CreusotAdapter {
    pub const AUTO_TACTIC_FLAGS: &'static str = "creusot --offline";

    pub fn new(cargo_binary: impl Into<String>) -> Self {
        Self {
            cargo_binary: cargo_binary.into(),
        }
    }

    pub fn probe(&self) -> LedgerRow {
        match SolverProcess::run(
            &self.cargo_binary,
            &["creusot", "--version"],
            None,
            Duration::from_secs(5),
        ) {
            Ok(out) if !out.timed_out && out.exit_code == 0 => {
                let line = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("cargo-creusot")
                    .trim()
                    .to_string();
                LedgerRow {
                    tool: "creusot".to_string(),
                    state: ToolLedgerState::Pass,
                    evidence: line,
                }
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let missing = stderr.contains("no such command")
                    || stderr.contains("not found")
                    || stderr.contains("No such file")
                    || stderr.contains("rustup could not choose a version of cargo");
                LedgerRow {
                    tool: "creusot".to_string(),
                    state: if missing {
                        ToolLedgerState::NotInstalled
                    } else {
                        ToolLedgerState::Fail
                    },
                    evidence: if missing {
                        "cargo creusot not found".to_string()
                    } else {
                        format!("cargo creusot exited {}: {}", out.exit_code, stderr.trim())
                    },
                }
            }
            Err(err) => LedgerRow {
                tool: "creusot".to_string(),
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
        let manifest = repo_root.join("Cargo.toml");
        let manifest_str = manifest.to_string_lossy().into_owned();
        let mut args = vec!["creusot", "--offline"];
        if manifest.is_file() {
            args.push("--manifest-path");
            args.push(&manifest_str);
        }

        match SolverProcess::run(&self.cargo_binary, &args, Some(repo_root), timeout) {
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
        let mut goals = Vec::new();
        let mut idx = 0usize;
        for line in combined.lines() {
            let t = line.trim();
            if t.contains("Goal ")
                && (t.contains("Valid") || t.contains("Unknown") || t.contains("Timeout"))
            {
                idx += 1;
                let status = if t.contains("Valid") {
                    GoalStatus::Proved
                } else if t.contains("Timeout") {
                    GoalStatus::Timeout
                } else {
                    GoalStatus::Failed
                };
                let (file, ln, col) = t
                    .split_whitespace()
                    .find_map(SolverProcess::parse_location)
                    .unwrap_or((func.file.clone(), func.line, func.col));
                goals.push(ProofGoal {
                    goal_id: format!("{}::creusot_goal_{idx}", func.qual_name),
                    function: func.qual_name.clone(),
                    file,
                    line: ln,
                    column: col,
                    property: SolverProcess::classify_property(t),
                    status,
                    counterexample_inputs: None,
                    proof_key: proof_key.to_string(),
                });
            }
        }
        if !goals.is_empty() {
            return SolverProcess::enforce_exit_status(goals, exit_code, func, proof_key);
        }
        if exit_code == 0 && (combined.contains("Proved") || combined.contains("Valid")) {
            return vec![ProofGoal {
                goal_id: format!("{}::creusot_proved", func.qual_name),
                function: func.qual_name.clone(),
                file: func.file.clone(),
                line: func.line,
                column: func.col,
                property: "contract".to_string(),
                status: GoalStatus::Proved,
                counterexample_inputs: None,
                proof_key: proof_key.to_string(),
            }];
        }
        vec![ProofGoal {
            goal_id: format!("{}::creusot_error", func.qual_name),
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
