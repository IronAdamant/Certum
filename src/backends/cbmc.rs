//! Out-of-process `cbmc --json-ui` adapter and JSON counterexample trace parser.
//!
//! First principles:
//! 1. Invokes `cbmc` with auto-tactics first (overflow, bounds, pointer checks,
//!    and `--json-ui` structured trace emission).
//! 2. Extracts line-exact `sourceLocation` and concrete assignment `trace` steps
//!    directly from CBMC's JSON UI array, failing closed on invalid or empty output.

use std::path::Path;
use std::time::Duration;

use crate::backends::{GoalStatus, LedgerRow, ProofGoal, SolverProcess};
use crate::contract_ast::FunctionItem;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::ToolLedgerState;

/// Presence-gated out-of-process adapter for the `cbmc` bounded model checker.
#[derive(Debug, Clone)]
pub struct CbmcAdapter {
    binary: String,
}

impl CbmcAdapter {
    pub const AUTO_TACTIC_FLAGS: &'static str =
        "--json-ui --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check";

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
                    .unwrap_or("cbmc")
                    .trim()
                    .to_string();
                LedgerRow {
                    tool: "cbmc".to_string(),
                    state: ToolLedgerState::Pass,
                    evidence: line,
                }
            }
            Ok(out) => LedgerRow {
                tool: "cbmc".to_string(),
                state: ToolLedgerState::Fail,
                evidence: format!(
                    "cbmc --version exited {} ({})",
                    out.exit_code,
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            },
            Err(err) => LedgerRow {
                tool: "cbmc".to_string(),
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
        let target = repo_root.join(&func.file);
        let target_str = target.to_string_lossy().into_owned();
        let args = [
            "--json-ui",
            "--bounds-check",
            "--pointer-check",
            "--signed-overflow-check",
            "--unsigned-overflow-check",
            "--function",
            &func.short_name,
            &target_str,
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
        _stderr: &str,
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
        if let Ok(JsonValue::Array(entries)) = JsonValue::parse(stdout.trim()) {
            let mut goals = parse_cbmc_json_ui(&entries, func, proof_key);
            if !goals.is_empty() {
                return SolverProcess::enforce_exit_status(goals, exit_code, func, proof_key);
            }
            if exit_code == 0
                && entries
                    .iter()
                    .any(|e| e.get("cProverStatus").and_then(JsonValue::as_str) == Some("success"))
            {
                goals.push(ProofGoal {
                    goal_id: format!("{}::cbmc_verified", func.qual_name),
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
        }
        vec![ProofGoal {
            goal_id: format!("{}::cbmc_error", func.qual_name),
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

fn parse_cbmc_json_ui(
    entries: &[JsonValue],
    func: &FunctionItem,
    proof_key: &str,
) -> Vec<ProofGoal> {
    let mut goals = Vec::new();
    for entry in entries {
        let Some(results) = entry.get("result").and_then(JsonValue::as_array) else {
            continue;
        };
        for item in results {
            let prop_id = item
                .get("property")
                .and_then(JsonValue::as_str)
                .unwrap_or("cbmc_check");
            let desc = item
                .get("description")
                .and_then(JsonValue::as_str)
                .unwrap_or(prop_id);
            let status = match item.get("status").and_then(JsonValue::as_str) {
                Some("SUCCESS") => GoalStatus::Proved,
                Some("FAILURE") => GoalStatus::Failed,
                _ => GoalStatus::Error,
            };
            let (file, line, col, inputs) = extract_trace_location_and_inputs(item, func);
            goals.push(ProofGoal {
                goal_id: format!("{}::{prop_id}", func.qual_name),
                function: func.qual_name.clone(),
                file,
                line,
                column: col,
                property: SolverProcess::classify_property(desc),
                status,
                counterexample_inputs: if status == GoalStatus::Failed {
                    inputs
                } else {
                    None
                },
                proof_key: proof_key.to_string(),
            });
        }
    }
    goals
}

fn extract_trace_location_and_inputs(
    item: &JsonValue,
    func: &FunctionItem,
) -> (String, usize, usize, Option<JsonValue>) {
    let mut file = func.file.clone();
    let mut line = func.line;
    let mut col = func.col;
    let mut pairs: Vec<(String, JsonValue)> = Vec::new();

    if let Some(trace) = item.get("trace").and_then(JsonValue::as_array) {
        for step in trace {
            if let Some(loc) = step.get("sourceLocation") {
                if let Some(f) = loc.get("file").and_then(JsonValue::as_str) {
                    file = f.replace('\\', "/");
                }
                if let Some(l) = loc.get("line").and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                }) {
                    line = l as usize;
                }
                if let Some(c) = loc.get("column").and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                }) {
                    col = c as usize;
                }
            }
            if step.get("stepType").and_then(JsonValue::as_str) == Some("assignment") {
                if let Some(lhs) = step.get("lhs").and_then(JsonValue::as_str) {
                    if let Some(val_obj) = step.get("value") {
                        let raw = val_obj
                            .get("data")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("");
                        if !raw.is_empty() {
                            pairs.push((lhs.to_string(), SolverProcess::parse_scalar(raw)));
                        }
                    }
                }
            }
        }
    }
    let inputs = if pairs.is_empty() {
        None
    } else {
        Some(JsonValue::Object(pairs))
    };
    (file, line, col, inputs)
}
