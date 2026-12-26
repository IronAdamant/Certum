//! Read-only / external-cache-only MCP server handler (`certum-mcp`).
//!
//! First principles:
//! 1. Exposes strictly 5 tools (`certum_ready`, `certum_verify_function`,
//!    `certum_verify_diff`, `certum_check_contracts`, `certum_cache_inspect`)
//!    with `readOnlyHint: true`, never mutating repository source files or
//!    `.git/index` and never creating or signing `Sigillum` unlocks.
//! 2. Delegates all verification workflows to [`VerifyService`] and enforces
//!    all 4 Shared Standalone Conventions per tool call.

use std::path::{Path, PathBuf};

use crate::backends::{BackendBinaries, BackendKind};
use crate::contract_guard::UnlockRequest;
use crate::path_guard::PathGuard;
use crate::proof_cache::ProofCache;
use crate::ready::{ReadyProbe, CERTUM_VERSION};
use crate::velum::json::JsonValue;
use crate::velum::mcp::{
    ErrorClass, McpHandler, McpServerInfo, ToolAnnotations, ToolResult, ToolSpec,
};
use crate::verify_service::{
    ServiceOutcome, VerifyService, DEFAULT_WAIT_MS, MAX_TIMEOUT_SECS, MAX_WAIT_MS,
};

/// Domain MCP handler implementing `velum::mcp::McpHandler` for `certum-mcp`.
#[derive(Debug, Clone, Default)]
pub struct CertumMcpHandler {
    binaries: BackendBinaries,
    cache_dir_override: Option<PathBuf>,
}

impl CertumMcpHandler {
    pub fn new(binaries: BackendBinaries, cache_dir_override: Option<PathBuf>) -> Self {
        Self {
            binaries,
            cache_dir_override,
        }
    }

    fn service(&self) -> VerifyService {
        VerifyService::new(self.binaries.clone())
    }

    fn handle_ready(&self, args: &JsonValue) -> ToolResult {
        let project_root = match parse_project_root(args) {
            Ok(p) => p,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let allow_home = match opt_bool(args, "allow_home_root", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let verbose = match opt_bool(args, "verbose", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let probe = ReadyProbe::new(self.binaries.clone());
        match probe.probe(
            project_root.as_deref(),
            allow_home,
            self.cache_dir_override.as_deref(),
        ) {
            Ok(report) => ToolResult::ok(
                VerifyService::shape_output(report.to_json(), verbose).to_json_string(),
            ),
            Err(err) => ToolResult::err(classify_err(&err), err),
        }
    }

    fn handle_verify_function(&self, args: &JsonValue) -> ToolResult {
        let func_query = match req_str(args, "function") {
            Ok(f) => f,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let backend_raw = match opt_str(args, "backend") {
            Ok(v) => v.unwrap_or("auto"),
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let backend = match BackendKind::parse_selection(backend_raw) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let project_root = match parse_project_root(args) {
            Ok(p) => p,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let allow_home = match opt_bool(args, "allow_home_root", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let verbose = match opt_bool(args, "verbose", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let wait_ms = match opt_u64(args, "wait_ms", DEFAULT_WAIT_MS, 0, MAX_WAIT_MS) {
            Ok(n) => n,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let timeout_secs = match opt_u64(args, "timeout_secs", 60, 1, MAX_TIMEOUT_SECS) {
            Ok(n) => n,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let root = match VerifyService::resolve_root(project_root.as_deref(), allow_home) {
            Ok(r) => r,
            Err(e) => return ToolResult::err(classify_err(&e), e),
        };
        let cache =
            match ProofCache::resolve_validated_dir(&root, self.cache_dir_override.as_deref()) {
                Ok(dir) => ProofCache::new(dir),
                Err(e) => return ToolResult::err(classify_err(&e), e),
            };
        match self.service().verify_function(
            &root,
            &cache,
            allow_home,
            func_query,
            backend,
            wait_ms,
            timeout_secs,
        ) {
            Ok(ServiceOutcome::Indexing(env)) => ToolResult::ok(env.to_json_string()),
            Ok(ServiceOutcome::Done(receipt)) => {
                ToolResult::ok_fenced(receipt.to_shaped_json(verbose).to_json_string())
            }
            Err(e) => ToolResult::err(classify_err(&e), e),
        }
    }

    fn handle_verify_diff(&self, args: &JsonValue) -> ToolResult {
        let base = match opt_str(args, "base") {
            Ok(v) => v.unwrap_or("HEAD"),
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let backend_raw = match opt_str(args, "backend") {
            Ok(v) => v.unwrap_or("auto"),
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let backend = match BackendKind::parse_selection(backend_raw) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let allow_home = match opt_bool(args, "allow_home_root", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let verbose = match opt_bool(args, "verbose", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let wait_ms = match opt_u64(args, "wait_ms", DEFAULT_WAIT_MS, 0, MAX_WAIT_MS) {
            Ok(n) => n,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let timeout_secs = match opt_u64(args, "timeout_secs", 60, 1, MAX_TIMEOUT_SECS) {
            Ok(n) => n,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let jobs = match opt_usize_pos(args, "jobs") {
            Ok(Some(j)) if j > 64 => {
                return ToolResult::err(
                    ErrorClass::InvalidParams,
                    format!("'jobs' ({j}) exceeds maximum allowed (64)"),
                );
            }
            Ok(j) => j,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let project_root = match parse_project_root(args) {
            Ok(p) => p,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let root = match VerifyService::resolve_root(project_root.as_deref(), allow_home) {
            Ok(r) => r,
            Err(e) => return ToolResult::err(classify_err(&e), e),
        };
        let unlock_paths = match resolve_mcp_unlock(&root, args) {
            Ok(u) => u,
            Err((cls, e)) => return ToolResult::err(cls, e),
        };
        let unlock = unlock_paths.as_ref().map(|(p, s)| UnlockRequest {
            payload_path: p.as_path(),
            sig_path: s.as_path(),
            signers_override: None,
        });
        let cache =
            match ProofCache::resolve_validated_dir(&root, self.cache_dir_override.as_deref()) {
                Ok(dir) => ProofCache::new(dir),
                Err(e) => return ToolResult::err(classify_err(&e), e),
            };
        match self.service().verify_diff(
            &root,
            &cache,
            allow_home,
            base,
            backend,
            jobs,
            unlock.as_ref(),
            wait_ms,
            timeout_secs,
        ) {
            Ok(ServiceOutcome::Indexing(env)) => ToolResult::ok(env.to_json_string()),
            Ok(ServiceOutcome::Done(receipt)) => {
                ToolResult::ok_fenced(receipt.to_shaped_json(verbose).to_json_string())
            }
            Err(e) => ToolResult::err(classify_err(&e), e),
        }
    }

    fn handle_check_contracts(&self, args: &JsonValue) -> ToolResult {
        let base = match opt_str(args, "base") {
            Ok(v) => v.unwrap_or("HEAD"),
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let allow_home = match opt_bool(args, "allow_home_root", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let verbose = match opt_bool(args, "verbose", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let project_root = match parse_project_root(args) {
            Ok(p) => p,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let root = match VerifyService::resolve_root(project_root.as_deref(), allow_home) {
            Ok(r) => r,
            Err(e) => return ToolResult::err(classify_err(&e), e),
        };
        let unlock_paths = match resolve_mcp_unlock(&root, args) {
            Ok(u) => u,
            Err((cls, e)) => return ToolResult::err(cls, e),
        };
        let unlock = unlock_paths.as_ref().map(|(p, s)| UnlockRequest {
            payload_path: p.as_path(),
            sig_path: s.as_path(),
            signers_override: None,
        });
        match self
            .service()
            .check_contracts(&root, allow_home, base, unlock.as_ref())
        {
            Ok(report) => ToolResult::ok_fenced(
                VerifyService::shape_output(report.to_json(), verbose).to_json_string(),
            ),
            Err(e) => ToolResult::err(classify_err(&e), e),
        }
    }

    fn handle_cache_inspect(&self, args: &JsonValue) -> ToolResult {
        let func_query = match req_str(args, "function") {
            Ok(f) => f,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let backend_raw = match opt_str(args, "backend") {
            Ok(v) => v.unwrap_or("auto"),
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let backend = match BackendKind::parse_selection(backend_raw) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let allow_home = match opt_bool(args, "allow_home_root", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let verbose = match opt_bool(args, "verbose", false) {
            Ok(b) => b,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let project_root = match parse_project_root(args) {
            Ok(p) => p,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };
        let root = match VerifyService::resolve_root(project_root.as_deref(), allow_home) {
            Ok(r) => r,
            Err(e) => return ToolResult::err(classify_err(&e), e),
        };
        let cache =
            match ProofCache::resolve_validated_dir(&root, self.cache_dir_override.as_deref()) {
                Ok(dir) => ProofCache::new(dir),
                Err(e) => return ToolResult::err(classify_err(&e), e),
            };
        match self
            .service()
            .cache_inspect(&root, &cache, allow_home, func_query, backend)
        {
            Ok(report) => ToolResult::ok_fenced(
                VerifyService::shape_output(report.to_json(verbose), verbose).to_json_string(),
            ),
            Err(e) => ToolResult::err(classify_err(&e), e),
        }
    }
}

impl McpHandler for CertumMcpHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "certum-mcp".to_string(),
            version: CERTUM_VERSION.to_string(),
            instructions: "Read-only / external-cache-only Rust formal verification, opaque ProofKey cache, and contract anti-weakening MCP server.".to_string(),
        }
    }

    fn tools(&self) -> Vec<ToolSpec> {
        vec![
            make_tool(
                "certum_ready",
                "Probe installed formal solvers (kani, verus, creusot, cbmc) and proof-cache health.",
                schema_obj(&[("project_root", "string"), ("allow_home_root", "boolean"), ("verbose", "boolean")], &[]),
            ),
            make_tool(
                "certum_verify_function",
                "Verify one function or harness with auto-tactics first and opaque ProofKey(F) caching.",
                schema_obj(
                    &[
                        ("function", "string"),
                        ("backend", "string"),
                        ("project_root", "string"),
                        ("allow_home_root", "boolean"),
                        ("wait_ms", "integer"),
                        ("timeout_secs", "integer"),
                        ("verbose", "boolean"),
                    ],
                    &["function"],
                ),
            ),
            make_tool(
                "certum_verify_diff",
                "Run contract anti-weakening guard and parallel verification for functions whose ProofKey(F) changed since base.",
                schema_obj(
                    &[
                        ("base", "string"),
                        ("backend", "string"),
                        ("jobs", "integer"),
                        ("project_root", "string"),
                        ("allow_home_root", "boolean"),
                        ("unlock_payload", "string"),
                        ("unlock_sig", "string"),
                        ("wait_ms", "integer"),
                        ("timeout_secs", "integer"),
                        ("verbose", "boolean"),
                    ],
                    &[],
                ),
            ),
            make_tool(
                "certum_check_contracts",
                "Diff requires/ensures/invariant contracts between base and working tree without invoking solvers.",
                schema_obj(
                    &[
                        ("base", "string"),
                        ("project_root", "string"),
                        ("allow_home_root", "boolean"),
                        ("unlock_payload", "string"),
                        ("unlock_sig", "string"),
                        ("verbose", "boolean"),
                    ],
                    &[],
                ),
            ),
            make_tool(
                "certum_cache_inspect",
                "Inspect ProofKey(F) cache hit/miss state and pinpoint the exact changed hash component.",
                schema_obj(
                    &[
                        ("function", "string"),
                        ("backend", "string"),
                        ("project_root", "string"),
                        ("allow_home_root", "boolean"),
                        ("verbose", "boolean"),
                    ],
                    &["function"],
                ),
            ),
        ]
    }

    fn call_tool(&self, name: &str, args: &JsonValue) -> ToolResult {
        match name {
            "certum_ready" => self.handle_ready(args),
            "certum_verify_function" => self.handle_verify_function(args),
            "certum_verify_diff" => self.handle_verify_diff(args),
            "certum_check_contracts" => self.handle_check_contracts(args),
            "certum_cache_inspect" => self.handle_cache_inspect(args),
            other => ToolResult::err(ErrorClass::NotFound, format!("unknown tool {other:?}")),
        }
    }
}

fn make_tool(name: &str, description: &str, input_schema: JsonValue) -> ToolSpec {
    ToolSpec {
        name: name.to_string(),
        description: description.to_string(),
        input_schema,
        annotations: ToolAnnotations {
            title: name.to_string(),
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        },
    }
}

fn schema_obj(props: &[(&str, &str)], required: &[&str]) -> JsonValue {
    let props_val = JsonValue::Object(
        props
            .iter()
            .map(|(k, ty)| {
                (
                    (*k).to_string(),
                    JsonValue::object(vec![("type", JsonValue::Str((*ty).to_string()))]),
                )
            })
            .collect(),
    );
    let req_val = JsonValue::Array(
        required
            .iter()
            .map(|r| JsonValue::Str((*r).to_string()))
            .collect(),
    );
    JsonValue::object(vec![
        ("type", JsonValue::Str("object".to_string())),
        ("properties", props_val),
        ("required", req_val),
    ])
}

fn parse_project_root(args: &JsonValue) -> Result<Option<PathBuf>, String> {
    match args.get("project_root") {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) if s.trim().is_empty() => {
            Err("project_root must not be empty or whitespace".to_string())
        }
        Some(JsonValue::Str(s)) => Ok(Some(PathBuf::from(s))),
        Some(_) => Err("project_root must be a string".to_string()),
    }
}

fn req_str<'a>(args: &'a JsonValue, key: &str) -> Result<&'a str, String> {
    match args.get(key) {
        Some(JsonValue::Str(s)) if !s.trim().is_empty() => Ok(s.as_str()),
        Some(JsonValue::Str(_)) => Err(format!("'{key}' must not be empty or whitespace")),
        Some(_) => Err(format!("'{key}' must be a string")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn opt_str<'a>(args: &'a JsonValue, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) if !s.trim().is_empty() => Ok(Some(s.as_str())),
        Some(JsonValue::Str(_)) => Err(format!("'{key}' must not be empty or whitespace")),
        Some(_) => Err(format!("'{key}' must be a string")),
    }
}

fn opt_bool(args: &JsonValue, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(JsonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("'{key}' must be a boolean")),
    }
}

fn opt_u64(
    args: &JsonValue,
    key: &str,
    default: u64,
    min_val: u64,
    max_val: u64,
) -> Result<u64, String> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(default.min(max_val)),
        Some(JsonValue::Int(n)) if *n >= 0 && (*n as u64) >= min_val => {
            Ok((*n as u64).min(max_val))
        }
        Some(_) => Err(format!("'{key}' must be an integer >= {min_val}")),
    }
}

fn opt_usize_pos(args: &JsonValue, key: &str) -> Result<Option<usize>, String> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Int(n)) if *n >= 1 => Ok(Some(*n as usize)),
        Some(_) => Err(format!("'{key}' must be a positive integer")),
    }
}

fn resolve_mcp_unlock(
    root: &Path,
    args: &JsonValue,
) -> Result<Option<(PathBuf, PathBuf)>, (ErrorClass, String)> {
    let unlock_p = opt_str(args, "unlock_payload")
        .map_err(|e| (ErrorClass::InvalidParams, e))?
        .map(PathBuf::from);
    let unlock_s = opt_str(args, "unlock_sig")
        .map_err(|e| (ErrorClass::InvalidParams, e))?
        .map(PathBuf::from);
    match (unlock_p.as_deref(), unlock_s.as_deref()) {
        (Some(p), Some(s)) => {
            let cp = PathGuard::confine_file_to_root(root, p, "unlock_payload")
                .map_err(|e| (classify_err(&e), e))?;
            let cs = PathGuard::confine_file_to_root(root, s, "unlock_sig")
                .map_err(|e| (classify_err(&e), e))?;
            Ok(Some((cp, cs)))
        }
        (None, None) => Ok(None),
        _ => Err((
            ErrorClass::InvalidParams,
            "unlock_payload and unlock_sig must be supplied together".to_string(),
        )),
    }
}

fn classify_err(msg: &str) -> ErrorClass {
    if msg.contains("refusing home directory")
        || msg.contains("refusing filesystem root")
        || msg.contains("unsafe path rejected")
    {
        ErrorClass::PolicyDenied
    } else if msg.contains("not found") {
        ErrorClass::NotFound
    } else {
        ErrorClass::InvalidParams
    }
}
