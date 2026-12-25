//! Certum: standalone, pure-`std`, zero-dependency Rust formal verification
//! orchestrator, opaque content-addressed proof cache, and semantic contract
//! anti-weakening guard (Backend `#15`).

#![forbid(unsafe_code)]

pub mod backends;
pub mod build_config;
pub(crate) mod cargo_manifest;
pub mod cli;
pub mod contract_ast;
pub(crate) mod contract_attr;
pub mod contract_body;
pub mod contract_guard;
pub mod contract_parse;
pub mod contract_resolve;
pub mod git_config;
pub mod git_exec;
pub(crate) mod macro_expand;
pub mod mcp;
pub mod path_guard;
pub mod proof_cache;
pub mod proof_key;
pub mod ready;
pub mod receipt;
pub mod rust_lexer;
pub mod sigillum_trust;
pub mod sigillum_unlock;
pub mod velum;
pub mod verify_service;
