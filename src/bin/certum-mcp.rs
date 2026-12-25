//! Thin stdio JSON-RPC 2.0 MCP server entrypoint for `certum-mcp`.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use certum::mcp::CertumMcpHandler;
use certum::ready::CERTUM_VERSION;
use certum::velum::mcp::{serve_stdio, Access};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [] => {}
        [a] if a == "-h" || a == "--help" => {
            println!(
                "certum-mcp {CERTUM_VERSION} — Read-only stdio JSON-RPC 2.0 MCP server\n\
                 USAGE:\n  certum-mcp\n  certum-mcp --help | --version"
            );
            return ExitCode::SUCCESS;
        }
        [a] if a == "-V" || a == "--version" => {
            println!("certum-mcp {CERTUM_VERSION}");
            return ExitCode::SUCCESS;
        }
        other => {
            eprintln!(
                "certum-mcp: unknown or unexpected argument(s): {} (run `certum-mcp --help`)",
                other.join(" ")
            );
            return ExitCode::from(2);
        }
    }

    let handler = CertumMcpHandler::default();
    match serve_stdio(&handler, Access::ReadOnly) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("certum-mcp: stdio transport error: {e}");
            ExitCode::from(2)
        }
    }
}
