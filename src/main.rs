//! Thin CLI entrypoint for the `certum` standalone binary.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use certum::cli::CliRunner;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = CliRunner::default().run(&args);
    ExitCode::from(code.clamp(0, 255) as u8)
}
