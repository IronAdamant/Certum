# Changelog

All notable changes to **Certum** (Formal Verification Orchestrator, Opaque Proof-Cache & Semantic Contract Anti-Weakening Guard — Backend `#15`) are documented in this file.

## [Unreleased] - 2026-12-28

### Fixed & Updated
- **Temp-Index Stamper & `Velum v0.3.7` Sync (`2188a8f`):** Expanded `SUITE_TOOL_STATE_DIRS` in `src/receipt.rs` from 19 to 26 excluded sibling suite state directories (adding `.hub`, `.mnema`, `.stele`, `.swarmnotes`, `.swarmwork`, `.wikifier_staging`, and `_harness`, covered by `tests/mr2_regressions.rs`) and synced embedded 18-file `src/velum/` (`root.rs`) to **`Velum v0.3.7`** (`stamp=a68ae7da...`, **93/93** tests).
- **Cross-OS CI, macOS Hardening & Docs (`c766ebd`, `34db1e1`, `7067f3c`, `2c72006`, `1a58af4`, `0d43797`, `b3ff17f`):** Hardened macOS verification/trust with `behind_commits` and 5-state `ready` JSON, added the 3-OS GitHub Actions workflow (`.github/workflows/ci.yml`), read Linux `/proc/self/status` real UID (`src/sigillum_trust.rs`) and disabled git auto-maintenance lock races (`src/git_exec.rs`), and added plain-English `README.md` (including solver/`cbmc`/`verify-diff` `goals=0` notes) + technical `AGENTS.md`.

## [0.1.0] - 2026-12-26

### Added
- **Pure-`std` Zero-Dependency Rust Crate (`#![forbid(unsafe_code)]`, `Cargo.lock` = 1 package):** Two binaries (`certum`, `certum-mcp`) with strictly `<500` executable LOC per module and full `wiki-local/` documentation.
- **Pure-`std` Rust Lexer & Contract AST Indexer (`src/rust_lexer.rs`, `src/contract_ast.rs`, `src/contract_parse.rs`, `src/contract_body.rs`, `src/contract_resolve.rs`):** Extracts Kani/Verus/Creusot/CBMC contracts, `#[cfg]` gates, `r#` raw identifiers, `use` aliases, `verus!` blocks, `include!`, and trait/inherent impl bounds.
- **Opaque Content-Addressed `ProofKey(F)` Cache (`src/proof_key.rs`, `src/proof_cache.rs`, `src/build_config.rs`, `src/cargo_manifest.rs`):** Hashes solver/flags, function body, function contracts, callee contracts (never callee bodies), referenced definitions, `Cargo.lock`, `package.build`/`build.rs`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_TARGET_*_RUSTFLAGS`, repo & ancestor `.cargo/config{,.toml}`, and `$CARGO_HOME/config{,.toml}`; fails closed on unresolvable macros/wildcards.
- **Semantic Contract Anti-Weakening Guard & Sigillum Unlock Verification (`src/contract_guard.rs`, `src/sigillum_unlock.rs`, `src/sigillum_trust.rs`):** Detects deleted/weakened postconditions, strengthened preconditions, and dead-branch/closure contract evasions; verifies Ed25519 `spec-unlock-v2` payloads against OS-home `<os_home>/.config/sigillum/allowed_signers` and OS-home externalized applied-unlocks anti-replay ledger; emits repo-relative `sigillum_unlock: { payload, sig }` in receipts for `Adsertio` verification.
- **Presence-Gated Formal Solver Adapters (`src/backends/`):** Out-of-process adapters for `kani`, `verus`, `creusot`, and `cbmc` with honest 5-state `tool_ledger` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`) and zero auto-installation.
- **Shared Suite Conventions & Ephemeral Receipts (`src/receipt.rs`, `src/ready.rs`, `src/cli.rs`, `src/mcp.rs`):** Embedded 18-file **`Velum v0.3.6`** core subset (`stamp=e05b5242...`), 5-state `HealthState`, per-call `project_root` (`$HOME`/system-root/drive-relative refusal), compact-by-default MCP (`<= 2 KB`, `verbose: true`), `>4 MiB` MCP `-32600` primitive `id` preservation, and 19-dotdir excluded ephemeral `git_tree` stamping.

### Security & Adversarial Hardening
- Completed Pass #1 Adversarial QA (`8` fixes), Meta-Review #1 (`MR1-4/6/8/10/11` + Windows `CREATE_NO_WINDOW`), Pass #2 Adversarial QA (`C-P2-1..7`), Combined Suites #1 & #2 (`C1-RT-4/13`, `C1-CB-6`, `C2-RT-4`, `C2-E2E-1`), and Meta-Review #2 (`MR2-S-2/4/7/14`, `MR2-L-8/9`), verified at **92/92** tests passing.
