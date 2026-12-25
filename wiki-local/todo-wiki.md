# Certum — Implementation & Wiki Checklist

> **Zero-TODO Policy:** Unresolved `// TODO` markers are forbidden in committed source code. Every code change MUST update `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`, relevant `wiki-local/` pages, and `wiki-local/versions/`.

---

## Phase 0.0 — Specification & Wiki Bootstrap
- [x] Lock project name **`Certum`** and Backend `#15` (`formal-verification`).
- [x] Author root 3-file doc set (`README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`).
- [x] Author `wiki-local/spec-project.md` covering CLI/MCP contracts, JSON schemas, `ProofKey(F)`, contract anti-weakening guard, `Velum v0.3.0` subset, 4 Shared Standalone Conventions, and acceptance criteria.
- [x] Author `wiki-local/index.md` (with valid Mermaid `flowchart TD`), `glossary.md`, `libraries-internal.md`, `libraries-external.md`, `todo-wiki.md`, and `versions/v0.1.0.md`.
- [x] Pass `@verifier` Phase 0.0 audit cleanly.

## Phase 1 — Pure-`std` Core, Velum v0.3.0 Embed, Lexer, AST & Opaque Proof Cache
- [x] Create `Cargo.toml` (`certum`, zero external deps, `edition = "2021"`), `rust-toolchain.toml` (`1.83.0`), `.gitignore`, `LICENSE`, `Cargo.lock` (1 package).
- [x] Embed `Velum v0.3.0` 16-file subset into `src/velum/`; add `tests/zero_deps.rs` and `tests/velum_copy.rs`; verify `velum embed-check src/velum`.
- [x] Implement `src/rust_lexer.rs` (`RustLexer`, `<500` LOC) with pathological syntax resilience.
- [x] Implement `src/contract_ast.rs`, `src/contract_parse.rs`, `src/contract_body.rs` (`<500` LOC each) over `velum::git_union`.
- [x] Implement `src/proof_key.rs` and `src/proof_cache.rs` (`<500` LOC each) with opaque callee-contract hashing and fail-closed macro/wildcard invalidation.
- [x] Add `wiki-local/funcs-core.md` and `tests/proof_cache.rs`.

## Phase 2 — `kani` Adapter, Parallel Orchestrator & Private Temp-Index Receipts
- [x] Implement `src/backends/mod.rs` and `src/backends/process.rs` (`<500` LOC each) with auto-tactics first & parallel execution on misses.
- [x] Implement `src/backends/kani.rs` (`KaniAdapter`, `<500` LOC) with line-exact counterexample parsing.
- [x] Implement `src/receipt.rs` (`ProofReceipt`, `<500` LOC) using private temp `GIT_INDEX_FILE` copy (zero `.git/index` mutation) + `assumed_sites[]`.
- [x] Add `tests/mock_backends.rs` verifying overflow counterexamples, `assumed` extraction, non-zero empty-stdout fail-closed, and `NOT_INSTALLED` ledger honesty.

## Phase 3 — Semantic Contract-Weakening Guard & `Sigillum` Unlock Integration
- [x] Implement `src/contract_guard.rs` and `src/sigillum_unlock.rs` (`<500` LOC each) diffing `base` vs. `head` contracts.
- [x] Verify out-of-band `Sigillum` `spec-unlock-v1` OpenSSH signatures (`-n sigillum-spec-lock`) against `<os-home>/.config/sigillum/allowed_signers`.
- [x] Add `tests/contract_guard.rs` covering deletion/weakening/added-precondition block, impl-only pass, valid Ed25519 unlock pass, wrong-namespace and replay rejection.

## Phase 4 — Additional Solvers, CLI/MCP Servers & Verification
- [x] Implement `src/backends/verus.rs`, `src/backends/creusot.rs`, `src/backends/cbmc.rs` (`<500` LOC each).
- [x] Implement `src/ready.rs`, `src/verify_service.rs`, `src/cli.rs`, `src/mcp.rs`, `src/main.rs`, `src/bin/certum-mcp.rs`.
- [x] Verify all 4 Shared Standalone Conventions (`tests/conventions_and_mcp.rs`).
- [x] Update `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`, `wiki-local/funcs-*.md`, and `wiki-local/versions/v0.2.0.md`.
- [x] Pass `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2`, `velum embed-check src/velum`, `cargo build --release --locked -j 2`, and `cargo install --path . --locked --force -j 2`.
