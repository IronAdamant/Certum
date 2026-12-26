# Certum — Agent Contract (`AGENTS.md`)

**Certum (`v0.1.0`)** is a standalone, pure-`std`, zero-external-dependency Rust formal verification orchestrator, opaque content-addressed proof cache, and semantic contract anti-weakening guard (**Mem-Harness Backend `#15`**). It ships two binaries: `certum` (CLI) and `certum-mcp` (read-only / external-cache-only stdio JSON-RPC 2.0 MCP server).

Read [README.md](README.md) for the plain-English overview, [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) before any code change, and [wiki-local/spec-project.md](wiki-local/spec-project.md) for the full specification.

---

## Hard Invariants

1. **Zero external dependencies (`tests/zero_deps.rs`):** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` stay empty; `Cargo.lock` contains strictly `1` package (`certum`).
2. **Rust toolchain & memory safety:** `rust-toolchain.toml` pins `1.83.0` (`edition = "2021"`). Crate roots and binaries enforce `#![forbid(unsafe_code)]`.
3. **Modularity ceiling:** Keep every non-verbatim Rust module in `src/` strictly `<500` executable LOC, single-purpose, one primary domain type per file, and zero unresolved `TODO`s.
4. **Verbatim embedded core (`tests/velum_copy.rs`, never hand-edit):** `src/velum/` embeds 17 leaf files + `mod.rs` verbatim from **Velum v0.3.6**, verified by `velum embed-check src/velum`.
5. **No solver auto-installs:** External formal solvers (`kani`, `verus`, `cargo creusot`, `cbmc`) are invoked strictly out-of-process when present; missing solvers report `NOT_INSTALLED` honestly.
6. **Opaque `ProofKey(F)` invalidation (`src/proof_key.rs`):** Keys hash the function's body, contract, build/cargo config + `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS`, referenced defs, and *callee contracts only* (never callee bodies). Unresolvable macros, wildcard globs, `include!()`, and non-`.rs` `#[path]` fail closed (`fail_closed_macro_or_wildcard: true`). `cache-inspect` emits exact `invalidation_reasons`: `function_body_changed`, `function_contract_changed`, `build_config_changed`, `backend_or_flags_changed`, `callee_contract_{changed,added,removed}: <name>`, `referenced_def_{changed,added,removed}: <name>`, `no_prior_cached_proof`, or `cache_entry_missing_or_corrupt`.
7. **Contract anti-weakening & `spec-unlock-v2` (`src/contract_guard.rs`, `src/sigillum_unlock.rs`):** Any deleted/loosened `#[requires]`/`#[ensures]`/`#[invariant]`/`verus!`/`kani::*` clause or added non-always-true `#[cfg]` gate blocks (`contract_weakening_blocked`, exit `1`) unless accompanied by a verified detached OpenSSH signature (`-n sigillum-spec-lock`) over a repo-bound **`spec-unlock-v2`** payload (legacy `spec-unlock-v1` fails closed on git repos) verified against both repo-local `.sigillum/applied-unlocks.jsonl` and OS-home external replay ledgers (resolved via kernel `/proc/self/status` on Linux, Win32 `whoami`/`reg` on Windows, `dscacheutil`/`getent` on macOS — never spoofable `HOME`/`USERPROFILE`).
8. **Assumed-site honesty:** `kani::assume`, `verus::assume`, `#[verifier::external_body]`, and `#[verifier::admit]` always downgrade status to `"assumed"` and export `assumed_sites` for `Limes`.
9. **Lock-free, zero-pollution Git (`src/git_exec.rs`, `src/receipt.rs`):** Resolves trusted OS `git` strictly from fixed system locations, scrubs all `GIT_*` env vars case-insensitively, sets `--no-optional-locks -c core.fsmonitor=false -c core.quotepath=false -c gc.auto=0 -c maintenance.auto=false`, and stamps `git_tree` using a private temp `GIT_INDEX_FILE` + ephemeral `GIT_OBJECT_DIRECTORY` + 19-dotdir `core.excludesFile` (zero `.git/index` or `.git/objects/` mutations).
10. **Four Shared Standalone Conventions:**
    - Per-call `project_root` resolving nearest `.git` root; refuses `$HOME` and filesystem roots unless `--allow-home-root` / `allow_home_root: true`.
    - Compact-by-default JSON (`<= 2 KiB` via `velum::compact`) with `truncated_count` & `verbose_hint`; `--verbose` / `verbose: true` for full payloads.
    - 5-state `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`) strictly distinct from 5-state `ToolLedgerState` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`).
    - Non-blocking `certum warm` + bounded synchronous `wait_ms` (default `5000 ms`, returning non-error `INDEXING` envelope on cold-scan expiry).

---

## CLI Surface (`certum`)

```sh
certum ready [--project-root DIR] [--allow-home-root] [--cache-dir DIR] [--verbose] [--json]
certum warm [--project-root DIR] [--allow-home-root] [--cache-dir DIR] [--wait-ms MS] [--json]
certum verify-function --function PATH [--backend auto|kani|verus|creusot|cbmc] [--project-root DIR] [--wait-ms MS] [--timeout-secs S] [--verbose] [--json]
certum verify-diff [--base REV] [--backend auto|kani|verus|creusot|cbmc] [--jobs N] [--unlock-payload FILE --unlock-sig FILE] [--project-root DIR] [--wait-ms MS] [--timeout-secs S] [--verbose] [--json]
certum check-contracts [--base REV] [--unlock-payload FILE --unlock-sig FILE] [--project-root DIR] [--verbose] [--json]
certum cache-inspect --function PATH [--backend auto|kani|verus|creusot|cbmc] [--project-root DIR] [--cache-dir DIR] [--verbose] [--json]
```

**Exit codes:** `0` = proved / clean / ready / inspected / help; `1` = proof failure, timeout, `contract_weakening_blocked`, or fail-closed policy/root/unlock refusal; `2` = CLI usage, UTF-8/JSON, or I/O error.

---

## MCP Surface (`certum-mcp`)

Newline-delimited JSON-RPC 2.0 over stdio (`velum::mcp`, `<stored-data>` fencing, all 5 tools advertise `read_only_hint: true` because none mutate the target repo working tree). Supports `--help` / `--version`; rejects unknown args with exit `2`.

| Tool | Write Scope | Purpose |
| :--- | :--- | :--- |
| `certum_ready` | None | Reports 5-state `HealthState` + 5-state `tool_ledger` (`kani`, `verus`, `creusot`, `cbmc`). |
| `certum_verify_function` | External cache only | Verifies one function/harness using `ProofKey(F)` caching with exact `file:line:column` goals & counterexamples. |
| `certum_verify_diff` | External cache only | Runs contract anti-weakening guard (optional `unlock_payload` / `unlock_sig`) + parallel cache-missed diff proofs + stamped receipt. |
| `certum_check_contracts` | None | Diffs contract clauses between `base` and `head` (optional `unlock_payload` / `unlock_sig`). |
| `certum_cache_inspect` | None | Explains exact `ProofKey(F)` components and `invalidation_reasons`. |

---

## Storage & Suite Integration

- **Standalone cache default:** `<repo>/.certum/cache/` (overridden by `--cache-dir` or `CERTUM_CACHE_DIR`).
- **Mem-Harness (`default-harness.json`, Backend `#15`):** Launches `certum-mcp`, routes `CERTUM_CACHE_DIR` to `<os-cache>/<project-id>/certum`, and surfaces `certum_verify_diff` inside `harness_verify_diff`.
- **Sigillum:** Supplies detached OpenSSH `spec-unlock-v2` signatures (`-n sigillum-spec-lock`) for authorized contract revisions.
- **Adsertio:** Consumes read-only `certum:` receipt pointers verifying `git_tree`, `status == "proved"`, and `contract_guard == "clean"`.
- **Limes (`#16`) & Bilanx (`#17`):** `Limes` tracks `assumed` / `external_body` axioms; `Bilanx` pairs differential/property checks alongside formal proofs.

---

## Acceptance Gates

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```
