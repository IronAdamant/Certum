# Certum — Backends, Receipts, Readiness, CLI & MCP (`funcs-backends-and-surface.md`)

First-principles function and module reference for Certum's out-of-process solver orchestration, provenance receipts, readiness probe, CLI, and MCP server.

---

## 1. `src/backends/` — `VerificationOrchestrator`, `SolverProcess` & Adapters

- **`VerificationOrchestrator` (`src/backends/mod.rs`):**
  - `probe_all()` probes `kani`, `verus`, `cargo creusot`, and `cbmc` read-only into 5-state `ToolLedgerState` rows (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`).
  - `verify_functions(...)` partitions targets into cache hits (`GoalStatus::Cached`) vs. misses, executes misses concurrently up to `jobs` workers via `std::thread::scope`, downgrades any `"proved"` goal on a function containing AST-detected `assumed_sites` to `GoalStatus::Assumed`, and persists passing outcomes atomically.
- **`SolverProcess` (`src/backends/process.rs`):** Resolves binaries on `PATH` (handling Windows `.exe`/`.cmd`/`.bat`), runs solvers through `velum::os_tools::run_with_deadline` (4 MiB output cap, tree-kill timeout cleanup), and centralizes JSON goal parsing, `<file>:<line>:<col>` parsing, property classification, and precision-preserving counterexample scalar decoding.
- **Adapters:**
  - `KaniAdapter` (`src/backends/kani.rs`): auto-tactics first (`--default-unwind 16 --concrete-playback=print --output-format=terse`), parses check blocks, locations, and counterexample playback.
  - `VerusAdapter` (`src/backends/verus.rs`): parses `--output-json` or Verus diagnostics (`error:`, `--> file:line:col`, `verification results::`), surfacing `assume`/`external_body` as `Assumed`.
  - `CreusotAdapter` (`src/backends/creusot.rs`): probes `cargo creusot --version` honestly (`NOT_INSTALLED` when subcommand absent) and parses Why3 `Goal ... Valid|Unknown|Timeout`.
  - `CbmcAdapter` (`src/backends/cbmc.rs`): runs `cbmc --json-ui` with bounds/pointer/overflow checks and extracts `sourceLocation` + assignment `trace` values into `counterexample_inputs`.

## 2. `src/receipt.rs` — `ProofReceipt`

- **`ProofReceipt::compute_git_provenance(repo_root)`:** Creates a RAII `TempGitSandbox` (`Drop` deletes the entire temp directory), copies `<git_dir>/index` into it, sets `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY` (ephemeral temp `objects/`), and `GIT_ALTERNATE_OBJECT_DIRECTORIES` (pointing read-only at `git-common-dir/objects`), excludes all 19 shared suite tool-state dotdirs (`.adsertio`, `.atlas`, `.bilanx`, `.certum`, `.chisel`, `.coordinationhub`, `.fabrica`, `.legatus`, `.libellus`, `.limes`, `.mem-harness`, `.praxis`, `.probatio`, `.relatum`, `.sigillum`, `.stele-context`, `.trammel`, `.vigil`, `.wikifier`) from untracked staging via ephemeral `core.excludesFile`, runs `git add -A` + `write-tree`, and compares against `HEAD^{tree}` so clean repos with sibling tool stores always produce `git_tree == HEAD^{tree}` without ever mutating `.git/index` or `.git/objects/`.
- **`SigillumUnlockRef` & `to_full_json` / `to_shaped_json` / `persist`:** When `VerifyService::verify_diff` succeeds with `contract_guard == "unlocked_by_sigillum"`, populates `sigillum_unlock: Some(SigillumUnlockRef { payload, sig })` with repo-relative POSIX paths and serializes `"sigillum_unlock": { "payload": "...", "sig": "..." }` in `to_full_json()` and persisted `<cache_dir>/receipts/<git_tree>.json` + `latest.json` so `Adsertio::extract_unlock_refs` verifies real unlocked Certum receipts end-to-end. Emits `assumed_sites[]` for `Limes` and shapes default output to `<= 2048` B via `velum::compact`.

## 3. `src/ready.rs` — `ReadyProbe`

- Enforces Convention #1 (`velum::root::discover_git_root` refusing `$HOME`/roots unless `allow_home_root: true`) and Convention #3: emits `velum::health::ReadyEnvelope` with strict 5-state `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`) separate from the 4-entry `tool_ledger[]`.

## 4. `src/verify_service.rs`, `src/cli.rs`, `src/mcp.rs`

- **`VerifyService` (`src/verify_service.rs`):** Single DRY workflow engine backing both `certum` CLI and `certum-mcp`: handles `warm_index` (clamped `wait_ms <= MAX_WAIT_MS` + `Instant::checked_add` non-error `"indexing"` envelope), `verify_function`, `verify_diff` (minimal `ProofKey(F)` delta selection against `base`), `check_contracts`, and `cache_inspect`.
- **`CliRunner` (`src/cli.rs`) + `src/main.rs`:** Implements `ready`, `warm`, `verify-function`, `verify-diff`, `check-contracts`, `cache-inspect` with clamped `--wait-ms`/`--timeout-secs` and exit codes `0`/`1`/`2`.
- **`CertumMcpHandler` (`src/mcp.rs`) + `src/bin/certum-mcp.rs`:** Handles `-h`/`--help`, `-V`/`--version`, rejects unknown CLI args cleanly (exit `2`), and runs `velum::mcp::serve_stdio(..., Access::ReadOnly)` exposing strictly 5 `readOnlyHint: true` tools (`certum_ready`, `certum_verify_function`, `certum_verify_diff`, `certum_check_contracts`, `certum_cache_inspect`) with clamped `wait_ms`/`timeout_secs` and automatic `<stored-data>` prompt-injection fencing.
