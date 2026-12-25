# Certum — Project Engineering Specification (Phase 0.0)

> **Project Name:** `Certum` (*Latin: "mathematically proved / certain"*)  
> **Suite Slot:** Standalone Binary + Optional `Mem-Harness` Backend `#15` (`formal-verification`)  
> **Source Spec:** Idea 2.1 — *Formal Verification and Content-Addressed Proof-Cache MCP*  
> **Status:** Phase 0.0 Approved Blueprint (`2026-12-25`) — No code authored yet.

---

## 1. Objective & First-Principles Motivation

Formal verification succeeds in agentic workflows only when four mechanical properties hold simultaneously:

1. **Contract-Driven Boundaries:** Specifications live explicitly as machine-parseable `#[requires(...)]`, `#[ensures(...)]`, `#[invariant(...)]`, `kani::requires`/`ensures`, and `verus!` clauses.
2. **Auto-Tactics First & Line-Exact Diagnostics:** Invoking bounded model checking or SMT verification automatically before surfacing manual obligations, returning compact structured JSON (`file`, `line`, `column`, `property`, `counterexample_inputs`) rather than multi-megabyte solver logs.
3. **Opaque-by-Default, Content-Addressed Proof Caching:** A caller's proof key depends strictly on its own body, its own contracts, its callees' **proved contracts** (never callee bodies), and referenced type/const/trait definitions — delivering fast incremental verification while eliminating the stale-proof-cache threat model.
4. **Semantic Anti-Weakening Guard:** Under retry pressure, an AI agent can "pass" a failing proof by deleting or relaxing a `#[ensures]` clause. Certum enforces a mechanical diff check rejecting contract deletions or weakenings unless backed by an out-of-band human `Sigillum` OpenSSH unlock signature.

---

## 2. Non-Goals & Why Certum Must Be Standalone

| Existing Tool | Single-Owner Scope | Why Formal Verification Does NOT Belong There |
| :--- | :--- | :--- |
| `Probatio` | Mutation testing & fault seeding | Mutates code to grade test suites; does not invoke SMT/BMC solvers or manage function-level contract proof caches. |
| `Chisel` | Test impact, risk tiers, suppression guard | Performs dynamic test selection and static lint gates; does not parse formal solver counterexamples or callee-contract proof keys. |
| `Sigillum` | Stateless file/manifest hashing & signatures | Hashes whole files/text and verifies OpenSSH signatures; does not parse Rust function token trees or callee-contract dependency graphs. |
| `Adsertio` | Read-only claim verdict engine | Never invokes solvers or builds; strictly verifies passive receipts produced by upstream engines. |
| `Limes` | TCB Axiom Ledger & transitive taint graph | Audits trust boundaries (`unsafe`, FFI, `assume`); consumes `assumed` sites flagged by Certum rather than running proofs. |
| `Bilanx` | Differential equivalence & property-fuzz oracle | Compares compiled binaries on randomized/fuzzed inputs; complements Certum when formal annotations are absent. |

**Explicit Non-Goals:**
- Certum does **not** invent a new programming language or formalize an x86-64 CPU ISA.
- Certum does **not** auto-install `kani`, `verus`, `creusot`, or `cbmc`.
- Certum does **not** embed `syn`, `rustc`, or any third-party Rust crate; it remains 100% pure-`std` Rust.
- Certum does **not** mutate tracked repository source files or `.git/index`.

---

## 3. Architectural & Modularity Invariants

- **Language & Toolchain:** Pure-`std` Rust `1.83.0` (`edition = "2021"`), `#![forbid(unsafe_code)]`.
- **Zero External Dependencies:** `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` all empty; `Cargo.lock` contains strictly `1` package (`certum`); enforced by `tests/zero_deps.rs`.
- **Extreme Modularity:** Every `.rs` source file stays strictly `<500` executable LOC (excluding comments/blank lines), defines at most **one primary domain type**, keeps control-flow nesting `<= 50 LOC`, and contains zero unresolved `// TODO` markers.
- **Root Documentation Discipline:** Strictly `README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `LLM_Development.md` at root; all detailed engineering docs live in `wiki-local/` (Markdown only).

---

## 4. The Four Shared Standalone Conventions

Certum conforms strictly to all four IronAdamant standalone binary conventions:

1. **Per-Call `project_root` & `$HOME`/Root Guard (`velum::root`):**
   - Every CLI subcommand (`--project-root <path>`) and MCP tool (`project_root?: string`) resolves the nearest `.git` directory or worktree file from the supplied path or CWD, stripping Windows `\\?\` verbatim prefixes and sanitizing NTFS trailing dots/spaces/ADS.
   - **Hard-refuses `$HOME`** (`USERPROFILE`, `HOME`, `C:\Users\*`, `/Users/*`, `/home/*`) and filesystem roots (`C:\`, `/`) with a structured fail-closed error unless explicit `allow_home_root: true` (`--allow-home-root`) is provided.
2. **Compact-by-Default Outputs (`velum::compact`):**
   - Default CLI `--json` and MCP tool replies are shaped to `<= 2–4 KB` (prioritizing failed/assumed goals, contract-guard violations, and cache stats) with explicit `truncated_count` and `verbose_hint` fields.
   - Pass `--verbose` / `verbose: true` to inspect full goal lists, full `tool_ledger` details, and full key-component tables.
3. **Unambiguous 5-State `HealthState` Distinct from `ToolLedgerState` (`velum::health` + `velum::os_tools`):**
   - `certum ready --json` and `certum_ready` emit `health` as one of `UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR` for the contract index & proof cache.
   - Installed formal verification solvers are reported separately in `tool_ledger[]` using the 5-state `ToolLedgerState`: `PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`.
   - Never emits false-green `PASS` for an empty cache or uninstalled solver.
4. **Async `--warm` & Bounded Synchronous `wait_ms`:**
   - `certum warm [--project-root <path>]` refreshes the contract/function token index incrementally (`mtime` + Law G4 file union) without running solvers.
   - Read/verify calls accept `wait_ms` (default `5000 ms`) for initial cold contract-index preparation; if a cold parse of a huge workspace exceeds `wait_ms`, Certum returns a structured **non-error** envelope `{"status": "indexing", "health": "INDEXING", "job_id": "...", "progress": "..."}` rather than an MCP error.

---

## 5. Exact CLI Contract (`certum`)

| Subcommand | Key Flags | Writes Disk? | Exit Codes |
| :--- | :--- | :---: | :--- |
| `certum ready --json` | `--project-root`, `--allow-home-root`, `--verbose` | No | `0` ok, `1` fatal/refused, `2` usage/IO |
| `certum warm --json` | `--project-root`, `--allow-home-root`, `--cache-dir` | External cache only | `0` warmed/indexing, `1` refused, `2` usage/IO |
| `certum verify-function --function <path>` | `--backend kani\|verus\|creusot\|cbmc\|auto`, `--project-root`, `--cache-dir`, `--wait-ms`, `--timeout-secs`, `--verbose`, `--json` | External cache + receipt | `0` proved/cached, `1` failed/timeout/refused, `2` usage/IO |
| `certum verify-diff` | `--base <rev>` (default `HEAD`), `--backend <name\|auto>`, `--jobs <n>`, `--project-root`, `--cache-dir`, `--unlock-payload <path>`, `--unlock-sig <path>`, `--wait-ms`, `--timeout-secs`, `--verbose`, `--json` | External cache + receipt | `0` clean & proved, `1` weakening blocked / proof failed / refused, `2` usage/IO |
| `certum check-contracts` | `--base <rev>` (default `HEAD`), `--project-root`, `--unlock-payload <path>`, `--unlock-sig <path>`, `--verbose`, `--json` | No | `0` clean, `1` weakening blocked / sig invalid / refused, `2` usage/IO |
| `certum cache-inspect --function <path>` | `--backend <name\|auto>`, `--project-root`, `--cache-dir`, `--verbose`, `--json` | No | `0` ok, `1` function not found / refused, `2` usage/IO |

**Externalized Cache Resolution:**
1. Explicit `--cache-dir <dir>` flag.
2. `CERTUM_CACHE_DIR` environment variable (set by `Mem-Harness` to `~/.mem-harness/projects/<repo>-<hash>/proof-cache/`).
3. Standalone fallback: `<repo_root>/.certum/cache/`.

---

## 6. Exact MCP Contract (`certum-mcp`)

Transport: newline-delimited JSON-RPC 2.0 over stdio via `velum::mcp` (protocol versions `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`, `MAX_LINE_BYTES = 4 MiB`, automatic `<stored-data>` fencing on repository content, `catch_unwind` panic isolation).

| MCP Tool | Annotations | Input Parameters | Behavior |
| :--- | :--- | :--- | :--- |
| `certum_ready` | `readOnlyHint: true` | `project_root?`, `allow_home_root?`, `verbose?` | Probes `kani`, `verus`, `creusot`, `cbmc` + cache health; returns 5-state `HealthState` and `tool_ledger`. |
| `certum_verify_function` | `readOnlyHint: true`* | `function` (req), `backend?`, `project_root?`, `allow_home_root?`, `wait_ms?`, `timeout_secs?`, `verbose?` | Runs auto-tactics first for one function/harness using opaque `ProofKey(F)` cache; returns structured goals & counterexamples. |
| `certum_verify_diff` | `readOnlyHint: true`* | `base?`, `backend?`, `jobs?`, `project_root?`, `allow_home_root?`, `unlock_payload?`, `unlock_sig?`, `wait_ms?`, `timeout_secs?`, `verbose?` | Computes minimal functions whose `ProofKey(F)` changed since `base`, checks contract anti-weakening, executes cache-missed goals in parallel, writes proof receipt. |
| `certum_check_contracts` | `readOnlyHint: true` | `base?`, `project_root?`, `allow_home_root?`, `unlock_payload?`, `unlock_sig?`, `verbose?` | Diffs `requires`/`ensures`/`invariant` clauses between `base` and working tree without invoking solvers. |
| `certum_cache_inspect` | `readOnlyHint: true` | `function` (req), `backend?`, `project_root?`, `allow_home_root?`, `verbose?` | Reports cache hit/miss and pinpoints which `ProofKey(F)` hash component changed. |

*\*Writes strictly to the externalized proof-cache / receipt directory; NEVER mutates the target repository working tree or `.git/index`.*

---

## 7. Exact JSON Schemas

### 7.1 Readiness Envelope (`certum ready --json` / `certum_ready`)
```json
{
  "schema_version": 1,
  "tool": "certum",
  "version": "0.1.0",
  "project_root": "/abs/path/to/repo",
  "ready": true,
  "health": "READY_EMPTY",
  "state": "ready_empty",
  "summary": "Cache initialized (0 entries); 1 of 4 formal backends installed (kani 0.59.0).",
  "fix": null,
  "cache_entries": 0,
  "tool_ledger": [
    { "tool": "kani", "status": "PASS", "evidence": "kani 0.59.0" },
    { "tool": "verus", "status": "NOT_INSTALLED", "evidence": "binary not found in PATH" },
    { "tool": "creusot", "status": "NOT_INSTALLED", "evidence": "cargo creusot not found" },
    { "tool": "cbmc", "status": "NOT_INSTALLED", "evidence": "binary not found in PATH" }
  ]
}
```

### 7.2 Verification & Proof Receipt Schema (`certum verify-diff --json` / `certum_verify_diff`)
```json
{
  "schema_version": 1,
  "tool": "certum",
  "backend": "kani 0.59.0",
  "git_commit": "<40-hex-head-sha>",
  "git_tree": "<40-hex-working-tree-sha>",
  "dirty": true,
  "contract_guard": "clean",
  "cache_stats": { "hits": 14, "misses": 2, "wall_ms": 840 },
  "goals": [
    {
      "goal_id": "wire::decode_header::check_overflow_1",
      "function": "wire::decode_header",
      "file": "src/wire/header.rs",
      "line": 73,
      "column": 18,
      "property": "arithmetic_overflow",
      "status": "failed",
      "counterexample_inputs": { "offset": 4096, "len": 18446744073709551615 },
      "proof_key": "sha256:<64-hex>"
    }
  ],
  "assumed_sites": [
    {
      "function": "wire::decode_header",
      "kind": "kani_assume",
      "file": "src/wire/header.rs",
      "line": 51,
      "line_sha256": "sha256-c1:<64-hex>"
    }
  ],
  "tool_ledger": [
    { "tool": "kani", "status": "PASS", "evidence": "v0.59.0" }
  ],
  "truncated_count": 0,
  "verbose_hint": null
}
```
Allowed `contract_guard` values: `"clean" | "weakening_blocked" | "unlocked_by_sigillum"`.  
Allowed `goals[].status` values: `"proved" | "cached" | "failed" | "timeout" | "assumed" | "error"`.

### 7.3 Contract Anti-Weakening Diff Schema (`certum check-contracts --json`)
```json
{
  "schema_version": 1,
  "base": "HEAD",
  "git_tree": "<40-hex-tree-sha>",
  "status": "contract_weakening_blocked",
  "sigillum_unlock_verified": false,
  "violations": [
    {
      "function": "wire::decode_header",
      "file": "src/wire/header.rs",
      "line": 42,
      "kind": "deleted_clause",
      "clause_type": "ensures",
      "before": "#[ensures(result.is_ok() ==> len <= MAX_FRAME)]",
      "after": null
    }
  ]
}
```

### 7.4 Cache Inspection Schema (`certum cache-inspect --json`)
```json
{
  "schema_version": 1,
  "function": "wire::decode_header",
  "backend": "kani 0.59.0",
  "cache_hit": false,
  "proof_key": "sha256:<64-hex>",
  "previous_proof_key": "sha256:<64-hex>",
  "invalidation_reasons": [
    "callee_contract_changed: wire::checked_add",
    "referenced_def_changed: const MAX_FRAME"
  ],
  "fail_closed_macro_or_wildcard": false
}
```

---

## 8. Core Domain Algorithms

### 8.1 Opaque-by-Default `ProofKey(F)` Formula
For every target function `F` and solver configuration:
```text
ProofKey(F) = SHA256(
    "certum-proof-key-v1\0"
  || backend_name + "\0" + backend_version + "\0" + canonical_solver_flags + "\0"
  || normalized_tokens(F.body)
  || normalized_tokens(F.contract)
  || sorted( [ (callee_id, normalized_tokens(callee.contract)) for callee in direct_callees(F) ] )
  || sorted( [ (item_id, normalized_tokens(item_def)) for item in referenced_types_consts_traits_macros(F) ] )
)
```
- **Token Normalization:** `RustLexer` strips all `//` line comments, nested `/* ... */` block comments, and insignificant whitespace, canonicalizing token streams into length-prefixed frames so token boundaries can never collide.
- **Opaque Callee Rule:** Only `callee.contract` enters `ProofKey(F)` — **NEVER `callee.body`**. Refactoring a callee's implementation while leaving its proved contract intact produces an exact cache hit (`hits: 1, misses: 0`) for callers.
- **Zero Stale Proofs (Fail-Closed on Types, Consts, Traits, Macros, Wildcards):**
  - Every referenced `struct`, `enum`, `const`, `static`, `type`, `trait`, and local `macro_rules!` definition enters `referenced_types_consts_traits_macros(F)`.
  - Because Certum is pure-`std` Rust (token-tree parser without `rustc` macro expansion), **any edit touching an unresolvable macro invocation, `include!`, or wildcard import (`use module::*;`) MUST fail closed to a cache miss** (injecting a non-cacheable invalidation nonce or module-wide tree hash so stale cache hits are impossible).

### 8.2 Semantic Contract-Weakening Guard
1. Extract normalized contract clauses for every function in `base` (`git show <base>:<path>` read-only) and working tree (`velum::git_union` Law G4 denominator):
   - Attribute forms: `#[requires(...)]`, `#[ensures(...)]`, `#[invariant(...)]`, `#[kani::requires(...)]`, `#[kani::ensures(...)]`, `#[creusot_contracts::requires(...)]`, `#[creusot_contracts::ensures(...)]`.
   - Call/macro forms: `kani::requires(...)`, `kani::ensures(...)`, `verus! { ... requires ... ensures ... invariant ... }`.
2. Diff `base` vs `head` per function:
   - Unchanged contract clauses with edits only in implementation bodies (`src/`) or additive proof lemmas (`proofs/`) -> **`clean`**.
   - Any deleted or modified contract clause -> **fail closed** (`status: "contract_weakening_blocked"`) unless the caller provides a valid out-of-band `Sigillum` `spec-unlock-v1` payload + detached `.sig` verified under namespace `-n sigillum-spec-lock` against `<os-home>/.config/sigillum/allowed_signers` matching `(action, path, before, after)`.
   - Never weakens silently; never allows agent-authored self-approval fields.

### 8.3 Working-Tree Provenance Without Mutating `.git/index`
To stamp `git_tree` accurately for dirty working trees (including untracked files from `velum::git_union`):
1. Copy `.git/index` (preserving stat cache) into an ephemeral OS temp file (`GIT_INDEX_FILE=<temp>`).
2. Run `git --no-optional-locks add -A -- :/ :(exclude).certum` against the private temp index (with `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, `Stdio::null()`).
3. Run `git --no-optional-locks write-tree` against the private temp index.
4. Remove the temp index unconditionally in a `Drop` guard. The repository's real `.git/index` is never touched.

---

## 9. Fail-Closed Invariants & Honest Threat Model

1. **Auto-Tactics First:** Always execute bounded/SMT auto-tactics first before reporting manual obligations.
2. **Zero Silent `assume` Smuggling:** Every `kani::assume`, `verus::assume`, `#[verifier::external_body]`, and `#[verifier::admit]` is recorded in `assumed_sites[]` and marked `status: "assumed"` on affected goals, never silently rolled into `"proved"`.
3. **Fail-Closed Solver Exit Handling:** Any non-zero solver exit without a valid parsed proof result — including empty stdout or crash — emits `status: "error"` / `FAIL`, never `proved`.
4. **Fail-Closed Cache Poisoning Defense:** Cache files are checksummed with `velum::crypto::sha256`; truncated, corrupted, or schema-mismatched cache entries are discarded and treated as cache misses, never panicking or trusting stale proofs.
5. **No MCP Unlock Mutation:** `certum-mcp` NEVER creates or signs `Sigillum` unlock tokens and NEVER mutates repository source files.
6. **Honest Threat Model:**
   - **Stops:** Agent contract weakening in diffs, stale proof-cache hits after type/const/callee-contract/macro edits, disguised `assume` smuggling, `.git/index` corruption, and `$HOME` mis-rooting.
   - **Does NOT stop:** Soundness bugs inside upstream external solvers (`kani`/`verus`/`creusot`/`cbmc`) or unverified `unsafe` blocks outside formal harnesses (addressed orthogonally by `Limes` and `Bilanx`).

---

## 10. Embedded `Velum v0.3.0` Core Subset (`src/velum/`)

Verbatim copy of **16 files** (15 modules + subset `mod.rs`), closed under `super::*` dependencies and verified via `velum embed-check src/velum` + `tests/velum_copy.rs`:
- `crypto.rs`, `stamp.rs` — SHA-256 `ProofKey(F)` and canonical `sha256-c1` stamps.
- `json.rs`, `json_parse.rs` — Strict RFC 8259 JSON parsing/serialization for receipts, cache entries, and solver output.
- `unicode.rs`, `unicode_nfkc.rs`, `unicode_tables.rs`, `fence.rs` — Required by `mcp_dispatch.rs` for `<stored-data>` fencing.
- `mcp.rs`, `mcp_dispatch.rs` — Stdio JSON-RPC 2.0 MCP server engine.
- `os_tools.rs` — 5-state `ToolLedgerState`, `probe_binary`, bounded-deadline `run_with_deadline`.
- `root.rs` (`v0.3.0`) — Dynamic `.git` root discovery, Windows NTFS/verbatim sanitization, `$HOME`/root refusal.
- `git_union.rs` (`v0.3.0`) — Law G4 complete tracked+untracked file denominator minus deleted.
- `health.rs` (`v0.3.0`) — 5-state `HealthState` + `ReadyEnvelope`.
- `compact.rs` (`v0.3.0`) — Compact `<= 2–4 KB` output shaper with `truncated_count` & `verbose_hint`.

---

## 11. Suite Integration Matrix

| Integration Seam | Direction | Contract |
| :--- | :--- | :--- |
| `Mem-Harness` (Backend `#15`) | Host -> Certum | Lazy discovery via `certum ready --json`, externalized `CERTUM_CACHE_DIR`, wired into `harness_verify_diff`. |
| `Adsertio` | Certum -> Adsertio | Passive read-only `certum:` evidence pointer verifying `git_tree`, `status == "proved"`, `contract_guard == "clean"`. |
| `Sigillum` | Sigillum -> Certum | Detached OpenSSH `spec-unlock-v1` signature verification (`-n sigillum-spec-lock`) for authorized contract edits. |
| `Limes` (Backend `#16`) | Certum -> Limes | `assumed_sites[]` (`kani::assume`, `verus::assume`, `external_body`, `admit`) cross-linked into TCB Axiom Ledger. |
| `Bilanx` (Backend `#17`) | Peer | Provides fast differential/property-fuzz fallback for code without formal contracts. |

---

## 12. Planned Module Breakdown (`<500` Executable LOC Per File)

| File | Primary Type | LOC Ceiling | Responsibility |
| :--- | :--- | :---: | :--- |
| `src/rust_lexer.rs` | `RustLexer` | `<400` | Pure-`std` Rust tokenizer & token-tree splitter (comments, raw strings, lifetimes, nested `/* */`). |
| `src/contract_ast.rs` | `ModuleContractIndex` | `<450` | Extracts functions, direct callees, contracts, referenced types/consts/traits, macros, wildcards. |
| `src/proof_cache.rs` | `ProofCache` | `<400` | Opaque `ProofKey(F)` hashing, fail-closed invalidation, atomic external cache I/O, inspector. |
| `src/contract_guard.rs` | `ContractGuard` | `<350` | Base-vs-head contract diff & `Sigillum` `spec-unlock-v1` signature verification. |
| `src/backends/mod.rs` | `VerificationOrchestrator` | `<350` | Parallel worker pool on misses, auto-tactics first, backend selection & probing. |
| `src/backends/kani.rs` | `KaniAdapter` | `<350` | Out-of-process `kani` runner + line-exact counterexample parser. |
| `src/backends/verus.rs` | `VerusAdapter` | `<350` | Out-of-process `verus` runner + obligation/`assume` parser. |
| `src/backends/creusot.rs` | `CreusotAdapter` | `<300` | Out-of-process `cargo creusot` runner + obligation parser. |
| `src/backends/cbmc.rs` | `CbmcAdapter` | `<300` | Out-of-process `cbmc` runner + JSON trace parser. |
| `src/receipt.rs` | `ProofReceipt` | `<350` | Private temp-index `git_tree` stamper & Schema v1 receipt writer. |
| `src/ready.rs` | `ReadyProbe` | `<250` | 5-state `HealthState` + 5-state `ToolLedgerState` readiness builder. |
| `src/cli.rs` | `CliRunner` | `<350` | CLI flags, subcommand dispatch, compact/verbose output, exit codes. |
| `src/mcp.rs` | `CertumMcpHandler` | `<350` | `certum-mcp` tool schemas & stdio handler. |

---

## 13. Verification & Acceptance Criteria

- [ ] Pure `std`-only Rust (`Cargo.lock` has 1 package, 0 external crates; `tests/zero_deps.rs` passes; `#![forbid(unsafe_code)]`).
- [ ] `velum embed-check src/velum` and `tests/velum_copy.rs` pass against `Velum v0.3.0`.
- [ ] Every `.rs` source file stays `<500` executable LOC with 1 primary domain type and zero unresolved TODOs.
- [ ] Changing a callee's body without changing its `#[ensures]` contract produces a cache hit (`hits: 1, misses: 0`) for the caller.
- [ ] Changing a callee's `#[ensures]` contract invalidates the caller's `ProofKey(F)` and triggers re-verification.
- [ ] Changing a referenced `const`, `struct` field, macro, or wildcard import fails closed to a cache miss (zero stale hits).
- [ ] Weakening or deleting a `#[ensures]` clause in a diff without a `Sigillum` unlock sig fails closed (`contract_weakening_blocked`, exit `1`).
- [ ] Replaying an old `spec-unlock-v1` token fails closed (`before` mismatch).
- [ ] Deliberate overflow in a test harness (live or deterministic mock CLI) returns exact `file`, `line`, `property: "arithmetic_overflow"`, and concrete `counterexample_inputs`.
- [ ] Newly inserted `kani::assume` / `verus::assume` / `#[verifier::external_body]` is flagged as `status: "assumed"` and emitted in `assumed_sites[]`.
- [ ] Working-tree provenance stamping never mutates `.git/index`.
- [ ] All 4 Shared Standalone Conventions pass (`$HOME`/root refusal, compact `<= 2–4 KB` default vs `verbose: true`, honest 5-state `HealthState` + `NOT_INSTALLED` `tool_ledger`, `--warm` + `wait_ms` non-error `"indexing"` envelope).
- [ ] Pathological Rust syntax (nested `/* /* */ */`, `r###"..."###`, malformed macro tokens) never panics or hangs `rust_lexer` / `contract_ast`.
- [ ] `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked` pass cleanly on Windows and POSIX.
