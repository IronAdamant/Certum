# Certum

**Prove Rust functions mathematically, cache proofs so refactors stay fast, and block silent weakening of your contracts.**

> **Status (`v0.1.0`):** Complete, pure-`std` Rust (`certum` CLI + `certum-mcp` stdio server), zero external crates, verified against `Velum v0.3.6`. See [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) and [wiki-local/spec-project.md](wiki-local/spec-project.md).

---

## What It Does (Plain English)

Think of **Certum** (*Latin: "certain / proved"*) as an **automated proof inspector with a tamper-evident stamp book** sitting beside your Rust compiler:

- **Runs formal proofs, not just unit tests:** Connects to whichever Rust formal verifiers you already have installed (`kani`, `verus`, `cargo creusot`, `cbmc`) and reports exact `file:line:column` failures and concrete counterexample inputs instead of walls of raw solver output.
- **Fast incremental proof cache:** Each function's cache key hashes only the *contracts* of the functions it calls—not their internal code. Refactoring a helper without changing its contract keeps a **100% cache hit** for callers, while changing a referenced constant, struct, trait, or macro safely forces a re-check.
- **Blocks silent contract weakening:** Before verifying a diff, Certum checks whether `#[requires]`, `#[ensures]`, `#[invariant]`, `kani::requires`/`ensures`, or `verus!` clauses were deleted or loosened compared to the base commit. Any weakening without an out-of-band human `Sigillum` signature is blocked immediately.
- **Calls out unproved assumptions:** Any `kani::assume`, `verus::assume`, `#[verifier::external_body]`, or `#[verifier::admit]` is labeled explicitly as `"assumed"` so shortcuts never masquerade as full proofs.

### Common Workflows

- **See which solvers are installed:** `certum ready --json` reports tool availability honestly (`PASS`, `FAIL`, `NOT_INSTALLED`, `UNSUPPORTED_ENV`, `NOT_RUN`) with zero hidden installs.
- **Verify only what changed in your branch:** `certum verify-diff --base HEAD --json` guards against weakened contracts, reuses cached proofs, runs only affected checks in parallel, and writes a stamped receipt without touching `.git/index`.
- **Find out why a proof re-ran:** `certum cache-inspect --function wire::decode_header --json` names the exact input (`body`, `contract`, `callee_contract`, `referenced_def`, or `macro_or_wildcard_invalidation`) that changed the cache key.

### Install from Source

Requires Rust `1.83+` (zero external dependencies):

```sh
git clone https://github.com/IronAdamant/Certum && cd Certum
cargo install --path . --locked   # installs `certum` and `certum-mcp`
certum ready --json
```

> Everything below this line is the **Technical Reference**.

---

## Technical Quickstart

### CLI Commands

```sh
# Readiness & solver probe (5-state HealthState + 5-state ToolLedgerState)
certum ready --json

# Pre-warm contract/item token index without blocking long cold scans
certum warm --project-root /path/to/repo --json

# Verify one function or harness (auto-tactics first, content-addressed cache)
certum verify-function --function wire::decode_header --backend kani --json

# Verify minimal changed proof goals across a working-tree diff
certum verify-diff --base HEAD --json

# Audit contract anti-weakening against base revision (optional Sigillum unlock check)
certum check-contracts --base HEAD --json

# Inspect ProofKey(F) components and cache hit/miss causes
certum cache-inspect --function wire::decode_header --json
```

### MCP Server (`certum-mcp`)

`certum-mcp` speaks newline-delimited JSON-RPC 2.0 over stdio (`velum::mcp`) and exposes 5 read-only / external-cache-only tools (never mutating the target repository working tree):

| MCP Tool | Working Tree Mutation | Purpose |
| :--- | :---: | :--- |
| `certum_ready` | None | Probes installed formal backends (`kani`, `verus`, `creusot`, `cbmc`) and cache/index health. |
| `certum_verify_function` | Cache only | Verifies one function/harness using opaque `ProofKey(F)` caching; returns line-exact goals & counterexamples. |
| `certum_verify_diff` | Cache only | Runs contract anti-weakening guard + parallel cache-missed diff proofs + working-tree-stamped receipt. |
| `certum_check_contracts` | None | Diffs contract clauses (`requires`/`ensures`/`invariant`) between `base` and `head`. |
| `certum_cache_inspect` | None | Explains exact AST/contract/callee/type/macro hash changes behind a cache hit or miss. |

### Exit Codes

- `0` — Proved / clean / ready / cache inspected / help displayed.
- `1` — Proof failure, timeout, `contract_weakening_blocked`, or fail-closed refusal (`$HOME` root, missing/invalid Sigillum unlock, invalid cache state).
- `2` — CLI usage error, invalid UTF-8/JSON, or I/O error.

---

## Zero-Dependency Guarantee

Certum is a strictly **pure-`std` Rust** binary (`rust-toolchain.toml` pinned to `1.83.0`, `edition = "2021"`):

- `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all **empty**.
- `Cargo.lock` contains strictly **`1` package** (`certum`), enforced mechanically by `tests/zero_deps.rs`.
- `#![forbid(unsafe_code)]` at crate root.
- Shared primitives (`crypto`, `stamp`, `json`, `unicode`, `fence`, `mcp`, `os_tools`, `root`, `git_union`, `health`, `compact`) are embedded verbatim from **Velum v0.3.6** into `src/velum/` and cryptographically verified via `velum embed-check src/velum` and `tests/velum_copy.rs`.
- External formal solvers (`kani`, `verus`, `cargo creusot`, `cbmc`) are invoked strictly as **out-of-process CLIs** when already installed on the host. Certum **never** auto-installs toolchains.

---

## Four Shared Standalone Conventions

1. **Per-call `project_root` & `$HOME` Guard:** Every CLI subcommand and MCP tool accepts an optional `project_root`, resolves the nearest `.git` root via `velum::root` (handling linked worktrees and Windows `\\?\`/NTFS paths), and hard-refuses `$HOME` and filesystem roots unless `allow_home_root: true` is explicitly passed.
2. **Compact-by-Default Outputs:** Responses target `<= 2–4 KB` by default via `velum::compact` with explicit `truncated_count` and `verbose_hint`; pass `verbose: true` (or `--verbose`) for full diagnostics.
3. **Honest 5-State Health vs. Verification Ledger:** `certum ready --json` reports `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`) strictly separated from `ToolLedgerState` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`) — never false-green `PASS` on empty caches or missing solvers.
4. **Warming & Bounded `wait_ms`:** Supports non-blocking `certum warm` plus bounded synchronous `wait_ms` (default `5000 ms`) on cold contract-graph indexing, returning a structured non-error `{"status": "indexing", "health": "INDEXING", ...}` envelope rather than an MCP error when an initial full workspace parse exceeds `wait_ms`.

---

## Standalone Usage vs. Mem-Harness Integration

- **100% Standalone:** Run `certum` directly from any shell or CI pipeline, or wire `certum-mcp` into any MCP-compatible editor/agent with zero dependency on `Mem-Harness` or other IronAdamant binaries. Standalone cache files default to `<repo>/.certum/cache/` (or `CERTUM_CACHE_DIR`).
- **Optional Mem-Harness Suite Integration (Backend `#15`):**
  - **Mem-Harness:** Discovers `certum` / `certum-mcp` lazily under capability `formal-verification`, routes `CERTUM_CACHE_DIR` to `<cache>/<repo>-<hash>/proof-cache/` to keep git checkouts clean, and surfaces diff verification inside the `harness_verify_diff` composite facade.
  - **Sigillum:** Supplies detached OpenSSH `spec-unlock-v1` signatures (`-n sigillum-spec-lock`) when a human operator legitimately revises a locked contract.
  - **Adsertio:** Consumes passive read-only `certum:` receipt pointers verifying `git_tree`, `status == "proved"`, and `contract_guard == "clean"`.
  - **Limes (Backend `#16`):** Consumes `assumed` / `external_body` findings surfaced by Certum into the TCB Axiom Ledger.
  - **Bilanx (Backend `#17`):** Complements formal verification with fast differential/property-fuzz checks on unannotated code.

---

## Documentation Map

- [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) — Full file and module inventory (`<500` LOC per code file, 1 primary type per file).
- [LLM_Development.md](LLM_Development.md) — Chronological development log and phase tracker.
- [wiki-local/index.md](wiki-local/index.md) — Architecture diagram and complete wiki navigation.
- [wiki-local/spec-project.md](wiki-local/spec-project.md) — Full Phase 0.0 engineering specification.

---

## Licence

MIT.
