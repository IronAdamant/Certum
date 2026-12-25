# Certum — External Dependencies & Out-of-Process Adapters

---

## 1. Zero External Rust Crate Dependencies (Hard Invariant)

Certum compiles strictly against the Rust standard library (`std`, `core`, `alloc`) on Rust `1.83.0` (`edition = "2021"`):

- `[dependencies]` — **EMPTY**
- `[dev-dependencies]` — **EMPTY**
- `[build-dependencies]` — **EMPTY**
- `Cargo.lock` — strictly **`1` package** (`certum`)
- `#![forbid(unsafe_code)]` enforced at crate root

**Mechanical Enforcement:** `tests/zero_deps.rs` parses `Cargo.toml` and `Cargo.lock` during every `cargo test --locked` run and fails immediately if any external crate is introduced.

---

## 2. Out-of-Process CLI Adapters (Presence-Gated, Zero Auto-Install)

Certum never links solver libraries in-process and **never silently installs external toolchains**. Every external binary is probed read-only via `velum::os_tools::probe_binary`, reported honestly in `tool_ledger[]` using the 5-state `ToolLedgerState` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`), and executed strictly out-of-process via `velum::os_tools::run_with_deadline` (with `Stdio::null()`, bounded timeouts, and tree-kill cleanup).

| Binary / CLI | Role | Detection Probe | Offline / Safety Posture | Missing-Binary Behavior |
| :--- | :--- | :--- | :--- | :--- |
| `git` | Working-tree file union (`velum::git_union`), `base` file reads (`git show`), private temp-index `write-tree`. | `git --version` | Always passes `--no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, `Stdio::null()`. | Fails closed with clear error on git-dependent subcommands (`verify-diff`, `check-contracts`). |
| `kani` (`cargo-kani`) | Bounded model checking for Rust (`#[kani::proof]`, `kani::requires`/`ensures`/`assume`). Primary target backend. | `kani --version` | Local offline CBMC/SMT execution; auto-tactics first; bounded timeout. | Emits `{"tool": "kani", "status": "NOT_INSTALLED"}`; never false-green `PASS`. |
| `verus` | Deductive SMT verification for Rust `verus!` specs & proofs. | `verus --version` | Local offline Z3 SMT execution; flags `verus::assume` and `#[verifier::external_body]` as `assumed`. | Emits `{"tool": "verus", "status": "NOT_INSTALLED"}`. |
| `cargo` + `creusot` (`cargo creusot`) | Deductive verification via Why3 (`#[requires]`/`#[ensures]`). | `cargo creusot --version` | Local offline Why3 execution; `--offline` cargo flags when available. | Emits `{"tool": "creusot", "status": "NOT_INSTALLED"}`. |
| `cbmc` | Bounded model checker for C/C++/Rust MIR harnesses (`--json-ui`). | `cbmc --version` | Local offline bounded check; structured JSON trace parsing. | Emits `{"tool": "cbmc", "status": "NOT_INSTALLED"}`. |
| `ssh-keygen` (OS absolute path) | Verifies detached out-of-band OpenSSH `spec-unlock-v1` signatures (`-Y verify -n sigillum-spec-lock`) against `<os-home>/.config/sigillum/allowed_signers`. | OS-standard path probe | Read-only verification only; never touches private keys; refuses per-project `allowed_signers` overrides. | If unlock signature is requested and `ssh-keygen` is unavailable, fails closed (`contract_weakening_blocked`). |

---

## 3. Deterministic Mock-CLI Testing Contract

Because optional formal solvers (`kani`, `verus`, `creusot`, `cbmc`) may not be installed on every developer or CI host:
- Integration tests run live against whichever solvers are already present on the workstation.
- Absent solvers are verified via **deterministic mock CLI harnesses** (ephemeral OS-temp scripts/binaries injected strictly in tests) validating:
  - Line-exact `arithmetic_overflow` counterexample parsing (`file`, `line`, `column`, `property`, `counterexample_inputs`).
  - `assumed` / `external_body` detection.
  - Non-zero exit with empty stdout -> fail-closed `FAIL` / `error`.
  - Timeout watchdog termination and tree-kill cleanup.
  - Honest `NOT_INSTALLED` / `UNSUPPORTED_ENV` `tool_ledger` reporting when absent.
