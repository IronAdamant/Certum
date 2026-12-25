# Certum — Glossary

First-principles definitions for **Certum** (Idea 2.1, Backend `#15`).

---

- **Assumed Site (`assumed_sites`):** Any unproved mathematical shortcut inserted into verified code — such as `kani::assume`, `verus::assume`, `#[verifier::external_body]`, or `#[verifier::admit]`. Certum never folds assumed obligations into `"proved"` and routes them to `Limes` (Backend `#16`) for explicit TCB accounting.
- **Auto-Tactics First:** Execution policy in which Certum always invokes automated bounded model checking or SMT tactics before surfacing manual proof obligations to the user or agent.
- **Contract Clause:** Machine-parseable precondition (`requires`), postcondition (`ensures`), or loop/type `invariant` declared via attributes (`#[requires]`, `#[ensures]`, `#[invariant]`), `kani::requires`/`ensures`, or `verus!` blocks.
- **Contract-Weakening Guard (`ContractGuard`):** Fail-closed pre-verification diff pass comparing `base` vs. `head` contract clauses. Any deleted or modified contract without a verified out-of-band `Sigillum` `spec-unlock-v1` OpenSSH signature produces `contract_weakening_blocked`.
- **Counterexample Inputs (`counterexample_inputs`):** Concrete variable assignments extracted from a failing solver trace (e.g., `{"offset": 4096, "len": 18446744073709551615}`) demonstrating an exact property violation at `file:line:column`.
- **Fail-Closed Cache Miss:** Invariant requiring Certum to invalidate affected proof cache keys whenever pure-`std` token parsing encounters an unresolvable macro invocation, `include!`, or wildcard import (`use foo::*`) edit, guaranteeing zero stale proof hits.
- **`HealthState` (5-State):** Store/index readiness enum from `Velum v0.3.0` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`). Strictly distinct from verification `ToolLedgerState` so empty caches never emit false-green `PASS`.
- **Law G4 File-Union Denominator (`velum::git_union`):** Exact set of working-tree files computed as `git ls-files --cached --others --exclude-standard -z` minus `--deleted -z`, normalized to `/`, preserving C/C++ headers and never exempting `tests/**` or `gates/**`.
- **Opaque-by-Default Proof Cache (`ProofKey(F)`):** Content-addressed SHA-256 key for function `F` that hashes `F`'s body, `F`'s contract, its direct callees' **contracts only** (never callee bodies), and all referenced `struct`/`enum`/`const`/`static`/`trait`/macro definitions.
- **Private Temp-Index Provenance:** Technique for computing `git_tree` on dirty working trees by copying `.git/index` to a temporary `GIT_INDEX_FILE`, staging working-tree files in that private copy, running `git write-tree`, and deleting the temp index in `Drop` — never mutating the repository's `.git/index`.
- **`spec-unlock-v1`:** Replay-proof human unlock payload bound to `(action, path, before, after, reason)` and signed via OpenSSH under dedicated namespace `-n sigillum-spec-lock` against `<os-home>/.config/sigillum/allowed_signers`.
- **`ToolLedgerState` (5-State):** Executed tool/probe status enum from `Velum` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`), used for reporting formal verification solver availability honestly.
- **Tri-Partite Separation:** Architectural split (inspired by Anthropic's Rattle) isolating human-audited specifications (`specs/` + inline contracts), executable implementation (`src/`), and proof artifacts (`proofs/`).
- **`Velum v0.3.1` Embedded Core:** Verbatim pure-`std`, `#![forbid(unsafe_code)]` subset copied into `src/velum/` and cryptographically audited via `velum embed-check`.
