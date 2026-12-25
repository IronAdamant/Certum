# Certum — LLM Development Log

Chronological, append-only engineering record for **Certum** (Idea 2.1, Backend `#15`).

---

## Phase Table

| Phase | Status | Scope | Verification Gate |
| :--- | :---: | :--- | :--- |
| **Phase 0.0** | **Complete** | Lock project name (`Certum`), root docs (3 files), and `wiki-local/` specification & scaffolding. | Root-only 3 docs, valid Mermaid, 100% Idea 2.1 + 4 Shared Conventions parity audited by `@verifier`. |
| **Phase 1** | **Complete** | Scaffold pure-`std` Cargo crate, embed `Velum v0.3.0` subset, build `rust_lexer`, `contract_ast`/`parse`/`body`, and opaque `proof_key`/`proof_cache`. | `zero_deps`, `velum embed-check`, callee-body hit vs. contract/const/struct/macro/wildcard miss tests green. |
| **Phase 2** | **Complete** | Implement `backends/kani.rs` + `backends/process.rs` + parallel `VerificationOrchestrator` + private temp-index `receipt.rs`. | Mock `kani` overflow counterexample, `assumed_sites` downgrade, zero `.git/index` mutation, `NOT_INSTALLED` ledger honesty green. |
| **Phase 3** | **Complete** | Implement `contract_guard.rs` + `sigillum_unlock.rs` (base-vs-head contract diff + out-of-band OpenSSH `Sigillum` `spec-unlock-v1` verification). | Deletion/weakening/added-precondition blocked; real Ed25519 unlock accepted; replay & wrong-namespace rejected. |
| **Phase 4** | **Complete** | Add `verus`, `creusot`, `cbmc` adapters, `ready.rs`, `verify_service.rs`, `cli.rs`, `mcp.rs` (`certum-mcp`), `funcs-*.md` wiki pages, release build & local install. | `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2`, `velum embed-check src/velum`, `cargo build --release`, `cargo install`. |
| **Pass #1 QA** | **Complete** | Close all 8 Pass #1 Adversarial QA defects (4 P0, 3 P1, 1 P2), add `src/contract_resolve.rs` + targeted regression suites, rebuild & reinstall release binaries. | All 8 defect regressions, `<500` code LOC across all files, `velum embed-check`, `fmt`, `clippy -D warnings`, `test`, release parity. |
| **Velum 0.3.1 Sync** | **Complete** | Sync 16-file embedded `src/velum/` subset verbatim from `Velum v0.3.1` (`os_tools.rs`, `root.rs`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.1`), `fmt`, `clippy -D warnings`, `cargo test --locked`, release SHA-256 parity. |
| **MR1 Hardening** | **Complete** | Close Meta-Adversarial Review #1 defects (`MR1-4`, `MR1-6`, `MR1-8`, `MR1-10`, `MR1-11`) + Windows `CREATE_NO_WINDOW` audit; extract `src/contract_attr.rs` & `src/sigillum_trust.rs`; add `tests/mr1_regressions.rs`; rebuild & reinstall release binaries. | All MR1 regressions, `<500` exec LOC, 0 TODOs, `velum embed-check`, `fmt`, `clippy -D warnings`, `cargo test --locked`, release SHA-256 parity. |
| **Velum 0.3.2 Sync** | **Complete** | Sync 16-file embedded `src/velum/` subset verbatim from `Velum v0.3.2` (`git_union.rs`, `root.rs`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.2`), `fmt`, `clippy -D warnings`, `cargo test --locked`, release SHA-256 parity, live `CONIN$` refusal. |
| **Pass #2 QA** | **Complete** | Close all 7 Pass #2 Adversarial QA defects (`C-P2-1`..`C-P2-7`: 4 P0, 2 P1, 1 P2); extract `src/macro_expand.rs` (`MacroExpander`) & `src/path_guard.rs` (`PathGuard`); add `tests/p2_qa_regressions.rs`; rebuild & reinstall release binaries. | All 7 Pass #2 regressions, `<500` exec LOC across all non-velum `.rs` files, 0 TODOs, `velum embed-check` (`0.3.2`), `fmt`, `clippy -D warnings`, `cargo test --locked`, release SHA-256 parity. |
| **Velum 0.3.3 Sync** | **Complete** | Sync 16-file embedded `src/velum/` subset verbatim from `Velum v0.3.3` (`fence.rs`, `git_union.rs`, `root.rs`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.3`), `fmt`, `clippy -D warnings`, `cargo test --locked` (83/83 PASS), release SHA-256 parity. |
| **Combined Suite #1 Fixes** | **Complete** | Close `C1-RT-4` [P0] (`src/git_exec.rs` trusted OS `git.exe`, case-insensitive `GIT_*` scrub, `-c core.fsmonitor=false`), `C1-RT-13` [P1] (`spec-unlock-v2` + `repo_id` + `.sigillum/applied-unlocks.jsonl` replay ledger), and `C1-CB-6` [P1] (sandbox `core.excludesFile` for `.certum/` + `.git/info/exclude`). | `tests/c1_regressions.rs` (3/3), full `cargo test --locked` (**86/86 PASS**), `<500` exec LOC, `velum embed-check` (`0.3.3` untouched), release SHA-256 parity. |
| **Velum 0.3.4 Sync** | **Complete** | Sync 16-file embedded `src/velum/` subset verbatim from `Velum v0.3.4` (`compact.rs`, `fence.rs`, `git_union.rs`, `root.rs`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.4`), `fmt`, `clippy -D warnings`, `cargo test --locked` (83/83 PASS), release SHA-256 parity. |
| **Combined Suite #2 Fixes** | **Complete** | Close `C2-RT-4` [P1] (`src/build_config.rs` `BuildConfigDigester`, `src/macro_expand.rs`, `src/contract_ast.rs`, `src/proof_key.rs`, `src/verify_service.rs`: direct gitignored `.cargo/config{,.toml}` hashing with symlink/reparse & 1 MiB caps, confined `Cargo.toml` `package.build` script hashing, `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS` env hashing) and `C2-E2E-1` [P0] (`src/git_config.rs` `GitConfigLookup` + `src/git_exec.rs`: pure-Rust local-first `core.autocrlf` + trusted `etc/gitconfig` fallback). | `tests/c2_regressions.rs` (3/3), full `cargo test --locked` (**86/86 PASS**), `<500` exec LOC (`max=492`), `0` TODOs, `velum embed-check` (`0.3.4` untouched), release SHA-256 parity. |
| **Velum 0.3.5 Sync** | **Complete** | Sync 18-file embedded `src/velum/` subset verbatim from `Velum v0.3.5` (adding `git_config.rs`, `os_tools_resolve.rs`; updating `git_union.rs`, `mcp.rs`, `mcp_dispatch.rs`, `os_tools.rs`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.5`, `files=18`), `fmt`, `clippy -D warnings`, `cargo test --locked` (**87/87 PASS**), release SHA-256 parity. |
| **MR2 Hardening** | **Complete** | Close all Certum Meta-Adversarial Review #2 findings (`MR2-S-2` repo-relative `sigillum_unlock` in receipts, `MR2-S-4`/`MR2-L-9` OS-home external applied-unlocks replay ledger, `MR2-S-7` 19 shared suite dotdirs excluded from `git_tree`, `MR2-S-14` pre-`canonicalize` `resolve_rel_path` symlink/reparse checks, `MR2-L-8` `CARGO_BUILD_RUSTFLAGS` + ancestor/`CARGO_HOME` `.cargo/config{,.toml}`); extract `src/cargo_manifest.rs`; add `tests/mr2_regressions.rs`. | `tests/mr2_regressions.rs` (5/5), full `cargo test --locked` (**92/92 PASS**), `<500` exec LOC (`max=492`), `0` TODOs, `velum embed-check` (`0.3.5` untouched), release SHA-256 parity. |
| **Velum 0.3.6 Sync** | **Complete** | Sync 18-file embedded `src/velum/` subset verbatim from `Velum v0.3.6` (`git_config.rs` `MR2-S-15`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.6`, `files=18`), `fmt`, `clippy -D warnings`, `cargo test --locked` (**92/92 PASS**), release SHA-256 parity. |

---

## 2026-12-25 — Phase 0.0: Specification & `wiki-local/` Bootstrap (`v0.1.0`)

- Locked project name **`Certum`** (Latin: *"mathematically proved / certain"*) as standalone Backend `#15` (`formal-verification`) per user-approved master implementation plan.
- Created strict 3-file root documentation set (`README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`) with zero stray `.md`/`.txt` files.
- Authored complete `wiki-local/` scaffolding (`spec-project.md`, `index.md`, `glossary.md`, `libraries-internal.md`, `libraries-external.md`, `todo-wiki.md`, `versions/v0.1.0.md`).
- Captured every engineering contract from Idea 2.1 and `implementation_plan.md`:
  - Pure-`std`, zero-external-dependency Rust (`Cargo.lock` = 1 package, `#![forbid(unsafe_code)]`, `<500` executable LOC & 1 primary domain type per file).
  - Opaque-by-default SHA-256 `ProofKey(F)` caching callee contracts only (never callee bodies) while failing closed to cache miss on referenced `struct`/`enum`/`const`/`static`/`trait`, macro, or wildcard-import edits.
  - Semantic contract anti-weakening diff guard paired with out-of-band `Sigillum` `spec-unlock-v1` signatures.
  - Out-of-process `kani` / `verus` / `cargo creusot` / `cbmc` adapters with auto-tactics first, parallel execution on cache misses, line-exact structured counterexamples, `assumed` / `external_body` routing to `Limes`, and private temp-index `git_tree` receipts for `Adsertio`.
  - All 4 Shared Standalone Conventions (per-call `project_root` with `$HOME`/root hard-refusal, compact `<= 2–4 KB` default responses, 5-state `HealthState` distinct from `ToolLedgerState`, and `--warm` + bounded `wait_ms` indexing envelope).
- No `src/` or `Cargo.toml` created yet; ready for Phase 0.0 verification and Phase 1 execution.

---

## 2026-12-25 — Phases 1–4: Pure-`std` Core, Solvers, Guard, CLI/MCP & Conformance Tests (`v0.2.0`)

- Created zero-dependency Cargo package `certum` (`edition = "2021"`, `rust-toolchain.toml` pinned to `1.83.0`, stripped release profile, binaries `certum` and `certum-mcp`, `Cargo.lock` strictly `1` package, `#![forbid(unsafe_code)]`).
- Embedded the exact 16-file `Velum v0.3.0` core subset verbatim into `src/velum/` (zero edits to copied leaf files; verified via `velum embed-check src/velum` and pinned SHA-256 hashes in `tests/velum_copy.rs`).
- Implemented all core domain modules cleanly under `<500` executable LOC per file with one primary domain type per file:
  - `src/rust_lexer.rs` (`RustLexer`), `src/contract_ast.rs` (`ModuleContractIndex`), `src/contract_parse.rs` (`ContractParser`), `src/contract_body.rs` (`ContractBodyScanner`).
  - `src/proof_key.rs` (`ProofKeyBuilder`), `src/proof_cache.rs` (`ProofCache`).
  - `src/contract_guard.rs` (`ContractGuard`), `src/sigillum_unlock.rs` (`SigillumUnlock`).
  - `src/backends/{mod,process,kani,verus,creusot,cbmc}.rs` (`VerificationOrchestrator`, `SolverProcess`, `KaniAdapter`, `VerusAdapter`, `CreusotAdapter`, `CbmcAdapter`).
  - `src/receipt.rs` (`ProofReceipt`), `src/ready.rs` (`ReadyProbe`), `src/verify_service.rs` (`VerifyService`), `src/cli.rs` (`CliRunner`), `src/mcp.rs` (`CertumMcpHandler`), `src/lib.rs`, `src/main.rs`, `src/bin/certum-mcp.rs`.
- Authored 6 comprehensive integration test suites (`tests/{zero_deps,velum_copy,proof_cache,contract_guard,mock_backends,conventions_and_mcp}.rs`) covering opaque caching, fail-closed macros/wildcards, real OpenSSH Ed25519 `Sigillum` unlock & replay protection, mock CLI overflow counterexamples, `assumed_sites`, zero `.git/index` mutation, and all 4 Shared Standalone Conventions.
- Updated `COMPLETE_PROJECT_DOCUMENTATION.md`, `README.md`, `wiki-local/{index,libraries-internal,todo-wiki,funcs-core,funcs-backends-and-surface}.md`, and `wiki-local/versions/v0.2.0.md`.

---

## 2026-12-25 — Pass #1 Adversarial QA Hardening (`v0.2.1`)

- Closed all 8 concrete Pass #1 QA defects (4 P0, 3 P1, 1 P2) at root cause without touching verbatim `src/velum/` (`Velum v0.3.0`):
  1. **[P0] UTF-8 BOM / NBSP / non-ASCII symbol infinite loop (`src/rust_lexer.rs`):** Skip `\u{FEFF}` and Unicode whitespace, validate char-based identifier starts (`ch == '_' || ch.is_alphabetic()`), and enforce strict forward progress on every loop step.
  2. **[P0] `#[cfg(any())]` / duplicate decoy `ContractGuard` bypass (`src/contract_resolve.rs`, `src/contract_parse.rs`, `src/contract_guard.rs`):** Statically evaluate always-false `#[cfg(...)]` expressions (`any()`, `false`, `not(all())`, etc.) and group duplicate `(file, qual_name)` head definitions into `Vec<&FunctionItem>` instead of overwriting earlier definitions.
  3. **[P0] Dead-body clauses + `#[requires(false)]` on uncontracted fns (`src/contract_guard.rs`, `src/contract_body.rs`):** Remove empty-base-contract skip so newly added `#[requires]` on existing uncontracted functions / `#[kani::proof]` harnesses is blocked; track `ContractClause.in_header` and body branch/dead-`cfg` depth so dead or body clauses never satisfy base header contracts.
  4. **[P0] 4-class `ProofKey(F)` poisoning (`src/contract_ast.rs`, `src/contract_parse.rs`, `src/contract_body.rs`, `src/contract_resolve.rs`, `src/proof_key.rs`):** Hash non-contract outer attributes (`#[kani::unwind]`, `#[kani::stub]`, `#[cfg]`) and qualifiers (`unsafe`/`const`/`extern`) into `signature_tokens`; compute transitive fixed-point closure over `referenced_items` (aliases, nested structs, const chains, local macros); link `impl Trait for Type` and trait method names to `trait` `ItemDef`s; resolve `use ... as` aliases, `Self::`, and `super::` callees and fail closed on unresolved free/path callees.
  5. **[P1] Law G4 in-repo symlink drop (`src/contract_ast.rs`):** Detect in-repo symlinks present in `git ls-files` omitted by `velum::git_union` and fail closed with a Law G4 error.
  6. **[P1] Read-only / file `--cache-dir` silent exit 0 (`src/verify_service.rs`, `src/backends/mod.rs`, `src/cli.rs`, `src/ready.rs`):** Propagate cache directory creation, lock, index metadata, cache entry, and receipt write errors; reject file paths passed as `--cache-dir`.
  7. **[P1] Windows `.cmd`/`.bat` solver quoting with spaces (`src/backends/process.rs`):** Forward `ComSpec`/`PATHEXT` and invoke `.cmd`/`.bat` directly via hardened Rust 1.83 `std::process::Command` instead of manual `cmd.exe /C` wrapping.
  8. **[P2] `certum-mcp` silent parameter coercion (`src/mcp.rs`):** Enforce strict JSON type and range validation across all optional and required parameters, returning `ErrorClass::InvalidParams`.
- Extracted `src/contract_resolve.rs` (`ContractResolver`) so every file stays strictly `<500` executable code LOC; added `tests/p1_qa_regressions.rs` and `tests/p1_qa_surface_regressions.rs`; updated `wiki-local/` and `wiki-local/versions/v0.2.1.md`.

---

## 2026-12-25 — Embedded `Velum v0.3.1` Core Sync (`v0.2.2`)

- Synced the exact 16-file `src/velum/` subset verbatim from `Velum/src/velum_core/` release `0.3.1` (full release stamp `57a963339905385cf60c309ac8cb78658b7616b7dd707e7688bb6998c0c60884`; subset stamp `eb579d475c371ee1f8149b1391802722e39f981e0306aedec81188b442a1c9c1`):
  - `src/velum/os_tools.rs` (`664c6f39...`): overflow-safe `deadline_after` and generous Windows `taskkill` tree-termination wait budget.
  - `src/velum/root.rs` (`f3c0129d...`): Windows device namespace and reserved DOS device-name refusal (`RootError::UnsafePath`).
- Updated `src/velum/mod.rs` header comment and `tests/velum_copy.rs` pinned SHA-256 digests to `v0.3.1`, updated docs/wiki (`wiki-local/versions/v0.2.2.md`), and rebuilt/reinstalled `certum.exe` and `certum-mcp.exe`.

---

## 2026-12-25 — Meta-Adversarial Review #1 Hardening (`v0.2.3`)

- Closed all 5 Certum Meta-Adversarial Review #1 findings (`MR1-4`, `MR1-6`, `MR1-8`, `MR1-10`, `MR1-11`) plus Windows `CREATE_NO_WINDOW` subprocess hardening without touching verbatim `src/velum/`:
  1. **`MR1-4` [P0] (`src/sigillum_trust.rs`, `src/sigillum_unlock.rs`):** Replaced `USERPROFILE`/`HOME` env-var lookups with pure-`std` `#![forbid(unsafe_code)]` true OS account profile resolution (trusted `System32\whoami.exe` + `System32\reg.exe` on Windows under `env_clear()` + `CREATE_NO_WINDOW`; `/usr/bin/id` + `/etc/passwd`/`getent` on Unix), pinned `ssh-keygen` and `ProgramData` to trusted system directories, and verified every ancestor segment from root through `home` down to `allowed_signers` rejects symlinks and Windows NTFS reparse points.
  2. **`MR1-6` [P1] (`src/receipt.rs`):** Isolated working-tree provenance stamping inside a RAII `TempGitSandbox` setting `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, and `GIT_ALTERNATE_OBJECT_DIRECTORIES` (pointing read-only at `git-common-dir/objects`) so read-only scans never write to `.git/objects/` or `.git/index`.
  3. **`MR1-8` [P2] (`src/bin/certum-mcp.rs`):** Added clean `-h`/`--help` and `-V`/`--version` handling (exit `0`) and immediate unknown-arg rejection (exit `2`) before entering the stdio MCP loop.
  4. **`MR1-10` [P0] (`src/contract_attr.rs`, `src/contract_body.rs`, `src/contract_parse.rs`, `src/contract_resolve.rs`):** Recursively unwrapped `#[cfg_attr]` / `#[unsafe(...)]` attributes (failing closed past `MAX_CFG_ATTR_DEPTH = 8` in `ContractGuard`, `assumed_sites`, and `ProofKey`), marked body-statement `#[cfg_attr]` conditional, rejected conditional `#[cfg_attr(feature, ensures)]` replacements, and conservatively marked `loop`, `assert*!`/diverging macros, `kani::assume`/`verus::assume`/`admit`, `?`, and prior function/method/closure calls as potentially diverging before `kani::ensures`.
  5. **`MR1-11` [P1] (`src/verify_service.rs`, `src/cli.rs`, `src/mcp.rs`):** Clamped `wait_ms` (`MAX_WAIT_MS = 3_600_000`) and `timeout_secs` (`MAX_TIMEOUT_SECS = 86_400`) and switched deadline computation to `Instant::now().checked_add(...)`.
  6. **Windows ConPTY hygiene:** Added `CREATE_NO_WINDOW` (`0x0800_0000`) + `Stdio::null()` across direct `git` and Windows OS-tool `Command` invocations (`receipt.rs`, `contract_ast.rs`, `contract_guard.rs`, `verify_service.rs`, `sigillum_trust.rs`).
- Added `tests/mr1_regressions.rs`, updated `COMPLETE_PROJECT_DOCUMENTATION.md` and `wiki-local/` (`v0.2.3.md`), verified `<500` exec LOC and 0 TODOs across all files, and rebuilt/reinstalled `certum.exe` and `certum-mcp.exe`.

---

## 2026-12-25 — Embedded `Velum v0.3.2` Core Sync (`v0.2.4`)

- Synced all 15 verbatim leaf modules in `src/velum/` from `Velum/src/velum_core/` release `0.3.2` (full release stamp `f4ba6d6991d5fd3c5dfd03c58eadefc1dbe36ba3501f7331febb59a34f9cc82a`; subset stamp `2c11a31950b01777156ed1a09e70d7b9134a176330b62f360d2fc94d8ea786e8`):
  - `src/velum/git_union.rs` (`af87a97e...`): Law G4 in-repo symlinks and Windows directory junctions recorded in `skipped_entries` and counted in `skipped_file_count`.
  - `src/velum/root.rs` (`81e11deb...`): CWD-relative `.`/`..` and junction-to-root resolution in `is_filesystem_root`/`validate_root_path` plus unconditional `CONIN$`/`CONOUT$`/`CLOCK$` device-path refusal (`RootError::UnsafePath`).
- Updated `src/velum/mod.rs` header comment, `tests/velum_copy.rs` pinned hashes, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `versions/v0.2.4.md`), and rebuilt/reinstalled `certum.exe` and `certum-mcp.exe`.

---

## 2026-12-25 — Pass #2 Adversarial QA Hardening (`v0.2.5`)

- Closed all 7 Pass #2 Adversarial QA defects (`C-P2-1`..`C-P2-7`: 4 P0, 2 P1, 1 P2) at root cause without touching verbatim `src/velum/` (`Velum v0.3.2`):
  1. **`C-P2-1` [P0]:** Normalized `r#` raw-identifier prefixes (`strip_raw_ident`/`normalize_raw_path`) across attribute, `cfg_attr`, `cfg`, `use`-alias, macro, and `kani::*`/`verus::*` matchers while keeping raw-identifier keyword decoys (e.g. `r#loop`) distinct from Rust keywords.
  2. **`C-P2-2` [P0]:** Propagated enclosing `mod`/`impl`/`trait`/`verus!` and inner `#![cfg]` gates onto child functions, tracked outline `mod` decls, and flagged newly added/changed non-always-true `cfg_attrs` in `ContractGuard::diff_indices`.
  3. **`C-P2-3` [P0]:** Marked `while`/`for`/`loop` conservatively diverging before `kani::ensures`; resolved module-scope and block-local `use` alias chains in calls/attrs/macros; extracted `src/macro_expand.rs` (`MacroExpander`) to inspect local `macro_rules!` RHS bodies (depth-capped at 8) and fail closed on newly added unresolvable macros; extracted default and bodiless `trait` methods into `index.functions`; supported `()`/`[]`/`{}` on `verus!`; flagged `include!()` and non-`.rs`/external/dynamic `#[path = "..."]` fail-closed.
  4. **`C-P2-4` [P0]:** Hashed workspace `Cargo.toml`/`Cargo.lock`/`build.rs`/`.cargo/config.toml`/`rust-toolchain.toml` into `build_config_digest` across `index_repo`/`from_sources`/`load_base_index`/`ProofKeyBuilder`; skipped `<...>` generics in `scan_impl_header` to recover `Wrap::calc` and hashed enclosing `impl` generic bounds and `where` clauses into `signature_tokens` & `referenced_idents`.
  5. **`C-P2-5` [P1]:** Extracted `src/path_guard.rs` (`PathGuard`) rejecting `.git`/`.sigillum` (NTFS-normalized + 8.3 canonicalization), DOS device names, ADS, and ancestor/leaf symlinks/junctions on `--cache-dir` / `CERTUM_CACHE_DIR`.
  6. **`C-P2-6` [P1]:** Confined MCP `unlock_payload`/`unlock_sig` lexically inside `project_root` before any filesystem stat (eliminating host file-existence oracles), enforced ancestor-to-leaf symlink/reparse verification, and capped unlock reads at `64 KiB`.
  7. **`C-P2-7` [P2]:** Mapped `"unsafe path rejected"` to `ErrorClass::PolicyDenied` in `src/mcp.rs`.
- Added `tests/p2_qa_regressions.rs`, updated `COMPLETE_PROJECT_DOCUMENTATION.md` and `wiki-local/` (`libraries-internal.md`, `funcs-core.md`, `versions/v0.2.5.md`), verified `<500` exec LOC across all non-velum `.rs` files, `velum embed-check`, `fmt`, `clippy -D warnings`, `cargo test --locked`, and rebuilt/reinstalled `certum.exe` and `certum-mcp.exe`.


---

## 2026-12-25 — Embedded `Velum v0.3.3` Core Sync (`v0.2.6`)

- Synced all 15 verbatim leaf modules in `src/velum/` from `Velum/src/velum_core/` release `0.3.3` (full release stamp `3e027c8e87e9caad14e156edaa6f2f470a9f35d603499c5d41481748ba1df4a7`; subset stamp `fade905355323199684cc1c0c2917ea3188bfec2eb35e74a3ce6ed072a7c0796`):
  - `src/velum/fence.rs` (`94bcb85c...`): JSON-safe `stored_data` tag neutralization + exported `defang_stored_data`/`defang_prompt_sentinels`.
  - `src/velum/git_union.rs` (`9e844311...`): ancestor NTFS junction/reparse check + staged `120000` symlink refusal into `skipped_entries` + `GIT_COMMON_DIR`/`GIT_OBJECT_DIRECTORY`/`GIT_ALTERNATE_OBJECT_DIRECTORIES` stripping.
  - `src/velum/root.rs` (`efe3c0ed...`): exported `is_windows_device_path`.
- Updated `src/velum/mod.rs`, `tests/velum_copy.rs`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `index.md`, `versions/v0.2.6.md`); verified `velum embed-check src/velum`, `fmt`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**83/83 PASS**), and release install SHA-256 parity (`certum.exe` `27E99728...`, `certum-mcp.exe` `0F9533E9...`).

---

## 2026-12-25 — Combined Suite #1 Remediation (`C1-RT-4`, `C1-RT-13`, `C1-CB-6`, `v0.2.7`)

- Closed all 3 Certum Combined Suite #1 defects while leaving embedded `src/velum/` untouched at `Velum v0.3.3`:
  1. **`C1-RT-4` [P0] (`src/git_exec.rs`, `src/contract_ast.rs`, `src/path_guard.rs`, `src/receipt.rs`, `src/verify_service.rs`):** Added `GitExec` resolving trusted OS `git.exe` strictly from fixed system paths (never `.cmd`/`.bat` from `PATH`), scrubbing all `GIT_*` env vars case-insensitively, pinning `PATH`, setting `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, `-c core.fsmonitor=false`, `-c core.quotepath=false`, `-c safe.directory=*`, Windows `-c core.autocrlf=true` & `CREATE_NO_WINDOW`, and routing all Law G4 `ls-files`, `diff`, `show`, `ls-tree`, and provenance sandbox commands through `GitExec`.
  2. **`C1-RT-13` [P1] (`src/sigillum_unlock.rs`, `src/contract_guard.rs`):** Upgraded unlock verification to parse `spec-unlock-v2` (`repo_id`, optional `manifest_before`/`nonce`) alongside legacy `spec-unlock-v1`, enforced `repo_id` matching (`git-root:<oids>` / `git-unborn:<dir-sha256>` / `dir:<dir-sha256>` identical to `Sigillum/src/spec_lock_repo.rs`, refusing v1 tokens lacking `repo_id` on git repos), and enforced read-only `.sigillum/applied-unlocks.jsonl` replay-ledger and symlink/corruption checks so cross-repo and revert-and-replay attacks fail closed.
  3. **`C1-CB-6` [P1] (`src/receipt.rs`):** Replaced `git add -A -- :/ :(exclude).certum` with an ephemeral sandbox `core.excludesFile` (`/.certum/\n/.certum\n`) + `git add -A` so `certum_check_contracts` and provenance stamping never fail when `.certum/` exists alongside `.git/info/exclude` or `.gitignore`.
- Added `tests/c1_regressions.rs` (`455` exec LOC); verified `<500` exec LOC across all non-velum files (`max=491`), `0` TODOs, `Cargo.lock`=1 pkg, `velum embed-check src/velum` (`0.3.3` untouched), `fmt --check`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**86/86 PASS**), and release install SHA-256 parity (`certum.exe` `0D369A80...`, `certum-mcp.exe` `048C3043...`).

---

## 2026-12-25 — Embedded `Velum v0.3.4` Core Sync (`v0.2.8`)

- Synced all 15 verbatim leaf modules in `src/velum/` from `Velum/src/velum_core/` release `0.3.4` (full release stamp `9d050961c80b5cee0ff9c37189ae74aa6f7b52d2edee09a1914b59099a01a73c`; subset stamp `4fc020284f5e90d1ccd7f7003423c01728293fb613bee292427a90a59a2a8029`):
  - `src/velum/compact.rs` (`f921bdfe...`): recursive proportional compaction (`<= 2048` B) preserving intact metadata and populated nested structures (`C1-E2E-1`).
  - `src/velum/fence.rs` (`9e4c2ab3...`): automatic prompt-sentinel defanging inside `fence_stored_data` (`C1-RT-11`).
  - `src/velum/git_union.rs` (`451a077a...`): case-insensitive `GIT_*` env scrubbing, `GIT_CONFIG_NOSYSTEM=1`/`GIT_CONFIG_GLOBAL=NUL`, `-c core.fsmonitor=false`, and `resolve_trusted_git` refusing `.cmd`/`.bat` and temp/CWD/repo binaries (`C1-RT-4`).
  - `src/velum/root.rs` (`c9138164...`): hardened Windows system-root/drive-relative refusal (`C1-RT-14`/`C1-CB-2`) and UTF-8 char-boundary-safe prefix check (`#406`).
- Updated `src/velum/mod.rs`, `tests/velum_copy.rs`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `index.md`, `versions/v0.2.8.md`); verified `velum embed-check src/velum`, `fmt`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**83/83 PASS**), and release install SHA-256 parity (`certum.exe` `6674FAC1...`, `certum-mcp.exe` `0DC64008...`).

---

## 2026-12-25 — Combined Suite #2 Remediation (`C2-RT-4`, `C2-E2E-1`, `v0.2.9`)

- Closed both Certum Combined Suite #2 defects while leaving embedded `src/velum/` untouched at `Velum v0.3.4` and preserving `#![forbid(unsafe_code)]`, strictly 3 root `.md` / 0 `.txt`, and `<500` exec LOC across all 42 non-velum `.rs` files:
  1. **`C2-RT-4` [P1] (`src/build_config.rs`, `src/macro_expand.rs`, `src/contract_ast.rs`, `src/proof_key.rs`, `src/verify_service.rs`):** Extracted `BuildConfigDigester` to (a) probe `.cargo/config.toml`, `.cargo/config`, and `build.rs` directly from disk regardless of `.gitignore` with ancestor/leaf symlink/NTFS-reparse refusal, repo-root confinement, and a `1 MiB` byte cap; (b) parse `Cargo.toml` `package.build = "<path>"` (supporting `[package]\nbuild = "..."`, literal `'...'`, dotted `package.build`, and inline tables while ignoring booleans and refusing escaping/symlinked paths) and include custom build scripts in `build_config_digest` across `index_repo`, `from_sources`, and `load_base_index`; and (c) hash `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, and `CARGO_TARGET_*_RUSTFLAGS` env vars into both `build_config_digest` and live `ProofKeyBuilder::compute` `build_config_hash`.
  2. **`C2-E2E-1` [P0] (`src/git_config.rs`, `src/git_exec.rs`):** Extracted `GitConfigLookup` implementing pure-Rust, symlink-guarded `core.autocrlf` resolution checking repo-local `.git/config` (and linked worktree `commondir`/`config.worktree`) first before falling back to trusted `<GitInstallDir>/etc/gitconfig` (Windows) or root-owned `/etc/gitconfig` (Unix), replacing the hardcoded Windows `-c core.autocrlf=true` override while preserving `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, full `GIT_*` scrubbing, and `-c core.fsmonitor=false`.
- Added `tests/c2_regressions.rs` (`347` exec LOC, 3/3 PASS) and updated `COMPLETE_PROJECT_DOCUMENTATION.md` + `wiki-local/` (`libraries-internal.md`, `funcs-core.md`, `index.md`, `versions/v0.2.9.md`).
- Verified `velum embed-check src/velum` (`0.3.4` untouched), `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**86/86 PASS**), `Cargo.lock`=1 pkg, `0` TODOs, and release install SHA-256 parity (`certum.exe` `8A7E092FEFD61521B651F00DBB9C5E7926A154AC23320C111DBD72C4485955B8`, `certum-mcp.exe` `C59340B2CFD4A844D7644EFCE4DDF176B3E507605CB963312D80CC5D24172138`).

---

## 2026-12-25 — Embedded `Velum v0.3.5` Core Sync (`v0.2.10`)

- Synced all 17 verbatim leaf modules in `src/velum/` from `Velum/src/velum_core/` release `0.3.5` (full release stamp `07557f3db76bd8a1350d23b5189cfbb3136a6f2e07a838efa382ddf31ba08db1`; subset stamp `55c73e67db8e2acd4c5e74a51dcca401697dea66e4ef68b3dd19679053d188d3`), declaring new sibling modules `git_config` and `os_tools_resolve` in `src/velum/mod.rs`:
  - `src/velum/git_config.rs` (`0761f31e...`, new) & `src/velum/git_union.rs` (`134806e0...`): pure-Rust local-first `core.autocrlf` lookup with symlink/reparse-safe Git-for-Windows `etc/gitconfig` fallback (`C2-E2E-1`).
  - `src/velum/mcp.rs` (`edf27dc8...`) & `src/velum/mcp_dispatch.rs` (`3c1a7d92...`): bounded `8 KiB` prefix retention on oversized (`>4 MiB`) JSON-RPC lines echoing primitive top-level `"id"` in `-32600` (`C2-CB-1`).
  - `src/velum/os_tools_resolve.rs` (`12e28d35...`, new) & `src/velum/os_tools.rs` (`2c36b5c2...`): pure-`std` trusted resolution for `ssh-keygen`, `git`, `taskkill.exe`, and suite siblings rejecting `.cmd`/`.bat`/`.com` wrappers (`C2-RT-12`).
- Updated `src/velum/mod.rs`, `tests/velum_copy.rs`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `index.md`, `versions/v0.2.10.md`), preserving strictly 3 root `.md` / 0 `.txt`, `#![forbid(unsafe_code)]`, `Cargo.lock`=1 pkg, `0` TODOs, and `<500` exec LOC across all non-velum `.rs` files (`max=492`).
- Verified `velum embed-check src/velum` (`OK (release=0.3.5 kind=subset files=18 stamp=55c73e67db8e2acd4c5e74a51dcca401697dea66e4ef68b3dd19679053d188d3)`), `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**87/87 PASS**), and release install SHA-256 parity (`certum.exe` `31852547309E491FA8565A73615D0FA87F955A55B189A2156D22755485FDD830`, `certum-mcp.exe` `11746D30B3B40623684AB413FB67D27D90085B125FA3D7BA28A84DB631CEFDF8`).

---

## 2026-12-25 — Meta-Adversarial Review #2 Remediation (`MR2-S-2`, `MR2-S-4`/`MR2-L-9`, `MR2-S-7`, `MR2-S-14`, `MR2-L-8`, `v0.2.11`)

- Closed all 5 Certum Meta-Adversarial Review #2 findings while leaving embedded `src/velum/` untouched at `Velum v0.3.5` and preserving strictly 3 root `.md` / 0 `.txt`, `#![forbid(unsafe_code)]`, `Cargo.lock`=1 pkg, `0` TODOs, and `<500` exec LOC across all non-velum `.rs` files:
  1. **`MR2-S-2` [P0] (`src/receipt.rs`, `src/verify_service.rs`):** Added `SigillumUnlockRef { payload, sig }` (repo-relative POSIX paths) and `ProofReceipt::sigillum_unlock`, populated on `unlocked_by_sigillum` `verify_diff` and serialized as `"sigillum_unlock": { "payload": "...", "sig": "..." }` in `to_full_json()` and disk receipts for end-to-end `Adsertio::extract_unlock_refs` verification.
  2. **`MR2-S-4` [P1] + `MR2-L-9` [P1] (`src/sigillum_trust.rs`, `src/sigillum_unlock.rs`, `src/path_guard.rs`):** Added pure-`std` OS-home externalized applied-unlocks ledger verification matching `Sigillum/src/spec_lock_repo.rs` (`<os_home>/AppData/Local/sigillum/applied-unlocks/<sha256(repo_id)>.jsonl` on Windows / `<os_home>/.local/state/sigillum/applied-unlocks/<sha256(repo_id)>.jsonl` on Unix, ignoring caller env vars) with symlink/reparse and JSONL corruption refusal so replayed tokens fail closed even when repo-local `.sigillum/` is deleted.
  3. **`MR2-S-7` [P1] (`src/receipt.rs`):** Excluded all 19 shared suite tool-state dotdirs from untracked working-tree staging via ephemeral `core.excludesFile` so clean repos with sibling tool stores always emit `git_tree == HEAD^{tree}`.
  4. **`MR2-S-14` [P1] (`src/git_config.rs`):** Reworked `resolve_rel_path` (and `commondir` handling) to check `symlink_metadata` + `is_symlink_or_reparse` per path segment BEFORE calling `fs::canonicalize`.
  5. **`MR2-L-8` [P1] (`src/build_config.rs`, `src/cargo_manifest.rs`, `src/verify_service.rs`):** Added `CARGO_BUILD_RUSTFLAGS` to `rustflags_env_digest()`, walked ancestor directories above `repo_root` for `.cargo/config{,.toml}` plus `$CARGO_HOME/config{,.toml}` (or `~/.cargo/config{,.toml}`) with symlink/reparse and `1 MiB` caps, extracted `CargoManifestParser` (`src/cargo_manifest.rs`), and shared `PathGuard::check_existing_dir_no_symlinks`.
- Added `tests/mr2_regressions.rs` (`473` exec LOC, **5/5 PASS**) and updated `COMPLETE_PROJECT_DOCUMENTATION.md` + `wiki-local/` (`index.md`, `libraries-internal.md`, `funcs-core.md`, `funcs-backends-and-surface.md`, `versions/v0.2.11.md`).
- Verified `velum embed-check src/velum` (`OK (release=0.3.5 kind=subset files=18 stamp=55c73e67db8e2acd4c5e74a51dcca401697dea66e4ef68b3dd19679053d188d3)`), `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**92/92 PASS**), and release install SHA-256 parity (`certum.exe` `90CC9E788D19BC973757FA8FFF22160A7984FA16AD2FF8BC25E093AB42E4E51C`, `certum-mcp.exe` `789499990B49EF062EDB9124D251B05E676DF90E195F11F46378F17A7BA744D2`).

---

## 2026-12-26 — Embedded `Velum v0.3.6` Core Sync (`v0.2.12`)

- Synced the verbatim 18-file embedded subset in `src/velum/` (`mod.rs` + 17 leaf modules) to `Velum v0.3.6` (`Velum/src/velum_core/`, full release stamp `b69971e0c5502ac9048d9025aab92a94e30da5690e5231939d9045734ce78e6d`, subset stamp `e05b5242b9f64319b135545d49209c66a36896d73563b842af3c83f3896ad84a`) with explicit `LastWriteTime` bump on the copied file:
  - `src/velum/git_config.rs` (`d89ff66a293a9e75d1485fb6e32b1f891cdcfdd15b2ac82d3b8eff980af3d832`, only changed leaf in `0.3.6` — `MR2-S-15`): UTF-8 BOM (`\u{FEFF}`) stripping, bare boolean `[core] autocrlf` & `[extensions] worktreeConfig` handling (last-value-wins, ignoring subsections), main-worktree `extensions.worktreeConfig` + `.git/config.worktree` lookup, and pre-canonicalization component-wise symlink/reparse checks (`walk_safe_components`, `verify_dir_no_reparse`), zero UTF-8 slicing risks.
- Updated `src/velum/mod.rs` header comment, `tests/velum_copy.rs` pinned SHA-256 digest (`velum_v036_subset_matches_pinned_hashes`), `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `index.md`, `versions/v0.2.12.md`), preserving strictly 3 root `.md` / 0 `.txt`, `#![forbid(unsafe_code)]`, `Cargo.lock`=1 pkg, `0` TODOs, and `<500` exec LOC across all non-velum `.rs` files.
- Verified `velum embed-check src/velum` (`OK (release=0.3.6 kind=subset files=18 stamp=e05b5242b9f64319b135545d49209c66a36896d73563b842af3c83f3896ad84a)`, `0` byte mismatches vs `Velum/src/velum_core/`), `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**92/92 PASS**), and release install SHA-256 parity (`certum.exe` `77B02563837991C119D079B2307C2B885DEA46F4ED2E76092B7008048BA8134D`, `certum-mcp.exe` `FD50C47A89A6AD40EA89DF2D50FACE29155A12EBD115038DC39B826D9149813B`).
