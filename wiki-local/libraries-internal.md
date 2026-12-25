# Certum — Internal Libraries & Embedded Core

> **Status:** Implemented (`v0.2.0`). Every Rust module enforces `#![forbid(unsafe_code)]`, strictly `<500` executable LOC, one primary domain type per file, no nesting `>50 LOC`, zero unresolved TODOs, and zero external crates.

---

## 1. Internal Rust Modules (`src/`)

| Module | Primary Domain Type | Internal Deps | Single Responsibility |
| :--- | :--- | :--- | :--- |
| `src/lib.rs` | *(crate root)* | All internal modules | Declares `#![forbid(unsafe_code)]` and public library surface. |
| `src/main.rs` | *(binary entry)* | `cli` | Runs `certum` CLI and maps `ExitCode` (`0`/`1`/`2`). |
| `src/bin/certum-mcp.rs` | *(binary entry)* | `mcp`, `ready`, `velum::mcp` | Handles `-h`/`--help`, `-V`/`--version`, rejects unknown args, and starts `certum-mcp` stdio JSON-RPC 2.0 loop (`Access::ReadOnly`). |
| `src/build_config.rs` | `BuildConfigDigester` | `cargo_manifest`, `git_exec`, `path_guard`, `sigillum_trust`, `velum::crypto`, `velum::root` | Direct disk hashing of gitignored in-repo `.cargo/config{,.toml}`, ancestor `../.cargo/config{,.toml}`, `$CARGO_HOME/config{,.toml}` (symlink/reparse & 1 MiB guarded), confined `package.build` scripts, and `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS`/`CARGO_BUILD_RUSTFLAGS`/`CARGO_TARGET_*_RUSTFLAGS`. |
| `src/cargo_manifest.rs` | `CargoManifestParser` | `std` | Pure-`std` `Cargo.toml` `package.build = "<path>"` custom build-script extractor. |
| `src/rust_lexer.rs` | `RustLexer` | `velum::crypto` | Iterative Rust tokenizer & depth-capped (`MAX_TREE_DEPTH = 128`) token-tree builder handling raw/byte/C strings, nested `/* */`, chars vs. lifetimes. |
| `src/contract_ast.rs` | `ModuleContractIndex` | `contract_parse`, `contract_resolve`, `velum::git_union`, `velum::crypto`, `velum::json` | Law G4 workspace index over `.rs` files under bounded `wait_ms` deadline, callee resolution, and referenced item queries. |
| `src/contract_attr.rs` | `AttrNode` | `contract_ast`, `contract_resolve`, `rust_lexer` | Parses attributes and recursively unwraps `#[cfg_attr]` / `#[unsafe(...)]` (fail-closed past `MAX_CFG_ATTR_DEPTH = 8`). |
| `src/contract_parse.rs` | `ContractParser` | `contract_ast`, `contract_attr`, `contract_body`, `contract_resolve`, `rust_lexer` | Module-level item walker (`fn`, `mod`, `impl`, `verus!`, `struct`/`enum`/`const`/`static`/`type`/`trait`/`macro_rules!`, `use *`). |
| `src/contract_body.rs` | `ContractBodyScanner` | `contract_ast`, `contract_attr`, `contract_resolve`, `rust_lexer`, `velum::crypto`, `velum::stamp` | Extracts outer/inner contracts, header-vs-body scoping, conditional/diverging body guards, `assumed_sites`, callees/methods, referenced idents, and invoked macros. |
| `src/contract_resolve.rs` | `ContractResolver` | `contract_ast`, `rust_lexer` | Resolves `use ... as` alias chains, `super::`/`Self::` paths, and shared token-tree utilities. |
| `src/git_config.rs` | `GitConfigLookup` | `path_guard`, `velum::root` | Pure-Rust, symlink-guarded `core.autocrlf` lookup checking every `gitdir:`/`commondir` segment with `symlink_metadata` + `is_symlink_or_reparse` BEFORE `fs::canonicalize`, reading local `.git/config` + `config.worktree` first, falling back to trusted `etc/gitconfig`. |
| `src/git_exec.rs` | `GitExec` | `git_config`, `path_guard`, `velum::git_union`, `velum::root` | Trusted OS `git.exe` resolver, case-insensitive `GIT_*` scrubber, `-c core.fsmonitor=false`, `GIT_CONFIG_NOSYSTEM=1`/`GIT_CONFIG_GLOBAL=NUL`, pure-Rust `core.autocrlf` lookup, and hardened Law G4 file-union collector. |
| `src/macro_expand.rs` | `MacroExpander` | `build_config`, `contract_ast`, `contract_attr`, `contract_body`, `contract_resolve`, `rust_lexer`, `velum::crypto`, `velum::stamp` | Expands invoked local `macro_rules!` bodies (depth <= 8), records opaque `include!()`/`#[path]`, parses generic `impl` headers, and delegates build-config digesting to `BuildConfigDigester`. |
| `src/path_guard.rs` | `PathGuard` | `velum::git_union`, `velum::root` | Validates `--cache-dir` & `unlock_*` against `.git`/`.sigillum`, DOS devices, ADS, ancestor/leaf symlinks/reparse points, 64 KiB read caps, and pre-stat MCP `project_root` confinement. |
| `src/proof_key.rs` | `ProofKeyBuilder` | `build_config`, `contract_ast`, `rust_lexer`, `velum::crypto`, `velum::json` | Computes opaque `ProofKey(F)` SHA-256 digests (callee contracts + build-config & live `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS`, never callee bodies), fail-closed macro/wildcard flags, and miss-cause diffs. |
| `src/proof_cache.rs` | `ProofCache` | `contract_ast`, `proof_key`, `velum::crypto`, `velum::json` | Externalized atomic checksummed cache I/O, `index_meta.json`, and `cache-inspect`. |
| `src/contract_guard.rs` | `ContractGuard` | `contract_ast`, `sigillum_unlock`, `velum::json` | Compares `base` vs. working-tree contracts and fails closed (`contract_weakening_blocked`) on deletions/modifications/added preconditions. |
| `src/sigillum_trust.rs` | `SigillumTrustRoot` | `path_guard`, `velum::crypto`, `velum::root` | Resolves true OS account home (ignoring env vars), OS-home external applied-unlocks ledger path (`sha256(repo_id).jsonl`), trusted OS `ssh-keygen`, and non-symlink/non-reparse ancestor chains. |
| `src/sigillum_unlock.rs` | `SigillumUnlock` | `contract_guard`, `git_exec`, `path_guard`, `sigillum_trust`, `velum::crypto`, `velum::json`, `velum::os_tools`, `velum::root`, `velum::stamp` | Parses replay-proof `spec-unlock-v2`/`v1` payloads, verifies `repo_id` + `manifest_before` + dual replay ledgers (repo-local `.sigillum/applied-unlocks.jsonl` + OS-home external ledger), and verifies detached OpenSSH signatures (`-n sigillum-spec-lock`). |
| `src/backends/mod.rs` | `VerificationOrchestrator` | `backends/*`, `contract_ast`, `proof_cache`, `velum::json`, `velum::os_tools` | Backend selection, 5-state `ToolLedgerState` probing, `std::thread::scope` parallel miss execution, and `assumed_sites` downgrade guard. |
| `src/backends/process.rs` | `SolverProcess` | `backends`, `contract_ast`, `velum::json`, `velum::os_tools` | Safe binary lookup (incl. Windows `.cmd`/`.bat`), bounded-deadline execution, shared JSON/location/property/scalar parsers. |
| `src/backends/kani.rs` | `KaniAdapter` | `backends`, `contract_ast`, `velum::json`, `velum::os_tools` | Out-of-process `kani` execution & line-exact counterexample parser. |
| `src/backends/verus.rs` | `VerusAdapter` | `backends`, `contract_ast`, `velum::json`, `velum::os_tools` | Out-of-process `verus` execution & `assume`/`external_body` diagnostic parser. |
| `src/backends/creusot.rs` | `CreusotAdapter` | `backends`, `contract_ast`, `velum::os_tools` | Out-of-process `cargo creusot` execution & Why3 obligation parser. |
| `src/backends/cbmc.rs` | `CbmcAdapter` | `backends`, `contract_ast`, `velum::json`, `velum::os_tools` | Out-of-process `cbmc --json-ui` execution & JSON counterexample trace parser. |
| `src/receipt.rs` | `ProofReceipt` | `backends`, `contract_ast`, `git_exec`, `proof_cache`, `velum::compact`, `velum::crypto`, `velum::json`, `velum::root` | Private temp-index + ephemeral `GIT_OBJECT_DIRECTORY` + 19-dotdir `core.excludesFile` `git_tree` stamper (`Drop` cleanup, zero `.git/index` or `.git/objects/` mutation), Schema v1 receipts with optional `sigillum_unlock: { payload, sig }`, `assumed_sites[]`. |
| `src/ready.rs` | `ReadyProbe` | `backends`, `proof_cache`, `velum::health`, `velum::root` | Emits unambiguous 5-state `HealthState` + 5-state `ToolLedgerState` readiness envelope. |
| `src/verify_service.rs` | `VerifyService` | `backends`, `contract_ast`, `contract_guard`, `proof_cache`, `receipt`, `velum::*` | Shared DRY workflow facade backing both `CliRunner` and `CertumMcpHandler`. |
| `src/cli.rs` | `CliRunner` | `verify_service`, `ready`, `velum::json` | CLI flags, subcommand dispatch, compact/verbose formatting, exit codes `0`/`1`/`2`. |
| `src/mcp.rs` | `CertumMcpHandler` | `verify_service`, `ready`, `velum::mcp`, `velum::json` | 5 read-only / cache-only MCP tools with `<stored-data>` fencing. |

---

## 2. Embedded `Velum v0.3.6` Core Subset (`src/velum/`)

Certum copies strictly the minimal transitive `super::*`-closed subset of `Velum/src/velum_core/` (**18 files total**):

| Embedded File | Purpose in Certum | Direct `super::*` Sibling Deps |
| :--- | :--- | :--- |
| `src/velum/mod.rs` | Valid subset module declarations (`//` comments, `#![allow(dead_code)]`, `pub mod <name>;` only). | Lists the 17 files below |
| `src/velum/crypto.rs` | FIPS 180-4 SHA-256 (`ProofKey(F)`, cache checksums), `ct_eq`, `id_hex`, hex codec. | None |
| `src/velum/stamp.rs` | Canonical `sha256-c1` stamps for `assumed_sites` and `Sigillum` unlock comparison. | `crypto.rs` |
| `src/velum/json.rs` | Strict RFC 8259 JSON value model and serializer (`MAX_NESTING_DEPTH = 128`). | `json_parse.rs` |
| `src/velum/json_parse.rs` | Strict RFC 8259 JSON parser (rejects `NaN`/`Infinity`, trailing bytes). | `json.rs` |
| `src/velum/unicode.rs` | Invisible-character detection & normalization helpers required by `fence.rs`. | `crypto.rs`, `unicode_nfkc.rs` |
| `src/velum/unicode_nfkc.rs` | Pure-`std` NFKC subset normalization. | `unicode.rs`, `unicode_tables.rs` |
| `src/velum/unicode_tables.rs` | Compact Unicode 15.1.0 tables. | None |
| `src/velum/fence.rs` *(v0.3.4)* | JSON-safe `<stored-data>` (`stored_data`) prompt-injection fencing with automatic prompt-sentinel defanging used by `mcp_dispatch.rs`. | `unicode.rs` |
| `src/velum/mcp.rs` *(v0.3.5)* | MCP protocol types, `Access::ReadOnly`, protocol version negotiation, and `OVERSIZED_ID_PREFIX_BYTES` (`8 KiB`) framing cap. | `json.rs`, `mcp_dispatch.rs` |
| `src/velum/mcp_dispatch.rs` *(v0.3.5)* | Newline-delimited JSON-RPC 2.0 stdio transport (`MAX_LINE_BYTES = 4 MiB`, `catch_unwind`) retaining `8 KiB` prefix on oversized lines to echo primitive top-level `"id"` in `-32600`. | `fence.rs`, `json.rs`, `mcp.rs` |
| `src/velum/os_tools.rs` *(v0.3.5)* | 5-state `ToolLedgerState`, `probe_binary`, overflow-safe bounded-deadline `run_with_deadline` delegating trusted tool lookup to `os_tools_resolve.rs`. | `json.rs`, `os_tools_resolve.rs` |
| `src/velum/os_tools_resolve.rs` *(v0.3.5)* | Pure-`std` `#![forbid(unsafe_code)]` trusted resolution for `ssh-keygen`, `git`, `taskkill.exe`, and suite siblings rejecting `.cmd`/`.bat`/`.com` wrappers (`C2-RT-12`). | `os_tools.rs` |
| `src/velum/root.rs` *(v0.3.4)* | Nearest `.git` root discovery, exported `is_windows_device_path`, Windows `\\?\`/NTFS/device-path (`CONIN$`/`CONOUT$`/`CLOCK$`) and system-root/drive-relative refusal, UTF-8-safe prefix matching, canonicalized `$HOME` & filesystem-root refusal. | None |
| `src/velum/git_config.rs` *(v0.3.6)* | Pure-Rust local-first `core.autocrlf` parser (`MR2-S-15`: UTF-8 BOM stripping, bare boolean `[core] autocrlf` & `[extensions] worktreeConfig` last-value-wins ignoring subsections, main-worktree `extensions.worktreeConfig` + `.git/config.worktree`, linked worktree `commondir`/`config.worktree`, pre-canonicalization component-wise symlink/reparse checks, and safe Git-for-Windows `etc/gitconfig` fallback). | `root.rs` |
| `src/velum/git_union.rs` *(v0.3.5)* | Law G4 exact working-tree file denominator (`ls-files --cached --others --exclude-standard -z` minus `--deleted -z`) recording ancestor junctions & staged `120000` symlinks in `skipped_entries`, resolving trusted OS `git`, scrubbing `GIT_*` case-insensitively, passing `-c core.fsmonitor=false`, and injecting safe Windows `-c core.autocrlf=<val>` via `git_config.rs`. | `git_config.rs`, `json.rs`, `root.rs` |
| `src/velum/health.rs` *(v0.3.0)* | 5-state `HealthState` (`UNINDEXED..ERROR`), `ReadyEnvelope`, `indexing_progress_json`. | `json.rs` |
| `src/velum/compact.rs` *(v0.3.4)* | Recursive proportional compact `<= 2048` B response shaper preserving intact metadata and populated nested structures with `truncated_count` and `verbose_hint`. | `json.rs` |

### Cryptographic Verification of Embedded Core
- `velum embed-check src/velum` verifies every file's CRLF-normalized SHA-256 against `Velum/conformance/core-stamps.txt` (`v0.3.6`) and checks `mod.rs` closure (`stamp=e05b5242b9f64319b135545d49209c66a36896d73563b842af3c83f3896ad84a`).
- `tests/velum_copy.rs` pins all 17 `Velum v0.3.6` leaf file hashes inside `cargo test --locked`.
