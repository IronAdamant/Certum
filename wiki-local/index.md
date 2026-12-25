# Certum — Wiki Index

Local engineering documentation for **Certum** (Formal Verification & Content-Addressed Proof-Cache MCP — Backend `#15`).

---

## Architecture Overview

```mermaid
flowchart TD
    user["Developer CLI / MCP Client / Mem-Harness"] --> cli["certum CLI (src/cli.rs)"]
    user --> mcp["certum-mcp Stdio Server (src/mcp.rs)"]
    cli --> root["Root & Law G4 Union (src/velum/root.rs, git_union.rs)"]
    mcp --> root
    cli --> ready["Ready Probe (src/ready.rs)"]
    mcp --> ready
    root --> lexer["Pure-std Rust Lexer (src/rust_lexer.rs)"]
    lexer --> ast["Contract & Item AST Index (src/contract_ast.rs)"]
    ast --> guard["Semantic Contract Guard (src/contract_guard.rs)"]
    guard --> sig["Sigillum OpenSSH Unlock Verifier (out-of-process)"]
    ast --> cache["Opaque ProofKey Cache (src/proof_cache.rs)"]
    cache -->|"Cache Hit"| receipt["Proof Receipt & Temp-Index Stamper (src/receipt.rs)"]
    cache -->|"Cache Miss (Parallel)"| orch["Backend Orchestrator (src/backends/mod.rs)"]
    orch --> kani["Kani Adapter (src/backends/kani.rs)"]
    orch --> verus["Verus Adapter (src/backends/verus.rs)"]
    orch --> creusot["Creusot Adapter (src/backends/creusot.rs)"]
    orch --> cbmc["CBMC Adapter (src/backends/cbmc.rs)"]
    kani --> receipt
    verus --> receipt
    creusot --> receipt
    cbmc --> receipt
    receipt --> compact["Compact Response Shaper (src/velum/compact.rs)"]
    receipt -->|"assumed / external_body"| limes["Limes TCB Axiom Ledger (Backend 16)"]
    receipt -->|"certum: receipt pointer"| adsertio["Adsertio Claim Verifier"]
```

---

## Wiki Pages

| Page | Purpose |
| :--- | :--- |
| [spec-project.md](spec-project.md) | Complete Phase 0.0 engineering specification: CLI/MCP contracts, JSON schemas, `ProofKey(F)`, fail-closed invariants, and acceptance criteria. |
| [glossary.md](glossary.md) | First-principles definitions of Certum, formal verification, and suite terms. |
| [libraries-internal.md](libraries-internal.md) | `<500` LOC internal modules (`src/`) and embedded `Velum v0.3.6` core subset (`src/velum/`). |
| [libraries-external.md](libraries-external.md) | Zero external Rust crate policy + presence-gated out-of-process solver CLI adapters. |
| [funcs-core.md](funcs-core.md) | First-principles reference for lexer, AST/parser, proof-key cache, and contract-weakening guard. |
| [funcs-backends-and-surface.md](funcs-backends-and-surface.md) | First-principles reference for solver adapters, temp-index receipts, readiness probe, CLI, and MCP server. |
| [todo-wiki.md](todo-wiki.md) | Phased implementation and verification checklist. |
| [versions/v0.1.0.md](versions/v0.1.0.md) | Initial Phase 0.0 specification log (`2026-12-25`). |
| [versions/v0.2.0.md](versions/v0.2.0.md) | Phases 1–4 full pure-`std` implementation and verification log (`2026-12-25`). |
| [versions/v0.2.1.md](versions/v0.2.1.md) | Pass #1 Adversarial QA hardening log (`2026-12-25`). |
| [versions/v0.2.2.md](versions/v0.2.2.md) | Embedded `Velum v0.3.1` core subset sync log (`2026-12-25`). |
| [versions/v0.2.3.md](versions/v0.2.3.md) | Meta-Adversarial Review #1 hardening log (`2026-12-25`). |
| [versions/v0.2.4.md](versions/v0.2.4.md) | Embedded `Velum v0.3.2` core subset sync log (`2026-12-25`). |
| [versions/v0.2.5.md](versions/v0.2.5.md) | Pass #2 Adversarial QA hardening log (`C-P2-1`..`C-P2-7`, `2026-12-25`). |
| [versions/v0.2.6.md](versions/v0.2.6.md) | Embedded `Velum v0.3.3` core subset sync log (`2026-12-25`). |
| [versions/v0.2.7.md](versions/v0.2.7.md) | Combined Suite #1 hardening log (`C1-RT-4`, `C1-RT-13`, `C1-CB-6`, `2026-12-25`). |
| [versions/v0.2.8.md](versions/v0.2.8.md) | Embedded `Velum v0.3.4` core subset sync log (`2026-12-25`). |
| [versions/v0.2.9.md](versions/v0.2.9.md) | Combined Suite #2 hardening log (`C2-RT-4`, `C2-E2E-1`, `2026-12-25`). |
| [versions/v0.2.10.md](versions/v0.2.10.md) | Embedded `Velum v0.3.5` core subset sync log (`2026-12-25`). |
| [versions/v0.2.11.md](versions/v0.2.11.md) | Meta-Adversarial Review #2 hardening log (`MR2-S-2`, `MR2-S-4`/`MR2-L-9`, `MR2-S-7`, `MR2-S-14`, `MR2-L-8`, `2026-12-25`). |
| [versions/v0.2.12.md](versions/v0.2.12.md) | Embedded `Velum v0.3.6` core subset sync log (`git_config.rs` `MR2-S-15`, `2026-12-26`). |

---

## Top-Level Repository Documents

| Document | Purpose |
| :--- | :--- |
| [README.md](../README.md) | Plain-English overview, CLI/MCP quickstart, zero-dep guarantee, standalone vs. Mem-Harness integration. |
| [COMPLETE_PROJECT_DOCUMENTATION.md](../COMPLETE_PROJECT_DOCUMENTATION.md) | Full file table (`path \| purpose \| deps \| wiki link`) and modularity ledger. |
| [LLM_Development.md](../LLM_Development.md) | Append-only chronological development log and phase table. |
