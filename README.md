# Certum

[![CI](https://github.com/IronAdamant/Certum/actions/workflows/ci.yml/badge.svg)](https://github.com/IronAdamant/Certum/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Double-check important code with math instead of guesswork—and make sure nobody quietly weakens the safety rules later.**

> **Want the deep technical details or using this with an AI coding tool?** Jump straight to [AGENTS.md](AGENTS.md) for exact command flags, security guarantees, schemas, and integration specs.

---

## In Plain English

Normal software tests only check the handful of examples a developer thought to write down. **Certum** (*Latin for "certain" or "proved"*) works alongside mathematical proof tools for Rust code so teams can check code against formal safety rules rather than relying only on hand-picked examples—and make sure those rules stay honest over time.

Think of Certum as a **careful safety inspector with a memory**:

- **Turns dense math-checker output into clear answers:** Connects to installed proof checkers (`kani`, `verus`, `creusot`, plus a `cbmc` adapter) and points to the exact file, line, and failing input instead of dumping pages of raw logs.
- **Remembers what was already proved:** Re-running mathematical proofs from scratch can be slow. Certum saves previous results so cleaning up or reorganizing helper code stays fast—and only re-checks the pieces whose rules or dependencies actually changed.
- **Catches quiet rule-weakening:** If a change deletes or loosens a safety rule (for example, removing a check that a number must stay positive), Certum flags and blocks it unless a human explicitly signs off on the change.
- **Calls out shortcuts honestly:** If a piece of code skips a proof using an "assume this is true" shortcut, Certum labels it as *assumed* rather than pretending it was fully proved.

---

## How to Use It (Plain-English Guide)

Certum works **completely on its own** from your terminal. You do not need any AI tools or extra services to use it. (If you *do* use [Mem-Harness](https://github.com/IronAdamant/Mem-Harness) with AI coding assistants, Certum plugs in automatically.)

### 1. Install It

You only need [Rust](https://www.rust-lang.org/tools/install) (version `1.83` or newer). Certum uses zero outside packages, so it downloads nothing extra during the build:

```sh
git clone https://github.com/IronAdamant/Certum
cd Certum
cargo install --path . --locked
```

This installs two programs: `certum` (for running commands yourself) and `certum-mcp` (for connecting to AI coding assistants).

### 2. Check What Is Ready

Run this inside any project folder to see which proof checkers are installed on your computer:

```sh
certum ready --json
```

If a proof checker isn't installed yet, Certum tells you plainly (`NOT_INSTALLED`). It **never** silently downloads or installs software behind your back.

### 3. Everyday Commands

- **Prepare a project's index ahead of time** so later checks respond faster:
  ```sh
  certum warm --project-root /path/to/repo --json
  ```
- **Check whether your recent edits loosened any safety rules** compared to your last saved commit:
  ```sh
  certum check-contracts --base HEAD --json
  ```
- **Verify only the parts of the project that changed** (reusing saved proofs for everything else; if a diff touches zero contract functions, `verify-diff` returns `OK` with `goals=0` because there is nothing new to re-verify, while verifying a target whose selected prover is missing fails closed):
  ```sh
  certum verify-diff --base HEAD --json
  ```
- **Verify one specific function by name:**
  ```sh
  certum verify-function --function wire::decode_header --backend kani --json
  ```
- **Find out why a saved proof had to re-run** (for example, whether the function's body, its safety rules, a helper's rules, or a build setting changed):
  ```sh
  certum cache-inspect --function wire::decode_header --json
  ```

### Built to Stay Safe and Predictable

- **Never edits your project files:** Checking code or verifying proofs never modifies your source files or your Git staging area. Saved proof results live in a separate cache folder (`.certum/cache/` by default).
- **Won't accidentally scan your whole computer:** Certum refuses to run on your home folder or drive root unless you explicitly tell it to (`--allow-home-root`).
- **Small, readable results by default:** Output stays compact so it doesn't flood your screen; add `--verbose` whenever you want every detail.
- **No third-party dependencies:** Written purely with Rust's built-in standard library, tested automatically on Linux, macOS, and Windows.

---

## Curious for More?

- **[AGENTS.md](AGENTS.md)** — Full technical reference for AI coding agents and curious engineers (every CLI flag, MCP tool contract, exit code, security rule, and suite integration detail).
- **[COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md)** — File-by-file inventory of the codebase.
- **[wiki-local/index.md](wiki-local/index.md)** — Architecture overview and detailed internal notes.
- **[wiki-local/spec-project.md](wiki-local/spec-project.md)** — Original engineering specification.
- **[LLM_Development.md](LLM_Development.md)** — Chronological development log.

## License

MIT — see [LICENSE](LICENSE).
