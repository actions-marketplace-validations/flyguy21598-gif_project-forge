# PROJECT FORGE v3.0

**Zero-Noise Deterministic Verifier, Auto-Fixer & Local MCP Server for GitHub PRs, Terminals, and AI Coding Agents (MIT · 100% Free & Offline)**

[![CI](https://github.com/flyguy21598-gif/project-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/flyguy21598-gif/project-forge/actions/workflows/ci.yml)
[![Forge Self-Inspection](https://github.com/flyguy21598-gif/project-forge/actions/workflows/forge-dogfood.yml/badge.svg)](https://github.com/flyguy21598-gif/project-forge/actions/workflows/forge-dogfood.yml)
[![Offline OSV DB](https://github.com/flyguy21598-gif/project-forge/actions/workflows/advisory-db.yml/badge.svg)](https://github.com/flyguy21598-gif/project-forge/releases/tag/advisory-db)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![MCP Ready](https://img.shields.io/badge/MCP-Claude%20Code%20%7C%20Cursor%20%7C%20Codex-7C3AED.svg)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20GitHub%20Code%20Scanning-1F6FEB.svg)

**[Live Showcase &amp; Offline HTML Demo](https://flyguy21598-gif.github.io/project-forge/)** · **[v3.0.0 Release](https://github.com/flyguy21598-gif/project-forge/releases/tag/v3.0.0)** · **[Offline OSV CVE DB](https://github.com/flyguy21598-gif/project-forge/releases/tag/advisory-db)** · **[How We Compare](docs/COMPARISON.md)**

![PROJECT FORGE v3.0 Terminal Verification & Auto-Fix Demo](docs/assets/terminal-demo.svg)

> **Built for where developers actually work:** your **terminal** (`forge check`), your **AI coding agents** (`forge mcp`), and **GitHub Pull Requests** (`action.yml`). Zero cloud accounts, zero telemetry, zero LLM hallucinations, and zero source code ever leaves your machine.

---

## What PROJECT FORGE v3.0 Catches & Fixes Automatically

| Capability | What It Does | Why It Matters |
| --- | --- | --- |
| **Zero-Noise `forge check` + `--changed-only`** | Defaults to **confirmed defects & security findings** only; scopes to git-modified files in PRs (tucking heuristics behind `--strict`) | Zero alert fatigue on large legacy repos |
| **AST-Verified Auto-Fix + Proof (`--fix` / `--dry-run`)** | Safely fixes bare `except:`, unsafe `yaml.load()`, `verify=False`, unused Python/Go imports, leftover JS `debugger;` (plus optional `ruff check --fix`) — then **re-runs and proves zero regressions** | Fixes real bugs instead of only complaining |
| **PR & AI-Code Guardrails (`--pr-guard`)** | Detects **deleted test files**, newly added **skip/ignore markers** (`@pytest.mark.skip`, `.skip(`, `#[ignore]`), net removed assertions, and **GitHub Actions CI escalations** (`pull_request_target` checkout, `permissions: write-all`, `curl \| bash`, unpinned `@main` actions) | Catches shortcuts humans & AI coding agents sneak into PRs |
| **200,000+ Free Offline CVEs (`forge advisories sync`)** | One-command sync from our weekly CI-built **OSV.dev SQLite DB** (`advisory-db` release) or live free OSV feeds across PyPI, npm, Go, crates.io, Maven, RubyGems, NuGet, Packagist, Debian, Alpine — **`<5ms` indexed SQLite lookups** | Full CVE coverage with zero cloud API keys during scans |
| **Git-History Secret Scanning (`--git-history`)** | Scans recent git commit diffs with redacted API-key patterns + Shannon entropy filtering | Catches secrets leaked in earlier commits before `git push` |
| **Local MCP Server (`forge mcp`)** | Zero-dependency JSON-RPC 2.0 stdio MCP server exposing `forge_check`, `forge_autofix`, `forge_run_tests`, `forge_compare_runs`, and `forge_advisory_status` | Deterministic verification layer for Claude Code, Cursor, Codex, and Antigravity |
| **Native Tool Federation (`--federate`)** | Auto-detects installed `ruff`, `go vet`, and `trivy`, runs them safely, deduplicates with Forge's built-in Python/TS/JS/Go/Rust engine, and outputs **one unified SARIF / PR annotation stream** | Best-in-class compiler depth when present; 100% standalone when absent |
| **Optional Web UI & Offline Reports (`forge serve` / `inspect`)** | Consent-gated test lab (`pytest`, `node --test`, Vitest, Jest, `go test`, `cargo test`), standalone single-file `report.html`, 7 Markdown docs, SQLite run comparison & PR Markdown summary | Deep audit artifacts whenever you need them |

---

## 30-Second Quick Start

### 1. Terminal CLI (Install Directly from GitHub Releases)

```bash
pip install https://github.com/flyguy21598-gif/project-forge/releases/download/v3.0.0/project_forge-3.0.0-py3-none-any.whl

# Sync 200,000+ free offline OSV.dev advisories once (optional, <5ms local lookups)
forge advisories sync --prebuilt

# Fast zero-noise check on git-changed files + preview auto-fixes
forge check . --changed-only --fix --dry-run

# Apply AST-verified fixes, re-verify zero regressions, and scan git history for secrets
forge check . --changed-only --fix --git-history --federate --fail-on high
```

### 2. Local MCP Server for Claude Code / Cursor / Codex

Add to your MCP config (`claude_desktop_config.json`, `.cursor/mcp.json`, or Codex MCP settings):

```json
{
  "mcpServers": {
    "project-forge": {
      "command": "forge",
      "args": ["mcp"]
    }
  }
}
```

### 3. Drop-In GitHub Pull Request Action (Inline Annotations + SARIF 2.1.0)

```yaml
name: Project Forge PR Gate
on: [pull_request]

jobs:
  verify:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: flyguy21598-gif/project-forge@v3
        with:
          path: "."
          changed-only: "true"
          base-ref: "origin/${{ github.base_ref }}"
          github-annotations: "true"
          fail-on: "high"
          sarif-output: "forge-results.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: forge-results.sarif
```

### 4. `pre-commit` Hook & Docker (GHCR)

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/flyguy21598-gif/project-forge
    rev: v3.0.0
    hooks:
      - id: project-forge-inspect
```

```bash
# Optional local web dashboard via Docker (zero-clone)
docker run --rm -p 127.0.0.1:8765:8765 \
  -v "$(pwd):/repos/workspace:ro" \
  ghcr.io/flyguy21598-gif/project-forge:latest
```

### 5. Full Local Dev / Optional Web Dashboard (`./start.sh`)

```bash
git clone https://github.com/flyguy21598-gif/project-forge.git
cd project-forge
./start.sh
```

<details>
<summary>View Optional Web Dashboard Screenshots (Overview, Diagnostics, Testing Lab, History Compare)</summary>

![PROJECT FORGE Overview Dashboard](docs/assets/dashboard-overview.png)
![Code Diagnostics View](docs/assets/dashboard-diagnostics.png)
![Testing Laboratory View](docs/assets/dashboard-testlab.png)
![History & Run Comparison View](docs/assets/dashboard-history-compare.png)

</details>

---

## Core Architecture

| Component | Purpose | Source |
| --- | --- | --- |
| **CLI & Zero-Noise `check`** | `check`, `inspect`, `mcp`, `advisories sync`, `compare`, `export`, `serve` | [`cli.py`](backend/forge/cli.py) |
| **PR Guardrails & Git Secrets** | Deleted/skipped test detection, GitHub Actions escalations, git-history secret scan, inline PR annotations | [`pr_guard.py`](backend/forge/analyzers/pr_guard.py) |
| **Deterministic Auto-Fixer** | AST-verified code fixes, unified diffs, `--dry-run`, post-fix verification, optional Ruff federation | [`autofix.py`](backend/forge/engine/autofix.py) |
| **200k+ OSV Offline CVE Sync** | Prebuilt compressed SQLite DB sync, bulk OSV.dev ZIP ingestion, opt-in live batch lookup | [`osv_sync.py`](backend/forge/analyzers/osv_sync.py) |
| **Local MCP Server** | Zero-dependency JSON-RPC 2.0 stdio server for AI coding agents | [`mcp_server.py`](backend/forge/mcp_server.py) |
| **Native Tool Federation** | Unifies installed `ruff`, `go vet`, and `trivy` into Forge's 6-field evidence model | [`federation.py`](backend/forge/analyzers/federation.py) |
| **Multi-Language Analyzers** | Python AST, TypeScript/JS, Go, Rust (`rust_diagnostics.py`), security & manifest parsers (`requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`) | [`analyzers/`](backend/forge/analyzers/) |
| **Consent-Gated Testing Lab** | Static discovery + explicit opt-in subprocess execution (`pytest`, `node --test`, Vitest, Jest, `go test`, `cargo test`) | [`lab.py`](backend/forge/testing/lab.py) |
| **Reproducibility & Reports** | SQLite WAL history, standalone `report.html`, 7 Markdown docs, SARIF 2.1.0, JSON, 5 CSVs, SVG badge | [`reporting/`](backend/forge/reporting/) |

---

## Verification & Documentation

```bash
./run-tests.sh
```

- [`docs/COMPARISON.md`](docs/COMPARISON.md) — Honest comparison vs SonarQube, Semgrep, Snyk, Ruff/Trivy/Gitleaks & Cloud AI reviewers
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Layered system design & SQLite schema
- [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) — Honest technical scope & limitations
- [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) — Step-by-step independent reproduction guide
- [`RELEASE_NOTES.md`](RELEASE_NOTES.md) — v3.0.0 / v2.1.0 / v2.0.0 / v1.0.0 release notes
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Open-source contributor guide
