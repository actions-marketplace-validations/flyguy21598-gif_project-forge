# PROJECT FORGE v3.1

**Zero-Noise Deterministic Verifier, Auto-Fixer, Blast-Radius Engine & Local MCP Server for GitHub PRs, Terminals, and AI Coding Agents (MIT · 100% Free & Offline)**

[![PyPI](https://img.shields.io/pypi/v/project-forge-cli.svg?label=PyPI)](https://pypi.org/project/project-forge-cli/)
[![CI](https://github.com/flyguy21598-gif/project-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/flyguy21598-gif/project-forge/actions/workflows/ci.yml)
[![Forge Self-Inspection](https://github.com/flyguy21598-gif/project-forge/actions/workflows/forge-dogfood.yml/badge.svg)](https://github.com/flyguy21598-gif/project-forge/actions/workflows/forge-dogfood.yml)
[![Offline OSV DB](https://github.com/flyguy21598-gif/project-forge/actions/workflows/advisory-db.yml/badge.svg)](https://github.com/flyguy21598-gif/project-forge/releases/tag/advisory-db)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![MCP Ready](https://img.shields.io/badge/MCP-7%20Tools%20%7C%20Claude%20%7C%20Cursor%20%7C%20Codex-7C3AED.svg)
![Offline CVEs](https://img.shields.io/badge/Offline%20OSV%20DB-3.97M%20Advisories-2E7D32.svg)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20%2B%20CycloneDX%201.5%20SBOM-1F6FEB.svg)

**[PyPI (`pip install project-forge-cli`)](https://pypi.org/project/project-forge-cli/)** · **[Live Showcase](https://flyguy21598-gif.github.io/project-forge/)** · **[v3.1.1 Release](https://github.com/flyguy21598-gif/project-forge/releases/tag/v3.1.1)** · **[Third-Party Benchmarks](docs/BENCHMARKS.md)** · **[Offline OSV DB (3.97M)](https://github.com/flyguy21598-gif/project-forge/releases/tag/advisory-db)** · **[Comparison](docs/COMPARISON.md)**

![PROJECT FORGE v3.1 Terminal Verification & Auto-Fix Demo](docs/assets/terminal-demo.svg)

> **Built for where developers actually work:** your **terminal** (`forge check`, `forge impact`, `forge hotspots`), your **AI coding agents** (`forge mcp`), and **GitHub Pull Requests** (`action.yml`). Zero cloud accounts, zero telemetry, zero LLM hallucinations, and zero source code ever leaves your machine.

---

## What PROJECT FORGE v3.1 Catches, Maps & Fixes Automatically

| Capability | What It Does | Why It Matters |
| --- | --- | --- |
| **Bundled Ruff (800+ Rules) + AST Auto-Fix (`--fix`)** | Runs bundled MIT `ruff==0.8.4` + Python/JS/TS/Go/Rust checks, safely auto-fixes bare `except:`, unsafe `yaml.load()`, `verify=False`, unused imports & `debugger;`, then **re-runs to prove zero regressions** | Fixes bugs automatically with zero alert fatigue (`--changed-only`) |
| **3.97M Free Offline OSV CVEs (`forge advisories sync`)** | One-command sync from our weekly CI-built **OSV.dev SQLite DB** (`3,971,099` advisories across 16 ecosystems) with **`<5ms` indexed local SQLite lookups** | Massive CVE coverage with zero cloud API keys during scans |
| **Full Git-Log Secret Scanning (`--git-history`)** | Scans **entire git commit history** with 22+ Gitleaks-grade provider token detectors + Shannon entropy filtering | Catches secrets committed and deleted months ago |
| **AI-Repo & Supply-Chain Firewall** | Detects **Trojan Source** hidden Unicode (`CVE-2021-42574`), poisoned `.cursorrules` / `CLAUDE.md` / `AGENTS.md` / `.claude/` hooks, unpinned `npx -y` `.mcp.json` servers, **offline typosquatting / AI slopsquatting**, and malicious `package.json` / `setup.py` install hooks | Protects modern AI-assisted repos that legacy linters miss |
| **Dockerfile, Compose, K8s & Terraform Hardening** | Flags root containers, `:latest` images, secrets in `ENV`/`ARG`, `chmod 777`, `privileged: true`, `docker.sock` mounts, `0.0.0.0` DB ports, public S3 buckets, open SSH/RDP `0.0.0.0/0`, and unencrypted storage | Hardens infrastructure in the exact same 2-second scan |
| **Blast-Radius & Impact Graph (`forge impact`)** | Static module import graph computing direct & transitive dependents, **exact minimal test files to run**, and circular import cycles (CLI + MCP `forge_blast_radius`) | Know what an edit breaks *before* merging |
| **Git Churn Hotspots & Bus-Factor (`forge hotspots`)** | Cross-references `git log` churn × author ownership (Bus Factor = 1) × findings to pinpoint the highest-risk files | Find where your next outage is most likely to happen |
| **CycloneDX 1.5 SBOM + Copyleft License & Dead-Dep Checks** | Exports spec-compliant **CycloneDX 1.5 JSON SBOM** (`--format cyclonedx`), flags `GPL`/`AGPL` dependencies in permissive repos, and detects declared-but-never-imported dependencies | Compliance-ready SBOMs and smaller attack surface |
| **PR Guardrails + Local MCP Server (`forge mcp`)** | Detects deleted/skipped tests, removed assertions, GitHub Actions escalations, emits inline PR annotations, and exposes **7 deterministic local MCP tools** for Claude Code, Cursor, Codex, and Antigravity | Zero-hallucination verification layer for humans & AI agents |

---

## 30-Second Quick Start

### 1. Terminal CLI (Official PyPI Package)

```bash
pip install project-forge-cli
# or run zero-install with uv:
# uvx --from project-forge-cli forge check .

# Sync 3.97M free offline OSV.dev advisories once (<5ms local lookups)
forge advisories sync --prebuilt

# Fast zero-noise check + auto-fix + full git-history secret scan
forge check . --changed-only --fix --git-history --fail-on high

# Compute blast radius & minimal tests to run for modified files
forge impact .

# Pinpoint top git-churn + bus-factor risk hotspots
forge hotspots .

# Export CycloneDX 1.5 SBOM, SARIF 2.1.0, or standalone offline HTML report
forge export <RUN_ID> --format cyclonedx --out sbom.cdx.json
```

### 2. Local MCP Server for Claude Code / Cursor / Codex (7 Tools)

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
    rev: v3.1.0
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
