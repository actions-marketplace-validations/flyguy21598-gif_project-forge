# PROJECT FORGE v3.1 — Ready-to-Paste Community Launch Kit

> **Honesty Principle:** 100% free, MIT-licensed, completely offline, zero cloud accounts, zero telemetry. Every benchmark number below comes directly from running [`scripts/run_benchmarks.py`](../scripts/run_benchmarks.py) against external third-party repositories (**OWASP PyGoat**, **`psf/requests`**, **`pallets/flask`**) — documented transparently in [`docs/BENCHMARKS.md`](../docs/BENCHMARKS.md).

---

## 1. Hacker News — "Show HN" (Highest Single-Post Traffic Spike)

- **Submit URL:** `https://github.com/flyguy21598-gif/project-forge`
- **Title:**
  `Show HN: Project Forge – Offline verifier, auto-fixer, 3.97M OSV CVEs & local MCP (MIT)`

**First comment to paste immediately after submitting:**
> Hi HN, I built Project Forge as a 100% free, MIT-licensed, completely offline alternative to gluing 6 linters together or uploading private source code to paid SaaS scanners.
>
> **What it combines in one local tool (CLI, GitHub PR Action, 7-tool local MCP server, optional web UI):**
> - **Bundled Ruff (800+ rules) + AST-verified auto-fix + proof (`forge check --fix --changed-only`):** Runs bundled MIT `ruff` plus Python/JS/TS/Go/Rust static checks, auto-fixes bare `except:`, unsafe `yaml.load()`, `verify=False`, unused imports, and leftover `debugger;`, then automatically re-runs and diffs before/after to prove zero regressions.
> - **3.97M offline OSV CVEs (`<5ms` local SQLite lookups):** A weekly GitHub Action compiles 16 free OSV.dev feeds into a compressed SQLite DB (`forge advisories sync --prebuilt`). Zero network calls during scans.
> - **Full `git log` history secret scanning (`--git-history`):** Scans every historical commit (not just HEAD) with 22+ redacted provider token patterns + Shannon entropy checks.
> - **Modern AI-repo & IaC guardrails:** Scans `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.claude/` hooks, and `.mcp.json` for prompt-injection / unpinned `npx -y` servers, catches Trojan Source hidden BiDi Unicode (`CVE-2021-42574`), offline Damerau-Levenshtein typosquatting, deleted/skipped tests in PR diffs, GitHub Actions CI escalations, plus Dockerfile/Compose/K8s/Terraform hardening.
> - **Blast-radius graph (`forge impact`), git churn hotspots (`forge hotspots`), CycloneDX 1.5 SBOM, SARIF 2.1.0, and local stdio MCP (`forge mcp`)** for Claude Code, Cursor, and Codex.
>
> **Independent third-party benchmarks (not self-written fixtures — reproducible via `python3 scripts/run_benchmarks.py`):**
> - **OWASP PyGoat** (463 files): caught **870 security findings** (763 real OSV CVEs, 25 root Dockerfiles, 29 `DEBUG=True`, 19 hardcoded creds, 3 `docker.sock` mounts, injections) in 6.1s. Valid OASIS SARIF 2.1.0 + CycloneDX 1.5 SBOM.
> - **`psf/requests`** (128 files): after benchmarking exposed 4 real false-positive bugs (PEP 503 `charset_normalizer`, nested `try/except ImportError`, test certs/pickle), `v3.1.1` cut security FPs **95.5% (`22 → 1`)** while keeping 100% OWASP PyGoat recall.
> - **`pallets/flask`** (236 files): caught **18 real 2023–2026 CVEs** offline inside `examples/celery/requirements.txt` (`CVE-2025-47278`, `CVE-2026-27205`, `CVE-2024-56201`, etc.).
>
> **Honest trade-offs:** Standalone Ruff runs in ~20ms vs Forge's ~6s full multi-engine pass (use `--changed-only` for fast PR loops); and single-file AST analysis does not replace full cross-file taint engines like CodeQL or Semgrep Pro.
>
> Repo & reproducible benchmarks: https://github.com/flyguy21598-gif/project-forge
> Live CI-generated offline HTML report & CycloneDX SBOM: https://flyguy21598-gif.github.io/project-forge/
>
> Happy to hear brutal critiques or edge cases that break it!

---

## 2. Reddit — `r/Python`

**Title:**
`I built a free, offline verifier & auto-fixer for Python/PRs/AI agents: bundled Ruff + 3.97M offline OSV CVEs + full git-log secrets + CycloneDX SBOM + local MCP (MIT)`

**Body:**
> I wanted a single local-first, MIT-licensed tool that runs completely offline (no accounts, no cloud uploads, no LLM hallucinations) for daily terminal checks, GitHub PR gates, and AI coding agents (Claude Code / Cursor / Codex via MCP).
>
> **What it does (`forge check`, `forge impact`, `forge hotspots`, `forge mcp`):**
> - Bundles MIT `ruff` (800+ rules + `--fix`) alongside Python/TS/JS/Go/Rust static checks and AST-verified security auto-fixes (`yaml.load` → `yaml.safe_load`, `verify=False` → `verify=True`, bare `except:` → `except Exception:`) with automatic before/after regression proof.
> - Syncs **3,971,099 free OSV.dev advisories** across 16 ecosystems into local SQLite (`forge advisories sync --prebuilt`) for `<5ms` offline CVE lookups.
> - Scans **full `git log` history** for deleted secrets, detects **PR test tampering** (deleted test files, newly added `@pytest.mark.skip`, removed assertions), audits **GitHub Actions workflows**, **Dockerfiles/Compose/K8s/Terraform**, and **AI config files** (`.cursorrules`, `CLAUDE.md`, `.mcp.json`, Trojan Source hidden Unicode, PEP 503-aware typosquatting).
> - Exports valid **OASIS SARIF 2.1.0**, **CycloneDX 1.5 JSON SBOM**, standalone offline `report.html`, and computes static **blast-radius import graphs** (`forge impact`) to tell you which test files to run for an edit.
>
> **Real third-party benchmarks (reproducible via `python3 scripts/run_benchmarks.py`):**
> - **OWASP PyGoat:** 870 security findings caught in 6.1s (763 real OSV CVEs + 107 code/IaC/secret flaws).
> - **`pallets/flask`:** Caught 18 real 2023–2026 CVEs offline in `examples/celery/requirements.txt`.
> - **`psf/requests`:** Benchmarking exposed 4 real false-positive bugs (PEP 503 `charset_normalizer`, nested `try/except ImportError`, test fixtures) — fixing them dropped security FPs **95.5% (`22 → 1`)** without losing a single OWASP PyGoat detection.
>
> **Links:**
> - GitHub (MIT): https://github.com/flyguy21598-gif/project-forge
> - Third-Party Benchmarks: https://github.com/flyguy21598-gif/project-forge/blob/main/docs/BENCHMARKS.md
> - Honest Competitor Comparison: https://github.com/flyguy21598-gif/project-forge/blob/main/docs/COMPARISON.md
>
> Feedback and edge-case bug reports welcome!

---

## 3. Reddit — `r/selfhosted` & `r/opensource`

**Title:**
`Project Forge v3.1 (MIT): 100% offline code/security verifier, 3.97M local OSV CVE DB, full git-history secret scanner, IaC hardening, CycloneDX SBOM & optional web dashboard`

**Body:**
> Sharing **Project Forge**—a 100% free, MIT-licensed, completely offline engineering verification tool you can run in Docker (`ghcr.io/flyguy21598-gif/project-forge:latest`), locally in your terminal, in GitHub Actions, or over stdio MCP for AI coding agents.
>
> Zero cloud accounts, zero telemetry, zero paid API keys, and zero source code leaves your machine:
> - **3.97M offline OSV CVEs** synced once into local SQLite (`<5ms` lookups afterward)
> - **Full `git log` secret scanning** (catches keys committed & deleted months ago) + **Dockerfile / Compose / K8s / Terraform hardening**
> - **AI-repo firewall** (Trojan Source hidden Unicode, `.cursorrules` / `CLAUDE.md` / `.mcp.json` poisoning, offline typosquatting)
> - **Bundled Ruff + AST-verified `--fix`** with automatic before/after proof
> - **Outputs:** Standalone single-file offline `report.html`, **CycloneDX 1.5 SBOM**, **OASIS SARIF 2.1.0**, 7 Markdown docs, plus an optional FastAPI + React + SQLite dashboard
> - Benchmarked transparently against **OWASP PyGoat**, **`psf/requests`**, and **`pallets/flask`** (`docs/BENCHMARKS.md`)
>
> Repo: https://github.com/flyguy21598-gif/project-forge
> Live CI-generated showcase & sample offline HTML report: https://flyguy21598-gif.github.io/project-forge/

---

## 4. PyPI One-Time Setup (Trusted Publishing — Zero API Tokens!)

1. Sign up / log in at **https://pypi.org/manage/account/publishing/** (free account).
2. Under **"Add a new pending publisher"**, enter these exact 4 values:
   - **PyPI Project Name:** `project-forge-cli`
   - **Owner:** `flyguy21598-gif`
   - **Repository name:** `project-forge`
   - **Workflow name:** `pypi-publish.yml`
   - **Environment name:** `pypi`
3. Click **Add**, then go to GitHub Actions → **"Publish to PyPI (Trusted Publisher OIDC)"** → **"Run workflow"** (and every future GitHub Release publishes automatically!).
4. Once published, anyone on Earth can install with:
   ```bash
   pip install project-forge-cli
   # or zero-install via uv:
   uvx --from project-forge-cli forge check .
   ```
