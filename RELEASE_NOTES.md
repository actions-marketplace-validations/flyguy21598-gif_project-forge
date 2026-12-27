# Release Notes — PROJECT FORGE

## v3.1.1 (2026-12-27)

Real-world precision hardening driven by live third-party benchmarking against **OWASP PyGoat**, **`psf/requests`**, and **`pallets/flask`** using our live **3,971,099-advisory offline OSV SQLite DB**:

### Fixes & Reproducible Benchmarks

- **95.5% Security False-Positive Reduction on `psf/requests` (`22 → 1`) & 62.0% Diagnostic Reduction on `pallets/flask` (`179 → 68`) while preserving 100% OWASP PyGoat recall (`870 / 870`):**
  - Fixed PEP 503 canonical package normalization (`charset_normalizer` == `charset-normalizer`) in [`ai_supply_chain.py`](backend/forge/analyzers/ai_supply_chain.py).
  - Fixed nested `try/except ImportError` optional import guarding and skipped Sphinx `docs/`, standalone `examples/`, and `setup.py` build-backend import false positives in [`diagnostics.py`](backend/forge/analyzers/diagnostics.py).
  - Reclassified `DIAG-DEP-004` (declared dep not installed in Forge's venv) to `INFO` `static_indicator`.
  - Scoped test-fixture `tests/certs/*.key`, test `pickle.loads()`, test `verify=False`, and client-side `CookieJar.set_cookie()` out of production alerts in [`security.py`](backend/forge/analyzers/security.py).
- **Published Independently Reproducible Third-Party Benchmarks & Schema Validators:**
  - Added [`scripts/run_benchmarks.py`](scripts/run_benchmarks.py) and [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) validating **OASIS SARIF 2.1.0**, **CycloneDX 1.5 SBOM**, real third-party CVE detection, and honest speed comparison against standalone Ruff.
- **Verification:** **45 / 45 automated pytest tests passing** (`./run-tests.sh`), 0 security findings on self-analysis.

---

## v3.1.0 (2026-12-27)

Major security, infrastructure, supply-chain, SBOM, and codebase-intelligence expansion absorbing 6 high-impact capabilities 100% locally & offline:

### New Capabilities

1. **Codebase Blast-Radius & Impact Graph (`forge impact` + MCP `forge_blast_radius`):**
   - Added [`impact_graph.py`](backend/forge/analyzers/impact_graph.py) constructing a static local import graph across Python, TypeScript/JavaScript, and Rust to compute direct/transitive dependents, **exact minimal test files to run**, and circular import cycles.
2. **AI-Repo & Supply-Chain Firewall ([`ai_supply_chain.py`](backend/forge/analyzers/ai_supply_chain.py)):**
   - Detects **Trojan Source** hidden BiDi / zero-width Unicode smuggling (`CVE-2021-42574`, `SEC-AI-001`), prompt-injection & malicious shell hooks in `.cursorrules` / `CLAUDE.md` / `AGENTS.md` / `.claude/` (`SEC-AI-002`), unpinned `npx -y` servers in `.mcp.json` (`SEC-AI-003`), **offline typosquatting / AI slopsquatting** against popular PyPI/npm packages (`SEC-SC-001`), and malicious `package.json` / `setup.py` install hooks (`SEC-SC-002`).
3. **Dockerfile, Docker Compose, Kubernetes & Terraform Hardening ([`iac_security.py`](backend/forge/analyzers/iac_security.py)):**
   - Zero-dependency IaC security rules (`SEC-IAC-001`–`SEC-IAC-011`) catching root containers, `:latest`/unpinned base images, secrets in `ENV`/`ARG`, `curl | sh`, `chmod 777`, `privileged: true` / `hostNetwork: true`, `/var/run/docker.sock` mounts, `0.0.0.0` DB ports, public S3 ACLs, `0.0.0.0/0` SSH/RDP ingress, and unencrypted storage.
4. **CycloneDX 1.5 SBOM Export & Copyleft License Compliance ([`sbom.py`](backend/forge/reporting/sbom.py)):**
   - Added `forge export <run_id> --format cyclonedx`, `GET /api/runs/{run_id}/export/cyclonedx`, and automatic `sbom.cdx.json` generation with Package URLs (`purl`) and linked CVEs, plus `DIAG-LIC-001` flagging strong copyleft (`GPL`/`AGPL`) lockfile dependencies inside permissive repos.
5. **Dead-Dependency & Unused-Package Detector ([`dead_deps.py`](backend/forge/analyzers/dead_deps.py)):**
   - Flags declared runtime dependencies in `requirements.txt` and `package.json` with zero static import references (`DIAG-DEP-UNUSED-001`).
6. **Git Commit Churn Hotspots & Bus-Factor Risk Map (`forge hotspots` + MCP `forge_hotspots`):**
   - Added [`hotspots.py`](backend/forge/analyzers/hotspots.py) cross-referencing local `git log --numstat` churn, author concentration (`Bus Factor = 1`), and findings into a 0–100 hotspot risk ranking.

### Verification

- **44 / 44 automated pytest tests passing** (`./run-tests.sh` including React/TypeScript Vite production build + `tests/test_v31_capabilities.py`), live `forge impact` (164 files / 195 edges), live `forge hotspots`, bundled `ruff 0.8.4`, and self-analysis passing with **0 security findings**.

---

## v3.0.0 (2026-12-27)

Major developer-workflow release repositioning PROJECT FORGE as a **zero-noise deterministic verifier, AST-verified auto-fixer, and local MCP server** for GitHub PRs, terminals, and AI coding agents — resolving issues #19, #20, and #21:

### New Capabilities

- **Zero-Noise `forge check` + `--changed-only` Git Diff Mode (Closes #19):**
  - New fast developer command `forge check` defaults to high-signal **confirmed defects & security findings** (tucking heuristics behind `--strict`).
  - `--changed-only` / `--base-ref` scopes findings to git-modified files for zero-noise Pull Request gates.
- **PR & AI-Code Guardrails + Git-History Secret Scanning ([`pr_guard.py`](backend/forge/analyzers/pr_guard.py)):**
  - **Test tampering detection:** catches deleted test files (`GUARD-TEST-001`), newly added skip/ignore markers (`GUARD-TEST-002`), and net removed assertions (`GUARD-TEST-003`) in git diffs.
  - **GitHub Actions CI security escalation checks:** detects `pull_request_target` + PR head checkout (`SEC-CI-001`), `permissions: write-all` (`SEC-CI-002`), `curl | bash` (`SEC-CI-003`), and unpinned third-party `@main` actions (`SEC-CI-004`).
  - **Git-history secret scanning (`--git-history`):** scans recent git commit diffs with redacted API-key patterns + Shannon entropy checks (`SEC-GIT-001`, `SEC-GIT-002`).
- **Inline GitHub Pull Request Review Annotations (Closes #21):**
  - Added `--github-annotations` and `forge export --format github-annotations` emitting escaped `::error` / `::warning` workflow commands directly on PR diffs.
- **200,000+ Free Offline OSV CVEs Out of the Box ([`osv_sync.py`](backend/forge/analyzers/osv_sync.py) + [`advisory-db.yml`](.github/workflows/advisory-db.yml)):**
  - Added `forge advisories sync --prebuilt` (downloads weekly CI-built compressed SQLite advisory DB from the rolling `advisory-db` GitHub Release) and `forge advisories sync --ecosystems ...` (direct free OSV.dev bulk feeds), plus opt-in `--osv-live` batch lookup (manifest versions only, never source code).
  - Upgraded [`sqlite_store.py`](backend/forge/storage/sqlite_store.py) with `<5ms` indexed `(ecosystem, package_name)` lookups and fast `ATTACH DATABASE` bulk merging.
- **Deterministic AST-Verified Auto-Fix + Post-Fix Proof ([`autofix.py`](backend/forge/engine/autofix.py)):**
  - Added `forge check --fix` / `--dry-run` safely patching Python bare `except:`, unsafe `yaml.load()`, `verify=False`, unused single-symbol Python/Go imports, and JS/TS `debugger;` statements (re-parsed via `ast.parse` before writing), followed by automatic before/after verification proving zero regressions.
- **Zero-Dependency Local MCP Server ([`mcp_server.py`](backend/forge/mcp_server.py)):**
  - Added `forge mcp` implementing JSON-RPC 2.0 over stdio exposing `forge_check`, `forge_autofix`, `forge_run_tests`, `forge_compare_runs`, and `forge_advisory_status` for Claude Code, Cursor, Codex, and Antigravity.
- **Native Tool Federation ([`federation.py`](backend/forge/analyzers/federation.py)):**
  - Added `--federate` automatically orchestrating installed `ruff`, `go vet`, and `trivy`, deduplicating results into Forge's unified 6-field evidence model, SARIF 2.1.0, and PR annotations.
- **Rust Static Diagnostics Analyzer (Closes #20):**
  - Added [`rust_diagnostics.py`](backend/forge/analyzers/rust_diagnostics.py) detecting undocumented `unsafe { ... }` blocks (`DIAG-RS-UNSAFE-001`), library `.unwrap()`/`.expect()` (`DIAG-RS-PANIC-001`), and leftover `todo!()`/`unimplemented!()` (`DIAG-RS-TODO-001`).
- **Bundled Ruff (`ruff==0.8.4`) + Full Git-History Gitleaks-Grade Secrets:**
  - Bundled MIT-licensed `ruff==0.8.4` directly in `pyproject.toml` and `requirements.txt` so every install gets **800+ Python rules + 10ms Rust auto-fix** automatically inside `forge check` and `forge check --fix`.
  - Expanded `security.py` to **22+ Gitleaks-grade provider token & private-key detectors** and removed the 50-commit cap on `--git-history` so the entire git commit log is scanned by default.

### Verification

- **39 / 39 automated pytest tests passing** (`./run-tests.sh` including React/TypeScript Vite production build + `tests/test_v30_capabilities.py`), live bundled `ruff 0.8.4` federation verified, and self-analysis passes with **0 security findings**.

---

## v2.1.0 (2026-12-25)

Multi-language expansion (Go & Rust), standalone zero-dependency offline HTML reports, and transparent competitive positioning resolving issues #15, #16, and #17:

### New Capabilities

- **Standalone Offline HTML Engineering Report Export (Closes #15):**
  - Added [`backend/forge/reporting/html_report.py`](backend/forge/reporting/html_report.py) rendering a single zero-dependency, self-contained HTML report with embedded Health Score SVG badge, interactive client-side severity filtering (`all`, `critical`, `high`, `medium`, `low`), 6-field diagnostic & security cards, explicit non-pentest disclaimer, test laboratory results, time-savings breakdown, and SHA-256 reproducibility footer.
  - Exposed via `GET /api/runs/{run_id}/export/html`, CLI `forge export <run_id> --format html --out report.html`, automatic `report.html` output in `--output-dir` (now published live on GitHub Pages), and an **"Export Offline HTML Report"** button in the web dashboard.
- **Go Static Diagnostics & TLS Security Inspection (Closes #16):**
  - Added [`backend/forge/analyzers/go_diagnostics.py`](backend/forge/analyzers/go_diagnostics.py) detecting empty `if err != nil {}` error-swallowing blocks (`DIAG-GO-ERR-002`), discarded error returns via `_` on critical stdlib/DB calls (`DIAG-GO-ERR-001`), library `panic()` calls in non-main packages (`DIAG-GO-RUNTIME-001`), `http.ListenAndServe` without timeouts (`DIAG-GO-PERF-001`), and unused Go imports (`DIAG-GO-DEAD-001`).
  - Extended [`backend/forge/analyzers/security.py`](backend/forge/analyzers/security.py) (`SEC-CFG-002`) to detect Go TLS verification bypasses (`InsecureSkipVerify: true`).
- **Rust `Cargo.toml` Dependency Parser & `cargo test` Lab Support (Closes #17):**
  - Added stdlib `tomllib` `Cargo.toml` parser in [`backend/forge/analyzers/repository.py`](backend/forge/analyzers/repository.py) covering `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` — automatically feeding Rust crates into built-in and OSV offline CVE matching (e.g., `openssl < 0.10.64` → `CVE-2024-0727`).
  - Added Rust `#[test]` / `#[tokio::test]` discovery, `parse_cargo_test_output()` (stable line format + JSON events), and consent-gated `cargo test` execution in [`backend/forge/testing/lab.py`](backend/forge/testing/lab.py).
- **Honest Competitive Positioning:**
  - Added [`docs/COMPARISON.md`](docs/COMPARISON.md) detailing side-by-side differences and honest trade-offs versus SonarQube/SonarCloud, Semgrep, Snyk, CLI linters (Ruff/Bandit/ESLint), and Cloud AI code reviewers.
- **Security False-Positive Hardening:**
  - Guarded code/config security rules (`SEC-CRED-001`, `SEC-CFG-001/002/003`) against firing on prose documentation files (`.md`, `.rst`, `.txt`) while keeping exposed API key scanning active everywhere.

### Verification

- **33 / 33 automated pytest tests passing** (`./run-tests.sh` including React/TypeScript Vite production build + `tests/test_v21_capabilities.py`), and self-analysis (`forge inspect . --config forge.self.json --fail-on critical`) passes with **0 security findings**.

---

## v2.0.0 (2026-12-25)

Major multi-language, security intelligence, CI verification, and developer-experience release resolving issues #1, #2, #3, and #4:

### New Capabilities

- **Offline OSV Vulnerability Importer & Expanded Multi-Ecosystem CVE Database (Closes #1):**
  - Expanded built-in offline CVE coverage to **29+ curated advisories** across **Python, npm, Go, and Rust**.
  - Added standard [OSV JSON](https://ossf.github.io/osv-schema/) offline importer persisted in SQLite (`forge advisories import <file-or-dir>`, `forge advisories list`, `forge advisories clear`, and `POST/GET/DELETE /api/advisories`).
- **TypeScript & JavaScript Static Diagnostics Engine (Closes #2):**
  - Added [`backend/forge/analyzers/js_diagnostics.py`](backend/forge/analyzers/js_diagnostics.py) detecting broken relative ES/CommonJS imports, undeclared npm dependencies missing from `package.json`, empty `catch {}` blocks, leftover `debugger` statements, and unused named ES imports across `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`.
- **Structured Multi-Language Test Lab Parsers (Closes #3):**
  - Added live `node --test` TAP execution & structured per-test parser, Vitest (`--reporter=json`) & Jest (`--json`) parsers, and Go (`go test -json`) structured test-event parsing with failure categorization and targeted failed-test re-runs.
- **GitHub Pull Request Markdown Verification Summary (Closes #4):**
  - Added `forge compare <base> <target> --markdown-summary`, `GET /api/compare/markdown`, and an interactive **"Show / Copy GitHub PR Markdown Summary"** panel inside the web dashboard's History & Compare tab.
- **Deterministic Engineering Health Score & SVG Shield Badge:**
  - Transparent 0–100 score and `A+`–`F` grade with capped, itemized deductions, downloadable SVG shield badge (`GET /api/runs/{run_id}/badge.svg`, `forge export --format badge`), and live dashboard rendering.
- **Zero-Friction Distribution:**
  - `.pre-commit-hooks.yaml`, reusable `action.yml` with SARIF 2.1.0, GHCR container images (`ghcr.io/flyguy21598-gif/project-forge`), direct wheel/sdist GitHub Release downloads, and live self-updating GitHub Pages showcase with CI-generated sample reports.

### Verification

- **30 / 30 automated pytest tests passing** (`./run-tests.sh`), including live Python `pytest` and live Node.js `node --test` execution, OSV import/match end-to-end, JS/TS planted defect validation, SARIF 2.1.0, SVG badge, PR Markdown summary, and self-analysis.

---

## v1.0.0 (2026-12-23)

Initial release delivering Modules A–I (Repository Intelligence, Python AST Diagnostics, Consent-Gated Testing Laboratory, Static Security Inspection, Engineering Time Savings, 7 Auto-Generated Markdown Reports, Reproducibility & JSON/CSV Exports, React/TypeScript Dashboard, and CLI).
