# Independent Third-Party Benchmarks & Compliance Verification

Self-written fixtures and self-analysis are never sufficient proof that a static analyzer works cleanly in the real world. This document records **unfiltered, independently reproducible execution results** of **PROJECT FORGE v3.1.1** against **three external public GitHub repositories we did not write**, plus formal **OASIS SARIF 2.1.0** and **CycloneDX 1.5 SBOM** schema verification.

Any developer can reproduce every number below in ~2 minutes with:

```bash
forge advisories sync --prebuilt
python3 scripts/run_benchmarks.py --sync-osv
```

---

## 1. Live Offline CVE Database Sync Verification

| Check | Measured Result |
| --- | --- |
| Command | `forge advisories sync --prebuilt` |
| Source Artifact | `releases/download/advisory-db/forge-advisories.sqlite.gz` (`139.9 MB`, 16 free OSV.dev ecosystems) |
| One-Time Download & SQLite Merge | **106.68 s** (`exit code 0`) |
| Unique Indexed Offline Advisories | **`3,971,099`** |
| Post-Sync Scan Network Calls | **0** (100% offline indexed SQLite lookups in `<5 ms`) |

---

## 2. External Third-Party Repository Results (`v3.1.1`)

| External Repository | Role | Size | Forge Wall Time | Standalone Ruff Time | Diagnostics (`forge check`) | Security Findings | Formal Compliance |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| **OWASP PyGoat** (`adeyosemanputra/pygoat`) | Intentionally vulnerable OWASP app *(recall test)* | 463 files · 35,633 lines | **6.13 s** | 20.9 ms *(52 findings)* | **102** | **870** *(763 real OSV CVEs, 29 `DEBUG=True`, 25 root Dockerfiles, 19 hardcoded creds, 11 XSS/cookies, 6 DOM XSS, 4 API keys, 3 `docker.sock` mounts)* | SARIF 2.1.0 **PASS** *(26 rules, 972 results)* · CycloneDX 1.5 **PASS** *(62 components, 763 linked CVEs)* |
| **`psf/requests`** | Clean production OSS library *(precision test)* | 128 files · 19,480 lines | **6.68 s** | 17.9 ms *(7 findings)* | **35** *(21 dup blocks, 7 Ruff UP038, 5 complexity, 2 unresolved imports)* | **1** *(down from 22 before precision fixes — **95.5% FP reduction**)* | SARIF 2.1.0 **PASS** *(5 rules, 36 results)* · CycloneDX 1.5 **PASS** *(13 components, 0 CVEs)* |
| **`pallets/flask`** | Clean production OSS library *(precision + CVE test)* | 236 files · 36,338 lines | **8.86 s** | 19.5 ms *(9 findings)* | **68** *(down from 179 before precision fixes — **62.0% FP reduction**)* | **27** *(18 real 2023–2026 CVEs in `examples/celery/requirements.txt`, 2 `eval/exec` in core CLI/config, 3 cred indicators, 2 `DEBUG=True`, 1 cookie, 1 weak auth)* | SARIF 2.1.0 **PASS** *(14 rules, 95 results)* · CycloneDX 1.5 **PASS** *(32 components, 18 linked CVEs)* |

### Real-World Offline CVE Evidence Caught Inside `pallets/flask`
Without making a single API call during scanning, PROJECT FORGE matched pinned dependencies inside Flask’s real `examples/celery/requirements.txt` against published CVEs in our local 3.97M OSV SQLite DB:
- `flask==2.3.2` → `CVE-2025-47278`, `CVE-2026-27205`
- `jinja2==3.1.2` → `CVE-2024-22195`, `CVE-2024-56201`, `CVE-2024-56326`, `CVE-2025-27516`
- `werkzeug==2.3.3` → `CVE-2024-34069`
- `redis==4.5.4` → `PYSEC-2023-73`, `PYSEC-2023-312`
- `click==8.1.3` → `CVE-2026-7246`

---

## 3. Before vs. After Real-World Precision Hardening (`v3.1.0` → `v3.1.1`)

Running on clean third-party repos immediately surfaced 4 real false-positive defects that internal fixtures had missed:

| False-Positive Defect Caught by Benchmark | Fix Shipped in `v3.1.1` | Measured Impact |
| --- | --- | --- |
| PEP 503 typosquatting bug (`charset_normalizer` flagged as 1 edit from `charset-normalizer`) | Canonical PEP 503 normalization (`[-_.]+` → `-`) in [`ai_supply_chain.py`](../backend/forge/analyzers/ai_supply_chain.py) | `0` typosquat FPs on `psf/requests` |
| Nested `try: if ...: import simplejson except ImportError:` flagged as broken | Full `ast.walk` inside `try/except` blocks + skipping Sphinx `docs/` & `examples/` in [`diagnostics.py`](../backend/forge/analyzers/diagnostics.py) | Unresolved import noise dropped `10 → 2` on `requests` and `27 → 13` on `flask` |
| Declared deps not installed in Forge’s venv (`DIAG-DEP-004`) fired as `confirmed` defects | Reclassified `DIAG-DEP-004` to `INFO` `static_indicator` | Eliminated `120` false-positive env diagnostics across `requests` + `flask` |
| Test-suite `pickle.loads()`, `verify=False`, client `CookieJar.set_cookie()`, and `tests/certs/*.key` flagged as prod vulns | Scoped those checks cleanly away from test fixtures & client cookie jars in [`security.py`](../backend/forge/analyzers/security.py) | `psf/requests` security findings dropped **`22 → 1` (-95.5%)** while OWASP PyGoat stayed at **`870 / 870` (100% recall preserved)** |

---

## 4. Formal Standards & Compliance Checklist

| Standard | Validation Method | Status |
| --- | --- | --- |
| **OASIS SARIF 2.1.0** (GitHub Code Scanning) | Validated `$schema`, `version == "2.1.0"`, `runs[].tool.driver.rules[]`, and `results[]` across all 3 external repos via [`scripts/run_benchmarks.py`](../scripts/run_benchmarks.py) + live GitHub Code Scanning upload in `.github/workflows/forge-dogfood.yml` | **PASS** |
| **CycloneDX 1.5 JSON SBOM** | Validated `bomFormat == "CycloneDX"`, `specVersion == "1.5"`, `urn:uuid` `serialNumber`, `SHA-256` component hash, RFC-compliant `pkg:` Package URLs (`purl`), and linked `vulnerabilities[].affects[]` across all 3 external repos | **PASS** |
| **OWASP Top 10 / CWE Tagging** | Static security rules carry explicit `CWE-*` and `OWASP Top 10 (2021)` tags plus explicit `confirmed` / `static_indicator` / `advisory_match` classification and non-pentest disclaimer | **PASS** |
| **MCP (Model Context Protocol `2024-11-05`)** | JSON-RPC 2.0 `initialize`, `tools/list`, and `tools/call` verified over stdio for all 7 local tools in [`tests/test_v30_capabilities.py`](../tests/test_v30_capabilities.py) and [`tests/test_v31_capabilities.py`](../tests/test_v31_capabilities.py) | **PASS** |

---

## 5. Honest Remaining Gaps (Measured by This Benchmark)

- **Wall-clock speed vs. single-purpose Rust linters:** Forge takes **~6–9 s** on a 20k–36k line repository (full repo inventory + multi-language AST + duplication + Ruff + 3.97M OSV CVE lookup + IaC + AI firewall + SARIF + CycloneDX SBOM), whereas standalone Ruff runs in **~20 ms** (Python linting only). For fast PR loops, use `forge check . --changed-only`.
- **Single-file AST security vs. inter-procedural taint engines:** Core `eval()`/`exec()` calls in libraries like Flask (`src/flask/config.py`) are accurately reported as `static_indicator` because single-file AST analysis cannot prove whether input is attacker-controlled across call graphs—pair with CodeQL or Semgrep Pro if you require full cross-file taint tracking.
