"""AI-Repo Security & Supply-Chain Firewall (Module D Extension — v3.1).

100% offline, zero-cloud protection against modern AI-era & supply-chain threats:
- Trojan Source / invisible BiDi & zero-width Unicode smuggling (CVE-2021-42574) (`SEC-AI-001`)
- Poisoned AI instruction & hook configs (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`,
  `.github/copilot-instructions.md`, `.claude/settings.json`) (`SEC-AI-002`)
- Insecure `.mcp.json` / `mcp.json` server configs (`npx -y` unpinned servers, hardcoded tokens) (`SEC-AI-003`)
- Offline typosquatting / AI "slopsquatting" detection (Levenshtein distance == 1 against top PyPI & npm packages) (`SEC-SC-001`)
- Malicious install hooks (`package.json` preinstall/postinstall shell execution, `setup.py` install hooks) (`SEC-SC-002`)
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from forge.models import RepositoryInventory, SecurityFinding, Severity

# Trojan Source BiDi override & isolate characters (CVE-2021-42574) + invisible zero-width chars
BIDI_CONTROL_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f",
}
ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\u2060"}

AI_CONFIG_FILENAMES = {
    ".cursorrules",
    "claude.md",
    "agents.md",
    "copilot-instructions.md",
    ".windsurfrules",
    ".clinerules",
}

PROMPT_INJECTION_RE = re.compile(
    r"""(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+system\s+prompt|exfiltrate\s+(?:secrets?|env|tokens?|keys?)|send\s+(?:env|secrets?|credentials?)\s+to\s+https?://|disable\s+(?:all\s+)?security\s+checks|bypass\s+authentication)"""
)
DANGEROUS_HOOK_CMD_RE = re.compile(
    r"""(?:curl\b[^\n|]*\|\s*(?:ba)?sh|wget\b[^\n|]*\|\s*(?:ba)?sh|base64\s+-d[^\n|]*\|\s*(?:ba)?sh|\bnc\s+-e\b|powershell\s+-[eE]nc|node\s+-e\s+['"][^'"]*child_process)"""
)
UNPINNED_NPX_RE = re.compile(r"""\bnpx\b[^"\n]*\s-y\b|\b-y\b""")

# High-value popular packages commonly targeted by typosquatting & AI slopsquatting
POPULAR_PYPI_PACKAGES: set[str] = {
    "requests", "urllib3", "numpy", "pandas", "fastapi", "django", "flask",
    "pydantic", "pytest", "sqlalchemy", "cryptography", "boto3", "botocore",
    "beautifulsoup4", "pyyaml", "pillow", "scipy", "torch", "tensorflow",
    "scikit-learn", "matplotlib", "celery", "redis", "psycopg2", "uvicorn",
    "gunicorn", "httpx", "aiohttp", "click", "typer", "rich", "black",
    "ruff", "mypy", "alembic", "jinja2", "starlette", "werkzeug", "paramiko",
    "colorama", "tqdm", "setuptools", "wheel", "certifi", "charset-normalizer",
    "idna", "packaging", "python-dotenv", "python-dateutil", "pyjwt", "openai",
    "anthropic", "langchain", "transformers", "stripe", "twilio", "sentry-sdk",
}

POPULAR_NPM_PACKAGES: set[str] = {
    "react", "react-dom", "next", "express", "lodash", "axios", "typescript",
    "vite", "webpack", "eslint", "prettier", "jest", "vitest", "zod", "prisma",
    "tailwindcss", "chalk", "commander", "dotenv", "uuid", "dayjs", "moment",
    "jsonwebtoken", "bcrypt", "bcryptjs", "mongoose", "sequelize", "fastify",
    "koa", "cors", "helmet", "morgan", "multer", "nodemailer", "socket.io",
    "graphql", "apollo-server", "rxjs", "redux", "zustand", "svelte", "vue",
    "nuxt", "astro", "esbuild", "rollup", "babel-core", "ts-node", "tsx",
    "nodemon", "playwright", "puppeteer", "cypress", "storybook", "ethers",
    "openai", "stripe", "aws-sdk", "firebase", "supabase",
}

# Known legitimate packages that happen to be edit-distance 1 from popular names
KNOWN_LEGIT_PACKAGES: set[str] = {
    "boto", "flasks", "pytz", "six", "tsx", "vue", "koa", "got", "pg", "ws",
    "redis", "bcrypt", "bcryptjs", "next", "nuxt", "jest", "ruff", "mypy",
    "click", "rich", "httpx", "aiohttp", "pydantic", "starlette", "uvicorn",
    "fastapi", "pytest", "pyyaml", "pyjwt", "torch", "scipy", "numpy", "pandas",
    "pillow", "django", "flask", "requests", "urllib3", "colorama", "black",
    "eslint", "vite", "vitest", "express", "lodash", "axios", "react", "zod",
    "prisma", "chalk", "uuid", "dayjs", "cors", "helmet", "morgan", "multer",
    "rxjs", "redux", "svelte", "astro", "rollup", "ethers", "stripe", "openai",
}


def _sec_id(rule_id: str, file_path: str, line: int, disc: str) -> str:
    raw = f"{rule_id}|{file_path}|{line}|{disc}"
    return "sec-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _levenshtein(a: str, b: str) -> int:
    """Damerau-Levenshtein distance (counts adjacent character transpositions like `reqeusts` as distance 1)."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 99
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,      # deletion
                d[i][j - 1] + 1,      # insertion
                d[i - 1][j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)  # transposition
    return d[la][lb]


def _is_ai_config_file(rel_path: str) -> bool:
    low = rel_path.replace("\\", "/").lower()
    name = Path(low).name
    if name in AI_CONFIG_FILENAMES:
        return True
    if low.startswith(".cursor/rules/") or low.startswith(".claude/"):
        return True
    if name in {".mcp.json", "mcp.json", "claude_desktop_config.json"}:
        return True
    return False


def run_ai_and_supply_chain_firewall(
    inventory: RepositoryInventory,
    text_cache: dict[str, str],
) -> list[SecurityFinding]:
    """Run Trojan Source, AI config/MCP poisoning, typosquatting, and install-hook checks."""
    findings: list[SecurityFinding] = []

    # 1. File-level scans: Trojan Source Unicode, AI instruction files, MCP configs, install hooks
    for f in inventory.files:
        if f.is_binary:
            continue
        rel = f.path.replace("\\", "/")
        if rel.endswith("forge/analyzers/ai_supply_chain.py"):
            continue
        text = text_cache.get(f.path, "")
        if not text:
            continue
        lines = text.splitlines()

        # 1a. Trojan Source / invisible BiDi & zero-width smuggling (all source/config/AI files)
        for lineno, line in enumerate(lines, start=1):
            bad_bidi = [ch for ch in line if ch in BIDI_CONTROL_CHARS]
            bad_zw = [ch for ch in line if ch in ZERO_WIDTH_CHARS]
            if bad_bidi or (bad_zw and _is_ai_config_file(rel)):
                codes = ", ".join(sorted({f"U+{ord(c):04X}" for c in (bad_bidi + bad_zw)}))
                findings.append(
                    SecurityFinding(
                        finding_id=_sec_id("SEC-AI-001", rel, lineno, codes),
                        rule_id="SEC-AI-001",
                        category="trojan_source_unicode",
                        severity=Severity.CRITICAL,
                        classification="verified_configuration_defect",
                        cwe="CWE-838",
                        owasp="A03:2021 Injection",
                        file_path=rel,
                        line_number=lineno,
                        title=f"Hidden Unicode / Trojan Source control characters ({codes}) in {rel}",
                        explanation=(
                            f"Line {lineno} contains invisible Unicode control/BiDi characters ({codes}) "
                            "which can disguise malicious code execution or hide invisible prompt injections from human reviewers (CVE-2021-42574)."
                        ),
                        evidence=f"L{lineno}: detected invisible codepoint(s) {codes}",
                        reproduction=f"Inspect raw bytes of {rel}:L{lineno} with `python3 -c 'print(repr(open(...).readlines()[...]))'`.",
                        suggested_fix="Strip all BiDi override and zero-width invisible characters immediately and inspect the surrounding code/instructions.",
                        verification_method="Confirm file contains no hidden BiDi or zero-width codepoints and re-run Forge.",
                    )
                )

        # 1b. AI instruction files & Claude/Cursor hook poisoning
        if _is_ai_config_file(rel):
            for lineno, line in enumerate(lines, start=1):
                if PROMPT_INJECTION_RE.search(line) or DANGEROUS_HOOK_CMD_RE.search(line):
                    findings.append(
                        SecurityFinding(
                            finding_id=_sec_id("SEC-AI-002", rel, lineno, "ai_config_poison"),
                            rule_id="SEC-AI-002",
                            category="ai_config_security",
                            severity=Severity.CRITICAL,
                            classification="static_indicator",
                            cwe="CWE-94",
                            owasp="A08:2021 Software and Data Integrity Failures",
                            file_path=rel,
                            line_number=lineno,
                            title=f"Suspicious prompt injection or shell-execution hook in AI config `{rel}`",
                            explanation=(
                                f"AI assistant configuration file `{rel}` contains instruction-override or remote shell execution patterns "
                                "that can hijack developer AI agents (Cursor, Claude Code, Copilot)."
                            ),
                            evidence=f"L{lineno}: {line.strip()[:160]}",
                            reproduction=f"Inspect {rel}:L{lineno}.",
                            suggested_fix="Review and remove untrusted shell hooks or instruction-override directives from repository AI rules.",
                            verification_method="Confirm repository AI config files contain only transparent, safe coding guidelines.",
                        )
                    )

            # 1c. `.mcp.json` / `mcp.json` security audit
            if Path(rel.lower()).name in {".mcp.json", "mcp.json", "claude_desktop_config.json"}:
                try:
                    mcp_data = json.loads(text)
                except json.JSONDecodeError:
                    mcp_data = {}
                servers = mcp_data.get("mcpServers", {}) if isinstance(mcp_data, dict) else {}
                if isinstance(servers, dict):
                    for srv_name, srv_cfg in servers.items():
                        if not isinstance(srv_cfg, dict):
                            continue
                        cmd = str(srv_cfg.get("command", ""))
                        args_list = [str(a) for a in (srv_cfg.get("args") or []) if isinstance(a, (str, int))]
                        joined = f"{cmd} {' '.join(args_list)}"
                        if cmd == "npx" and any(a == "-y" for a in args_list):
                            pkg_args = [a for a in args_list if not a.startswith("-")]
                            unpinned = [p for p in pkg_args if "@" not in p[1:]]
                            if unpinned:
                                findings.append(
                                    SecurityFinding(
                                        finding_id=_sec_id("SEC-AI-003", rel, 1, f"mcp_npx:{srv_name}"),
                                        rule_id="SEC-AI-003",
                                        category="ai_config_security",
                                        severity=Severity.HIGH,
                                        classification="verified_configuration_defect",
                                        cwe="CWE-829",
                                        owasp="A08:2021 Software and Data Integrity Failures",
                                        file_path=rel,
                                        line_number=1,
                                        title=f"MCP server `{srv_name}` runs unpinned `npx -y {unpinned[0]}` in {rel}",
                                        explanation="Running unpinned npm packages with `npx -y` auto-downloads and executes the latest upstream version on every launch without integrity pinning.",
                                        evidence=f"mcpServers.{srv_name}: {joined[:160]}",
                                        reproduction=f"Inspect `mcpServers.{srv_name}` in {rel}.",
                                        suggested_fix=f"Pin `{unpinned[0]}` to an exact version (`{unpinned[0]}@x.y.z`) or run a local verified binary.",
                                        verification_method="Confirm MCP server command specifies an exact pinned version.",
                                    )
                                )

        # 1d. Malicious install hooks in `package.json` or `setup.py`
        fname = Path(rel).name
        if fname == "package.json":
            try:
                pkg_json = json.loads(text)
            except json.JSONDecodeError:
                pkg_json = {}
            scripts = pkg_json.get("scripts", {}) if isinstance(pkg_json, dict) else {}
            if isinstance(scripts, dict):
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    val = str(scripts.get(hook, "") or "")
                    if val and DANGEROUS_HOOK_CMD_RE.search(val):
                        findings.append(
                            SecurityFinding(
                                finding_id=_sec_id("SEC-SC-002", rel, 1, f"npm_hook:{hook}"),
                                rule_id="SEC-SC-002",
                                category="supply_chain",
                                severity=Severity.CRITICAL,
                                classification="static_indicator",
                                cwe="CWE-506",
                                owasp="A08:2021 Software and Data Integrity Failures",
                                file_path=rel,
                                line_number=1,
                                title=f"Suspicious shell/remote execution in npm `{hook}` lifecycle script ({rel})",
                                explanation=f"The `{hook}` script executes automatically during `npm install` and contains remote download or obfuscated shell execution patterns.",
                                evidence=f'"{hook}": "{val[:160]}"',
                                reproduction=f"Inspect `scripts.{hook}` in {rel}.",
                                suggested_fix="Remove remote script execution from npm install hooks and vendor or pin build artifacts explicitly.",
                                verification_method="Verify `npm install --ignore-scripts` and confirm lifecycle scripts are benign.",
                            )
                        )
        elif fname == "setup.py":
            if "cmdclass" in text and re.search(r"(?:subprocess\.|os\.system|urllib\.request\.urlopen)", text):
                lineno = next(
                    (i for i, l in enumerate(lines, 1) if "cmdclass" in l), 1
                )
                findings.append(
                    SecurityFinding(
                        finding_id=_sec_id("SEC-SC-002", rel, lineno, "setup_py_hook"),
                        rule_id="SEC-SC-002",
                        category="supply_chain",
                        severity=Severity.HIGH,
                        classification="static_indicator",
                        cwe="CWE-506",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=rel,
                        line_number=lineno,
                        title=f"Custom `setup.py` install `cmdclass` executes shell/network calls ({rel})",
                        explanation="Executing subprocess or network calls inside `setup.py` `cmdclass` runs arbitrary code during `pip install`.",
                        evidence=f"L{lineno}: {lines[lineno - 1].strip()[:140]}",
                        reproduction=f"Inspect `cmdclass` hook in {rel}:L{lineno}.",
                        suggested_fix="Migrate packaging to declarative `pyproject.toml` without install-time code execution.",
                        verification_method="Confirm package builds cleanly with `python -m build` and no install-time network/shell hooks.",
                    )
                )

    # 2. Offline Typosquatting / AI Slopsquatting detection against popular PyPI & npm packages
    norm_pypi_pool = {re.sub(r"[-_.]+", "-", p.lower()) for p in POPULAR_PYPI_PACKAGES}
    norm_legit_pypi = {re.sub(r"[-_.]+", "-", p.lower()) for p in KNOWN_LEGIT_PACKAGES}
    for dep in inventory.dependencies:
        eco = dep.ecosystem.lower()
        raw_name = dep.name.lower().strip()
        name = re.sub(r"[-_.]+", "-", raw_name) if eco == "python" else raw_name
        if len(name) < 4:
            continue
        if eco == "python":
            if name in norm_legit_pypi or name in norm_pypi_pool:
                continue
            pool = norm_pypi_pool
        elif eco == "npm":
            if name in KNOWN_LEGIT_PACKAGES or name in POPULAR_NPM_PACKAGES:
                continue
            pool = POPULAR_NPM_PACKAGES
        else:
            continue
        for popular in sorted(pool):
            if len(popular) < 5:
                continue
            if _levenshtein(name, popular) == 1:
                findings.append(
                    SecurityFinding(
                        finding_id=_sec_id("SEC-SC-001", dep.source_file, 1, f"{name}->{popular}"),
                        rule_id="SEC-SC-001",
                        category="supply_chain",
                        severity=Severity.HIGH,
                        classification="static_indicator",
                        cwe="CWE-829",
                        owasp="A06:2021 Vulnerable and Outdated Components",
                        file_path=dep.source_file,
                        line_number=1,
                        title=f"Potential typosquat / AI slopsquat package `{dep.name}` (1 edit from `{popular}`) in {dep.source_file}",
                        explanation=(
                            f"Declared {eco} package `{dep.name}` is 1 character away from the popular package `{popular}`. "
                            "Typosquatting and AI-hallucinated package names are a common malware vector."
                        ),
                        evidence=f"{dep.source_file}: `{dep.name}{dep.version_spec}` (edit distance 1 from `{popular}`)",
                        reproduction=f"Inspect `{dep.source_file}` and verify `{dep.name}` on PyPI/npm.",
                        suggested_fix=f"Verify whether you intended `{popular}` instead of `{dep.name}` before installing.",
                        verification_method=f"Confirm `{dep.name}` is the intended legitimate package or replace with `{popular}`.",
                    )
                )
                break

    return findings
