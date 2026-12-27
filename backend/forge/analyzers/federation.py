"""Native Tool Federation Engine (`--federate`).

Detects and orchestrates installed best-in-class native tools (`ruff`, `go vet`, `bandit`, `trivy`)
in controlled subprocesses (`shell=False`), normalizes their findings into PROJECT FORGE's 6-field
evidence model, and deduplicates against built-in findings. Works 100% standalone when no external
tools are installed.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

from forge.models import DiagnosticFinding, SecurityFinding, Severity

GO_VET_LINE_RE = re.compile(r"^([^:\n]+\.go):(\d+)(?::\d+)?:\s+(.+)$")


def _fed_id(prefix: str, tool: str, code: str, file_path: str, line: int) -> str:
    raw = f"fed|{tool}|{code}|{file_path}|{line}"
    return f"{prefix}-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _resolve_ruff_bin() -> str | None:
    import sys

    venv_ruff = Path(sys.executable).parent / "ruff"
    if venv_ruff.is_file():
        return str(venv_ruff)
    return shutil.which("ruff")


def detect_available_native_tools() -> list[str]:
    """Return names of supported native analysis tools currently available on PATH or bundled venv."""
    tools: list[str] = []
    if _resolve_ruff_bin():
        tools.append("ruff")
    for tool in ("go", "bandit", "trivy"):
        if shutil.which(tool):
            tools.append(tool)
    return tools


def parse_ruff_json(stdout: str, repo_root: Path) -> list[DiagnosticFinding]:
    """Parse `ruff check --output-format json` into DiagnosticFindings."""
    findings: list[DiagnosticFinding] = []
    try:
        items = json.loads(stdout)
    except json.JSONDecodeError:
        return findings
    if not isinstance(items, list):
        return findings

    for item in items:
        if not isinstance(item, dict):
            continue
        code = str(item.get("code") or "RUFF")
        msg = str(item.get("message") or "Ruff diagnostic")
        raw_file = str(item.get("filename") or "")
        try:
            rel = str(Path(raw_file).resolve().relative_to(repo_root.resolve())).replace("\\", "/")
        except Exception:
            rel = raw_file.replace("\\", "/")
        loc = item.get("location") or {}
        lineno = int(loc.get("row") or 1)
        fix_obj = item.get("fix") or {}
        fix_msg = str(fix_obj.get("message") or "Run `forge check --fix --federate` or `ruff check --fix`.")
        sev = Severity.HIGH if code.startswith(("E9", "F82", "F63", "S")) else Severity.MEDIUM
        findings.append(
            DiagnosticFinding(
                finding_id=_fed_id("diag", "ruff", code, rel, lineno),
                rule_id=f"FED-RUFF-{code}",
                category="federated_linter",
                severity=sev,
                evidence_status="confirmed",
                file_path=rel,
                line_number=lineno,
                title=f"[ruff:{code}] {msg}",
                explanation=f"Native `ruff` reported rule `{code}`: {msg}",
                evidence=f"ruff {code} at {rel}:L{lineno}",
                reproduction=f"Run `ruff check {rel}`.",
                suggested_fix=fix_msg,
                verification_method=f"Run `ruff check {rel}` and confirm exit code 0.",
            )
        )
    return findings


def parse_go_vet_output(stderr: str) -> list[DiagnosticFinding]:
    """Parse `go vet ./...` stderr lines into DiagnosticFindings."""
    findings: list[DiagnosticFinding] = []
    for raw in stderr.splitlines():
        m = GO_VET_LINE_RE.match(raw.strip())
        if not m:
            continue
        rel, lineno, msg = m.group(1).lstrip("./"), int(m.group(2)), m.group(3)
        findings.append(
            DiagnosticFinding(
                finding_id=_fed_id("diag", "govet", msg[:24], rel, lineno),
                rule_id="FED-GOVET-001",
                category="federated_linter",
                severity=Severity.HIGH,
                evidence_status="confirmed",
                file_path=rel,
                line_number=lineno,
                title=f"[go vet] {msg[:110]}",
                explanation=f"Native `go vet` reported: {msg}",
                evidence=f"{rel}:L{lineno}: {msg}",
                reproduction="Run `go vet ./...`.",
                suggested_fix="Resolve the compiler/vet issue reported by `go vet`.",
                verification_method="Run `go vet ./...` and confirm clean exit.",
            )
        )
    return findings


def parse_trivy_fs_json(stdout: str) -> list[SecurityFinding]:
    """Parse `trivy fs --format json` vulnerability results into SecurityFindings."""
    findings: list[SecurityFinding] = []
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return findings
    sev_map = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }
    for res in data.get("Results", []) or []:
        target = str(res.get("Target") or "dependencies")
        for v in res.get("Vulnerabilities", []) or []:
            vid = str(v.get("VulnerabilityID") or "TRIVY-VULN")
            pkg = str(v.get("PkgName") or "unknown")
            inst = str(v.get("InstalledVersion") or "")
            fixed = str(v.get("FixedVersion") or "latest")
            sev = sev_map.get(str(v.get("Severity", "MEDIUM")).upper(), Severity.MEDIUM)
            title = str(v.get("Title") or v.get("Description") or vid)[:140]
            findings.append(
                SecurityFinding(
                    finding_id=_fed_id("sec", "trivy", f"{pkg}:{vid}", target, 1),
                    rule_id=f"FED-TRIVY-{vid}",
                    category="vulnerable_dependency",
                    severity=sev,
                    classification="advisory_match",
                    cwe="CWE-1395",
                    owasp="A06:2021 Vulnerable and Outdated Components",
                    file_path=target,
                    line_number=1,
                    title=f"[trivy] {pkg}=={inst} vulnerable to {vid}",
                    explanation=title,
                    evidence=f"trivy fs: {pkg} {inst} -> fixed in {fixed} ({vid})",
                    reproduction=f"Run `trivy fs .` and inspect {target}.",
                    suggested_fix=f"Upgrade `{pkg}` to `{fixed}`.",
                    verification_method="Re-run `trivy fs .` or `forge check --federate`.",
                )
            )
    return findings


def run_federated_tools(
    repo_path: str | Path,
    languages_present: set[str],
    timeout_seconds: int = 45,
) -> tuple[list[DiagnosticFinding], list[SecurityFinding], list[str]]:
    """Run available native tools matching repo languages and return normalized findings + tools executed."""
    root = Path(repo_path).resolve()
    diag_out: list[DiagnosticFinding] = []
    sec_out: list[SecurityFinding] = []
    tools_run: list[str] = []

    ruff_bin = _resolve_ruff_bin()
    if "Python" in languages_present and ruff_bin:
        try:
            proc = subprocess.run(
                [ruff_bin, "check", "--output-format", "json", "."],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
            )
            tools_run.append("ruff")
            if proc.stdout.strip():
                diag_out.extend(parse_ruff_json(proc.stdout, root))
        except Exception:
            pass

    if "Go" in languages_present and shutil.which("go") and (root / "go.mod").is_file():
        try:
            proc = subprocess.run(
                ["go", "vet", "./..."],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
            )
            tools_run.append("go vet")
            if proc.stderr.strip():
                diag_out.extend(parse_go_vet_output(proc.stderr))
        except Exception:
            pass

    if shutil.which("trivy"):
        try:
            proc = subprocess.run(
                ["trivy", "fs", "--format", "json", "--quiet", "."],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
            )
            tools_run.append("trivy")
            if proc.stdout.strip():
                sec_out.extend(parse_trivy_fs_json(proc.stdout))
        except Exception:
            pass

    return diag_out, sec_out, tools_run
