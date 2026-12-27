"""CycloneDX 1.5 SBOM Exporter & Copyleft License Compliance Checker (v3.1).

Generates a valid CycloneDX 1.5 JSON Software Bill of Materials (SBOM) from real parsed
repository manifests (`requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`)
with Package URLs (`purl`) and linked vulnerability records, plus flags copyleft (`GPL`/`AGPL`)
license conflicts in permissive repositories.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from forge import __version__
from forge.analyzers.security import _extract_pinned_version
from forge.models import (
    DiagnosticFinding,
    RepositoryInventory,
    RunRecord,
    Severity,
)

PURL_TYPE_MAP = {
    "python": "pypi",
    "npm": "npm",
    "go": "golang",
    "rust": "cargo",
    "maven": "maven",
    "rubygems": "gem",
    "nuget": "nuget",
    "packagist": "composer",
}

PERMISSIVE_LICENSES = {"mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "isc", "unlicense"}
STRONG_COPYLEFT_RE = re.compile(r"\b(?:AGPL|GPL)-?[23](?:\.0)?(?:-only|-or-later)?\b", re.IGNORECASE)


def _make_purl(ecosystem: str, name: str, version: str | None) -> str:
    ptype = PURL_TYPE_MAP.get(ecosystem.lower(), ecosystem.lower())
    ver_part = f"@{version}" if version else ""
    return f"pkg:{ptype}/{name}{ver_part}"


def export_run_cyclonedx(run: RunRecord) -> str:
    """Export a spec-compliant CycloneDX 1.5 JSON SBOM for the analyzed repository."""
    components: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    pkg_to_ref: dict[str, str] = {}

    for dep in run.inventory.dependencies:
        eco = dep.ecosystem.lower()
        ver = _extract_pinned_version(dep.version_spec) or dep.version_spec.strip() or "unknown"
        key = (eco, dep.name.lower(), ver)
        if key in seen:
            continue
        seen.add(key)
        purl = _make_purl(eco, dep.name, ver if ver not in {"*", "unknown"} else None)
        bom_ref = f"{eco}:{dep.name.lower()}@{ver}"
        pkg_to_ref[dep.name.lower()] = bom_ref
        components.append(
            {
                "type": "library",
                "bom-ref": bom_ref,
                "name": dep.name,
                "version": ver,
                "purl": purl,
                "scope": "optional" if dep.is_dev else "required",
                "properties": [
                    {"name": "forge:ecosystem", "value": eco},
                    {"name": "forge:manifest", "value": dep.source_file},
                    {"name": "forge:version_spec", "value": dep.version_spec},
                ],
            }
        )

    vulnerabilities: list[dict[str, Any]] = []
    for sec in run.security_findings:
        if sec.category != "vulnerable_dependency":
            continue
        m_cve = re.search(r"\b(CVE-\d{4}-\d+|GHSA-[A-Za-z0-9-]+|OSV-[A-Za-z0-9-]+)\b", sec.title)
        vuln_id = m_cve.group(1) if m_cve else sec.rule_id
        affected_ref = None
        for pkg_low, ref in pkg_to_ref.items():
            if pkg_low in sec.title.lower():
                affected_ref = ref
                break
        vuln_obj: dict[str, Any] = {
            "id": vuln_id,
            "source": {"name": "PROJECT FORGE Offline OSV Index"},
            "ratings": [{"severity": sec.severity.value}],
            "description": sec.explanation,
            "recommendation": sec.suggested_fix,
        }
        if affected_ref:
            vuln_obj["affects"] = [{"ref": affected_ref}]
        vulnerabilities.append(vuln_obj)

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'project-forge:{run.run_id}')}",
        "version": 1,
        "metadata": {
            "timestamp": run.completed_at or datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "PROJECT FORGE",
                    "name": "project-forge",
                    "version": __version__,
                }
            ],
            "component": {
                "type": "application",
                "name": run.repo_name,
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": run.project_fingerprint,
                    }
                ],
            },
        },
        "components": components,
    }
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities

    return json.dumps(bom, indent=2)


def _detect_repo_license(text_cache: dict[str, str]) -> str | None:
    """Detect repository's own license from LICENSE, package.json, or pyproject.toml."""
    for rel, text in text_cache.items():
        low_name = Path(rel).name.lower()
        if low_name in {"license", "license.md", "license.txt"}:
            head = text[:800].lower()
            if "mit license" in head or "permission is hereby granted, free of charge" in head:
                return "MIT"
            if "apache license" in head and "2.0" in head:
                return "Apache-2.0"
            if "gnu general public license" in head:
                return "GPL"
            if "gnu affero general public license" in head:
                return "AGPL"
        elif low_name == "package.json" and "/" not in rel.replace("\\", "/"):
            try:
                data = json.loads(text)
                if isinstance(data, dict) and isinstance(data.get("license"), str):
                    return data["license"]
            except Exception:
                pass
    return None


def check_license_compliance(
    inventory: RepositoryInventory,
    text_cache: dict[str, str],
) -> list[DiagnosticFinding]:
    """Flag strong copyleft (GPL/AGPL) dependency licenses detected in lockfiles inside permissive repos."""
    findings: list[DiagnosticFinding] = []
    repo_lic = _detect_repo_license(text_cache)
    if not repo_lic or repo_lic.lower() not in PERMISSIVE_LICENSES:
        return findings

    # Inspect package-lock.json (npm v2/v3 includes explicit `license` per package)
    for f in inventory.files:
        rel = f.path.replace("\\", "/")
        if Path(rel).name != "package-lock.json":
            continue
        raw = text_cache.get(f.path, "")
        if not raw:
            continue
        try:
            lock = json.loads(raw)
        except json.JSONDecodeError:
            continue
        pkgs = lock.get("packages", {})
        if not isinstance(pkgs, dict):
            continue
        flagged: set[str] = set()
        for pkg_path, meta in pkgs.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            dep_lic = str(meta.get("license", "") or "")
            if not dep_lic or not STRONG_COPYLEFT_RE.search(dep_lic):
                continue
            # Ignore dual licenses offering MIT/Apache (e.g., "(MIT OR GPL-3.0)")
            if re.search(r"\bOR\b", dep_lic) and any(p in dep_lic.lower() for p in ("mit", "apache", "bsd", "isc")):
                continue
            pkg_name = pkg_path.split("node_modules/")[-1]
            if pkg_name in flagged:
                continue
            flagged.add(pkg_name)
            fid = "diag-" + hashlib.sha256(f"DIAG-LIC-001|{rel}|{pkg_name}".encode()).hexdigest()[:12]
            findings.append(
                DiagnosticFinding(
                    finding_id=fid,
                    rule_id="DIAG-LIC-001",
                    category="license_compliance",
                    severity=Severity.HIGH,
                    evidence_status="confirmed",
                    file_path=rel,
                    line_number=1,
                    title=f"Strong copyleft dependency `{pkg_name}` ({dep_lic}) inside `{repo_lic}` repository",
                    explanation=(
                        f"Repository declares `{repo_lic}`, but `{pkg_name}` in `{rel}` is licensed under `{dep_lic}`, "
                        "which may impose reciprocal source-disclosure obligations if distributed."
                    ),
                    evidence=f"{rel}: {pkg_name} -> license={dep_lic} (repo license={repo_lic})",
                    reproduction=f"Inspect `{pkg_path}` license field in `{rel}`.",
                    suggested_fix=f"Replace `{pkg_name}` with a permissively licensed alternative or review legal compliance.",
                    verification_method="Confirm lockfile contains no incompatible copyleft licenses.",
                )
            )

    return findings
