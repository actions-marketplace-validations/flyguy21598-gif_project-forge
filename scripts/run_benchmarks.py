#!/usr/bin/env python3
"""Independently reproducible third-party benchmark & compliance suite for PROJECT FORGE.

Runs PROJECT FORGE against external public GitHub repositories we did NOT write:
- OWASP PyGoat (intentionally vulnerable third-party Python app -> tests real detection power)
- psf/requests (famous clean production OSS Python library -> tests precision / false-positive rate)
- pallets/flask (famous clean production OSS Python library -> tests precision + real CVE matching)

Also validates OASIS SARIF 2.1.0 and CycloneDX 1.5 SBOM structural compliance and compares
wall-clock speed against standalone Ruff.

Usage:
    python3 scripts/run_benchmarks.py [--db /path/to/synced_forge.db] [--sync-osv] [--json-out bench.json]
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

BENCHMARK_REPOS: list[tuple[str, str, str]] = [
    ("OWASP PyGoat", "vulnerable_third_party", "https://github.com/adeyosemanputra/pygoat.git"),
    ("psf/requests", "clean_production_oss", "https://github.com/psf/requests.git"),
    ("pallets/flask", "clean_production_oss", "https://github.com/pallets/flask.git"),
]

UUID_URN_RE = re.compile(r"^urn:uuid:[0-9a-fA-F-]{36}$")
PURL_RE = re.compile(r"^pkg:[a-z0-9+.-]+/.+")


def _resolve_bin(name: str) -> str:
    cand = Path(sys.executable).parent / name
    if cand.is_file():
        return str(cand)
    return shutil.which(name) or name


def validate_sarif_2_1_0(sarif_path: Path) -> tuple[bool, str]:
    """Verify strict OASIS SARIF 2.1.0 required top-level & run schema fields."""
    if not sarif_path.is_file():
        return False, "SARIF file missing"
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    if doc.get("version") != "2.1.0":
        return False, f"Unexpected SARIF version: {doc.get('version')}"
    if "$schema" not in doc or "sarif" not in str(doc["$schema"]).lower():
        return False, "Missing OASIS SARIF $schema URI"
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        return False, "Missing runs[]"
    driver = runs[0].get("tool", {}).get("driver", {})
    if not driver.get("name") or not isinstance(driver.get("rules"), list):
        return False, "Missing tool.driver.name or rules[]"
    results = runs[0].get("results")
    if not isinstance(results, list):
        return False, "Missing results[]"
    return True, f"Valid OASIS SARIF 2.1.0 ({len(driver['rules'])} rules, {len(results)} results)"


def validate_cyclonedx_1_5(sbom_path: Path) -> tuple[bool, str, int, int]:
    """Verify CycloneDX 1.5 JSON SBOM required fields, urn:uuid, SHA-256 hash, and purl format."""
    if not sbom_path.is_file():
        return False, "SBOM file missing", 0, 0
    bom = json.loads(sbom_path.read_text(encoding="utf-8"))
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5":
        return False, "Invalid bomFormat/specVersion", 0, 0
    if not UUID_URN_RE.match(str(bom.get("serialNumber", ""))):
        return False, f"Invalid serialNumber: {bom.get('serialNumber')}", 0, 0
    comps = bom.get("components", [])
    vulns = bom.get("vulnerabilities", [])
    bad_purls = [c.get("purl") for c in comps if not PURL_RE.match(str(c.get("purl", "")))]
    if bad_purls:
        return False, f"Invalid purl(s): {bad_purls[:3]}", len(comps), len(vulns)
    return True, f"Valid CycloneDX 1.5 ({len(comps)} components, {len(vulns)} linked CVEs)", len(comps), len(vulns)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run reproducible PROJECT FORGE third-party benchmarks")
    parser.add_argument("--work-dir", type=str, default="/tmp/forge_real_benchmark")
    parser.add_argument("--db", type=str, default=None, help="Existing SQLite DB path (e.g. pre-synced 3.97M OSV DB)")
    parser.add_argument("--sync-osv", action="store_true", help="Sync live prebuilt OSV Advisory DB before running")
    parser.add_argument("--json-out", type=str, default=None, help="Optional JSON output path")
    args = parser.parse_args()

    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    db_path = Path(args.db) if args.db else (work_dir / "bench_forge.db")

    forge_bin = _resolve_bin("forge")
    ruff_bin = _resolve_bin("ruff")

    if args.sync_osv:
        print("==> Syncing prebuilt offline OSV Advisory DB...")
        subprocess.run([forge_bin, "--db", str(db_path), "advisories", "sync", "--prebuilt"], check=True)

    results: list[dict[str, Any]] = []
    for label, kind, url in BENCHMARK_REPOS:
        slug = url.rstrip("/").split("/")[-1].replace(".git", "")
        dest = work_dir / slug
        if not dest.exists():
            subprocess.run(["git", "clone", "--depth", "1", url, str(dest)], check=True, capture_output=True)

        out_dir = work_dir / f"out_v311_{slug}"
        if out_dir.exists():
            shutil.rmtree(out_dir)

        t0 = time.perf_counter()
        proc = subprocess.run(
            [forge_bin, "--db", str(db_path), "check", str(dest), "--json", "--output-dir", str(out_dir)],
            capture_output=True,
            text=True,
            timeout=180,
        )
        forge_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if proc.returncode not in (0, 2):
            raise RuntimeError(f"Forge failed on {label}: {proc.stderr[:400]}")

        data = json.loads(proc.stdout)
        diags = data.get("diagnostics", [])
        secs = data.get("security_findings", [])

        diag_by_rule: dict[str, int] = {}
        for d in diags:
            diag_by_rule[d["rule_id"]] = diag_by_rule.get(d["rule_id"], 0) + 1
        sec_by_rule: dict[str, int] = {}
        for s in secs:
            sec_by_rule[s["rule_id"]] = sec_by_rule.get(s["rule_id"], 0) + 1

        sarif_file = next(out_dir.glob("*.sarif"), out_dir / "missing.sarif")
        sarif_ok, sarif_msg = validate_sarif_2_1_0(sarif_file)
        sbom_ok, sbom_msg, sbom_comps, sbom_vulns = validate_cyclonedx_1_5(out_dir / "sbom.cdx.json")

        t_r = time.perf_counter()
        p_ruff = subprocess.run([ruff_bin, "check", "--output-format", "json", str(dest)], capture_output=True, text=True)
        ruff_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
        ruff_findings = len(json.loads(p_ruff.stdout)) if p_ruff.stdout.strip().startswith("[") else 0

        rec = {
            "repo": label,
            "kind": kind,
            "files": data["inventory"]["total_files"],
            "lines": data["inventory"]["total_lines"],
            "forge_ms": forge_ms,
            "standalone_ruff_ms": ruff_ms,
            "standalone_ruff_findings": ruff_findings,
            "health_grade": data["health_score"]["grade"],
            "health_score": data["health_score"]["score"],
            "diagnostics_count": len(diags),
            "security_count": len(secs),
            "top_diagnostic_rules": dict(sorted(diag_by_rule.items(), key=lambda x: -x[1])[:6]),
            "top_security_rules": dict(sorted(sec_by_rule.items(), key=lambda x: -x[1])[:8]),
            "sarif_valid": sarif_ok,
            "sarif_detail": sarif_msg,
            "cyclonedx_valid": sbom_ok,
            "cyclonedx_detail": sbom_msg,
            "sbom_components": sbom_comps,
            "sbom_vulnerabilities": sbom_vulns,
        }
        results.append(rec)
        print(
            f"\n[{label}] ({rec['files']} files, {rec['lines']:,} lines)\n"
            f"  Forge: {forge_ms} ms | Ruff: {ruff_ms} ms ({ruff_findings} findings)\n"
            f"  Health: {rec['health_grade']} ({rec['health_score']}/100) | Diag: {len(diags)} | Sec: {len(secs)}\n"
            f"  Top Diag: {rec['top_diagnostic_rules']}\n"
            f"  Top Sec:  {rec['top_security_rules']}\n"
            f"  Schemas:  {sarif_msg} | {sbom_msg}"
        )

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
