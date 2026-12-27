"""Offline 200,000+ OSV Vulnerability Database Sync & Zero-Download Batch Lookup.

Uses 100% free, open-source OSV.dev data (CC-BY-4.0 — no API keys, no accounts, no paid tiers):
1. Prebuilt compressed SQLite DB download (`forge advisories sync --prebuilt`) from GitHub Releases
2. Direct OSV.dev bulk ecosystem ZIP streaming (`PyPI`, `npm`, `Go`, `crates.io`, `Maven`, `RubyGems`, `NuGet`, `Packagist`, `Debian`, `Alpine`)
3. Opt-in zero-download live batch query (`api.osv.dev/v1/querybatch`) sending ONLY manifest package names + versions (never source code)
"""

from __future__ import annotations

import gzip
import io
import json
import shutil
import sqlite3
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from forge.analyzers.security import (
    _extract_pinned_version,
    parse_osv_json_payload,
)
from forge.logging_config import get_logger
from forge.models import AdvisoryRecord, DependencyRecord
from forge.storage.sqlite_store import ForgeStore

logger = get_logger("analyzers.osv_sync")

DEFAULT_PREBUILT_DB_URL = (
    "https://github.com/flyguy21598-gif/project-forge/releases/download/"
    "advisory-db/forge-advisories.sqlite.gz"
)
OSV_BUCKET_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
OSV_BATCH_API_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_API_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

# Free open-source OSV ecosystems spanning 200,000+ real advisories
DEFAULT_SYNC_ECOSYSTEMS = [
    "PyPI",
    "npm",
    "Go",
    "crates.io",
    "Maven",
    "RubyGems",
    "NuGet",
    "Packagist",
    "GitHub Actions",
]

FORGE_TO_OSV_ECOSYSTEM = {
    "python": "PyPI",
    "npm": "npm",
    "go": "Go",
    "rust": "crates.io",
    "maven": "Maven",
    "rubygems": "RubyGems",
    "nuget": "NuGet",
    "packagist": "Packagist",
}


def _extract_advisories_from_osv_zip(
    zip_bytes: bytes,
    ecosystem_label: str,
    max_records: int | None = None,
) -> list[tuple[str, str, str, str, str, str, str, str]]:
    """Stream-parse an OSV ecosystem `all.zip` into SQLite insert tuples."""
    now = datetime.now(timezone.utc).isoformat()
    rows: list[tuple[str, str, str, str, str, str, str, str]] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for name in zf.namelist():
            if not name.endswith(".json"):
                continue
            try:
                payload = json.loads(zf.read(name))
            except Exception:
                continue
            parsed = parse_osv_json_payload(payload)
            for rec in parsed:
                rows.append(
                    (
                        rec.advisory_id,
                        rec.ecosystem.lower(),
                        rec.package_name.lower(),
                        rec.fixed_version,
                        rec.severity.value,
                        rec.summary,
                        f"osv:{ecosystem_label}",
                        now,
                    )
                )
            if max_records and len(rows) >= max_records:
                break
    return rows


def sync_osv_ecosystems(
    store: ForgeStore,
    ecosystems: list[str] | None = None,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Download official free OSV.dev bulk ecosystem ZIPs and index into local SQLite."""
    targets = ecosystems or ["PyPI", "npm", "Go", "crates.io"]
    per_ecosystem: dict[str, int] = {}
    total_inserted = 0

    for eco in targets:
        url = OSV_BUCKET_URL.format(ecosystem=urllib.request.quote(eco, safe=""))
        logger.info("Downloading OSV bulk feed for %s from %s", eco, url)
        req = urllib.request.Request(url, headers={"User-Agent": "project-forge/3.0"})
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            zip_bytes = resp.read()
        rows = _extract_advisories_from_osv_zip(zip_bytes, eco)
        with store._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO advisories
                (advisory_id, ecosystem, package_name, fixed_version, severity, summary, source, imported_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        per_ecosystem[eco] = len(rows)
        total_inserted += len(rows)

    return {
        "mode": "osv_bulk_sync",
        "ecosystems": per_ecosystem,
        "records_indexed": total_inserted,
        "total_stored": store.count_advisories(),
    }


def download_prebuilt_advisory_db(
    store: ForgeStore,
    url: str = DEFAULT_PREBUILT_DB_URL,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Download the weekly CI-built compressed SQLite advisory DB and merge into local SQLite."""
    req = urllib.request.Request(url, headers={"User-Agent": "project-forge/3.0"})
    with tempfile.TemporaryDirectory(prefix="forge_adv_db_") as td:
        gz_path = Path(td) / "forge-advisories.sqlite.gz"
        sqlite_path = Path(td) / "forge-advisories.sqlite"
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            with gz_path.open("wb") as out_f:
                shutil.copyfileobj(resp, out_f)
        with gzip.open(gz_path, "rb") as gz_in, sqlite_path.open("wb") as sql_out:
            shutil.copyfileobj(gz_in, sql_out)
        merged = store.merge_advisory_sqlite(sqlite_path)
    return {
        "mode": "prebuilt_release_db",
        "source_url": url,
        "records_merged": merged,
        "total_stored": store.count_advisories(),
    }


def build_standalone_advisory_db(
    output_gz_path: str | Path,
    ecosystems: list[str] | None = None,
) -> dict[str, Any]:
    """Build a standalone compressed SQLite advisory DB from free OSV.dev bulk feeds (used by CI)."""
    targets = ecosystems or DEFAULT_SYNC_ECOSYSTEMS
    out_path = Path(output_gz_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="forge_adv_build_") as td:
        raw_db = Path(td) / "forge-advisories.sqlite"
        conn = sqlite3.connect(str(raw_db))
        conn.execute("PRAGMA synchronous=OFF;")
        conn.execute("PRAGMA journal_mode=MEMORY;")
        conn.execute(
            """
            CREATE TABLE advisories (
                advisory_id TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                package_name TEXT NOT NULL,
                fixed_version TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                source TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                PRIMARY KEY (advisory_id, ecosystem, package_name)
            )
            """
        )

        per_eco: dict[str, int] = {}
        for eco in targets:
            url = OSV_BUCKET_URL.format(ecosystem=urllib.request.quote(eco, safe=""))
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "project-forge-builder/3.0"})
                with urllib.request.urlopen(req, timeout=180) as resp:
                    zip_bytes = resp.read()
                rows = _extract_advisories_from_osv_zip(zip_bytes, eco)
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO advisories
                    (advisory_id, ecosystem, package_name, fixed_version, severity, summary, source, imported_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                conn.commit()
                per_eco[eco] = len(rows)
            except Exception as exc:
                logger.warning("Skipping OSV ecosystem %s due to error: %s", eco, exc)
                per_eco[eco] = 0

        conn.execute("CREATE INDEX idx_advisories_pkg ON advisories(ecosystem, package_name)")
        total = int(conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0])
        conn.execute("VACUUM")
        conn.close()

        with raw_db.open("rb") as f_in, gzip.open(out_path, "wb", compresslevel=9) as f_out:
            shutil.copyfileobj(f_in, f_out)

    return {
        "output": str(out_path),
        "size_bytes": out_path.stat().st_size,
        "total_advisories": total,
        "ecosystems": per_eco,
    }


def query_osv_live_batch(
    dependencies: list[DependencyRecord],
    store: ForgeStore | None = None,
    timeout_seconds: int = 15,
) -> list[AdvisoryRecord]:
    """Query free unauthenticated api.osv.dev/v1/querybatch for exact dependency manifests (never sends source code)."""
    queries: list[dict[str, Any]] = []
    for dep in dependencies:
        osv_eco = FORGE_TO_OSV_ECOSYSTEM.get(dep.ecosystem.lower())
        pinned = _extract_pinned_version(dep.version_spec)
        if not osv_eco or not pinned:
            continue
        queries.append(
            {
                "version": pinned,
                "package": {"name": dep.name, "ecosystem": osv_eco},
            }
        )

    if not queries:
        return []

    body = json.dumps({"queries": queries[:1000]}).encode("utf-8")
    req = urllib.request.Request(
        OSV_BATCH_API_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "project-forge/3.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    vuln_ids: set[str] = set()
    for entry in data.get("results", []):
        for v in entry.get("vulns", []) or []:
            vid = v.get("id")
            if vid:
                vuln_ids.add(str(vid))

    records: list[AdvisoryRecord] = []
    for vid in sorted(vuln_ids)[:50]:
        v_req = urllib.request.Request(
            OSV_VULN_API_URL.format(vuln_id=urllib.request.quote(vid, safe="")),
            headers={"User-Agent": "project-forge/3.0"},
        )
        try:
            with urllib.request.urlopen(v_req, timeout=timeout_seconds) as v_resp:
                payload = json.loads(v_resp.read().decode("utf-8"))
                records.extend(parse_osv_json_payload(payload))
        except Exception:
            continue

    if store and records:
        store.upsert_advisories(records, datetime.now(timezone.utc).isoformat())

    return records
