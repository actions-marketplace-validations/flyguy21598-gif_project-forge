"""Git Bus-Factor, Commit Churn Hotspots & Bug-Risk Map (v3.1).

Cross-references pure local `git log` commit churn + author ownership (bus factor)
with PROJECT FORGE's diagnostic & security findings to pinpoint the highest-risk files
in a repository without any external SaaS (CodeScene-style local analysis).
"""

from __future__ import annotations

import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from forge.models import RunRecord


def analyze_git_hotspots(
    repo_path: str | Path,
    run: RunRecord | None = None,
    max_commits: int = 500,
    limit: int = 15,
) -> dict[str, Any]:
    """Compute per-file git churn, bus-factor risk, and combined hotspot risk score (0-100)."""
    root = Path(repo_path).resolve()
    try:
        proc = subprocess.run(
            [
                "git",
                "log",
                f"-n{max_commits}",
                "--numstat",
                "--no-merges",
                "--pretty=format:COMMIT:%H|%ae",
            ],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=30,
            shell=False,
        )
    except Exception:
        return {"git_available": False, "hotspots": [], "bus_factor_warnings": []}

    if proc.returncode != 0 or not proc.stdout.strip():
        return {"git_available": False, "hotspots": [], "bus_factor_warnings": []}

    file_commits: Counter[str] = Counter()
    file_churn_lines: Counter[str] = Counter()
    file_authors: dict[str, Counter[str]] = defaultdict(Counter)
    repo_authors: Counter[str] = Counter()
    total_commits = 0
    current_author = "unknown"

    for raw in proc.stdout.splitlines():
        if raw.startswith("COMMIT:"):
            parts = raw[7:].split("|", 1)
            current_author = (parts[1].strip().lower() if len(parts) > 1 else "unknown") or "unknown"
            repo_authors[current_author] += 1
            total_commits += 1
            continue
        if "\t" not in raw:
            continue
        cols = raw.split("\t")
        if len(cols) < 3:
            continue
        add_s, del_s, rel = cols[0].strip(), cols[1].strip(), cols[2].strip().replace("\\", "/")
        if not rel or not (root / rel).is_file():
            continue
        added = int(add_s) if add_s.isdigit() else 0
        deleted = int(del_s) if del_s.isdigit() else 0
        file_commits[rel] += 1
        file_churn_lines[rel] += added + deleted
        file_authors[rel][current_author] += 1

    diag_by_file: Counter[str] = Counter()
    sec_by_file: Counter[str] = Counter()
    lines_by_file: dict[str, int] = {}
    if run is not None:
        for d in run.diagnostics:
            diag_by_file[d.file_path.replace("\\", "/")] += 1
        for s in run.security_findings:
            sec_by_file[s.file_path.replace("\\", "/")] += 1
        for f in run.inventory.files:
            lines_by_file[f.path.replace("\\", "/")] = f.lines

    max_file_commits = max(file_commits.values(), default=1)
    hotspots: list[dict[str, Any]] = []
    bus_factor_warnings: list[dict[str, Any]] = []

    for rel, commits in file_commits.items():
        authors = file_authors[rel]
        distinct_authors = len(authors)
        top_author, top_count = authors.most_common(1)[0]
        ownership_pct = round((top_count / commits) * 100.0, 1) if commits else 0.0
        diag_cnt = diag_by_file.get(rel, 0)
        sec_cnt = sec_by_file.get(rel, 0)
        loc = lines_by_file.get(rel, 0)

        # Weighted 0-100 risk score: churn (45) + findings (35) + size (20)
        churn_score = min(45.0, (commits / max_file_commits) * 45.0)
        finding_score = min(35.0, diag_cnt * 4.0 + sec_cnt * 12.0)
        size_score = min(20.0, (loc / 500.0) * 20.0) if loc else min(20.0, (file_churn_lines[rel] / 500.0) * 20.0)
        risk_score = round(min(100.0, churn_score + finding_score + size_score), 1)

        bus_factor_1 = commits >= 3 and ownership_pct >= 85.0
        entry = {
            "file_path": rel,
            "risk_score": risk_score,
            "commits": commits,
            "churn_lines": file_churn_lines[rel],
            "line_count": loc,
            "diagnostics": diag_cnt,
            "security_findings": sec_cnt,
            "distinct_authors": distinct_authors,
            "primary_author": top_author,
            "primary_author_pct": ownership_pct,
            "bus_factor_risk": bus_factor_1,
        }
        hotspots.append(entry)
        if bus_factor_1:
            bus_factor_warnings.append(
                {
                    "file_path": rel,
                    "commits": commits,
                    "primary_author": top_author,
                    "ownership_pct": ownership_pct,
                }
            )

    hotspots.sort(key=lambda h: (-h["risk_score"], -h["commits"], h["file_path"]))
    bus_factor_warnings.sort(key=lambda b: (-b["commits"], b["file_path"]))

    return {
        "git_available": True,
        "commits_analyzed": total_commits,
        "distinct_contributors": len(repo_authors),
        "hotspots": hotspots[:limit],
        "bus_factor_warnings": bus_factor_warnings[:limit],
    }
