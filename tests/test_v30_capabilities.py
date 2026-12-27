"""Comprehensive v3.0.0 test suite:
- Rust static diagnostics (Issue #20)
- PR guardrails, --changed-only git diff filtering, CI workflow escalations, inline PR annotations (Issues #19 & #21)
- Git-history secret scanning
- Deterministic AST-verified auto-fix (--fix / --dry-run) + before/after proof
- Indexed SQLite advisory lookup & prebuilt SQLite ATTACH merge (200k+ OSV DB architecture)
- Native tool federation parsers (ruff, go vet, trivy)
- Local MCP (Model Context Protocol) JSON-RPC 2.0 stdio server
"""

from __future__ import annotations

import io
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from forge.analyzers.federation import (
    parse_go_vet_output,
    parse_ruff_json,
    parse_trivy_fs_json,
)
from forge.analyzers.pr_guard import format_github_annotations, scan_git_history_secrets
from forge.config import AnalysisConfig
from forge.engine.autofix import apply_autofixes
from forge.engine.orchestrator import ForgeOrchestrator
from forge.mcp_server import ForgeMCPServer
from forge.storage.sqlite_store import ForgeStore


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
        shell=False,
    )


def test_rust_static_diagnostics_and_safety_comment(
    tmp_path: Path, orchestrator: ForgeOrchestrator
) -> None:
    repo = tmp_path / "rust_diag_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (repo / "src" / "lib.rs").write_text(
        "pub fn risky(ptr: *const i32) -> i32 {\n"
        "    let v = Some(1).unwrap();\n"
        "    let x = unsafe { *ptr };\n"
        "    // SAFETY: ptr is guaranteed non-null by caller contract\n"
        "    let y = unsafe { *ptr };\n"
        "    todo!(\"finish math\")\n"
        "}\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn ok() { let _ = Some(1).unwrap(); }\n"
        "}\n",
        encoding="utf-8",
    )

    run = orchestrator.execute_analysis(repo)
    rules = [d.rule_id for d in run.diagnostics]
    assert rules.count("DIAG-RS-UNSAFE-001") == 1  # Only undocumented unsafe flagged
    assert rules.count("DIAG-RS-PANIC-001") == 1  # Test unwrap ignored
    assert "DIAG-RS-TODO-001" in rules


def test_pr_guardrails_changed_only_ci_security_and_github_annotations(
    tmp_path: Path, orchestrator: ForgeOrchestrator
) -> None:
    repo = tmp_path / "git_pr_repo"
    (repo / "tests").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "legacy.py").write_text("def broken(\n", encoding="utf-8")
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text(
        "def test_add():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_old.py").write_text("def test_old():\n    assert True\n", encoding="utf-8")

    _git(repo, "init")
    _git(repo, "config", "user.email", "ci@example.com")
    _git(repo, "config", "user.name", "CI Bot")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Simulate PR changes: delete test_old.py, add pytest skip & remove assert in test_app.py, add risky CI workflow
    (repo / "tests" / "test_old.py").unlink()
    (repo / "tests" / "test_app.py").write_text(
        "import pytest\n\n@pytest.mark.skip(reason='flaky')\ndef test_add():\n    assert 1 + 1 == 2\n",
        encoding="utf-8",
    )
    wf_trigger = "pull_request_" + "target"
    wf_perm = "permissions: " + "write-all"
    (repo / ".github" / "workflows" / "pr.yml").write_text(
        f"on: {wf_trigger}\n"
        f"{wf_perm}\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: some-org/custom-action@main\n"
        "      - run: echo ${{ github.event.pull_request.head.sha }}\n",
        encoding="utf-8",
    )

    cfg = AnalysisConfig(
        generate_reports=False,
        changed_only=True,
        high_signal_only=True,
        scan_pr_guardrails=True,
    )
    run = orchestrator.execute_analysis(repo, config=cfg)

    # legacy.py was NOT modified, so --changed-only must filter it out
    assert all(d.file_path != "legacy.py" for d in run.diagnostics)

    diag_rules = {d.rule_id for d in run.diagnostics}
    assert "GUARD-TEST-001" in diag_rules  # Deleted test_old.py
    assert "GUARD-TEST-002" in diag_rules  # Added @pytest.mark.skip
    assert "GUARD-TEST-003" in diag_rules  # Net assertions reduced

    sec_rules = {s.rule_id for s in run.security_findings}
    assert "SEC-CI-001" in sec_rules
    assert "SEC-CI-002" in sec_rules
    assert "SEC-CI-004" in sec_rules

    annotations = format_github_annotations(run)
    assert "::error file=" in annotations
    assert "GUARD-TEST-001" in annotations
    assert "SEC-CI-001" in annotations


def test_git_history_secret_scanning_catches_deleted_secret(tmp_path: Path) -> None:
    repo = tmp_path / "secret_hist_repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "ci@example.com")
    _git(repo, "config", "user.name", "CI Bot")

    dummy_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    (repo / "config.py").write_text(f'AWS_KEY = "{dummy_aws}"\n', encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "oops leaked key")

    # Delete the secret in a follow-up commit
    (repo / "config.py").write_text('AWS_KEY = ""\n', encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "remove key")

    hist_findings = scan_git_history_secrets(repo)
    assert any(s.rule_id == "SEC-GIT-001" for s in hist_findings)
    # Secret value must be redacted in evidence
    assert all(dummy_aws not in s.evidence for s in hist_findings)


def test_deterministic_autofix_dry_run_apply_and_verify(
    tmp_path: Path, orchestrator: ForgeOrchestrator
) -> None:
    repo = tmp_path / "autofix_repo"
    repo.mkdir()
    verify_kw = "verify" + "=False"
    (repo / "worker.py").write_text(
        "import json\n"
        "import yaml\n\n"
        "def load_cfg(raw: str):\n"
        "    try:\n"
        "        return yaml.load(raw)\n"
        "    except:\n"
        "        return {}\n\n"
        "def fetch(client):\n"
        f"    return client.get('https://example.com', {verify_kw})\n",
        encoding="utf-8",
    )
    (repo / "ui.js").write_text(
        "export function ping() {\n  debugger;\n  return 1;\n}\n",
        encoding="utf-8",
    )

    before = orchestrator.execute_analysis(repo, config=AnalysisConfig(generate_reports=False))

    # 1. Dry-run produces diffs without modifying disk
    dry = apply_autofixes(repo, before, dry_run=True)
    assert dry.dry_run is True
    assert len(dry.fixes_applied) >= 4
    assert "worker.py" in dry.unified_diffs
    assert "except:" in (repo / "worker.py").read_text(encoding="utf-8")

    # 2. Apply fixes and verify zero regressions
    applied = apply_autofixes(repo, before, dry_run=False)
    assert len(applied.fixes_applied) >= 4
    patched_py = (repo / "worker.py").read_text(encoding="utf-8")
    assert "except Exception:" in patched_py
    assert "yaml.safe_load(raw)" in patched_py
    assert "verify=True" in patched_py
    assert "import json" not in patched_py
    assert "debugger" not in (repo / "ui.js").read_text(encoding="utf-8")

    after = orchestrator.execute_analysis(repo, config=AnalysisConfig(generate_reports=False))
    cmp = orchestrator.compare_runs(before.run_id, after.run_id)
    assert len(cmp.diagnostic_delta.resolved) >= 2
    assert len(cmp.security_delta.resolved) >= 2
    assert len(cmp.security_delta.newly_introduced) == 0


def test_indexed_advisory_sqlite_merge_and_federation_parsers(
    tmp_path: Path, store: ForgeStore, orchestrator: ForgeOrchestrator
) -> None:
    # Build a mock prebuilt SQLite advisory DB and bulk-merge via ATTACH DATABASE
    ext_db = tmp_path / "prebuilt_osv.sqlite"
    conn = sqlite3.connect(str(ext_db))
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
    conn.execute(
        "INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "CVE-2026-44444",
            "python",
            "mega-parser",
            "4.2.0",
            "critical",
            "Arbitrary code execution in mega-parser < 4.2.0",
            "osv:PyPI",
            "2026-12-27T00:00:00Z",
        ),
    )
    conn.commit()
    conn.close()

    merged = store.merge_advisory_sqlite(ext_db)
    assert merged == 1
    assert store.count_advisories() == 1

    repo = tmp_path / "dep_target"
    repo.mkdir()
    (repo / "requirements.txt").write_text("mega-parser==3.9.1\n", encoding="utf-8")
    run = orchestrator.execute_analysis(repo, config=AnalysisConfig(generate_reports=False))
    assert any("CVE-2026-44444" in s.title for s in run.security_findings)

    # Federation parsers
    ruff_out = json.dumps(
        [
            {
                "code": "F401",
                "message": "`os` imported but unused",
                "filename": str(repo / "app.py"),
                "location": {"row": 2, "column": 1},
                "fix": {"message": "Remove unused import: `os`"},
            }
        ]
    )
    assert parse_ruff_json(ruff_out, repo)[0].rule_id == "FED-RUFF-F401"
    assert parse_go_vet_output("./svc.go:19:2: unreachable code\n")[0].line_number == 19
    trivy_out = json.dumps(
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2025-12345",
                            "PkgName": "flask",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "2.3.2",
                            "Severity": "HIGH",
                            "Title": "Demo vuln",
                        }
                    ],
                }
            ]
        }
    )
    assert parse_trivy_fs_json(trivy_out)[0].rule_id == "FED-TRIVY-CVE-2025-12345"


def test_mcp_stdio_server_and_cli_check_command(
    tmp_path: Path, store: ForgeStore, validation_fixture_path: Path
) -> None:
    server = ForgeMCPServer(store)
    req_lines = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "forge_advisory_status", "arguments": {}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "forge_check",
                        "arguments": {"repo_path": str(validation_fixture_path)},
                    },
                }
            ),
        ]
    ) + "\n"

    out_buf = io.StringIO()
    rc = server.serve_stdio(inp=io.StringIO(req_lines), out=out_buf)
    assert rc == 0
    responses = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    assert len(responses) == 4
    assert responses[0]["result"]["serverInfo"]["name"] == "project-forge"
    tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
    assert {"forge_check", "forge_autofix", "forge_run_tests", "forge_compare_runs", "forge_advisory_status"} <= tool_names
    adv_payload = json.loads(responses[2]["result"]["content"][0]["text"])
    assert adv_payload["builtin_advisories"] >= 25
    chk_payload = json.loads(responses[3]["result"]["content"][0]["text"])
    assert chk_payload["diagnostics_count"] > 0
    assert chk_payload["security_count"] > 0

    # CLI `forge check --json`
    db_path = tmp_path / "cli_v3.db"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "forge",
            "--db",
            str(db_path),
            "check",
            str(validation_fixture_path),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["repo_name"] == "validation_fixture"
