"""Zero-Dependency Local MCP (Model Context Protocol) Server (`forge mcp`).

Implements JSON-RPC 2.0 over stdio so AI coding agents (Claude Code, Cursor, Codex, Antigravity)
can call PROJECT FORGE deterministically to verify code, scan security/PR risks, apply AST-verified
auto-fixes, run tests with consent, and prove fixes worked — 100% locally with zero cloud calls.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from forge import __version__
from forge.analyzers.security import LOCAL_VULN_ADVISORIES
from forge.config import AnalysisConfig
from forge.engine.autofix import apply_autofixes
from forge.engine.orchestrator import ForgeOrchestrator
from forge.reporting.exporter import format_comparison_markdown
from forge.storage.sqlite_store import ForgeStore

MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "forge_check",
        "description": (
            "Run deterministic, zero-noise code diagnostics, static security inspection, CI workflow "
            "audits, and PR diff guardrails on a local repository. Returns structured confirmed findings "
            "with line numbers, evidence, fixes, and run_id for before/after verification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Absolute or relative path to repository."},
                "changed_only": {"type": "boolean", "default": False, "description": "Limit findings to git-changed files."},
                "base_ref": {"type": "string", "description": "Optional git base ref (e.g. origin/main) for diff checks."},
                "strict": {"type": "boolean", "default": False, "description": "Include heuristic static indicators in addition to confirmed defects."},
                "git_history": {"type": "boolean", "default": False, "description": "Scan recent git commits for leaked secrets."},
                "federate": {"type": "boolean", "default": False, "description": "Also invoke installed native tools (ruff, go vet, trivy)."},
            },
            "required": ["repo_path"],
        },
    },
    {
        "name": "forge_autofix",
        "description": (
            "Apply safe, AST-verified deterministic auto-fixes (bare except, unsafe yaml.load, disabled TLS verification, "
            "unused imports, JS debugger statements) with dry-run diff preview and automatic post-fix verification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Path to repository."},
                "dry_run": {"type": "boolean", "default": True, "description": "Preview unified diffs without modifying files."},
                "changed_only": {"type": "boolean", "default": False, "description": "Only auto-fix git-changed files."},
                "federate_ruff": {"type": "boolean", "default": False, "description": "Also delegate Python fixes to ruff if installed."},
            },
            "required": ["repo_path"],
        },
    },
    {
        "name": "forge_run_tests",
        "description": (
            "Discover tests statically or execute them inside an isolated timeout-enforced subprocess "
            "(pytest, node --test, Vitest, Jest, go test, cargo test). Requires confirm=true to execute."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Path to repository."},
                "confirm": {"type": "boolean", "default": False, "description": "Must be true to permit executing repository test code."},
                "timeout_seconds": {"type": "integer", "default": 120},
            },
            "required": ["repo_path"],
        },
    },
    {
        "name": "forge_compare_runs",
        "description": (
            "Compare two persisted PROJECT FORGE runs (before vs after) to deterministically prove "
            "which diagnostic/security findings were resolved and whether any new regressions were introduced."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_run_id": {"type": "string", "description": "Baseline run_id before edits."},
                "target_run_id": {"type": "string", "description": "Target run_id after edits."},
            },
            "required": ["base_run_id", "target_run_id"],
        },
    },
    {
        "name": "forge_advisory_status",
        "description": "Inspect local offline CVE / OSV vulnerability database coverage.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "forge_blast_radius",
        "description": (
            "Compute static module dependency blast radius, transitive dependents, minimal recommended "
            "test files to run, and circular import cycles for target files (or git-changed files)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Path to repository."},
                "target_files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Relative file paths to compute blast radius for (if empty, uses git-changed files).",
                },
            },
            "required": ["repo_path"],
        },
    },
    {
        "name": "forge_hotspots",
        "description": (
            "Analyze git commit churn, author bus-factor risk, and code/security findings to pinpoint "
            "the highest-risk files in a repository."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Path to repository."},
                "limit": {"type": "integer", "default": 10},
            },
            "required": ["repo_path"],
        },
    },
]


class ForgeMCPServer:
    """Stateless JSON-RPC 2.0 handler implementing the MCP stdio protocol."""

    def __init__(self, store: ForgeStore) -> None:
        self.store = store
        self.orchestrator = ForgeOrchestrator(store)

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        # Notifications do not receive a response
        if method == "notifications/initialized" or (req_id is None and str(method).startswith("notifications/")):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "project-forge", "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            try:
                payload = self._dispatch_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error executing {tool_name}: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "forge_check":
            repo_path = str(args["repo_path"])
            cfg = AnalysisConfig(
                generate_reports=False,
                changed_only=bool(args.get("changed_only", False)),
                base_ref=args.get("base_ref"),
                high_signal_only=not bool(args.get("strict", False)),
                scan_pr_guardrails=True,
                scan_git_history_secrets=bool(args.get("git_history", False)),
                federate_native_tools=bool(args.get("federate", False)),
            )
            run = self.orchestrator.execute_analysis(repo_path, config=cfg)
            return {
                "run_id": run.run_id,
                "repo_name": run.repo_name,
                "fingerprint": run.project_fingerprint,
                "health_score": run.health_score.model_dump(mode="json"),
                "diagnostics_count": len(run.diagnostics),
                "security_count": len(run.security_findings),
                "diagnostics": [
                    {
                        "rule_id": d.rule_id,
                        "severity": d.severity.value,
                        "evidence_status": d.evidence_status,
                        "file": d.file_path,
                        "line": d.line_number,
                        "title": d.title,
                        "suggested_fix": d.suggested_fix,
                    }
                    for d in run.diagnostics[:100]
                ],
                "security_findings": [
                    {
                        "rule_id": s.rule_id,
                        "severity": s.severity.value,
                        "classification": s.classification,
                        "cwe": s.cwe,
                        "file": s.file_path,
                        "line": s.line_number,
                        "title": s.title,
                        "evidence": s.evidence,
                        "suggested_fix": s.suggested_fix,
                    }
                    for s in run.security_findings[:100]
                ],
            }

        if name == "forge_autofix":
            repo_path = str(args["repo_path"])
            dry_run = bool(args.get("dry_run", True))
            changed_only = bool(args.get("changed_only", False))
            cfg = AnalysisConfig(
                generate_reports=False,
                changed_only=changed_only,
                high_signal_only=False,
            )
            before = self.orchestrator.execute_analysis(repo_path, config=cfg)
            fix_report = apply_autofixes(
                repo_path,
                before,
                dry_run=dry_run,
                federate_ruff=bool(args.get("federate_ruff", False)),
            )
            result: dict[str, Any] = {
                "before_run_id": before.run_id,
                "autofix": fix_report.to_dict(),
            }
            if not dry_run and fix_report.files_modified:
                after = self.orchestrator.execute_analysis(repo_path, config=cfg)
                cmp = self.orchestrator.compare_runs(before.run_id, after.run_id)
                result["after_run_id"] = after.run_id
                result["verification"] = {
                    "resolved_diagnostics": len(cmp.diagnostic_delta.resolved),
                    "new_diagnostics": len(cmp.diagnostic_delta.newly_introduced),
                    "resolved_security": len(cmp.security_delta.resolved),
                    "new_security": len(cmp.security_delta.newly_introduced),
                }
            return result

        if name == "forge_run_tests":
            repo_path = str(args["repo_path"])
            confirm = bool(args.get("confirm", False))
            cfg = AnalysisConfig(
                generate_reports=False,
                run_tests=confirm,
                user_confirmed_test_execution=confirm,
                test_timeout_seconds=int(args.get("timeout_seconds", 120)),
            )
            run = self.orchestrator.execute_analysis(repo_path, config=cfg)
            return {
                "run_id": run.run_id,
                "test_result": run.test_result.model_dump(mode="json"),
            }

        if name == "forge_compare_runs":
            cmp = self.orchestrator.compare_runs(str(args["base_run_id"]), str(args["target_run_id"]))
            return {
                "comparison": cmp.model_dump(mode="json"),
                "markdown_summary": format_comparison_markdown(cmp),
            }

        if name == "forge_advisory_status":
            builtin_count = sum(len(v) for v in LOCAL_VULN_ADVISORIES.values())
            stored_count = self.store.count_advisories()
            return {
                "builtin_advisories": builtin_count,
                "synced_offline_advisories": stored_count,
                "total_available_offline": builtin_count + stored_count,
                "sync_command": "forge advisories sync --prebuilt",
            }

        if name == "forge_blast_radius":
            from forge.analyzers.impact_graph import compute_blast_radius
            from forge.analyzers.pr_guard import get_git_changed_files
            from forge.analyzers.repository import analyze_repository

            repo_path = str(args["repo_path"])
            targets = [str(x) for x in (args.get("target_files") or [])]
            if not targets:
                targets = sorted(get_git_changed_files(repo_path))
            inventory, text_cache = analyze_repository(repo_path, AnalysisConfig(generate_reports=False))
            return compute_blast_radius(inventory, text_cache, targets)

        if name == "forge_hotspots":
            from forge.analyzers.hotspots import analyze_git_hotspots

            repo_path = str(args["repo_path"])
            limit = int(args.get("limit", 10))
            run = self.orchestrator.execute_analysis(
                repo_path, config=AnalysisConfig(generate_reports=False, high_signal_only=True)
            )
            return analyze_git_hotspots(repo_path, run=run, limit=limit)

        raise ValueError(f"Unknown tool: {name}")

    def serve_stdio(self, inp: TextIO | None = None, out: TextIO | None = None) -> int:
        reader = inp or sys.stdin
        writer = out or sys.stdout
        for raw_line in reader:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                writer.write(json.dumps(err) + "\n")
                writer.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                writer.write(json.dumps(resp) + "\n")
                writer.flush()
        return 0
