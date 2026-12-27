"""Command-Line Interface for PROJECT FORGE v3.0."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import uvicorn

from forge import __app_name__, __version__
from forge.analyzers.osv_sync import (
    DEFAULT_PREBUILT_DB_URL,
    download_prebuilt_advisory_db,
    sync_osv_ecosystems,
)
from forge.analyzers.pr_guard import format_github_annotations
from forge.analyzers.security import LOCAL_VULN_ADVISORIES, load_osv_advisories_from_path
from forge.api.app import create_app
from forge.config import AnalysisConfig, AppSettings, load_analysis_config
from forge.engine.autofix import apply_autofixes
from forge.engine.orchestrator import ForgeOrchestrator
from forge.logging_config import configure_logging
from forge.mcp_server import ForgeMCPServer
from forge.metrics.health_score import render_health_badge_svg
from forge.models import SEVERITY_ORDER
from forge.reporting.exporter import (
    export_run_csv,
    export_run_json,
    export_run_sarif,
    format_comparison_markdown,
)
from forge.reporting.html_report import export_run_html
from forge.storage.sqlite_store import ForgeStore


def _add_scan_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", type=str, default=None, help="Optional JSON analysis config path")
    p.add_argument("--changed-only", action="store_true", help="Limit findings to git-changed files")
    p.add_argument("--base-ref", type=str, default=None, help="Git base ref (e.g. origin/main) for diff checks")
    p.add_argument("--pr-guard", action="store_true", help="Check git diff for deleted/skipped tests and weakened assertions")
    p.add_argument("--git-history", action="store_true", help="Scan recent git commits for leaked secrets")
    p.add_argument("--federate", action="store_true", help="Also run installed native tools (ruff, go vet, trivy)")
    p.add_argument("--osv-live", action="store_true", help="Opt-in batch CVE lookup against free api.osv.dev (manifest versions only)")
    p.add_argument("--fix", action="store_true", help="Apply safe, AST-verified deterministic auto-fixes and re-verify")
    p.add_argument("--dry-run", action="store_true", help="Preview --fix unified diffs without modifying files")
    p.add_argument("--github-annotations", action="store_true", help="Emit GitHub Actions inline PR annotations")
    p.add_argument("--run-tests", action="store_true", help="Attempt to execute discovered tests")
    p.add_argument(
        "--confirm-test-execution",
        action="store_true",
        help="Explicitly confirm execution of local repository test code",
    )
    p.add_argument("--output-dir", type=str, default=None, help="Write reports & JSON/CSV/SARIF/HTML/SVG exports to directory")
    p.add_argument("--sarif-out", type=str, default=None, help="Write SARIF 2.1.0 report directly to this file path")
    p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with code 2 if any diagnostic or security finding meets or exceeds this severity",
    )
    p.add_argument("--json", dest="print_json", action="store_true", help="Print JSON summary to stdout")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge",
        description=f"{__app_name__} v{__version__} — Zero-noise deterministic verifier, auto-fixer & MCP server",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.add_argument("--db", type=str, default=None, help="Path to SQLite database file")
    parser.add_argument("--log-level", type=str, default="INFO", help="Logging level (DEBUG, INFO, WARNING, ERROR)")
    parser.add_argument("--json-logs", action="store_true", help="Emit structured JSON logs to stderr")

    sub = parser.add_subparsers(dest="command", required=True)

    # check (zero-noise developer fast path — v3.0 default)
    p_check = sub.add_parser(
        "check",
        help="Fast zero-noise verification (confirmed defects, security, PR guardrails, optional --fix)",
    )
    p_check.add_argument("repo_path", nargs="?", default=".", help="Path to local repository directory (default: .)")
    p_check.add_argument("--strict", action="store_true", help="Include heuristic static indicators in addition to confirmed defects")
    _add_scan_flags(p_check)

    # inspect (full inventory + 7 reports)
    p_inspect = sub.add_parser("inspect", help="Full repository inspection, diagnostics, security & 7 Markdown reports")
    p_inspect.add_argument("repo_path", type=str, help="Path to local repository directory")
    p_inspect.add_argument("--high-signal", action="store_true", help="Filter out low-confidence heuristics")
    _add_scan_flags(p_inspect)

    # mcp (local Model Context Protocol stdio server)
    sub.add_parser("mcp", help="Start local JSON-RPC 2.0 MCP server over stdio for Claude Code / Cursor / Codex")

    # impact (blast-radius & dependency graph)
    p_imp = sub.add_parser("impact", help="Compute module dependency blast radius, minimal test scope & import cycles")
    p_imp.add_argument("repo_path", nargs="?", default=".", help="Path to repository (default: .)")
    p_imp.add_argument("files", nargs="*", help="Target relative file paths (defaults to git-changed files if omitted)")
    p_imp.add_argument("--base-ref", type=str, default=None, help="Optional git base ref when computing changed-file blast radius")
    p_imp.add_argument("--json", dest="print_json", action="store_true", help="Output JSON")

    # hotspots (git commit churn + bus factor + finding risk map)
    p_hot = sub.add_parser("hotspots", help="Pinpoint highest-risk files by git churn, bus-factor ownership & findings")
    p_hot.add_argument("repo_path", nargs="?", default=".", help="Path to repository (default: .)")
    p_hot.add_argument("--limit", type=int, default=15, help="Max hotspots to display")
    p_hot.add_argument("--max-commits", type=int, default=500, help="Max git commits to inspect")
    p_hot.add_argument("--json", dest="print_json", action="store_true", help="Output JSON")

    # serve (optional web dashboard & REST API)
    p_serve = sub.add_parser("serve", help="Launch optional PROJECT FORGE web dashboard and REST API")
    p_serve.add_argument("--host", type=str, default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)

    # list
    p_list = sub.add_parser("list", help="List persisted analysis runs")
    p_list.add_argument("--limit", type=int, default=25)

    # reproduce
    p_repro = sub.add_parser("reproduce", help="Reproduce a previous run using its saved config")
    p_repro.add_argument("run_id", type=str)
    p_repro.add_argument("--output-dir", type=str, default=None)

    # compare
    p_cmp = sub.add_parser("compare", help="Compare two persisted runs")
    p_cmp.add_argument("base_run_id", type=str)
    p_cmp.add_argument("target_run_id", type=str)
    p_cmp.add_argument("--json", dest="print_json", action="store_true")
    p_cmp.add_argument(
        "--markdown-summary",
        action="store_true",
        help="Output a GitHub-Flavored Markdown pull request comparison table",
    )

    # export
    p_exp = sub.add_parser(
        "export",
        help="Export a persisted run as JSON, CSV, SARIF 2.1.0, HTML, CycloneDX 1.5 SBOM, SVG badge, or GitHub annotations",
    )
    p_exp.add_argument("run_id", type=str)
    p_exp.add_argument(
        "--format",
        choices=["json", "csv", "sarif", "html", "cyclonedx", "badge", "github-annotations"],
        default="json",
    )
    p_exp.add_argument(
        "--dataset",
        choices=["diagnostics", "security", "tests", "inventory", "operations"],
        default="diagnostics",
    )
    p_exp.add_argument("--out", type=str, default=None, help="Output file path (prints to stdout if omitted)")

    # advisories (offline 3.97M+ OSV CVE database management)
    p_adv = sub.add_parser("advisories", help="Manage offline OSV vulnerability advisories stored in SQLite")
    adv_sub = p_adv.add_subparsers(dest="advisories_command", required=True)
    p_adv_imp = adv_sub.add_parser("import", help="Import an OSV JSON file or directory of OSV JSON files")
    p_adv_imp.add_argument("osv_path", type=str, help="Path to OSV JSON file or directory")
    p_adv_sync = adv_sub.add_parser("sync", help="Sync free OSV.dev advisories into local SQLite for offline scans")
    p_adv_sync.add_argument(
        "--prebuilt",
        action="store_true",
        help="Download weekly prebuilt compressed SQLite advisory DB from GitHub Releases (fastest)",
    )
    p_adv_sync.add_argument("--url", type=str, default=DEFAULT_PREBUILT_DB_URL, help="Custom prebuilt SQLite .gz URL")
    p_adv_sync.add_argument(
        "--ecosystems",
        type=str,
        default="PyPI,npm,Go,crates.io",
        help="Comma-separated OSV ecosystems when syncing directly from osv.dev (default: PyPI,npm,Go,crates.io)",
    )
    p_adv_list = adv_sub.add_parser("list", help="Show offline CVE coverage counts and sample records")
    p_adv_list.add_argument("--limit", type=int, default=25, help="Max custom advisory rows to print")
    adv_sub.add_parser("clear", help="Remove all synced/imported advisories")

    return parser


def _write_run_outputs(run, output_dir: Path) -> None:
    from forge.reporting.sbom import export_run_cyclonedx

    output_dir.mkdir(parents=True, exist_ok=True)
    for filename, report in run.reports.items():
        (output_dir / filename).write_text(report.content, encoding="utf-8")
    (output_dir / f"{run.run_id}.json").write_text(export_run_json(run), encoding="utf-8")
    (output_dir / f"{run.run_id}.sarif").write_text(export_run_sarif(run), encoding="utf-8")
    (output_dir / "report.html").write_text(export_run_html(run), encoding="utf-8")
    (output_dir / "sbom.cdx.json").write_text(export_run_cyclonedx(run), encoding="utf-8")
    (output_dir / "health-badge.svg").write_text(
        render_health_badge_svg(run.health_score), encoding="utf-8"
    )
    for ds in ("diagnostics", "security", "tests", "inventory", "operations"):
        (output_dir / f"{run.run_id}_{ds}.csv").write_text(
            export_run_csv(run, dataset=ds), encoding="utf-8"
        )


def _check_ci_gate(run, fail_on: str | None) -> bool:
    """Return True if any diagnostic or security finding meets or exceeds fail_on severity."""
    if not fail_on:
        return False
    threshold = SEVERITY_ORDER[fail_on]
    for d in run.diagnostics:
        if SEVERITY_ORDER.get(d.severity.value, 99) <= threshold:
            return True
    for s in run.security_findings:
        if SEVERITY_ORDER.get(s.severity.value, 99) <= threshold:
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    # Keep MCP stdout 100% pure JSON-RPC by raising log threshold if needed
    if args.command == "mcp":
        configure_logging(level="ERROR", json_format=False)
    else:
        configure_logging(level=args.log_level, json_format=args.json_logs)

    settings = AppSettings(
        db_path=Path(args.db) if args.db else None,
        log_level=args.log_level,
    )

    if args.command == "serve":
        settings.host = args.host
        settings.port = args.port
        app = create_app(settings=settings)
        uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level.lower())
        return 0

    store = ForgeStore(settings.resolved_db_path())

    if args.command == "mcp":
        return ForgeMCPServer(store).serve_stdio()

    orchestrator = ForgeOrchestrator(store)

    if args.command == "advisories":
        if args.advisories_command == "import":
            records = load_osv_advisories_from_path(args.osv_path)
            count = store.upsert_advisories(records, datetime.now(timezone.utc).isoformat())
            print(f"Imported {count} offline OSV advisory record(s) into {store.db_path}")
            return 0
        if args.advisories_command == "sync":
            if args.prebuilt:
                summary = download_prebuilt_advisory_db(store, url=args.url)
            else:
                ecos = [e.strip() for e in args.ecosystems.split(",") if e.strip()]
                summary = sync_osv_ecosystems(store, ecosystems=ecos)
            print(json.dumps(summary, indent=2))
            return 0
        if args.advisories_command == "list":
            builtin_total = sum(len(v) for v in LOCAL_VULN_ADVISORIES.values())
            stored_total = store.count_advisories()
            print(f"Built-in curated advisories: {builtin_total}")
            print(f"Custom imported OSV advisories: {stored_total}")
            if stored_total > 0 and args.limit > 0:
                with store._connect() as conn:
                    rows = conn.execute(
                        "SELECT advisory_id, ecosystem, package_name, fixed_version, severity "
                        "FROM advisories ORDER BY ecosystem, package_name LIMIT ?",
                        (args.limit,),
                    ).fetchall()
                for r in rows:
                    print(f"  - [{r['ecosystem']}] {r['package_name']} < {r['fixed_version']} ({r['advisory_id']}, {r['severity']})")
                if stored_total > args.limit:
                    print(f"  ... ({stored_total - args.limit:,} more offline advisories indexed in SQLite)")
            return 0
        if args.advisories_command == "clear":
            deleted = store.clear_advisories()
            print(f"Cleared {deleted} custom imported advisory record(s).")
            return 0

    if args.command in {"inspect", "check"}:
        cfg: AnalysisConfig = load_analysis_config(args.config)
        is_check = args.command == "check"
        if is_check:
            cfg.generate_reports = bool(args.output_dir)
            cfg.high_signal_only = not bool(getattr(args, "strict", False))
            cfg.scan_pr_guardrails = True
            cfg.federate_native_tools = True
        else:
            if getattr(args, "high_signal", False):
                cfg.high_signal_only = True
            if args.pr_guard:
                cfg.scan_pr_guardrails = True

        if args.changed_only:
            cfg.changed_only = True
        if args.base_ref:
            cfg.base_ref = args.base_ref
        if args.git_history:
            cfg.scan_git_history_secrets = True
        if args.federate:
            cfg.federate_native_tools = True
        if args.osv_live:
            cfg.osv_live_lookup = True
        if args.run_tests:
            cfg.run_tests = True
        if args.confirm_test_execution:
            cfg.user_confirmed_test_execution = True

        run = orchestrator.execute_analysis(args.repo_path, config=cfg)

        fix_report = None
        verification_cmp = None
        if args.fix:
            fix_report = apply_autofixes(
                args.repo_path,
                run,
                dry_run=args.dry_run,
                federate_ruff=cfg.federate_native_tools,
            )
            if not args.dry_run and fix_report.files_modified:
                after_run = orchestrator.execute_analysis(args.repo_path, config=cfg)
                verification_cmp = orchestrator.compare_runs(run.run_id, after_run.run_id)
                run = after_run

        if args.output_dir:
            _write_run_outputs(run, Path(args.output_dir))
        if args.sarif_out:
            sarif_path = Path(args.sarif_out)
            sarif_path.parent.mkdir(parents=True, exist_ok=True)
            sarif_path.write_text(export_run_sarif(run), encoding="utf-8")

        if args.github_annotations:
            ann = format_github_annotations(run, high_signal_only=cfg.high_signal_only)
            if ann:
                print(ann)

        if args.print_json:
            if fix_report is not None:
                payload = json.loads(export_run_json(run, include_report_bodies=False))
                payload["autofix"] = fix_report.to_dict()
                if verification_cmp is not None:
                    payload["autofix_verification"] = {
                        "resolved_diagnostics": len(verification_cmp.diagnostic_delta.resolved),
                        "new_diagnostics": len(verification_cmp.diagnostic_delta.newly_introduced),
                        "resolved_security": len(verification_cmp.security_delta.resolved),
                        "new_security": len(verification_cmp.security_delta.newly_introduced),
                    }
                print(json.dumps(payload, indent=2))
            else:
                print(export_run_json(run, include_report_bodies=False))
        else:
            print(f"Run ID:            {run.run_id}")
            print(f"Repository:        {run.repo_name} ({run.repo_path})")
            print(f"Fingerprint:       {run.project_fingerprint}")
            print(f"Health Score:      {run.health_score.grade} ({run.health_score.score}/100)")
            print(f"Files / Lines:     {run.inventory.total_files} files / {run.inventory.total_lines} lines")
            print(f"Diagnostics:       {len(run.diagnostics)} findings")
            print(f"Security:          {len(run.security_findings)} findings")
            if fix_report is not None:
                mode = "DRY-RUN" if fix_report.dry_run else "APPLIED"
                print(
                    f"Auto-Fix ({mode}): {len(fix_report.fixes_applied)} fix(es) across {len(fix_report.files_modified)} file(s)"
                )
                if fix_report.dry_run:
                    for fp, diff in fix_report.unified_diffs.items():
                        print(diff, end="")
                elif verification_cmp is not None:
                    print(
                        f"Fix Verification:  resolved_diag={len(verification_cmp.diagnostic_delta.resolved)}, "
                        f"new_diag={len(verification_cmp.diagnostic_delta.newly_introduced)}, "
                        f"resolved_sec={len(verification_cmp.security_delta.resolved)}, "
                        f"new_sec={len(verification_cmp.security_delta.newly_introduced)}"
                    )
            if run.test_result.executed:
                print(
                    f"Tests Executed:    {run.test_result.passed} passed, {run.test_result.failed} failed, "
                    f"{run.test_result.errors} errors ({run.test_result.duration_ms:.1f} ms)"
                )
            else:
                print(
                    f"Tests Discovered:  {run.test_result.discovered_test_count} (not executed; pass --run-tests --confirm-test-execution to run)"
                )
            print(
                f"Time Savings:      Actual {run.time_savings.total_actual_ms:.1f} ms vs "
                f"{run.time_savings.total_manual_baseline_minutes:.2f} min manual baseline "
                f"(Est. saved: {run.time_savings.estimated_time_saved_minutes:.2f} min)"
            )
            print(f"Reports Generated: {len(run.reports)}")

        if _check_ci_gate(run, args.fail_on):
            print(
                f"CI Gate Failed: findings at or above severity '{args.fail_on}' detected.",
                file=sys.stderr,
            )
            return 2
        return 0

    if args.command == "list":
        runs = store.list_runs(limit=args.limit)
        if not runs:
            print("No persisted runs found.")
            return 0
        for r in runs:
            print(
                f"{r.run_id} | {r.created_at} | {r.repo_name} | {r.health_grade}({r.health_score}) | "
                f"diag={r.diagnostic_count} | sec={r.security_count} | "
                f"tests={'YES' if r.tests_executed else 'NO'} "
                f"({r.tests_passed}P/{r.tests_failed}F/{r.tests_errors}E) | saved={r.estimated_saved_minutes:.1f}m"
            )
        return 0

    if args.command == "reproduce":
        run = orchestrator.reproduce_run(args.run_id)
        if args.output_dir:
            _write_run_outputs(run, Path(args.output_dir))
        print(f"Reproduced {args.run_id} -> new Run ID: {run.run_id} (fingerprint={run.project_fingerprint[:16]})")
        return 0

    if args.command == "compare":
        cmp = orchestrator.compare_runs(args.base_run_id, args.target_run_id)
        if args.markdown_summary:
            print(format_comparison_markdown(cmp))
        elif args.print_json:
            print(json.dumps(cmp.model_dump(mode="json"), indent=2))
        else:
            print(f"Comparison: {cmp.base_run_id} -> {cmp.target_run_id}")
            print(f"Same Fingerprint:  {cmp.same_fingerprint}")
            print(f"Env Differences:   {len(cmp.environmental_differences)}")
            print(
                f"Diagnostics Delta: resolved={len(cmp.diagnostic_delta.resolved)}, "
                f"persisting={len(cmp.diagnostic_delta.persisting)}, new={len(cmp.diagnostic_delta.newly_introduced)}"
            )
            print(
                f"Security Delta:    resolved={len(cmp.security_delta.resolved)}, "
                f"persisting={len(cmp.security_delta.persisting)}, new={len(cmp.security_delta.newly_introduced)}"
            )
            print(
                f"Tests Delta:       newly_passing={len(cmp.test_delta.newly_passing)}, "
                f"newly_failing={len(cmp.test_delta.newly_failing)}, still_failing={len(cmp.test_delta.still_failing)}"
            )
        return 0

    if args.command == "impact":
        from forge.analyzers.impact_graph import compute_blast_radius
        from forge.analyzers.pr_guard import get_git_changed_files
        from forge.analyzers.repository import analyze_repository

        targets = list(args.files) if args.files else sorted(get_git_changed_files(args.repo_path, base_ref=args.base_ref))
        inventory, text_cache = analyze_repository(args.repo_path, AnalysisConfig(generate_reports=False))
        res = compute_blast_radius(inventory, text_cache, targets)
        if args.print_json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Target files:          {', '.join(res['target_files']) or '(none)'}")
            print(f"Dependency graph:      {res['graph_nodes']} files, {res['graph_edges']} local import edges")
            print(f"Direct dependents:     {len(res['direct_dependents'])}")
            print(f"Transitive dependents: {len(res['transitive_dependents'])}")
            print(f"Recommended tests:     {', '.join(res['recommended_tests']) or '(none matched)'}")
            print(f"Circular cycles:       {len(res['circular_dependencies'])}")
        return 0

    if args.command == "hotspots":
        from forge.analyzers.hotspots import analyze_git_hotspots

        run = orchestrator.execute_analysis(
            args.repo_path,
            config=AnalysisConfig(generate_reports=False, high_signal_only=True),
        )
        res = analyze_git_hotspots(
            args.repo_path,
            run=run,
            max_commits=args.max_commits,
            limit=args.limit,
        )
        if args.print_json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Git Commits Analyzed:  {res.get('commits_analyzed', 0)} ({res.get('distinct_contributors', 0)} contributors)")
            for h in res.get("hotspots", []):
                bf = " [BUS-FACTOR=1]" if h["bus_factor_risk"] else ""
                print(
                    f"  risk={h['risk_score']:5.1f} | commits={h['commits']:3d} | "
                    f"diag={h['diagnostics']} sec={h['security_findings']} | {h['file_path']}{bf}"
                )
        return 0

    if args.command == "export":
        run = store.get_run(args.run_id)
        if run is None:
            print(f"Run not found: {args.run_id}", file=sys.stderr)
            return 1
        if args.format == "json":
            output = export_run_json(run)
        elif args.format == "sarif":
            output = export_run_sarif(run)
        elif args.format == "html":
            output = export_run_html(run)
        elif args.format == "cyclonedx":
            from forge.reporting.sbom import export_run_cyclonedx

            output = export_run_cyclonedx(run)
        elif args.format == "badge":
            output = render_health_badge_svg(run.health_score)
        elif args.format == "github-annotations":
            output = format_github_annotations(run)
        else:
            output = export_run_csv(run, dataset=args.dataset)
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
            print(f"Exported to {args.out}")
        else:
            print(output)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
