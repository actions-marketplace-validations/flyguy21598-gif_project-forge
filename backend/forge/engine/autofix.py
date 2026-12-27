"""Deterministic Auto-Fix Engine (`forge check --fix` / `--dry-run`).

Applies safe, zero-hallucination, AST-verified code fixes for confirmed findings:
- Python:
  - `DIAG-ERR-001`: bare `except:` -> `except Exception:`
  - `DIAG-DEAD-002`: remove unused single-symbol import lines (re-verified via `ast.parse`)
  - `SEC-INJ-003`: `yaml.load(x)` (single-arg unsafe call) -> `yaml.safe_load(x)`
  - `SEC-CFG-002`: disabled TLS verification -> `verify=True`
- JavaScript / TypeScript:
  - `DIAG-JS-RUNTIME-001`: remove standalone `debugger;` statements
- Go:
  - `DIAG-GO-DEAD-001`: remove unused import lines inside Go `import (...)` blocks
- Optional native federation (`federate_ruff=True`): delegates Python fixes to `ruff check --fix` if installed.
"""

from __future__ import annotations

import ast
import difflib
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge.models import RunRecord

BARE_EXCEPT_RE = re.compile(r"^(\s*)except\s*:\s*(#.*)?$")
YAML_UNSAFE_LOAD_RE = re.compile(r"\byaml\.load\s*\(([^,)]+)\)")
VERIFY_FALSE_RE = re.compile(r"\bverify\s*=\s*False\b")
JS_DEBUGGER_LINE_RE = re.compile(r"^\s*debugger\s*;?\s*(?://.*)?$")


@dataclass
class FixAction:
    file_path: str
    line_number: int
    rule_id: str
    description: str
    applied: bool


@dataclass
class AutofixReport:
    dry_run: bool
    files_modified: list[str] = field(default_factory=list)
    fixes_applied: list[FixAction] = field(default_factory=list)
    fixes_skipped: list[FixAction] = field(default_factory=list)
    unified_diffs: dict[str, str] = field(default_factory=dict)
    federated_tools_run: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "files_modified": self.files_modified,
            "applied_count": len(self.fixes_applied),
            "skipped_count": len(self.fixes_skipped),
            "fixes_applied": [
                {
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "rule_id": f.rule_id,
                    "description": f.description,
                }
                for f in self.fixes_applied
            ],
            "federated_tools_run": self.federated_tools_run,
            "unified_diffs": self.unified_diffs,
        }


def apply_autofixes(
    repo_path: str | Path,
    run: RunRecord,
    dry_run: bool = False,
    federate_ruff: bool = False,
    allowed_files: set[str] | None = None,
) -> AutofixReport:
    """Apply safe deterministic fixes for findings in `run` and verify syntax before writing."""
    root = Path(repo_path).resolve()
    report = AutofixReport(dry_run=dry_run)

    # Group fixable items by file_path -> list[(line_number, rule_id, title)]
    targets_by_file: dict[str, list[tuple[int, str, str]]] = {}

    for d in run.diagnostics:
        if d.rule_id in {"DIAG-ERR-001", "DIAG-DEAD-002", "DIAG-JS-RUNTIME-001", "DIAG-GO-DEAD-001"} and d.line_number:
            if allowed_files is not None and d.file_path not in allowed_files:
                continue
            targets_by_file.setdefault(d.file_path, []).append((d.line_number, d.rule_id, d.title))

    for s in run.security_findings:
        if s.rule_id in {"SEC-INJ-003", "SEC-CFG-002"} and s.line_number:
            if allowed_files is not None and s.file_path not in allowed_files:
                continue
            targets_by_file.setdefault(s.file_path, []).append((s.line_number, s.rule_id, s.title))

    for rel_path, items in sorted(targets_by_file.items()):
        abs_path = root / rel_path
        if not abs_path.is_file():
            continue
        try:
            original_text = abs_path.read_text(encoding="utf-8")
        except Exception:
            continue

        lines = original_text.splitlines(keepends=True)
        # Process highest line number first so line deletions never shift earlier indices
        file_actions: list[FixAction] = []
        seen_lines: set[tuple[int, str]] = set()

        for lineno, rule_id, title in sorted(items, key=lambda x: x[0], reverse=True):
            if (lineno, rule_id) in seen_lines or lineno < 1 or lineno > len(lines):
                continue
            seen_lines.add((lineno, rule_id))
            idx = lineno - 1
            raw_line = lines[idx]
            ending = "\r\n" if raw_line.endswith("\r\n") else ("\n" if raw_line.endswith("\n") else "")
            body = raw_line[:-len(ending)] if ending else raw_line

            if rule_id == "DIAG-ERR-001":
                m = BARE_EXCEPT_RE.match(body)
                if m:
                    indent = m.group(1)
                    comment = f"  {m.group(2)}" if m.group(2) else ""
                    lines[idx] = f"{indent}except Exception:{comment}{ending}"
                    file_actions.append(FixAction(rel_path, lineno, rule_id, "Replaced bare `except:` with `except Exception:`", True))

            elif rule_id == "SEC-INJ-003":
                if "Loader=" not in body and YAML_UNSAFE_LOAD_RE.search(body):
                    patched = YAML_UNSAFE_LOAD_RE.sub(r"yaml.safe_load(\1)", body)
                    if patched != body:
                        lines[idx] = patched + ending
                        file_actions.append(FixAction(rel_path, lineno, rule_id, "Replaced unsafe `yaml.load(...)` with `yaml.safe_load(...)`", True))

            elif rule_id == "SEC-CFG-002":
                if VERIFY_FALSE_RE.search(body):
                    patched = VERIFY_FALSE_RE.sub("verify=True", body)
                    if patched != body:
                        lines[idx] = patched + ending
                        file_actions.append(FixAction(rel_path, lineno, rule_id, "Enabled TLS certificate verification (`verify=True`)", True))

            elif rule_id == "DIAG-DEAD-002":
                # Safely remove single-symbol import line (avoid multi-import lines or parenthesized blocks)
                stripped = body.strip()
                if (
                    stripped.startswith(("import ", "from "))
                    and "," not in stripped
                    and "(" not in stripped
                    and "\\" not in stripped
                ):
                    lines.pop(idx)
                    file_actions.append(FixAction(rel_path, lineno, rule_id, f"Removed unused Python import `{stripped}`", True))
                else:
                    report.fixes_skipped.append(FixAction(rel_path, lineno, rule_id, f"Skipped multi-symbol import on L{lineno}", False))

            elif rule_id == "DIAG-JS-RUNTIME-001":
                if JS_DEBUGGER_LINE_RE.match(body):
                    lines.pop(idx)
                    file_actions.append(FixAction(rel_path, lineno, rule_id, "Removed leftover `debugger;` statement", True))

            elif rule_id == "DIAG-GO-DEAD-001":
                stripped = body.strip()
                if stripped.startswith('"') or stripped.startswith("import "):
                    lines.pop(idx)
                    file_actions.append(FixAction(rel_path, lineno, rule_id, f"Removed unused Go import `{stripped}`", True))

        if not file_actions:
            continue

        new_text = "".join(lines)
        if new_text == original_text:
            continue

        # AST safety check for Python files: never write syntax-breaking edits
        if rel_path.endswith(".py"):
            try:
                ast.parse(new_text, filename=rel_path)
            except SyntaxError:
                for act in file_actions:
                    act.applied = False
                    report.fixes_skipped.append(act)
                continue

        diff = "".join(
            difflib.unified_diff(
                original_text.splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
            )
        )
        report.unified_diffs[rel_path] = diff
        report.files_modified.append(rel_path)
        report.fixes_applied.extend(reversed(file_actions))

        if not dry_run:
            abs_path.write_text(new_text, encoding="utf-8")

    # Optional native Ruff auto-fix federation (bundled out of the box)
    if federate_ruff:
        from forge.analyzers.federation import _resolve_ruff_bin

        ruff_bin = _resolve_ruff_bin()
        if ruff_bin:
            cmd = [ruff_bin, "check", "--fix"]
            if dry_run:
                cmd.append("--diff")
            if allowed_files:
                py_targets = [f for f in sorted(allowed_files) if f.endswith(".py") and (root / f).is_file()]
                if py_targets:
                    cmd.extend(py_targets)
                else:
                    cmd = []
            else:
                cmd.append(".")
            if cmd:
                subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=60, shell=False)
                report.federated_tools_run.append("ruff check --fix")

    return report
