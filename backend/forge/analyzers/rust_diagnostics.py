"""Rust Static Diagnostics Analyzer (Module B Extension — Resolves Issue #20).

Detects evidence-based issues in .rs source files:
- `unsafe { ... }` blocks missing an adjacent `// SAFETY:` justification comment
- `.unwrap()` / `.expect(...)` calls in non-test library code
- Leftover `todo!()` / `unimplemented!()` macros in production code
"""

from __future__ import annotations

import hashlib
import re

from forge.models import DiagnosticFinding, RepositoryInventory, Severity

RS_UNSAFE_RE = re.compile(r"""\bunsafe\s*\{""")
RS_UNWRAP_RE = re.compile(r"""\.(?:unwrap|expect)\s*\(""")
RS_TODO_RE = re.compile(r"""\b(?:todo|unimplemented)!\s*\(""")
RS_CFG_TEST_RE = re.compile(r"""#\[\s*cfg\s*\(\s*test\s*\)\s*\]""")


def _make_rs_id(rule_id: str, file_path: str, line_number: int, discriminator: str) -> str:
    raw = f"{rule_id}|{file_path}|{line_number}|{discriminator}"
    return "diag-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return f"L{lineno}: {lines[lineno - 1].strip()[:180]}"
    return ""


def _find_cfg_test_start(lines: list[str]) -> int | None:
    """Return 1-indexed line number where inline `#[cfg(test)]` begins, if present."""
    for idx, line in enumerate(lines, start=1):
        if RS_CFG_TEST_RE.search(line):
            return idx
    return None


def run_rust_diagnostics(
    inventory: RepositoryInventory,
    text_cache: dict[str, str],
) -> list[DiagnosticFinding]:
    """Run static diagnostics on Rust source files."""
    findings: list[DiagnosticFinding] = []

    for f in inventory.files:
        if f.language != "Rust" or f.is_binary or f.is_test:
            continue
        raw = text_cache.get(f.path, "")
        if not raw:
            continue

        lines = raw.splitlines()
        cfg_test_line = _find_cfg_test_start(lines)
        is_binary_entry = f.path.endswith("main.rs") or "/bin/" in f.path

        for lineno, line in enumerate(lines, start=1):
            if cfg_test_line is not None and lineno >= cfg_test_line:
                break
            stripped = line.strip()
            if not stripped or stripped.startswith("//"):
                continue
            code_part = line.split("//", 1)[0]

            # 1. `unsafe {` without adjacent `// SAFETY:` comment
            if RS_UNSAFE_RE.search(code_part):
                prev_window = "\n".join(lines[max(0, lineno - 4) : lineno])
                if "SAFETY:" not in prev_window.upper():
                    findings.append(
                        DiagnosticFinding(
                            finding_id=_make_rs_id("DIAG-RS-UNSAFE-001", f.path, lineno, "unsafe_no_safety"),
                            rule_id="DIAG-RS-UNSAFE-001",
                            category="runtime_risk",
                            severity=Severity.HIGH,
                            evidence_status="confirmed",
                            file_path=f.path,
                            line_number=lineno,
                            title=f"`unsafe` block without `// SAFETY:` invariant comment in {f.path}",
                            explanation="Undocumented `unsafe` blocks obscure the memory-safety invariants callers and maintainers must uphold.",
                            evidence=_snippet(lines, lineno),
                            reproduction=f"Inspect `unsafe` block at {f.path}:L{lineno}.",
                            suggested_fix="Add an explicit `// SAFETY: ...` comment immediately above the `unsafe` block documenting why the invariants hold, or replace with safe Rust.",
                            verification_method="Run `cargo clippy -- -W clippy::undocumented_unsafe_blocks` and `cargo test`.",
                        )
                    )

            # 2. `.unwrap()` / `.expect()` in non-binary library code
            if not is_binary_entry and RS_UNWRAP_RE.search(code_part):
                findings.append(
                    DiagnosticFinding(
                        finding_id=_make_rs_id("DIAG-RS-PANIC-001", f.path, lineno, "lib_unwrap"),
                        rule_id="DIAG-RS-PANIC-001",
                        category="error_handling",
                        severity=Severity.MEDIUM,
                        evidence_status="static_indicator",
                        file_path=f.path,
                        line_number=lineno,
                        title=f"`.unwrap()` / `.expect()` can panic in library code ({f.path})",
                        explanation="Calling `.unwrap()` or `.expect()` in reusable library crates panics the caller's process instead of propagating a `Result` or `Option`.",
                        evidence=_snippet(lines, lineno),
                        reproduction=f"Inspect panic-capable unwrap at {f.path}:L{lineno}.",
                        suggested_fix="Propagate errors using `?`, `ok_or(...)`, or explicit pattern matching instead of `.unwrap()`.",
                        verification_method="Run `cargo clippy -- -W clippy::unwrap_used` and `cargo test`.",
                    )
                )

            # 3. Leftover `todo!()` / `unimplemented!()`
            if RS_TODO_RE.search(code_part):
                findings.append(
                    DiagnosticFinding(
                        finding_id=_make_rs_id("DIAG-RS-TODO-001", f.path, lineno, "todo_macro"),
                        rule_id="DIAG-RS-TODO-001",
                        category="runtime_risk",
                        severity=Severity.HIGH,
                        evidence_status="confirmed",
                        file_path=f.path,
                        line_number=lineno,
                        title=f"Unfinished `todo!()` / `unimplemented!()` macro in {f.path}",
                        explanation="Executing `todo!()` or `unimplemented!()` always panics at runtime.",
                        evidence=_snippet(lines, lineno),
                        reproduction=f"Inspect macro call at {f.path}:L{lineno}.",
                        suggested_fix="Implement the missing logic or return a structured error variant before shipping.",
                        verification_method="Confirm macro is replaced and covered by `cargo test`.",
                    )
                )

    return findings
