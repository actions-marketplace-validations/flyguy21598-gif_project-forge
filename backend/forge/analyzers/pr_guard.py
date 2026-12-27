"""PR Diff Guardrails, CI Security Escalation Scanner, Git-History Secret Scanner & GitHub Annotations.

Resolves:
- Issue #19: `--changed-only` git-diff incremental inspection
- Issue #21: `--github-annotations` inline PR diff workflow commands
- High-signal PR guardrails: deleted/skipped tests, GitHub Actions escalations, git-history secrets
"""

from __future__ import annotations

import hashlib
import math
import re
import subprocess
from collections import Counter
from pathlib import Path

from forge.analyzers.security import API_KEY_PATTERNS, _redact_secret
from forge.models import (
    DiagnosticFinding,
    RepositoryInventory,
    RunRecord,
    SecurityFinding,
    Severity,
)

TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?/|__tests__/|spec/|test_[^/]+\.py$|[^/]+_test\.(?:py|go)$|[^/]+\.(?:test|spec)\.(?:[cm]?[jt]sx?)$)"
)
SKIP_MARKER_RE = re.compile(
    r"""(?:@pytest\.mark\.skip|pytest\.skip\s*\(|@unittest\.skip|\b(?:it|test|describe)\.skip\s*\(|\bxit\s*\(|\bxdescribe\s*\(|#\[\s*ignore\b|\bt\.Skip(?:f|Now)?\s*\()"""
)
ASSERT_LINE_RE = re.compile(
    r"""(?:\bassert\b|\bassert_eq!|\bassert_ne!|\bexpect\s*\(|\bt\.(?:Error|Fatal|Errorf|Fatalf)\s*\()"""
)
UNPINNED_ACTION_RE = re.compile(
    r"""uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@(main|master)\b"""
)
CURL_PIPE_SH_RE = re.compile(r"""(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b""")
HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"""(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)\b\s*[:=]\s*["']([A-Za-z0-9+/_=-]{24,})["']"""
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _id(prefix: str, rule_id: str, file_path: str, line: int, disc: str) -> str:
    raw = f"{rule_id}|{file_path}|{line}|{disc}"
    return f"{prefix}-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _run_git(repo_path: Path, args: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=str(repo_path),
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except Exception:
        return None


def get_git_changed_files(repo_path: str | Path, base_ref: str | None = None) -> set[str]:
    """Return normalized relative paths of modified/untracked files relative to base_ref or working tree."""
    root = Path(repo_path).resolve()
    changed: set[str] = set()

    if base_ref:
        proc = _run_git(root, ["diff", "--name-only", f"{base_ref}...HEAD"])
        if proc and proc.returncode == 0:
            for line in proc.stdout.splitlines():
                s = line.strip().replace("\\", "/")
                if s:
                    changed.add(s)

    # Also include uncommitted / staged working tree changes (expand untracked directories)
    proc_wt = _run_git(root, ["status", "--porcelain", "-uall"])
    if proc_wt and proc_wt.returncode == 0:
        for line in proc_wt.stdout.splitlines():
            if len(line) >= 4:
                path_part = line[3:].strip()
                if " -> " in path_part:
                    path_part = path_part.split(" -> ", 1)[1].strip()
                path_part = path_part.strip('"').replace("\\", "/")
                if path_part:
                    changed.add(path_part)

    # Fallback when HEAD has no base_ref and working tree is clean: diff latest commit
    if not changed and not base_ref:
        proc_head = _run_git(root, ["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"])
        if proc_head and proc_head.returncode == 0:
            for line in proc_head.stdout.splitlines():
                s = line.strip().replace("\\", "/")
                if s:
                    changed.add(s)

    return changed


def scan_ci_workflow_security(
    inventory: RepositoryInventory,
    text_cache: dict[str, str],
) -> list[SecurityFinding]:
    """Scan `.github/workflows/*.yml|yaml` files for high-signal CI privilege escalations."""
    findings: list[SecurityFinding] = []
    for f in inventory.files:
        norm = f.path.replace("\\", "/")
        if not (norm.startswith(".github/workflows/") and norm.endswith((".yml", ".yaml"))):
            continue
        text = text_cache.get(f.path, "")
        if not text:
            continue
        lines = text.splitlines()

        # 1. pull_request_target + PR head checkout injection (pwn request)
        if "pull_request_target" in text and "github.event.pull_request.head" in text:
            lineno = next(
                (i for i, l in enumerate(lines, 1) if "pull_request_target" in l), 1
            )
            findings.append(
                SecurityFinding(
                    finding_id=_id("sec", "SEC-CI-001", f.path, lineno, "pwn_request"),
                    rule_id="SEC-CI-001",
                    category="ci_security",
                    severity=Severity.CRITICAL,
                    classification="verified_configuration_defect",
                    cwe="CWE-94",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=f.path,
                    line_number=lineno,
                    title=f"Dangerous `pull_request_target` checkout of untrusted PR head in {f.path}",
                    explanation="Checking out `github.event.pull_request.head` inside a `pull_request_target` workflow executes untrusted fork code with repository write tokens and secrets.",
                    evidence=f"L{lineno}: workflow triggers on `pull_request_target` and references `github.event.pull_request.head`",
                    reproduction=f"Inspect {f.path}:L{lineno} and checkout step.",
                    suggested_fix="Use `pull_request` instead, or never check out/execute untrusted PR head code inside `pull_request_target`.",
                    verification_method="Confirm untrusted PR code does not execute with privileged tokens.",
                )
            )

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            # 2. permissions: write-all
            if re.search(r"""^\s*permissions\s*:\s*write-all\b""", line):
                findings.append(
                    SecurityFinding(
                        finding_id=_id("sec", "SEC-CI-002", f.path, lineno, "write_all"),
                        rule_id="SEC-CI-002",
                        category="ci_security",
                        severity=Severity.HIGH,
                        classification="verified_configuration_defect",
                        cwe="CWE-250",
                        owasp="A05:2021 Security Misconfiguration",
                        file_path=f.path,
                        line_number=lineno,
                        title=f"Overly broad `permissions: write-all` in {f.path}",
                        explanation="Granting `write-all` gives every step and third-party action unrestricted write permissions across contents, packages, and pull requests.",
                        evidence=f"L{lineno}: {stripped[:140]}",
                        reproduction=f"Inspect {f.path}:L{lineno}.",
                        suggested_fix="Replace `write-all` with least-privilege permissions (e.g., `contents: read`).",
                        verification_method="Confirm workflow declares minimal required `permissions:`.",
                    )
                )

            # 3. curl | bash / wget | sh
            if CURL_PIPE_SH_RE.search(line):
                findings.append(
                    SecurityFinding(
                        finding_id=_id("sec", "SEC-CI-003", f.path, lineno, "curl_pipe_sh"),
                        rule_id="SEC-CI-003",
                        category="ci_security",
                        severity=Severity.HIGH,
                        classification="static_indicator",
                        cwe="CWE-829",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=f.path,
                        line_number=lineno,
                        title=f"Unverified remote script piped directly to shell in {f.path}",
                        explanation="Piping remote `curl`/`wget` output directly into `sh`/`bash` executes unverified remote code in CI without checksum validation.",
                        evidence=f"L{lineno}: {stripped[:140]}",
                        reproduction=f"Inspect {f.path}:L{lineno}.",
                        suggested_fix="Download the installer, verify its SHA-256 checksum, or install via a pinned package manager.",
                        verification_method="Confirm no unverified remote script is piped into a shell.",
                    )
                )

            # 4. Unpinned third-party action @main / @master
            m_act = UNPINNED_ACTION_RE.search(line)
            if m_act:
                action_name = m_act.group(1)
                if not action_name.startswith(("actions/", "github/")):
                    findings.append(
                        SecurityFinding(
                            finding_id=_id("sec", "SEC-CI-004", f.path, lineno, action_name),
                            rule_id="SEC-CI-004",
                            category="ci_security",
                            severity=Severity.MEDIUM,
                            classification="verified_configuration_defect",
                            cwe="CWE-829",
                            owasp="A08:2021 Software and Data Integrity Failures",
                            file_path=f.path,
                            line_number=lineno,
                            title=f"Third-party GitHub Action `{action_name}` pinned to mutable branch `@{m_act.group(2)}`",
                            explanation="Pinning third-party actions to `@main` or `@master` allows upstream commits to change CI execution silently.",
                            evidence=f"L{lineno}: {stripped[:140]}",
                            reproduction=f"Inspect {f.path}:L{lineno}.",
                            suggested_fix="Pin the action to a full 40-character commit SHA or an immutable version tag.",
                            verification_method="Confirm third-party actions use immutable tags or commit SHAs.",
                        )
                    )

    return findings


def scan_pr_diff_guardrails(
    repo_path: str | Path,
    base_ref: str | None = None,
) -> list[DiagnosticFinding]:
    """Inspect git diff for high-signal PR tampering (deleted test files, added skip markers, removed assertions)."""
    root = Path(repo_path).resolve()
    findings: list[DiagnosticFinding] = []

    diff_args = ["diff", "--unified=0", "--no-color"]
    if base_ref:
        diff_args.append(f"{base_ref}...HEAD")
    else:
        diff_args.append("HEAD")

    proc = _run_git(root, diff_args)
    if not proc or proc.returncode != 0 or not proc.stdout.strip():
        return findings

    current_file: str | None = None
    removed_asserts: dict[str, int] = {}
    added_asserts: dict[str, int] = {}
    current_new_line = 1

    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("diff --git "):
            current_file = None
            continue
        if raw_line.startswith("--- a/"):
            old_path = raw_line[6:].strip()
            current_file = old_path
            continue
        if raw_line.startswith("+++ "):
            if raw_line.strip() == "+++ /dev/null" and current_file and TEST_PATH_RE.search(current_file):
                findings.append(
                    DiagnosticFinding(
                        finding_id=_id("diag", "GUARD-TEST-001", current_file, 1, "deleted_test_file"),
                        rule_id="GUARD-TEST-001",
                        category="test_tampering",
                        severity=Severity.HIGH,
                        evidence_status="confirmed",
                        file_path=current_file,
                        line_number=1,
                        title=f"Test file deleted in diff: `{current_file}`",
                        explanation="Deleting a test file removes regression protection and is a common accidental or AI-generated shortcut to make CI pass.",
                        evidence=f"git diff deletes `{current_file}`",
                        reproduction=f"Run `git diff {base_ref or 'HEAD'} -- {current_file}`.",
                        suggested_fix="Restore the deleted test file or confirm its assertions were migrated to replacement tests.",
                        verification_method="Verify test suite coverage did not drop after restoring/migrating tests.",
                    )
                )
            elif raw_line.startswith("+++ b/"):
                current_file = raw_line[6:].strip()
            continue

        if raw_line.startswith("@@ "):
            m_hunk = re.search(r"\+(\d+)", raw_line)
            if m_hunk:
                current_new_line = int(m_hunk.group(1))
            continue

        if not current_file or not TEST_PATH_RE.search(current_file):
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            added = raw_line[1:]
            if SKIP_MARKER_RE.search(added):
                findings.append(
                    DiagnosticFinding(
                        finding_id=_id("diag", "GUARD-TEST-002", current_file, current_new_line, "added_skip"),
                        rule_id="GUARD-TEST-002",
                        category="test_tampering",
                        severity=Severity.HIGH,
                        evidence_status="confirmed",
                        file_path=current_file,
                        line_number=current_new_line,
                        title=f"Test skip/ignore marker added in `{current_file}`",
                        explanation="Newly added test skip/ignore annotations disable test verification in the diff.",
                        evidence=f"L{current_new_line}: +{added.strip()[:160]}",
                        reproduction=f"Inspect diff at {current_file}:L{current_new_line}.",
                        suggested_fix="Fix the underlying failure instead of skipping the test, or link an explicit tracking issue.",
                        verification_method="Remove the skip marker and confirm the test passes.",
                    )
                )
            if ASSERT_LINE_RE.search(added):
                added_asserts[current_file] = added_asserts.get(current_file, 0) + 1
            current_new_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            removed = raw_line[1:]
            if ASSERT_LINE_RE.search(removed):
                removed_asserts[current_file] = removed_asserts.get(current_file, 0) + 1

    for test_file, rem_count in removed_asserts.items():
        add_count = added_asserts.get(test_file, 0)
        if rem_count > add_count:
            findings.append(
                DiagnosticFinding(
                    finding_id=_id("diag", "GUARD-TEST-003", test_file, 1, f"removed_{rem_count}_{add_count}"),
                    rule_id="GUARD-TEST-003",
                    category="test_tampering",
                    severity=Severity.MEDIUM,
                    evidence_status="static_indicator",
                    file_path=test_file,
                    line_number=1,
                    title=f"Net assertions reduced in `{test_file}` (-{rem_count} / +{add_count})",
                    explanation="Diff removes more assertions than it adds in an existing test file, which may weaken test coverage.",
                    evidence=f"{test_file}: removed {rem_count} assertion line(s), added {add_count}",
                    reproduction=f"Run `git diff {base_ref or 'HEAD'} -- {test_file}`.",
                    suggested_fix="Confirm assertion removal was intentional and did not weaken regression checks.",
                    verification_method="Review diff and confirm behavior remains thoroughly asserted.",
                )
            )

    return findings


def scan_git_history_secrets(
    repo_path: str | Path,
    max_commits: int | None = None,
) -> list[SecurityFinding]:
    """Scan entire git commit history (or up to max_commits) for leaked API keys & high-entropy secrets (Gitleaks-style)."""
    root = Path(repo_path).resolve()
    findings: list[SecurityFinding] = []
    git_args = ["log", "-p", "--no-color", "--pretty=format:COMMIT:%H"]
    if max_commits is not None and max_commits > 0:
        git_args.insert(1, f"-n{max_commits}")
    proc = _run_git(root, git_args, timeout=120)
    if not proc or proc.returncode != 0 or not proc.stdout:
        return findings

    current_commit = "unknown"
    current_file = "unknown"
    seen: set[tuple[str, str, str]] = set()

    for line in proc.stdout.splitlines():
        if line.startswith("COMMIT:"):
            current_commit = line[7:].strip()[:12]
            continue
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        if current_file.endswith(("forge/analyzers/security.py", "forge/analyzers/pr_guard.py")):
            continue
        added = line[1:]

        # Known API key patterns
        for label, cwe, pattern, sev in API_KEY_PATTERNS:
            m = pattern.search(added)
            if m:
                token = m.group(1) if m.lastindex else m.group(0)
                redacted = _redact_secret(token)
                key = (current_file, label, redacted)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    SecurityFinding(
                        finding_id=_id("sec", "SEC-GIT-001", current_file, 1, f"{current_commit}:{label}:{redacted}"),
                        rule_id="SEC-GIT-001",
                        category="git_history_secret",
                        severity=sev,
                        classification="static_indicator",
                        cwe=cwe,
                        owasp="A02:2021 Cryptographic Failures",
                        file_path=current_file,
                        line_number=1,
                        title=f"Secret indicator ({label}) found in git history commit `{current_commit}` ({current_file})",
                        explanation=f"Commit `{current_commit}` introduced a string matching `{label}`. Even if deleted later, secrets remain recoverable in git history.",
                        evidence=f"commit {current_commit} | {current_file} | redacted `{redacted}`",
                        reproduction=f"Run `git show {current_commit} -- {current_file}`.",
                        suggested_fix="Revoke/rotate the credential immediately and purge it from git history (`git filter-repo`).",
                        verification_method="Verify credential rotation and re-run `forge check --git-history`.",
                    )
                )

        # High-entropy secret assignment
        m_ent = HIGH_ENTROPY_ASSIGN_RE.search(added)
        if m_ent:
            var_name, val = m_ent.group(1), m_ent.group(2)
            if _shannon_entropy(val) >= 3.8 and "example" not in val.lower() and "placeholder" not in val.lower():
                redacted = _redact_secret(val)
                key = (current_file, var_name, redacted)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    SecurityFinding(
                        finding_id=_id("sec", "SEC-GIT-002", current_file, 1, f"{current_commit}:{var_name}:{redacted}"),
                        rule_id="SEC-GIT-002",
                        category="git_history_secret",
                        severity=Severity.HIGH,
                        classification="static_indicator",
                        cwe="CWE-798",
                        owasp="A07:2021 Identification and Authentication Failures",
                        file_path=current_file,
                        line_number=1,
                        title=f"High-entropy secret assigned to `{var_name}` in git commit `{current_commit}` ({current_file})",
                        explanation=f"Commit `{current_commit}` assigns a high-entropy token (Shannon entropy >= 3.8) to `{var_name}`.",
                        evidence=f"commit {current_commit} | {var_name} = `{redacted}`",
                        reproduction=f"Run `git show {current_commit} -- {current_file}`.",
                        suggested_fix="Rotate the secret if real and scrub it from git history.",
                        verification_method="Confirm credential is rotated and absent from git history.",
                    )
                )

    return findings


def _gh_escape_prop(value: str) -> str:
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _gh_escape_msg(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_github_annotations(
    run: RunRecord,
    high_signal_only: bool = False,
) -> str:
    """Format diagnostic & security findings as GitHub Actions inline PR review annotations (Issue #21)."""
    lines: list[str] = []

    for d in run.diagnostics:
        if high_signal_only and d.evidence_status != "confirmed" and d.severity not in {Severity.CRITICAL, Severity.HIGH}:
            continue
        level = "error" if d.severity in {Severity.CRITICAL, Severity.HIGH} else "warning"
        file_p = _gh_escape_prop(d.file_path)
        title_p = _gh_escape_prop(f"PROJECT FORGE [{d.rule_id}] {d.title}")
        line_part = f",line={d.line_number}" if d.line_number else ""
        msg = _gh_escape_msg(f"{d.explanation} Fix: {d.suggested_fix}")
        lines.append(f"::{level} file={file_p}{line_part},title={title_p}::{msg}")

    for s in run.security_findings:
        level = "error" if s.severity in {Severity.CRITICAL, Severity.HIGH} else "warning"
        file_p = _gh_escape_prop(s.file_path)
        title_p = _gh_escape_prop(f"PROJECT FORGE [{s.rule_id}] {s.title}")
        line_part = f",line={s.line_number}" if s.line_number else ""
        msg = _gh_escape_msg(f"({s.classification}) {s.explanation} Fix: {s.suggested_fix}")
        lines.append(f"::{level} file={file_p}{line_part},title={title_p}::{msg}")

    return "\n".join(lines)
