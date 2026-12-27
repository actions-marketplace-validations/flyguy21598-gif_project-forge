"""Dead-Dependency & Unused-Package Detector (Knip/Vulture-style — v3.1).

Detects runtime dependencies declared in `requirements.txt` or `package.json` (`dependencies`)
that are never imported anywhere in the repository source code, helping shrink install size
and CVE attack surface. Excludes well-known CLI/runtime plugins (uvicorn, gunicorn, ruff, etc.)
to keep signal clean.
"""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path

from forge.analyzers.diagnostics import PACKAGE_IMPORT_ALIASES, _normalize_pkg_name
from forge.models import DiagnosticFinding, RepositoryInventory, Severity

# Runtime servers / drivers / CLI plugins rarely imported directly in source files
IMPLICIT_PYTHON_RUNTIME_DEPS: set[str] = {
    "uvicorn", "gunicorn", "hypercorn", "daphne", "ruff", "pytest", "mypy",
    "black", "flake8", "isort", "pip", "setuptools", "wheel", "build", "twine",
    "python_multipart", "psycopg2", "psycopg2_binary", "asyncpg", "pymysql",
    "aiomysql", "cryptography", "certifi", "charset_normalizer", "idna", "urllib3",
    "typing_extensions", "colorama", "watchfiles", "uvloop", "httptools", "websockets",
    "anyio", "sniffio", "h11", "starlette", "annotated_types", "pydantic_core",
    "alembic", "celery", "flower", "sentry_sdk", "ddtrace", "newrelic",
}

IMPLICIT_NPM_RUNTIME_DEPS: set[str] = {
    "typescript", "vite", "webpack", "esbuild", "rollup", "parcel", "next",
    "nuxt", "astro", "svelte", "tailwindcss", "postcss", "autoprefixer",
    "eslint", "prettier", "jest", "vitest", "mocha", "playwright", "cypress",
    "ts-node", "tsx", "nodemon", "concurrently", "rimraf", "cross-env",
    "react-scripts", "react-dom", "core-js", "regenerator-runtime",
}

JS_SPEC_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]*?\s+from\s+)?|require\s*\(\s*|export\s+[\s\S]*?\s+from\s+)['"]([^.'"][^'"]*)['"]"""
)


def _dep_id(file_path: str, pkg_name: str) -> str:
    raw = f"DIAG-DEP-UNUSED-001|{file_path}|{pkg_name.lower()}"
    return "diag-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _collect_imported_python_roots(inventory: RepositoryInventory, text_cache: dict[str, str]) -> set[str]:
    roots: set[str] = set()
    for f in inventory.files:
        if f.language != "Python" or f.is_binary:
            continue
        text = text_cache.get(f.path, "")
        if not text:
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            for m in re.finditer(r"^\s*(?:from|import)\s+([A-Za-z0-9_]+)", text, re.M):
                roots.add(_normalize_pkg_name(m.group(1)))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(_normalize_pkg_name(alias.name.split(".")[0]))
            elif isinstance(node, ast.ImportFrom) and node.module and (node.level or 0) == 0:
                roots.add(_normalize_pkg_name(node.module.split(".")[0]))
    return roots


def _collect_imported_npm_packages(inventory: RepositoryInventory, text_cache: dict[str, str]) -> set[str]:
    pkgs: set[str] = set()
    for f in inventory.files:
        if f.language not in {"TypeScript", "JavaScript"} or f.is_binary:
            continue
        text = text_cache.get(f.path, "")
        if not text:
            continue
        for m in JS_SPEC_RE.finditer(text):
            spec = m.group(1)
            if spec.startswith("@"):
                parts = spec.split("/")
                if len(parts) >= 2:
                    pkgs.add(f"{parts[0]}/{parts[1]}".lower())
            else:
                pkgs.add(spec.split("/")[0].lower())
    return pkgs


def find_unused_dependencies(
    inventory: RepositoryInventory,
    text_cache: dict[str, str],
) -> list[DiagnosticFinding]:
    """Identify declared runtime dependencies that have zero import references in the repository."""
    findings: list[DiagnosticFinding] = []
    has_py = any(f.language == "Python" for f in inventory.files)
    has_js = any(f.language in {"TypeScript", "JavaScript"} for f in inventory.files)

    py_imported = _collect_imported_python_roots(inventory, text_cache) if has_py else set()
    npm_imported = _collect_imported_npm_packages(inventory, text_cache) if has_js else set()

    # Build reverse alias lookup: normalized_pkg -> set[normalized_import_names]
    pkg_to_imports: dict[str, set[str]] = {}
    for pkg_key, aliases in PACKAGE_IMPORT_ALIASES.items():
        pkg_to_imports[_normalize_pkg_name(pkg_key)] = {_normalize_pkg_name(a) for a in aliases}

    seen: set[tuple[str, str]] = set()
    for dep in inventory.dependencies:
        if dep.is_dev:
            continue
        eco = dep.ecosystem.lower()
        key = (eco, dep.name.lower())
        if key in seen:
            continue
        seen.add(key)

        if eco == "python" and has_py and Path(dep.source_file).name == "requirements.txt":
            norm = _normalize_pkg_name(dep.name)
            if norm in IMPLICIT_PYTHON_RUNTIME_DEPS:
                continue
            possible_imports = {norm} | pkg_to_imports.get(norm, set())
            if norm.startswith("python_"):
                possible_imports.add(norm[len("python_") :])
            if norm.startswith("py") and len(norm) > 3:
                possible_imports.add(norm[2:])
            if not (possible_imports & py_imported):
                findings.append(
                    DiagnosticFinding(
                        finding_id=_dep_id(dep.source_file, dep.name),
                        rule_id="DIAG-DEP-UNUSED-001",
                        category="dead_code",
                        severity=Severity.LOW,
                        evidence_status="static_indicator",
                        file_path=dep.source_file,
                        line_number=1,
                        title=f"Potentially unused Python dependency `{dep.name}` in {dep.source_file}",
                        explanation=(
                            f"`{dep.name}` is declared in `{dep.source_file}`, but no Python file in the repository imports it statically."
                        ),
                        evidence=f"{dep.source_file}: `{dep.name}{dep.version_spec}` has 0 static imports",
                        reproduction=f"Search repository for imports of `{dep.name}`.",
                        suggested_fix=f"Remove `{dep.name}` from `{dep.source_file}` if it is not loaded dynamically as a plugin/CLI tool.",
                        verification_method="Remove the dependency in a clean virtualenv and run the full test suite.",
                    )
                )

        elif eco == "npm" and has_js and Path(dep.source_file).name == "package.json":
            low = dep.name.lower()
            if low in IMPLICIT_NPM_RUNTIME_DEPS or low.startswith("@types/"):
                continue
            if low not in npm_imported:
                findings.append(
                    DiagnosticFinding(
                        finding_id=_dep_id(dep.source_file, dep.name),
                        rule_id="DIAG-DEP-UNUSED-001",
                        category="dead_code",
                        severity=Severity.LOW,
                        evidence_status="static_indicator",
                        file_path=dep.source_file,
                        line_number=1,
                        title=f"Potentially unused npm dependency `{dep.name}` in {dep.source_file}",
                        explanation=(
                            f"`{dep.name}` is declared in `dependencies` of `{dep.source_file}`, but no JS/TS file imports it statically."
                        ),
                        evidence=f"{dep.source_file}: `{dep.name}` (`{dep.version_spec}`) has 0 static imports",
                        reproduction=f"Search JS/TS files for imports of `{dep.name}`.",
                        suggested_fix=f"Remove `{dep.name}` from `{dep.source_file}` (or move to `devDependencies` if build-only).",
                        verification_method="Run `npm ci && npm run build && npm test` after removing.",
                    )
                )

    return findings
