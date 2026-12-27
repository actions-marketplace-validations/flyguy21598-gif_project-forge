"""Codebase Blast-Radius & Dependency Impact Graph (Module A/B Extension — v3.1).

Builds a deterministic static module import graph across Python, TypeScript/JavaScript, Go,
and Rust files to answer:
1. Blast radius: which downstream files directly or transitively depend on edited file(s)?
2. Minimal test scope: which test files cover those affected files?
3. Circular dependencies: are there import cycles in the codebase?
"""

from __future__ import annotations

import ast
import re
from collections import deque
from pathlib import Path
from typing import Any

from forge.models import RepositoryInventory

JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]*?\s+from\s+)?|require\s*\(\s*|export\s+[\s\S]*?\s+from\s+)['"](\.[^'"]+)['"]"""
)
RUST_MOD_RE = re.compile(r"""^\s*(?:pub\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;""", re.MULTILINE)
RUST_USE_CRATE_RE = re.compile(r"""\buse\s+crate::([A-Za-z_][A-Za-z0-9_]*)""")


def _build_python_module_index(inventory: RepositoryInventory) -> dict[str, str]:
    """Map dotted Python module paths -> repository relative file path."""
    mod_to_file: dict[str, str] = {}
    prefixes = ("src/", "backend/", "app/", "lib/", "packages/")
    for f in inventory.files:
        if not f.path.endswith(".py"):
            continue
        p = f.path.replace("\\", "/")
        variants = [p]
        for pref in prefixes:
            if p.startswith(pref):
                variants.append(p[len(pref) :])
        for v in variants:
            parts = v[:-3].split("/")
            if parts and parts[-1] == "__init__":
                parts = parts[:-1]
            if parts:
                mod_to_file[".".join(parts)] = p
    return mod_to_file


def _resolve_js_relative(importer: str, spec: str, file_set: set[str]) -> str | None:
    base_dir = Path(importer).parent
    raw = (base_dir / spec).as_posix()
    # Normalize ../ segments
    parts: list[str] = []
    for seg in raw.split("/"):
        if seg in {"", "."}:
            continue
        if seg == ".." and parts:
            parts.pop()
        elif seg != "..":
            parts.append(seg)
    norm = "/".join(parts)
    candidates = [norm]
    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        candidates.append(norm + ext)
        candidates.append(f"{norm}/index{ext}")
    for c in candidates:
        if c in file_set:
            return c
    return None


def build_dependency_graph(
    inventory: RepositoryInventory,
    text_cache: dict[str, str],
) -> dict[str, set[str]]:
    """Return adjacency map `{importer_rel_path: set_of_imported_local_rel_paths}`."""
    file_set = {f.path.replace("\\", "/") for f in inventory.files if not f.is_binary}
    py_mod_index = _build_python_module_index(inventory)
    graph: dict[str, set[str]] = {p: set() for p in file_set}

    for f in inventory.files:
        if f.is_binary:
            continue
        rel = f.path.replace("\\", "/")
        text = text_cache.get(f.path, "")
        if not text:
            continue

        if f.language == "Python":
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            cur_dir = Path(rel).parent
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        parts = alias.name.split(".")
                        for i in range(len(parts), 0, -1):
                            cand = py_mod_index.get(".".join(parts[:i]))
                            if cand and cand != rel:
                                graph[rel].add(cand)
                                break
                elif isinstance(node, ast.ImportFrom):
                    if node.level and node.level > 0:
                        target_dir = cur_dir
                        for _ in range(node.level - 1):
                            target_dir = target_dir.parent
                        mod_parts = node.module.split(".") if node.module else []
                        for alias in node.names:
                            probe_list = [mod_parts] if mod_parts else []
                            if alias.name != "*":
                                probe_list.insert(0, [*mod_parts, alias.name])
                            for probe in probe_list:
                                if not probe:
                                    continue
                                p_file = (target_dir / "/".join(probe)).as_posix()
                                for cand in (f"{p_file}.py", f"{p_file}/__init__.py"):
                                    cand_clean = cand.lstrip("./")
                                    if cand_clean in file_set and cand_clean != rel:
                                        graph[rel].add(cand_clean)
                                        break
                    elif node.module:
                        base_parts = node.module.split(".")
                        for alias in node.names:
                            candidates = [base_parts]
                            if alias.name != "*":
                                candidates.insert(0, [*base_parts, alias.name])
                            matched = False
                            for parts in candidates:
                                for i in range(len(parts), 0, -1):
                                    cand = py_mod_index.get(".".join(parts[:i]))
                                    if cand and cand != rel:
                                        graph[rel].add(cand)
                                        matched = True
                                        break
                                if matched:
                                    break

        elif f.language in {"TypeScript", "JavaScript"}:
            for m in JS_IMPORT_RE.finditer(text):
                resolved = _resolve_js_relative(rel, m.group(1), file_set)
                if resolved and resolved != rel:
                    graph[rel].add(resolved)

        elif f.language == "Rust":
            cur_dir = Path(rel).parent
            for m in RUST_MOD_RE.finditer(text):
                mod_name = m.group(1)
                for cand in (
                    (cur_dir / f"{mod_name}.rs").as_posix().lstrip("./"),
                    (cur_dir / mod_name / "mod.rs").as_posix().lstrip("./"),
                ):
                    if cand in file_set and cand != rel:
                        graph[rel].add(cand)
            for m in RUST_USE_CRATE_RE.finditer(text):
                mod_name = m.group(1)
                for cand in (f"src/{mod_name}.rs", f"src/{mod_name}/mod.rs"):
                    if cand in file_set and cand != rel:
                        graph[rel].add(cand)

    return graph


def find_circular_dependencies(graph: dict[str, set[str]], max_cycles: int = 20) -> list[list[str]]:
    """Detect directed import cycles in the local dependency graph."""
    visited: set[str] = set()
    in_stack: list[str] = []
    in_stack_set: set[str] = set()
    cycles: list[list[str]] = []
    seen_sigs: set[tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        if len(cycles) >= max_cycles:
            return
        visited.add(node)
        in_stack.append(node)
        in_stack_set.add(node)
        for nxt in sorted(graph.get(node, ())):
            if len(cycles) >= max_cycles:
                break
            if nxt not in visited:
                dfs(nxt)
            elif nxt in in_stack_set:
                idx = in_stack.index(nxt)
                cyc = in_stack[idx:] + [nxt]
                sig = tuple(sorted(cyc[:-1]))
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    cycles.append(cyc)
        in_stack.pop()
        in_stack_set.remove(node)

    for node in sorted(graph):
        if node not in visited:
            dfs(node)
    return cycles


def compute_blast_radius(
    inventory: RepositoryInventory,
    text_cache: dict[str, str],
    target_files: list[str],
) -> dict[str, Any]:
    """Compute direct & transitive blast radius, minimal test files to run, and import cycles."""
    graph = build_dependency_graph(inventory, text_cache)
    reverse_graph: dict[str, set[str]] = {n: set() for n in graph}
    for src, targets in graph.items():
        for dst in targets:
            reverse_graph.setdefault(dst, set()).add(src)

    test_files = {f.path.replace("\\", "/") for f in inventory.files if f.is_test}
    normalized_targets = [t.replace("\\", "/").lstrip("./") for t in target_files if t]

    # BFS over reverse edges to find all files impacted by target_files
    distances: dict[str, int] = {}
    q: deque[tuple[str, int]] = deque()
    for t in normalized_targets:
        if t in graph or t in reverse_graph:
            distances[t] = 0
            q.append((t, 0))

    while q:
        cur, dist = q.popleft()
        for dep in sorted(reverse_graph.get(cur, ())):
            if dep not in distances:
                distances[dep] = dist + 1
                q.append((dep, dist + 1))

    direct_dependents = sorted(k for k, d in distances.items() if d == 1)
    transitive_dependents = sorted(k for k, d in distances.items() if d > 1)
    impacted_all = sorted(distances.keys())
    recommended_tests = sorted(f for f in impacted_all if f in test_files)

    # Also match stem-based tests (e.g. auth.py -> tests/test_auth.py) if not explicitly importing
    target_stems = {Path(t).stem.lower() for t in impacted_all}
    for tf in sorted(test_files):
        tf_stem = Path(tf).stem.lower()
        if any(s and (tf_stem == f"test_{s}" or tf_stem == f"{s}_test" or tf_stem == f"{s}.test") for s in target_stems):
            if tf not in recommended_tests:
                recommended_tests.append(tf)
    recommended_tests.sort()

    cycles = find_circular_dependencies(graph)
    total_edges = sum(len(v) for v in graph.values())

    return {
        "target_files": normalized_targets,
        "graph_nodes": len(graph),
        "graph_edges": total_edges,
        "direct_dependents": direct_dependents,
        "transitive_dependents": transitive_dependents,
        "total_impacted_files": len(impacted_all),
        "max_impact_depth": max(distances.values()) if distances else 0,
        "recommended_tests": recommended_tests,
        "circular_dependencies": cycles,
    }
