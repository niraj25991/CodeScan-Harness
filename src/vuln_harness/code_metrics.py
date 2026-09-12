"""Deterministic, model-free LOC-by-language counting.

Prefers a real `cloc` install (accurate comment/block-comment handling) and
falls back to a small built-in walker + line counter when `cloc` isn't on
PATH. Either way, no LLM call is involved — this is plain static counting.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from .models import CodeMetrics, LanguageMetrics

_SKIP_DIRS = {
    ".git", ".hg", ".svn", ".vuln-harness",
    "node_modules", "vendor", "venv", ".venv", "env",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".tox", ".ruff_cache",
    "dist", "build", "target", ".next", ".nuxt", ".idea", ".vscode",
    "coverage", ".terraform", "egg-info",
}

# Not exhaustive — extend as needed. Maps file extension -> display language name.
_EXTENSION_LANGUAGES: dict[str, str] = {
    ".py": "Python", ".pyi": "Python",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript",
    ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin",
    ".go": "Go",
    ".rb": "Ruby", ".php": "PHP",
    ".c": "C", ".h": "C/C++ Header",
    ".cpp": "C++", ".cc": "C++", ".cxx": "C++", ".hpp": "C++",
    ".cs": "C#", ".rs": "Rust", ".swift": "Swift", ".scala": "Scala",
    ".m": "Objective-C", ".mm": "Objective-C",
    ".sh": "Shell", ".bash": "Shell",
    ".sql": "SQL",
    ".html": "HTML", ".htm": "HTML",
    ".css": "CSS", ".scss": "SCSS", ".sass": "Sass", ".less": "Less",
    ".yml": "YAML", ".yaml": "YAML",
    ".json": "JSON", ".md": "Markdown", ".vue": "Vue",
    ".pl": "Perl", ".lua": "Lua", ".r": "R",
    ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang", ".hs": "Haskell",
    ".clj": "Clojure", ".graphql": "GraphQL", ".gql": "GraphQL",
    ".tf": "Terraform", ".groovy": "Groovy",
}

_FILENAME_LANGUAGES: dict[str, str] = {
    "Dockerfile": "Dockerfile",
    "Makefile": "Makefile",
}

# Best-effort single-line comment prefix per language, for the builtin fallback.
# Deliberately not handling block comments (/* */, """ """) — a real per-language
# lexer is out of scope; `cloc`, when available, is used instead for exactness.
_LINE_COMMENT_PREFIX: dict[str, str] = {
    "Python": "#", "Ruby": "#", "Shell": "#", "YAML": "#", "Perl": "#", "R": "#", "Dockerfile": "#", "Makefile": "#",
    "JavaScript": "//", "TypeScript": "//", "Java": "//", "Go": "//", "C": "//", "C++": "//", "C/C++ Header": "//",
    "C#": "//", "Rust": "//", "Kotlin": "//", "Swift": "//", "Scala": "//", "PHP": "//", "Groovy": "//",
    "Objective-C": "//",
    "SQL": "--", "Lua": "--", "Haskell": "--",
}

_MAX_FILE_BYTES = 5 * 1024 * 1024  # skip pathologically large files (bundles, data blobs)


def collect_code_metrics(repo_path: Path) -> CodeMetrics:
    cloc_path = shutil.which("cloc")
    if cloc_path:
        result = _collect_via_cloc(cloc_path, repo_path)
        if result is not None:
            return result
    return _collect_builtin(repo_path)


def _collect_via_cloc(cloc_path: str, repo_path: Path) -> CodeMetrics | None:
    try:
        proc = subprocess.run(
            [cloc_path, "--json", "--exclude-dir=" + ",".join(_SKIP_DIRS), str(repo_path)],
            capture_output=True, text=True, timeout=120,
        )
        if proc.returncode != 0:
            return None
        data = json.loads(proc.stdout)
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return None

    languages: dict[str, LanguageMetrics] = {}
    for key, stats in data.items():
        if key in ("header", "SUM") or not isinstance(stats, dict):
            continue
        try:
            languages[key] = LanguageMetrics(
                files=int(stats["nFiles"]), code_lines=int(stats["code"]),
                comment_lines=int(stats["comment"]), blank_lines=int(stats["blank"]),
            )
        except (KeyError, ValueError, TypeError):
            continue
    if not languages:
        return None

    summary = data.get("SUM", {})
    total_files = int(summary.get("nFiles", sum(l.files for l in languages.values())))
    total_code_lines = int(summary.get("code", sum(l.code_lines for l in languages.values())))
    return CodeMetrics(languages=languages, total_files=total_files, total_code_lines=total_code_lines, source="cloc")


def _detect_language(path: Path) -> str | None:
    if path.name in _FILENAME_LANGUAGES:
        return _FILENAME_LANGUAGES[path.name]
    return _EXTENSION_LANGUAGES.get(path.suffix.lower())


def _count_file(path: Path, comment_prefix: str | None) -> tuple[int, int, int] | None:
    """Returns (code_lines, comment_lines, blank_lines), or None if skipped."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        text = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        try:
            text = path.read_text(encoding="latin-1")
        except OSError:
            return None

    blank = comment = code = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            blank += 1
        elif comment_prefix and stripped.startswith(comment_prefix):
            comment += 1
        else:
            code += 1
    return code, comment, blank


def _collect_builtin(repo_path: Path) -> CodeMetrics:
    languages: dict[str, LanguageMetrics] = {}

    for dirpath, dirnames, filenames in _walk(repo_path):
        for filename in filenames:
            file_path = dirpath / filename
            language = _detect_language(file_path)
            if language is None:
                continue
            counted = _count_file(file_path, _LINE_COMMENT_PREFIX.get(language))
            if counted is None:
                continue
            code, comment, blank = counted
            existing = languages.get(language)
            if existing is None:
                languages[language] = LanguageMetrics(files=1, code_lines=code, comment_lines=comment, blank_lines=blank)
            else:
                languages[language] = LanguageMetrics(
                    files=existing.files + 1,
                    code_lines=existing.code_lines + code,
                    comment_lines=existing.comment_lines + comment,
                    blank_lines=existing.blank_lines + blank,
                )

    total_files = sum(l.files for l in languages.values())
    total_code_lines = sum(l.code_lines for l in languages.values())
    return CodeMetrics(languages=languages, total_files=total_files, total_code_lines=total_code_lines, source="builtin")


def list_source_files(repo_path: Path) -> set[Path]:
    """Absolute paths of every file with a recognized language, for computing
    scan coverage (which of these did the agents actually Read?). Independent
    of whether `cloc` or the builtin counter produced the LOC numbers above."""
    files: set[Path] = set()
    for dirpath, _dirnames, filenames in _walk(repo_path):
        for filename in filenames:
            file_path = dirpath / filename
            if _detect_language(file_path) is not None:
                files.add(file_path.resolve())
    return files


def _walk(repo_path: Path):
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.endswith(".egg-info")]
        yield Path(dirpath), dirnames, filenames
