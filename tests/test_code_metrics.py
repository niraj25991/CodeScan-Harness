"""Verifies the deterministic (model-free) LOC counter: correct per-language
counts, and that build/dependency directories are excluded."""

from __future__ import annotations

from pathlib import Path

from vuln_harness import code_metrics


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_collect_builtin_counts_lines_per_language_and_skips_noise_dirs(tmp_path, monkeypatch):
    # Force the builtin fallback regardless of whether `cloc` happens to be
    # installed on the machine running the test.
    monkeypatch.setattr(code_metrics.shutil, "which", lambda name: None)

    _write(tmp_path / "app.py", "# comment\n\nimport os\n")
    _write(tmp_path / "script.js", "// comment\n\nconst x = 1;\nconst y = 2;\n")
    _write(tmp_path / "readme.txt", "not a recognized language\n")
    _write(tmp_path / "node_modules" / "lib.js", "var z = 1;\n" * 50)

    metrics = code_metrics.collect_code_metrics(tmp_path)

    assert metrics.source == "builtin"
    assert metrics.total_files == 2  # readme.txt and node_modules/lib.js excluded
    assert set(metrics.languages) == {"Python", "JavaScript"}

    python = metrics.languages["Python"]
    assert (python.files, python.code_lines, python.comment_lines, python.blank_lines) == (1, 1, 1, 1)

    javascript = metrics.languages["JavaScript"]
    assert (javascript.files, javascript.code_lines, javascript.comment_lines, javascript.blank_lines) == (1, 2, 1, 1)

    assert metrics.total_code_lines == python.code_lines + javascript.code_lines


def test_list_source_files_excludes_noise_dirs_and_unrecognized_extensions(tmp_path):
    py_file = tmp_path / "app.py"
    js_file = tmp_path / "script.js"
    _write(py_file, "import os\n")
    _write(js_file, "const x = 1;\n")
    _write(tmp_path / "readme.txt", "text\n")
    _write(tmp_path / "node_modules" / "lib.js", "var z = 1;\n")
    _write(tmp_path / ".git" / "config", "not source\n")

    files = code_metrics.list_source_files(tmp_path)

    assert files == {py_file.resolve(), js_file.resolve()}
