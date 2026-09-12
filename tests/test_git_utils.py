from __future__ import annotations

from pathlib import Path

import pytest

from vuln_harness import git_utils


def _make_source_repo(tmp_path: Path) -> Path:
    src = tmp_path / "source-repo"
    src.mkdir()
    (src / "app.py").write_text("print('hi')\n")
    import subprocess
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=src, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=src, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=src, check=True)
    subprocess.run(["git", "add", "-A"], cwd=src, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=src, check=True)
    return src


def test_clone_creates_a_working_repo(tmp_path):
    src = _make_source_repo(tmp_path)
    dest_parent = tmp_path / "clones"

    dest = git_utils.clone(str(src), dest_parent, name_hint="My Repo")

    assert dest.name == "my-repo"
    assert (dest / ".git").exists()
    assert (dest / "app.py").read_text() == "print('hi')\n"


def test_clone_avoids_name_collisions(tmp_path):
    src = _make_source_repo(tmp_path)
    dest_parent = tmp_path / "clones"

    first = git_utils.clone(str(src), dest_parent, name_hint="svc")
    second = git_utils.clone(str(src), dest_parent, name_hint="svc")

    assert first != second
    assert first.name == "svc"
    assert second.name == "svc-2"
    assert (second / ".git").exists()


def test_clone_falls_back_to_url_last_segment_when_no_name_hint(tmp_path):
    src = _make_source_repo(tmp_path)
    dest_parent = tmp_path / "clones"

    dest = git_utils.clone(str(src), dest_parent, name_hint="")

    assert dest.name == "source-repo"


def test_clone_raises_git_error_for_a_nonexistent_source(tmp_path):
    dest_parent = tmp_path / "clones"

    with pytest.raises(git_utils.GitError):
        git_utils.clone(str(tmp_path / "does-not-exist"), dest_parent, name_hint="x")
