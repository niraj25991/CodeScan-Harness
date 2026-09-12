"""Deterministic git/gh mechanics for the PR stage.

Kept out of agent hands deliberately: an LLM agent with raw Bash access is
useful for *editing code*, but branch/commit/push/PR-open is exactly the
kind of hard-to-reverse, visible-to-others action that should be done by
plain, predictable code — not something an agent improvises per run.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path


class GitError(RuntimeError):
    pass


def _run(args: list[str], cwd: Path) -> str:
    proc = subprocess.run(args, cwd=str(cwd), capture_output=True, text=True)
    if proc.returncode != 0:
        raise GitError(f"`{' '.join(args)}` failed in {cwd}:\n{proc.stderr.strip()}")
    return proc.stdout.strip()


def slugify(text: str, max_len: int = 40) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:max_len].strip("-") or "vuln"


def clone(git_url: str, dest_parent: Path, name_hint: str, timeout_s: int = 600) -> Path:
    """Shallow-clones `git_url` into a fresh, non-colliding directory under
    `dest_parent`, named from `name_hint` (falling back to the URL's last
    path segment). Depth 1 is deliberate: we're scanning current code, not
    history, and it's meaningfully faster for a first-time clone.

    GIT_TERMINAL_PROMPT=0 makes an auth failure fail fast with an error
    instead of hanging the request waiting for a username/password git
    would otherwise prompt for interactively.
    """
    dest_parent.mkdir(parents=True, exist_ok=True)
    base = name_hint.strip() or git_url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    slug = slugify(base, max_len=60)
    dest = dest_parent / slug
    n = 2
    while dest.exists():
        dest = dest_parent / f"{slug}-{n}"
        n += 1

    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", git_url, str(dest)],
            capture_output=True, text=True, timeout=timeout_s, env=env,
        )
    except subprocess.TimeoutExpired:
        raise GitError(f"cloning {git_url} timed out after {timeout_s}s")
    if proc.returncode != 0:
        raise GitError(f"git clone {git_url} failed:\n{proc.stderr.strip()}")
    return dest


def branch_name(hypothesis_id: str, title: str) -> str:
    return f"harness/fix-{slugify(hypothesis_id)}-{slugify(title)}"


@dataclass
class Worktree:
    path: Path
    branch: str


def create_worktree(repo_path: Path, worktrees_dir: Path, branch: str, base_branch: str) -> Worktree:
    worktrees_dir.mkdir(parents=True, exist_ok=True)
    wt_path = worktrees_dir / slugify(branch, max_len=80)
    if wt_path.exists():
        raise GitError(f"worktree path already exists: {wt_path}")
    _run(["git", "worktree", "add", "-b", branch, str(wt_path), base_branch], cwd=repo_path)
    return Worktree(path=wt_path, branch=branch)


def remove_worktree(repo_path: Path, worktree: Worktree) -> None:
    subprocess.run(
        ["git", "worktree", "remove", "--force", str(worktree.path)],
        cwd=str(repo_path),
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "branch", "-D", worktree.branch],
        cwd=str(repo_path),
        capture_output=True,
        text=True,
    )


def changed_files(worktree_path: Path) -> list[str]:
    out = _run(["git", "status", "--porcelain"], cwd=worktree_path)
    files = []
    for line in out.splitlines():
        if line.strip():
            files.append(line[3:].strip())
    return files


def diff_stat(worktree_path: Path) -> str:
    return _run(["git", "diff", "--stat"], cwd=worktree_path)


def commit_all(worktree_path: Path, message: str) -> str:
    _run(["git", "add", "-A"], cwd=worktree_path)
    _run(["git", "commit", "-m", message], cwd=worktree_path)
    return _run(["git", "rev-parse", "HEAD"], cwd=worktree_path)


def push(worktree_path: Path, remote: str, branch: str) -> None:
    _run(["git", "push", "-u", remote, branch], cwd=worktree_path)


def gh_pr_create(worktree_path: Path, base_branch: str, title: str, body: str) -> tuple[str, int]:
    output = _run(
        [
            "gh", "pr", "create",
            "--base", base_branch,
            "--title", title,
            "--body", body,
        ],
        cwd=worktree_path,
    )
    # `gh pr create` may print progress lines before the URL; the URL is the
    # last non-empty line of stdout.
    url = next(line for line in reversed(output.splitlines()) if line.strip())
    number_str = _run(["gh", "pr", "view", url, "--json", "number", "-q", ".number"], cwd=worktree_path)
    return url, int(number_str)
