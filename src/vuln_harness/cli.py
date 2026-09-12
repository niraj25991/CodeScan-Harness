from __future__ import annotations

import argparse
import asyncio
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .config import MODEL_PROFILES, RunConfig
from .models import Severity
from .orchestrator import run_pipeline


def _detect_default_branch(repo_path: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(repo_path), capture_output=True, text=True, check=True,
        )
        return out.stdout.strip() or "main"
    except Exception:
        return "main"


def _check_prereqs(auto_pr: bool) -> list[str]:
    problems = []
    if shutil.which("claude") is None:
        problems.append(
            "the `claude` CLI is not on PATH (required by claude-agent-sdk to run agents)"
        )
    if shutil.which("git") is None:
        problems.append("`git` is not on PATH")
    if auto_pr and shutil.which("gh") is None:
        problems.append("`gh` is not on PATH (required for --auto-pr to open PRs)")
    return problems


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln-harness",
        description="Recon -> hypothesize -> validate -> fix -> PR pipeline for finding and remediating vulnerabilities.",
    )
    parser.add_argument("repo", type=Path, help="Path to a local git repository to scan")
    parser.add_argument("--base-branch", default=None, help="Branch PRs target (default: repo's current branch)")
    parser.add_argument(
        "--severity-threshold", choices=[s.value for s in Severity], default=Severity.medium.value,
        help="Minimum validated severity that gets remediated + PR'd (default: medium)",
    )
    parser.add_argument(
        "--max-hypotheses-per-entry-point", type=int, default=3,
        help="Cap on hypotheses generated per entry point (default: 3)",
    )
    parser.add_argument(
        "--concurrency", type=int, default=4, help="Concurrent validator agents (default: 4)"
    )
    parser.add_argument(
        "--auto-pr", action="store_true",
        help="Push branches and open PRs for confirmed, fixed vulnerabilities. "
             "Without this flag, fixes are committed locally to inspectable worktrees but nothing is pushed.",
    )
    parser.add_argument(
        "--profile", choices=sorted(MODEL_PROFILES), default="balanced",
        help="Per-stage model tiering (default: balanced). 'economy' minimizes cost, 'thorough' "
             "maximizes reasoning depth everywhere. See README for the exact model matrix.",
    )
    parser.add_argument("--model", default=None, help="Override every stage's model, regardless of --profile")
    parser.add_argument("--recon-model", default=None, help="Override just the recon stage's model")
    parser.add_argument("--hypothesis-model", default=None, help="Override just the hypothesis stage's model")
    parser.add_argument("--validator-model", default=None, help="Override just the validator stage's model")
    parser.add_argument("--remediation-model", default=None, help="Override just the remediation stage's model")
    parser.add_argument("--pr-draft-model", default=None, help="Override just the PR-drafting stage's model")
    parser.add_argument("--pr-remote", default="origin", help="git remote to push branches to (default: origin)")
    parser.add_argument(
        "--output-dir", type=Path, default=Path(".vuln-harness"),
        help="Where run state/logs/reports are written, relative to the repo (default: .vuln-harness)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    repo_path = args.repo.resolve()
    if not (repo_path / ".git").exists():
        print(f"error: {repo_path} is not a git repository root", file=sys.stderr)
        return 2

    problems = _check_prereqs(auto_pr=args.auto_pr)
    if problems:
        for p in problems:
            print(f"error: {p}", file=sys.stderr)
        return 2

    # Precedence per stage: an explicit --<stage>-model flag wins, then --model
    # (a uniform override for every stage), then the chosen --profile's default.
    config = RunConfig(
        repo_path=repo_path,
        profile=args.profile,
        recon_model=args.recon_model or args.model or "",
        hypothesis_model=args.hypothesis_model or args.model or "",
        validator_model=args.validator_model or args.model or "",
        remediation_model=args.remediation_model or args.model or "",
        pr_draft_model=args.pr_draft_model or args.model or "",
        base_branch=args.base_branch or _detect_default_branch(repo_path),
        severity_threshold=Severity(args.severity_threshold),
        max_hypotheses_per_entry_point=args.max_hypotheses_per_entry_point,
        validator_concurrency=args.concurrency,
        auto_pr=args.auto_pr,
        pr_remote=args.pr_remote,
        output_dir=repo_path / args.output_dir,
        run_id=time.strftime("%Y%m%d-%H%M%S"),
    )

    if not args.auto_pr:
        print("(dry-run: no branches will be pushed or PRs opened — pass --auto-pr to do so)\n", file=sys.stderr)

    try:
        asyncio.run(run_pipeline(config))
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
