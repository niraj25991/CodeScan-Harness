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
from .orchestrator import run_pipeline, run_triage


def _detect_default_branch(repo_path: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(repo_path), capture_output=True, text=True, check=True,
        )
        return out.stdout.strip() or "main"
    except Exception:
        return "main"


def _check_prereqs(auto_pr: bool = False) -> list[str]:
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


def _add_model_args(parser: argparse.ArgumentParser) -> None:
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


def _severity_filter_type(value: str) -> frozenset[Severity] | None:
    """argparse type for --severity: 'all' (or empty) means no filtering (None);
    otherwise a comma-separated combination like 'critical,high'."""
    value = value.strip()
    if not value or value.lower() == "all":
        return None
    severities: set[Severity] = set()
    for token in value.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            severities.add(Severity(token.lower()))
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"invalid severity {token!r}; choose 'all' or a comma-separated combination of "
                f"{', '.join(s.value for s in Severity)} (e.g. 'critical,high')"
            )
    if not severities:
        raise argparse.ArgumentTypeError("--severity requires at least one value, or 'all'")
    return frozenset(severities)


def _model_config_kwargs(args: argparse.Namespace) -> dict[str, str]:
    # Precedence per stage: an explicit --<stage>-model flag wins, then --model
    # (a uniform override for every stage), then the chosen --profile's default.
    return {
        "profile": args.profile,
        "recon_model": args.recon_model or args.model or "",
        "hypothesis_model": args.hypothesis_model or args.model or "",
        "validator_model": args.validator_model or args.model or "",
        "remediation_model": args.remediation_model or args.model or "",
        "pr_draft_model": args.pr_draft_model or args.model or "",
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln-harness",
        description="Recon -> hypothesize -> validate -> fix -> PR pipeline for finding and remediating vulnerabilities.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan", help="Full pipeline: recon -> hypothesize -> validate -> fix -> PR"
    )
    scan.add_argument("repo", type=Path, help="Path to a local git repository to scan")
    scan.add_argument("--base-branch", default=None, help="Branch PRs target (default: repo's current branch)")
    scan.add_argument(
        "--severity-threshold", choices=[s.value for s in Severity], default=Severity.medium.value,
        help="Minimum validated severity that gets remediated + PR'd (default: medium)",
    )
    scan.add_argument(
        "--max-hypotheses-per-entry-point", type=int, default=3,
        help="Cap on hypotheses generated per entry point (default: 3)",
    )
    scan.add_argument("--concurrency", type=int, default=4, help="Concurrent validator agents (default: 4)")
    scan.add_argument(
        "--auto-pr", action="store_true",
        help="Push branches and open PRs for confirmed, fixed vulnerabilities. "
             "Without this flag, fixes are committed locally to inspectable worktrees but nothing is pushed.",
    )
    _add_model_args(scan)
    scan.add_argument("--pr-remote", default="origin", help="git remote to push branches to (default: origin)")
    scan.add_argument(
        "--output-dir", type=Path, default=Path(".vuln-harness"),
        help="Where run state/logs/reports are written, relative to the repo (default: .vuln-harness)",
    )

    triage = subparsers.add_parser(
        "triage",
        help="Validate + risk-rate findings imported from an external SAST tool's SARIF report "
             "(skips our own recon/hypothesis; never opens a PR)",
    )
    triage.add_argument("repo", type=Path, help="Path to the local git repository the report was generated against")
    triage.add_argument("report", type=Path, help="Path to a SARIF (.sarif/.json) report")
    triage.add_argument(
        "--tool", default=None, help="Override the tool name shown in the report (default: read from the SARIF file)"
    )
    triage.add_argument(
        "--severity", type=_severity_filter_type, default=None, metavar="SEVERITIES",
        help="Which imported findings to triage, by the tool's OWN severity rating (before validation): "
             "'all' (default) or a comma-separated combination, e.g. 'critical,high'.",
    )
    triage.add_argument(
        "--severity-threshold", choices=[s.value for s in Severity], default=Severity.low.value,
        help="Minimum validated severity counted as 'confirmed' in the summary (default: low — "
             "triage is meant to review everything the external tool flagged)",
    )
    triage.add_argument("--concurrency", type=int, default=4, help="Concurrent validator agents (default: 4)")
    _add_model_args(triage)
    triage.add_argument(
        "--output-dir", type=Path, default=Path(".vuln-harness"),
        help="Where run state/logs/reports are written, relative to the repo (default: .vuln-harness)",
    )

    web = subparsers.add_parser(
        "web", help="Start the local web UI: run scan/triage from a browser with a live progress view"
    )
    web.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1 — localhost only)")
    web.add_argument("--port", type=int, default=8420, help="Port (default: 8420)")
    web.add_argument("--no-open", action="store_true", help="Don't auto-open a browser tab")

    return parser


def _resolve_repo(repo_arg: Path) -> Path | None:
    repo_path = repo_arg.resolve()
    if not (repo_path / ".git").exists():
        print(f"error: {repo_path} is not a git repository root", file=sys.stderr)
        return None
    return repo_path


def _run_scan(args: argparse.Namespace) -> int:
    repo_path = _resolve_repo(args.repo)
    if repo_path is None:
        return 2

    problems = _check_prereqs(auto_pr=args.auto_pr)
    if problems:
        for p in problems:
            print(f"error: {p}", file=sys.stderr)
        return 2

    config = RunConfig(
        repo_path=repo_path,
        base_branch=args.base_branch or _detect_default_branch(repo_path),
        severity_threshold=Severity(args.severity_threshold),
        max_hypotheses_per_entry_point=args.max_hypotheses_per_entry_point,
        validator_concurrency=args.concurrency,
        auto_pr=args.auto_pr,
        pr_remote=args.pr_remote,
        output_dir=repo_path / args.output_dir,
        run_id=time.strftime("%Y%m%d-%H%M%S"),
        **_model_config_kwargs(args),
    )

    if not args.auto_pr:
        print("(dry-run: no branches will be pushed or PRs opened — pass --auto-pr to do so)\n", file=sys.stderr)

    asyncio.run(run_pipeline(config))
    return 0


def _run_triage(args: argparse.Namespace) -> int:
    repo_path = _resolve_repo(args.repo)
    if repo_path is None:
        return 2

    report_path = args.report.resolve()
    if not report_path.exists():
        print(f"error: {report_path} does not exist", file=sys.stderr)
        return 2

    problems = _check_prereqs()
    if problems:
        for p in problems:
            print(f"error: {p}", file=sys.stderr)
        return 2

    config = RunConfig(
        repo_path=repo_path,
        severity_threshold=Severity(args.severity_threshold),
        validator_concurrency=args.concurrency,
        output_dir=repo_path / args.output_dir,
        run_id=time.strftime("%Y%m%d-%H%M%S"),
        **_model_config_kwargs(args),
    )

    asyncio.run(run_triage(config, report_path, tool_name=args.tool, severity_filter=args.severity))
    return 0


def _run_web(args: argparse.Namespace) -> int:
    problems = _check_prereqs()
    if problems:
        for p in problems:
            print(f"error: {p}", file=sys.stderr)
        return 2

    import uvicorn

    from .web.app import create_app

    url = f"http://{args.host}:{args.port}"
    print(f"vuln-harness web UI: {url}  (Ctrl+C to stop)", file=sys.stderr)
    if not args.no_open:
        import threading
        import webbrowser

        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="warning")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "triage":
            return _run_triage(args)
        return _run_web(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
