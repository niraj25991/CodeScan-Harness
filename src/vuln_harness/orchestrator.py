from __future__ import annotations

import asyncio
from pathlib import Path

from rich.console import Console
from rich.table import Table

from . import git_utils
from .agents.hypothesis import run_hypothesis
from .agents.pr_generator import draft_pr
from .agents.recon import run_recon
from .agents.remediation import run_remediation
from .agents.validator import run_validator
from .config import RunConfig
from .models import Hypothesis, PRResult, ValidationResult, Verdict
from .report import write_report
from .state import RunState

console = Console()


async def run_pipeline(config: RunConfig) -> RunState:
    state = RunState(config.run_dir())

    console.rule(f"Stage 1: Recon — {config.repo_path}")
    recon = await run_recon(config.repo_path, config.model, log_path=state.log_path("recon", "run"))
    state.save_recon(recon)
    console.print(
        f"[bold]{len(recon.entry_points)}[/bold] entry point(s) — "
        f"stack: {', '.join(recon.tech_stack.languages) or 'unknown'}"
    )

    console.rule("Stage 2: Hypothesis generation")
    hyp_results = await asyncio.gather(
        *[
            run_hypothesis(
                config.repo_path,
                config.model,
                recon,
                ep,
                config.max_hypotheses_per_entry_point,
                log_path=state.log_path("hypothesis", ep.id),
            )
            for ep in recon.entry_points
        ],
        return_exceptions=True,
    )
    hypotheses: list[Hypothesis] = []
    for ep, result in zip(recon.entry_points, hyp_results):
        if isinstance(result, BaseException):
            console.print(f"[yellow]hypothesis stage failed for {ep.id}: {result}[/yellow]")
            continue
        hypotheses.extend(result)
    state.save_hypotheses(hypotheses)
    console.print(f"[bold]{len(hypotheses)}[/bold] hypothesis(es) generated")
    if not hypotheses:
        return _finish(state, config)

    console.rule("Stage 3: Validation")
    semaphore = asyncio.Semaphore(config.validator_concurrency)

    async def validate_one(h: Hypothesis) -> ValidationResult | BaseException:
        async with semaphore:
            try:
                return await run_validator(
                    config.repo_path, config.model, h, log_path=state.log_path("validator", h.id)
                )
            except BaseException as exc:  # noqa: BLE001 — surfaced to caller, not swallowed
                return exc

    validations = await asyncio.gather(*[validate_one(h) for h in hypotheses])
    confirmed: list[tuple[Hypothesis, ValidationResult]] = []
    for h, v in zip(hypotheses, validations):
        if isinstance(v, BaseException):
            console.print(f"[yellow]validation failed for {h.id}: {v}[/yellow]")
            continue
        state.save_validation(v)
        if v.verdict == Verdict.confirmed and config.meets_threshold(v.severity):
            confirmed.append((h, v))
    console.print(
        f"[bold]{len(confirmed)}[/bold] confirmed at/above {config.severity_threshold.value} severity"
    )
    if not confirmed:
        return _finish(state, config)

    console.rule("Stage 4 + 5: Remediation & PRs")
    worktrees_dir = config.run_dir() / "worktrees"
    for h, v in confirmed:
        await _remediate_and_pr(config, state, h, v, worktrees_dir)

    return _finish(state, config)


def _finish(state: RunState, config: RunConfig) -> RunState:
    write_report(state, config)
    console.rule("Findings")
    console.print(_findings_table(state))
    console.print(f"Full report: {state.run_dir / 'report.md'}")
    return state


def _findings_table(state: RunState) -> Table:
    table = Table(show_lines=True)
    for col in ("ID", "Title", "Class", "Severity", "Reachable", "Exploitable", "Verdict", "PR"):
        table.add_column(col)
    for h in state.hypotheses:
        v = state.validations.get(h.id)
        pr = state.prs.get(h.id)
        pr_cell = pr.pr_url if pr and pr.pr_url else ("-" if not pr else pr.skipped_reason or "-")
        if v is None:
            table.add_row(h.id, h.title, h.vuln_class, h.severity.value, "-", "-", "not validated", pr_cell)
            continue
        verdict_style = {"confirmed": "red", "rejected": "green", "needs_more_info": "yellow"}[v.verdict.value]
        table.add_row(
            h.id,
            h.title,
            h.vuln_class,
            v.severity.value,
            "✅" if v.reachable else "❌",
            "✅" if v.exploitable else "❌",
            f"[{verdict_style}]{v.verdict.value}[/{verdict_style}]",
            pr_cell,
        )
    return table


async def _remediate_and_pr(
    config: RunConfig,
    state: RunState,
    hypothesis: Hypothesis,
    validation: ValidationResult,
    worktrees_dir: Path,
) -> None:
    branch = git_utils.branch_name(hypothesis.id, hypothesis.title)
    console.print(f"[bold]{hypothesis.id}[/bold] {hypothesis.title} -> branch [cyan]{branch}[/cyan]")

    try:
        worktree = git_utils.create_worktree(config.repo_path, worktrees_dir, branch, config.base_branch)
    except git_utils.GitError as exc:
        console.print(f"[red]{hypothesis.id}: could not create worktree: {exc}[/red]")
        state.save_pr(PRResult(hypothesis_id=hypothesis.id, branch_name=branch, skipped_reason=str(exc)))
        return

    try:
        fix = await run_remediation(
            worktree.path, config.model, hypothesis, validation,
            log_path=state.log_path("remediation", hypothesis.id),
        )
        state.save_fix(fix)

        if not git_utils.changed_files(worktree.path):
            console.print(f"[yellow]{hypothesis.id}: remediation made no changes, skipping PR[/yellow]")
            state.save_pr(
                PRResult(hypothesis_id=hypothesis.id, branch_name=branch, skipped_reason="no file changes")
            )
            git_utils.remove_worktree(config.repo_path, worktree)
            return

        draft = await draft_pr(
            config.model, hypothesis, validation, fix,
            log_path=state.log_path("pr_draft", hypothesis.id),
        )
        commit_sha = git_utils.commit_all(worktree.path, draft.title)

        if not config.auto_pr:
            console.print(
                f"[cyan]dry-run: '{draft.title}' committed on {branch}, not pushed. "
                f"Inspect at {worktree.path} (pass --auto-pr to push + open a PR).[/cyan]"
            )
            state.save_pr(
                PRResult(
                    hypothesis_id=hypothesis.id,
                    branch_name=branch,
                    commit_sha=commit_sha,
                    skipped_reason="dry-run: pass --auto-pr to open PRs",
                )
            )
            return

        git_utils.push(worktree.path, config.pr_remote, branch)
        pr_url, pr_number = git_utils.gh_pr_create(worktree.path, config.base_branch, draft.title, draft.body)
        console.print(f"[green]{hypothesis.id}: opened {pr_url}[/green]")
        state.save_pr(
            PRResult(
                hypothesis_id=hypothesis.id,
                branch_name=branch,
                commit_sha=commit_sha,
                pr_url=pr_url,
                pr_number=pr_number,
            )
        )
        git_utils.remove_worktree(config.repo_path, worktree)
    except Exception as exc:
        console.print(f"[red]{hypothesis.id}: remediation/PR failed: {exc}[/red]")
        console.print(f"  worktree left at {worktree.path} for inspection")
        state.save_pr(PRResult(hypothesis_id=hypothesis.id, branch_name=branch, skipped_reason=str(exc)))
