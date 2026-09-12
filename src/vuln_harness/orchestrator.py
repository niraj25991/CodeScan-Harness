from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from . import code_metrics, git_utils, usage as usage_mod
from .agents.hypothesis import run_hypothesis
from .agents.pr_generator import draft_pr
from .agents.recon import run_recon
from .agents.remediation import run_remediation
from .agents.validator import run_validator
from .config import RunConfig
from .importers.sarif import parse_sarif
from .models import CoverageSummary, Hypothesis, PRResult, RunUsageSummary, Severity, ValidationResult, Verdict
from .report import write_report
from .state import RunState

console = Console()

EventCallback = Callable[[dict[str, Any]], Awaitable[None]]


async def _noop_event(_event: dict[str, Any]) -> None:
    pass


def _with_usage_updates(state: RunState, on_event: EventCallback) -> EventCallback:
    """Wraps on_event so every agent_finished is immediately followed by a
    usage_update carrying the running token/cost total -- computed fresh
    from state.usages each time, so it's always exactly what report.md and
    the CLI's own final table would show, not a separately-tracked copy that
    could drift out of sync."""

    async def wrapped(event: dict[str, Any]) -> None:
        await on_event(event)
        if event.get("type") == "agent_finished":
            total_code_lines = state.code_metrics.total_code_lines if state.code_metrics else 0
            usage = usage_mod.summarize(state.usages, total_code_lines)
            await on_event({
                "type": "usage_update",
                "total_input_tokens": usage.total_input_tokens,
                "total_output_tokens": usage.total_output_tokens,
                "total_cost_usd": usage.total_cost_usd,
                "calls": usage.calls,
            })

    return wrapped


async def run_pipeline(config: RunConfig, on_event: EventCallback = _noop_event) -> RunState:
    """Full pipeline: our own recon -> hypothesis -> validate -> remediate -> PR.

    `on_event` is an optional structured-progress hook (used by the web UI to
    drive a live view); the CLI's rich console output happens regardless and
    is unaffected by whether anything is listening.
    """
    state = RunState(config.run_dir())
    on_event = _with_usage_updates(state, on_event)
    await on_event({"type": "run_started", "mode": "scan", "repo": str(config.repo_path), "run_id": config.run_id})
    _print_model_plan(config)
    await _do_code_metrics(config, state, on_event)

    console.rule(f"Stage 1: Recon — {config.repo_path}")
    await on_event({"type": "stage_started", "stage": "recon"})
    await on_event({"type": "agent_started", "stage": "recon", "key": "run", "label": "Recon"})
    t0 = time.monotonic()
    try:
        recon = await run_recon(
            config.repo_path, config.recon_model, log_path=state.log_path("recon", "run"),
            touched_files=state.touched_files, usage_sink=state.usages,
        )
    except Exception as exc:
        await on_event({"type": "agent_finished", "stage": "recon", "key": "run", "status": "error", "error": str(exc)})
        await on_event({"type": "run_failed", "message": f"recon failed: {exc}"})
        raise
    state.save_recon(recon)
    console.print(
        f"[bold]{len(recon.entry_points)}[/bold] entry point(s) — "
        f"stack: {', '.join(recon.tech_stack.languages) or 'unknown'}"
    )
    await on_event({
        "type": "agent_finished", "stage": "recon", "key": "run", "status": "ok",
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "summary": {"entry_points": len(recon.entry_points), "languages": recon.tech_stack.languages},
    })
    await on_event({"type": "stage_finished", "stage": "recon", "entry_points": [ep.model_dump() for ep in recon.entry_points]})

    console.rule("Stage 2: Hypothesis generation")
    await on_event({
        "type": "stage_started", "stage": "hypothesis",
        "keys": [ep.id for ep in recon.entry_points], "concurrency": len(recon.entry_points),
    })

    async def hypothesize_one(ep) -> list[Hypothesis] | BaseException:
        await on_event({"type": "agent_started", "stage": "hypothesis", "key": ep.id, "label": ep.description})
        t = time.monotonic()
        try:
            result = await run_hypothesis(
                config.repo_path,
                config.hypothesis_model,
                recon,
                ep,
                config.max_hypotheses_per_entry_point,
                log_path=state.log_path("hypothesis", ep.id),
                touched_files=state.touched_files,
                usage_sink=state.usages,
            )
            await on_event({
                "type": "agent_finished", "stage": "hypothesis", "key": ep.id, "status": "ok",
                "duration_ms": int((time.monotonic() - t) * 1000),
                "summary": {
                    "hypotheses": len(result),
                    "found": [{"id": h.id, "title": h.title, "vuln_class": h.vuln_class, "severity": h.severity.value} for h in result],
                },
            })
            return result
        except BaseException as exc:  # noqa: BLE001 — surfaced to caller, not swallowed
            await on_event({
                "type": "agent_finished", "stage": "hypothesis", "key": ep.id, "status": "error", "error": str(exc),
                "duration_ms": int((time.monotonic() - t) * 1000),
            })
            return exc

    hyp_results = await asyncio.gather(*[hypothesize_one(ep) for ep in recon.entry_points])
    hypotheses: list[Hypothesis] = []
    for ep, result in zip(recon.entry_points, hyp_results):
        if isinstance(result, BaseException):
            console.print(f"[yellow]hypothesis stage failed for {ep.id}: {result}[/yellow]")
            state.hypothesis_failures[ep.id] = str(result)
            continue
        hypotheses.extend(result)
    state.save_hypotheses(hypotheses)
    console.print(f"[bold]{len(hypotheses)}[/bold] hypothesis(es) generated")
    await on_event({"type": "stage_finished", "stage": "hypothesis", "hypotheses": [h.model_dump() for h in hypotheses]})
    if not hypotheses:
        return await _finish(state, config, on_event)

    confirmed = await _run_validation(config, state, hypotheses, on_event)
    if not confirmed:
        return await _finish(state, config, on_event)

    console.rule("Stage 4 + 5: Remediation & PRs")
    await on_event({
        "type": "stage_started", "stage": "remediation",
        "keys": [h.id for h, _v in confirmed], "concurrency": 1,
    })
    worktrees_dir = config.run_dir() / "worktrees"
    for h, v in confirmed:
        await _remediate_and_pr(config, state, h, v, worktrees_dir, on_event)
    await on_event({"type": "stage_finished", "stage": "remediation"})

    return await _finish(state, config, on_event)


async def run_triage(
    config: RunConfig,
    report_path: Path,
    tool_name: str | None = None,
    severity_filter: frozenset[Severity] | None = None,
    on_event: EventCallback = _noop_event,
) -> RunState:
    """Triage findings imported from an external SAST tool's report: validate
    and risk-rate each one, but skip our own recon/hypothesis (the report
    already supplies source+sink) and skip remediation/PR (triage-only).

    `severity_filter`, if given, keeps only findings at the *tool's own*
    reported severity (before our validation re-rates it) — e.g. only
    critical/high, to focus a large import instead of validating everything.
    """
    state = RunState(config.run_dir())
    on_event = _with_usage_updates(state, on_event)
    await on_event({"type": "run_started", "mode": "triage", "repo": str(config.repo_path), "run_id": config.run_id})
    _print_model_plan(config)
    await _do_code_metrics(config, state, on_event)

    console.rule(f"Importing findings — {report_path}")
    await on_event({"type": "stage_started", "stage": "import"})
    hypotheses = parse_sarif(report_path, tool_name=tool_name)
    imported_count = len(hypotheses)
    if severity_filter is not None:
        hypotheses = [h for h in hypotheses if (h.external_severity or h.severity) in severity_filter]
        wanted = ", ".join(s.value for s in sorted(severity_filter, key=lambda s: -s.rank))
        console.print(
            f"[bold]{imported_count}[/bold] finding(s) imported, "
            f"[bold]{len(hypotheses)}[/bold] match severity filter ({wanted})"
        )
    else:
        console.print(f"[bold]{imported_count}[/bold] finding(s) imported")
    state.save_hypotheses(hypotheses)
    await on_event({
        "type": "stage_finished", "stage": "import",
        "imported_count": imported_count, "hypotheses": [h.model_dump() for h in hypotheses],
    })
    if not hypotheses:
        return await _finish(state, config, on_event)

    await _run_validation(config, state, hypotheses, on_event)
    return await _finish(state, config, on_event)


async def _run_validation(
    config: RunConfig, state: RunState, hypotheses: list[Hypothesis], on_event: EventCallback = _noop_event
) -> list[tuple[Hypothesis, ValidationResult]]:
    console.rule("Stage 3: Validation")
    await on_event({
        "type": "stage_started", "stage": "validation",
        "keys": [h.id for h in hypotheses], "concurrency": config.validator_concurrency,
    })
    semaphore = asyncio.Semaphore(config.validator_concurrency)

    async def validate_one(h: Hypothesis) -> ValidationResult | BaseException:
        async with semaphore:
            await on_event({"type": "agent_started", "stage": "validation", "key": h.id, "label": h.title})
            t = time.monotonic()
            try:
                result = await run_validator(
                    config.repo_path, config.validator_model, h, log_path=state.log_path("validator", h.id),
                    touched_files=state.touched_files, usage_sink=state.usages,
                )
                await on_event({
                    "type": "agent_finished", "stage": "validation", "key": h.id, "status": "ok",
                    "duration_ms": int((time.monotonic() - t) * 1000),
                    "summary": {"verdict": result.verdict.value, "severity": result.severity.value},
                })
                await on_event({"type": "finding", "hypothesis": h.model_dump(), "validation": result.model_dump()})
                return result
            except BaseException as exc:  # noqa: BLE001 — surfaced to caller, not swallowed
                await on_event({
                    "type": "agent_finished", "stage": "validation", "key": h.id, "status": "error", "error": str(exc),
                    "duration_ms": int((time.monotonic() - t) * 1000),
                })
                return exc

    validations = await asyncio.gather(*[validate_one(h) for h in hypotheses])
    confirmed: list[tuple[Hypothesis, ValidationResult]] = []
    for h, v in zip(hypotheses, validations):
        if isinstance(v, BaseException):
            console.print(f"[yellow]validation failed for {h.id}: {v}[/yellow]")
            state.validation_failures[h.id] = str(v)
            continue
        state.save_validation(v)
        if v.verdict == Verdict.confirmed and config.meets_threshold(v.severity):
            confirmed.append((h, v))
    console.print(
        f"[bold]{len(confirmed)}[/bold] confirmed at/above {config.severity_threshold.value} severity"
    )
    await on_event({"type": "stage_finished", "stage": "validation", "confirmed_count": len(confirmed)})
    return confirmed


def _fix_summary(fix) -> dict[str, Any]:
    return {
        "summary": fix.summary,
        "files_changed": fix.files_changed,
        "security_self_review": fix.security_self_review,
    }


def _print_model_plan(config: RunConfig) -> None:
    console.rule(f"Model plan — profile: {config.profile}")
    for stage, model in config.model_plan().items():
        console.print(f"  {stage}: [bold]{model}[/bold]")


async def _do_code_metrics(config: RunConfig, state: RunState, on_event: EventCallback) -> None:
    console.rule("Stage 0: Code metrics")
    await on_event({"type": "stage_started", "stage": "code_metrics"})
    metrics = code_metrics.collect_code_metrics(config.repo_path)
    state.save_code_metrics(metrics)
    lang_summary = ", ".join(
        f"{name} ({stats.code_lines} lines)"
        for name, stats in sorted(metrics.languages.items(), key=lambda kv: -kv[1].code_lines)
    ) or "no recognized source files"
    console.print(
        f"[bold]{metrics.total_files}[/bold] files, [bold]{metrics.total_code_lines}[/bold] code lines "
        f"({metrics.source}) — {lang_summary}"
    )
    await on_event({"type": "stage_finished", "stage": "code_metrics", "summary": metrics.model_dump()})


def _compute_coverage(state: RunState, config: RunConfig) -> CoverageSummary:
    source_files = code_metrics.list_source_files(config.repo_path)
    touched = {Path(p) for p in state.touched_files}
    entry_points_total = len(state.recon.entry_points) if state.recon else 0
    entry_points_failed = len(state.hypothesis_failures)
    return CoverageSummary(
        entry_points_total=entry_points_total,
        entry_points_analyzed=max(entry_points_total - entry_points_failed, 0),
        entry_points_failed=entry_points_failed,
        files_total=len(source_files),
        files_touched=len(touched & source_files),
    )


async def _finish(state: RunState, config: RunConfig, on_event: EventCallback = _noop_event) -> RunState:
    coverage = _compute_coverage(state, config)
    state.save_coverage(coverage)

    total_code_lines = state.code_metrics.total_code_lines if state.code_metrics else 0
    usage = usage_mod.summarize(state.usages, total_code_lines)
    state.save_usage(usage)

    write_report(state, config)
    console.rule("Coverage")
    coverage_line = f"Files read: [bold]{coverage.files_touched}/{coverage.files_total}[/bold] ({coverage.file_coverage_pct}%)"
    if state.recon is not None:
        coverage_line = (
            f"Entry points: [bold]{coverage.entry_points_analyzed}/{coverage.entry_points_total}[/bold] analyzed "
            f"({coverage.entry_points_failed} failed) · " + coverage_line
        )
    console.print(coverage_line)
    console.rule("Usage & cost")
    console.print(_usage_table(usage))
    cost_per_100k = f"${usage.cost_per_100k_loc:.4f}" if usage.cost_per_100k_loc is not None else "n/a"
    console.print(
        f"Total: [bold]{usage.calls}[/bold] agent calls, "
        f"[bold]{usage.total_input_tokens + usage.total_output_tokens}[/bold] tokens, "
        f"[bold]${usage.total_cost_usd:.4f}[/bold] ({cost_per_100k}/100K LOC)"
    )
    console.rule("Findings")
    console.print(_findings_table(state))
    console.print(f"Full report: {state.run_dir / 'report.md'}")

    await on_event({
        "type": "run_finished",
        "coverage": coverage.model_dump(),
        "usage": usage.model_dump(),
        "hypotheses": [h.model_dump() for h in state.hypotheses],
        "validations": {k: v.model_dump() for k, v in state.validations.items()},
        "fixes": {k: v.model_dump() for k, v in state.fixes.items()},
        "prs": {k: v.model_dump() for k, v in state.prs.items()},
        "report_path": str(state.run_dir / "report.md"),
    })
    return state


def _usage_table(usage: RunUsageSummary) -> Table:
    table = Table(show_lines=True)
    for col in ("Stage", "Calls", "Input tok", "Output tok", "Cost (USD)", "Model(s) used"):
        table.add_column(col)
    for stage, stats in usage.by_stage.items():
        table.add_row(
            stage,
            str(stats.calls),
            str(stats.input_tokens),
            str(stats.output_tokens),
            f"${stats.cost_usd:.4f}",
            ", ".join(stats.models_used) or "-",
        )
    return table


def _findings_table(state: RunState) -> Table:
    table = Table(show_lines=True)
    for col in ("ID", "Title", "Class", "Source", "Severity", "Reachable", "Exploitable", "Verdict", "PR"):
        table.add_column(col)
    for h in state.hypotheses:
        v = state.validations.get(h.id)
        pr = state.prs.get(h.id)
        pr_cell = pr.pr_url if pr and pr.pr_url else ("-" if not pr else pr.skipped_reason or "-")
        source_cell = h.external_tool if h.source == "imported" else "harness"
        if v is None:
            table.add_row(h.id, h.title, h.vuln_class, source_cell, h.severity.value, "-", "-", "not validated", pr_cell)
            continue
        verdict_style = {"confirmed": "red", "rejected": "green", "needs_more_info": "yellow"}[v.verdict.value]
        table.add_row(
            h.id,
            h.title,
            h.vuln_class,
            source_cell,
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
    on_event: EventCallback = _noop_event,
) -> None:
    branch = git_utils.branch_name(hypothesis.id, hypothesis.title)
    console.print(f"[bold]{hypothesis.id}[/bold] {hypothesis.title} -> branch [cyan]{branch}[/cyan]")
    await on_event({"type": "agent_started", "stage": "remediation", "key": hypothesis.id, "label": hypothesis.title})
    t0 = time.monotonic()

    try:
        worktree = git_utils.create_worktree(config.repo_path, worktrees_dir, branch, config.base_branch)
    except git_utils.GitError as exc:
        console.print(f"[red]{hypothesis.id}: could not create worktree: {exc}[/red]")
        state.save_pr(PRResult(hypothesis_id=hypothesis.id, branch_name=branch, skipped_reason=str(exc)))
        await on_event({
            "type": "agent_finished", "stage": "remediation", "key": hypothesis.id, "status": "error", "error": str(exc),
            "duration_ms": int((time.monotonic() - t0) * 1000),
        })
        return

    try:
        fix = await run_remediation(
            worktree.path, config.remediation_model, hypothesis, validation,
            log_path=state.log_path("remediation", hypothesis.id),
            usage_sink=state.usages,
        )
        state.save_fix(fix)

        if not git_utils.changed_files(worktree.path):
            console.print(f"[yellow]{hypothesis.id}: remediation made no changes, skipping PR[/yellow]")
            state.save_pr(
                PRResult(hypothesis_id=hypothesis.id, branch_name=branch, skipped_reason="no file changes")
            )
            git_utils.remove_worktree(config.repo_path, worktree)
            await on_event({
                "type": "agent_finished", "stage": "remediation", "key": hypothesis.id, "status": "ok",
                "duration_ms": int((time.monotonic() - t0) * 1000),
                "summary": {"pr": None, "reason": "no file changes", "fix": _fix_summary(fix)},
            })
            return

        await on_event({"type": "agent_started", "stage": "pr_draft", "key": hypothesis.id, "label": hypothesis.title})
        t_pr = time.monotonic()
        draft = await draft_pr(
            config.pr_draft_model, hypothesis, validation, fix,
            log_path=state.log_path("pr_draft", hypothesis.id),
            usage_sink=state.usages,
        )
        await on_event({
            "type": "agent_finished", "stage": "pr_draft", "key": hypothesis.id, "status": "ok",
            "duration_ms": int((time.monotonic() - t_pr) * 1000), "summary": {"title": draft.title},
        })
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
            await on_event({
                "type": "agent_finished", "stage": "remediation", "key": hypothesis.id, "status": "ok",
                "duration_ms": int((time.monotonic() - t0) * 1000),
                "summary": {"pr": None, "reason": "dry-run", "fix": _fix_summary(fix)},
            })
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
        await on_event({
            "type": "agent_finished", "stage": "remediation", "key": hypothesis.id, "status": "ok",
            "duration_ms": int((time.monotonic() - t0) * 1000), "summary": {"pr": pr_url, "fix": _fix_summary(fix)},
        })
    except Exception as exc:
        console.print(f"[red]{hypothesis.id}: remediation/PR failed: {exc}[/red]")
        console.print(f"  worktree left at {worktree.path} for inspection")
        state.save_pr(PRResult(hypothesis_id=hypothesis.id, branch_name=branch, skipped_reason=str(exc)))
        await on_event({
            "type": "agent_finished", "stage": "remediation", "key": hypothesis.id, "status": "error", "error": str(exc),
            "duration_ms": int((time.monotonic() - t0) * 1000),
        })
