"""Aggregates per-call AgentUsage records (captured straight off the SDK's
ResultMessage in agents/base.py) into a run-level cost/token summary."""

from __future__ import annotations

from .models import AgentUsage, RunUsageSummary, StageUsage


def summarize(usages: list[AgentUsage], total_code_lines: int) -> RunUsageSummary:
    by_stage: dict[str, StageUsage] = {}
    for u in usages:
        stage = by_stage.setdefault(u.stage, StageUsage())
        stage.calls += 1
        stage.input_tokens += u.input_tokens
        stage.output_tokens += u.output_tokens
        stage.cost_usd += u.cost_usd
        for m in u.models_used:
            if m not in stage.models_used:
                stage.models_used.append(m)

    total_cost = sum(u.cost_usd for u in usages)
    cost_per_100k_loc = (total_cost / (total_code_lines / 100_000)) if total_code_lines else None

    return RunUsageSummary(
        total_input_tokens=sum(u.input_tokens for u in usages),
        total_output_tokens=sum(u.output_tokens for u in usages),
        total_cache_read_tokens=sum(u.cache_read_tokens for u in usages),
        total_cache_creation_tokens=sum(u.cache_creation_tokens for u in usages),
        total_cost_usd=total_cost,
        calls=len(usages),
        by_stage=by_stage,
        cost_per_100k_loc=cost_per_100k_loc,
    )
