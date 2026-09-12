"""Renders the run's final state into a single human-readable markdown report."""

from __future__ import annotations

from .config import RunConfig
from .models import PathStep, Verdict
from .state import RunState


def _location(file: str, line: int | None) -> str:
    return f"{file}:{line}" if line else file


def _render_path(path: list[PathStep]) -> str:
    if not path:
        return "_(no path recorded)_"
    hops = []
    for i, step in enumerate(path, start=1):
        where = _location(step.file, step.line)
        fn = f" in `{step.function}`" if step.function else ""
        hops.append(f"{i}. `{where}`{fn} — {step.note}")
    return "\n".join(hops)


def _badge(value: bool) -> str:
    return "✅ yes" if value else "❌ no"


def _write_code_metrics(lines: list[str], state: RunState) -> None:
    lines.append("## Code metrics")
    metrics = state.code_metrics
    if metrics is None or not metrics.languages:
        lines.append("_No recognized source files found._")
        lines.append("")
        return
    lines.append(f"_Counted via `{metrics.source}` — no model involved._")
    lines.append("")
    lines.append("| Language | Files | Code | Comment | Blank | Total |")
    lines.append("|---|---|---|---|---|---|")
    for name, stats in sorted(metrics.languages.items(), key=lambda kv: -kv[1].code_lines):
        lines.append(
            f"| {name} | {stats.files} | {stats.code_lines} | {stats.comment_lines} | "
            f"{stats.blank_lines} | {stats.total_lines} |"
        )
    lines.append(f"| **Total** | {metrics.total_files} | {metrics.total_code_lines} | | | |")
    lines.append("")


def _write_coverage(lines: list[str], state: RunState) -> None:
    lines.append("## Scan coverage")
    cov = state.coverage
    if cov is None:
        lines.append("_Not computed._")
        lines.append("")
        return
    if state.recon is not None:
        lines.append(
            f"- Entry points analyzed: {cov.entry_points_analyzed}/{cov.entry_points_total}"
            + (f" ({cov.entry_points_failed} failed)" if cov.entry_points_failed else "")
        )
    lines.append(
        f"- Source files read by an agent at some point in the run: "
        f"{cov.files_touched}/{cov.files_total} ({cov.file_coverage_pct}%)"
    )
    lines.append(
        "- _This measures breadth of what recon/hypothesis/validation actually opened, not proof "
        "the unread remainder is safe — the model can also reason from Grep matches without a full Read._"
    )
    lines.append("")


def _write_usage(lines: list[str], state: RunState) -> None:
    lines.append("## Usage & cost")
    usage = state.usage
    if usage is None or usage.calls == 0:
        lines.append("_Not computed._")
        lines.append("")
        return
    cost_per_100k = f"${usage.cost_per_100k_loc:.4f}" if usage.cost_per_100k_loc is not None else "n/a"
    lines.append(f"- Total tokens: {usage.total_input_tokens + usage.total_output_tokens} "
                 f"({usage.total_input_tokens} in / {usage.total_output_tokens} out"
                 + (f", {usage.total_cache_read_tokens} cache-read" if usage.total_cache_read_tokens else "")
                 + ")")
    lines.append(f"- Total cost: ${usage.total_cost_usd:.4f} across {usage.calls} agent calls")
    lines.append(f"- Cost per 100K lines of code scanned: {cost_per_100k}")
    lines.append("")
    lines.append("| Stage | Calls | Input tok | Output tok | Cost (USD) | Model(s) used |")
    lines.append("|---|---|---|---|---|---|")
    for stage, stats in usage.by_stage.items():
        lines.append(
            f"| {stage} | {stats.calls} | {stats.input_tokens} | {stats.output_tokens} | "
            f"${stats.cost_usd:.4f} | {', '.join(stats.models_used) or '-'} |"
        )
    lines.append("")


def _write_recon(lines: list[str], state: RunState) -> None:
    if state.recon is None:
        return
    lines.append("## Recon")
    lines.append(f"- Languages: {', '.join(state.recon.tech_stack.languages) or 'unknown'}")
    lines.append(f"- Frameworks: {', '.join(state.recon.tech_stack.frameworks) or 'none detected'}")
    lines.append("")
    lines.append("**Entry points:**")
    for ep in state.recon.entry_points:
        failure = state.hypothesis_failures.get(ep.id)
        status = f" — ⚠️ analysis failed: {failure}" if failure else ""
        lines.append(f"- `{ep.id}` ({ep.kind}) {_location(ep.file, ep.line_start)} — {ep.description}{status}")
    if state.recon.sensitive_areas:
        lines.append("")
        lines.append("**Sensitive areas:** " + ", ".join(state.recon.sensitive_areas))
    lines.append("")


def _rejection_label(v) -> str:
    if not v.reachable:
        return "Not reachable"
    return "Mitigated"


def write_report(state: RunState, config: RunConfig) -> None:
    lines: list[str] = []
    lines.append(f"# Security review — {config.repo_path}")
    lines.append("")

    _write_code_metrics(lines, state)
    _write_coverage(lines, state)
    _write_usage(lines, state)
    _write_recon(lines, state)

    lines.append(f"## Findings ({len(state.hypotheses)})")
    lines.append("")
    lines.append("| ID | Title | Class | Source | Severity | Reachable | Exploitable | Verdict | PR |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for h in state.hypotheses:
        v = state.validations.get(h.id)
        pr = state.prs.get(h.id)
        pr_cell = pr.pr_url if pr and pr.pr_url else "—"
        source_cell = (h.external_tool or "imported") if h.source == "imported" else "harness"
        if v:
            row = (
                f"| {h.id} | {h.title} | {h.vuln_class} | {source_cell} | {v.severity.value} | "
                f"{_badge(v.reachable)} | {_badge(v.exploitable)} | {v.verdict.value} | {pr_cell} |"
            )
        else:
            row = (
                f"| {h.id} | {h.title} | {h.vuln_class} | {source_cell} | {h.severity.value} | "
                f"— | — | not validated | {pr_cell} |"
            )
        lines.append(row)
    lines.append("")

    for h in state.hypotheses:
        v = state.validations.get(h.id)
        verdict = v.verdict.value if v else "not validated"
        lines.append(f"### {h.id} — {h.title} [{verdict}]")
        lines.append(f"- Class: {h.vuln_class}")
        lines.append(f"- Cited location: {_location(h.file, h.line_start)}")
        if h.source == "imported":
            lines.append(
                f"- Imported from: {h.external_tool or 'unknown tool'}"
                + (f" (rule `{h.external_rule_id}`)" if h.external_rule_id else "")
            )
            our_severity = v.severity.value if v else h.severity.value
            tool_sev = h.external_severity.value if h.external_severity else "unknown"
            agreement = " (agree)" if v and h.external_severity == v.severity else " (disagree)" if v else ""
            lines.append(f"- Severity — tool: {tool_sev}, ours: {our_severity}{agreement}")
        else:
            lines.append(f"- Hypothesis severity: {h.severity.value}")
        if v:
            lines.append(f"- Reachable: {_badge(v.reachable)} · Exploitable: {_badge(v.exploitable)}")
            lines.append(f"- Validator severity: {v.severity.value}")
            lines.append("")
            lines.append("**Path (source → sink):**")
            lines.append(_render_path(v.path))
            lines.append("")
            if v.verdict == Verdict.confirmed:
                lines.append(f"**Exploitation steps:** {v.exploit_scenario or '_not provided_'}")
                lines.append("")
                lines.append(f"**Remediation guidance:** {v.remediation_guidance or '_not provided_'}")
            elif v.verdict == Verdict.rejected:
                lines.append(f"**{_rejection_label(v)}:** {v.rejection_reason}")
        fix = state.fixes.get(h.id)
        if fix:
            lines.append("")
            lines.append(f"**Fix applied:** {fix.summary} (files: {', '.join(fix.files_changed)})")
        pr = state.prs.get(h.id)
        if pr:
            if pr.pr_url:
                lines.append(f"- PR: {pr.pr_url}")
            elif pr.skipped_reason:
                lines.append(f"- PR skipped: {pr.skipped_reason}")
        lines.append("")

    confirmed = [h for h in state.hypotheses if state.validations.get(h.id) and state.validations[h.id].verdict == Verdict.confirmed]
    rejected = [h for h in state.hypotheses if state.validations.get(h.id) and state.validations[h.id].verdict == Verdict.rejected]
    inconclusive = [
        h for h in state.hypotheses
        if state.validations.get(h.id) and state.validations[h.id].verdict == Verdict.needs_more_info
    ]
    mitigated = [h for h in rejected if state.validations[h.id].reachable]
    unreachable = [h for h in rejected if not state.validations[h.id].reachable]
    opened_prs = [pr for pr in state.prs.values() if pr.pr_url]
    fp_denominator = len(confirmed) + len(rejected)
    fp_rate = f"{round(100 * len(rejected) / fp_denominator, 1)}%" if fp_denominator else "n/a"

    lines.append("## Summary")
    lines.append(f"- {len(state.hypotheses)} hypotheses generated")
    lines.append(f"- {len(confirmed)} confirmed (reachable AND exploitable)")
    lines.append(
        f"- {len(rejected)} rejected ({len(mitigated)} mitigated by a control, {len(unreachable)} not reachable)"
    )
    if inconclusive:
        lines.append(f"- {len(inconclusive)} needs more info (excluded from the rates below)")
    lines.append(f"- False positive rate (rejected / (confirmed + rejected)): {fp_rate}")
    lines.append(f"- {len(opened_prs)} PR(s) opened")

    imported = [h for h in state.hypotheses if h.source == "imported"]
    if imported:
        lines.append("")
        lines.append("### Imported findings, by source tool")
        by_tool: dict[str, list] = {}
        for h in imported:
            by_tool.setdefault(h.external_tool or "unknown tool", []).append(h)
        for tool, findings in by_tool.items():
            tool_confirmed = [h for h in findings if h in confirmed]
            tool_rejected = [h for h in findings if h in rejected]
            tool_denom = len(tool_confirmed) + len(tool_rejected)
            tool_fp_rate = f"{round(100 * len(tool_rejected) / tool_denom, 1)}%" if tool_denom else "n/a"
            disagreements = sum(
                1 for h in findings
                if state.validations.get(h.id) and h.external_severity
                and state.validations[h.id].severity != h.external_severity
            )
            lines.append(
                f"- **{tool}**: {len(findings)} imported, {len(tool_confirmed)} confirmed true positive, "
                f"{len(tool_rejected)} rejected as false positive ({tool_fp_rate} FP rate per our validation), "
                f"{disagreements} severity disagreement(s)"
            )

    (state.run_dir / "report.md").write_text("\n".join(lines))
