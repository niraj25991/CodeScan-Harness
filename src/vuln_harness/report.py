"""Renders the run's final state into a single human-readable markdown report."""

from __future__ import annotations

from .config import RunConfig
from .models import Verdict
from .state import RunState


def write_report(state: RunState, config: RunConfig) -> None:
    lines: list[str] = []
    lines.append(f"# Security review — {config.repo_path}")
    lines.append("")

    if state.recon is not None:
        lines.append("## Recon")
        lines.append(f"- Languages: {', '.join(state.recon.tech_stack.languages) or 'unknown'}")
        lines.append(f"- Frameworks: {', '.join(state.recon.tech_stack.frameworks) or 'none detected'}")
        lines.append(f"- Entry points: {len(state.recon.entry_points)}")
        lines.append("")

    lines.append(f"## Hypotheses ({len(state.hypotheses)})")
    lines.append("")
    for h in state.hypotheses:
        v = state.validations.get(h.id)
        verdict = v.verdict.value if v else "not validated"
        lines.append(f"### {h.id} — {h.title} [{verdict}]")
        lines.append(f"- Class: {h.vuln_class}")
        lines.append(f"- Location: {h.file}" + (f":{h.line_start}-{h.line_end}" if h.line_start else ""))
        lines.append(f"- Hypothesis severity: {h.severity.value}")
        if v:
            lines.append(f"- Validator severity: {v.severity.value}")
            if v.verdict == Verdict.rejected:
                lines.append(f"- Rejection reason: {v.rejection_reason}")
            if v.exploit_scenario:
                lines.append(f"- Exploit scenario: {v.exploit_scenario}")
        fix = state.fixes.get(h.id)
        if fix:
            lines.append(f"- Fix: {fix.summary} (files: {', '.join(fix.files_changed)})")
        pr = state.prs.get(h.id)
        if pr:
            if pr.pr_url:
                lines.append(f"- PR: {pr.pr_url}")
            elif pr.skipped_reason:
                lines.append(f"- PR skipped: {pr.skipped_reason}")
        lines.append("")

    confirmed = [h for h in state.hypotheses if state.validations.get(h.id) and state.validations[h.id].verdict == Verdict.confirmed]
    opened_prs = [pr for pr in state.prs.values() if pr.pr_url]
    lines.append("## Summary")
    lines.append(f"- {len(state.hypotheses)} hypotheses generated")
    lines.append(f"- {len(confirmed)} confirmed")
    lines.append(f"- {len(opened_prs)} PR(s) opened")

    (state.run_dir / "report.md").write_text("\n".join(lines))
