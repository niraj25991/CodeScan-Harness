"""Renders the run's final state into a single human-readable markdown report."""

from __future__ import annotations

from .config import RunConfig
from .models import PathStep, ValidationResult, Verdict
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

    lines.append(f"## Findings ({len(state.hypotheses)})")
    lines.append("")
    lines.append("| ID | Title | Class | Severity | Reachable | Exploitable | Verdict | PR |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for h in state.hypotheses:
        v = state.validations.get(h.id)
        pr = state.prs.get(h.id)
        pr_cell = pr.pr_url if pr and pr.pr_url else "—"
        if v:
            row = (
                f"| {h.id} | {h.title} | {h.vuln_class} | {v.severity.value} | "
                f"{_badge(v.reachable)} | {_badge(v.exploitable)} | {v.verdict.value} | {pr_cell} |"
            )
        else:
            row = f"| {h.id} | {h.title} | {h.vuln_class} | {h.severity.value} | — | — | not validated | {pr_cell} |"
        lines.append(row)
    lines.append("")

    for h in state.hypotheses:
        v = state.validations.get(h.id)
        verdict = v.verdict.value if v else "not validated"
        lines.append(f"### {h.id} — {h.title} [{verdict}]")
        lines.append(f"- Class: {h.vuln_class}")
        lines.append(f"- Cited location: {_location(h.file, h.line_start)}")
        lines.append(f"- Hypothesis severity: {h.severity.value}")
        if v:
            lines.append(f"- Reachable: {_badge(v.reachable)} · Exploitable: {_badge(v.exploitable)}")
            lines.append(f"- Validator severity: {v.severity.value}")
            lines.append("")
            lines.append("**Path (source → sink):**")
            lines.append(_render_path(v.path))
            lines.append("")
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

    confirmed = [
        h for h in state.hypotheses
        if state.validations.get(h.id) and state.validations[h.id].verdict == Verdict.confirmed
    ]
    opened_prs = [pr for pr in state.prs.values() if pr.pr_url]
    lines.append("## Summary")
    lines.append(f"- {len(state.hypotheses)} hypotheses generated")
    lines.append(f"- {len(confirmed)} confirmed (reachable and exploitable)")
    lines.append(f"- {len(opened_prs)} PR(s) opened")

    (state.run_dir / "report.md").write_text("\n".join(lines))
