"""End-to-end smoke test of the orchestrator's data flow across all 5 stages,
with every agent call and every git/gh mutation mocked out. This is the part
of the codebase most likely to have a wiring bug (concurrency, severity
filtering, dry-run vs --auto-pr branching) and the part I can't verify with
a live API call inside this environment, so it's covered here instead."""

from __future__ import annotations

from pathlib import Path

import pytest

from vuln_harness import git_utils, orchestrator
from vuln_harness.config import RunConfig
from vuln_harness.models import (
    AgentUsage,
    EntryPoint,
    Fix,
    Hypothesis,
    PathStep,
    PRDraft,
    ReconResult,
    Severity,
    TechStack,
    ValidationResult,
    Verdict,
)

ENTRY_POINT = EntryPoint(
    id="ep-1", kind="http_route", file="app.py", description="login route",
    user_controlled_inputs=["username"],
)
RECON = ReconResult(
    tech_stack=TechStack(languages=["Python"], frameworks=["Flask"]),
    entry_points=[ENTRY_POINT],
)
HYPOTHESIS = Hypothesis(
    id="h-1", entry_point_id="ep-1", vuln_class="CWE-89 SQL Injection", title="SQLi in login",
    file="app.py", severity=Severity.high, reasoning="string-formatted query with user input",
)
CONFIRMED_VALIDATION = ValidationResult(
    hypothesis_id="h-1", verdict=Verdict.confirmed, reachable=True, exploitable=True, severity=Severity.high,
    evidence="app.py:10 builds SQL via f-string", exploit_scenario="' OR 1=1 --",
    path=[PathStep(file="app.py", line=8, note="username read from request.args"),
          PathStep(file="app.py", line=10, note="concatenated into SQL via f-string")],
)
REJECTED_VALIDATION = ValidationResult(
    hypothesis_id="h-1", verdict=Verdict.rejected, reachable=True, exploitable=False, severity=Severity.low,
    evidence="input is parameterized upstream", rejection_reason="not exploitable",
)
FIX = Fix(
    hypothesis_id="h-1", summary="use parameterized query", files_changed=["app.py"],
    remediation_notes="switched to cursor.execute with placeholders",
)
PR_DRAFT = PRDraft(title="fix: SQLi in login", body="## Vulnerability\n...\n## Fix\n...")


def _config(tmp_path: Path, *, auto_pr: bool, severity_threshold: Severity = Severity.medium) -> RunConfig:
    return RunConfig(
        repo_path=tmp_path / "repo",
        output_dir=tmp_path / "repo" / ".vuln-harness",
        run_id="test-run",
        auto_pr=auto_pr,
        severity_threshold=severity_threshold,
    )


def _usage(stage: str, key: str, *, cost: float) -> AgentUsage:
    return AgentUsage(
        stage=stage, key=key, configured_model="claude-sonnet-5", models_used=["claude-sonnet-4-5-20250514"],
        input_tokens=1000, output_tokens=200, cost_usd=cost,
    )


def _patch_agents(monkeypatch, *, validation=CONFIRMED_VALIDATION):
    async def fake_recon(repo_path, model, log_path=None, touched_files=None, usage_sink=None):
        if usage_sink is not None:
            usage_sink.append(_usage("recon", "run", cost=0.01))
        return RECON

    async def fake_hypothesis(
        repo_path, model, recon, entry_point, max_hypotheses, log_path=None, touched_files=None, usage_sink=None
    ):
        if usage_sink is not None:
            usage_sink.append(_usage("hypothesis", entry_point.id, cost=0.02))
        return [HYPOTHESIS]

    async def fake_validator(repo_path, model, hypothesis, log_path=None, touched_files=None, usage_sink=None):
        if usage_sink is not None:
            usage_sink.append(_usage("validator", hypothesis.id, cost=0.03))
        return validation

    async def fake_remediation(worktree_path, model, hypothesis, validation, log_path=None, usage_sink=None):
        if usage_sink is not None:
            usage_sink.append(_usage("remediation", hypothesis.id, cost=0.04))
        return FIX

    async def fake_draft_pr(model, hypothesis, validation, fix, log_path=None, usage_sink=None):
        if usage_sink is not None:
            usage_sink.append(_usage("pr_draft", hypothesis.id, cost=0.05))
        return PR_DRAFT

    monkeypatch.setattr(orchestrator, "run_recon", fake_recon)
    monkeypatch.setattr(orchestrator, "run_hypothesis", fake_hypothesis)
    monkeypatch.setattr(orchestrator, "run_validator", fake_validator)
    monkeypatch.setattr(orchestrator, "run_remediation", fake_remediation)
    monkeypatch.setattr(orchestrator, "draft_pr", fake_draft_pr)


def _patch_git(monkeypatch, tmp_path: Path, *, changed=("app.py",)):
    calls: dict[str, list] = {"push": [], "gh_pr_create": [], "remove_worktree": []}
    wt = git_utils.Worktree(path=tmp_path / "wt", branch="harness/fix-h-1-sqli-in-login")
    wt.path.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(git_utils, "create_worktree", lambda repo, wdir, branch, base: wt)
    monkeypatch.setattr(git_utils, "changed_files", lambda path: list(changed))
    monkeypatch.setattr(git_utils, "commit_all", lambda path, message: "deadbeef")
    monkeypatch.setattr(git_utils, "push", lambda path, remote, branch: calls["push"].append((remote, branch)))
    monkeypatch.setattr(
        git_utils, "gh_pr_create",
        lambda path, base, title, body: (calls["gh_pr_create"].append((title, body)) or ("https://example.com/pr/1", 1)),
    )
    monkeypatch.setattr(git_utils, "remove_worktree", lambda repo, worktree: calls["remove_worktree"].append(worktree))
    return calls


async def test_auto_pr_opens_pr_for_confirmed_high_severity(monkeypatch, tmp_path):
    _patch_agents(monkeypatch)
    calls = _patch_git(monkeypatch, tmp_path)
    config = _config(tmp_path, auto_pr=True)

    state = await orchestrator.run_pipeline(config)

    assert state.hypotheses == [HYPOTHESIS]
    assert state.validations["h-1"].verdict == Verdict.confirmed
    assert state.fixes["h-1"] == FIX
    pr = state.prs["h-1"]
    assert pr.pr_url == "https://example.com/pr/1"
    assert pr.pr_number == 1
    assert calls["push"] == [("origin", "harness/fix-h-1-sqli-in-login")]
    assert len(calls["gh_pr_create"]) == 1
    report_text = (state.run_dir / "report.md").read_text()
    assert "https://example.com/pr/1" in report_text

    # One usage-tracked call per stage (recon, hypothesis, validator, remediation, pr_draft).
    assert state.usage is not None
    assert state.usage.calls == 5
    assert state.usage.total_cost_usd == pytest.approx(0.01 + 0.02 + 0.03 + 0.04 + 0.05)
    assert set(state.usage.by_stage) == {"recon", "hypothesis", "validator", "remediation", "pr_draft"}
    assert state.usage.by_stage["remediation"].cost_usd == pytest.approx(0.04)
    assert state.usage.by_stage["remediation"].models_used == ["claude-sonnet-4-5-20250514"]
    # No source files under the empty tmp repo -> no LOC to divide cost by.
    assert state.usage.cost_per_100k_loc is None
    assert "Usage & cost" in report_text
    assert "0.1500" in report_text


async def test_dry_run_commits_locally_but_does_not_push_or_open_pr(monkeypatch, tmp_path):
    _patch_agents(monkeypatch)
    calls = _patch_git(monkeypatch, tmp_path)
    config = _config(tmp_path, auto_pr=False)

    state = await orchestrator.run_pipeline(config)

    pr = state.prs["h-1"]
    assert pr.pr_url is None
    assert pr.commit_sha == "deadbeef"
    assert pr.skipped_reason and "dry-run" in pr.skipped_reason
    assert calls["push"] == []
    assert calls["gh_pr_create"] == []


async def test_rejected_hypothesis_never_reaches_remediation(monkeypatch, tmp_path):
    _patch_agents(monkeypatch, validation=REJECTED_VALIDATION)
    remediation_called = False

    async def fake_remediation(*args, **kwargs):
        nonlocal remediation_called
        remediation_called = True
        return FIX

    monkeypatch.setattr(orchestrator, "run_remediation", fake_remediation)
    config = _config(tmp_path, auto_pr=True)

    state = await orchestrator.run_pipeline(config)

    assert not remediation_called
    assert "h-1" not in state.fixes
    assert "h-1" not in state.prs


async def test_confirmed_but_below_severity_threshold_is_skipped(monkeypatch, tmp_path):
    low_confirmed = CONFIRMED_VALIDATION.model_copy(update={"severity": Severity.low})
    _patch_agents(monkeypatch, validation=low_confirmed)
    remediation_called = False

    async def fake_remediation(*args, **kwargs):
        nonlocal remediation_called
        remediation_called = True
        return FIX

    monkeypatch.setattr(orchestrator, "run_remediation", fake_remediation)
    config = _config(tmp_path, auto_pr=True, severity_threshold=Severity.high)

    state = await orchestrator.run_pipeline(config)

    assert not remediation_called
    assert "h-1" not in state.prs
