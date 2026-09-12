"""Verifies the on_event progress hook emits a sane, ordered sequence --
this is what the live web UI's SSE feed is built on, so a wiring bug here
means the browser silently shows nothing."""

from __future__ import annotations

from pathlib import Path

from vuln_harness import orchestrator
from vuln_harness.config import RunConfig
from vuln_harness.models import Fix, Hypothesis, PRDraft, ReconResult, Severity, TechStack, ValidationResult, Verdict

RECON = ReconResult(tech_stack=TechStack(languages=["Python"]), entry_points=[])
HYPOTHESIS = Hypothesis(
    id="h-1", entry_point_id="ep-1", vuln_class="CWE-89", title="SQLi", file="app.py",
    severity=Severity.high, reasoning="r",
)
CONFIRMED = ValidationResult(
    hypothesis_id="h-1", verdict=Verdict.confirmed, reachable=True, exploitable=True,
    severity=Severity.high, evidence="e",
)
FIX = Fix(
    hypothesis_id="h-1", summary="s", files_changed=["app.py"], remediation_notes="n",
    security_self_review="checked for new injection sinks: none found",
)
PR_DRAFT = PRDraft(title="fix: sqli", body="body")


def _config(tmp_path: Path) -> RunConfig:
    return RunConfig(repo_path=tmp_path / "repo", output_dir=tmp_path / "repo" / ".vuln-harness", run_id="evt-test")


async def test_run_pipeline_emits_ordered_events(monkeypatch, tmp_path):
    from vuln_harness import git_utils

    async def fake_recon(*a, **kw):
        return RECON.model_copy(update={"entry_points": [_ep()]})

    async def fake_hypothesis(*a, **kw):
        return [HYPOTHESIS]

    async def fake_validator(*a, **kw):
        return CONFIRMED

    async def fake_remediation(*a, **kw):
        return FIX

    async def fake_draft_pr(*a, **kw):
        return PR_DRAFT

    monkeypatch.setattr(orchestrator, "run_recon", fake_recon)
    monkeypatch.setattr(orchestrator, "run_hypothesis", fake_hypothesis)
    monkeypatch.setattr(orchestrator, "run_validator", fake_validator)
    monkeypatch.setattr(orchestrator, "run_remediation", fake_remediation)
    monkeypatch.setattr(orchestrator, "draft_pr", fake_draft_pr)
    monkeypatch.setattr(git_utils, "create_worktree", lambda repo, wdir, branch, base: _fake_worktree(tmp_path))
    monkeypatch.setattr(git_utils, "changed_files", lambda path: ["app.py"])
    monkeypatch.setattr(git_utils, "commit_all", lambda path, message: "deadbeef")
    monkeypatch.setattr(git_utils, "remove_worktree", lambda repo, worktree: None)

    events: list[dict] = []

    async def collect(event: dict) -> None:
        events.append(event)

    config = _config(tmp_path)
    await orchestrator.run_pipeline(config, on_event=collect)

    types = [e["type"] for e in events]
    assert types[0] == "run_started"
    assert types[-1] == "run_finished"
    assert types.count("stage_started") == types.count("stage_finished")

    # Recon's agent lifecycle brackets its own stage.
    recon_started = types.index("stage_started")  # code_metrics is first; recon's stage_started is the 2nd
    assert "agent_started" in types
    assert "agent_finished" in types

    # A validated hypothesis surfaces as a 'finding' event for the live feed.
    finding_events = [e for e in events if e["type"] == "finding"]
    assert len(finding_events) == 1
    assert finding_events[0]["hypothesis"]["id"] == "h-1"
    assert finding_events[0]["validation"]["verdict"] == "confirmed"

    # Remediation stage ran since h-1 was confirmed at high severity, and its
    # agent_finished summary carries the actual fix -- not just a status flag.
    remediation_agent_events = [e for e in events if e.get("stage") == "remediation" and e["type"] == "agent_finished"]
    assert len(remediation_agent_events) == 1
    assert remediation_agent_events[0]["status"] == "ok"
    assert remediation_agent_events[0]["summary"]["fix"] == {
        "summary": "s", "files_changed": ["app.py"],
        "security_self_review": "checked for new injection sinks: none found",
    }

    # pr_draft gets its own visible agent lifecycle, not just a silent internal call.
    pr_draft_events = [e for e in events if e.get("stage") == "pr_draft"]
    assert [e["type"] for e in pr_draft_events] == ["agent_started", "agent_finished"]
    assert pr_draft_events[1]["summary"]["title"] == "fix: sqli"

    # Hypothesis stage_started carries a concurrency hint (here: unbounded,
    # one entry point) so a client can estimate remaining time.
    hyp_stage_started = next(e for e in events if e["type"] == "stage_started" and e["stage"] == "hypothesis")
    assert hyp_stage_started["concurrency"] == 1  # one entry point

    # ...and its own agent_finished summary lists what it actually found, not
    # just a count -- this is what the live log shows per task.
    hyp_agent_finished = next(e for e in events if e["type"] == "agent_finished" and e["stage"] == "hypothesis")
    assert hyp_agent_finished["summary"]["found"] == [
        {"id": "h-1", "title": "SQLi", "vuln_class": "CWE-89", "severity": "high"}
    ]

    validation_stage_started = next(e for e in events if e["type"] == "stage_started" and e["stage"] == "validation")
    assert validation_stage_started["concurrency"] == config.validator_concurrency

    # Every agent_finished is immediately followed by a running-total usage_update.
    agent_finished_count = types.count("agent_finished")
    usage_update_events = [e for e in events if e["type"] == "usage_update"]
    assert len(usage_update_events) == agent_finished_count
    for key in ("total_input_tokens", "total_output_tokens", "total_cost_usd", "calls"):
        assert key in usage_update_events[0]
    for i, e in enumerate(events):
        if e["type"] == "agent_finished":
            assert events[i + 1]["type"] == "usage_update"


async def test_on_event_failure_does_not_swallow_agent_error(monkeypatch, tmp_path):
    async def fake_recon(*a, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(orchestrator, "run_recon", fake_recon)

    events: list[dict] = []

    async def collect(event: dict) -> None:
        events.append(event)

    config = _config(tmp_path)
    try:
        await orchestrator.run_pipeline(config, on_event=collect)
        raised = False
    except RuntimeError:
        raised = True

    assert raised
    assert events[-1]["type"] == "run_failed"


def _ep():
    from vuln_harness.models import EntryPoint
    return EntryPoint(id="ep-1", kind="http_route", file="app.py", description="d")


def _fake_worktree(tmp_path: Path):
    from vuln_harness.git_utils import Worktree
    wt = Worktree(path=tmp_path / "wt", branch="harness/fix-h-1")
    wt.path.mkdir(parents=True, exist_ok=True)
    return wt
