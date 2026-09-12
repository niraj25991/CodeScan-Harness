"""End-to-end smoke test of orchestrator.run_triage: real SARIF parsing feeding
into the shared validation stage, with only the validator's LLM call mocked
out. Covers the part that's new here -- our own recon/hypothesis stages are
skipped entirely, and Stage 4/5 (remediation/PR) never run."""

from __future__ import annotations

import json
from pathlib import Path

from vuln_harness import orchestrator
from vuln_harness.config import RunConfig
from vuln_harness.models import PathStep, Severity, ValidationResult, Verdict

SARIF_DOC = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "Checkmarx SAST", "rules": [
                {"id": "SQL_Injection", "shortDescription": {"text": "SQL Injection"},
                 "properties": {"tags": ["external/cwe/cwe-089"]}}
            ]}},
            "results": [
                {
                    "ruleId": "SQL_Injection", "level": "error",
                    "message": {"text": "SQLi in /user"},
                    "properties": {"severity": "High"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 9}}}],
                },
                {
                    "ruleId": "SQL_Injection", "level": "error",
                    "message": {"text": "SQLi in /user/safe"},
                    "properties": {"severity": "High"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 17}}}],
                },
            ],
        }
    ],
}


def _mixed_severity_sarif_doc() -> dict:
    """Two high-severity findings plus one low, for exercising --severity."""
    doc = json.loads(json.dumps(SARIF_DOC))
    doc["runs"][0]["results"].append(
        {
            "ruleId": "SQL_Injection", "level": "note",
            "message": {"text": "Low-severity finding, out of scope unless included in the filter"},
            "properties": {"severity": "Low"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 25}}}],
        }
    )
    return doc


def _config(tmp_path: Path) -> RunConfig:
    return RunConfig(
        repo_path=tmp_path / "repo",
        output_dir=tmp_path / "repo" / ".vuln-harness",
        run_id="triage-test",
    )


async def test_run_triage_skips_recon_and_remediation(monkeypatch, tmp_path):
    report = tmp_path / "report.sarif"
    report.write_text(json.dumps(SARIF_DOC))

    async def fake_validator(repo_path, model, hypothesis, log_path=None, touched_files=None, usage_sink=None):
        if hypothesis.id == "ext-1":
            return ValidationResult(
                hypothesis_id="ext-1", verdict=Verdict.confirmed, reachable=True, exploitable=True,
                severity=Severity.high, evidence="e", exploit_scenario="s", remediation_guidance="g",
                path=[PathStep(file="app.py", line=9, note="sink")],
            )
        return ValidationResult(
            hypothesis_id="ext-2", verdict=Verdict.rejected, reachable=True, exploitable=False,
            severity=Severity.low, evidence="e", rejection_reason="parameterized",
        )

    monkeypatch.setattr(orchestrator, "run_validator", fake_validator)
    config = _config(tmp_path)

    state = await orchestrator.run_triage(config, report)

    assert len(state.hypotheses) == 2
    assert {h.id for h in state.hypotheses} == {"ext-1", "ext-2"}
    assert all(h.source == "imported" for h in state.hypotheses)
    assert all(h.external_tool == "Checkmarx SAST" for h in state.hypotheses)

    # No recon/hypothesis stage ran, and triage never remediates or opens a PR.
    assert state.recon is None
    assert state.fixes == {}
    assert state.prs == {}

    assert state.validations["ext-1"].verdict == Verdict.confirmed
    assert state.validations["ext-2"].verdict == Verdict.rejected

    report_text = (state.run_dir / "report.md").read_text()
    assert "Imported from: Checkmarx SAST" in report_text
    assert "Imported findings, by source tool" in report_text
    assert "1 confirmed true positive, 1 rejected as false positive" in report_text


async def test_run_triage_tool_name_override(monkeypatch, tmp_path):
    report = tmp_path / "report.sarif"
    report.write_text(json.dumps(SARIF_DOC))

    async def fake_validator(repo_path, model, hypothesis, log_path=None, touched_files=None, usage_sink=None):
        return ValidationResult(
            hypothesis_id=hypothesis.id, verdict=Verdict.rejected, reachable=False, exploitable=False,
            severity=Severity.low, evidence="e", rejection_reason="not reachable",
        )

    monkeypatch.setattr(orchestrator, "run_validator", fake_validator)
    config = _config(tmp_path)

    state = await orchestrator.run_triage(config, report, tool_name="Custom Scanner")

    assert all(h.external_tool == "Custom Scanner" for h in state.hypotheses)


async def test_run_triage_severity_filter_excludes_findings_before_validation(monkeypatch, tmp_path):
    report = tmp_path / "report.sarif"
    report.write_text(json.dumps(_mixed_severity_sarif_doc()))

    validated_ids: list[str] = []

    async def fake_validator(repo_path, model, hypothesis, log_path=None, touched_files=None, usage_sink=None):
        validated_ids.append(hypothesis.id)
        return ValidationResult(
            hypothesis_id=hypothesis.id, verdict=Verdict.rejected, reachable=False, exploitable=False,
            severity=Severity.low, evidence="e", rejection_reason="not reachable",
        )

    monkeypatch.setattr(orchestrator, "run_validator", fake_validator)
    config = _config(tmp_path)

    state = await orchestrator.run_triage(config, report, severity_filter=frozenset({Severity.high}))

    # The Low-severity third finding is dropped before validation ever runs on it.
    assert len(state.hypotheses) == 2
    assert {h.id for h in state.hypotheses} == {"ext-1", "ext-2"}
    assert set(validated_ids) == {"ext-1", "ext-2"}


async def test_run_triage_severity_filter_all_keeps_everything(monkeypatch, tmp_path):
    report = tmp_path / "report.sarif"
    report.write_text(json.dumps(_mixed_severity_sarif_doc()))

    async def fake_validator(repo_path, model, hypothesis, log_path=None, touched_files=None, usage_sink=None):
        return ValidationResult(
            hypothesis_id=hypothesis.id, verdict=Verdict.rejected, reachable=False, exploitable=False,
            severity=Severity.low, evidence="e", rejection_reason="not reachable",
        )

    monkeypatch.setattr(orchestrator, "run_validator", fake_validator)
    config = _config(tmp_path)

    state = await orchestrator.run_triage(config, report, severity_filter=None)

    assert len(state.hypotheses) == 3


async def test_run_triage_with_no_findings_still_produces_a_report(tmp_path):
    report = tmp_path / "empty.sarif"
    report.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "X"}}, "results": []}]}))
    config = _config(tmp_path)

    state = await orchestrator.run_triage(config, report)

    assert state.hypotheses == []
    assert (state.run_dir / "report.md").exists()
