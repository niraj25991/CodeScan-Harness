"""Incremental JSON persistence for a run, so a crashed/interrupted run leaves
behind a readable audit trail instead of losing everything in memory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from .models import (
    AgentUsage,
    CodeMetrics,
    CoverageSummary,
    Fix,
    Hypothesis,
    PRResult,
    ReconResult,
    RunUsageSummary,
    ValidationResult,
)


class RunState:
    def __init__(self, run_dir: Path):
        self.run_dir = run_dir
        self.run_dir.mkdir(parents=True, exist_ok=True)
        (self.run_dir / "logs").mkdir(exist_ok=True)
        self.code_metrics: CodeMetrics | None = None
        self.recon: ReconResult | None = None
        self.hypotheses: list[Hypothesis] = []
        self.validations: dict[str, ValidationResult] = {}
        self.fixes: dict[str, Fix] = {}
        self.prs: dict[str, PRResult] = {}
        self.coverage: CoverageSummary | None = None
        self.usage: RunUsageSummary | None = None
        # Populated by run_structured_agent as recon/hypothesis/validator agents
        # actually Read files, or report their token/cost usage, and by the
        # orchestrator when a stage call fails outright — inputs to the
        # scan-coverage and cost numbers, not separate artifacts.
        self.touched_files: set[str] = set()
        self.usages: list[AgentUsage] = []
        self.hypothesis_failures: dict[str, str] = {}
        self.validation_failures: dict[str, str] = {}

    def _write(self, name: str, data: Any) -> None:
        path = self.run_dir / name
        payload = _to_jsonable(data)
        path.write_text(json.dumps(payload, indent=2))

    def save_code_metrics(self, metrics: CodeMetrics) -> None:
        self.code_metrics = metrics
        self._write("code_metrics.json", metrics)

    def save_coverage(self, coverage: CoverageSummary) -> None:
        self.coverage = coverage
        self._write("coverage.json", coverage)

    def save_usage(self, usage: RunUsageSummary) -> None:
        self.usage = usage
        self._write("usage.json", usage)
        self._write("usage_calls.json", self.usages)

    def save_recon(self, recon: ReconResult) -> None:
        self.recon = recon
        self._write("recon.json", recon)

    def save_hypotheses(self, hypotheses: list[Hypothesis]) -> None:
        self.hypotheses = hypotheses
        self._write("hypotheses.json", hypotheses)

    def save_validation(self, result: ValidationResult) -> None:
        self.validations[result.hypothesis_id] = result
        self._write("validations.json", list(self.validations.values()))

    def save_fix(self, fix: Fix) -> None:
        self.fixes[fix.hypothesis_id] = fix
        self._write("fixes.json", list(self.fixes.values()))

    def save_pr(self, pr: PRResult) -> None:
        self.prs[pr.hypothesis_id] = pr
        self._write("prs.json", list(self.prs.values()))

    def log_path(self, stage: str, key: str) -> Path:
        return self.run_dir / "logs" / f"{stage}-{key}.log"


def _to_jsonable(data: Any) -> Any:
    if isinstance(data, BaseModel):
        return data.model_dump(mode="json")
    if isinstance(data, list):
        return [_to_jsonable(item) for item in data]
    if isinstance(data, dict):
        return {k: _to_jsonable(v) for k, v in data.items()}
    return data
