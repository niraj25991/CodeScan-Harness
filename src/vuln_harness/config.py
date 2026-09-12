from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .models import Severity


@dataclass
class RunConfig:
    repo_path: Path
    model: str = "claude-sonnet-5"
    base_branch: str = "main"
    severity_threshold: Severity = Severity.medium
    max_hypotheses_per_entry_point: int = 3
    validator_concurrency: int = 4
    auto_pr: bool = False
    pr_remote: str = "origin"
    output_dir: Path = field(default_factory=lambda: Path(".vuln-harness"))
    run_id: str = ""

    def run_dir(self) -> Path:
        return self.output_dir / "runs" / self.run_id

    def meets_threshold(self, severity: Severity) -> bool:
        return severity.rank >= self.severity_threshold.rank
