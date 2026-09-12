from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .models import Severity

OPUS = "claude-opus-5"
SONNET = "claude-sonnet-5"
HAIKU = "claude-haiku-4-5-20251001"

# Which model each stage uses, by profile. The reasoning behind the tiering:
#
# - hypothesis runs once per entry point (the widest fan-out in the pipeline)
#   and is deliberately "cast a wide net" — the validator re-checks every
#   claim from scratch anyway, so a cheap model here costs little precision.
#   Haiku in every profile; the fan-out is exactly where a heavy model's
#   cost adds up fastest for the least payoff.
# - validator is the precision-critical stage: it decides confirmed/rejected,
#   and a wrong call either ships a bogus automated PR or buries a real
#   vulnerability. It never drops below sonnet — opus is reserved for
#   "thorough" (deliberately opt-in extra rigor/cost), not the default.
# - remediation writes the actual code diff that becomes the PR — quality
#   matters, but it only runs once per *confirmed* finding, so it's the
#   lowest-volume LLM stage. Never below sonnet either, for the same reason.
# - pr_draft is pure text formatting from already-extracted structured data
#   (title/body from the hypothesis+validation+fix) — no code reasoning, no
#   tools. Haiku in every profile; a bigger model buys nothing here.
# - recon sets the ceiling for everything downstream (a missed entry point
#   is never hypothesized about at all) — the one stage "economy" trims
#   that "balanced" doesn't, since it's a single call either way.
MODEL_PROFILES: dict[str, dict[str, str]] = {
    "economy": {
        "recon": HAIKU, "hypothesis": HAIKU, "validator": SONNET, "remediation": SONNET, "pr_draft": HAIKU,
    },
    "balanced": {
        "recon": SONNET, "hypothesis": HAIKU, "validator": SONNET, "remediation": SONNET, "pr_draft": HAIKU,
    },
    "thorough": {
        "recon": OPUS, "hypothesis": SONNET, "validator": OPUS, "remediation": OPUS, "pr_draft": SONNET,
    },
}


@dataclass
class RunConfig:
    repo_path: Path
    profile: str = "balanced"
    # Empty string means "use this profile's default for this stage" — see __post_init__.
    recon_model: str = ""
    hypothesis_model: str = ""
    validator_model: str = ""
    remediation_model: str = ""
    pr_draft_model: str = ""
    base_branch: str = "main"
    severity_threshold: Severity = Severity.medium
    max_hypotheses_per_entry_point: int = 3
    validator_concurrency: int = 4
    auto_pr: bool = False
    pr_remote: str = "origin"
    output_dir: Path = field(default_factory=lambda: Path(".vuln-harness"))
    run_id: str = ""

    def __post_init__(self) -> None:
        if self.profile not in MODEL_PROFILES:
            raise ValueError(f"unknown profile {self.profile!r}; choose from {sorted(MODEL_PROFILES)}")
        defaults = MODEL_PROFILES[self.profile]
        self.recon_model = self.recon_model or defaults["recon"]
        self.hypothesis_model = self.hypothesis_model or defaults["hypothesis"]
        self.validator_model = self.validator_model or defaults["validator"]
        self.remediation_model = self.remediation_model or defaults["remediation"]
        self.pr_draft_model = self.pr_draft_model or defaults["pr_draft"]

    def run_dir(self) -> Path:
        return self.output_dir / "runs" / self.run_id

    def meets_threshold(self, severity: Severity) -> bool:
        return severity.rank >= self.severity_threshold.rank

    def model_plan(self) -> dict[str, str]:
        return {
            "recon": self.recon_model,
            "hypothesis": self.hypothesis_model,
            "validator": self.validator_model,
            "remediation": self.remediation_model,
            "pr_draft": self.pr_draft_model,
        }
