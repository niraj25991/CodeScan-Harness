"""Structured data exchanged between pipeline stages.

Each stage produces one of these models (captured via a Claude Agent SDK tool
call, see agents/base.py) and the orchestrator persists them to run state as
JSON so a run is auditable and inspectable after the fact.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}[self.value]


class LanguageMetrics(BaseModel):
    files: int
    code_lines: int
    comment_lines: int
    blank_lines: int

    @property
    def total_lines(self) -> int:
        return self.code_lines + self.comment_lines + self.blank_lines


class CodeMetrics(BaseModel):
    """Deterministic cloc-style LOC breakdown. Never touches a model — either
    shells out to a real `cloc` install, or falls back to a built-in counter
    (see code_metrics.py); `source` records which."""

    languages: dict[str, LanguageMetrics]
    total_files: int
    total_code_lines: int
    source: str = Field(description="'cloc' or 'builtin'")


class CoverageSummary(BaseModel):
    entry_points_total: int
    entry_points_analyzed: int
    entry_points_failed: int
    files_total: int
    files_touched: int

    @property
    def file_coverage_pct(self) -> float:
        return round(100 * self.files_touched / self.files_total, 1) if self.files_total else 0.0


class AgentUsage(BaseModel):
    """Token/cost accounting for one agent call, read straight off the SDK's
    ResultMessage — not estimated."""

    stage: str = Field(description="recon | hypothesis | validator | remediation | pr_draft")
    key: str = Field(description="entry_point_id / hypothesis_id / 'run', identifying which call this was")
    configured_model: str = Field(description="Model id/alias passed in ClaudeAgentOptions.model")
    models_used: list[str] = Field(
        default_factory=list,
        description="Actual raw model id(s) the SDK billed against (may differ from configured_model "
        "if it's an alias, or list more than one on a fallback)",
    )
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_creation_tokens: int = 0
    cost_usd: float = 0.0
    num_turns: int = 0


class StageUsage(BaseModel):
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    models_used: list[str] = Field(default_factory=list)


class RunUsageSummary(BaseModel):
    total_input_tokens: int
    total_output_tokens: int
    total_cache_read_tokens: int
    total_cache_creation_tokens: int
    total_cost_usd: float
    calls: int
    by_stage: dict[str, StageUsage]
    cost_per_100k_loc: Optional[float] = Field(
        default=None, description="total_cost_usd / (total_code_lines / 100_000); None if no code was counted"
    )


class TechStack(BaseModel):
    languages: list[str] = Field(description="Primary languages, e.g. ['Python', 'JavaScript']")
    frameworks: list[str] = Field(default_factory=list, description="e.g. ['Flask', 'React']")
    package_managers: list[str] = Field(default_factory=list, description="e.g. ['pip', 'npm']")
    dependency_files: list[str] = Field(default_factory=list, description="Paths, e.g. requirements.txt")


class EntryPoint(BaseModel):
    id: str = Field(description="Short stable id, e.g. 'ep-1'")
    kind: str = Field(description="e.g. http_route, cli_arg, file_upload, deserialization, message_consumer")
    file: str
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    handler: Optional[str] = Field(default=None, description="Function/method name handling this entry point")
    description: str
    user_controlled_inputs: list[str] = Field(default_factory=list)


class ReconResult(BaseModel):
    tech_stack: TechStack
    entry_points: list[EntryPoint]
    sensitive_areas: list[str] = Field(
        default_factory=list,
        description="Files/dirs worth extra scrutiny: auth, crypto, db access, deserialization, templating",
    )
    notes: str = ""


class PathStep(BaseModel):
    file: str
    line: Optional[int] = None
    function: Optional[str] = None
    note: str = Field(
        description="What happens at this hop, e.g. 'user input read from query param `username`', "
        "'passed unsanitized into f-string', 'string passed to os.popen'"
    )


class Hypothesis(BaseModel):
    id: str = Field(description="Short stable id, e.g. 'h-1'")
    entry_point_id: str = Field(
        description="Real EntryPoint.id for hypotheses we generated ourselves; a synthetic "
        "'ext-<n>' id for imported findings, which skip our own recon."
    )
    vuln_class: str = Field(description="e.g. CWE-89 SQL Injection, CWE-79 XSS, CWE-78 Command Injection")
    title: str
    file: str
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    severity: Severity
    reasoning: str = Field(description="Why this looks exploitable: tainted source -> sink path")
    candidate_path: list[PathStep] = Field(
        default_factory=list,
        description="A claimed source-to-sink path to re-verify hop by hop, e.g. imported from an "
        "external SAST tool's own taint trace. When present, the validator should treat this as a "
        "specific claim to check against the real code, not explore from scratch.",
    )
    source: str = Field(default="generated", description="'generated' (our own recon+hypothesis) or 'imported'")
    external_tool: Optional[str] = Field(default=None, description="e.g. 'Checkmarx SAST', if imported")
    external_rule_id: Optional[str] = Field(default=None, description="The external tool's rule/query id")
    external_severity: Optional[Severity] = Field(
        default=None, description="The external tool's own severity rating, kept separate from ours"
    )


class Verdict(str, Enum):
    confirmed = "confirmed"
    rejected = "rejected"
    needs_more_info = "needs_more_info"


class ValidationResult(BaseModel):
    hypothesis_id: str
    verdict: Verdict
    reachable: bool = Field(
        description="Can attacker-controlled input from the entry point actually reach the sink? "
        "False if the data flow is broken, dead code, or gated behind trusted/internal-only input."
    )
    exploitable: bool = Field(
        description="If reachable, is the sink actually unsafe there — no effective "
        "sanitization/parameterization/escaping/auth check upstream — such that reaching it lets "
        "an attacker cause real harm? False (even if reachable) when the input is neutralized "
        "before the sink."
    )
    severity: Severity = Field(description="Validator's own severity assessment; may revise the hypothesis's")
    path: list[PathStep] = Field(
        default_factory=list,
        description="Ordered hops from the tainted source to the sink (or to the point where the "
        "chain breaks, if rejected), each citing real file/line you read.",
    )
    evidence: str = Field(description="Prose summary of the code excerpts supporting the verdict")
    exploit_scenario: Optional[str] = Field(
        default=None, description="Concrete steps an attacker would take, if confirmed"
    )
    remediation_guidance: Optional[str] = Field(
        default=None,
        description="If confirmed: the recommended fix approach (e.g. 'use parameterized queries via "
        "cursor.execute placeholders instead of the f-string'). This is guidance from validation, "
        "not proof a fix was applied — compare against Fix.remediation_notes for what (if anything) "
        "the remediation stage actually changed.",
    )
    rejection_reason: Optional[str] = Field(
        default=None,
        description="Why rejected: if reachable is False, why the input can't reach the sink; if "
        "reachable but not exploitable, the specific control (parameterization, escaping, "
        "allow-list, auth check, ...) that neutralizes it.",
    )


class Fix(BaseModel):
    hypothesis_id: str
    summary: str
    files_changed: list[str]
    remediation_notes: str = Field(description="What was changed and why it closes the hole")
    risk_of_regression: str = ""
    security_self_review: str = Field(
        default="",
        description="Explicit check that this fix doesn't trade the original vulnerability for a new "
        "one (e.g. a new injection sink, a disabled/weakened check, a hardcoded secret, an overly broad "
        "exception handler swallowing a security-relevant error). Empty/vague means the check wasn't "
        "actually done.",
    )


class HypothesesResult(BaseModel):
    hypotheses: list[Hypothesis]


class PRDraft(BaseModel):
    title: str
    body: str = Field(description="Markdown PR description: what/why, the vuln, the fix, how it was validated")


class PRResult(BaseModel):
    hypothesis_id: str
    branch_name: str
    commit_sha: Optional[str] = None
    pr_url: Optional[str] = None
    pr_number: Optional[int] = None
    skipped_reason: Optional[str] = None
