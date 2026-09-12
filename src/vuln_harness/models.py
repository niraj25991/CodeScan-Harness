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


class Hypothesis(BaseModel):
    id: str = Field(description="Short stable id, e.g. 'h-1'")
    entry_point_id: str
    vuln_class: str = Field(description="e.g. CWE-89 SQL Injection, CWE-79 XSS, CWE-78 Command Injection")
    title: str
    file: str
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    severity: Severity
    reasoning: str = Field(description="Why this looks exploitable: tainted source -> sink path")


class Verdict(str, Enum):
    confirmed = "confirmed"
    rejected = "rejected"
    needs_more_info = "needs_more_info"


class PathStep(BaseModel):
    file: str
    line: Optional[int] = None
    function: Optional[str] = None
    note: str = Field(
        description="What happens at this hop, e.g. 'user input read from query param `username`', "
        "'passed unsanitized into f-string', 'string passed to os.popen'"
    )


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
    rejection_reason: Optional[str] = Field(default=None, description="Why rejected, if rejected")


class Fix(BaseModel):
    hypothesis_id: str
    summary: str
    files_changed: list[str]
    remediation_notes: str = Field(description="What was changed and why it closes the hole")
    risk_of_regression: str = ""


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
