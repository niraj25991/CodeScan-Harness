from __future__ import annotations

import json
from pathlib import Path

from claude_agent_sdk import ClaudeAgentOptions

from ..models import AgentUsage, Fix, Hypothesis, PRDraft, ValidationResult
from .base import run_structured_agent

SYSTEM_PROMPT = """\
You draft the title and description for a pull request that fixes a \
security vulnerability an automated pipeline found, validated, and \
remediated. You are given the hypothesis, the validator's evidence, and the \
fix summary — write from that; you have no tools and cannot read the repo.

Title: concise, starts with "fix:" or "security:", names the vuln class.

Body (markdown): a "## Vulnerability" section describing the issue and its \
impact (from the validator's exploit_scenario), a "## Fix" section \
describing the change (from the fix summary/notes), and a short "## \
Validation" section noting this was found and confirmed by an automated \
security review pipeline and should still get human review before merge. \
Do not overstate certainty; this is a machine-generated PR.
"""


async def draft_pr(
    model: str,
    hypothesis: Hypothesis,
    validation: ValidationResult,
    fix: Fix,
    log_path: Path | None = None,
    usage_sink: list[AgentUsage] | None = None,
) -> PRDraft:
    options = ClaudeAgentOptions(
        model=model,
        tools=[],
        allowed_tools=[],
        max_turns=4,
    )
    payload = {
        "hypothesis": hypothesis.model_dump(),
        "validation": validation.model_dump(),
        "fix": fix.model_dump(),
    }
    return await run_structured_agent(
        system_prompt=SYSTEM_PROMPT,
        user_prompt=f"Draft the PR for:\n\n{json.dumps(payload, indent=2)}",
        result_model=PRDraft,
        options=options,
        stage="pr_draft",
        key=hypothesis.id,
        log_path=log_path,
        usage_sink=usage_sink,
    )
