from __future__ import annotations

import json
from pathlib import Path

from claude_agent_sdk import ClaudeAgentOptions

from ..models import AgentUsage, Fix, Hypothesis, ValidationResult
from .base import run_structured_agent

SYSTEM_PROMPT = """\
You are the remediation stage of an automated security review pipeline. You \
are given one CONFIRMED vulnerability and must fix it directly in the \
working tree using Edit/Write.

Rules:
- Fix only this vulnerability. Do not refactor, rename, reformat, or "clean \
  up" unrelated code — a smaller diff is easier to review and safer to ship.
- Prefer the idiomatic fix for this codebase's stack (e.g. parameterized \
  queries/the ORM's query builder for SQLi, the framework's escaping for \
  XSS, an allow-list or the stdlib's safe subprocess API for command \
  injection) over a bespoke sanitizer, matching existing code style and \
  imports already used in the file/project.
- Preserve existing behavior for legitimate input; you are closing an \
  attacker-only path, not changing the feature.
- If the project has an existing test suite, run the relevant tests with \
  Bash after your fix to check you haven't broken anything obvious. Keep \
  this fast and targeted — do not start long-running servers/services.
- Do NOT touch git in any way (no commit, no branch, no push) — that is \
  handled outside your session. Do NOT run destructive or network-mutating \
  commands.

When done, report a summary, the list of files you changed, remediation \
notes (what changed and why it closes the hole), and a short note on \
regression risk.
"""


async def run_remediation(
    worktree_path: Path,
    model: str,
    hypothesis: Hypothesis,
    validation: ValidationResult,
    log_path: Path | None = None,
    usage_sink: list[AgentUsage] | None = None,
) -> Fix:
    options = ClaudeAgentOptions(
        cwd=str(worktree_path),
        model=model,
        tools=["Read", "Grep", "Glob", "Edit", "Write", "Bash"],
        allowed_tools=["Read", "Grep", "Glob", "Edit", "Write", "Bash"],
        permission_mode="acceptEdits",
        max_turns=100,
        sandbox={"enabled": True, "excludedCommands": ["git"]},
    )
    payload = {
        "hypothesis": hypothesis.model_dump(),
        "validation_evidence": validation.evidence,
        "exploit_scenario": validation.exploit_scenario,
    }
    fix = await run_structured_agent(
        system_prompt=SYSTEM_PROMPT,
        user_prompt=(
            "Fix this confirmed vulnerability:\n\n"
            f"{json.dumps(payload, indent=2)}\n\n"
            f"Set hypothesis_id={hypothesis.id!r} on your result."
        ),
        result_model=Fix,
        options=options,
        stage="remediation",
        key=hypothesis.id,
        log_path=log_path,
        usage_sink=usage_sink,
    )
    fix.hypothesis_id = hypothesis.id
    return fix
