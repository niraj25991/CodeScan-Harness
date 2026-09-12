from __future__ import annotations

import json
from pathlib import Path

from claude_agent_sdk import ClaudeAgentOptions

from ..models import Hypothesis, ValidationResult
from .base import run_structured_agent

SYSTEM_PROMPT = """\
You are the validation stage of an automated security review pipeline. You \
are handed one vulnerability hypothesis produced by an earlier, less \
careful stage and must independently confirm or reject it. Treat the \
hypothesis as an unverified claim, not a fact.

Use Read, Grep, and Glob to re-examine the cited file and its surrounding \
context yourself: confirm the tainted input genuinely reaches the cited \
sink, confirm there is no sanitization/parameterization/escaping/allow-list \
upstream that the earlier stage missed (check helper functions, \
decorators, middleware, ORM behavior — not just the one function), and \
confirm the sink is actually reachable by an external attacker rather than \
trusted/internal-only input.

Verdicts:
- "confirmed": you traced the exploit path yourself in real code and it \
  holds up. Include the concrete evidence (file:line + the relevant code) \
  and, if confirmed, a realistic exploit_scenario describing the attacker \
  steps and impact.
- "rejected": the path is broken (sanitized, unreachable by external input, \
  dead code, etc). Explain exactly why in rejection_reason.
- "needs_more_info": genuinely ambiguous after real investigation (e.g. \
  behavior depends on external configuration you cannot observe). Use this \
  sparingly — prefer a confident confirmed/rejected verdict.

Give your own severity assessment; it may differ from the hypothesis's.
"""


async def run_validator(
    repo_path: Path,
    model: str,
    hypothesis: Hypothesis,
    log_path: Path | None = None,
) -> ValidationResult:
    options = ClaudeAgentOptions(
        cwd=str(repo_path),
        model=model,
        tools=["Read", "Grep", "Glob"],
        allowed_tools=["Read", "Grep", "Glob"],
        permission_mode="default",
        max_turns=60,
    )
    result = await run_structured_agent(
        system_prompt=SYSTEM_PROMPT,
        user_prompt=(
            "Independently validate this hypothesis:\n\n"
            f"{json.dumps(hypothesis.model_dump(), indent=2)}\n\n"
            f"Set hypothesis_id={hypothesis.id!r} on your result."
        ),
        result_model=ValidationResult,
        options=options,
        log_path=log_path,
    )
    result.hypothesis_id = hypothesis.id
    return result
