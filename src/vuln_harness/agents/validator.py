from __future__ import annotations

import json
from pathlib import Path

from claude_agent_sdk import ClaudeAgentOptions

from ..models import AgentUsage, Hypothesis, Verdict, ValidationResult
from .base import run_structured_agent

SYSTEM_PROMPT = """\
You are the validation stage of an automated security review pipeline. You \
are handed one vulnerability hypothesis produced by an earlier, less \
careful stage and must independently confirm or reject it. Treat the \
hypothesis as an unverified claim, not a fact.

Use Read, Grep, and Glob to re-examine the cited file and its surrounding \
context yourself, and assess two separate questions:

1. reachable — does attacker-controlled input from the entry point actually \
   reach the cited sink? Trace every hop yourself (helper functions, \
   decorators, middleware, ORM behavior) — false if the flow is broken, the \
   code is dead/unreachable, or the input is trusted/internal-only rather \
   than external.
2. exploitable — assuming it's reachable, is the sink actually unsafe there \
   (no effective sanitization/parameterization/escaping/allow-list/auth \
   check upstream that the earlier stage missed)? A reachable sink that is \
   properly neutralized before use is reachable but NOT exploitable.

Record the concrete hop-by-hop path from source to sink in `path` — every \
step must cite a real file/line you actually read via your tools, in order. \
If you reject, still populate `path` up to the point where the chain \
breaks (e.g. the exact line that sanitizes/parameterizes the input) so a \
human can see why.

Verdicts:
- "confirmed": reachable AND exploitable. Include exploit_scenario — \
  realistic attacker steps and impact — and remediation_guidance: the \
  specific fix approach you'd recommend (e.g. "use parameterized queries \
  via cursor.execute placeholders instead of the f-string"; "escape with \
  the framework's autoescaping instead of manual string concatenation"), \
  naming the idiomatic mechanism for this codebase's stack, not a generic \
  "sanitize input".
- "rejected": not reachable, or reachable but not exploitable. Explain \
  exactly why in rejection_reason — if reachable but not exploitable, name \
  the specific control that neutralizes it (parameterization, escaping, \
  allow-list, auth check, ...), not just "seems fine".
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
    touched_files: set[str] | None = None,
    usage_sink: list[AgentUsage] | None = None,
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
        stage="validator",
        key=hypothesis.id,
        log_path=log_path,
        touched_files=touched_files,
        usage_sink=usage_sink,
    )
    result.hypothesis_id = hypothesis.id
    # Don't trust the model to keep verdict consistent with reachable/exploitable
    # across a 5-field structured answer — derive it, except for the explicit
    # "genuinely ambiguous" escape hatch.
    if result.verdict != Verdict.needs_more_info:
        result.verdict = Verdict.confirmed if (result.reachable and result.exploitable) else Verdict.rejected
    return result
