from __future__ import annotations

import json
from pathlib import Path

from claude_agent_sdk import ClaudeAgentOptions

from ..models import AgentUsage, EntryPoint, HypothesesResult, Hypothesis, ReconResult
from .base import run_structured_agent

SYSTEM_PROMPT = """\
You are the hypothesis stage of an automated security review pipeline. You \
are given ONE entry point of a codebase (plus overall tech-stack context) \
and must find concrete, plausible vulnerabilities reachable from it.

Use Read, Grep, and Glob to trace how the attacker-controlled input named on \
the entry point flows from where it enters the code to where it is used \
(the "sink" — a DB query, a shell command, a file path, an HTML template, a \
deserializer, an auth check, etc). Only propose a hypothesis when you can \
point at a real sink in real code that looks unsafe for that input — do not \
hypothesize about code you have not actually read.

For each hypothesis give: the vulnerability class as a CWE id + short name \
(e.g. "CWE-89 SQL Injection"), the exact file and line range of the sink, a \
severity (low/medium/high/critical) reflecting real-world impact if \
exploitable, and reasoning that names the tainted source, the path it \
travels, and why the sink is unsafe.

Skip anything already properly sanitized/parameterized/escaped — the goal is \
signal, not volume. Propose at most {max_hypotheses} hypotheses for this \
entry point, ordered most-severe first. It is fine and expected to return \
zero hypotheses if you don't find anything credible.
"""


async def run_hypothesis(
    repo_path: Path,
    model: str,
    recon: ReconResult,
    entry_point: EntryPoint,
    max_hypotheses: int,
    log_path: Path | None = None,
    touched_files: set[str] | None = None,
    usage_sink: list[AgentUsage] | None = None,
) -> list[Hypothesis]:
    options = ClaudeAgentOptions(
        cwd=str(repo_path),
        model=model,
        tools=["Read", "Grep", "Glob"],
        allowed_tools=["Read", "Grep", "Glob"],
        permission_mode="default",
        max_turns=60,
    )
    context = {
        "tech_stack": recon.tech_stack.model_dump(),
        "sensitive_areas": recon.sensitive_areas,
        "entry_point": entry_point.model_dump(),
    }
    result = await run_structured_agent(
        system_prompt=SYSTEM_PROMPT.format(max_hypotheses=max_hypotheses),
        user_prompt=(
            "Find vulnerability hypotheses reachable from this entry point:\n\n"
            f"{json.dumps(context, indent=2)}\n\n"
            f"Use entry_point_id={entry_point.id!r} on every hypothesis you return, "
            "and give each hypothesis a unique id like 'h-<entry_point_id>-1'."
        ),
        result_model=HypothesesResult,
        options=options,
        stage="hypothesis",
        key=entry_point.id,
        log_path=log_path,
        touched_files=touched_files,
        usage_sink=usage_sink,
    )
    return result.hypotheses[:max_hypotheses]
