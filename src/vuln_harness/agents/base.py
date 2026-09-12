"""Thin wrapper around the Claude Agent SDK shared by every pipeline stage.

Each stage is a single one-shot `query()` call (the SDK's stateless mode —
no follow-ups needed, so no reason to pay for a stateful session) that is
free to use tools during its turns but must land on a final answer matching
a Pydantic schema. We rely on the SDK's native structured-output support
(`ClaudeAgentOptions.output_format` / `ResultMessage.structured_output`)
rather than a hand-rolled "submit_result" tool, since it's built for exactly
this.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TypeVar

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultMessage,
    TextBlock,
    ToolUseBlock,
    query,
)
from pydantic import BaseModel

from ..models import AgentUsage

ResultT = TypeVar("ResultT", bound=BaseModel)


class AgentError(RuntimeError):
    """A pipeline stage agent failed to produce a usable result."""


async def run_structured_agent(
    *,
    system_prompt: str,
    user_prompt: str,
    result_model: type[ResultT],
    options: ClaudeAgentOptions,
    stage: str,
    key: str,
    log_path: Path | None = None,
    touched_files: set[str] | None = None,
    usage_sink: list[AgentUsage] | None = None,
) -> ResultT:
    """Run one agent turn and return its final answer validated against `result_model`.

    If `touched_files` is given, every file the agent actually opened with the
    Read tool is added to it (resolved to an absolute path) — this is how
    scan coverage is computed later, without any extra agent calls.

    If `usage_sink` is given, the token/cost accounting the SDK reports for
    this call is appended to it, tagged with `stage`/`key` — this is how
    per-run cost metrics are computed, again without any extra agent calls.
    """
    options.system_prompt = system_prompt
    options.output_format = {
        "type": "json_schema",
        "schema": result_model.model_json_schema(),
    }

    transcript: list[str] = []
    structured: object | None = None
    error_text: str | None = None
    result_message: ResultMessage | None = None

    async for message in query(prompt=user_prompt, options=options):
        transcript.append(_render_for_log(message))
        if touched_files is not None:
            _record_touched_files(message, options.cwd, touched_files)
        if isinstance(message, ResultMessage):
            if message.is_error:
                error_text = message.result or f"agent run failed (subtype={message.subtype})"
            structured = message.structured_output
            result_message = message

    if log_path is not None:
        log_path.write_text("\n\n".join(transcript))

    if usage_sink is not None and result_message is not None:
        usage_sink.append(_usage_from_result(result_message, stage=stage, key=key, configured_model=options.model))

    if error_text is not None:
        raise AgentError(error_text)
    if structured is None:
        raise AgentError("agent completed without returning structured output")
    return result_model.model_validate(structured)


def _usage_from_result(result_message: ResultMessage, *, stage: str, key: str, configured_model: str | None) -> AgentUsage:
    model_usage = result_message.model_usage or {}
    return AgentUsage(
        stage=stage,
        key=key,
        configured_model=configured_model or "default",
        models_used=sorted(model_usage.keys()),
        input_tokens=sum(m.get("inputTokens", 0) for m in model_usage.values()),
        output_tokens=sum(m.get("outputTokens", 0) for m in model_usage.values()),
        cache_read_tokens=sum(m.get("cacheReadInputTokens", 0) for m in model_usage.values()),
        cache_creation_tokens=sum(m.get("cacheCreationInputTokens", 0) for m in model_usage.values()),
        cost_usd=result_message.total_cost_usd or 0.0,
        num_turns=result_message.num_turns,
    )


def _record_touched_files(message: object, cwd: str | None, touched_files: set[str]) -> None:
    if not isinstance(message, AssistantMessage):
        return
    for block in message.content:
        if not (isinstance(block, ToolUseBlock) and block.name == "Read"):
            continue
        file_path = block.input.get("file_path")
        if not isinstance(file_path, str) or not file_path:
            continue
        path = Path(file_path)
        if not path.is_absolute() and cwd:
            path = Path(cwd) / path
        touched_files.add(str(path.resolve()))


def _render_for_log(message: object) -> str:
    if isinstance(message, AssistantMessage):
        parts = []
        for block in message.content:
            if isinstance(block, TextBlock):
                parts.append(block.text)
            elif isinstance(block, ToolUseBlock):
                parts.append(f"[tool_use {block.name}] {json.dumps(block.input)[:500]}")
        return "assistant: " + "\n".join(parts)
    if isinstance(message, ResultMessage):
        return (
            f"result: subtype={message.subtype} is_error={message.is_error} "
            f"turns={message.num_turns} cost_usd={message.total_cost_usd}"
        )
    return f"{type(message).__name__}: {message!r}"[:2000]
