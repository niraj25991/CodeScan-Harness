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

ResultT = TypeVar("ResultT", bound=BaseModel)


class AgentError(RuntimeError):
    """A pipeline stage agent failed to produce a usable result."""


async def run_structured_agent(
    *,
    system_prompt: str,
    user_prompt: str,
    result_model: type[ResultT],
    options: ClaudeAgentOptions,
    log_path: Path | None = None,
) -> ResultT:
    """Run one agent turn and return its final answer validated against `result_model`."""
    options.system_prompt = system_prompt
    options.output_format = {
        "type": "json_schema",
        "schema": result_model.model_json_schema(),
    }

    transcript: list[str] = []
    structured: object | None = None
    error_text: str | None = None

    async for message in query(prompt=user_prompt, options=options):
        transcript.append(_render_for_log(message))
        if isinstance(message, ResultMessage):
            if message.is_error:
                error_text = message.result or f"agent run failed (subtype={message.subtype})"
            structured = message.structured_output

    if log_path is not None:
        log_path.write_text("\n\n".join(transcript))

    if error_text is not None:
        raise AgentError(error_text)
    if structured is None:
        raise AgentError("agent completed without returning structured output")
    return result_model.model_validate(structured)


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
