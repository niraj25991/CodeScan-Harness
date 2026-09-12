"""Verifies run_structured_agent's parsing of the SDK's message stream,
against fakes shaped exactly like the real claude_agent_sdk message classes
(field names/types cross-checked against the installed SDK source)."""

from __future__ import annotations

from pathlib import Path

import pytest
from claude_agent_sdk import AssistantMessage, ClaudeAgentOptions, ResultMessage, TextBlock
from pydantic import BaseModel

from vuln_harness.agents import base


class Greeting(BaseModel):
    text: str


async def _fake_query_success(*, prompt, options=None, transport=None):
    yield AssistantMessage(content=[TextBlock(text="thinking...")], model="fake-model")
    yield ResultMessage(
        subtype="success",
        duration_ms=1,
        duration_api_ms=1,
        is_error=False,
        num_turns=1,
        session_id="s1",
        structured_output={"text": "hello"},
    )


async def _fake_query_error(*, prompt, options=None, transport=None):
    yield ResultMessage(
        subtype="error",
        duration_ms=1,
        duration_api_ms=1,
        is_error=True,
        num_turns=1,
        session_id="s1",
        result="boom",
    )


async def _fake_query_no_output(*, prompt, options=None, transport=None):
    yield ResultMessage(
        subtype="success",
        duration_ms=1,
        duration_api_ms=1,
        is_error=False,
        num_turns=1,
        session_id="s1",
    )


async def test_run_structured_agent_returns_validated_model(monkeypatch, tmp_path):
    monkeypatch.setattr(base, "query", _fake_query_success)
    log_path = tmp_path / "log.txt"

    result = await base.run_structured_agent(
        system_prompt="sys",
        user_prompt="user",
        result_model=Greeting,
        options=ClaudeAgentOptions(),
        log_path=log_path,
    )

    assert isinstance(result, Greeting)
    assert result.text == "hello"
    assert log_path.exists() and "thinking" in log_path.read_text()


async def test_run_structured_agent_raises_on_error(monkeypatch):
    monkeypatch.setattr(base, "query", _fake_query_error)
    with pytest.raises(base.AgentError, match="boom"):
        await base.run_structured_agent(
            system_prompt="sys", user_prompt="user", result_model=Greeting, options=ClaudeAgentOptions()
        )


async def test_run_structured_agent_raises_when_no_structured_output(monkeypatch):
    monkeypatch.setattr(base, "query", _fake_query_no_output)
    with pytest.raises(base.AgentError, match="structured output"):
        await base.run_structured_agent(
            system_prompt="sys", user_prompt="user", result_model=Greeting, options=ClaudeAgentOptions()
        )
