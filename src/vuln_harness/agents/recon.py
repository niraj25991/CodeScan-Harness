from __future__ import annotations

from pathlib import Path

from claude_agent_sdk import ClaudeAgentOptions

from ..models import AgentUsage, ReconResult
from .base import run_structured_agent

SYSTEM_PROMPT = """\
You are the recon stage of an automated security review pipeline. Your only \
job is to map the attack surface of the repository at your current working \
directory — you are NOT hunting for specific bugs yet, that happens later.

Use Read, Grep, and Glob to:
1. Identify the tech stack: languages, frameworks, package managers, and the \
   dependency manifest files that name them (requirements.txt, package.json, \
   go.mod, pom.xml, Gemfile, etc).
2. Enumerate entry points where external/untrusted input reaches the \
   application: HTTP routes/controllers, CLI argument parsing, file \
   uploads, message queue consumers, deserialization of external data, \
   webhook handlers, GraphQL resolvers, etc. For each, note the file, the \
   handling function, and which inputs are attacker-controlled.
3. List sensitive areas worth extra scrutiny even if not entry points \
   themselves: auth/session code, crypto usage, raw SQL/ORM query \
   construction, template rendering, shell/subprocess invocation, \
   deserialization (pickle, yaml.load, XML parsers), file path handling.

Be concrete and cite real file paths and line numbers you actually observed \
via your tools — never guess at code you haven't read. Prefer breadth over \
exhaustive depth: a solid map of every entry point matters more than fully \
reading every file. When you've explored enough to answer confidently, stop \
and give your final structured answer.
"""


async def run_recon(
    repo_path: Path,
    model: str,
    log_path: Path | None = None,
    touched_files: set[str] | None = None,
    usage_sink: list[AgentUsage] | None = None,
) -> ReconResult:
    options = ClaudeAgentOptions(
        cwd=str(repo_path),
        model=model,
        tools=["Read", "Grep", "Glob"],
        allowed_tools=["Read", "Grep", "Glob"],
        permission_mode="default",
        max_turns=60,
    )
    return await run_structured_agent(
        system_prompt=SYSTEM_PROMPT,
        user_prompt=(
            "Recon this repository and report its tech stack, entry points, "
            "and sensitive areas."
        ),
        result_model=ReconResult,
        options=options,
        stage="recon",
        key="run",
        log_path=log_path,
        touched_files=touched_files,
        usage_sink=usage_sink,
    )
