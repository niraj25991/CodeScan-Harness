"""Local web UI: a FastAPI app that starts real scan/triage runs and streams
their progress to the browser over SSE. Localhost-only for now — no auth;
same trust model as a local dev server. Runs entirely in-process: the
orchestrator's existing on_event hook (see orchestrator.py) is the only
thing this adds, nothing about the pipeline itself changes."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..config import MODEL_PROFILES, RunConfig
from ..models import Severity
from ..orchestrator import run_pipeline, run_triage

STATIC_DIR = Path(__file__).parent / "static"


@dataclass
class RunRecord:
    run_id: str
    mode: Literal["scan", "triage"]
    repo: str
    status: Literal["running", "finished", "failed"] = "running"
    events: list[dict[str, Any]] = field(default_factory=list)
    subscribers: list[asyncio.Queue] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)

    async def emit(self, event: dict[str, Any]) -> None:
        self.events.append(event)
        for q in list(self.subscribers):
            q.put_nowait(event)

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        self.subscribers.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        if q in self.subscribers:
            self.subscribers.remove(q)


RUNS: dict[str, RunRecord] = {}


class ModelOverrides(BaseModel):
    profile: str = "balanced"
    model: str | None = None
    recon_model: str | None = None
    hypothesis_model: str | None = None
    validator_model: str | None = None
    remediation_model: str | None = None
    pr_draft_model: str | None = None

    def to_config_kwargs(self) -> dict[str, str]:
        if self.profile not in MODEL_PROFILES:
            raise HTTPException(422, f"unknown profile {self.profile!r}; choose from {sorted(MODEL_PROFILES)}")
        return {
            "profile": self.profile,
            "recon_model": self.recon_model or self.model or "",
            "hypothesis_model": self.hypothesis_model or self.model or "",
            "validator_model": self.validator_model or self.model or "",
            "remediation_model": self.remediation_model or self.model or "",
            "pr_draft_model": self.pr_draft_model or self.model or "",
        }


class ScanRequest(ModelOverrides):
    repo: str
    base_branch: str | None = None
    severity_threshold: str = "medium"
    max_hypotheses_per_entry_point: int = 3
    concurrency: int = 4
    auto_pr: bool = False
    pr_remote: str = "origin"


class TriageRequest(ModelOverrides):
    repo: str
    report_path: str
    tool: str | None = None
    severity_threshold: str = "low"
    concurrency: int = 4
    severity_filter: list[str] | None = Field(default=None, description="e.g. ['critical', 'high']; omit for all")


def _resolve_repo(repo: str) -> Path:
    repo_path = Path(repo).expanduser().resolve()
    if not (repo_path / ".git").exists():
        raise HTTPException(400, f"{repo_path} is not a git repository root")
    return repo_path


def _new_run(mode: Literal["scan", "triage"], repo_path: Path) -> RunRecord:
    run_id = uuid.uuid4().hex[:12]
    record = RunRecord(run_id=run_id, mode=mode, repo=str(repo_path))
    RUNS[run_id] = record
    return record


async def _drive(record: RunRecord, coro) -> None:
    try:
        await coro
        record.status = "finished"
    except Exception as exc:
        record.status = "failed"
        # orchestrator emits its own run_failed event where it can identify the
        # cause; this is the catch-all so the SSE stream always terminates
        # even on a bug or failure point the orchestrator didn't anticipate.
        if not record.events or record.events[-1].get("type") != "run_failed":
            await record.emit({"type": "run_failed", "message": str(exc)})


def create_app() -> FastAPI:
    app = FastAPI(title="vuln-harness")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.post("/api/scan")
    async def start_scan(req: ScanRequest) -> dict[str, str]:
        repo_path = _resolve_repo(req.repo)
        record = _new_run("scan", repo_path)
        config = RunConfig(
            repo_path=repo_path,
            base_branch=req.base_branch or "main",
            severity_threshold=Severity(req.severity_threshold),
            max_hypotheses_per_entry_point=req.max_hypotheses_per_entry_point,
            validator_concurrency=req.concurrency,
            auto_pr=req.auto_pr,
            pr_remote=req.pr_remote,
            output_dir=repo_path / ".vuln-harness",
            run_id=record.run_id,
            **req.to_config_kwargs(),
        )
        asyncio.create_task(_drive(record, run_pipeline(config, on_event=record.emit)))
        return {"run_id": record.run_id}

    @app.post("/api/triage")
    async def start_triage(req: TriageRequest) -> dict[str, str]:
        repo_path = _resolve_repo(req.repo)
        report_path = Path(req.report_path).expanduser().resolve()
        if not report_path.exists():
            raise HTTPException(400, f"{report_path} does not exist")
        record = _new_run("triage", repo_path)
        severity_filter = frozenset(Severity(s.lower()) for s in req.severity_filter) if req.severity_filter else None
        config = RunConfig(
            repo_path=repo_path,
            severity_threshold=Severity(req.severity_threshold),
            validator_concurrency=req.concurrency,
            output_dir=repo_path / ".vuln-harness",
            run_id=record.run_id,
            **req.to_config_kwargs(),
        )
        asyncio.create_task(
            _drive(record, run_triage(config, report_path, tool_name=req.tool, severity_filter=severity_filter, on_event=record.emit))
        )
        return {"run_id": record.run_id}

    @app.get("/api/runs")
    def list_runs() -> list[dict[str, Any]]:
        return [
            {"run_id": r.run_id, "mode": r.mode, "repo": r.repo, "status": r.status, "started_at": r.started_at}
            for r in sorted(RUNS.values(), key=lambda r: -r.started_at)
        ]

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        record = RUNS.get(run_id)
        if record is None:
            raise HTTPException(404, "unknown run_id")
        return {"run_id": record.run_id, "mode": record.mode, "repo": record.repo, "status": record.status, "events": record.events}

    @app.get("/api/runs/{run_id}/events")
    async def stream_events(run_id: str) -> StreamingResponse:
        record = RUNS.get(run_id)
        if record is None:
            raise HTTPException(404, "unknown run_id")

        async def generator():
            for event in list(record.events):
                yield _sse(event)
            if record.status != "running":
                return
            q = record.subscribe()
            try:
                while True:
                    event = await q.get()
                    yield _sse(event)
                    if event.get("type") in ("run_finished", "run_failed"):
                        return
            finally:
                record.unsubscribe(q)

        return StreamingResponse(generator(), media_type="text/event-stream")

    return app


def _sse(event: dict[str, Any]) -> str:
    return f"data: {json.dumps(event)}\n\n"
