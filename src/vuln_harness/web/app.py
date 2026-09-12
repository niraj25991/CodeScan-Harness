"""Local web UI: a FastAPI app that starts real scan/triage runs (scoped to a
persisted Project) and streams their progress to the browser over SSE.

Single admin user, session-cookie auth (see auth.py). Localhost-only for
now. Runs entirely in-process: the orchestrator's existing on_event hook is
the only thing the live view adds — nothing about the pipeline changes.

Persistence is split deliberately: SQLite (db.py) is only a catalog of
projects and a scan index (status, timestamps, a cached summary for fast
listing). A scan's full detail — recon/hypotheses/validations/report.md/
logs — stays exactly where it always has, on disk under
`<project_repo>/.vuln-harness/runs/<scan_id>/`, written by the same
RunState/report.py code the CLI uses. A scan still in memory (this server
hasn't restarted since it ran) is served live from there; once the server
restarts, the same data is reconstructed by reading those JSON files back.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from .. import git_utils
from ..config import MODEL_PROFILES, RunConfig
from ..models import Severity
from ..orchestrator import run_pipeline, run_triage
from . import auth, db

STATIC_DIR = Path(__file__).parent / "static"


@dataclass
class ScanRecord:
    scan_id: str
    mode: Literal["scan", "triage"]
    repo: str
    project_id: int
    status: Literal["running", "finished", "failed", "cancelled"] = "running"
    events: list[dict[str, Any]] = field(default_factory=list)
    subscribers: list[asyncio.Queue] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)
    task: asyncio.Task | None = None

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


RUNS: dict[str, ScanRecord] = {}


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
    base_branch: str | None = None
    severity_threshold: str = "medium"
    max_hypotheses_per_entry_point: int = 3
    concurrency: int = 4
    auto_pr: bool = False
    pr_remote: str = "origin"


class TriageRequest(ModelOverrides):
    report_path: str
    tool: str | None = None
    severity_threshold: str = "low"
    concurrency: int = 4
    severity_filter: list[str] | None = Field(default=None, description="e.g. ['critical', 'high']; omit for all")


class SetupRequest(BaseModel):
    username: str
    password: str


class LoginRequest(BaseModel):
    username: str
    password: str


class CreateProjectRequest(BaseModel):
    name: str = ""
    repo_path: str | None = Field(default=None, description="An existing local git repo")
    git_url: str | None = Field(default=None, description="A remote to clone instead of using a local path")
    profile: str = "balanced"


def _resolve_repo(repo: str) -> Path:
    repo_path = Path(repo).expanduser().resolve()
    if not (repo_path / ".git").exists():
        raise HTTPException(400, f"{repo_path} is not a git repository root")
    return repo_path


def _require_project(conn: sqlite3.Connection, project_id: int) -> sqlite3.Row:
    project = db.get_project(conn, project_id)
    if project is None:
        raise HTTPException(404, "unknown project_id")
    return project


async def _drive(record: ScanRecord, coro) -> None:
    try:
        await coro
        record.status = "finished"
    except asyncio.CancelledError:
        record.status = "cancelled"
        await record.emit({"type": "run_cancelled", "message": "cancelled by user"})
    except Exception as exc:
        record.status = "failed"
        if not record.events or record.events[-1].get("type") != "run_failed":
            await record.emit({"type": "run_failed", "message": str(exc)})
    finally:
        with db.connect() as conn:
            summary = _summarize_final_event(record.events[-1]) if record.status == "finished" else None
            db.finish_scan(conn, record.scan_id, record.status, summary)


def _summarize_final_event(run_finished_event: dict[str, Any]) -> dict[str, Any]:
    validations = run_finished_event.get("validations", {})
    confirmed = sum(1 for v in validations.values() if v.get("verdict") == "confirmed")
    rejected = sum(1 for v in validations.values() if v.get("verdict") == "rejected")
    usage = run_finished_event.get("usage") or {}
    return {
        "findings": len(run_finished_event.get("hypotheses", [])),
        "confirmed": confirmed,
        "rejected": rejected,
        "cost_usd": usage.get("total_cost_usd"),
    }


def _reconstruct_run_finished(scan_row: dict[str, Any]) -> dict[str, Any]:
    """Rebuild a run_finished-shaped payload from disk for a scan the server
    has no in-memory record of (restarted since, or triggered before this
    server started) -- same JSON files RunState/report.py always write."""
    out = Path(scan_row["output_dir"])

    def _load(name: str, default: Any) -> Any:
        path = out / name
        if not path.exists():
            return default
        return json.loads(path.read_text())

    hypotheses = _load("hypotheses.json", [])
    validations = {v["hypothesis_id"]: v for v in _load("validations.json", [])}
    fixes = {f["hypothesis_id"]: f for f in _load("fixes.json", [])}
    prs = {p["hypothesis_id"]: p for p in _load("prs.json", [])}
    coverage = _load("coverage.json", {})
    usage = _load("usage.json", {})

    return {
        "type": "run_finished",
        "hypotheses": hypotheses,
        "validations": validations,
        "fixes": fixes,
        "prs": prs,
        "coverage": coverage,
        "usage": usage,
        "report_path": str(out / "report.md"),
    }


def create_app() -> FastAPI:
    db.init_db()
    app = FastAPI(title="vuln-harness")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    # ---------------- auth (no session required) ----------------
    auth_router = APIRouter(prefix="/api/auth", tags=["auth"])

    @auth_router.get("/status")
    def auth_status() -> dict[str, bool]:
        with db.connect() as conn:
            return {"setup_required": db.user_count(conn) == 0}

    @auth_router.post("/setup")
    def setup(req: SetupRequest) -> Response:
        if not req.username.strip() or not req.password:
            raise HTTPException(422, "username and password are required")
        with db.connect() as conn:
            if db.user_count(conn) > 0:
                raise HTTPException(409, "an admin account already exists")
            db.create_user(conn, req.username.strip(), auth.hash_password(req.password))
        return _login_response(req.username.strip())

    @auth_router.post("/login")
    def login(req: LoginRequest) -> Response:
        with db.connect() as conn:
            user = db.get_user_by_username(conn, req.username.strip())
        if user is None or not auth.verify_password(req.password, user["password_hash"]):
            raise HTTPException(401, "invalid username or password")
        return _login_response(user["username"])

    @auth_router.post("/logout")
    def logout() -> Response:
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(auth.SESSION_COOKIE)
        return resp

    @auth_router.get("/me")
    def me(username: str = Depends(auth.current_username)) -> dict[str, str]:
        return {"username": username}

    app.include_router(auth_router)

    # ---------------- everything else requires a session ----------------
    api = APIRouter(prefix="/api", dependencies=[Depends(auth.current_username)])

    @api.post("/projects")
    def create_project(req: CreateProjectRequest) -> dict[str, Any]:
        if req.profile not in MODEL_PROFILES:
            raise HTTPException(422, f"unknown profile {req.profile!r}")
        if bool(req.repo_path) == bool(req.git_url):
            raise HTTPException(422, "give exactly one of repo_path (existing local repo) or git_url (to clone)")

        if req.repo_path:
            repo_path = _resolve_repo(req.repo_path)
            git_url = None
        else:
            try:
                repo_path = git_utils.clone(req.git_url, db.app_home() / "repos", name_hint=req.name)
            except git_utils.GitError as exc:
                raise HTTPException(400, str(exc))
            git_url = req.git_url

        with db.connect() as conn:
            if db.get_project_by_repo_path(conn, str(repo_path)) is not None:
                raise HTTPException(409, f"a project already exists for {repo_path}")
            project_id = db.create_project(conn, req.name.strip() or repo_path.name, str(repo_path), req.profile, git_url)
            project = db.get_project(conn, project_id)
        return dict(project)

    @api.get("/projects")
    def list_projects() -> list[dict[str, Any]]:
        with db.connect() as conn:
            return db.list_projects(conn)

    @api.get("/projects/{project_id}")
    def get_project(project_id: int) -> dict[str, Any]:
        with db.connect() as conn:
            project = _require_project(conn, project_id)
            scans = db.list_scans(conn, project_id=project_id)
        return {**dict(project), "scans": scans}

    @api.post("/projects/{project_id}/scan")
    async def start_scan(project_id: int, req: ScanRequest) -> dict[str, str]:
        with db.connect() as conn:
            project = _require_project(conn, project_id)
        repo_path = Path(project["repo_path"])
        scan_id = uuid.uuid4().hex[:12]
        output_dir = repo_path / ".vuln-harness"
        with db.connect() as conn:
            db.create_scan(conn, project_id, "scan", str(output_dir / "runs" / scan_id), scan_id=scan_id)
        record = ScanRecord(scan_id=scan_id, mode="scan", repo=str(repo_path), project_id=project_id)
        RUNS[scan_id] = record
        config = RunConfig(
            repo_path=repo_path,
            base_branch=req.base_branch or "main",
            severity_threshold=Severity(req.severity_threshold),
            max_hypotheses_per_entry_point=req.max_hypotheses_per_entry_point,
            validator_concurrency=req.concurrency,
            auto_pr=req.auto_pr,
            pr_remote=req.pr_remote,
            output_dir=output_dir,
            run_id=scan_id,
            **req.to_config_kwargs(),
        )
        record.task = asyncio.create_task(_drive(record, run_pipeline(config, on_event=record.emit)))
        return {"scan_id": scan_id}

    @api.post("/projects/{project_id}/triage")
    async def start_triage(project_id: int, req: TriageRequest) -> dict[str, str]:
        with db.connect() as conn:
            project = _require_project(conn, project_id)
        repo_path = Path(project["repo_path"])
        report_path = Path(req.report_path).expanduser().resolve()
        if not report_path.exists():
            raise HTTPException(400, f"{report_path} does not exist")
        scan_id = uuid.uuid4().hex[:12]
        output_dir = repo_path / ".vuln-harness"
        with db.connect() as conn:
            db.create_scan(conn, project_id, "triage", str(output_dir / "runs" / scan_id), scan_id=scan_id)
        record = ScanRecord(scan_id=scan_id, mode="triage", repo=str(repo_path), project_id=project_id)
        RUNS[scan_id] = record
        severity_filter = frozenset(Severity(s.lower()) for s in req.severity_filter) if req.severity_filter else None
        config = RunConfig(
            repo_path=repo_path,
            severity_threshold=Severity(req.severity_threshold),
            validator_concurrency=req.concurrency,
            output_dir=output_dir,
            run_id=scan_id,
            **req.to_config_kwargs(),
        )
        record.task = asyncio.create_task(
            _drive(record, run_triage(config, report_path, tool_name=req.tool, severity_filter=severity_filter, on_event=record.emit))
        )
        return {"scan_id": scan_id}

    @api.get("/scans")
    def list_scans() -> list[dict[str, Any]]:
        with db.connect() as conn:
            return db.list_scans(conn)

    @api.post("/scans/{scan_id}/cancel")
    async def cancel_scan(scan_id: str) -> dict[str, Any]:
        record = RUNS.get(scan_id)
        if record is None:
            with db.connect() as conn:
                scan = db.get_scan(conn, scan_id)
            if scan is None:
                raise HTTPException(404, "unknown scan_id")
            raise HTTPException(409, "this scan isn't running in this server process (nothing to cancel)")
        if record.status != "running":
            raise HTTPException(409, f"scan is already {record.status}")
        if record.task is not None:
            record.task.cancel()
        return {"scan_id": scan_id, "status": "cancelling"}

    @api.get("/scans/{scan_id}")
    def get_scan(scan_id: str) -> dict[str, Any]:
        with db.connect() as conn:
            scan = db.get_scan(conn, scan_id)
        if scan is None:
            raise HTTPException(404, "unknown scan_id")
        record = RUNS.get(scan_id)
        if record is not None:
            return {**scan, "events": record.events}
        if scan["status"] == "finished":
            events = [_reconstruct_run_finished(scan)]
        elif scan["status"] == "cancelled":
            events = [{"type": "run_cancelled", "message": "cancelled by user"}]
        else:
            events = []
        return {**scan, "events": events}

    @api.get("/scans/{scan_id}/events")
    async def stream_events(scan_id: str) -> StreamingResponse:
        with db.connect() as conn:
            scan = db.get_scan(conn, scan_id)
        if scan is None:
            raise HTTPException(404, "unknown scan_id")

        record = RUNS.get(scan_id)

        async def generator():
            if record is None:
                # Not in memory (server restarted, or run predates this
                # process) -- fast-forward from disk instead of a live feed.
                if scan["status"] == "finished":
                    yield _sse(_reconstruct_run_finished(scan))
                elif scan["status"] == "failed":
                    yield _sse({"type": "run_failed", "message": "scan failed (details not available after restart)"})
                elif scan["status"] == "cancelled":
                    yield _sse({"type": "run_cancelled", "message": "cancelled by user"})
                return
            for event in list(record.events):
                yield _sse(event)
            if record.status != "running":
                return
            q = record.subscribe()
            try:
                while True:
                    event = await q.get()
                    yield _sse(event)
                    if event.get("type") in ("run_finished", "run_failed", "run_cancelled"):
                        return
            finally:
                record.unsubscribe(q)

        return StreamingResponse(generator(), media_type="text/event-stream")

    app.include_router(api)
    return app


def _login_response(username: str) -> Response:
    resp = JSONResponse({"username": username})
    resp.set_cookie(
        auth.SESSION_COOKIE, auth.make_session_token(username),
        httponly=True, samesite="lax", max_age=auth.SESSION_MAX_AGE_S,
    )
    return resp


def _sse(event: dict[str, Any]) -> str:
    return f"data: {json.dumps(event)}\n\n"
