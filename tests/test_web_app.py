"""End-to-end test of the FastAPI web app: starts a real HTTP server
in-process (FastAPI TestClient), drives the full auth -> project -> scan ->
SSE flow with the orchestrator's agent calls mocked out, and reads the
actual SSE stream to verify the browser-facing contract -- this is what
index.html's EventSource is built on."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vuln_harness import orchestrator
from vuln_harness.models import EntryPoint, Hypothesis, ReconResult, Severity, TechStack, ValidationResult, Verdict
from vuln_harness.web import db
from vuln_harness.web.app import RUNS, create_app


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("VULN_HARNESS_HOME", str(tmp_path / "vh-home"))
    RUNS.clear()
    yield
    RUNS.clear()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    repo_path = tmp_path / "repo"
    (repo_path / ".git").mkdir(parents=True)
    return repo_path


def _parse_sse(raw_text: str) -> list[dict]:
    events = []
    for chunk in raw_text.split("\n\n"):
        chunk = chunk.strip()
        if chunk.startswith("data:"):
            events.append(json.loads(chunk[len("data:"):].strip()))
    return events


def _client():
    from fastapi.testclient import TestClient
    return TestClient(create_app())


def _signed_up_client():
    client = _client()
    resp = client.post("/api/auth/setup", json={"username": "admin", "password": "hunter2hunter"})
    assert resp.status_code == 200, resp.text
    return client


def test_auth_status_reports_setup_required_until_first_account():
    client = _client()
    assert client.get("/api/auth/status").json() == {"setup_required": True}

    client.post("/api/auth/setup", json={"username": "admin", "password": "hunter2hunter"})
    assert client.get("/api/auth/status").json() == {"setup_required": False}


def test_setup_can_only_create_one_account():
    client = _client()
    client.post("/api/auth/setup", json={"username": "admin", "password": "hunter2hunter"})
    resp = client.post("/api/auth/setup", json={"username": "someone-else", "password": "x"})
    assert resp.status_code == 409


def test_login_requires_correct_password():
    client = _client()
    client.post("/api/auth/setup", json={"username": "admin", "password": "hunter2hunter"})
    client.cookies.clear()

    assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "hunter2hunter"})
    assert resp.status_code == 200
    assert client.get("/api/auth/me").json() == {"username": "admin"}


def test_api_routes_require_a_session(repo):
    client = _client()  # never logged in
    assert client.get("/api/projects").status_code == 401
    assert client.post("/api/projects", json={"name": "x", "repo_path": str(repo)}).status_code == 401


def test_create_project_rejects_non_git_repo(tmp_path):
    client = _signed_up_client()
    resp = client.post("/api/projects", json={"name": "x", "repo_path": str(tmp_path / "not-a-repo")})
    assert resp.status_code == 400


def test_create_project_rejects_neither_or_both_source_kinds(repo):
    client = _signed_up_client()
    assert client.post("/api/projects", json={"name": "x"}).status_code == 422
    assert client.post("/api/projects", json={"name": "x", "repo_path": str(repo), "git_url": str(repo)}).status_code == 422


def _make_real_git_repo(path: Path) -> Path:
    import subprocess
    path.mkdir(parents=True)
    (path / "app.py").write_text("print('hi')\n")
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=path, check=True)
    return path


def test_create_project_clones_a_git_url(tmp_path):
    source = _make_real_git_repo(tmp_path / "upstream")
    client = _signed_up_client()

    resp = client.post("/api/projects", json={"name": "cloned-service", "git_url": str(source)})
    assert resp.status_code == 200, resp.text
    project = resp.json()

    assert project["git_url"] == str(source)
    cloned_path = Path(project["repo_path"])
    assert cloned_path != source
    assert (cloned_path / ".git").exists()
    assert (cloned_path / "app.py").read_text() == "print('hi')\n"
    # The clone lives under the app's own home, not next to the source.
    assert str(cloned_path).startswith(str(db.app_home()))


def test_create_project_surfaces_a_clean_error_for_a_bad_git_url(tmp_path):
    client = _signed_up_client()
    resp = client.post("/api/projects", json={"name": "x", "git_url": str(tmp_path / "does-not-exist")})
    assert resp.status_code == 400


def test_create_project_rejects_duplicate_repo_path(repo):
    client = _signed_up_client()
    first = client.post("/api/projects", json={"name": "svc", "repo_path": str(repo)})
    assert first.status_code == 200
    dup = client.post("/api/projects", json={"name": "svc-again", "repo_path": str(repo)})
    assert dup.status_code == 409


def test_scan_flow_streams_events_and_lists_across_projects(monkeypatch, repo):
    async def fake_recon(*a, **kw):
        return ReconResult(
            tech_stack=TechStack(languages=["Python"]),
            entry_points=[EntryPoint(id="ep-1", kind="http_route", file="app.py", description="d")],
        )

    async def fake_hypothesis(*a, **kw):
        return [Hypothesis(id="h-1", entry_point_id="ep-1", vuln_class="CWE-89", title="SQLi",
                            file="app.py", severity=Severity.high, reasoning="r")]

    async def fake_validator(*a, **kw):
        return ValidationResult(hypothesis_id="h-1", verdict=Verdict.rejected, reachable=False,
                                 exploitable=False, severity=Severity.low, evidence="e", rejection_reason="not reachable")

    monkeypatch.setattr(orchestrator, "run_recon", fake_recon)
    monkeypatch.setattr(orchestrator, "run_hypothesis", fake_hypothesis)
    monkeypatch.setattr(orchestrator, "run_validator", fake_validator)

    from fastapi.testclient import TestClient
    with TestClient(create_app()) as client:
        client.post("/api/auth/setup", json={"username": "admin", "password": "hunter2hunter"})

        project = client.post("/api/projects", json={"name": "checkout", "repo_path": str(repo), "profile": "economy"}).json()

        resp = client.post(f"/api/projects/{project['id']}/scan", json={})
        assert resp.status_code == 200, resp.text
        scan_id = resp.json()["scan_id"]

        with client.stream("GET", f"/api/scans/{scan_id}/events") as stream:
            raw = "".join(stream.iter_text())
        events = _parse_sse(raw)
        types = [e["type"] for e in events]
        assert types[0] == "run_started"
        assert types[-1] == "run_finished"

        # Global scans list (the "all scans in all projects" page) sees it.
        all_scans = client.get("/api/scans").json()
        assert len(all_scans) == 1
        assert all_scans[0]["id"] == scan_id
        assert all_scans[0]["project_name"] == "checkout"
        assert all_scans[0]["status"] == "finished"
        assert all_scans[0]["summary"]["findings"] == 1

        # Project detail page sees the same scan scoped to just this project.
        detail = client.get(f"/api/projects/{project['id']}").json()
        assert [s["id"] for s in detail["scans"]] == [scan_id]

        snapshot = client.get(f"/api/scans/{scan_id}").json()
        assert snapshot["events"][-1]["type"] == "run_finished"


def test_scan_requires_a_known_project(repo):
    client = _signed_up_client()
    resp = client.post("/api/projects/999/scan", json={})
    assert resp.status_code == 404


def test_triage_endpoint_rejects_missing_report(repo):
    client = _signed_up_client()
    project = client.post("/api/projects", json={"name": "svc", "repo_path": str(repo)}).json()
    resp = client.post(f"/api/projects/{project['id']}/triage", json={"report_path": str(repo / "missing.sarif")})
    assert resp.status_code == 400


def test_unknown_scan_id_returns_404():
    client = _signed_up_client()
    assert client.get("/api/scans/does-not-exist").status_code == 404
    assert client.get("/api/scans/does-not-exist/events").status_code == 404


def test_index_page_is_served_without_auth():
    client = _client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert "vuln-harness" in resp.text


def test_reconstructs_finished_scan_after_server_restart(monkeypatch, repo):
    """A scan the server has no in-memory record of (simulating a restart)
    must still be viewable, by reading the same JSON files the CLI writes."""
    async def fake_recon(*a, **kw):
        return ReconResult(tech_stack=TechStack(languages=["Python"]), entry_points=[])

    monkeypatch.setattr(orchestrator, "run_recon", fake_recon)

    from fastapi.testclient import TestClient
    with TestClient(create_app()) as client:
        client.post("/api/auth/setup", json={"username": "admin", "password": "hunter2hunter"})
        project = client.post("/api/projects", json={"name": "svc", "repo_path": str(repo)}).json()
        scan_id = client.post(f"/api/projects/{project['id']}/scan", json={}).json()["scan_id"]

        with client.stream("GET", f"/api/scans/{scan_id}/events") as stream:
            "".join(stream.iter_text())  # drain to completion

        # Simulate a server restart: the in-memory registry is gone, but the
        # DB row and the on-disk JSON survive.
        RUNS.clear()

        resp = client.get(f"/api/scans/{scan_id}")
        assert resp.status_code == 200
        assert resp.json()["events"][-1]["type"] == "run_finished"

        with client.stream("GET", f"/api/scans/{scan_id}/events") as stream:
            raw = "".join(stream.iter_text())
        events = _parse_sse(raw)
        assert events[-1]["type"] == "run_finished"


def test_cancel_scan_stops_a_running_scan(monkeypatch, repo):
    import asyncio
    import time as time_mod

    stall = asyncio.Event()

    async def fake_recon(*a, **kw):
        await stall.wait()  # never set -- only cancellation ends this
        raise AssertionError("recon should have been cancelled before returning")

    monkeypatch.setattr(orchestrator, "run_recon", fake_recon)

    from fastapi.testclient import TestClient
    with TestClient(create_app()) as client:
        client.post("/api/auth/setup", json={"username": "admin", "password": "hunter2hunter"})
        project = client.post("/api/projects", json={"name": "svc", "repo_path": str(repo)}).json()
        scan_id = client.post(f"/api/projects/{project['id']}/scan", json={}).json()["scan_id"]

        for _ in range(50):
            if client.get(f"/api/scans/{scan_id}").json()["status"] == "running":
                break
            time_mod.sleep(0.02)

        assert client.post(f"/api/scans/{scan_id}/cancel").status_code == 200

        status = None
        for _ in range(100):
            status = client.get(f"/api/scans/{scan_id}").json()["status"]
            if status != "running":
                break
            time_mod.sleep(0.02)
        assert status == "cancelled"

        with client.stream("GET", f"/api/scans/{scan_id}/events") as stream:
            raw = "".join(stream.iter_text())
        assert _parse_sse(raw)[-1]["type"] == "run_cancelled"

        # Already terminal -- a second cancel is rejected, not silently accepted.
        assert client.post(f"/api/scans/{scan_id}/cancel").status_code == 409


def test_cancel_unknown_scan_returns_404(repo):
    client = _signed_up_client()
    assert client.post("/api/scans/does-not-exist/cancel").status_code == 404
