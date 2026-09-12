"""End-to-end test of the FastAPI web app: starts a real HTTP server in-process
(FastAPI TestClient), POSTs a scan run with the orchestrator's agent calls
mocked out, and reads the actual SSE stream to verify the browser-facing
contract -- this is what index.html's EventSource is built on."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vuln_harness import orchestrator
from vuln_harness.models import EntryPoint, Hypothesis, ReconResult, Severity, TechStack, ValidationResult, Verdict
from vuln_harness.web.app import RUNS, create_app


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    repo_path = tmp_path / "repo"
    (repo_path / ".git").mkdir(parents=True)
    return repo_path


@pytest.fixture(autouse=True)
def clear_runs():
    RUNS.clear()
    yield
    RUNS.clear()


def _parse_sse(raw_text: str) -> list[dict]:
    events = []
    for chunk in raw_text.split("\n\n"):
        chunk = chunk.strip()
        if chunk.startswith("data:"):
            events.append(json.loads(chunk[len("data:"):].strip()))
    return events


def test_scan_endpoint_streams_events_to_completion(monkeypatch, repo):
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
    # Context-manager form matters here: it's what keeps a single event loop
    # alive across requests, so the background run task (started in the POST)
    # actually gets to progress while the streaming GET awaits its events.
    with TestClient(create_app()) as client:
        resp = client.post("/api/scan", json={"repo": str(repo), "profile": "economy"})
        assert resp.status_code == 200, resp.text
        run_id = resp.json()["run_id"]

        with client.stream("GET", f"/api/runs/{run_id}/events") as stream:
            raw = "".join(stream.iter_text())
        events = _parse_sse(raw)

        types = [e["type"] for e in events]
        assert types[0] == "run_started"
        assert types[-1] == "run_finished"
        assert any(e["type"] == "finding" and e["hypothesis"]["id"] == "h-1" for e in events)

        listing = client.get("/api/runs").json()
        assert listing[0]["run_id"] == run_id
        assert listing[0]["status"] == "finished"

        snapshot = client.get(f"/api/runs/{run_id}").json()
        assert snapshot["status"] == "finished"
        assert snapshot["events"][-1]["type"] == "run_finished"


def test_scan_endpoint_rejects_non_git_repo(tmp_path):
    from fastapi.testclient import TestClient
    client = TestClient(create_app())

    resp = client.post("/api/scan", json={"repo": str(tmp_path / "not-a-repo")})
    assert resp.status_code == 400


def test_unknown_run_id_returns_404(repo):
    from fastapi.testclient import TestClient
    client = TestClient(create_app())

    assert client.get("/api/runs/does-not-exist").status_code == 404
    assert client.get("/api/runs/does-not-exist/events").status_code == 404


def test_triage_endpoint_rejects_missing_report(repo):
    from fastapi.testclient import TestClient
    client = TestClient(create_app())

    resp = client.post("/api/triage", json={"repo": str(repo), "report_path": str(repo / "missing.sarif")})
    assert resp.status_code == 400


def test_index_page_is_served(repo):
    from fastapi.testclient import TestClient
    client = TestClient(create_app())

    resp = client.get("/")
    assert resp.status_code == 200
    assert "vuln-harness" in resp.text
