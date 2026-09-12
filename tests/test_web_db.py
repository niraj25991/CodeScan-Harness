from __future__ import annotations

from pathlib import Path

import pytest

from vuln_harness.web import db


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("VULN_HARNESS_HOME", str(tmp_path / "vh-home"))
    db.init_db()


def test_create_and_list_projects():
    with db.connect() as conn:
        db.create_project(conn, "checkout-service", "/repos/checkout", profile="economy")

    with db.connect() as conn:
        projects = db.list_projects(conn)

    assert len(projects) == 1
    assert projects[0]["name"] == "checkout-service"
    assert projects[0]["repo_path"] == "/repos/checkout"
    assert projects[0]["profile"] == "economy"
    assert projects[0]["scan_count"] == 0


def test_scans_are_indexed_and_listed_across_projects():
    with db.connect() as conn:
        p1 = db.create_project(conn, "svc-a", "/repos/a")
        p2 = db.create_project(conn, "svc-b", "/repos/b")
        s1 = db.create_scan(conn, p1, "scan", "/repos/a/.vuln-harness/runs/s1")
        s2 = db.create_scan(conn, p2, "triage", "/repos/b/.vuln-harness/runs/s2")

    with db.connect() as conn:
        all_scans = db.list_scans(conn)
    assert {s["id"] for s in all_scans} == {s1, s2}
    assert all(s["project_name"] in ("svc-a", "svc-b") for s in all_scans)

    with db.connect() as conn:
        a_only = db.list_scans(conn, project_id=p1)
    assert [s["id"] for s in a_only] == [s1]


def test_finish_scan_persists_summary():
    with db.connect() as conn:
        pid = db.create_project(conn, "svc", "/repos/svc")
        sid = db.create_scan(conn, pid, "scan", "/repos/svc/.vuln-harness/runs/x")
        db.finish_scan(conn, sid, "finished", {"confirmed": 2, "cost_usd": 0.35})

    with db.connect() as conn:
        scan = db.get_scan(conn, sid)
    assert scan["status"] == "finished"
    assert scan["finished_at"] is not None
    assert scan["summary"] == {"confirmed": 2, "cost_usd": 0.35}


def test_project_lookup_by_repo_path():
    with db.connect() as conn:
        pid = db.create_project(conn, "svc", "/repos/svc")

    with db.connect() as conn:
        found = db.get_project_by_repo_path(conn, "/repos/svc")
        missing = db.get_project_by_repo_path(conn, "/repos/does-not-exist")

    assert found["id"] == pid
    assert missing is None


def test_projects_isolated_per_vuln_harness_home(tmp_path, monkeypatch):
    # Sanity check that the fixture's isolation actually works: a distinct
    # VULN_HARNESS_HOME gets a distinct, empty database.
    monkeypatch.setenv("VULN_HARNESS_HOME", str(tmp_path / "another-home"))
    db.init_db()
    with db.connect() as conn:
        assert db.list_projects(conn) == []
