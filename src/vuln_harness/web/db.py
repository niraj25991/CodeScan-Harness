"""SQLite catalog for the web app: users, projects, and a scan index.

Deliberately just an index. A scan's full detail (recon/hypotheses/
validations/report.md/logs) stays exactly where it always has — on disk
under `<project_repo>/.vuln-harness/runs/<scan_id>/`, written by the same
RunState/report.py code the CLI uses. This table only needs enough to list
things fast and to know where to go read the rest.

Lives outside any scanned repo (it spans many repos) at
`$VULN_HARNESS_HOME/app.db`, defaulting to `~/.vuln-harness/app.db`. Tests
override VULN_HARNESS_HOME so they never touch the real one.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    repo_path TEXT NOT NULL UNIQUE,
    profile TEXT NOT NULL DEFAULT 'balanced',
    git_url TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at REAL NOT NULL,
    finished_at REAL,
    output_dir TEXT NOT NULL,
    summary_json TEXT
);
"""


def app_home() -> Path:
    override = os.environ.get("VULN_HARNESS_HOME")
    home = Path(override) if override else Path.home() / ".vuln-harness"
    home.mkdir(parents=True, exist_ok=True)
    return home


def db_path() -> Path:
    return app_home() / "app.db"


def secret_key_path() -> Path:
    return app_home() / "secret_key"


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(db_path())
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        _migrate(conn)


def _migrate(conn: sqlite3.Connection) -> None:
    """Lightweight forward-only migration for columns added after a table
    already existed on disk -- CREATE TABLE IF NOT EXISTS is a no-op against
    an already-created (older-schema) database."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(projects)")}
    if "git_url" not in columns:
        conn.execute("ALTER TABLE projects ADD COLUMN git_url TEXT")


# ---------- users ----------

def user_count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def create_user(conn: sqlite3.Connection, username: str, password_hash: str) -> int:
    cur = conn.execute(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
        (username, password_hash, time.time()),
    )
    return cur.lastrowid


def get_user_by_username(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


# ---------- projects ----------

def create_project(
    conn: sqlite3.Connection, name: str, repo_path: str, profile: str = "balanced", git_url: str | None = None
) -> int:
    cur = conn.execute(
        "INSERT INTO projects (name, repo_path, profile, git_url, created_at) VALUES (?, ?, ?, ?, ?)",
        (name, repo_path, profile, git_url, time.time()),
    )
    return cur.lastrowid


def get_project(conn: sqlite3.Connection, project_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()


def get_project_by_repo_path(conn: sqlite3.Connection, repo_path: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM projects WHERE repo_path = ?", (repo_path,)).fetchone()


def list_projects(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT p.*,
               COUNT(s.id) AS scan_count,
               MAX(s.started_at) AS last_scan_at
        FROM projects p
        LEFT JOIN scans s ON s.project_id = p.id
        GROUP BY p.id
        ORDER BY p.created_at DESC
        """
    ).fetchall()
    return [dict(r) for r in rows]


# ---------- scans ----------

def create_scan(conn: sqlite3.Connection, project_id: int, mode: str, output_dir: str, scan_id: str | None = None) -> str:
    scan_id = scan_id or uuid.uuid4().hex[:12]
    conn.execute(
        "INSERT INTO scans (id, project_id, mode, status, started_at, output_dir) VALUES (?, ?, ?, 'running', ?, ?)",
        (scan_id, project_id, mode, time.time(), output_dir),
    )
    return scan_id


def finish_scan(conn: sqlite3.Connection, scan_id: str, status: str, summary: dict[str, Any] | None) -> None:
    conn.execute(
        "UPDATE scans SET status = ?, finished_at = ?, summary_json = ? WHERE id = ?",
        (status, time.time(), json.dumps(summary) if summary is not None else None, scan_id),
    )


def get_scan(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT s.*, p.name AS project_name, p.repo_path AS project_repo_path
        FROM scans s JOIN projects p ON p.id = s.project_id
        WHERE s.id = ?
        """,
        (scan_id,),
    ).fetchone()
    return _scan_row_to_dict(row) if row else None


def list_scans(conn: sqlite3.Connection, project_id: int | None = None) -> list[dict[str, Any]]:
    query = """
        SELECT s.*, p.name AS project_name, p.repo_path AS project_repo_path
        FROM scans s JOIN projects p ON p.id = s.project_id
    """
    params: tuple = ()
    if project_id is not None:
        query += " WHERE s.project_id = ?"
        params = (project_id,)
    query += " ORDER BY s.started_at DESC"
    rows = conn.execute(query, params).fetchall()
    return [_scan_row_to_dict(r) for r in rows]


def _scan_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    if d.get("summary_json"):
        d["summary"] = json.loads(d["summary_json"])
    else:
        d["summary"] = None
    del d["summary_json"]
    return d
