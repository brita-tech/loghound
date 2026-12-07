import os
from datetime import datetime, timedelta, timezone

import pytest

requires_db = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL not set")

# A fixed point far from the demo data so tests never collide with it.
T0 = datetime(2030, 1, 1, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def db():
    """A connection whose changes are ALWAYS rolled back after the test."""
    import psycopg
    from psycopg.rows import dict_row

    conn = psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row)
    try:
        yield conn
    finally:
        conn.rollback()
        conn.close()


@pytest.fixture
def load(db):
    """load(source_type, [lines]) -> ingest result, inside the test's transaction."""
    from app.ingest import ingest_lines

    def _load(source_type, lines):
        return ingest_lines(db, source_type=source_type, filename="test.log", lines=lines,
                            user_id=None, run_rules=False)
    return _load


def ssh(t: datetime, msg: str) -> str:
    return f"{t.isoformat()} test-host sshd[1]: {msg}"


def web(t: datetime, ip: str, path: str, status: int = 200, ua: str = "test") -> str:
    return f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {path} HTTP/1.1" {status} 10 "-" "{ua}"'


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


@pytest.fixture(scope="session")
def client():
    """One app instance for the whole test run. (The DB pool can't be reopened
    after the app shuts down, so every API test module shares this client.)"""
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as c:
        yield c


def login(client, role):
    client.cookies.clear()
    password = os.environ["ADMIN_PASSWORD" if role == "admin" else "ANALYST_PASSWORD"]
    r = client.post("/api/auth/login", json={"username": role, "password": password})
    assert r.status_code == 200, r.text
    return r
