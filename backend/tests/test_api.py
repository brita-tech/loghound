"""API tests: authentication, authorization, and input validation.

These run against the real database (seeded admin/analyst users).
"""

import pytest

from .conftest import login, requires_db

pytestmark = requires_db




def test_protected_routes_require_login(client):
    client.cookies.clear()
    for path in ("/api/stats/overview", "/api/alerts", "/api/events", "/api/rules", "/api/ips"):
        assert client.get(path).status_code == 401, path


def test_login_sets_httponly_cookie(client):
    r = login(client, "analyst")
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert "password_hash" not in r.text
    assert client.get("/api/auth/me").json()["role"] == "analyst"


def test_wrong_password_gives_generic_error(client):
    client.cookies.clear()
    r1 = client.post("/api/auth/login", json={"username": "analyst", "password": "nope"})
    r2 = client.post("/api/auth/login", json={"username": "no_such_user", "password": "nope"})
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json()       # no username enumeration


def test_tampered_token_rejected(client):
    login(client, "analyst")
    token = client.cookies.get("loghound_session")
    client.cookies.set("loghound_session", token[:-4] + "AAAA")
    assert client.get("/api/auth/me").status_code == 401


def test_analyst_cannot_use_admin_endpoints(client):
    login(client, "analyst")
    assert client.patch("/api/rules/1", json={"enabled": False}).status_code == 403
    assert client.post("/api/rules/run").status_code == 403
    assert client.get("/api/audit").status_code == 403


@pytest.mark.parametrize("params", [
    {"ip": "1' OR '1'='1"},
    {"ip": "10.0.0.0/8; DROP TABLE events"},
    {"event_type": "auth_success' --"},
    {"limit": 100000},
])
def test_malicious_filters_are_rejected_not_executed(client, params):
    login(client, "analyst")
    assert client.get("/api/events", params=params).status_code == 422


def test_sql_metacharacters_in_text_filters_are_treated_literally(client):
    login(client, "analyst")
    r = client.get("/api/events", params={"username": "x' OR '1'='1", "path": "%' OR 1=1 --"})
    assert r.status_code == 200 and r.json()["items"] == []


def test_events_keyset_pagination(client):
    login(client, "analyst")
    page1 = client.get("/api/events", params={"limit": 5}).json()
    if not page1["next_cursor"]:
        pytest.skip("not enough events")
    page2 = client.get("/api/events", params={"limit": 5, **page1["next_cursor"]}).json()
    ids1 = {e["id"] for e in page1["items"]}
    ids2 = {e["id"] for e in page2["items"]}
    assert ids1.isdisjoint(ids2)
    assert page1["items"][-1]["event_time"] >= page2["items"][0]["event_time"]


def test_bulk_update_validates_input(client):
    login(client, "analyst")
    assert client.patch("/api/alerts", json={"ids": [], "status": "resolved"}).status_code == 422
    assert client.patch("/api/alerts", json={"ids": list(range(201)), "status": "resolved"}).status_code == 422
    assert client.patch("/api/alerts", json={"ids": [1], "status": "deleted"}).status_code == 422
    # ids that don't exist: accepted, nothing updated
    r = client.patch("/api/alerts", json={"ids": [999_999_999], "status": "resolved"})
    assert r.status_code == 200 and r.json() == {"updated": []}


def test_csv_export_streams_header_and_rows(client):
    login(client, "analyst")
    r = client.get("/api/events/export.csv", params={"event_type": "auth_success"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    lines = r.text.splitlines()
    assert lines[0].startswith("id,event_time,event_type,src_ip")
    assert all(",auth_success," in line for line in lines[1:])


def test_csv_export_requires_login(client):
    client.cookies.clear()
    assert client.get("/api/events/export.csv").status_code == 401


def test_csv_formula_injection_is_neutralized():
    from app.routers.events import csv_safe
    assert csv_safe('=HYPERLINK("http://evil","x")').startswith("'=")
    assert csv_safe("+cmd|' /C calc'!A0").startswith("'+")
    assert csv_safe("@SUM(1)").startswith("'@")
    assert csv_safe("Mozilla/5.0") == "Mozilla/5.0"
    assert csv_safe(None) == ""


def test_upload_rejects_binary(client):
    login(client, "analyst")
    r = client.post("/api/ingest", data={"source_type": "ssh"},
                    files={"file": ("evil.log", b"\x00\x01\x02binary", "application/octet-stream")})
    assert r.status_code == 415


def test_sessions_list_and_validation(client):
    login(client, "analyst")
    r = client.get("/api/sessions", params={"activity": "commands", "limit": 3})
    assert r.status_code == 200 and len(r.json()["items"]) <= 3
    assert client.get("/api/sessions", params={"activity": "everything"}).status_code == 422
    assert client.get("/api/sessions", params={"ip": "1.2.3.4' OR 1=1"}).status_code == 422
    assert client.get("/api/sessions/not-a-session;drop").status_code == 422
    assert client.get("/api/sessions/" + "0" * 12).status_code == 404


def test_session_timeline(client):
    login(client, "analyst")
    items = client.get("/api/sessions", params={"activity": "commands", "limit": 1}).json()["items"]
    if not items:
        pytest.skip("no honeypot sessions loaded")
    body = client.get(f"/api/sessions/{items[0]['session_id']}").json()
    assert body["session"]["session_id"] == items[0]["session_id"]
    times = [e["event_time"] for e in body["events"]]
    assert times == sorted(times) and body["events"][0]["offset_s"] == 0
