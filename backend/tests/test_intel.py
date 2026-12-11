"""Threat intel tests. AbuseIPDB is never called: _fetch_abuseipdb is replaced
with a fake that counts calls, so we can prove caching and the budget work."""
from dataclasses import replace

import pytest

from .conftest import login, requires_db

pytestmark = requires_db

FAKE_RESPONSE = {
    "ipAddress": "8.8.4.4", "abuseConfidenceScore": 100, "totalReports": 1234, "numDistinctUsers": 321,
    "countryCode": "CN", "isp": "Example Telecom", "domain": "example.cn", "usageType": "Data Center/Web Hosting",
    "isTor": False, "lastReportedAt": "2026-12-01T10:00:00+00:00",
}


@pytest.fixture
def intel(monkeypatch, db):
    """threat_intel with a fake key, room for 3 more lookups today, and a fake AbuseIPDB.

    The budget is relative to the real lookups already made today - an absolute
    budget broke these tests as soon as the real enrichment had run.
    """
    from app import threat_intel
    monkeypatch.setattr(threat_intel, "settings",
                        replace(threat_intel.settings, abuseipdb_api_key="test-secret-key",
                                intel_daily_budget=threat_intel.checks_today(db) + 3))
    calls = []

    def fake_fetch(ip):
        calls.append(ip)
        return {**FAKE_RESPONSE, "ipAddress": ip}

    monkeypatch.setattr(threat_intel, "_fetch_abuseipdb", fake_fetch)
    threat_intel.calls = calls
    return threat_intel


def test_lookup_stores_reputation(db, intel):
    rep = intel.lookup(db, "8.8.4.4")
    assert rep["abuse_confidence"] == 100 and rep["total_reports"] == 1234
    assert rep["country_code"] == "CN" and rep["usage_type"] == "Data Center/Web Hosting"


def test_second_lookup_uses_cache(db, intel):
    intel.lookup(db, "8.8.4.4")
    intel.lookup(db, "8.8.4.4")
    assert intel.calls == ["8.8.4.4"]          # one API call, not two


def test_stale_cache_is_refreshed(db, intel):
    intel.lookup(db, "8.8.4.4")
    db.execute("UPDATE ip_reputation SET checked_at = now() - interval '2 days' WHERE ip = '8.8.4.4'")
    intel.lookup(db, "8.8.4.4")
    assert len(intel.calls) == 2


def test_private_ips_are_never_sent(db, intel):
    for ip in ("10.0.0.20", "192.168.1.5", "127.0.0.1", "172.16.0.1"):
        assert intel.lookup(db, ip) is None
    assert intel.calls == []


def test_invalid_ip_is_rejected_before_any_request(db, intel):
    with pytest.raises(ValueError):
        intel.lookup(db, "evil.example.com/?x=")
    assert intel.calls == []


def test_daily_budget_is_enforced(db, intel, monkeypatch):
    # (the app's DB role can't DELETE from the cache - least privilege - so the
    # budget is set relative to however many checks already happened today)
    monkeypatch.setattr(intel, "settings",
                        replace(intel.settings, intel_daily_budget=intel.checks_today(db) + 3))
    for ip in ("8.8.4.4", "9.9.9.9", "1.0.0.1"):
        intel.lookup(db, ip)
    with pytest.raises(intel.IntelUnavailable, match="budget"):
        intel.lookup(db, "1.1.1.1")
    assert len(intel.calls) == 3


def test_lookups_off_without_a_key(db, intel, monkeypatch):
    monkeypatch.setattr(intel, "settings", replace(intel.settings, abuseipdb_api_key=None))
    with pytest.raises(intel.IntelUnavailable, match="ABUSEIPDB_API_KEY"):
        intel.lookup(db, "8.8.4.4")
    assert intel.calls == []


def test_geo_lookup_falls_back_to_intel_country(db, intel):
    assert db.execute("SELECT * FROM geo_lookup('8.8.4.4')").fetchone() is None
    intel.lookup(db, "8.8.4.4")
    geo = db.execute("SELECT * FROM geo_lookup('8.8.4.4')").fetchone()
    assert geo["country_code"] == "CN" and geo["city"] is None   # country only, no fake city
    # the sample GeoIP table still wins where it has an entry
    assert db.execute("SELECT city FROM geo_lookup('66.30.1.1')").fetchone()["city"] == "New York"


# --- API ---------------------------------------------------------------------------


def test_intel_requires_login(client):
    client.cookies.clear()
    assert client.get("/api/intel/status").status_code == 401
    assert client.get("/api/intel/8.8.4.4").status_code == 401


def test_intel_rejects_bad_ip_and_skips_private(client):
    login(client, "analyst")
    assert client.get("/api/intel/not-an-ip").status_code == 422
    assert client.get("/api/intel/10.0.0.20").json() == {"ip": "10.0.0.20", "private": True}


def test_enrich_is_admin_only(client):
    login(client, "analyst")
    assert client.post("/api/intel/enrich").status_code == 403


def test_api_key_never_reaches_the_browser(client, intel):
    login(client, "admin")
    r = client.get("/api/intel/status")
    assert r.status_code == 200 and r.json()["configured"] is True
    assert "test-secret-key" not in r.text


def test_active_ip_enrichment_skips_already_known_ips(db, intel):
    # honeypot attackers rarely raise alerts, so countries are filled in by attack volume
    busiest = db.execute(
        "SELECT host(src_ip) AS ip FROM mv_ip_risk WHERE src_ip NOT IN (SELECT ip FROM ip_reputation) "
        "ORDER BY total_events DESC LIMIT 1").fetchone()
    if busiest is None:
        pytest.skip("no un-enriched IPs")
    db.execute("INSERT INTO ip_reputation (ip, country_code) VALUES (%s, 'NL')", (busiest["ip"],))
    r = intel.enrich_active_ips(db, 3)
    assert busiest["ip"] not in intel.calls            # never re-spend budget on a known IP
    assert len(r["checked"]) <= 3                      # the fixture's budget
    assert all(intel.is_public(ip) for ip in intel.calls)
