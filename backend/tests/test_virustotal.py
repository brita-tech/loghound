"""VirusTotal tests. VirusTotal is never called: _fetch_vt is replaced with a
fake, so these prove what we store, what we skip, and the budget/rate limits."""
from dataclasses import replace

import pytest

from .conftest import requires_db

pytestmark = requires_db

MIRAI, UNKNOWN, PAGE, CHUNK = "a1" * 32, "b2" * 32, "c3" * 32, "d4" * 32

FAKE_REPORT = {
    "last_analysis_stats": {"malicious": 41, "suspicious": 1, "undetected": 20, "harmless": 0,
                            "timeout": 3, "type-unsupported": 7},
    "popular_threat_classification": {"suggested_threat_label": "trojan.mirai/gafgyt"},
    "type_description": "ELF",
}


@pytest.fixture
def vt(monkeypatch, db):
    """virustotal with a fake key, room for 3 more lookups today, and a fake VirusTotal."""
    from app import virustotal
    monkeypatch.setattr(virustotal, "settings",
                        replace(virustotal.settings, virustotal_api_key="test-secret-key",
                                vt_daily_budget=virustotal.checks_today(db) + 3))
    calls = []

    def fake_fetch(sha256):
        calls.append(sha256)
        return None if sha256 == UNKNOWN else FAKE_REPORT

    monkeypatch.setattr(virustotal, "_fetch_vt", fake_fetch)
    virustotal.calls = calls
    for sha, size, ftype in ((MIRAI, 108016, "ELF 32-bit LSB executable, ARM"),
                             (UNKNOWN, 50000, "ELF 32-bit LSB executable, MIPS"),
                             (PAGE, 2153, "HTML document, ASCII text"),
                             (CHUNK, 384, "ELF 32-bit LSB executable, ARM, missing section header")):
        db.execute("INSERT INTO malware_samples (sha256, size_bytes, file_type) VALUES (%s, %s, %s)",
                   (sha, size, ftype))
    return virustotal


def _sample(db, sha):
    return db.execute("SELECT * FROM malware_samples WHERE sha256 = %s", (sha,)).fetchone()


def test_known_malware_stores_verdict(db, vt):
    r = vt.lookup(db, MIRAI)
    assert r == {"sha256": MIRAI, "found": True, "malicious": 41, "total": 62, "label": "trojan.mirai/gafgyt"}
    row = _sample(db, MIRAI)
    # total = engines with a verdict; timeouts and unsupported types don't count
    assert (row["vt_found"], row["vt_malicious"], row["vt_total"], row["vt_label"]) == \
           (True, 41, 62, "trojan.mirai/gafgyt")


def test_unknown_hash_is_remembered(db, vt):
    assert vt.lookup(db, UNKNOWN) == {"sha256": UNKNOWN, "found": False}
    row = _sample(db, UNKNOWN)
    assert row["vt_found"] is False and row["vt_checked_at"] is not None


def test_only_executables_and_scripts_are_looked_up_biggest_first(db, vt):
    todo = vt.pending(db, 100_000)
    assert PAGE not in todo                               # web pages from download tests: not worth a lookup
    assert todo.index(MIRAI) < todo.index(UNKNOWN) < todo.index(CHUNK)   # complete binaries first


def test_checked_samples_are_not_looked_up_again(db, vt):
    vt.lookup(db, MIRAI)
    assert MIRAI not in vt.pending(db, 100)


def test_daily_budget(db, vt):
    vt.enrich(db, 10, interval_s=0, commit=False)
    assert len(vt.calls) == 3                             # budget had room for 3


def test_rate_limit_stops_the_batch_but_keeps_results(db, vt, monkeypatch):
    def limited(sha256):
        if vt.calls:
            raise vt.VirusTotalUnavailable("rate limit")
        vt.calls.append(sha256)
        return FAKE_REPORT
    monkeypatch.setattr(vt, "_fetch_vt", limited)
    results = vt.enrich(db, 10, interval_s=0, commit=False)
    assert results[0]["found"] is True and "error" in results[1] and len(results) == 2
    assert _sample(db, results[0]["sha256"])["vt_label"] == "trojan.mirai/gafgyt"


def test_rejects_anything_but_a_sha256(db, vt):
    for bad in ("../../etc/passwd", "A1" * 32, "a1" * 31, "https://evil.test/"):
        with pytest.raises(ValueError):
            vt.lookup(db, bad)
    assert vt.calls == []


def test_off_without_a_key(db, vt, monkeypatch):
    monkeypatch.setattr(vt, "settings", replace(vt.settings, virustotal_api_key=None))
    with pytest.raises(vt.VirusTotalUnavailable):
        vt.lookup(db, MIRAI)


def test_malware_alert_names_the_family(db, vt, load):
    from .test_detections import _cowrie_line, alerts_for, at, run_rule
    load("honeypot", [_cowrie_line(at(0), eventid="cowrie.session.file_download",
                                   url="http://203.0.113.66/arm7", shasum=MIRAI)])
    vt.lookup(db, MIRAI)
    run_rule(db, "detect_malware_download")
    [alert] = alerts_for(db, "malware_download")
    assert alert["severity"] == "high"
    assert alert["severity_reason"] == ("captured 1 different executable file(s)"
                                        " - VirusTotal: trojan.mirai/gafgyt")
    assert alert["details"]["families"] == "trojan.mirai/gafgyt"
