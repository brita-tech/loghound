"""Malware identification: VirusTotal verdicts for files the honeypot captured.

VirusTotal (https://www.virustotal.com) scans files with ~70 antivirus engines
and keeps the results per SHA-256. Asking it about a hash answers "what is
this?" - e.g. 61/72 engines say malicious, family "trojan.mirai/gafgyt".

Design (same shape as threat_intel.py for AbuseIPDB):
* Only the HASH is sent - the samples never leave the honeypot, and nothing is
  ever uploaded to VirusTotal.
* Results are stored on malware_samples, so a hash is looked up once. Hashes
  VirusTotal didn't know are retried after a week (someone may upload it).
* The free API allows 4 requests/minute and 500/day: lookups are spaced out,
  and the daily budget is counted from the table (survives restarts).
* The URL is a constant and the hash is validated as 64 hex chars first, so
  this can't be turned into a request to an arbitrary place (SSRF).
* The API key stays on the server - never sent to the browser, never logged.
"""
from __future__ import annotations

import logging
import re
import time

import httpx
from psycopg import Connection
from psycopg.types.json import Jsonb

from .config import settings

log = logging.getLogger("loghound.virustotal")

VT_FILE_URL = "https://www.virustotal.com/api/v3/files/{sha256}"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
FREE_TIER_INTERVAL_S = 15.5          # 4 requests/minute, with a little slack


class VirusTotalUnavailable(Exception):
    """Lookups are disabled (no key), the budget is used up, or VT is rate limiting us."""


def is_configured() -> bool:
    return bool(settings.virustotal_api_key)


def checks_today(conn: Connection) -> int:
    return conn.execute(
        "SELECT count(*) AS n FROM malware_samples WHERE vt_checked_at >= date_trunc('day', now())"
    ).fetchone()["n"]


def _fetch_vt(sha256: str) -> dict | None:
    """The only function that talks to the internet (tests replace it).

    Returns the file's attributes, or None if VirusTotal has never seen it.
    """
    resp = httpx.get(VT_FILE_URL.format(sha256=sha256),
                     headers={"x-apikey": settings.virustotal_api_key or "", "Accept": "application/json"},
                     timeout=15.0)
    if resp.status_code == 404:
        return None
    if resp.status_code == 429:
        raise VirusTotalUnavailable("VirusTotal rate limit or daily quota reached - try again later")
    resp.raise_for_status()
    return resp.json()["data"]["attributes"]


def summarize(attrs: dict) -> dict:
    """Pull the verdict out of VirusTotal's file report."""
    stats = attrs.get("last_analysis_stats") or {}
    classification = attrs.get("popular_threat_classification") or {}
    return {
        "malicious": int(stats.get("malicious", 0)),
        # engines that actually produced a verdict (not timeouts / unsupported file types)
        "total": int(sum(stats.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))),
        "label": classification.get("suggested_threat_label"),
        "raw": {"last_analysis_stats": stats,
                "popular_threat_classification": classification,
                "type_description": attrs.get("type_description"),
                "first_submission_date": attrs.get("first_submission_date")},
    }


def lookup(conn: Connection, sha256: str) -> dict:
    """Ask VirusTotal about one hash and store the verdict on malware_samples."""
    if not SHA256.match(sha256):
        raise ValueError("not a SHA-256 hash")
    if not is_configured():
        raise VirusTotalUnavailable("VirusTotal is off: set VIRUSTOTAL_API_KEY in .env")
    if checks_today(conn) >= settings.vt_daily_budget:
        raise VirusTotalUnavailable(f"Daily VirusTotal budget ({settings.vt_daily_budget}) used up")

    attrs = _fetch_vt(sha256)
    if attrs is None:
        conn.execute(
            """UPDATE malware_samples SET vt_checked_at = now(), vt_found = false, vt_malicious = NULL,
                      vt_total = NULL, vt_label = NULL, vt_raw = NULL
               WHERE sha256 = %s""", (sha256,))
        return {"sha256": sha256, "found": False}
    v = summarize(attrs)
    conn.execute(
        """UPDATE malware_samples SET vt_checked_at = now(), vt_found = true, vt_malicious = %s,
                  vt_total = %s, vt_label = %s, vt_raw = %s
           WHERE sha256 = %s""",
        (v["malicious"], v["total"], v["label"], Jsonb(v["raw"]), sha256))
    return {"sha256": sha256, "found": True, "malicious": v["malicious"], "total": v["total"],
            "label": v["label"]}


def pending(conn: Connection, limit: int) -> list[str]:
    """Samples worth asking about, most useful first.

    Executables and scripts only (not the web pages from download tests), the
    biggest first: complete binaries are what VirusTotal will know - the small
    pieces an echo loader writes along the way usually aren't. Hashes VT didn't
    know are retried after 7 days.
    """
    rows = conn.execute(
        """SELECT sha256 FROM malware_samples
           WHERE kind IN ('executable', 'script')
             AND (vt_checked_at IS NULL OR (vt_found = false AND vt_checked_at < now() - interval '7 days'))
           ORDER BY (kind = 'executable') DESC, size_bytes DESC
           LIMIT %s""", (limit,)).fetchall()
    return [r["sha256"] for r in rows]


def enrich(conn: Connection, limit: int, *, interval_s: float = FREE_TIER_INTERVAL_S,
           commit: bool = True) -> list[dict]:
    """Look up to `limit` pending samples, spaced out for the free tier.

    Each result is committed as it arrives, so a rate-limit error halfway
    through keeps what was already learned (tests pass commit=False).
    """
    results: list[dict] = []
    for i, sha in enumerate(pending(conn, limit)):
        if i:
            time.sleep(interval_s)
        try:
            results.append(lookup(conn, sha))
            if commit:
                conn.commit()
        except VirusTotalUnavailable as e:
            log.warning("stopping VirusTotal lookups: %s", e)
            results.append({"sha256": sha, "error": str(e)})
            break
    return results
