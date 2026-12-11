"""Threat intelligence: IP reputation from AbuseIPDB, cached in PostgreSQL.

AbuseIPDB (https://www.abuseipdb.com) collects abuse reports from thousands
of organisations. Checking an attacker's IP answers "is this just us, or is
this IP attacking everyone?" - and adds its country, ISP, and hosting type.

Design:
* Cached in ip_reputation for INTEL_TTL_HOURS, so an IP is looked up once a day
  at most, no matter how often analysts open its page.
* The daily budget (the free tier allows 1,000 checks/day) is counted from the
  cache table, so it survives restarts and works across several API servers.
* Only public IPs are ever sent out (never 10.x, 192.168.x, ...).
* The API URL is a constant and the IP is validated first, so this can't be
  turned into a request to an arbitrary host (SSRF).
* The API key stays on the server: never sent to the browser, never logged.
"""
from __future__ import annotations

import ipaddress
import logging
from datetime import datetime

import httpx
from psycopg import Connection
from psycopg.types.json import Jsonb

from .config import settings

log = logging.getLogger("loghound.intel")

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


class IntelUnavailable(Exception):
    """Lookups are disabled (no key) or the daily budget is used up."""


def is_configured() -> bool:
    return bool(settings.abuseipdb_api_key)


def is_public(ip: str) -> bool:
    return ipaddress.ip_address(ip).is_global


def checks_today(conn: Connection) -> int:
    return conn.execute(
        "SELECT count(*) AS n FROM ip_reputation WHERE checked_at >= date_trunc('day', now())"
    ).fetchone()["n"]


def get_cached(conn: Connection, ip: str) -> dict | None:
    return conn.execute(
        """SELECT host(ip) AS ip, source, abuse_confidence, total_reports, distinct_reporters,
                  country_code, isp, domain, usage_type, is_tor, last_reported_at, checked_at,
                  checked_at < now() - make_interval(hours => %s) AS stale
           FROM ip_reputation WHERE ip = %s::inet""",
        (settings.intel_ttl_hours, ip),
    ).fetchone()


def _fetch_abuseipdb(ip: str) -> dict:
    """The only function that talks to the internet (tests replace it)."""
    resp = httpx.get(
        ABUSEIPDB_URL,
        params={"ipAddress": ip, "maxAgeInDays": 365},
        headers={"Key": settings.abuseipdb_api_key or "", "Accept": "application/json"},
        timeout=10.0,
    )
    if resp.status_code == 429:
        raise IntelUnavailable("AbuseIPDB rate limit reached - try again later")
    resp.raise_for_status()
    return resp.json()["data"]


def lookup(conn: Connection, ip: str, *, force: bool = False) -> dict | None:
    """Return reputation for ip, calling AbuseIPDB only if the cache is missing or stale.

    Returns None for private/internal IPs (nothing to look up).
    """
    ip = str(ipaddress.ip_address(ip))   # validates; raises ValueError on junk
    if not is_public(ip):
        return None

    cached = get_cached(conn, ip)
    if cached and not cached["stale"] and not force:
        return cached

    if not is_configured():
        if cached:
            return cached
        raise IntelUnavailable("Threat intel is off: set ABUSEIPDB_API_KEY in .env")
    if checks_today(conn) >= settings.intel_daily_budget:
        if cached:
            return cached
        raise IntelUnavailable(f"Daily lookup budget ({settings.intel_daily_budget}) used up")

    data = _fetch_abuseipdb(ip)
    last = data.get("lastReportedAt")
    conn.execute(
        """INSERT INTO ip_reputation (ip, abuse_confidence, total_reports, distinct_reporters, country_code,
                                      isp, domain, usage_type, is_tor, last_reported_at, checked_at, raw)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now(), %s)
           ON CONFLICT (ip) DO UPDATE SET
               abuse_confidence = EXCLUDED.abuse_confidence, total_reports = EXCLUDED.total_reports,
               distinct_reporters = EXCLUDED.distinct_reporters, country_code = EXCLUDED.country_code,
               isp = EXCLUDED.isp, domain = EXCLUDED.domain, usage_type = EXCLUDED.usage_type,
               is_tor = EXCLUDED.is_tor, last_reported_at = EXCLUDED.last_reported_at,
               checked_at = now(), raw = EXCLUDED.raw""",
        (ip, data.get("abuseConfidenceScore"), data.get("totalReports"), data.get("numDistinctUsers"),
         (data.get("countryCode") or None), data.get("isp"), data.get("domain"), data.get("usageType"),
         data.get("isTor"), datetime.fromisoformat(last) if last else None, Jsonb(data)),
    )
    return get_cached(conn, ip)


def enrich_alert_ips(conn: Connection, limit: int) -> dict:
    """Look up the most important alert IPs that aren't cached yet (or are stale).

    Most severe alerts first, then the busiest IPs, so a limited budget is
    spent where it matters.
    """
    candidates = conn.execute(
        """SELECT host(a.src_ip) AS ip
           FROM v_alerts a
           LEFT JOIN ip_reputation r ON r.ip = a.src_ip
           WHERE a.src_ip IS NOT NULL
             AND (r.ip IS NULL OR r.checked_at < now() - make_interval(hours => %s))
           GROUP BY a.src_ip
           ORDER BY max(a.severity_rank) DESC, sum(a.event_count) DESC
           LIMIT %s""",
        (settings.intel_ttl_hours, limit * 2),   # extra, since private IPs get skipped
    ).fetchall()
    return _enrich(conn, [r["ip"] for r in candidates], limit)


def enrich_active_ips(conn: Connection, limit: int) -> dict:
    """Look up the busiest IPs that have never been looked up.

    Honeypot attackers mostly never trigger an alert (a single login is normal
    there), so alert-driven enrichment leaves them without a country. This fills
    in "where are the attacks coming from" by attack volume instead. Already
    cached IPs are skipped even when stale - a country rarely changes, and the
    budget is better spent on IPs we know nothing about.
    """
    candidates = conn.execute(
        """SELECT host(m.src_ip) AS ip
           FROM mv_ip_risk m
           LEFT JOIN ip_reputation r ON r.ip = m.src_ip
           WHERE r.ip IS NULL
           ORDER BY m.total_events DESC
           LIMIT %s""",
        (limit * 2,),
    ).fetchall()
    return _enrich(conn, [r["ip"] for r in candidates], limit)


def _enrich(conn: Connection, ips: list[str], limit: int) -> dict:
    checked, skipped, errors = [], 0, []
    for ip in ips:
        if len(checked) >= limit:
            break
        if not is_public(ip):
            skipped += 1
            continue
        try:
            rep = lookup(conn, ip, force=True)
            checked.append({"ip": ip, "abuse_confidence": rep["abuse_confidence"],
                            "total_reports": rep["total_reports"], "country_code": rep["country_code"]})
        except IntelUnavailable as e:
            errors.append(str(e))
            break                        # budget gone or rate-limited: stop, keep what we have
        except httpx.HTTPError as e:
            log.warning("AbuseIPDB lookup failed for %s: %s", ip, type(e).__name__)
            errors.append(f"{ip}: lookup failed")
    if checked:
        conn.execute("SELECT refresh_ip_risk()")   # risk scores include abuse confidence
    return {"checked": checked, "skipped_private": skipped, "errors": errors,
            "checks_today": checks_today(conn), "daily_budget": settings.intel_daily_budget}


def status(conn: Connection) -> dict:
    row = conn.execute(
        """SELECT count(*) AS cached_ips,
                  count(*) FILTER (WHERE abuse_confidence >= 75) AS known_bad,
                  max(checked_at) AS last_checked
           FROM ip_reputation"""
    ).fetchone()
    return {"configured": is_configured(), "checks_today": checks_today(conn),
            "daily_budget": settings.intel_daily_budget, "ttl_hours": settings.intel_ttl_hours, **row}
