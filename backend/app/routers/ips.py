from ipaddress import ip_address
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg import sql

from .. import threat_intel
from ..db import pool
from ..security import get_current_user

router = APIRouter(prefix="/api/ips", tags=["ips"], dependencies=[Depends(get_current_user)])

IP_SORTS = {
    "risk":     sql.SQL("risk_score DESC, alert_count DESC"),
    "events":   sql.SQL("total_events DESC"),
    "failures": sql.SQL("auth_failures DESC"),
    "recent":   sql.SQL("last_seen DESC"),
    "abuse":    sql.SQL("abuse_confidence DESC NULLS LAST, risk_score DESC"),
}


@router.get("")
def list_ips(sort: Literal["risk", "events", "failures", "recent", "abuse"] = "risk",
             min_risk: int = Query(0, ge=0, le=100),
             limit: int = Query(50, ge=1, le=200)):
    query = sql.SQL("""
        SELECT host(m.src_ip) AS ip, m.risk_score, m.total_events, m.auth_failures, m.auth_successes,
               m.http_404s, m.distinct_users, m.alert_count, m.first_seen, m.last_seen,
               m.abuse_confidence, g.city, g.country_code
        FROM mv_ip_risk m
        LEFT JOIN LATERAL geo_lookup(m.src_ip) g ON true
        WHERE m.risk_score >= %s
        ORDER BY {order}
        LIMIT %s
    """).format(order=IP_SORTS[sort])
    with pool.connection() as conn:
        return conn.execute(query, (min_risk, limit)).fetchall()


@router.get("/{ip}")
def ip_profile(ip: str):
    try:
        ip = str(ip_address(ip))
    except ValueError:
        raise HTTPException(422, "Not a valid IP address")

    with pool.connection() as conn:
        profile = conn.execute(
            """SELECT host(src_ip) AS ip, risk_score, total_events, auth_failures, auth_successes,
                      http_404s, distinct_users, alert_count, first_seen, last_seen
               FROM mv_ip_risk WHERE src_ip = %s::inet""",
            (ip,),
        ).fetchone()
        if profile is None:
            raise HTTPException(404, "No events from this IP")

        geo = conn.execute("SELECT * FROM geo_lookup(%s::inet)", (ip,)).fetchone()
        intel = threat_intel.get_cached(conn, ip)
        alerts = conn.execute(
            """SELECT id, rule_name, severity, status, first_seen, event_count
               FROM v_alerts WHERE %s::inet <<= src_network ORDER BY first_seen DESC""",
            (ip,),
        ).fetchall()
        # Day-of-week x hour-of-day activity grid (for a heatmap).
        heatmap = conn.execute(
            """SELECT extract(isodow FROM event_time)::int AS dow,
                      extract(hour   FROM event_time)::int AS hour,
                      count(*) AS count
               FROM events WHERE src_ip = %s::inet
               GROUP BY 1, 2""",
            (ip,),
        ).fetchall()
        breakdown = conn.execute(
            """SELECT event_type, count(*) AS count,
                      round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS pct
               FROM events WHERE src_ip = %s::inet
               GROUP BY event_type ORDER BY count DESC""",
            (ip,),
        ).fetchall()
        usernames = conn.execute(
            """SELECT username, count(*) AS attempts,
                      count(*) FILTER (WHERE event_type = 'auth_success') AS successes
               FROM events WHERE src_ip = %s::inet AND username IS NOT NULL
               GROUP BY username ORDER BY attempts DESC LIMIT 15""",
            (ip,),
        ).fetchall()
        paths = conn.execute(
            """SELECT http_path AS path, count(*) AS hits, max(http_status) AS last_status
               FROM events WHERE src_ip = %s::inet AND event_type = 'http_request'
               GROUP BY http_path ORDER BY hits DESC LIMIT 15""",
            (ip,),
        ).fetchall()

        # honeypot only: what the bot typed in the fake shell, and the passwords it tried
        commands = conn.execute(
            """SELECT command, count(*) AS times, min(event_time) AS first_seen
               FROM events WHERE src_ip = %s::inet AND event_type = 'shell_command'
               GROUP BY command ORDER BY min(event_time) LIMIT 50""",
            (ip,),
        ).fetchall()
        passwords = conn.execute(
            """SELECT password, count(*) AS attempts
               FROM events WHERE src_ip = %s::inet AND password IS NOT NULL
               GROUP BY password ORDER BY attempts DESC LIMIT 15""",
            (ip,),
        ).fetchall()

    return {"profile": profile, "geo": geo, "intel": intel, "private": not threat_intel.is_public(ip),
            "alerts": alerts, "commands": commands, "passwords": passwords, "heatmap": heatmap,
            "breakdown": breakdown, "usernames": usernames, "paths": paths}
