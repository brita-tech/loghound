"""Honeypot sessions: one connection to the fake SSH/Telnet server, start to finish.

The list reads mv_sessions (pre-aggregated, refreshed at ingest); a timeline
reads that session's events through idx_events_session. Keyset pagination on
(started_at, session_id), like the event explorer.
"""
import re
from datetime import datetime
from ipaddress import ip_network
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg import sql

from ..db import pool
from ..security import get_current_user

router = APIRouter(prefix="/api/sessions", tags=["sessions"], dependencies=[Depends(get_current_user)])

SESSION_ID = re.compile(r"^[0-9a-f]{6,32}$")
SHA_FROM_RAW = r'"shasum":\s*"([0-9a-f]{64})"'

# what an analyst usually wants to see first: sessions where the bot did something
ACTIVITY = {
    "all":      sql.SQL("true"),
    "login":    sql.SQL("login_username IS NOT NULL"),
    "commands": sql.SQL("commands > 0"),
    "files":    sql.SQL("files > 0"),
    "malware":  sql.SQL("malware"),
}

SESSION_COLUMNS = sql.SQL("""
    session_id, host(src_ip) AS ip, started_at, last_event_at,
    extract(epoch FROM last_event_at - started_at)::float AS duration_s,
    protocol, client, failed_logins, login_username, login_password, commands, files, malware
""")


@router.get("")
def list_sessions(ip: str | None = Query(None, description="IP or CIDR"),
                  activity: Literal["all", "login", "commands", "files", "malware"] = "all",
                  protocol: Literal["ssh", "telnet"] | None = None,
                  before_time: datetime | None = None, before_id: str | None = None,
                  limit: int = Query(50, ge=1, le=200)):
    where: list[sql.Composable] = [ACTIVITY[activity]]
    params: list = []
    if ip:
        try:
            network = ip_network(ip, strict=False)
        except ValueError:
            raise HTTPException(422, "ip must be an IP address or CIDR range")
        where.append(sql.SQL("src_ip <<= %s::cidr"))
        params.append(str(network))
    if protocol:
        where.append(sql.SQL("protocol = %s"))
        params.append(protocol)
    if before_time is not None and before_id is not None:
        where.append(sql.SQL("(started_at, session_id) < (%s, %s)"))
        params += [before_time, before_id]

    query = sql.SQL("SELECT {cols} FROM mv_sessions WHERE {where} "
                    "ORDER BY started_at DESC, session_id DESC LIMIT %s").format(
        cols=SESSION_COLUMNS, where=sql.SQL(" AND ").join(where))
    with pool.connection() as conn:
        rows = conn.execute(query, [*params, limit + 1]).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    return {"items": rows,
            "next_cursor": {"before_time": rows[-1]["started_at"], "before_id": rows[-1]["session_id"]}
            if more else None}


@router.get("/{session_id}")
def session_timeline(session_id: str):
    if not SESSION_ID.match(session_id):
        raise HTTPException(422, "Not a valid session id")
    with pool.connection() as conn:
        summary = conn.execute(
            sql.SQL("SELECT {cols} FROM mv_sessions WHERE session_id = %s").format(cols=SESSION_COLUMNS),
            (session_id,),
        ).fetchone()
        if summary is None:
            raise HTTPException(404, "No such session")
        events = conn.execute(
            """SELECT e.id, e.event_time,
                      extract(epoch FROM e.event_time - min(e.event_time) OVER ())::float AS offset_s,
                      e.event_type, e.username, e.password, e.command, e.user_agent,
                      substring(e.raw FROM %s) AS sha256,
                      m.size_bytes, m.file_type, m.kind,
                      m.vt_label, m.vt_malicious, m.vt_total, m.vt_checked_at
               FROM events e
               LEFT JOIN malware_samples m ON m.sha256 = substring(e.raw FROM %s)
               WHERE e.session_id = %s
               ORDER BY e.event_time, e.id
               LIMIT 2000""",
            (SHA_FROM_RAW, SHA_FROM_RAW, session_id),
        ).fetchall()
    return {"session": summary, "events": events, "truncated": len(events) == 2000}
