"""Event explorer with dynamic filters and keyset pagination.

Keyset ("seek") pagination: instead of OFFSET 100000 (which makes Postgres read
and throw away 100k rows), the client sends the (event_time, id) of the last row
it saw and we ask for rows strictly before it. That uses idx_events_time and
stays fast on page 1 or page 10,000.
"""
from datetime import datetime
from ipaddress import ip_network
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg import sql

from ..db import pool
from ..security import get_current_user

router = APIRouter(prefix="/api/events", tags=["events"], dependencies=[Depends(get_current_user)])

EventType = Literal["auth_success", "auth_failure", "invalid_user", "http_request"]


@router.get("")
def list_events(
    ip: str | None = Query(None, description="IP or CIDR, e.g. 185.220.0.0/16"),
    username: str | None = Query(None, max_length=64),
    event_type: EventType | None = None,
    status_min: int | None = Query(None, ge=100, le=599),
    path: str | None = Query(None, max_length=200, description="substring of the request path"),
    start: datetime | None = None,
    end: datetime | None = None,
    before_time: datetime | None = None,
    before_id: int | None = None,
    limit: int = Query(50, ge=1, le=200),
):
    where: list[sql.Composable] = []
    params: list = []

    if ip:
        try:
            network = ip_network(ip, strict=False)   # validates input before it reaches SQL
        except ValueError:
            raise HTTPException(422, "ip must be an IP address or CIDR range")
        where.append(sql.SQL("src_ip <<= %s::cidr"))
        params.append(str(network))
    if username:
        where.append(sql.SQL("username = %s"))
        params.append(username)
    if event_type:
        where.append(sql.SQL("event_type = %s"))
        params.append(event_type)
    if status_min:
        where.append(sql.SQL("http_status >= %s"))
        params.append(status_min)
    if path:
        # escape LIKE wildcards so user input is matched literally
        escaped = path.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append(sql.SQL("http_path ILIKE %s"))
        params.append(f"%{escaped}%")
    if start:
        where.append(sql.SQL("event_time >= %s"))
        params.append(start)
    if end:
        where.append(sql.SQL("event_time < %s"))
        params.append(end)
    if before_time is not None and before_id is not None:
        where.append(sql.SQL("(event_time, id) < (%s, %s)"))   # row-value comparison
        params.extend([before_time, before_id])

    query = sql.SQL("""
        SELECT id, event_time, event_type, host(src_ip) AS src_ip, username,
               http_method, http_path, http_status, bytes_sent, user_agent, raw
        FROM events
        {where}
        ORDER BY event_time DESC, id DESC
        LIMIT %s
    """).format(where=sql.SQL("WHERE ") + sql.SQL(" AND ").join(where) if where else sql.SQL(""))
    params.append(limit + 1)  # fetch one extra row to know if there's another page

    with pool.connection() as conn:
        rows = conn.execute(query, params).fetchall()

    has_more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = ({"before_time": rows[-1]["event_time"], "before_id": rows[-1]["id"]}
                   if has_more and rows else None)
    return {"items": rows, "next_cursor": next_cursor}
